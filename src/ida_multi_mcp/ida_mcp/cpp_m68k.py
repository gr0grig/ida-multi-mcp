"""Read Motorola 680x0 dispatch sequences and RTTI getter arguments."""

from itertools import chain

import ida_bytes
import ida_idaapi
import ida_ua
import ida_gdl
import idautils
import idc

from .cpp_rtti import InvalidLayout, signed_word

# IDA's 68K processor numbers d0..d7, a0..sp, (a0)..(sp),
# (a0)+..(sp)+, then -(a0)..-(sp).
SP = 15
FP = 14


def _memory(op):
    if op.type == ida_ua.o_phrase and 16 <= op.phrase < 24:
        return op.phrase - 8, 0
    if (
        op.type == ida_ua.o_displ
        and 8 <= op.reg <= SP
        and not (op.specflag1 or op.specflag2)
    ):
        return op.reg, signed_word(op.addr & 0xFFFFFFFF, 4)
    return None


def _guarded_tail(block):
    """GCC can branch to a known override when the loaded slot equals its address."""
    jump = ida_ua.insn_t()
    if not ida_ua.decode_insn(jump, block.start_ea) or jump.get_canon_mnem() != "jmp":
        return None
    target = _memory(jump.ops[0])
    parents = list(block.preds())
    if not target or target[1] or len(parents) != 1:
        return None
    parent = parents[0]
    branch = ida_bytes.prev_head(parent.end_ea, parent.start_ea)
    if (
        branch == ida_idaapi.BADADDR
        or idc.print_insn_mnem(branch).split(".")[0] != "bne"
    ):
        return None
    if idc.get_operand_value(branch, 0) != block.start_ea:
        return None
    compare = ida_bytes.prev_head(branch, parent.start_ea)
    cmp = ida_ua.insn_t()
    direct = ida_ua.insn_t()
    if (
        compare == ida_idaapi.BADADDR
        or not ida_ua.decode_insn(cmp, compare)
        or cmp.get_canon_mnem() != "cmpa"
        or cmp.ops[0].type != ida_ua.o_imm
        or cmp.ops[0].dtype != ida_ua.dt_dword
        or cmp.ops[1].type != ida_ua.o_reg
        or cmp.ops[1].reg != target[0]
        or not ida_ua.decode_insn(direct, parent.end_ea)
        or direct.get_canon_mnem() != "bra"
        or direct.ops[0].type != ida_ua.o_near
        or direct.ops[0].addr != cmp.ops[0].value
    ):
        return None
    return parent.start_ea, compare, direct.ops[0].addr


def dispatch(func):
    observations = []
    for block in ida_gdl.FlowChart(func, flags=ida_gdl.FC_NOEXT):
        registers = {}
        argument = None
        tail_argument = None
        guard = _guarded_tail(block)
        prefix = idautils.Heads(guard[0], guard[1]) if guard else ()
        for ea in chain(prefix, idautils.Heads(block.start_ea, block.end_ea)):
            insn = ida_ua.insn_t()
            if not ida_ua.decode_insn(insn, ea):
                break
            mnemonic = insn.get_canon_mnem().lower()
            src, dst = insn.ops[0], insn.ops[1]
            if mnemonic in ("jsr", "jmp"):
                receiver = tail_argument if mnemonic == "jmp" else argument
                memory = _memory(src)
                target = registers.get(memory[0]) if memory and memory[1] == 0 else None
                if (
                    target
                    and target[0] == "slot"
                    and target[1] == receiver
                    and ea >= block.start_ea
                ):
                    observations.append(
                        dict(
                            kind="indirect_member_call",
                            ea=hex(ea),
                            slot_index=target[2] // 4,
                            slot_offset=target[2],
                            receiver_load=hex(receiver),
                            transfer="tail_jump" if mnemonic == "jmp" else "call",
                            **(
                                {"fast_path_target": hex(guard[2])}
                                if guard and ea == block.start_ea
                                else {}
                            ),
                            evidence="m68k_dispatch",
                        )
                    )
            elif mnemonic in ("move", "movea") and src.dtype == ida_ua.dt_dword:
                value = None
                if src.type == ida_ua.o_reg:
                    value = ("stack",) if src.reg == SP else registers.get(src.reg)
                else:
                    ref = _memory(src)
                    if ref:
                        base, disp = ref
                        origin = registers.get(base)
                        if base in (SP, FP) and disp > 0 and not origin:
                            value = ("receiver", ea)
                        elif origin and origin[0] == "receiver" and disp == 0:
                            value = ("vptr", origin[1])
                        elif (
                            origin
                            and origin[0] == "vptr"
                            and disp >= 0
                            and disp % 4 == 0
                        ):
                            value = ("slot", origin[1], disp)
                if dst.type == ida_ua.o_reg and dst.reg != SP:
                    registers[dst.reg] = value
                    if src.type != ida_ua.o_phrase or src.phrase < 24:
                        continue
                dest = _memory(dst)
                push = dst.type == ida_ua.o_phrase and dst.phrase == 39
                if dest == (SP, 4):
                    tail_argument = (
                        value[1] if value and value[0] == "receiver" else None
                    )
                    continue
                if push or (
                    dest
                    and dest[1] == 0
                    and (dest[0] == SP or registers.get(dest[0]) == ("stack",))
                ):
                    argument = value[1] if value and value[0] == "receiver" else None
                    if push:
                        tail_argument = None
                        registers = {
                            reg: val
                            for reg, val in registers.items()
                            if val != ("stack",)
                        }
                    continue
            # Do not propagate evidence across unknown side effects or calls.
            registers.clear()
            argument = None
            tail_argument = None
    return observations


def _getter_constant(push, reg, floor):
    # The 68K processor module has no register tracker. Follow unambiguous flow
    # to an absolute LEA, preserving GNU callee-saved address registers over BSR.
    cursor = push
    for _ in range(32):
        prev = ida_bytes.prev_head(cursor, floor)
        if prev == ida_idaapi.BADADDR or list(idautils.CodeRefsTo(cursor, True)) != [
            prev
        ]:
            break
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, prev):
            break
        mnemonic = insn.get_canon_mnem()
        src, dst = insn.ops[0], insn.ops[1]
        if (
            mnemonic == "lea"
            and dst.type == ida_ua.o_reg
            and dst.reg == reg
            and src.type == ida_ua.o_mem
        ):
            return src.addr
        preserves_register = (
            (mnemonic == "pea" and src.type == ida_ua.o_mem)
            or (
                mnemonic in ("jsr", "bsr")
                and src.type == ida_ua.o_near
                and 10 <= reg <= 14
            )
            or (mnemonic == "b" and src.type == ida_ua.o_near)
            or (mnemonic == "tst" and _memory(src))
        )
        if not preserves_register:
            break
        cursor = prev
    raise InvalidLayout("Unresolved 680x0 GNU RTTI register argument")


def getter_arguments(call, count, floor):
    args = []
    pc = call
    for _ in range(count):
        pc = ida_bytes.prev_head(pc, floor)
        insn = ida_ua.insn_t()
        if pc == ida_idaapi.BADADDR or not ida_ua.decode_insn(insn, pc):
            raise InvalidLayout("Missing 680x0 GNU RTTI initializer argument")
        mnemonic = insn.get_canon_mnem()
        src, dst = insn.ops[0], insn.ops[1]
        if mnemonic == "pea" and src.type == ida_ua.o_mem:
            args.append(src.addr)
        elif (
            mnemonic == "move"
            and src.type == ida_ua.o_reg
            and src.dtype == ida_ua.dt_dword
            and dst.type == ida_ua.o_phrase
            and dst.phrase == 39
        ):
            args.append(_getter_constant(pc, src.reg, floor))
        else:
            raise InvalidLayout("Unresolved 680x0 GNU RTTI initializer argument")
    return args
