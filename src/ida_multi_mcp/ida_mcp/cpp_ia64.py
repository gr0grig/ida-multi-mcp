"""Function descriptors and indirect calls in Microsoft Windows IA-64 PE32+."""

from itertools import islice
import struct

import ida_bytes
import ida_funcs
import ida_nalt
import ida_netnode
import ida_segment
import ida_ua
import idautils
import idc

from .cpp_rtti import read_bytes, signed_word


class FunctionDescriptors:
    context_field = "global_pointer"

    def __init__(self, gp):
        self.gp = gp

    @classmethod
    def from_pe(cls):
        header = ida_netnode.netnode("$ PE header").valobj() or b""
        # IDA normalizes the optional header and stores directory 8 at 120+8*8.
        if (
            len(header) < 192
            or header[:6] != b"PE\0\0\0\x02"
            or header[24:26] != b"\x0b\x02"
            or int.from_bytes(header[116:120], "little") <= 8
        ):
            return None
        rva, size = struct.unpack_from("<II", header, 184)
        return cls(ida_nalt.get_imagebase() + rva) if rva and not size else None

    def resolve(self, descriptor):
        if not descriptor or descriptor % 8:
            return None
        seg = ida_segment.getseg(descriptor)
        if not seg or seg.perm & ida_segment.SEGPERM_EXEC:
            return None
        data = read_bytes(descriptor, 16)
        if not data or not all(ida_bytes.is_loaded(descriptor + i) for i in range(16)):
            return None
        entry, gp = struct.unpack("<QQ", data)
        if gp != self.gp or not entry or entry % 16:
            return None
        code = ida_segment.getseg(entry)
        if (
            not code
            or not code.perm & ida_segment.SEGPERM_EXEC
            or not ida_bytes.is_loaded(entry)
        ):
            return None
        if not ida_ua.decode_insn(ida_ua.insn_t(), entry):
            return None
        return entry, gp


def _unconditional(ea):
    # IDA exposes the three 41-bit bundle slots at byte offsets 0, 6 and 12.
    pos = ea % 16
    if pos not in (0, 6, 12):
        return False
    bundle = read_bytes(ea - pos, 16)
    return bool(bundle) and not (
        int.from_bytes(bundle, "little") >> (5 + 41 * (pos // 6)) & 63
    )


def adjusting_entry(entry):
    """Recognize the single-bundle receiver adjustment emitted by Microsoft's compilers."""
    if entry % 16 or idc.print_insn_mnem(entry) != "adds":
        return {}
    if not idc.print_insn_mnem(entry + 6).startswith("nop."):
        return {}
    if idc.print_insn_mnem(entry + 12) not in ("br.few", "br.many"):
        return {}
    if not _unconditional(entry) or not _unconditional(entry + 12):
        return {}
    add, branch = ida_ua.insn_t(), ida_ua.insn_t()
    if not ida_ua.decode_insn(add, entry) or not ida_ua.decode_insn(branch, entry + 12):
        return {}
    dst, imm, src = add.ops[0], add.ops[1], add.ops[2]
    if (
        dst.type != ida_ua.o_reg
        or dst.reg != 32
        or src.type != ida_ua.o_reg
        or src.reg != 32
        or imm.type != ida_ua.o_imm
        or not imm.value
        or branch.ops[0].type != ida_ua.o_near
    ):
        return {}
    target = branch.ops[0].addr
    seg = ida_segment.getseg(target)
    if (
        target == entry
        or target % 16
        or not seg
        or not seg.perm & ida_segment.SEGPERM_EXEC
        or not ida_bytes.is_loaded(target)
        or not ida_ua.decode_insn(ida_ua.insn_t(), target)
    ):
        return {}
    return dict(
        thunk=True,
        this_adjustment=signed_word(imm.value, 8),
        thunk_target=hex(target),
        thunk_transfer="tail_jump",
        adjustment_evidence="ia64_instructions",
    )


def _call(ea, start):
    """Trace the entry and gp back to the same descriptor on one incoming path."""
    instructions = []
    cursor = ea
    while cursor > start and len(instructions) < 24:
        previous = list(islice(idautils.CodeRefsTo(cursor, True), 2))
        if len(previous) != 1 or not start <= previous[0] < cursor:
            break
        prev = previous[0]
        mnem = idc.print_insn_mnem(prev)
        if mnem == "alloc" and prev != start:
            break
        if mnem not in ("mov", "ld8", "adds", "alloc") and not mnem.startswith("nop."):
            break
        if not _unconditional(prev):
            break
        ins = ida_ua.insn_t()
        if not ida_ua.decode_insn(ins, prev):
            break
        instructions.append((mnem, ins))
        cursor = prev

    # Track each register as (origin, byte displacement). Loads retain their
    # instruction address so even two reads of the same memory are distinct.
    registers = {}
    branches = {}

    def value(reg):
        return registers.get(reg, (("register", reg), 0))

    for mnem, ins in reversed(instructions):
        dst, src, third = ins.ops[0], ins.ops[1], ins.ops[2]
        if mnem.startswith("nop."):
            continue
        if mnem == "mov" and dst.type == ida_ua.o_idpspec2:
            branches[dst.reg] = value(src.reg) if src.type == ida_ua.o_reg else None
        elif dst.type != ida_ua.o_reg:
            return None
        elif mnem == "mov" and src.type == ida_ua.o_reg:
            registers[dst.reg] = value(src.reg)
        elif mnem == "adds" and src.type == ida_ua.o_imm and third.type == ida_ua.o_reg:
            origin, offset = value(third.reg)
            registers[dst.reg] = origin, offset + signed_word(src.value, 8)
        elif mnem == "ld8" and src.type == ida_ua.o_phrase:
            base = src.specflag1
            origin, offset = value(base)
            registers[dst.reg] = ("load", ins.ea, origin, offset), 0
            if third.type == ida_ua.o_imm:
                registers[base] = origin, offset + signed_word(third.value, 8)
            elif third.type != ida_ua.o_void:
                registers[base] = ("write", ins.ea), 0
        else:
            registers[dst.reg] = ("write", ins.ea), 0
    transfer = ida_ua.insn_t()
    if (
        not ida_ua.decode_insn(transfer, ea)
        or transfer.ops[1].type != ida_ua.o_idpspec2
    ):
        return None
    target = branches.get(transfer.ops[1].reg)
    gp, gp_delta = value(1)
    if not target or target[1] or gp_delta:
        return None
    entry = target[0]
    if (
        entry[0] != "load"
        or gp[0] != "load"
        or entry[2] != gp[2]
        or gp[3] != entry[3] + 8
    ):
        return None
    result = dict(
        kind="indirect_call",
        evidence="ia64_descriptor_call",
        ea=hex(ea),
        entry_load=hex(entry[1]),
        gp_load=hex(gp[1]),
    )
    descriptor = entry[2]
    if entry[3] == 0 and descriptor[0] == "load" and cursor == start:
        table, offset = descriptor[2:]
        if (
            table[0] == "load"
            and table[2:] == (("register", 32), 0)
            and offset >= 0
            and offset % 8 == 0
        ):
            result.update(
                kind="indirect_member_call",
                slot_index=offset // 8,
                slot_offset=offset,
                receiver_load=hex(table[1]),
            )
    return result


def function_evidence(ea, parser, offset, limit):
    from .cpp_msvc_throw import references

    descriptor = parser.opd.resolve(ea)
    entry = descriptor[0] if descriptor else ea
    func = ida_funcs.get_func(entry)
    if not func and not descriptor:
        return dict(
            recognized=False,
            address=hex(ea),
            reason="No function or IA-64 descriptor at this address",
        )
    result = dict(recognized=True, address=hex(ea if descriptor else func.start_ea))
    if descriptor:
        result.update(analyzed_address=hex(entry), global_pointer=hex(descriptor[1]))
    rows = []
    if func and (not descriptor or func.start_ea == entry):
        rows.extend(references(parser, func.start_ea))
        for insn in idautils.FuncItems(func.start_ea):
            if idc.print_insn_mnem(insn).startswith("br.call.") and _unconditional(
                insn
            ):
                found = _call(insn, func.start_ea)
                if found:
                    rows.append(found)
    return dict(
        result,
        observations=rows[offset : offset + limit],
        total=len(rows),
        next_offset=offset + limit if len(rows) > offset + limit else None,
    )
