"""Read Motorola 680x0 dispatch sequences and ELF copy-relocated vtable names."""

from itertools import chain

import ida_bytes
import ida_idaapi
import ida_ua
import ida_gdl
import idautils
import idc

from .cpp_rtti import InvalidLayout, read_bytes, signed_word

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


def copy_vtables():
    """Recover runtime vtable aliases from mapped R_68K_COPY records (ELF32 RELA)."""
    from struct import iter_unpack, unpack, unpack_from
    import ida_loader

    header = read_bytes(ida_loader.get_fileregion_ea(0), 52)
    if (
        not header
        or header[:7] != b"\x7fELF\x01\x02\x01"
        or unpack_from(">H", header, 18)[0] != 4
    ):
        return {}
    phoff = unpack_from(">I", header, 28)[0]
    entsize, count = unpack_from(">HH", header, 42)
    if entsize != 32 or not 1 <= count <= 1024:
        return {}
    headers = read_bytes(ida_loader.get_fileregion_ea(phoff), 32 * count)
    if not headers:
        return {}
    loads = []
    dynamic = None
    for kind, fileoff, va, _, filesz, memsz, _, _ in iter_unpack(">8I", headers):
        if kind == 1 and filesz and filesz <= memsz:
            loads.append((va, fileoff, filesz, memsz))
        elif kind == 2 and 0 < filesz <= 65536 and filesz % 8 == 0:
            dynamic = read_bytes(ida_loader.get_fileregion_ea(fileoff), filesz)
    if not dynamic:
        return {}
    tags = {}
    for tag, value in iter_unpack(">II", dynamic):
        if not tag:
            break
        tags[tag] = value
    else:
        return {}
    # DT_STRTAB, DT_SYMTAB, DT_RELA, DT_RELASZ, DT_RELAENT, DT_STRSZ, DT_SYMENT
    if not {5, 6, 7, 8, 9, 10, 11} <= tags.keys() or tags[9] != 12 or tags[11] != 16:
        return {}

    def mapped(address, size, *, bss=False):
        for va, fileoff, filesz, memsz in loads:
            if va <= address and address + size <= va + (memsz if bss else filesz):
                if bss:
                    start = ida_loader.get_fileregion_ea(fileoff)
                    if start != ida_idaapi.BADADDR:
                        return start + address - va
                return ida_loader.get_fileregion_ea(fileoff + address - va)
        return ida_idaapi.BADADDR

    # DT_HASH.nchain is the number of symbols in the dynamic symbol table.
    # GNU-hash-only images commonly place the string table directly after it.
    hash_header = read_bytes(mapped(tags[4], 8), 8) if 4 in tags else None
    symbol_count = (
        unpack(">II", hash_header)[1] if hash_header else (tags[5] - tags[6]) // 16
    )
    if not 0 < tags[8] <= 4 * 1024 * 1024 or tags[8] % 12:
        return {}
    relocs = read_bytes(mapped(tags[7], tags[8]), tags[8])
    if not relocs:
        return {}
    names = {}
    for place, info, addend in iter_unpack(">III", relocs):
        index = info >> 8
        if info & 255 != 19 or not 0 < index < symbol_count or addend:
            continue
        sym = read_bytes(mapped(tags[6] + 16 * index, 16), 16)
        if not sym:
            continue
        name, value, size, symbol_info, _, section = unpack(">IIIBBH", sym)
        if (
            place != value
            or symbol_info & 15 != 1
            or not section
            or size < 12
            or name >= tags[10]
        ):
            continue
        length = min(128, tags[10] - name)
        text = read_bytes(mapped(tags[5] + name, length), length)
        if not text or not text.startswith(b"_ZTVN10__cxxabiv1") or b"\0" not in text:
            continue
        target = mapped(place, size, bss=True)
        if target != ida_idaapi.BADADDR:
            name = text[4 : text.index(0)]
            if name.isascii():
                names[target] = name.decode("ascii")
    return names
