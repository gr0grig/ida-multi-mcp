"""Recognize indirect SH calls fed by pointer loads from the first ABI argument."""

import ida_bytes
import ida_funcs
import ida_gdl
import ida_ida
import ida_idp
import ida_loader
import ida_name
import ida_segment
import ida_ua
import idautils

from .cpp_rtti import gnu2_name, read_bytes, read_pointer, signed_word


def supported_database():
    if (
        ida_ida.inf_get_filetype() != ida_ida.f_ELF
        or not ida_ida.inf_is_32bit_exactly()
    ):
        return False
    header = read_bytes(ida_loader.get_fileregion_ea(0), 52)
    byteorder = "big" if ida_ida.inf_is_be() else "little"
    ident = b"\x7fELF\x01" + (b"\x02" if ida_ida.inf_is_be() else b"\x01") + b"\x01"
    if not header or header[:7] != ident:
        return False
    flags = int.from_bytes(header[36:40], byteorder)
    return (
        int.from_bytes(header[16:18], byteorder) in (2, 3)
        and int.from_bytes(header[18:20], byteorder) == 42
        and not flags & 0x8000  # EF_SH_FDPIC uses function descriptors.
        and flags & 31 != 10  # SH5 can contain SHmedia instructions.
    )


def adjusting_entry(entry):
    """Recognize GCC's immediate or vcall receiver adjustment and literal-pool tail jump."""
    prefix = read_pointer(entry, 2)
    if prefix is None:
        return {}
    if prefix & 0xFF00 == 0x7400:  # add #imm,r4
        delta = signed_word(prefix & 255, 1)
        if not delta:
            return {}
        fields = dict(this_adjustment=delta)
        jump = entry + 2
    elif prefix == 0x6042:  # mov.l @r4,r0
        index = read_pointer(entry + 2, 2)
        if index is None or index & 0xF000 != 0xE000:  # mov #disp,rN
            return {}
        reg = (index >> 8) & 15
        disp = signed_word(index & 255, 1)
        # mov.l @(r0,rN),r0 then add r0,r4
        if (
            reg in (0, 4, 15)
            or disp >= -8
            or disp % 4
            or (
                read_pointer(entry + 4, 2) != (reg << 4 | 0xE)
                or read_pointer(entry + 6, 2) != 0x340C
            )
        ):
            return {}
        fields = dict(this_adjustment=0, vcall_offset=disp)
        jump = entry + 8
    else:
        return {}
    load = read_pointer(jump, 2)
    if load is None or load & 0xF000 != 0xD000:  # mov.l @(disp,PC),rN
        return {}
    reg = (load >> 8) & 15
    if (
        reg in (4, 15)
        or read_pointer(jump + 2, 2) != (0x402B | reg << 8)
        or read_pointer(jump + 4, 2) != 0x0009
    ):
        return {}
    chunk = ida_funcs.get_fchunk(entry)
    if chunk and (chunk.start_ea != entry or jump + 6 > chunk.end_ea):
        return {}
    pool = ((jump + 4) & ~3) + 4 * (load & 255)
    target = read_pointer(pool, 4)
    if target is None or target % 2 or entry <= target < jump + 6:
        return {}
    seg = ida_segment.getseg(target)
    body = ida_funcs.get_fchunk(target)
    if (
        not seg
        or not seg.perm & ida_segment.SEGPERM_EXEC
        or (body and body.start_ea != target)
        or ida_bytes.is_tail(ida_bytes.get_flags(target))
        or not ida_ua.decode_insn(ida_ua.insn_t(), target)
    ):
        return {}
    return dict(
        thunk=True,
        thunk_target=hex(target),
        thunk_transfer="tail_jump",
        thunk_evidence="sh_instructions",
        **fields,
    )


def _step(ins, origins):
    """Track literal constants, copied arguments and up to two longword dereferences."""
    src, dst = ins.ops[0], ins.ops[1]
    name = ins.get_canon_mnem()
    path = origins.get(src.reg)
    if src.type == ida_ua.o_imm and dst.type == ida_ua.o_reg:
        opcode = read_pointer(ins.ea, 2)
        if opcode is not None and opcode >> 12 == 0xD:
            value = read_pointer(((ins.ea + 4) & ~3) + (opcode & 255) * 4, 4)
            if value is not None:
                origins[dst.reg] = value
                return
        if name == "mov":
            origins[dst.reg] = src.value & 0xFFFFFFFF
            return
    if name == "mov" and src.type == dst.type == ida_ua.o_reg and path is not None:
        origins[dst.reg] = path
        return
    if (
        name == "mov.l"
        and dst.type == ida_ua.o_reg
        and src.type in (ida_ua.o_phrase, ida_ua.o_displ)
        and not src.specflag1
        and isinstance(path, tuple)
        and len(path) < 2
    ):
        origins[dst.reg] = (*path, src.addr if src.type == ida_ua.o_displ else 0)
        return
    features = ins.get_canon_feature()
    for op, flag in ((src, ida_idp.CF_CHG1), (dst, ida_idp.CF_CHG2)):
        if (op.type == ida_ua.o_reg and features & flag) or (
            op.type == ida_ua.o_phrase and op.specflag1 in (1, 2)
        ):
            origins.pop(op.reg, None)


def _block(block, origins, observations, initializers):
    ea = block.start_ea
    while ea < block.end_ea:
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, ea) != 2:
            return False
        name = ins.get_canon_mnem()
        if name not in ("jsr", "jmp") and not ida_idp.is_call_insn(ins):
            _step(ins, origins)
            ea += 2
            continue
        reg = ins.ops[0]
        target = (
            origins.get(reg.reg)
            if name in ("jsr", "jmp") and reg.type == ida_ua.o_phrase
            else reg.addr
            if reg.type == ida_ua.o_near
            else None
        )
        # The target register is sampled before the delay slot, r4 after it.
        delay = ida_ua.insn_t()
        if ea + 2 >= block.end_ea or ida_ua.decode_insn(delay, ea + 2) != 2:
            return False
        _step(delay, origins)
        event = dict(
            ea=hex(ea),
            evidence="sh_register_transfer",
            transfer="tail_jump" if name == "jmp" else "call",
        )
        if isinstance(target, int) and initializers is not None:
            helper = gnu2_name(ida_name.get_ea_name(target))
            count = {"__rtti_user": 2, "__rtti_si": 3, "__rtti_class": 4}.get(helper)
            if count:
                args = [origins.get(r) for r in range(4, 4 + count)]
                if all(isinstance(value, int) for value in args):
                    initializers.append((ea, helper, args))
        if isinstance(target, tuple) and len(target) == 1:
            observations.append(
                dict(event, kind="indirect_call", field_offset=target[0])
            )
        elif (
            isinstance(target, tuple)
            and len(target) == 2
            and target[0] == 0
            and not target[1] % 4
            and origins.get(4) == ()
        ):
            observations.append(
                dict(
                    event,
                    kind="indirect_member_call",
                    slot_offset=target[1],
                    slot_index=target[1] // 4,
                )
            )
        if name == "jmp":
            return False
        for regno in range(8):
            origins.pop(regno, None)
        ea += 4
    return True


def referenced_function(ea):
    """Infer bounds only for existing code at a referenced entry, without creating an IDB function."""
    seg = ida_segment.getseg(ea)
    if (
        not seg
        or not seg.perm & ida_segment.SEGPERM_EXEC
        or ea % 2
        or not ida_bytes.is_code(ida_bytes.get_flags(ea))
    ):
        return None
    if not any(read_pointer(ref, 4) == ea for ref in idautils.DataRefsTo(ea)):
        return None
    func = ida_funcs.func_t(ea)
    if (
        ida_funcs.find_func_bounds(func, ida_funcs.FIND_FUNC_NORMAL)
        == ida_funcs.FIND_FUNC_OK
        and func.start_ea == ea
    ):
        return func
    return None


def dispatch(func, *, inferred=False, initializers=None):
    flags = ida_gdl.FC_PREDS | ida_gdl.FC_NOEXT
    graph = (
        ida_gdl.FlowChart(bounds=(func.start_ea, func.end_ea), flags=flags)
        if inferred
        else ida_gdl.FlowChart(func, flags=flags)
    )
    entry = next((b for b in graph if b.start_ea == func.start_ea), None)
    if entry is None or any(entry.preds()):
        return []
    pending = [(entry, {4: ()})]
    exits = {}
    observations = []
    while pending:
        block, origins = pending.pop()
        if not _block(block, origins, observations, initializers):
            continue
        exits[block.id] = origins
        for child in block.succs():
            parents = [b.id for b in child.preds()]
            # A loop or unresolved predecessor cannot establish an argument origin.
            if not parents or any(p not in exits for p in parents):
                continue
            common = {
                r: v
                for r, v in origins.items()
                if all(exits[p].get(r) == v for p in parents)
            }
            pending.append((child, common))
    return sorted(observations, key=lambda row: int(row["ea"], 16))
