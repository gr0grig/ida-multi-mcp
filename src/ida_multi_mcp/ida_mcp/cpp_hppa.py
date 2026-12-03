"""Procedure labels and indirect call helpers in PA-RISC ELF32 executables."""

from struct import iter_unpack, unpack

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_loader
import ida_segment
import ida_ua
import idautils
import idc

from .cpp_elf_copy import dynamic_image, dynamic_symbol_count
from .cpp_rtti import read_bytes, read_pointer


class ProcedureLabels:
    context_field = "global_pointer"

    def __init__(self, segment, gp, local_imports):
        self.start = segment.start_ea
        self.end = segment.end_ea
        self.gp = gp
        self.local_imports = local_imports

    @classmethod
    def from_elf(cls):
        image = dynamic_image((15,))
        if image is None:
            return None
        _, tags, mapped = image
        gp = mapped(tags.get(3, 0), 4, bss=True)
        segment = ida_segment.get_segm_by_name(".plt")
        if not segment or gp == ida_idaapi.BADADDR or 3 not in tags:
            return None
        # The old linker leaves defined functions in R_PARISC_IPLT relocations.
        # IDA represents these PLT entries as (zero, entry) until dynamic loading.
        imports = {}
        if tags.get(20) == 7 and tags.get(11) == 16 and {2, 5, 6, 23} <= tags.keys():
            size = tags[2]
            symbol_count = dynamic_symbol_count(tags, mapped)
            if 0 < size <= 4 * 1024 * 1024 and size % 12 == 0:
                data = read_bytes(mapped(tags[23], size), size)
                for place, info, addend in iter_unpack(">III", data or b""):
                    if info & 255 != 129 or not 0 < info >> 8 < symbol_count or addend:
                        continue
                    sym = read_bytes(mapped(tags[6] + 16 * (info >> 8), 16), 16)
                    if sym:
                        _, value, _, kind, _, section = unpack(">IIIBBH", sym)
                        if kind & 15 == 2:
                            address = mapped(place, 8)
                            if section and value:
                                imports[address] = mapped(value, 4)
                            elif not section and not value:
                                imports[address] = None
        return cls(segment, gp, imports)

    def imported_entry(self, pointer):
        if (
            not pointer
            or (pointer - 2 - self.start) % 8
            or not self.start <= pointer - 2 <= self.end - 8
        ):
            return None
        addr = pointer - 2
        if (
            addr not in self.local_imports
            or self.local_imports[addr] is not None
            or read_pointer(addr, 4) != 0
        ):
            return None
        target = read_pointer(addr + 4, 4)
        seg = ida_segment.getseg(target) if target else None
        if (
            seg
            and seg.type == ida_segment.SEG_XTRN
            and target in idautils.DataRefsFrom(addr)
        ):
            return target
        return None

    def resolve(self, pointer):
        if not pointer or pointer & 3 != 2:
            return None
        addr = pointer - 2
        if (addr - self.start) % 8 or not self.start <= addr <= self.end - 8:
            return None
        entry, gp = read_pointer(addr, 4), read_pointer(addr + 4, 4)
        if entry == 0 and gp == self.local_imports.get(addr) and gp is not None:
            entry, gp = gp, self.gp
        if gp != self.gp or not entry or entry % 4 or self.start <= entry < self.end:
            return None
        seg = ida_segment.getseg(entry)
        if (
            not seg
            or not seg.perm & ida_segment.SEGPERM_EXEC
            or not ida_bytes.is_loaded(entry)
        ):
            return None
        return (entry, gp) if ida_ua.decode_insn(ida_ua.insn_t(), entry) else None


# Both GNU helpers take r22 and transfer to the code entry with r19 as the
# global pointer. The older helper clears the tag; the newer one adjusts its loads.
_HELPERS = (
    bytes.fromhex("c7d6c012 d6c01c1e 0ec81093 0ec01096 eac0c000 6bc23fd1"),
    bytes.fromhex("d2c0bbdf eac0c002 0edd1095 eaa0c000 0ec41093"),
)


def _load(ea):
    ins = ida_ua.insn_t()
    if not ida_ua.decode_insn(ins, ea) or idc.print_insn_mnem(ea) != "ldw":
        return None
    src, dst = ins.ops[0], ins.ops[1]
    if src.type == ida_ua.o_displ and dst.type == ida_ua.o_reg:
        return src.reg, src.addr, dst.reg
    return None


def _receiver_load(ea, start, load):
    if not load or load[1]:
        return False
    if load[0] == 26:
        return True
    # GCC 3.0 copies the incoming receiver to a scratch register before the loads.
    if ea - 4 < start or list(idautils.CodeRefsTo(ea, True)) != [ea - 4]:
        return False
    ins = ida_ua.insn_t()
    return (
        idc.print_insn_mnem(ea - 4) == "copy"
        and ida_ua.decode_insn(ins, ea - 4)
        and ins.ops[0].type == ida_ua.o_reg
        and ins.ops[0].reg == 26
        and ins.ops[1].type == ida_ua.o_reg
        and ins.ops[1].reg == load[0]
    )


def _recorded_instructions(entry):
    # Linked PA32 unwind entries use inclusive offsets from the first load image.
    seg = ida_segment.get_segm_by_name(".PARISC.unwind")
    base = ida_loader.get_fileregion_ea(0)
    if not seg or base == ida_idaapi.BADADDR or seg.size() % 16:
        return ()
    lo, hi = 0, seg.size() // 16
    while lo < hi:
        mid = (lo + hi) // 2
        record = seg.start_ea + mid * 16
        start = read_pointer(record, 4)
        if start is None:
            break
        if start + base < entry:
            lo = mid + 1
        elif start + base > entry:
            hi = mid
        else:
            end = read_pointer(record + 4, 4)
            code = ida_segment.getseg(entry)
            if (
                end is not None
                and end >= start
                and not end % 4
                and code
                and end + base < code.end_ea
            ):
                return range(entry, end + base + 4, 4)
            break
    return ()


def function_evidence(ea, labels, offset, limit):
    plabel = labels.resolve(ea) or labels.resolve(ea + 2)
    entry = plabel[0] if plabel else ea
    func = ida_funcs.get_func(entry)
    start = func.start_ea if func and (not plabel or func.start_ea == entry) else entry
    instructions = (
        idautils.FuncItems(start)
        if func and start == func.start_ea
        else _recorded_instructions(start)
    )
    if not func and not instructions and not plabel:
        return dict(
            recognized=False,
            address=hex(ea),
            reason="No PA-RISC function at this address",
        )
    result = dict(recognized=True, address=hex(ea if plabel else start))
    if plabel:
        result.update(analyzed_address=hex(plabel[0]), global_pointer=hex(plabel[1]))
    rows = []
    for pc in instructions:
        if idc.print_insn_mnem(pc) != "b,l" or idc.get_operand_value(pc, 1) != 31:
            continue
        helper = idc.get_operand_value(pc, 0)
        if not any(read_bytes(helper, len(pattern)) == pattern for pattern in _HELPERS):
            continue
        # The call's delay slot must preserve the tagged pointer in r22.
        if read_bytes(pc + 4, 4) != bytes.fromhex("081f0242"):
            continue
        row = dict(
            kind="indirect_call",
            evidence="hppa_plabel_call",
            ea=hex(pc),
            helper=hex(helper),
        )
        table, method = _load(pc - 8), _load(pc - 4)
        if (
            pc >= start + 8
            and table
            and method
            and _receiver_load(pc - 8, start, table)
            and method[0] == table[2]
            and method[2] == 22
            and method[1] < 0x80000000
            and method[1] % 4 == 0
            and all(
                list(idautils.CodeRefsTo(pos, True)) == [pos - 4]
                for pos in (pc - 4, pc)
            )
        ):
            row.update(
                kind="indirect_member_call",
                slot_offset=method[1],
                slot_index=method[1] // 4,
            )
        rows.append(row)
    return dict(
        result,
        observations=rows[offset : offset + limit],
        total=len(rows),
        next_offset=offset + limit if len(rows) > offset + limit else None,
    )
