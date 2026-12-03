"""PowerPC ELFv1 and AIX XCOFF function descriptors as loaded in an IDB."""

from itertools import islice

import ida_bytes
import ida_fixup
import ida_funcs
import ida_ida
import ida_idp
import ida_ua
import idautils
import idc
import ida_loader
import ida_name
import ida_idaapi
import ida_segment

from .cpp_rtti import read_bytes, read_pointer, signed_word


class FunctionDescriptors:
    context_field = "toc"

    def __init__(self, segment):
        self.start = segment.start_ea
        self.end = segment.end_ea

    @classmethod
    def from_elf(cls):
        if (
            ida_ida.inf_get_procname().lower() != "ppc"
            or not ida_ida.inf_is_be()
            or not ida_ida.inf_is_64bit()
            or ida_ida.inf_get_filetype() != ida_ida.f_ELF
        ):
            return None
        header = read_bytes(ida_loader.get_fileregion_ea(0), 64)
        if not header or header[:7] != b"\x7fELF\x02\x02\x01":
            return None
        file_type = int.from_bytes(header[16:18], "big")
        machine = int.from_bytes(header[18:20], "big")
        abi = int.from_bytes(header[48:52], "big") & 3
        if file_type not in (2, 3) or machine != 21 or abi not in (0, 1):
            return None
        segment = ida_segment.get_segm_by_name(".opd")
        return cls(segment) if segment else None

    def resolve(self, descriptor):
        # GNU ld can overlap the unused static-chain word with the next entry.
        # Only the code and TOC words are required for an ordinary C++ method.
        if (
            descriptor is None
            or descriptor % 8
            or descriptor < self.start
            or descriptor + 16 > self.end
        ):
            return None
        entry = read_pointer(descriptor, 8)
        toc = read_pointer(descriptor + 8, 8)
        if not entry or entry % 4 or not toc or toc % 8:
            return None
        segment = ida_segment.getseg(entry)
        if (
            not segment
            or not segment.perm & ida_segment.SEGPERM_EXEC
            or self.start <= entry < self.end
            or not ida_bytes.is_loaded(entry)
            or ida_bytes.is_tail(ida_bytes.get_flags(entry))
            or ida_bytes.is_data(ida_bytes.get_flags(entry))
            or not ida_ua.decode_insn(ida_ua.insn_t(), entry)
        ):
            return None
        return entry, toc


class XcoffDescriptors:
    context_field = "toc"

    def __init__(self, width, toc):
        self.width = width
        self.toc = toc
        self.fixup_type = ida_fixup.FIXUP_OFF64 if width == 8 else ida_fixup.FIXUP_OFF32

    @classmethod
    def from_database(cls):
        if (
            ida_ida.inf_get_filetype() != ida_ida.f_COFF
            or "XCOFF" not in ida_loader.get_file_type_name()
        ):
            return None
        toc = ida_name.get_name_ea(ida_idaapi.BADADDR, "TOC")
        segment = ida_segment.getseg(toc)
        if not segment or segment.type != ida_segment.SEG_DATA:
            return None
        return cls(8 if ida_ida.inf_is_64bit() else 4, toc)

    def relocated(self, ea, value):
        fixup = ida_fixup.fixup_data_t()
        return (
            ida_fixup.get_fixup(fixup, ea)
            and fixup.get_type() == self.fixup_type
            and fixup.get_base() + fixup.off + fixup.displacement == value
        )

    def resolve(self, descriptor):
        w = self.width
        if descriptor is None or descriptor % w:
            return None
        segment = ida_segment.getseg(descriptor)
        if (
            not segment
            or segment.type != ida_segment.SEG_DATA
            or descriptor + 3 * w > segment.end_ea
        ):
            return None
        entry = read_pointer(descriptor, w)
        if (
            entry is None
            or entry % 4
            or read_pointer(descriptor + w, w) != self.toc
            or read_pointer(descriptor + 2 * w, w) != 0
            or not self.relocated(descriptor, entry)
            or not self.relocated(descriptor + w, self.toc)
        ):
            return None
        code = ida_segment.getseg(entry)
        if (
            not code
            or code.type != ida_segment.SEG_CODE
            or not ida_bytes.is_code(ida_bytes.get_flags(entry))
        ):
            return None
        return entry, self.toc


def powerpc_descriptors():
    if ida_ida.inf_get_filetype() == ida_ida.f_COFF:
        return XcoffDescriptors.from_database()
    return FunctionDescriptors.from_elf()


def descriptor_call(ea, width=8, *, xcoff=False):
    """Verify a PowerPC descriptor call and recover its slot along a single incoming path."""
    if idc.print_insn_mnem(ea) not in ("bctr", "bctrl"):
        return None
    chunk = ida_funcs.get_fchunk(ea)
    if not chunk:
        return None
    instructions = []
    cursor = ea
    while cursor - 4 >= chunk.start_ea and len(instructions) < 20:
        predecessors = list(islice(idautils.CodeRefsTo(cursor, True), 2))
        if len(predecessors) != 1 or not chunk.start_ea <= predecessors[0] < cursor:
            break
        cursor = predecessors[0]
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, cursor) != 4 or ida_idp.is_call_insn(ins):
            break
        instructions.append(ins)
    regs = {}
    ctr = None
    for ins in reversed(instructions):
        dst, src = ins.ops[0], ins.ops[1]
        mnem = ins.get_canon_mnem()
        if mnem == "mtctr" and src.type == ida_ua.o_reg:
            ctr = regs.get(src.reg)
        elif mnem == "mr" and dst.type == src.type == ida_ua.o_reg:
            regs[dst.reg] = regs.get(src.reg, ("input", src.reg))
        elif (
            mnem == ("ld" if width == 8 else "lwz")
            and dst.type == ida_ua.o_reg
            and src.type == ida_ua.o_displ
        ):
            origin = regs.get(src.reg, ("input", src.reg))
            regs[dst.reg] = ("load", origin, src.addr)
        else:
            features = ins.get_canon_feature()
            for op, changed in ((dst, ida_idp.CF_CHG1), (src, ida_idp.CF_CHG2)):
                if features & changed and op.type == ida_ua.o_reg:
                    regs[op.reg] = ("write", op.reg, ins.ea)
                elif (
                    features & changed
                    and op.type == ida_ua.o_displ
                    and mnem.endswith("u")
                ):
                    regs[op.reg] = ("update", ins.ea)
    if not (
        ctr
        and ctr[0] == "load"
        and ctr[2] == 0
        and regs.get(2) == ("load", ctr[1], width)
    ):
        return None
    result = {"evidence": "xcoff_descriptor_call" if xcoff else "ppc64_descriptor_call"}
    descriptor = ctr[1]
    if descriptor[0] == "load":
        table, offset = descriptor[1:]
        if (
            table == ("load", ("input", 3), 0)
            and offset < 1 << (8 * width - 1)
            and offset % width == 0
        ):
            result.update(slot_index=offset // width, slot_offset=offset)
        elif xcoff and table == ("input", 3):
            result["descriptor_field_offset"] = signed_word(offset, width)
    return result


def saved_lr_frame(save, take):
    """Recognize either order of the ELFv1 stack allocation and LR save."""
    reg, mem = ida_ua.o_reg, ida_ua.o_displ
    if save.ops[0].reg != 0:
        return None
    store = take("std", reg, mem)
    allocate = take("stdu", reg, mem)
    if not allocate or allocate.ops[0].reg != 1 or allocate.ops[1].reg != 1:
        return None
    size = -signed_word(allocate.ops[1].addr, 8)
    if size <= 0 or size % 16:
        return None
    saved_offset = 16 if store else size + 16
    store = store or take("std", reg, mem)
    if (
        not store
        or store.ops[0].reg != 0
        or store.ops[1].reg != 1
        or store.ops[1].addr != saved_offset
    ):
        return None
    return size


def restores_lr(take, frame):
    reg, mem = ida_ua.o_reg, ida_ua.o_displ
    take("nop")  # Optional linker patch point following bl.
    free = take("addi", reg, reg, ida_ua.o_imm)
    if (
        not free
        or free.ops[0].reg != 1
        or free.ops[1].reg != 1
        or free.ops[2].value != frame
    ):
        return False
    load = take("ld", reg, mem)
    if (
        not load
        or load.ops[0].reg != 0
        or load.ops[1].reg != 1
        or load.ops[1].addr != 16
    ):
        return False
    lr = take("mtlr", ida_ua.o_idpspec0, reg)
    return bool(lr and lr.ops[1].reg == 0 and take("blr", ida_ua.o_idpspec0))
