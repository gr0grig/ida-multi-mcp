"""Identify Windows coroutine entries from CodeView names, frame types and PE code."""

from itertools import islice
import re

import ida_bytes
import ida_funcs
import ida_ida
import ida_name
import ida_typeinf
import ida_ua as ua
import idautils

from .cpp_rtti import read_pointer


def width():
    if (
        ida_ida.inf_get_filetype() == ida_ida.f_PE
        and ida_ida.inf_get_procname().lower() == "metapc"
    ):
        return 8 if ida_ida.inf_is_64bit() else 4
    return 0


def _entry(ea):
    func = ida_funcs.get_func(ea)
    return bool(func and func.start_ea == ea)


def _frame_type(raw, owner, size):
    # DIA can merge overlapping MSVC fields into a short byte array. MSVC's
    # explicit helper symbols and the native stores establish the two slots.
    names = [
        (re.sub(r"[^\w]", "_", raw) + "_coro_frame_ty", "__resume_fn"),
        (owner + "::__l3::__coro_frame_type", "__resume_address"),
    ]
    for name, field in names:
        tif = ida_typeinf.tinfo_t()
        members = ida_typeinf.udt_type_data_t()
        if not tif.get_named_type(None, name) or not tif.get_udt_details(members):
            continue
        if not members or members[0].offset != 0 or members[0].name != field:
            continue
        if field == "__resume_fn" and not (
            members[0].type.is_ptr() and members[0].type.get_size() == size
        ):
            continue
        return name, field == "__resume_address"
    return None


def _allocated_slots(ea, size):
    # Follow the straight-line initializer. The first call to operator new
    # establishes the frame. LEA and immediate stores materialize the helpers.
    frame = object()
    regs = {}
    slots = [None, None]
    allocated = False
    memtype = ua.dt_qword if size == 8 else ua.dt_dword
    for _ in range(96):
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            break
        insn = idautils.DecodeInstruction(ea)
        if not insn:
            break
        ea += insn.size
        m = insn.get_canon_mnem()
        dst, src = insn.ops[0], insn.ops[1]
        if m == "call":
            if dst.type not in (ua.o_mem, ua.o_near):
                break
            target = ida_name.get_ea_name(dst.addr).removeprefix("__imp_")
            if allocated and target in (
                "__security_check_cookie",
                "@__security_check_cookie@4",
            ):
                if not all(slots):
                    return None
                # Discard caller-saved GPRs across the epilogue helper.
                for reg in (0, 1, 2, 8, 9, 10, 11) if size == 8 else (0, 1, 2):
                    regs.pop(reg, None)
                continue
            if allocated or target not in ("??2@YAPEAX_K@Z", "??2@YAPAXI@Z"):
                break
            regs[0] = frame
            allocated = True
        elif m in ("ret", "retn"):
            return slots if all(slots) else None
        elif m.startswith("j") or m == "retf":
            break
        elif allocated:
            if m in ("add", "sub") and dst.type == ua.o_reg and dst.reg == 4:
                continue
            if m in ("xor", "pop") and dst.type == ua.o_reg:
                if dst.dtype == ua.dt_byte:
                    return None
                regs.pop(dst.reg, None)
                continue
            if m not in ("mov", "lea"):
                break
            value = None
            if src.type == ua.o_imm and m == "mov":
                value = src.value
            elif src.type == ua.o_mem and m == "lea":
                value = src.addr
            elif src.type == ua.o_reg and src.dtype == memtype and m == "mov":
                value = regs.get(src.reg)
            if dst.type == ua.o_reg:
                if dst.dtype == ua.dt_byte:
                    return None
                regs[dst.reg] = value if dst.dtype == memtype else None
            elif dst.type in (ua.o_phrase, ua.o_displ) and regs.get(dst.reg) is frame:
                if dst.specflag1:
                    break
                if dst.addr >= 2 * size:
                    continue
                if dst.addr not in (0, size) or dst.dtype != memtype:
                    break
                if not isinstance(value, int) or not _entry(value):
                    break
                slots[dst.addr // size] = (value, insn.ea)
    return None


def _factories(entry):
    refs = list(islice(idautils.DataRefsTo(entry), 33))
    if len(refs) > 32:
        return None
    return sorted({f.start_ea for ref in refs if (f := ida_funcs.get_func(ref))})


def _typed_slots(ea, size):
    raw = ida_name.get_ea_name(ea)
    if not raw.startswith("?") or not _entry(ea):
        return None
    short = ida_name.demangle_name(raw, ida_name.MNG_SHORT_FORM)
    if not short or "(" not in short:
        return None
    owner = short.split("(", 1)[0]
    info = _frame_type(raw, owner, size)
    if not info:
        return None
    slots = _allocated_slots(ea, size)
    if not slots or len({ea, slots[0][0], slots[1][0]}) != 3:
        return None
    return owner, info, slots


def _helper_name(addr, owner, microsoft, index):
    role = ("Resume", "Destroy")[index]
    suffix = (
        re.escape("$_" + role + "Coro$") + r"\d+(?:_\d+)?"
        if microsoft
        else r"(?:_\d+)?"
    )
    return re.fullmatch(re.escape(owner) + suffix, ida_name.get_ea_name(addr))


def _factory(ea, lookup):
    record = lookup(ea)
    if not record:
        return None
    owner, (frame_type, microsoft), slots = record
    for index, (addr, _) in enumerate(slots):
        if _helper_name(addr, owner, microsoft, index):
            continue
        # Identical COMDAT folding can leave one local name on a helper
        # shared by multiple coroutines. Verify the same slot in its named owner.
        parents = _factories(addr)
        if not parents or not any(
            other[1][1] == microsoft
            and other[2][index][0] == addr
            and _helper_name(addr, other[0], microsoft, index)
            for parent in parents
            if parent != ea and (other := lookup(parent))
        ):
            return None
    return dict(
        ramp=hex(ea),
        resume=hex(slots[0][0]),
        destroy=hex(slots[1][0]),
        resume_store=hex(slots[0][1]),
        destroy_store=hex(slots[1][1]),
        frame_type=frame_type,
        evidence="pdb_coroutine_header_stores",
    )


def function(ea, size, *, discovery=False, stored_resume=None):
    if not _entry(ea):
        return None
    name = ida_name.get_ea_name(ea)
    records = {}

    def lookup(factory):
        if factory not in records:
            records[factory] = _typed_slots(factory, size)
        return records[factory]

    if name.startswith("?"):
        group = _factory(ea, lookup)
        if group:
            return dict(kind="coroutine_ramp", **group)
        return None
    # clang-cl local helper names are ordinary source names. Discovery lists
    # their typed factories. Exact queries can traverse the inverse references.
    if discovery and "Coro$" not in name:
        return None
    factories = _factories(ea)
    if not factories:
        return None
    matches = []
    for factory in factories:
        group = _factory(factory, lookup)
        if group and (not stored_resume or group["resume"] == hex(stored_resume)):
            for role in ("resume", "destroy"):
                if group[role] == hex(ea):
                    matches.append(dict(kind="coroutine_" + role, **group))
    if len(matches) == 1:
        return matches[0]
    if matches and len({group["kind"] for group in matches}) == 1:
        kind = matches[0]["kind"]
        role = kind.removeprefix("coroutine_")
        return {
            "kind": kind,
            role: hex(ea),
            "evidence": "pdb_coroutine_header_stores",
            "group_count": len(matches),
            "groups": matches,
        }


def frame(ea, size):
    if ea % size:
        return None
    destroy = read_pointer(ea + size, size)
    if (
        not destroy
        or not _entry(destroy)
        or not all(ida_bytes.is_loaded(ea + i) for i in range(2 * size))
    ):
        return None
    resume = read_pointer(ea, size)
    info = function(destroy, size, stored_resume=resume)
    if not info or info["kind"] != "coroutine_destroy":
        return None
    info.update(
        kind="coroutine_frame",
        stored_resume=hex(resume) if resume else None,
        done_if_suspended=not resume,
    )
    return info
