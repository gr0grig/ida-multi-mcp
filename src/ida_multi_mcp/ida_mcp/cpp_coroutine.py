"""Read named C++20 coroutine entry points and mapped frame headers in ELF and Windows PE databases."""

from itertools import islice
import re

import ida_bytes
import ida_funcs
import ida_ida
import ida_idaapi
import ida_name
import idautils

from . import cpp_coroutine_pe
from .cpp_rtti import read_pointer


def supported():
    return (
        ida_ida.inf_is_64bit()
        and ida_ida.inf_get_filetype() == ida_ida.f_ELF
        and ida_ida.inf_get_procname().lower() == "metapc"
    )


def _entry(name):
    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    if ea != ida_idaapi.BADADDR:
        func = ida_funcs.get_func(ea)
        if func and func.start_ea == ea and ida_name.get_ea_name(ea) == name:
            return ea
    return None


def group(name):
    if not name.startswith("_Z") or not name.endswith(
        (".resume", ".actor", ".destroy")
    ):
        return None
    if not supported():
        return None
    stem, suffix = name.rsplit(".", 1)
    ramp_name = stem
    resume_suffix = ".resume"
    if stem.rstrip("E").endswith(".Frame"):
        # GCC includes the local frame type's length and the factory's mangled
        # name in both helper names. The length includes the literal ".Frame".
        match = re.search(r"(?<![0-9])([1-9][0-9]{0,5})(_Z.+)\.FrameE*$", stem)
        if not match or int(match[1]) != len(match[2]) + len(".Frame"):
            return None
        ramp_name = match[2]
        resume_suffix = ".actor"
    if suffix != "destroy" and "." + suffix != resume_suffix:
        return None
    ramp, resume, destroy = (
        _entry(n) for n in (ramp_name, stem + resume_suffix, stem + ".destroy")
    )
    if None in (ramp, resume, destroy) or len({ramp, resume, destroy}) != 3:
        return None
    return dict(ramp=hex(ramp), resume=hex(resume), destroy=hex(destroy))


def auxiliary(name):
    """Match LLVM cleanup and suspension wrappers to their actual referencing group."""
    if not name.startswith("_Z") or "." not in name:
        return None
    stem, suffix = name.rsplit(".", 1)
    if suffix == "cleanup":
        kind = "coroutine_cleanup"
        phase = None
    else:
        match = re.fullmatch(
            r"__await_suspend_wrapper__(init|final|await)([0-9]*)", suffix
        )
        if not match:
            return None
        kind = "coroutine_await_suspend_wrapper"
        phase = match[1]
    core = group(stem + ".resume")
    ea = _entry(name) if core else None
    if ea is None or hex(ea) in core.values():
        return None
    owners = {int(core["ramp"], 16)}
    if phase is not None:
        owners.update(int(core[role], 16) for role in ("resume", "destroy"))
    refs = idautils.DataRefsTo(ea) if phase is None else idautils.CodeRefsTo(ea, False)
    for site in islice(refs, 128):
        f = ida_funcs.get_func(site)
        if f and f.start_ea in owners:
            info = dict(
                kind=kind,
                evidence="coroutine_helper_reference",
                **core,
                reference_ea=hex(site),
                referencing_entry=hex(f.start_ea),
            )
            if phase:
                info.update(suspend_phase=phase)
            else:
                info.update(cleanup=hex(ea))
            return info
    return None


def function(ea):
    pe_width = cpp_coroutine_pe.width()
    if pe_width:
        return cpp_coroutine_pe.function(ea, pe_width)
    name = ida_name.get_ea_name(ea)
    helper = auxiliary(name)
    if helper:
        return helper
    linked = group(name)
    if linked:
        role = "destroy" if name.endswith(".destroy") else "resume"
    else:
        if not name.startswith("_Z") or not supported():
            return None
        linked = group(name + ".resume")
        if not linked:
            # GCC can materialize both addresses using vector loads from a
            # constant pool. Either sibling must lead back to this exact ramp.
            for insn in islice(idautils.FuncItems(ea), 256):
                for ref in idautils.DataRefsFrom(insn):
                    candidate = group(ida_name.get_ea_name(ref))
                    if not candidate and not ida_bytes.is_code(
                        ida_bytes.get_flags(ref)
                    ):
                        target = read_pointer(ref, 8)
                        if target:
                            candidate = group(ida_name.get_ea_name(target))
                    if candidate and candidate["ramp"] == hex(ea):
                        linked = candidate
                        break
                if linked:
                    break
        if not linked:
            return None
        role = "ramp"
    return dict(evidence="coroutine_symbols", kind="coroutine_" + role, **linked)


def instruction_candidate(ea):
    if supported():
        from .cpp_coroutine_x64 import candidate

        return candidate(ea)


def frame(ea, include_candidates=False):
    pe_width = cpp_coroutine_pe.width()
    if pe_width:
        return cpp_coroutine_pe.frame(ea, pe_width)
    if ea % 8 or not supported():
        return None
    destroy = read_pointer(ea + 8, 8)
    if not destroy:
        return None
    name = ida_name.get_ea_name(destroy)
    if not include_candidates and not name.endswith(".destroy"):
        return None
    if not all(ida_bytes.is_loaded(ea + i) for i in range(16)):
        return None
    resume = read_pointer(ea, 8)
    linked = group(name) if name.endswith(".destroy") else None
    if not linked and include_candidates:
        from .cpp_coroutine_x64 import candidate

        linked = candidate(destroy, role="destroy", resume=resume)
        if linked:
            linked.update(
                kind="coroutine_frame_candidate",
                done_if_suspended=not resume,
                stored_resume=hex(resume) if resume else None,
            )
            return linked
    if not linked or resume not in (0, int(linked["resume"], 16)):
        return None
    return dict(
        evidence="coroutine_frame_header",
        kind="coroutine_frame",
        done_if_suspended=not resume,
        stored_resume=hex(resume) if resume else None,
        **linked,
    )
