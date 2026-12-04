"""Validate unnamed libc++abi local-static guards in System V x86-64 ELF code."""

from itertools import islice

import ida_funcs
import ida_name
import ida_ua as ua
import idautils

from .cpp_coroutine_instructions import (
    RDI,
    RSI,
    RSP,
    _field,
    _imm,
    _insn,
    _next,
    _reg,
    frame_body,
)
from .cpp_rtti import read_cstring


def guard(ea):
    func = ida_funcs.get_func(ea)
    if not func or func.start_ea != ea:
        return None
    pc = frame_body(ea)
    for _ in range(10):
        insn = _insn(pc)
        if not insn:
            return None
        m = insn.get_canon_mnem()
        dst, src = insn.ops[0], insn.ops[1]
        pc = _next(insn)
        if (
            m == "mov"
            and _field(src, RDI) == 0
            and src.dtype == ua.dt_byte
            and dst.type == ua.o_reg
        ):
            role = "guard_acquire"
            wait = "pthread_cond_wait"
            break
        if (
            m == "mov"
            and _field(dst, RDI) == 0
            and dst.dtype == ua.dt_byte
            and _imm(src, 1)
        ):
            role = "guard_release"
            wait = "pthread_cond_broadcast"
            break
        if m == "push" and dst.type == ua.o_reg:
            continue
        if m == "sub" and _reg(dst, RSP) and src.type == ua.o_imm:
            continue
        if m == "mov" and dst.type == ua.o_reg and dst.reg != RDI and _reg(src, RDI):
            continue
        return None
    else:
        return None
    guard_byte = insn.ea
    api = "__cxa_" + role
    sync = {}
    diagnostic = None
    for pc in islice(idautils.FuncItems(ea), 160):
        insn = _insn(pc)
        if not insn:
            continue
        dst, src = insn.ops[0], insn.ops[1]
        if insn.get_canon_mnem() == "call" and dst.type == ua.o_near:
            name = ida_name.get_ea_name(dst.addr).lstrip(".")
            if name in ("pthread_mutex_lock", "pthread_mutex_unlock", wait):
                sync[name] = hex(pc)
        elif (
            insn.get_canon_mnem() == "lea"
            and _reg(dst, RSI)
            and src.type == ua.o_mem
            and read_cstring(src.addr) == api
        ):
            diagnostic = src.addr
    if len(sync) == 3 and diagnostic is not None:
        return dict(
            kind=role,
            runtime_api=api,
            runtime_evidence="libcpp_guard_byte_and_pthread",
            guard_byte_access=hex(guard_byte),
            diagnostic_string=hex(diagnostic),
            synchronization=sync,
        )
