"""Identify the fixed argument passed by a small System V AMD64 exit callback."""

from itertools import islice

import ida_funcs
import ida_segment
import ida_ua
import idautils
import idc


def fixed_callback_call(callback):
    func = ida_funcs.get_func(callback)
    if not func or func.start_ea != callback:
        return {}
    body = list(islice(idautils.FuncItems(callback), 13))
    if not 3 <= len(body) <= 12 or idc.print_insn_mnem(body[-1]) != "retn":
        return {}
    mnemonics = [idc.print_insn_mnem(ea) for ea in body[:-1]]
    if mnemonics.count("call") != 1 or any(
        ins not in ("mov", "push", "pop", "sub", "add", "leave", "call")
        for ins in mnemonics
    ):
        return {}
    index = mnemonics.index("call")
    if index == 0 or mnemonics[index - 1] != "mov":
        return {}
    load, call = ida_ua.insn_t(), ida_ua.insn_t()
    if not ida_ua.decode_insn(load, body[index - 1]) or not ida_ua.decode_insn(
        call, body[index]
    ):
        return {}
    dst, src = load.ops[0], load.ops[1]
    if (
        load.ea + load.size != call.ea
        or dst.type != ida_ua.o_reg
        or dst.reg != 7
        or ida_ua.get_dtype_size(dst.dtype) not in (4, 8)
        or src.type != ida_ua.o_imm
        or call.ops[0].type != ida_ua.o_near
    ):
        return {}
    obj, callee = src.value, call.ops[0].addr
    seg = ida_segment.getseg(obj)
    target = ida_funcs.get_func(callee)
    if (
        not seg
        or seg.perm & ida_segment.SEGPERM_EXEC
        or not target
        or target.start_ea != callee
    ):
        return {}
    return dict(
        callback_callee=hex(callee),
        callback_object=hex(obj),
        callback_callsite=hex(call.ea),
    )
