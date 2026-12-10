"""Read-only, evidence-based inspection of final Hex-Rays ctrees."""

from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import islice
from typing import Annotated, NotRequired, TypedDict
import re

import ida_bytes
import ida_funcs
import ida_frame
import ida_hexrays as hx
import ida_ida
import ida_idaapi
import ida_idp
import ida_gdl
import ida_lines
import ida_name
import ida_nalt
import ida_problems
import ida_segment
import ida_tryblks
import ida_typeinf
import ida_ua
import idautils

from .rpc import tool
from .sync import CancelledError, IDAError, IDASyncError, idasync
from .utils import enclosing_named_aggregate, has_subscript_in_name, parse_address

BAD = ida_idaapi.BADADDR
GROUPS = {
    "names": ("function_name", "argument_name", "local_name", "global_name"),
    "globals": ("global_name",),
    "layout": (
        "raw_fields",
        "object_type",
        "field_type",
        "table_element",
        "pointer_stride",
        "type_conflict",
        "array_end",
    ),
    "data": ("global_name", "absolute_memory", "untyped_constant", "global_write_extent"),
    "prototypes": (
        "function_prototype",
        "callback_prototype",
        "return_cast",
        "call_signature",
        "argument_type",
        "register_argument",
        "return_width",
        "additional_result",
    ),
    "virtual_calls": ("method_table", "virtual_slot"),
    "width": ("partial_value", "bit_coercion", "packed_bits", "x87_rounding_cast"),
    "control_flow": (
        "xadd_zero_test",
        "missing_nan_call",
        "missing_x87_env_store",
        "folded_x87_word",
        "seh_target_data",
        "jumpout",
        "ida_problem",
        "decompile_failed",
        "warning",
        "noreturn",
    ),
    "uninitialized": ("uninitialized_local",),
    "remnants": ("inline_assembly", "partial_value", "packed_bits", "bit_coercion", "array_end"),
}
BITS = re.compile(r"S?(?:HI|LO)(?:BYTE|WORD|DWORD)|S?(?:BYTE|WORD|DWORD)\d+")
AUTO_DATA = re.compile(
    r"(?:unk|off|dword|word|qword|byte|oword|xmmword|flt|dbl|stru|asc|jpt)_[0-9A-Fa-f]+"
)
AUTO_FN = re.compile(
    r"(?:sub_[0-9A-Fa-f]+|get_(?:dword|byte|word)_(?:0x[0-9A-Fa-f]+|[0-9]+)(?:_\w*)?)"
)
PLACEHOLDER = re.compile(r"(?:field|gap|pad|unk)_[0-9a-fA-F]+")
STUB = re.compile(r"(?:_+purecall|nullsub_\d+|ret[01]_?\w*)")
NUMBERED_ROLE = re.compile(r"(?:handler|callback|hook|group|func)_?(\d+)", re.I)
READABLE_CHAR_LITERAL = re.compile(r"""(?:L|u8|u|U)?'(?:[^'\\]|\\[abfnrtv0'"?\\])+'""")
X87_PUSH = {"fld", "fild", "fbld", "fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2"}
X87_POP = {
    "fstp", "fstp1", "fstp8", "fstp9", "fistp", "fisttp", "fbstp", "faddp", "fmulp",
    "fsubp", "fsubrp", "fdivp", "fdivrp", "fcomp", "fcomp3", "fcomp5", "ficomp",
    "fucomp", "fcomip", "fucomip", "fpatan", "fyl2x", "fyl2xp1",
}
# The instruction may rotate, reset or restore the stack, or push conditionally.
X87_UNTRACKED = {
    "fincstp", "fdecstp", "ffree", "ffreep", "fsincos", "fptan", "fxtract", "frstor",
    "fldenv", "finit", "fninit", "fsave", "fnsave", "emms", "femms",
}
RULES = {rule for rules in GROUPS.values() for rule in rules}
KIND_HELP = "Select all, a group, or individual rules. " + ". ".join(
    f"{group}: {', '.join(rules)}" for group, rules in GROUPS.items()
) + ". Use unowned_code alone to inspect executable segments outside the function list."


class CallbackStub(TypedDict):
    field: str
    implementation_ea: str
    stack_cleanup_bytes: int


class Finding(TypedDict):
    rule: str
    status: Annotated[str, "defect, review or remnant"]
    function: Annotated[
        str | None, "Containing function entry address, or null for standalone database findings"
    ]
    end_ea: NotRequired[Annotated[str, "Exclusive end of an unowned instruction range"]]
    global_ea: NotRequired[
        Annotated[str, "Start address of the unnamed global data object"]
    ]
    ea: Annotated[
        str,
        "Evidence location; falls back to the function entry for locationless ctree items",
    ]
    evidence: str
    subject: NotRequired[str]
    callback_stub: NotRequired[CallbackStub]
    review_id: NotRequired[str]
    review_state: NotRequired[str]
    review_note: NotRequired[str]
    related_addrs: NotRequired[list[str]]


class ScanError(TypedDict):
    addr: str | None
    error: str


class ScanPage(TypedDict):
    reviewed_omitted: NotRequired[int]
    code_spans_scanned: NotRequired[Annotated[int, "Executable segment spans inspected"]]
    next_code_start: NotRequired[Annotated[str | None, "Inclusive address for the next executable segment page"]]
    data_items_scanned: NotRequired[
        Annotated[int, "Defined item heads inspected on this global data page"]
    ]
    next_global_start: NotRequired[
        Annotated[
            str | None,
            "Inclusive address for the next global data page, or null at the end",
        ]
    ]
    functions_total: int
    functions_scanned: Annotated[int, "Inputs attempted on this page, including errors"]
    errors: list[ScanError]
    counts: Annotated[
        dict[str, int],
        "Findings per rule on this page before finding pagination",
    ]
    findings: list[Finding]
    findings_total: int
    next_finding_offset: int | None
    next_offset: int | None


def _select(kinds, include_remnants):
    if isinstance(kinds, str):
        kinds = [s.strip() for s in kinds.split(",")]
    selected = set()
    visible_remnants = set()
    for kind in kinds:
        if kind == "all":
            selected.update(RULES)
        elif kind in GROUPS:
            selected.update(GROUPS[kind])
            if kind in {"width", "remnants"}:
                visible_remnants.update(GROUPS[kind])
        elif kind in RULES:
            selected.add(kind)
            visible_remnants.add(kind)
        else:
            raise IDAError(f"Unknown kind {kind!r}. Use a rule ID, all, or a group: {', '.join(GROUPS)}.")
    if not selected:
        raise IDAError("Choose at least one kind.")
    return selected, selected if include_remnants else visible_remnants


def _bare(e):
    while e.op == hx.cot_cast:
        e = e.x
    return e


def _shift_x87_arguments(pending, st0, delta):
    """Move the surviving incoming values to their new TOP-relative register numbers."""
    floating = [(reg, arg) for reg, arg in pending.items() if st0 <= reg < st0 + 8]
    for reg, _ in floating:
        del pending[reg]
    for reg, arg in floating:
        if st0 <= reg + delta < st0 + 8:
            pending[reg + delta] = arg


def _data_segment(seg):
    return (
        seg
        and seg.type in (ida_segment.SEG_DATA, ida_segment.SEG_BSS)
        and ida_segment.get_segm_class(seg).upper() != "STACK"
    )


def _unnamed_global(ea):
    """Resolve interior references to the owning IDB item before checking its name."""
    head = ida_bytes.get_item_head(ea)
    flags = ida_bytes.get_flags(head)
    if ida_bytes.is_align(flags) or ida_bytes.is_code(flags) or ida_bytes.is_strlit(flags):
        return None
    if not ida_bytes.is_data(flags) and not _data_segment(ida_segment.getseg(ea)):
        return None
    name = ida_name.get_ea_name(head) or ""
    if name and not (AUTO_DATA.fullmatch(name) or ida_bytes.has_dummy_name(flags)):
        return None
    if ida_bytes.is_data(flags):
        aggregate = enclosing_named_aggregate(head)
        if aggregate and not AUTO_DATA.fullmatch(ida_name.get_ea_name(aggregate[0])):
            return None
    return head, name


def _global_row(head, name, reference=None, function=None):
    addr = hex(head)
    return Finding(
        rule="global_name",
        status="defect",
        global_ea=addr,
        function=hex(function) if function is not None else None,
        ea=hex(reference) if reference is not None else addr,
        subject=name or addr,
        evidence=f"Global data at {addr} "
        + (f"has a generated name ({name})" if name else "has no name"),
    )


def _data_heads(start):
    seg = ida_segment.getseg(start) or ida_segment.get_next_seg(start)
    while seg:
        if _data_segment(seg):
            yield from idautils.Heads(max(start, seg.start_ea), seg.end_ea)
        seg = ida_segment.get_next_seg(seg.start_ea)


def _global_rows_from_data_item(ea):
    obj = _unnamed_global(ea)
    if obj:
        yield _global_row(*obj)
    for target in idautils.DataRefsFrom(ea):
        if not ida_bytes.is_unknown(ida_bytes.get_flags(target)):
            continue
        obj = _unnamed_global(target)
        if not obj or enclosing_named_aggregate(target):
            continue
        # Attribute the target to one scanned data item, even across pages.
        first = next((src for src in idautils.DataRefsTo(target)
                      if ida_bytes.is_data(ida_bytes.get_flags(src))
                      and _data_segment(ida_segment.getseg(src))), None)
        if ea == first:
            row = _global_row(*obj)
            row["related_addrs"] = [hex(ea)]
            row["evidence"] += f"; undefined target referenced by data item at {ea:#x}"
            yield row


def _scan_globals(start, count, finding_offset, limit, reviews):
    heads = iter(_data_heads(start))
    rows = []
    checked = 0
    for ea in islice(heads, count):
        checked += 1
        if ida_bytes.is_data(ida_bytes.get_flags(ea)):
            for row in _global_rows_from_data_item(ea):
                if reviews.visible(row):
                    rows.append(row)
    following = next(heads, None)
    end = finding_offset + limit
    return ScanPage(
        functions_total=0,
        functions_scanned=0,
        errors=[],
        counts={"global_name": len(rows)} if rows else {},
        findings=rows[finding_offset:end],
        findings_total=len(rows),
        next_offset=None,
        next_finding_offset=end if end < len(rows) else None,
        reviewed_omitted=reviews.omitted,
        data_items_scanned=checked,
        next_global_start=hex(following) if following is not None else None,
    )


def _unowned_code_row(ea, seg_end):
    end = ea
    instructions = 0
    while (end < seg_end and instructions < 256 and ida_bytes.is_code(ida_bytes.get_flags(end))
           and not ida_funcs.get_fchunk(end)):
        end = ida_bytes.get_item_end(end)
        instructions += 1
    if not instructions:
        return None
    return Finding(
        rule="unowned_code", status="review", function=None, ea=hex(ea), end_ea=hex(end),
        subject=ida_name.get_ea_name(ea) or hex(ea),
        evidence=f"{instructions} decoded instruction(s) at [{ea:#x}, {end:#x}) outside all function chunks",
    )


def _code_spans(start):
    seg = ida_segment.getseg(start) or ida_segment.get_next_seg(start)
    while seg:
        if seg.perm & ida_segment.SEGPERM_EXEC or (not seg.perm and seg.type == ida_segment.SEG_CODE):
            ea = max(start, seg.start_ea)
            while ea < seg.end_ea:
                chunk = ida_funcs.get_fchunk(ea)
                row = None
                if chunk:
                    end = chunk.end_ea
                elif ida_bytes.is_code(ida_bytes.get_flags(ea)):
                    row = _unowned_code_row(ea, seg.end_ea)
                    end = int(row["end_ea"], 16)
                else:
                    end = ida_bytes.next_head(ea, seg.end_ea)
                yield ea, row
                ea = end
        seg = ida_segment.get_next_seg(seg.start_ea)


def _scan_unowned_code(start, count, finding_offset, limit, reviews):
    spans = _code_spans(start)
    page = list(islice(spans, count))
    rows = [row for _, row in page if row and reviews.visible(row)]
    following = next(spans, None)
    end = finding_offset + limit
    return ScanPage(
        functions_total=0, functions_scanned=0, errors=[], code_spans_scanned=len(page),
        counts={"unowned_code": len(rows)} if rows else {}, findings_total=len(rows),
        findings=rows[finding_offset:end], reviewed_omitted=reviews.omitted,
        next_finding_offset=end if end < len(rows) else None, next_offset=None,
        next_code_start=hex(following[0]) if following else None,
    )


def _root(e):
    if e.op == hx.cot_var:
        return ("local", e.v.idx)
    if e.op == hx.cot_obj:
        return ("global", e.obj_ea)
    return None


def _scale(t):
    if t.is_ptr_or_array():
        size = t.get_ptrarr_object().get_size()
        if 0 < size < 0x10000000:
            return size
    return 1


def _named_enum_literal(e):
    e = _bare(e)
    if e.op != hx.cot_num or not (e.n.nf.is_enum() or e.type.is_enum()):
        return False
    label = ida_lines.tag_remove(e.n._print(e.type))
    return all(part.isidentifier() for part in label.split("::"))


def _number(e):
    e = _bare(e)
    if e.op != hx.cot_num:
        return None
    n = e.numval()
    bits = min(64, max(1, e.type.get_size()) * 8)
    if e.type.is_signed() and n & (1 << (bits - 1)):
        return (n & ((1 << bits) - 1)) - (1 << bits)
    return n


def _address(e):
    """Return the root, byte offset and whether the expression takes the root's address."""
    e = _bare(e)
    if e.op == hx.cot_ref:
        root = _root(_bare(e.x))
        return (root, 0, True) if root else _address(e.x)
    if e.op in (hx.cot_add, hx.cot_sub, hx.cot_idx):
        base, index = e.x, e.y
        n = _number(index)
        if n is None and e.op == hx.cot_add:
            base, n = index, _number(base)
        if n is None:
            return None  # varying index or multiple roots
        part = _address(base)
        if part:
            root, off, by_ref = part
            delta = n * _scale(base.type)
            return root, (off - delta if e.op == hx.cot_sub else off + delta), by_ref
        return None
    root = _root(e)
    return (root, 0, False) if root else None


def _global_destination(expr):
    expr = _bare(expr)
    if expr.op in (hx.cot_add, hx.cot_sub):
        offset = _number(expr.y)
        if offset is None:
            return None
        base = _global_destination(expr.x)
        if base:
            delta = offset * _scale(expr.x.type)
            return base[0], base[1] + (delta if expr.op == hx.cot_add else -delta)
    if expr.op == hx.cot_ref:
        obj = expr.x
        if obj.op == hx.cot_obj:
            return obj.obj_ea, 0
    if expr.op == hx.cot_obj and expr.type.is_array():
        return expr.obj_ea, 0
    return None


def _zero_byte_store_source(func, ea, var):
    """Prove a stored AL is zero on the fallthrough of TEST AL, AL / JNZ."""
    if (ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly()
            or var.width != 1 or hx.get_mreg_name(var.get_reg1(), 1) != "al"):
        return None
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea) or insn.get_canon_mnem() != "mov":
        return None
    dst, src = insn.ops[0], insn.ops[1]
    if (dst.type not in (ida_ua.o_displ, ida_ua.o_phrase, ida_ua.o_mem)
            or src.type != ida_ua.o_reg or ida_ua.get_dtype_size(src.dtype) != 1
            or ida_idp.get_reg_name(src.reg, 1) != "al"):
        return None
    al = src.reg
    after_jnz = False
    for _ in range(12):
        prev = ida_bytes.prev_head(ea, func.start_ea)
        if (prev == BAD or not ida_funcs.func_contains(func, prev)
                or list(idautils.CodeRefsTo(ea, True)) != [prev]
                or ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD)
                or not ida_ua.decode_insn(insn, prev) or prev + insn.size != ea):
            return None
        mnemonic = insn.get_canon_mnem()
        left, right = insn.ops[0], insn.ops[1]
        if after_jnz:
            if (mnemonic == "test" and left.type == right.type == ida_ua.o_reg
                    and left.reg == right.reg == al and ida_ua.get_dtype_size(left.dtype) == 1):
                return prev
            return None
        if mnemonic == "jnz":
            if left.type != ida_ua.o_near or left.addr >= prev:
                return None
            after_jnz = True
        elif mnemonic in ("add", "sub"):
            if (left.type != ida_ua.o_reg or ida_ua.get_dtype_size(left.dtype) != 4
                    or ida_idp.get_reg_name(left.reg, 4) == "eax"):
                return None
        elif mnemonic not in ("cmp", "jl", "jnb"):
            return None
        ea = prev
    return None


def _popped_x87_control_word(func, cf, warning, locals_):
    """Match FNSTCW [ESP], POP reg32, and a read confined to the stored word."""
    if (ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly()
            or warning.ea == BAD):
        return None
    read = ida_ua.insn_t()
    if not ida_ua.decode_insn(read, warning.ea) or read.get_canon_mnem() not in ("and", "test", "cmp"):
        return None
    dst = read.ops[0]
    width = ida_ua.get_dtype_size(dst.dtype)
    if dst.type != ida_ua.o_reg or width not in (1, 2) or read.ops[1].type != ida_ua.o_imm:
        return None

    # Both the POP and its consumer must be reached through these instructions.
    chain = []
    ea = read.ea
    for _ in range(2):
        prev = ida_bytes.prev_head(ea, func.start_ea)
        insn = ida_ua.insn_t()
        if (prev == BAD or not ida_funcs.func_contains(func, prev)
                or not ida_ua.decode_insn(insn, prev) or prev + insn.size != ea
                or list(idautils.CodeRefsTo(ea, True)) != [prev]
                or ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD)):
            return None
        chain.append(insn)
        ea = prev
    pop, store = chain
    reg = pop.ops[0]
    if (pop.get_canon_mnem() != "pop" or reg.type != ida_ua.o_reg or reg.dtype != ida_ua.dt_dword
            or ida_idp.get_reg_name(reg.reg, width) != ida_idp.get_reg_name(dst.reg, width)):
        return None
    mem = store.ops[0]
    if (store.get_canon_mnem() not in ("fnstcw", "fstcw") or store.segpref or mem.dtype != ida_ua.dt_word
            or mem.type != ida_ua.o_phrase or mem.specflag1 != 1 or mem.specflag2 != 0x24
            or not ida_bytes.is_stkvar(ida_bytes.get_flags(store.ea), 0)):
        return None
    matches = [v for v in locals_ if warning.text == f"variable '{v.name}' is possibly undefined"]
    if len(matches) != 1:
        return None
    var = matches[0]
    if (not var.is_stk_var() or var.width not in (1, 2)
            or var.get_stkoff() - cf.get_stkoff_delta() != ida_frame.calc_frame_offset(func, 0, store, mem)):
        return None
    return var.name, store.ea


def _local_call_returns(ret_ea):
    """Match IDA's RET-to-continuation edges to direct internal calls."""
    edges = set()
    for continuation in idautils.CodeRefsFrom(ret_ea, False):
        call_ea = ida_bytes.prev_head(continuation, 0)
        insn = ida_ua.insn_t()
        if (call_ea != BAD and ida_ua.decode_insn(insn, call_ea)
                and call_ea + insn.size == continuation and ida_idp.is_call_insn(insn)
                and insn.ops[0].type == ida_ua.o_near):
            edges.add((continuation, insn.ops[0].addr))
    return edges


def _isolated_epilogue_after_noreturn(block, func):
    """Recognize retained bytes immediately after an IDA-confirmed terminal call."""
    start = block.start_ea
    if start == func.start_ea or any(block.preds()):
        return False
    call_ea = ida_bytes.prev_head(start, 0)
    insn = ida_ua.insn_t()
    if (call_ea == BAD or not ida_funcs.func_contains(func, call_ea)
            or not ida_ua.decode_insn(insn, call_ea) or call_ea + insn.size != start
            or not ida_idp.is_call_insn(insn) or insn.ops[0].type != ida_ua.o_near):
        return False
    target = ida_funcs.get_func(insn.ops[0].addr)
    if target is None or target.start_ea != insn.ops[0].addr or ida_funcs.func_does_return(target.start_ea):
        return False
    for ea in idautils.Heads(start, block.end_ea):
        if (ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_ANY)
                or ida_bytes.has_user_name(ida_bytes.get_flags(ea))
                or any(not start <= ref.frm < block.end_ea for ref in idautils.XrefsTo(ea, 0))):
            return False
    return True


def _exception_funclet_exit(block, entry, local_calls, unwind_actions):
    """Exempt exits reachable only from confirmed filters or C++ unwind actions."""
    pending = [block]
    seen = set()
    found_funclet = False
    while pending:
        current = pending.pop()
        ea = current.start_ea
        if ea in seen:
            continue
        seen.add(ea)
        if ea == entry or ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD):
            return False
        # A normal-path CALL into this cleanup returns to the instruction after
        # the CALL. An ordinary branch into the very same block is still relevant.
        preds = [p for p in current.preds() if (p.end_ea, ea) not in local_calls]
        if not preds:
            if ea not in unwind_actions and not ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHFILT):
                return False
            found_funclet = True
        pending.extend(preds)
    return found_funclet


def _target_type(t):
    return t.get_ptrarr_object() if t.is_ptr_or_array() else t


def _function_details(tif):
    func = tif.get_pointed_object() if tif.is_funcptr() else tif
    details = ida_typeinf.func_type_data_t()
    if func.is_func() and func.get_func_details(details, ida_typeinf.GTD_NO_ARGLOCS):
        return details
    return None


def _callback_signature(tif):
    """Compare by-value parameters without their top-level cv-qualifiers."""
    original = _target_type(tif)
    normalized = ida_typeinf.tinfo_t(original)
    normalized.detach()
    for i in range(normalized.get_nargs()):
        arg = normalized.get_nth_arg(i)
        if arg.is_const() or arg.is_volatile():
            arg.detach()
            if (not arg.clr_const_volatile()
                    or normalized.set_funcarg_type(i, arg) != ida_typeinf.TERR_OK):
                return original
    return normalized


def _zero_return_cleanup(ea):
    if ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly():
        return None
    func = ida_funcs.get_func(ea)
    if func is None or func.start_ea != ea or func.end_ea - ea not in (3, 5):
        return None
    if list(idautils.Chunks(ea)) != [(ea, func.end_ea)]:
        return None
    data = ida_bytes.get_bytes(ea, func.end_ea - ea)
    if not data or data[:2] not in (b"\x31\xc0", b"\x33\xc0"):
        return None
    if data[2:] == b"\xc3":
        return 0
    if len(data) == 5 and data[2] == 0xc2:
        return int.from_bytes(data[3:], "little")
    return None


def _call_operand_type(ea):
    operand = ida_typeinf.tinfo_t()
    if ea != BAD and ida_nalt.get_op_tinfo(operand, ea, 0) and (operand.is_funcptr() or operand.is_func()):
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) and (ida_idp.is_call_insn(insn) or ida_idp.is_indirect_jump_insn(insn)):
            return operand
    return None


def _declared_type(ea):
    tif = ida_typeinf.tinfo_t()
    # IDA also caches guesses in the IDB. USERTI covers both user and library declarations.
    if ida_nalt.is_userti(ea):
        ida_nalt.get_tinfo(tif, ea)
    return tif


def _library_buffer_view(func, cf, idx, local_type, cast_type):
    """Recognize SIMD views of byte buffers in type-library-identified CRT routines."""
    if not func.flags & ida_funcs.FUNC_LIB or not local_type.is_ptr():
        return False
    target = local_type.get_pointed_object()
    if not target.is_void() or target.is_volatile():
        return False
    qualifier = "const " if target.is_const() else ""
    if cast_type not in {f"{qualifier}__m{bits}i *" for bits in (128, 256, 512)}:
        return False
    name = ida_funcs.get_func_name(func.start_ea)
    symbol = re.fullmatch(r"(_?(?:memcpy|memmove|memset))(?:_\d+)?", name)
    if not symbol:
        return False
    entry = _declared_type(func.start_ea)
    if not entry.is_func():
        return False
    if name != symbol[1]:
        primary_ea = ida_name.get_name_ea(BAD, symbol[1])
        primary = ida_funcs.get_func(primary_ea) if primary_ea != BAD else None
        if not (primary and primary.start_ea == primary_ea and primary.flags & ida_funcs.FUNC_LIB
                and entry.equals_to(_declared_type(primary_ea))):
            return False
    param = next((i for i, lvar in enumerate(cf.argidx) if lvar == idx), -1)
    if param < 0 or param >= entry.get_nargs() or not entry.get_nth_arg(param).equals_to(local_type):
        return False
    til = ida_typeinf.get_idati()
    for i in range(til.nbases):
        record = ida_typeinf.get_named_type(til.base(i), symbol[1], ida_typeinf.NTF_SYMM)
        standard = ida_typeinf.tinfo_t()
        if record and standard.deserialize(til, record[1], record[2]) and standard.equals_to(entry):
            return True
    return False


def _addressed_object(expr):
    if expr.op == hx.cot_ref and expr.x.op == hx.cot_obj:
        return expr.x.obj_ea
    if expr.op == hx.cot_obj and _declared_type(expr.obj_ea).is_array():
        return expr.obj_ea
    return BAD


def _array_end_reference(cast, parent, func, cf):
    """Correlate a range endpoint in the ctree with a user-selected array offset."""
    endpoint = _addressed_object(cast.x)
    if endpoint == BAD or parent is None:
        return None
    comparison = hx.is_relational(parent.op)
    if parent.op != hx.cot_call and not comparison:
        return None
    if comparison:
        peer = parent.y if parent.x.index == cast.index else parent.x
        if not peer.type.is_ptr() or not peer.type.equals_to(cast.type):
            return None

    ea = cast.x.ea if cast.x.ea != BAD else cast.ea
    insn = ida_ua.insn_t()
    if ea == BAD and comparison:
        ea = parent.ea
        if ida_ida.inf_get_procname() != "metapc" or ea == BAD or not ida_ua.decode_insn(insn, ea):
            return None
        # Hex-Rays can anchor the comparison on the conditional jump.
        if insn.get_canon_mnem() in {
            "jz", "jnz", "je", "jne", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle",
        }:
            pred = ida_bytes.prev_head(ea, 0)
            if (pred == BAD or not ida_funcs.func_contains(func, pred)
                    or set(idautils.CodeRefsTo(ea, True)) != {pred}
                    or not ida_ua.decode_insn(insn, pred) or pred + insn.size != ea
                    or insn.get_canon_mnem() != "cmp"):
                return None
            ea = pred
        elif insn.get_canon_mnem() != "cmp":
            return None
    if ea == BAD or not ida_ua.decode_insn(insn, ea):
        return None
    for op in insn.ops:
        if op.type == ida_ua.o_void:
            break
        if op.type != ida_ua.o_imm or op.value != endpoint:
            continue
        ref = ida_nalt.refinfo_t()
        if (not ida_nalt.get_refinfo(ref, ea, op.n) or ref.target == BAD or ref.base != 0
                or ref.tdelta <= 0 or ref.target + ref.tdelta != endpoint):
            continue
        array = _declared_type(ref.target)
        if not array.is_array() or array.get_size() != ref.tdelta:
            continue
        if array.get_array_element().get_final_type_name() != _target_type(cast.type).get_final_type_name():
            continue
        if parent.op == hx.cot_call and not any(
            _addressed_object(arg) == ref.target for arg in parent.a if arg.index != cast.index
        ):
            continue
        name = ida_name.get_ea_name(ref.target) or hex(ref.target)
        evidence = (f"Operand {op.n} references the exclusive end &{name}[{array.get_array_nelems()}] "
                    f"({hex(ref.target)} + {hex(ref.tdelta)}); Hex-Rays displays {_text(cast, cf)}")
        return ea, evidence
    return None


def _accessed_bitfield(e):
    """Match the exact declared bit range of a masked access to a typed record."""
    bits = e.type.get_size() * 8
    if not 0 < bits <= 64:
        return None
    if e.op in (hx.cot_band, hx.cot_asgxor):
        masked = e.y if e.op == hx.cot_asgxor else e
        if masked.op != hx.cot_band:
            return None
        load, mask = masked.x, _number(masked.y)
        if mask is None:
            load, mask = masked.y, _number(masked.x)
        if mask is None:
            return None
        mask &= (1 << bits) - 1
        first = 0
        if e.op == hx.cot_asgxor and mask:
            # Only bits set in this mask can change in word ^= (replacement & mask).
            first = (mask & -mask).bit_length() - 1
            mask >>= first
            load = e.x
        elif load.op == hx.cot_ushr:
            first, load = _number(load.y), load.x
        if not mask or mask & (mask + 1):
            return None
        width = mask.bit_length()
    else:
        # A same-width signed cast followed by an arithmetic shift sign-extends the slice.
        left = e.x
        if left.op == hx.cot_cast and left.type.is_integral():
            left = left.x
        if left.op != hx.cot_shl or left.type.get_size() * 8 != bits:
            return None
        right_shift, left_shift = _number(e.y), _number(left.y)
        if (
            right_shift is None
            or left_shift is None
            or not 0 <= left_shift <= right_shift < bits
        ):
            return None
        first, width, load = right_shift - left_shift, bits - right_shift, left.x
    if first is None or first < 0 or first + width > bits:
        return None
    if load.op != hx.cot_ptr or load.type.get_size() * 8 != bits:
        return None
    pointer = load.x
    while (
        pointer.op == hx.cot_cast and pointer.x.type.is_ptr() and pointer.type.is_ptr()
    ):
        pointer = pointer.x
    owner = _target_type(pointer.type)
    if not owner.is_struct():
        return None
    offset = bits - first - width if ida_ida.inf_is_be() else first
    _, field = owner.get_udm_by_offset(offset)
    if (
        field
        and field.type.is_bitfield()
        and field.offset == offset
        and field.size == width
    ):
        return owner, field
    return None


def _scaled_base(e):
    """Find a scalar base plus a scaled variable index, allowing nested constant offsets."""
    e = _bare(e)
    if e.op not in (hx.cot_add, hx.cot_sub):
        return None
    if _number(e.y) is not None:
        return _scaled_base(e.x)
    if e.op == hx.cot_add:
        for base, index in ((e.x, e.y), (e.y, e.x)):
            base, index = _bare(base), _bare(index)
            if not _root(base) or base.type.is_ptr_or_array():
                continue
            if index.op == hx.cot_mul:
                for factor in (index.x, index.y):
                    stride = _number(factor)
                    if stride and 1 < stride <= 65536:
                        return base, stride
            if index.op == hx.cot_shl:
                shift = _number(index.y)
                if shift and 0 < shift <= 16:
                    return base, 1 << shift
    return None


def _generic(t):
    base = _target_type(t)
    return base.is_void() or base.is_integral() or base.empty()


def _record_prefix(tif):
    """Names of the record and recursively embedded objects at offset zero."""
    seen = set()
    pending = [tif]
    while pending:
        record = pending.pop()
        if record.is_array() and record.get_size() > 0:
            pending.append(record.get_array_element())
            continue
        if not record.is_udt():
            continue
        name = record.get_final_type_name()
        if name in seen:
            continue
        if name:
            seen.add(name)
        members = ida_typeinf.udt_type_data_t()
        if record.get_udt_details(members):
            # Member type wrappers borrow storage from the UDT details vector.
            pending.extend(ida_typeinf.tinfo_t(m.type) for m in members if m.offset == 0)
    return seen


# Number of arguments in the UCRT heap implementation entry points.
_UCRT_HEAP_ARITY = {
    "malloc_base": 1,
    "calloc_base": 2,
    "realloc_base": 2,
    "recalloc_base": 3,
    "aligned_malloc_base": 2,
    "aligned_offset_malloc_base": 3,
    "aligned_realloc_base": 3,
    "aligned_recalloc_base": 4,
    "aligned_offset_realloc_base": 4,
    "aligned_offset_recalloc_base": 5,
}


def _ucrt_heap_call(name, call):
    arity = _UCRT_HEAP_ARITY.get(name)
    if arity is None or len(call.a) != arity:
        return False
    if ida_ida.inf_get_filetype() not in (ida_ida.f_PE, ida_ida.f_COFF):
        return False
    details = _function_details(call.x.type)
    if details is None or len(details) != arity or details.is_vararg_cc():
        return False
    if (ida_ida.inf_is_32bit_exactly() and ida_ida.inf_get_procname() == "metapc"
            and details.get_explicit_cc() != ida_typeinf.CM_CC_CDECL):
        return False
    result = details.rettype
    if not result.is_ptr() or not result.get_pointed_object().is_void():
        return False
    for i, arg in enumerate(details):
        ty = arg.type
        if i == 0 and ("realloc" in name or "recalloc" in name):
            if not ty.is_ptr() or not ty.get_pointed_object().is_void():
                return False
        elif not (ty.is_integral() and ty.is_unsigned() and ty.get_size() == result.get_size()):
            return False
    return True


def _allocator(call):
    target = _bare(call.x)
    if target.op != hx.cot_obj:
        return False
    name = ida_funcs.get_func_name(target.obj_ea) or ida_name.get_ea_name(target.obj_ea)
    if name.startswith(("??2@", "??_U@", "_Znwm", "_Znwj", "_Znam", "_Znaj")):
        return True
    name = name.lstrip("_")
    return name in {
        "malloc",
        "calloc",
        "realloc",
        "aligned_malloc",
        "operator new",
        "operator new[]",
    } or _ucrt_heap_call(name, call)


def _text(expr, cf):
    return ida_lines.tag_remove(expr.print1(cf))[:200]


def _children(e):
    for used, child in ((hx.op_uses_x, "x"), (hx.op_uses_y, "y"), (hx.op_uses_z, "z")):
        if used(e.op):
            yield getattr(e, child)
    if e.op == hx.cot_call:
        yield from e.a


def _table_slots(ea, opd=None):
    """Require consecutive entries resolving to actual function starts in one segment."""
    seg = ida_segment.getseg(ea)
    if not seg:
        return []
    size = 8 if seg.bitness == 2 else 4 if seg.bitness == 1 else 2
    read = {2: ida_bytes.get_word, 4: ida_bytes.get_dword, 8: ida_bytes.get_qword}[size]
    slots = []
    for pos in range(ea, min(seg.end_ea, ea + size * 32) - size + 1, size):
        if pos != ea and ida_bytes.has_user_name(ida_bytes.get_flags(pos)):
            break
        target = read(pos)
        if opd:
            descriptor = opd.resolve(target)
            if not descriptor:
                break
            target = descriptor[0]
        fn = ida_funcs.get_func(target)
        if not fn or fn.start_ea != target:
            break
        slots.append((pos, target, ida_funcs.get_func_name(target)))
    return slots


def _named_by_table_index(ea, index):
    """A numbered handler may have a real, recoverable slot number in the IDB."""
    for ref in idautils.DataRefsTo(ea):
        seg = ida_segment.getseg(ref)
        if not seg or ida_bytes.is_code(ida_bytes.get_flags(ref)):
            continue
        size = 2 << seg.bitness
        head = ida_bytes.get_item_head(ref)
        if ref - head == size * index and ida_bytes.get_item_size(head) >= size * (
            index + 1
        ):
            return True
    return False


def _preserves_null_local(stmt):
    if stmt.label_num >= 0:
        return False  # A jump could enter after the test.
    if stmt.op == hx.cit_empty:
        return True
    if stmt.op != hx.cit_expr:
        return False
    expr = stmt.cexpr
    return (
        expr.op == hx.cot_call
        and expr.x.op == hx.cot_helper
        and expr.x.helper == "__debugbreak"
        and not len(expr.a)
    )


def _guarded_null_return_casts(block):
    """Yield direct casts of the local proved null by an adjacent pointer test."""
    statements = list(block.cblock)
    for pos, guard in enumerate(statements):
        if guard.op != hx.cit_if:
            continue
        cond = guard.cif.expr
        negated = cond.op == hx.cot_lnot
        var = cond.x if negated else cond
        if var.op != hx.cot_var or not var.type.is_ptr() or var.type.is_volatile():
            continue

        zero = guard.cif.ithen if negated else guard.cif.ielse
        other = guard.cif.ielse if negated else guard.cif.ithen
        if zero is not None and zero.label_num >= 0:
            continue
        path = []
        if zero is not None:
            path = list(zero.cblock) if zero.op == hx.cit_block else [zero]
        if path and path[-1].op == hx.cit_return:
            result = path.pop()
        else:
            # A return after the if is guarded only if the other arm cannot fall through.
            if other is None or pos + 1 == len(statements):
                continue
            end = other.cblock.back() if other.op == hx.cit_block and len(other.cblock) else other
            if end.op != hx.cit_return:
                continue
            result = statements[pos + 1]

        if result.op != hx.cit_return or result.label_num >= 0:
            continue
        cast = result.creturn.expr
        if cast.op != hx.cot_cast or cast.x.op != hx.cot_var or cast.x.v.idx != var.v.idx:
            continue
        if all(_preserves_null_local(stmt) for stmt in path):
            yield cast.index


class Inspection:
    def __init__(self, func, selected, visible_remnants):
        self.func = func
        self.ea = func.start_ea
        self.selected = selected
        self.visible_remnants = visible_remnants
        self.rows = {}
        self.access = defaultdict(list)
        self.prefix_arguments = {}
        self.writes = set()
        self.asm_eas = set()
        self.reads = defaultdict(list)
        self.tables = {}
        self.sources = {}
        self.uses = defaultdict(list)
        self.comparisons = defaultdict(set)
        self.conditions = []
        self.definitions = {}
        self.mutable = set()
        self.parents = {}
        self.jump_warnings = set()
        self.undefined_warnings = {}
        self.callback_subjects = set()
        self.null_return_casts = set()
        self.opd = None
        if ida_ida.inf_get_procname().lower() == "ppc" and ida_ida.inf_is_be():
            from .cpp_ppc64 import powerpc_descriptors

            self.opd = powerpc_descriptors()

    def add(self, rule, ea, evidence, *, status="review", subject=""):
        if rule not in self.selected or (
            status == "remnant" and rule not in self.visible_remnants
        ):
            return
        ea = self.ea if ea == BAD else ea
        key = (rule, ea, subject or evidence)
        self.rows[key] = dict(
            rule=rule,
            status=status,
            function=hex(self.ea),
            ea=hex(ea),
            evidence=evidence,
        )
        if subject:
            self.rows[key]["subject"] = subject
        return self.rows[key]

    def anchor(self, e):
        while e.ea == BAD and e.index in self.parents:
            e = self.parents[e.index]
        return e.ea

    def global_reference(self, e, address):
        if "global_name" not in self.selected:
            return
        obj = _unnamed_global(address)
        if obj:
            ref = self.anchor(e)
            self.rows.setdefault(
                ("global_name", obj[0]),
                _global_row(*obj, self.ea if ref == BAD else ref, self.ea),
            )

    def describe_root(self, root):
        if root[0] == "local":
            v = self.locals[root[1]]
            return v.name, v.type()
        name = ida_name.get_ea_name(root[1])
        tif = ida_typeinf.tinfo_t()
        ida_nalt.get_tinfo(tif, root[1])
        return name or hex(root[1]), tif

    def problem_list(self):
        for start, end in idautils.Chunks(self.ea):
            for kind in range(ida_problems.PR_END):
                pos = ida_problems.get_problem(kind, start)
                while pos != BAD and pos < end:
                    label = ida_problems.get_problem_name(kind)
                    detail = ida_problems.get_problem_desc(kind, pos)
                    evidence = f"{label}: {detail}" if detail and detail != label else label
                    self.add("ida_problem", pos, evidence)
                    pos = ida_problems.get_problem(kind, pos + 1)

    def inspect(self, cfunc=None):
        if self.selected & {"function_prototype", "callback_prototype"}:
            entry_type = _declared_type(self.ea)
            self.prototype = (
                _function_details(entry_type) if entry_type.is_func() else None
            )
            if not entry_type.is_func():
                self.add(
                    "function_prototype",
                    self.ea,
                    "No applied function prototype at the function entry",
                )
        if "ida_problem" in self.selected:
            self.problem_list()
        if "seh_target_data" in self.selected:
            self.check_seh_target_data()
        if self.selected <= {"function_prototype", "ida_problem", "seh_target_data"}:
            return None
        name = ida_funcs.get_func_name(self.ea)
        if AUTO_FN.fullmatch(name):
            self.add(
                "function_name",
                self.ea,
                f"Generated function name {name}",
                status="defect",
            )
        elif "function_name" in self.selected:
            role = NUMBERED_ROLE.fullmatch(name)
            if role and not _named_by_table_index(self.ea, int(role[1])):
                self.add(
                    "function_name",
                    self.ea,
                    f"Numbered role {name} has no corroborating slot in a defined pointer array; verify the number or identify its behavior",
                )
        failure = hx.hexrays_failure_t()
        try:
            self.cf = cfunc if cfunc is not None else hx.decompile(
                self.ea,
                failure,
                hx.DECOMP_NO_WAIT | hx.DECOMP_NO_CACHE | hx.DECOMP_GXREFS_NOUPD,
            )
        except hx.DecompilationFailure as exc:
            self.add("decompile_failed", self.ea, str(exc), status="defect")
            return str(exc)
        if not self.cf:
            reason = failure.desc() or "No cfunc returned"
            self.add("decompile_failed", failure.errea, reason, status="defect")
            return reason
        self.cf.get_pseudocode()  # materializes item indexes and late warnings
        self.locals = self.cf.get_lvars()
        if "callback_prototype" in self.selected:
            self.argument_types = {
                idx: ida_typeinf.tinfo_t(arg.type)
                for idx, arg in zip(self.cf.argidx, self.prototype or ())
            }
        for w in self.cf.get_warnings():
            if w.id == hx.WARN_JUMPOUT:
                rule = "jumpout"
                if w.text:
                    self.jump_warnings.update(
                        int(n, 16)
                        for n in re.findall(r"\b(?:0x)?([0-9A-Fa-f]{4,})\b", w.text)
                    )
            elif w.id in (
                hx.WARN_BAD_PURGED,
                hx.WARN_ILL_PURGED,
                hx.WARN_ILL_FUNCTYPE,
                hx.WARN_ODD_ABI,
                hx.WARN_BAD_CALL_SP,
            ):
                rule = "call_signature"
            elif w.id in (hx.WARN_UNINITED_REG, hx.WARN_UNDEF_LVAR):
                rule = "uninitialized_local"
                if rule in self.selected and w.id == hx.WARN_UNDEF_LVAR:
                    source = _popped_x87_control_word(self.func, self.cf, w, self.locals)
                    if source:
                        name, store_ea = source
                        self.add(rule, w.ea, f"{w.text} (x87 control word stored at {hex(store_ea)} "
                                 "and read through the low part of the popped register)",
                                 status="remnant", subject=name)
                        continue
            else:
                rule = "warning"
            row = self.add(rule, w.ea, w.text or f"Hex-Rays warning {w.id}")
            if row and rule == "uninitialized_local" and w.ea != BAD:
                self.undefined_warnings[w.ea, w.text] = row
        if self.selected & {
            "call_signature",
            "register_argument",
            "return_width",
            "additional_result",
            "noreturn",
        }:
            self.check_abi()
        if self.selected <= {
            "decompile_failed",
            "ida_problem",
            "warning",
        }:
            return None

        exprs = []
        for item in self.cf.treeitems:
            if item.is_expr():
                e = item.cexpr
                exprs.append(e)
                for child in _children(e):
                    self.parents[child.index] = e
            elif item.op == hx.cit_block and "type_conflict" in self.selected:
                self.null_return_casts.update(_guarded_null_return_casts(item.cinsn))
            elif item.op == hx.cit_asm:
                self.asm_eas.update(item.cinsn.casm)
                self.add(
                    "inline_assembly",
                    item.ea,
                    "Inline assembly block in the final ctree",
                    status="remnant",
                )
            elif item.op == hx.cit_if and "untyped_constant" in self.selected:
                self.conditions.append(item.cinsn.cif.expr)
            elif item.op == hx.cit_switch and "untyped_constant" in self.selected:
                switch = item.cinsn.cswitch
                selector = _bare(switch.expr)
                values = sorted(
                    {int(value) for case in switch.cases for value in case.values}
                )
                if len(values) >= 3:
                    number = hx.cnumber_t()
                    number.nf = switch.mvnf.nf
                    labels = []
                    enum_labels = selector.type.is_enum() or number.nf.is_enum()
                    only_characters = number.nf.is_char()
                    for value in values:
                        number._value = value
                        label = ida_lines.tag_remove(number._print(switch.expr.type))
                        if enum_labels and all(part.strip().split("::")[-1].isidentifier() for part in label.split("|")):
                            continue
                        if only_characters and not READABLE_CHAR_LITERAL.fullmatch(label):
                            only_characters = False
                        if len(labels) < 12:
                            labels.append(label)
                        if len(labels) == 12 and not only_characters:
                            break
                    if not labels or only_characters:
                        continue
                    self.add(
                        "untyped_constant",
                        item.ea,
                        f"Integral switch on {_text(selector, self.cf)} has {len(values)} distinct case values: [{', '.join(labels)}]",
                    )
        if "missing_nan_call" in self.selected and ida_ida.inf_get_procname() == "metapc":
            self.check_nan_calls(exprs)
        if ("missing_x87_env_store" in self.selected and ida_ida.inf_is_32bit_exactly()
                and ida_ida.inf_get_procname() == "metapc"):
            self.check_x87_env_stores(exprs)
        if ("folded_x87_word" in self.selected and ida_ida.inf_is_32bit_exactly()
                and ida_ida.inf_get_procname() == "metapc"):
            self.check_folded_x87_words(exprs)
        if ("x87_rounding_cast" in self.selected and ida_ida.inf_is_32bit_exactly()
                and ida_ida.inf_get_procname() == "metapc"):
            self.check_x87_rounding_casts(exprs)
        if "callback_prototype" in self.selected:
            self.local_occurrences = Counter(e.v.idx for e in exprs if e.op == hx.cot_var)
        for e in exprs:
            self.expression(e)
        if self.conditions:
            self.inspect_discriminants()
        self.finish()
        return None

    def check_x87_rounding_casts(self, exprs):
        candidates = {}
        insn = ida_ua.insn_t()
        for expr in exprs:
            if (expr.op != hx.cot_cast or not expr.type.is_integral() or not expr.type.is_signed()
                    or not expr.x.type.is_floating()):
                continue
            site = expr.ea
            if site == BAD:
                # Hex-Rays can anchor only the floating operand of a locationless cast.
                src = expr.x.ea
                if src == BAD or not ida_funcs.func_contains(self.func, src) or not ida_ua.decode_insn(insn, src):
                    continue
                op = insn.get_canon_mnem()
                if op not in X87_PUSH and not op.startswith(("fadd", "fsub", "fmul", "fdiv")):
                    continue
                site = src + insn.size
                if list(idautils.CodeRefsTo(site, True)) != [src]:
                    continue
            if not ida_funcs.func_contains(self.func, site) or not ida_ua.decode_insn(insn, site):
                continue
            op = insn.get_canon_mnem()
            if op not in ("fist", "fistp"):
                continue
            # IDA 9.2 can report dt_double for an m32int FISTP. Use its encoding.
            raw = (ida_bytes.get_bytes(site, insn.size) or b"").lstrip(bytes.fromhex("26 2e 36 3e 64 65 66 67"))
            if len(raw) < 2:
                continue
            width = {(0xDF, 2): 2, (0xDF, 3): 2, (0xDB, 2): 4, (0xDB, 3): 4,
                     (0xDF, 7): 8}.get((raw[0], (raw[1] >> 3) & 7))
            if width == expr.type.get_size():
                candidates[site] = op
        if not candidates:
            return
        for ea in idautils.FuncItems(self.ea):
            if ida_ua.decode_insn(insn, ea):
                op = insn.get_canon_mnem()
                if op in ("fldcw", "fldenv", "frstor") or op.startswith(("fxrstor", "xrstor")):
                    return
        for site, op in candidates.items():
            self.add("x87_rounding_cast", site, f"{op.upper()} rounds according to the x87 control word. "
                     "Hex-Rays shows a floating-to-integer cast, which truncates in C. Verify the rounding mode.")

    def check_seh_target_data(self):
        if ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly():
            return
        seen = set()
        for ea in idautils.FuncItems(self.ea):
            for table in idautils.DataRefsFrom(ea):
                if table in seen or not ida_bytes.is_struct(ida_bytes.get_flags(table)):
                    continue
                seen.add(table)
                table_type = ida_typeinf.tinfo_t()
                if not ida_nalt.get_tinfo(table_type, table) or table_type.get_final_type_name() != "_EH4_SCOPETABLE":
                    continue
                # Four cookie offsets followed by 12-byte x86 EH4 scope records.
                size = ida_bytes.get_item_size(table)
                if size < 28 or (size - 16) % 12:
                    continue
                slots = [(record + off, role, ida_bytes.get_dword(record + off))
                         for record in range(table + 16, table + size, 12)
                         for off, role in ((4, "filter"), (8, "handler"))]
                targets = sorted({target for _, _, target in slots})
                for slot, role, target in slots:
                    seg = ida_segment.getseg(target)
                    if not seg or not (seg.perm & ida_segment.SEGPERM_EXEC):
                        continue
                    head = ida_bytes.get_item_head(target)
                    if not ida_bytes.is_data(ida_bytes.get_flags(head)):
                        continue
                    following = bisect_right(targets, target)
                    limit = min(seg.end_ea, target + 16)
                    if following < len(targets):
                        limit = min(limit, targets[following])
                    preview = []
                    pc = target
                    while pc < limit and len(preview) < 4:
                        insn = ida_ua.insn_t()
                        length = ida_ua.decode_insn(insn, pc)
                        if length <= 0 or pc + length > limit:
                            break
                        preview.append(f"{pc:#x} {insn.get_canon_mnem()}")
                        pc += length
                    detail = ", ".join(preview) or "no complete instruction"
                    self.add("seh_target_data", target, f"EH4 {role} pointer at {slot:#x} in table "
                             f"{table:#x} refers to data in an executable segment. Preview: {detail}.",
                             subject=f"{slot:#x}")

    def check_folded_x87_words(self, exprs):
        for call in exprs:
            if (call.op != hx.cot_call or call.x.op != hx.cot_obj or not len(call.a)
                    or _bare(call.a[0]).op != hx.cot_num or call.ea == BAD):
                continue
            tif = call.x.type
            if tif.is_ptr():
                tif = tif.get_pointed_object()
            details = ida_typeinf.func_type_data_t()
            if (not tif.get_func_details(details) or not len(details)
                    or not details[0].argloc.is_stkoff() or details[0].argloc.stkoff() != 0):
                continue
            insn = ida_ua.insn_t()
            if (not ida_ua.decode_insn(insn, call.ea) or not ida_idp.is_call_insn(insn)
                    or insn.ops[0].type != ida_ua.o_near or insn.ops[0].addr != call.x.obj_ea):
                continue
            store = self._pushed_x87_word(call.ea)
            if store is not None:
                self.add("folded_x87_word", store,
                         f"x87 word saved at {store:#x} is loaded as the first stack argument "
                         f"to the call at {call.ea:#x}, rendered as {_text(call.a[0], self.cf)}.")

    def _pushed_x87_word(self, call_ea):
        # Walk the bounded producer sequence backwards. Only a forward conditional
        # bypass of flag tests or a disjoint MXCSR store may intervene before MOVZX.
        insn = ida_ua.insn_t()
        pc = call_ea

        def previous():
            nonlocal pc
            prev = ida_bytes.prev_head(pc, self.func.start_ea)
            if (prev == BAD or not ida_funcs.func_contains(self.func, prev)
                    or not ida_ua.decode_insn(insn, prev) or prev + insn.size != pc):
                return ""
            pc = prev
            return insn.get_canon_mnem()

        if previous() != "push" or insn.ops[0].type != ida_ua.o_reg or insn.ops[0].dtype != ida_ua.dt_dword:
            return None
        reg = insn.ops[0].reg
        if ida_idp.get_reg_name(reg, 4) in ("esp", "ebp"):
            return None
        mnemonic = previous()
        if mnemonic == "push" and insn.ops[0].type == ida_ua.o_reg:
            mnemonic = previous()
        if (mnemonic != "movzx" or insn.ops[0].type != ida_ua.o_reg or insn.ops[0].reg != reg
                or insn.ops[0].dtype != ida_ua.dt_dword or insn.ops[1].dtype != ida_ua.dt_word
                or insn.segpref or not self._ebp_displacement(insn.ops[1])):
            return None
        slot, load = insn.ops[1].addr, pc
        for _ in range(8):
            mnemonic = previous()
            op = insn.ops[0]
            if mnemonic in ("fnstcw", "fstcw", "fnstsw", "fstsw"):
                if not (self._ebp_displacement(op) and op.addr == slot and op.dtype == ida_ua.dt_word
                        and not insn.segpref and ida_bytes.is_stkvar(ida_bytes.get_flags(pc), 0)):
                    return None
                # Every incoming path to each head after the store must execute it.
                heads = set(idautils.Heads(pc, call_ea + 1))
                if any(ida_tryblks.is_ea_tryblks(ea, ida_tryblks.TBEA_SEHLPAD) for ea in heads if ea != pc):
                    return None
                if any(pred not in heads or pred >= ea for ea in heads if ea != pc
                       for pred in idautils.CodeRefsTo(ea, True)):
                    return None
                return pc
            if mnemonic in ("cmp", "test", "nop"):
                continue
            if (mnemonic.startswith("j") and mnemonic != "jmp" and op.type == ida_ua.o_near
                    and pc < op.addr <= load):
                continue
            if (mnemonic == "stmxcsr" and self._ebp_displacement(op) and not insn.segpref
                    and (op.addr + 4 <= slot or slot + 2 <= op.addr)):
                continue
            break
        return None

    def check_x87_env_stores(self, exprs):
        restores = {ea for ea in self.asm_eas if ida_ua.print_insn_mnem(ea) == "fldenv"}
        if not restores:
            return

        def uses_32bit_env(ea):
            # The operand-size override selects the 14-byte environment with different slot offsets.
            opcode = ea + (ida_bytes.get_byte(ea) == 0x9B)
            return ida_bytes.get_byte(opcode) == 0xD9

        represented = self.asm_eas | {expr.ea for expr in exprs}
        byte_assignments = {expr.ea for expr in exprs if expr.op == hx.cot_asg and expr.x.type.get_size() == 1}
        for block in ida_gdl.FlowChart(self.func):
            sites = sorted(ea for ea in restores if block.start_ea <= ea < block.end_ea)
            for restore in sites:
                insn = ida_ua.insn_t()
                ida_ua.decode_insn(insn, restore)
                if not uses_32bit_env(restore) or not self._ebp_displacement(insn.ops[0]):
                    continue
                base = insn.ops[0].addr
                writes = {}
                for ea in reversed(list(idautils.Heads(block.start_ea, restore))):
                    if not ida_ua.decode_insn(insn, ea):
                        break
                    op = insn.ops[0]
                    mnemonic = insn.get_canon_mnem()
                    if mnemonic in {"fnstenv", "fstenv", "fldenv"}:
                        if (mnemonic != "fldenv" and uses_32bit_env(ea)
                                and self._ebp_displacement(op) and op.addr == base):
                            for offset, site in writes.items():
                                if site in represented and site not in byte_assignments:
                                    continue
                                field = "status" if offset else "control"
                                detail = ("is rendered as a byte assignment" if site in byte_assignments
                                          else "has no expression at the write address")
                                self.add("missing_x87_env_store", site,
                                         f"x87 {field} slot write between environment save at {ea:#x} "
                                         f"and reload at {restore:#x} {detail}. Verify the dword update.")
                        break
                    if mnemonic == "mov" and self._ebp_displacement(op) and op.dtype == ida_ua.dt_dword:
                        offset = op.addr - base
                        if offset in (0, 4):
                            writes.setdefault(offset, ea)

    @staticmethod
    def _ebp_displacement(op):
        return (op.type == ida_ua.o_displ and not op.specflag1
                and ida_idp.get_reg_name(op.reg, 4) == "ebp")

    def check_xadd_zero_test(self, call):
        if (ida_ida.inf_get_procname() != "metapc" or call.a.size() != 2
                or _number(call.a[1]) not in (-1, 0xFFFFFFFF)):
            return
        insn = ida_ua.insn_t()
        if (call.ea == BAD or ida_bytes.get_byte(call.ea) != 0xF0
                or not ida_ua.decode_insn(insn, call.ea)
                or insn.get_canon_mnem().lower() != "xadd"
                or insn.ops[0].dtype != ida_ua.dt_dword):
            return
        branch = call.ea + insn.size
        jump = ida_ua.print_insn_mnem(branch)
        if (jump not in {"jz", "jnz", "je", "jne"}
                or list(idautils.CodeRefsTo(branch, True)) != [call.ea]):
            return

        # Match the boolean operand belonging to this native branch. An explicit
        # comparison against 1 already accounts for the helper's pre-add result.
        test = call
        parent = self.parents.get(call.index)
        if parent is not None and parent.op == hx.cot_lnot:
            test = parent
        elif parent is not None and parent.op in (hx.cot_eq, hx.cot_ne):
            other = parent.y if parent.x.index == call.index else parent.x
            if _number(other) != 0:
                return
            test = parent
        owner = self.cf.body.find_parent_of(test)
        if owner is None or owner.ea not in (call.ea, branch):
            return
        if owner.op in (hx.cot_land, hx.cot_lor):
            if owner.cexpr.x.index != test.index:
                return
        elif owner.op != hx.cit_if or owner.cinsn.cif.expr.index != test.index:
            return
        self.add("xadd_zero_test", call.ea,
                 f"LOCK XADD decrements a 32-bit value. {jump.upper()} at {branch:#x} "
                 "tests the updated value for zero (previous value == 1). The pseudocode "
                 "tests the previous value returned by _InterlockedExchangeAdd for zero.",
                 status="defect")

    def check_nan_calls(self, exprs):
        represented = {expr.ea for expr in exprs if expr.op == hx.cot_call} | self.asm_eas
        for block in ida_gdl.FlowChart(self.func):
            branch = ida_bytes.prev_head(block.end_ea, block.start_ea)
            jump = ida_ua.print_insn_mnem(branch)
            if jump not in {"jp", "jpe", "jnp", "jpo"}:
                continue
            compare = ida_bytes.prev_head(branch, block.start_ea)
            insn = ida_ua.insn_t()
            if compare == BAD or not ida_ua.decode_insn(insn, compare):
                continue
            mnemonic = insn.get_canon_mnem().lower().removeprefix("v")
            if mnemonic not in {"comisd", "comiss", "ucomisd", "ucomiss"}:
                continue
            left, right = insn.ops[0], insn.ops[1]
            if left.type != ida_ua.o_reg or right.type != ida_ua.o_reg or left.reg != right.reg:
                continue
            for successor in block.succs():
                fallthrough = successor.start_ea == block.end_ea
                if fallthrough != (jump in {"jnp", "jpo"}) or len(list(successor.preds())) != 1:
                    continue
                for ea in idautils.Heads(successor.start_ea, successor.end_ea):
                    if ea in represented or not ida_ua.decode_insn(insn, ea):
                        continue
                    if ida_idp.is_call_insn(insn) and insn.ops[0].type == ida_ua.o_near:
                        self.add("missing_nan_call", ea,
                                 f"Unordered self-comparison at {compare:#x} and parity branch at {branch:#x} "
                                 f"reach a direct call to {insn.ops[0].addr:#x} without a call at this site "
                                 "in the final pseudocode. Verify the NaN path.")

    def check_abi(self):
        if ida_ida.inf_get_procname() != "metapc" or not ida_ida.inf_is_32bit_exactly():
            return
        tif = self.cf.type
        args = ida_typeinf.func_type_data_t()
        if not tif.get_func_details(args):
            return
        if "additional_result" in self.selected:
            from .return_registers import scalar_result_evidence

            for reg, defs, site, use in scalar_result_evidence(self.func, args):
                locations = ", ".join(hex(e) for e in defs)
                self.add("additional_result", defs[0],
                         f"Scalar prototype omits {reg.upper()}; defined at {locations} on return paths. "
                         f"Direct call at {site:#x} reads it at {use:#x} before overwriting it.", subject=reg)
        purges = tif.is_purging_cc()
        size = 0
        for arg in args:
            if arg.argloc.is_stkoff():
                end = arg.argloc.stkoff() + arg.type.get_size()
                size = max(size, (end + 3) & ~3)
            elif not arg.argloc.is_reg1():
                purges = False  # custom or scattered ABI
        if self.selected & {"register_argument", "return_width"}:
            self.check_entry_registers(args)
        noret = args.is_noret() or bool(self.func.flags & ida_funcs.FUNC_NORET)
        if not purges and not noret:
            return
        unwind_actions = None
        for block in ida_gdl.FlowChart(self.func):
            ea = ida_bytes.prev_head(block.end_ea, block.start_ea)
            insn = ida_ua.insn_t()
            if ea == BAD or not ida_ua.decode_insn(insn, ea):
                continue
            if insn.get_canon_mnem() not in ("ret", "retn"):
                continue
            pop = insn.ops[0].value if insn.ops[0].type == ida_ua.o_imm else 0
            if not noret and pop == size:
                continue
            if unwind_actions is None:
                unwind_actions = set()
                if ida_ida.inf_get_filetype() == ida_ida.f_PE:
                    from .cpp_x86_eh import unwind_action_targets
                    unwind_actions = unwind_action_targets(self.func.start_ea)
            if _exception_funclet_exit(block, self.func.start_ea, _local_call_returns(ea), unwind_actions):
                continue
            if _isolated_epilogue_after_noreturn(block, self.func):
                continue
            if noret:
                self.add(
                    "noreturn",
                    ea,
                    "Function marked noreturn has a RET in its flow graph",
                )
            if purges and pop != size:
                self.add(
                    "call_signature",
                    ea,
                    f"RET pops {pop} bytes; the declared callee-cleanup prototype has {size} stack argument bytes",
                    status="defect",
                )

    def check_entry_registers(self, args):
        """Only use a straight-line prefix with known register access semantics."""
        block = next(iter(ida_gdl.FlowChart(self.func)), None)
        if not block or block.start_ea != self.ea:
            return
        pending = {
            arg.argloc.reg1(): arg for arg in args
            if arg.argloc.is_reg1() and not arg.flags & ida_typeinf.FAI_UNUSED
        }
        st0 = ida_idp.str2reg("st0")
        tracks_x87 = any(st0 <= reg < st0 + 8 for reg in pending)
        eax = ida_idp.str2reg("eax")
        # A custom return location need not be EAX. Only apply the standard return check
        # to a return value which Hex-Rays explicitly locates there.
        check_width = (
            args.rettype.is_integral()
            and args.rettype.get_size() == 4
            and args.retloc.is_reg1()
            and args.retloc.reg1() == eax
            and eax not in pending
        )
        if not pending and not check_width:
            return
        written = 0
        for ea in idautils.Heads(self.ea, block.end_ea):
            insn = ida_ua.insn_t()
            if not ida_ua.decode_insn(insn, ea) or ida_idp.is_call_insn(insn):
                return
            mnemonic = insn.get_canon_mnem()
            if mnemonic in ("ret", "retn"):
                if check_width and 0 < written < 0xFFFFFFFF:
                    self.add(
                        "return_width",
                        ea,
                        f"32-bit return in EAX, but this straight-line leaf defines only bits {written:#010x}",
                    )
                return
            accesses = ida_idp.reg_accesses_t()
            if ida_idp.ph_get_reg_accesses(accesses, insn, 0) <= 0:
                return
            zeroing = (
                mnemonic in ("xor", "sub")
                and insn.ops[0].type == ida_ua.o_reg
                and insn.ops[1].type == ida_ua.o_reg
                and insn.ops[0].reg == insn.ops[1].reg
            )
            # XOR r,r and SUB r,r produce zero independently of their input.
            for access in accesses:
                if access.access_type & ida_idp.READ_ACCESS and not (
                    zeroing and access.opnum in (0, 1)
                ):
                    pending.pop(access.regnum, None)
                    if access.regnum == eax and written == 0:
                        check_width = False
            if tracks_x87:
                if mnemonic in X87_PUSH:
                    # The source of FLD ST(i) is read before the new ST(0) is written.
                    _shift_x87_arguments(pending, st0, 1)
                elif mnemonic in X87_UNTRACKED or mnemonic.startswith(("fxrstor", "xrstor", "fcmov")):
                    pending = {reg: arg for reg, arg in pending.items() if not st0 <= reg < st0 + 8}
                    tracks_x87 = False
            for access in accesses:
                if not access.access_type & ida_idp.WRITE_ACCESS:
                    continue
                bits, start = access.range.bitsize(), access.range.bitoff()
                if access.regnum == eax and 0 < bits <= 32 and start < 32:
                    written |= ((1 << bits) - 1) << start
                arg = pending.get(access.regnum)
                if arg and start == 0 and bits >= 8 * arg.type.get_size():
                    reg = ida_idp.get_reg_name(arg.argloc.reg1(), arg.type.get_size())
                    self.add(
                        "register_argument",
                        ea,
                        f"Incoming {arg.name or 'argument'} in {reg} overwritten by {mnemonic} before any read",
                    )
                    del pending[access.regnum]
            if tracks_x87:
                if mnemonic in X87_POP:
                    _shift_x87_arguments(pending, st0, -1)
                elif mnemonic in ("fcompp", "fucompp"):
                    _shift_x87_arguments(pending, st0, -2)
            if not pending and (not check_width or written == 0xFFFFFFFF):
                return

    def expression(self, e):
        op = e.op
        if ("xadd_zero_test" in self.selected and op == hx.cot_call
                and e.x.op == hx.cot_helper and e.x.helper == "_InterlockedExchangeAdd"):
            self.check_xadd_zero_test(e)
        if (
            op in (hx.cot_band, hx.cot_sshr, hx.cot_asgxor)
            and "field_type" in self.selected
        ):
            matched = _accessed_bitfield(e)
            if matched:
                owner, field = matched
                if PLACEHOLDER.fullmatch(field.name):
                    self.add(
                        "field_type",
                        self.anchor(e),
                        f"Masked access to placeholder bitfield {owner}.{field.name} at bit {field.offset}, width {field.size}",
                    )
        if self.conditions and (
            hx.is_assignment(op)
            or op
            in (
                hx.cot_preinc,
                hx.cot_predec,
                hx.cot_postinc,
                hx.cot_postdec,
                hx.cot_ref,
            )
        ):
            target = _bare(e.x)
            if target.op == hx.cot_var:
                idx = target.v.idx
                if op == hx.cot_asg and idx not in self.definitions:
                    self.definitions[idx] = e.y
                else:
                    self.mutable.add(idx)
        if op == hx.cot_var:
            self.reads[e.v.idx].append(e)
        elif op == hx.cot_obj:
            name = ida_name.get_ea_name(e.obj_ea)
            self.global_reference(e, e.obj_ea)
            if not name and not ida_funcs.get_func(e.obj_ea):
                mapped = ida_segment.getseg(e.obj_ea) is not None
                self.add(
                    "absolute_memory",
                    self.anchor(e),
                    f"Absolute object at {hex(e.obj_ea)}, mapped={mapped}",
                    status="remnant" if not mapped and e.obj_ea < 0x1000 else "review",
                )
        elif op in (hx.cot_ptr, hx.cot_idx):
            p = _address(e.x if op == hx.cot_ptr else e)
            if p:
                root, off, by_ref = p
                width = e.type.get_size()
                var = self.locals[root[1]] if by_ref and root[0] == "local" else None
                if (var is not None and var.is_reg_var() and var.type().is_integral()
                        and var.width == var.type().get_size()
                        and 0 < width < var.width and 0 <= off <= var.width - width):
                    self.add("partial_value", self.anchor(e),
                             f"{width}-byte access at byte offset {off} in register local {var.name}",
                             status="remnant", subject=var.name)
                else:
                    self.access[root].append((off, width, e))
            elif op == hx.cot_ptr and _number(e.x) is not None:
                addr = _number(e.x) & BAD
                self.global_reference(e, addr)
                self.add(
                    "absolute_memory",
                    self.anchor(e),
                    f"Dereference of numeric address {hex(addr)}",
                    status="remnant"
                    if addr < 0x1000 and not ida_segment.getseg(addr)
                    else "review",
                )
            if op == hx.cot_ptr:
                self.table_element(e)
                scaled = _scaled_base(e.x)
                if scaled:
                    base, stride = scaled
                    self.add(
                        "pointer_stride",
                        self.anchor(e),
                        f"Scalar address base {_text(base, self.cf)} ({base.type}), variable index at byte stride {stride}, {e.type.get_size()}-byte load/store",
                    )
        elif op in (hx.cot_memref, hx.cot_memptr):
            tif = _target_type(e.x.type)
            if tif.is_udt():
                # Hex-Rays stores an ordinal for union accesses and a byte offset for structs.
                if tif.is_union():
                    _, member = tif.get_udm(e.m)
                else:
                    _, member = tif.get_udm_by_offset(e.m * 8)
                if member and PLACEHOLDER.fullmatch(member.name):
                    self.add(
                        "field_type",
                        self.anchor(e),
                        f"Access to placeholder member {tif}.{member.name}",
                    )
        elif op == hx.cot_asg:
            left, right = _bare(e.x), _bare(e.y)
            if "packed_bits" in self.visible_remnants and left.op == hx.cot_ptr and right.op == hx.cot_num:
                self.packed_field_store(e, left, right)
            if "callback_prototype" in self.selected and (
                e.y.type.is_funcptr() or right.type.is_funcptr() or right.type.is_func()
            ):
                source, expected = self.callback_storage(right)
                if expected is not None and (
                    not (expected.is_func() or expected.is_funcptr())
                    or (right.op == hx.cot_call and expected.get_final_type_name() == "FARPROC")
                ):
                    expected = None
                row = self.check_callback(left, e, expected, assigned_from=source)
                target = _bare(right.x) if right.op == hx.cot_ref else right
                if row and left.op in (hx.cot_memptr, hx.cot_memref) and target.op == hx.cot_obj:
                    cleanup = _zero_return_cleanup(target.obj_ea)
                    if cleanup is not None:
                        row["callback_stub"] = dict(
                            field=row["subject"].removeprefix("field "),
                            implementation_ea=hex(target.obj_ea),
                            stack_cleanup_bytes=cleanup,
                        )
            if left.op == hx.cot_var:
                self.writes.add(left.v.idx)
                if right.op in (hx.cot_call, hx.cot_ref):
                    self.sources[left.v.idx] = (right, e)
            else:
                base = left
                while base.op == hx.cot_memref or (
                    base.op == hx.cot_idx and base.x.type.is_array()
                ):
                    base = _bare(base.x)
                if base.op == hx.cot_var:
                    self.writes.add(base.v.idx)
            if self.selected & {"method_table", "object_type"} and left.op in (
                hx.cot_ptr,
                hx.cot_memptr,
                hx.cot_idx,
            ):
                self.table_store(left, right, e)
        elif op == hx.cot_ref:
            base = _bare(e.x)
            if base.op == hx.cot_var:
                self.writes.add(base.v.idx)  # may be initialized indirectly
        elif op == hx.cot_call:
            self.call(e)
        elif op == hx.cot_cast:
            self.cast(e)
        elif "untyped_constant" in self.selected and hx.is_relational(op):
            for left, right in ((e.x, e.y), (e.y, e.x)):
                root, n = _root(_bare(left)), _number(right)
                if (
                    root
                    and n is not None
                    and 255 < n < 0x80000000
                    and not left.type.is_enum()
                ):
                    self.comparisons[root].add((n, _named_enum_literal(right)))
        elif op == hx.cot_bor:
            for a, b in ((e.x, e.y), (e.y, e.x)):
                a, b = _bare(a), _bare(b)
                if a.op == hx.cot_band and b.op == hx.cot_shl:
                    mask, shift = _number(a.y), _number(b.y)
                    if (
                        mask is not None
                        and shift
                        and 0 < shift < 64
                        and not (mask & (1 << shift))
                    ):
                        self.add(
                            "packed_bits",
                            self.anchor(e),
                            _text(e, self.cf),
                            status="remnant",
                        )

    def packed_field_store(self, assignment, dest, literal):
        """Decode a wide constant store covering whole adjacent integer members."""
        pointer = _bare(dest.x)
        if pointer.op != hx.cot_ref:
            return
        field = _bare(pointer.x)
        width = dest.type.get_size()
        if field.op not in (hx.cot_memref, hx.cot_memptr) or width not in (2, 4, 8):
            return
        if field.type.get_size() >= width:
            return
        owner = field.x.type
        if field.op == hx.cot_memptr:
            owner = owner.get_pointed_object()
        members = ida_typeinf.udt_type_data_t()
        if not owner.is_struct() or not owner.get_udt_details(members):
            return
        start = field.m * 8
        end = start + width * 8
        offset = start
        fields = []
        number = literal.numval()
        for member in members:
            if member.offset < start:
                continue
            if (member.offset != offset or not member.name or not member.size or member.size % 8
                    or member.type.is_bitfield() or not (member.type.is_integral() or member.type.is_enum())
                    or member.size != member.type.get_size() * 8 or offset + member.size > end):
                return
            shift = end - offset - member.size if ida_ida.inf_is_be() else offset - start
            value = (number >> shift) & ((1 << member.size) - 1)
            fields.append(f"{member.name}={value:#x}")
            offset += member.size
            if offset == end:
                self.add("packed_bits", self.anchor(assignment), f"{width}-byte constant store in "
                         f"{owner}: {', '.join(fields)}", status="remnant")
                return

    def table_element(self, e):
        addr = _bare(e.x)
        if addr.op == hx.cot_ref:
            addr = _bare(addr.x)
        if addr.op not in (hx.cot_add, hx.cot_idx):
            return
        for base, index in ((addr.x, addr.y), (addr.y, addr.x)):
            base = _bare(base)
            if base.op == hx.cot_ref:
                base = _bare(base.x)
            if base.op != hx.cot_obj or _number(index) is not None:
                continue
            tif = base.type
            size = e.type.get_size()
            if tif.is_ptr_or_array() and 1 <= _scale(tif) < size <= 16:
                self.add(
                    "table_element",
                    self.anchor(e),
                    f"{tif} indexed with a {size}-byte load: {_text(e, self.cf)}",
                )

    def inspect_discriminants(self):
        """Recover case numbers in compiler-lowered chains such as t=op-7; if (t-1)."""
        choices = defaultdict(set)
        for cond in self.conditions:
            e = cond.x if cond.op == hx.cot_lnot else cond
            value = 0
            named = False
            if e.op in (hx.cot_eq, hx.cot_ne):
                lhs, literal = e.x, e.y
                if _number(literal) is None:
                    lhs, literal = literal, lhs
                value = _number(literal)
                if value is None:
                    continue
                named = _named_enum_literal(literal)
                e = lhs
            visited = set()
            while len(visited) <= 32:
                if e.op == hx.cot_cast and e.type.get_size() == e.x.type.get_size():
                    e = e.x
                    continue
                if e.op in (hx.cot_sub, hx.cot_add):
                    delta = _number(e.y)
                    if delta is None:
                        break
                    if delta:
                        named = value == 0 and e.op == hx.cot_sub and _named_enum_literal(e.y)
                    value += delta if e.op == hx.cot_sub else -delta
                    e = e.x
                    continue
                if e.op != hx.cot_var or e.v.idx in visited or e.v.idx in self.mutable:
                    break
                idx = e.v.idx
                if self.locals[idx].is_arg_var:
                    if e.type.is_integral() and not e.type.is_enum():
                        choices[idx].add((value, named))
                    break
                visited.add(idx)
                source = self.definitions.get(idx)
                if source is None or source.type.get_size() != e.type.get_size():
                    break
                e = source
        for idx, values in choices.items():
            if len({value for value, _ in values}) >= 3:
                self.comparisons[("local", idx)].update(values)

    def table_store(self, left, right, e):
        if right.op == hx.cot_ref:
            right = _bare(right.x)
        if right.op != hx.cot_obj:
            return
        if left.op == hx.cot_memptr:
            addr = _address(left.x)
            if left.m:
                return
        else:
            addr = _address(left.x if left.op == hx.cot_ptr else left)
        if not addr or addr[1]:
            return
        slots = _table_slots(right.obj_ea, self.opd)
        if not slots or (
            len(slots) < 2 and "vft" not in ida_name.get_ea_name(right.obj_ea).lower()
        ):
            return
        root = addr[0]
        self.tables[root] = right.obj_ea
        name = ida_name.get_ea_name(right.obj_ea)
        unnamed = [
            hex(ea)
            for _, ea, n in slots
            if AUTO_FN.fullmatch(n) and not STUB.fullmatch(n)
        ]
        if not name or AUTO_DATA.fullmatch(name) or unnamed:
            self.add(
                "method_table",
                self.anchor(e),
                f"Table {hex(right.obj_ea)} stored at object offset 0; {len(slots)} consecutive function pointers; unnamed targets {unnamed[:4]}",
            )

    def callback_cast_only_compares(self, cast):
        parent = self.parents.get(cast.index)
        if parent is None:
            return False
        if parent.op in (hx.cot_eq, hx.cot_ne):
            return True
        if parent.op != hx.cot_asg or parent.y.index != cast.index or parent.x.op != hx.cot_var:
            return False
        # Hex-Rays can save one side across a call in the other operand:
        # (tmp = (Callback)value, get_slot() == tmp).
        local = parent.x.v.idx
        comma = self.parents.get(parent.index)
        if (self.local_occurrences[local] != 2 or comma is None or comma.op != hx.cot_comma
                or comma.x.index != parent.index or comma.y.op not in (hx.cot_eq, hx.cot_ne)):
            return False
        return any(arg.op == hx.cot_var and arg.v.idx == local for arg in (comma.y.x, comma.y.y))

    def cast(self, e):
        source = _bare(e.x)
        if ("callback_prototype" in self.selected and e.type.is_funcptr()
                and not self.callback_cast_only_compares(e)):
            self.check_callback(source, e)
        if e.type.is_ptr() and _target_type(e.type).is_udt():
            if (
                source.op == hx.cot_call
                and _generic(source.type)
                and not _allocator(source)
            ):
                self.add(
                    "return_cast",
                    self.anchor(source),
                    f"Call returns {source.type}; caller uses {e.type}: {_text(e, self.cf)}",
                )
            if source.op == hx.cot_var and _generic(source.type):
                self.uses[source.v.idx].append((str(e.type), self.anchor(e)))
            actual = _target_type(source.type)
            wanted = _target_type(e.type)
            if (self.selected & {"type_conflict", "array_end"} and source.type.is_ptr()
                    and actual.is_struct() and wanted.is_struct()):
                actual_name = actual.get_final_type_name()
                wanted_name = wanted.get_final_type_name()
                if (
                    actual_name
                    and wanted_name
                    and actual_name != wanted_name
                    and e.index not in self.null_return_casts
                    and actual_name not in _record_prefix(wanted)
                    and wanted_name not in _record_prefix(actual)
                ):
                    end = _array_end_reference(e, self.parents.get(e.index), self.func, self.cf)
                    if end is not None:
                        self.add("array_end", *end, status="remnant")
                        return
                    self.add(
                        "type_conflict",
                        self.anchor(e),
                        f"Object typed {source.type} used as {e.type}; neither record contains the other at offset zero: {_text(e, self.cf)}",
                    )

    def callback_storage(self, expr):
        source = _bare(expr)
        if source.op == hx.cot_ref:
            source = _bare(source.x)
        if source.op == hx.cot_var:
            idx = source.v.idx
            var = self.locals[idx]
            declared = var.type() if var.has_user_type else self.argument_types.get(idx)
            subject = f"{'argument' if var.is_arg_var else 'local'} {var.name or idx}"
        elif source.op == hx.cot_obj:
            func = ida_funcs.get_func(source.obj_ea)
            code = func is not None and func.start_ea == source.obj_ea
            declared = _declared_type(source.obj_ea)
            name = ida_name.get_ea_name(source.obj_ea) or hex(source.obj_ea)
            subject = f"{'function' if code else 'global'} {name}"
        elif source.op == hx.cot_call:
            callee = _bare(source.x)
            if callee.op != hx.cot_obj:
                return "", None
            operand = _call_operand_type(source.ea)
            details = _function_details(operand if operand is not None else _declared_type(callee.obj_ea))
            declared = details.rettype if details is not None else None
            name = ida_name.get_ea_name(callee.obj_ea) or hex(callee.obj_ea)
            subject = f"return of {name}"
        elif source.op in (hx.cot_memptr, hx.cot_memref):
            owner = _target_type(source.x.type)
            if not owner.is_udt():
                return "", None
            _, member = (
                owner.get_udm(source.m)
                if owner.is_union()
                else owner.get_udm_by_offset(source.m * 8)
            )
            if not member:
                return "", None
            declared = member.type
            subject = f"field {owner.get_final_type_name() or owner}.{member.name}"
        elif source.op in (hx.cot_ptr, hx.cot_idx):
            address = _bare(source.x)
            if source.op == hx.cot_ptr and address.op == hx.cot_add:
                # Hex-Rays can lower a callback array access to a byte offset.
                for pointer, offset in ((address.x, address.y), (address.y, address.x)):
                    if pointer.type.is_ptr_or_array() and offset.type.is_integral():
                        address = pointer
                        break
            _, base = self.callback_storage(address)
            declared = (
                _target_type(base)
                if base is not None and base.is_ptr_or_array()
                else None
            )
            subject = f"slot {_text(source, self.cf)}"
        else:
            return "", None
        # The member or function-detail wrapper owns its tinfo_t.
        if declared is None or declared.empty():
            return subject, None
        return subject, ida_typeinf.tinfo_t(declared)

    def check_callback(self, expr, use, expected=None, *, assigned_from=""):
        subject, declared = self.callback_storage(expr)
        if not subject:
            return
        if declared is not None and (declared.is_funcptr() or declared.is_func()):
            if (expected is None or _target_type(declared).equals_to(_target_type(expected))
                    or _callback_signature(declared).equals_to(_callback_signature(expected))):
                return
            if assigned_from:
                evidence = f"Destination {subject} has type {declared}. Assigned {assigned_from} has type {expected}"
            else:
                evidence = f"Applied type for {subject} is {declared}. This callback use requires {expected}"
        else:
            evidence = (
                f"{subject} used as a callback without an applied callable prototype"
            )
        key = subject, evidence
        if key not in self.callback_subjects:
            self.callback_subjects.add(key)
            return self.add("callback_prototype", self.anchor(use), evidence, subject=subject)

    def global_write_extent(self, e, target):
        if target.op != hx.cot_obj:
            return
        name = ida_name.get_ea_name(target.obj_ea)
        if not re.fullmatch(r"(?:__imp_)?_?(?:memcpy|memmove|memset)(?:@12)?", name):
            return
        length = _number(e.a[2])
        dest = _global_destination(e.a[0])
        if not dest or length is None or length <= 0:
            return
        address, delta = dest
        head = ida_bytes.get_item_head(address)
        if not _data_segment(ida_segment.getseg(head)) or not ida_bytes.is_data(ida_bytes.get_flags(head)):
            return
        offset = address - head + delta
        size = ida_bytes.get_item_size(head)
        if offset < 0 or offset + length > size:
            label = ida_name.get_ea_name(head) or hex(head)
            self.add("global_write_extent", self.anchor(e),
                     f"{name} writes {length} bytes at offset {offset} in {label} ({hex(head)}); "
                     f"the IDB data item spans {size} bytes. Verify the destination layout.",
                     subject=hex(head))

    def call(self, e):
        target = _bare(e.x)
        if "global_write_extent" in self.selected and len(e.a) == 3:
            self.global_write_extent(e, target)
        if "raw_fields" in self.selected and target.op != hx.cot_helper:
            for arg in e.a:
                address = _address(arg) if arg.type.is_ptr() else None
                if address and address[1] < 0 and not address[2]:
                    self.prefix_arguments.setdefault(address[:2], e)
        if target.op == hx.cot_obj and "function_name" in self.selected:
            name = ida_funcs.get_func_name(target.obj_ea)
            if name and AUTO_FN.fullmatch(name):
                self.add(
                    "function_name",
                    self.anchor(e),
                    f"Call to {name} at {hex(target.obj_ea)}",
                    status="defect",
                    subject=name,
                )
        if target.op == hx.cot_helper:
            name = target.helper
            if name == "JUMPOUT":
                if not e.a.size() or _number(e.a[0]) not in self.jump_warnings:
                    self.add("jumpout", self.anchor(e), _text(e, self.cf))
            elif BITS.fullmatch(name):
                self.add(
                    "partial_value", self.anchor(e), _text(e, self.cf), status="remnant"
                )
            elif name.startswith(("__PAIR", "__SPAIR", "COERCE_")):
                self.add(
                    "bit_coercion", self.anchor(e), _text(e, self.cf), status="remnant"
                )
            if e.a.size() and (
                BITS.fullmatch(name) or name in ("va_copy", "va_start", "__va_copy")
            ):
                arg = _bare(e.a[0])
                parent = self.parents.get(e.index)
                if arg.op == hx.cot_var and (
                    not BITS.fullmatch(name)
                    or (
                        parent is not None
                        and parent.op == hx.cot_asg
                        and parent.x.index == e.index
                    )
                ):
                    self.writes.add(arg.v.idx)
            return
        operand = None
        if self.selected & {"callback_prototype", "call_signature"}:
            operand = _call_operand_type(e.ea)
        if "callback_prototype" in self.selected:
            callee = target
            if self.opd and target.op == hx.cot_ptr:
                from .cpp_ppc64 import descriptor_call

                if (
                    descriptor_call(e.ea, 8 if ida_ida.inf_is_64bit() else 4)
                    is not None
                ):
                    callee = _bare(target.x)
            func = (
                ida_funcs.get_func(callee.obj_ea) if callee.op == hx.cot_obj else None
            )
            if func is None or func.start_ea != callee.obj_ea:
                self.check_callback(callee, e)
            callee_type = operand
            if callee_type is None:
                _, callee_type = self.callback_storage(callee)
            params = _function_details(callee_type) if callee_type is not None else None
            if params is not None:
                for arg, param in zip(e.a, params):
                    if param.type.is_funcptr():
                        self.check_callback(arg, e, param.type)
        if target.op == hx.cot_ptr:
            addr = _bare(target.x)
            base = _bare(addr.x) if addr.op in (hx.cot_add, hx.cot_idx) else addr
            if base.op == hx.cot_ptr and e.a.size():
                obj = _root(_bare(base.x))
                if obj and obj == _root(_bare(e.a[0])):
                    self.add(
                        "virtual_slot",
                        self.anchor(e),
                        f"Raw table dispatch on receiver passed as argument 1: {_text(e, self.cf)}",
                    )
        if "call_signature" not in self.selected:
            return
        tif = _target_type(operand if operand is not None else target.type)
        details = ida_typeinf.func_type_data_t()
        if tif.is_func() and tif.get_func_details(details):
            if not tif.is_vararg_cc() and len(details) != len(e.a):
                self.add(
                    "call_signature",
                    self.anchor(e),
                    f"Declared {len(details)} arguments, ctree passes {len(e.a)}",
                )
        elif target.op != hx.cot_obj:
            self.add(
                "call_signature",
                self.anchor(e),
                f"Indirect target lacks a function prototype: {_text(e, self.cf)}",
            )

    def has_machine_register_source(self, var):
        if ida_ida.inf_get_procname() != "metapc":
            return False
        reg = hx.get_mreg_name(var.get_reg1(), var.width)
        if reg == "fps" and var.width in (1, 2):
            # Hex-Rays can model the hardware status word as a local even when
            # FNSTSW itself has become a plain assignment in the ctree.
            return any(ida_ua.print_insn_mnem(ea) in ("fstsw", "fnstsw")
                       for ea in idautils.FuncItems(self.ea))
        if not self.asm_eas or var.defea == BAD:
            return False
        # A Hex-Rays synthetic definition can point inside the opcode.
        ea = ida_bytes.get_item_head(var.defea)
        if ea not in self.asm_eas:
            return False
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return False
        mnemonic = insn.get_canon_mnem()
        if mnemonic == "cpuid":
            return var.width == 4 and reg in ("eax", "ebx", "ecx", "edx")
        if mnemonic in ("pmovmskb", "vpmovmskb", "movmskps", "vmovmskps", "movmskpd", "vmovmskpd"):
            dest = insn.ops[0]
            return (dest.type == ida_ua.o_reg and ida_ua.get_dtype_size(dest.dtype) == var.width
                    and dest.reg == hx.mreg2reg(var.get_reg1(), var.width))
        return False

    def finish(self):
        local_names = Counter(v.name for v in self.locals) if "uninitialized_local" in self.selected else {}
        for idx, v in enumerate(self.locals):
            used = self.reads.get(idx, [])
            if v.is_arg_var or used:
                if not v.name or re.fullmatch(r"[av]\d+", v.name) or has_subscript_in_name(v.name):
                    rule = "argument_name" if v.is_arg_var else "local_name"
                    self.add(
                        rule,
                        v.defea,
                        (f"Square brackets in local identifier {v.name!r}; declared type {v.type()}"
                         if has_subscript_in_name(v.name) else f"{v.name or '(unnamed)'}: {v.type()}"),
                        status="defect",
                        subject=f"lvar {idx}",
                    )
            if ("uninitialized_local" in self.selected and used and idx not in self.writes
                    and not v.is_arg_var and v.is_reg_var() and not self.has_machine_register_source(v)):
                read = used[0]
                parent = self.parents.get(read.index)
                reason = "register local read with no ctree definition"
                if parent is not None and parent.op == hx.cot_call:
                    reason += f" in call to {_text(parent.x, self.cf)}"
                ea = self.anchor(read)
                unique_name = bool(v.name) and local_names[v.name] == 1
                native = self.undefined_warnings.get((ea, f"variable '{v.name}' is possibly undefined"))
                source = _zero_byte_store_source(self.func, ea, v) if unique_name and len(used) == 1 else None
                if source is not None:
                    if native is not None:
                        self.rows.pop(("uninitialized_local", ea, native["evidence"]))
                    self.add("uninitialized_local", ea, f"{v.name}: AL is zero on loop exit "
                             f"after TEST at {hex(source)} and is preserved through the byte store",
                             status="remnant", subject=v.name)
                elif unique_name and native is not None:
                    native["evidence"] += f" ({reason})"
                    native["subject"] = v.name
                else:
                    self.add("uninitialized_local", ea, f"{v.name}: {reason}",
                             subject=v.name if unique_name else f"lvar {idx}")
            types = self.uses.get(idx, [])
            if "argument_type" in self.selected and types and len({t for t, _ in types}) == 1 and v.is_arg_var:
                cast_type, ea = types[0]
                evidence = f"{v.name}: declared {v.type()}, used as {cast_type}"
                buffer_view = _library_buffer_view(self.func, self.cf, idx, v.type(), cast_type)
                if buffer_view:
                    evidence += "; SIMD access to a byte buffer in the matching library prototype"
                self.add("argument_type", ea, evidence, status="remnant" if buffer_view else "review")
        for root, accesses in self.access.items():
            name, tif = self.describe_root(root)
            if not _generic(tif):
                continue
            if tif.is_ptr() and "raw_fields" in self.selected:
                for off, width, expr in accesses:
                    call = self.prefix_arguments.get((root, off))
                    if call is None:
                        continue
                    operand = expr
                    parent = self.parents.get(operand.index)
                    while parent is not None and parent.op == hx.cot_cast:
                        operand = parent
                        parent = self.parents.get(operand.index)
                    if parent is None or parent.op not in (hx.cot_eq, hx.cot_ne):
                        continue
                    other = parent.y if parent.x.index == operand.index else parent.x
                    if _number(other) is not None:
                        self.add("raw_fields", self.anchor(expr),
                                 f"{name}: {width}-byte value at byte offset {off} compared in "
                                 f"{_text(parent, self.cf)}; the same address is passed to {_text(call, self.cf)}",
                                 subject=name)
            offsets = sorted({off for off, _, _ in accesses})
            widths = sorted({size for _, size, _ in accesses})
            generic_receiver = (
                root[0] == "local"
                and self.locals[root[1]].is_arg_var
                and name == "this"
            )
            if not (tif.is_array() and widths == [_scale(tif)]) and (
                len(offsets) >= 3
                or (len(offsets) > 1 and len(widths) > 1)
                or (generic_receiver and any(offsets))
                or (tif.is_integral() and any(offsets))
                or (
                    tif.is_ptr()
                    and str(tif.get_pointed_object()) in {"_DWORD", "_QWORD", "_WORD"}
                    and len(offsets) >= 2
                )
            ):
                self.add(
                    "raw_fields",
                    self.anchor(accesses[0][2]),
                    f"{name}: {tif}, constant byte offsets {offsets[:16]}, access widths {widths}",
                    subject=name,
                )
            if root in self.tables and root[0] == "local":
                source = self.sources.get(root[1])
                evidence = f"{name}: {tif}, function table {hex(self.tables[root])} stored at object offset 0"
                if source:
                    evidence += f", source {_text(source[0], self.cf)}"
                self.add("object_type", self.anchor(accesses[0][2]), evidence)
        for root, comparisons in self.comparisons.items():
            values = {v for v, named in comparisons if not named}
            if values and len({v for v, _ in comparisons}) >= 2:
                name, tif = self.describe_root(root)
                if not tif.is_enum():
                    self.add(
                        "untyped_constant",
                        self.ea,
                        f"{name} compared against unnamed discriminants {sorted(values)[:12]}",
                    )


@tool
@idasync
def decomp_scan(
    kinds: Annotated[
        list[str] | str,
        KIND_HELP,
    ] = "all",
    addrs: Annotated[
        list[str] | str,
        "Functions to inspect; omit to page through the IDB function list",
    ] = "",
    offset: Annotated[int, "Zero-based function index in the selected input"] = 0,
    count: Annotated[int, "Functions, data item heads or executable segment spans per page (1..100)"] = 10,
    finding_offset: Annotated[int, "Finding offset within the current page"] = 0,
    limit: Annotated[int, "Maximum returned findings (1..500)"] = 50,
    include_remnants: Annotated[
        bool,
        "Include explained code-generation idioms alongside defects and review candidates",
    ] = False,
    global_start: Annotated[
        str,
        "Inclusive IDB address to resume a standalone globals scan (next_global_start)",
    ] = "",
    include_reviewed: Annotated[bool, "Return previously accepted findings with their review notes"] = False,
    code_start: Annotated[str, "Inclusive address to resume unowned_code (next_code_start)"] = "",
) -> ScanPage:
    """Find machine traces using fresh Hex-Rays ctrees, database types and instructions. The default 'all' returns defects and review candidates. Use unowned_code alone to check decoded executable instructions outside every function chunk. After each page exhaust next_finding_offset, then pass next_code_start as code_start. argument_type keeps SIMD byte-buffer views in library-identified memset, memcpy and memmove as remnants when the entry matches a base type library. function_prototype checks the applied entry signature and ida_problem reads the IDA Problems list. Selecting either or both skips decompilation. On x86-32, additional_result checks for an undeclared result register written on return paths and read by a direct caller before overwrite. register_argument honors __unused parameters and follows the original x87 register through stack pushes and pops. uninitialized_local combines a Hex-Rays warning and a ctree read for the same unambiguous local at the same address. It recognizes x87 status reads and x86 SIMD sign-mask destinations as machine sources. A byte store from AL after a TEST AL, AL / JNZ loop exit is a remnant when a single fallthrough path preserves zero through the length and bounds checks. An x86-32 stack-local warning remains available as a remnant when an unconditional x87 control-word store, pop and low-register read prove initialization. call_signature honors explicit function and function-pointer operand types at indirect calls and tail calls and excludes returns confined to recorded SEH filters or the enclosing function's verified MSVC x86 unwind actions, including cleanup called by the normal path when IDA records the return to its caller. On x86-32, noreturn and call_signature omit a disconnected epilogue directly after a known nonreturning call when it has no independent reference, named entry or exception range. callback_prototype identifies missing callable types and conflicting declarations at registration or when passing callbacks, using the call operand prototype when present. Top-level const and volatile on by-value callback parameters do not change the signature. Pointee qualifiers are compared. Assignment conflicts identify both declarations, including callbacks copied from parameters, fields and function returns. For a field assigned an x86-32 XOR EAX,EAX and near-return stub, callback_stub includes the field, implementation address and stack cleanup in bytes. Pointer equality and inequality casts, including comparison-only comma temporaries, do not imply an indirect call. Windows FARPROC returns supply an opaque procedure address. On PowerPC64 ELFv1 and AIX XCOFF32/64, a verified descriptor call traces the callback prototype to its source. type_conflict includes casts between sibling record pointers and checks embedded records across every zero-offset union arm and the first element of embedded arrays. array_end shows explicit one-past-array immediate references in pointer comparisons and calls that also pass the array base. Evidence includes the operand, element count and Hex-Rays expression. A direct return cast of a local pointer known to be null on that branch is skipped. return_cast recognizes UCRT heap implementation calls in PE/COFF by name and parameter types, including aligned and offset allocation. field_type checks selected union members and exact masked accesses to declared bitfields. 'names' includes unnamed referenced globals. Use kinds='globals' alone without addrs to inspect defined data and BSS items, including unreferenced objects and unnamed undefined destinations of data-item references, without decompilation. untyped_constant omits comparison values already displayed as named enum members and reports remaining numeric values in a mixed chain. It displays switch labels in their Hex-Rays format and skips switches whose labels are all readable character literals. The global_name rule skips IDA string literals, including generated asc_ labels. Data items covered by a preceding named, explicitly typed array or record are treated as part of that object. Exhaust next_finding_offset before advancing next_global_start (globals) or next_offset (functions), then reset finding_offset. An in-bounds access through the address of an integral register local is a partial_value remnant when it covers only part of the register value. Using the integer itself as a memory address still supplies raw_fields evidence. raw_fields also reports a possible prefix when code compares a value at a fixed negative byte offset from a generic pointer with a literal and passes that same address to a call. packed_bits decodes an immediate store through the address of a member into raw hexadecimal values when contiguous integer or enum members cover the entire store. Exact rule IDs, width and remnants include their code-generation idioms. Inspect errors for incomplete coverage."""
    if (
        offset < 0
        or finding_offset < 0
        or not 1 <= count <= 100
        or not 1 <= limit <= 500
    ):
        raise IDAError("Require nonnegative offsets, count 1..100 and limit 1..500")
    from .api_reviews import ReviewFilter
    reviews = ReviewFilter(include_reviewed)
    selectors = {s.strip() for s in (kinds.split(",") if isinstance(kinds, str) else kinds)}
    if "unowned_code" in selectors:
        if selectors != {"unowned_code"} or addrs != "" or offset or global_start:
            raise IDAError("Use unowned_code alone without addrs, offset or global_start; resume with code_start")
        start = parse_address(code_start) if code_start else ida_ida.inf_get_min_ea()
        return _scan_unowned_code(start, count, finding_offset, limit, reviews)
    if code_start:
        raise IDAError("code_start requires kinds='unowned_code'")
    selected, visible_remnants = _select(kinds, include_remnants)
    if selectors == {"globals"} and addrs == "":
        if offset:
            raise IDAError("Use global_start to page through global data")
        start = (
            parse_address(global_start) if global_start else ida_ida.inf_get_min_ea()
        )
        return _scan_globals(start, count, finding_offset, limit, reviews)
    if global_start:
        raise IDAError("global_start requires kinds='globals' without addrs")
    items = ([addrs] if addrs else None) if isinstance(addrs, str) else addrs
    total = ida_funcs.get_func_qty() if items is None else len(items)
    end = min(total, offset + count)
    findings, errors = [], []
    counts = Counter()
    seen = 0
    for i in range(offset, end):
        addr = items[i] if items else None
        try:
            func = (
                ida_funcs.get_func(parse_address(addr))
                if items
                else ida_funcs.getn_func(i)
            )
            if not func:
                raise ValueError("No function at this address")
            addr = hex(func.start_ea)
            scan = Inspection(func, selected, visible_remnants)
            failure = scan.inspect()
            if failure:
                errors.append({"addr": addr, "error": failure})
            for row in scan.rows.values():
                if not reviews.visible(row):
                    continue
                counts[row["rule"]] += 1
                if finding_offset <= seen < finding_offset + limit:
                    findings.append(row)
                seen += 1
        except (CancelledError, IDASyncError):
            raise
        except Exception as exc:
            errors.append({"addr": addr, "error": str(exc)})
    return {
        "reviewed_omitted": reviews.omitted,
        "functions_total": total,
        "functions_scanned": max(0, end - offset),
        "errors": errors,
        "counts": dict(counts),
        "findings": findings,
        "findings_total": seen,
        "next_finding_offset": finding_offset + limit
        if finding_offset + limit < seen
        else None,
        "next_offset": end if end < total else None,
    }
