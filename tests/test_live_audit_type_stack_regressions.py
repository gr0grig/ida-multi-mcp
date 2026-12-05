"""Preserve typed values and the frame offsets exposed to MCP callers."""
import ast
from pathlib import Path
from types import SimpleNamespace
import struct

import pytest


def load_operation(filename, name, **bindings):
    path = Path(__file__).parents[1] / 'src/ida_multi_mcp/ida_mcp' / filename
    node = next(n for n in ast.parse(path.read_text(encoding='utf-8')).body
                if isinstance(n, ast.FunctionDef) and n.name == name)
    node.decorator_list = []
    tree = ast.fix_missing_locations(ast.Module(body=[
        ast.ImportFrom(module='__future__', names=[ast.alias(name='annotations')], level=0),
        node], type_ignores=[]))
    exec(compile(tree, str(path), 'exec'), bindings)
    return bindings[name]


def member_type(size, **flags):
    return SimpleNamespace(get_size=lambda: size, _print=lambda: 'test_type',
        **{name: (lambda flag=flags.get(name, False): flag)
           for name in ('is_ptr', 'is_floating', 'is_integral', 'is_enum', 'is_signed', 'is_bitfield')})


@pytest.mark.parametrize("incoming, filters, landing_pads, expected", [
    ({3: []}, {3}, set(), True),
    ({3: [2], 2: [1, 2], 1: []}, {1}, set(), True),
    ({3: [1, 0], 1: [], 0: []}, {1}, set(), False),
    ({3: [1, 2], 1: [], 2: []}, {1}, {2}, False),
    ({3: [2], 2: []}, set(), set(), False),
    ({3: [2], 2: [3]}, set(), set(), False),
])
def test_seh_return_requires_filter_only_predecessors(incoming, filters, landing_pads, expected):
    flags = SimpleNamespace(TBEA_SEHFILT=1, TBEA_SEHLPAD=2,
                            is_ea_tryblks=lambda ea, flag: ea in (filters if flag == 1 else landing_pads))
    check = load_operation("api_decomp_scan.py", "_exception_funclet_exit", ida_tryblks=flags)
    graph = {ea: SimpleNamespace(start_ea=ea, end_ea=ea + 1) for ea in incoming}
    for ea, predecessors in incoming.items():
        graph[ea].preds = lambda predecessors=predecessors: (graph[p] for p in predecessors)
    assert check(graph[3], 0, set(), set()) is expected
    flags.is_ea_tryblks = lambda ea, flag: flag == flags.TBEA_SEHLPAD and ea in landing_pads
    assert check(graph[3], 0, set(), filters) is expected


def test_seh_shared_cleanup_requires_a_matching_call_and_a_recorded_filter():
    flags = SimpleNamespace(TBEA_SEHFILT=1, TBEA_SEHLPAD=2,
                            is_ea_tryblks=lambda ea, flag: ea == 12 and flag == 1)
    check = load_operation("api_decomp_scan.py", "_exception_funclet_exit", ida_tryblks=flags)
    caller = SimpleNamespace(start_ea=0, end_ea=10, preds=lambda: [])
    filter_entry = SimpleNamespace(start_ea=12, end_ea=16, preds=lambda: [])
    cleanup = SimpleNamespace(start_ea=16, end_ea=24, preds=lambda: [caller, filter_entry])
    assert check(cleanup, 0, {(10, 16)}, set())
    assert not check(cleanup, 0, {(10, 17)}, set())
    assert not check(cleanup, 0, {(11, 16)}, set())
    cleanup.preds = lambda: [caller]
    assert not check(cleanup, 0, {(10, 16)}, set())
    filter_entry.preds = lambda: [caller]
    assert check(filter_entry, 0, {(10, 12)}, set())


def test_local_call_returns_matches_only_the_direct_call_ending_at_the_continuation():
    insns = {10: (5, True, 1, 50), 20: (4, True, 1, 50),
             30: (5, False, 1, 50), 40: (5, True, 2, 50)}
    def decode(insn, ea):
        size, direct_call, operand_kind, target = insns[ea]
        insn.size = size
        insn.call = direct_call
        insn.ops = [SimpleNamespace(type=operand_kind, addr=target)]
        return size

    check = load_operation("api_decomp_scan.py", "_local_call_returns", BAD=-1,
        idautils=SimpleNamespace(CodeRefsFrom=lambda ea, flow: [15, 25, 35, 45]),
        ida_bytes=SimpleNamespace(prev_head=lambda ea, _: ea - 5),
        ida_ua=SimpleNamespace(insn_t=SimpleNamespace, decode_insn=decode, o_near=1),
        ida_idp=SimpleNamespace(is_call_insn=lambda insn: insn.call))
    assert check(52) == {(15, 50)}


@pytest.mark.parametrize('width,big_endian,expected', [
    (2, False, '0x5678'), (3, True, '0x785634'), (4, False, '0x12345678'),
    (6, False, '0xEF9012345678'), (6, True, '0x7856341290EF'),
    (8, False, '0x00CDEF9012345678'),
])
def test_struct_signed_float_array_and_pointer_values(width, big_endian, expected):
    definitions = [
        ('signed', 0, member_type(4, is_integral=True, is_signed=True)),
        ('unsigned', 4, member_type(4, is_integral=True)),
        ('float32', 8, member_type(4, is_floating=True)),
        ('float64', 12, member_type(8, is_floating=True)),
        ('array', 20, member_type(4)),
        ('pointer', 24, member_type(width, is_ptr=True)),
    ]
    members = [SimpleNamespace(name=name, begin=lambda offset=offset: offset * 8, type=tif)
               for name, offset, tif in definitions]
    values = {0: 0xfffffffe, 4: 0xfffffffe, 8: 0x3fc00000,
              12: 0xc004000000000000}

    class Tinfo:
        def get_named_type(self, *args): return True
        def get_udt_details(self, out): out.extend(members); return True

    reader = load_operation('api_types.py', 'read_struct', struct=struct,
        normalize_dict_list=lambda value: [value], parse_address=lambda value: int(value, 0),
        ida_typeinf=SimpleNamespace(tinfo_t=Tinfo, udt_type_data_t=list, BADSIZE=2**64 - 1),
        ida_ida=SimpleNamespace(inf_is_be=lambda: big_endian),
        read_int_bss_safe=lambda ea, size: values[ea - 0x1000],
        read_bytes_bss_safe=lambda ea, size: (b'ABCD' if ea == 0x1014 else
            bytes.fromhex('78 56 34 12 90 EF CD 00'))[:size])
    result = reader({'addr': '0x1000', 'struct': 'AuditRecord'})[0]
    fields = {m['name']: m['value'] for m in result['members']}
    assert fields == {'signed': '0xFFFFFFFE (-2)', 'unsigned': '0xFFFFFFFE (4294967294)',
                      'float32': '1.5', 'float64': '-2.5', 'array': '[41 42 43 44]',
                      'pointer': expected}


@pytest.mark.parametrize("big_endian,data", [(False, b"\x7d\x6b"), (True, b"\xf7\xff")])
def test_read_bitfield_spans_only_requested_bytes(big_endian, data):
    reads = []
    def memory(ea, size):
        reads.append((ea, size))
        return data
    read = load_operation("api_types.py", "_read_bitfield", read_bytes_bss_safe=memory,
                          ida_ida=SimpleNamespace(inf_is_be=lambda: big_endian))
    assert read(0x1001, 3, 6, False) == "0x2F (-17)"
    assert read(0x1001, 3, 6, True) == "0x2F (47)"
    assert read(0x1004, 32, 0, True) is None
    assert reads == [(0x1001, 2), (0x1001, 2)]


def test_declaring_stack_variable_uses_reported_frame_offset():
    function = object()
    declared = []
    supplied_type = member_type(4)
    frame = SimpleNamespace(get_func_frame=lambda tif, fn: True,
        soff_to_fpoff=lambda fn, offset: offset - 0x30,
        define_stkvar=lambda fn, name, displacement, tif:
            declared.append((fn, name, displacement, tif)) or True)
    declare = load_operation('api_stack.py', 'declare_stack',
        normalize_dict_list=lambda value: [value], parse_address=lambda value: int(value, 0),
        idaapi=SimpleNamespace(get_func=lambda ea: function, BADADDR=2**64 - 1),
        ida_typeinf=SimpleNamespace(tinfo_t=lambda: SimpleNamespace(get_udt_details=lambda members: True),
                                    udt_type_data_t=list), ida_frame=frame,
        get_type_by_name=lambda name: supplied_type)
    result = declare({'addr': '0x401000', 'offset': '0x28', 'name': 'saved_result', 'ty': 'int'})
    assert result == [{'addr': '0x401000', 'name': 'saved_result', 'ok': True}]
    assert declared == [(function, 'saved_result', -8, supplied_type)]


def test_resource_preserves_subbyte_positions():
    members = [SimpleNamespace(name="a", offset=0, size=3, type="bits"),
               SimpleNamespace(name="b", offset=3, size=2, type="bits")]
    tif = SimpleNamespace(get_named_type=lambda *args: True, is_udt=lambda: True,
                          get_size=lambda: 1, get_udt_details=lambda u: u.extend(members) or True)
    read = load_operation("api_resources.py", "struct_name_resource", StructureDefinition=dict,
                          StructureMember=dict, ida_typeinf=SimpleNamespace(
                              tinfo_t=lambda: tif, udt_type_data_t=list))
    rows = read("Bits")["members"]
    assert [(r["offset"], r["size"], r["bit_offset"], r["bit_size"]) for r in rows] == [
        ("0x0", "0x0", 0, 3), ("0x0", "0x0", 3, 2)]


def test_union_requires_current_expression_id_before_mutating():
    cf = SimpleNamespace(entry_ea=16)
    row = {"expression_id": "current", "members": [{"index": 0}], "selected": 0, "line": "a.x"}
    select = load_operation("api_types.py", "union_selection", parse_address=int,
                            decompile_checked=lambda ea, *, fresh: cf if fresh else None,
                            _union_accesses=lambda cf, ea: [(row, "key", [0], [1])])
    assert select("16")["expressions"] == [row]
    assert "error" in select("16", "stale", 0)
    assert "error" in select("16", "current", 2)
    assert select("16", "current", 0) == {"changed": False, "line": "a.x"}
