"""Regressions reproduced through MCP on IDA 9.2 / HD_Launcher.

Load the actual operations without starting IDA; the SDK double deliberately
offers only the compiled-pattern overload available in the observed runtime.
"""
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest


def load_operations(**overrides):
    path = Path(__file__).parents[1] / 'src/ida_multi_mcp/ida_mcp/api_analysis.py'
    names = {'_compile_search_pattern', '_bin_search_address', 'find_bytes', 'find',
             'insn_query', '_scan_insn_ranges', 'export_funcs', 'decompile', 'analyze_batch', 'analysis_snapshot',
             '_pack_snapshot', '_snapshot_difference'}
    nodes = [ast.ImportFrom(module='__future__', names=[ast.alias(name='annotations')], level=0)]
    for node in ast.parse(path.read_text(encoding='utf-8')).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            node.decorator_list = []
            nodes.append(node)
    ns = {'__name__': 'audit_operations'}
    exec('from __future__ import annotations\nfrom itertools import islice\nimport re, ast', ns)
    ns.update(overrides)
    tree = ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[]))
    exec(compile(tree, str(path), 'exec'), ns)
    return SimpleNamespace(**ns)


@pytest.fixture
def search_sdk():
    memory = b'\x90HD_LauncherNative.dll\0\x90HD_LauncherNative.dll\0'
    bad = 0xFFFFFFFFFFFFFFFF
    class Patterns(list):
        push_back = list.append
    def search(start, end, compiled, flags):
        assert flags & 2, 'MCP scans must not show IDA search progress dialogs'
        spec = compiled[0]
        pattern = [byte if spec.mask[i] else None for i,byte in enumerate(spec.bytes)]
        for ea in range(start, min(end, len(memory)) - len(pattern) + 1):
            if all(byte is None or byte == memory[ea+i] for i, byte in enumerate(pattern)):
                return ea, 0
        return bad, 0
    def forbidden_parser(*args):
        raise AssertionError('The interactive SDK pattern parser must never be called')
    sdk = SimpleNamespace(compiled_binpat_vec_t=Patterns, compiled_binpat_t=SimpleNamespace,
                          parse_binpat_str=forbidden_parser,
                          bin_search=search, BIN_SEARCH_FORWARD=1, BIN_SEARCH_NOSHOW=2)
    return load_operations(ida_bytes=sdk, idaapi=SimpleNamespace(BADADDR=bad),
        compat=SimpleNamespace(inf_get_min_ea=lambda:0, inf_get_max_ea=lambda:len(memory)),
        ida_kernwin=SimpleNamespace(user_cancelled=lambda:False),
        normalize_list_input=lambda x:x if isinstance(x,list) else [x])


def test_byte_search_handles_ida9_tuple_and_wildcards(search_sdk):
    result = search_sdk.find_bytes('48 44 ?? 4C', limit=1)[0]
    assert result['matches'] == ['0x1']
    assert result['cursor'] == {'next':1}
    page = search_sdk.find_bytes('48 44 ?? 4C', limit=1, offset=1)[0]
    assert page['matches'] == ['0x18']
    assert page['cursor'] == {'done':True}


def test_string_search_uses_supported_compiled_overload(search_sdk, monkeypatch):
    # find() imports its batch limit lazily; retain a minimal module rather than
    # importing IDAPython's package outside IDA.
    import sys, types
    utils = types.ModuleType('audit_operations.utils')
    utils.MAX_BATCH_SIZE = 100
    # Its relative import is resolved from the loader namespace below.
    search_sdk.find.__globals__['__package__'] = 'audit_operations'
    monkeypatch.setitem(sys.modules, 'audit_operations.utils', utils)
    result = search_sdk.find('string', 'HD_LauncherNative.dll', limit=1)[0]
    assert result['matches'] == ['0x1']
    assert result['error'] is None


def test_invalid_byte_pattern_is_an_error_not_an_empty_success(search_sdk):
    result = search_sdk.find_bytes('not a byte pattern')[0]
    assert result['error']
    assert result['matches'] == []


@pytest.mark.parametrize('pattern', ['', 'GG', '0x41', '"unterminated', 'AA, BB'])
def test_malformed_patterns_are_rejected_without_using_ida_parser(search_sdk, pattern):
    result = search_sdk.find_bytes(pattern)[0]
    assert result['matches'] == [] and result['error']


def test_utf16_and_escaped_quotes_compile_without_interactive_parser(search_sdk):
    compile_pattern = search_sdk.find_bytes.__globals__['_compile_search_pattern']
    assert compile_pattern('L"Привет 🎮"')[0].bytes == 'Привет 🎮'.encode('utf-16le')
    assert compile_pattern(r'"a\"b" ??')[0].bytes == b'a"b\0'
    assert compile_pattern(r'"a\"b" ??')[0].mask == b'\xff\xff\xff\0'


def test_quoted_unicode_pattern_keeps_commas_and_quotes(search_sdk):
    pattern='"Привет, мир — 🎮"'
    def forbidden_normalizer(value):
        raise AssertionError('A byte pattern must not be split as a comma-separated list')
    search_sdk.find_bytes.__globals__['normalize_list_input']=forbidden_normalizer
    result=search_sdk.find_bytes(pattern)[0]
    assert result['pattern']==pattern
    assert 'error' not in result
    compiled=search_sdk.find_bytes.__globals__['_compile_search_pattern'](pattern)
    assert compiled[0].bytes=='Привет, мир — 🎮'.encode('utf-8')


def test_instruction_query_calls_scanner_and_paginates():
    insns = {0x1000:'call', 0x1001:'mov', 0x1002:'call', 0x1003:'ret'}
    operations = load_operations(
        normalize_dict_list=lambda x:x if isinstance(x,list) else [x],
        _resolve_insn_scan_ranges=lambda p,allow_broad:([(0x1000,0x1004)],None),
        _decode_insn_at=lambda ea:insns.get(ea), _insn_mnem=lambda insn:insn,
        ida_bytes=SimpleNamespace(get_flags=lambda ea: 1, is_code=bool),
        _next_head=lambda ea,end:ea+1,
        compact_whitespace=lambda x:x, get_function=lambda ea,raise_error:None,
        idaapi=SimpleNamespace(BADADDR=-1,is_loaded=lambda ea:True),
        idc=SimpleNamespace(GetDisasm=lambda ea:insns[ea]))
    result = operations.insn_query({'mnem':'call','count':1})[0]
    assert 'error' not in result
    assert [item['addr'] for item in result['matches']] == ['0x1000']
    assert result['more'] is True
    result = operations.insn_query({'mnem':'call','count':1,'offset':1})[0]
    assert [item['addr'] for item in result['matches']] == ['0x1002']
    assert result['more'] is False

def test_decompile_windows_use_one_based_lines_and_exact_addresses():
    source = "head\nneedle A\nbody\nneedle B\nend"
    items = [SimpleNamespace(ea=50), SimpleNamespace(ea=50)]
    cf = SimpleNamespace(treeitems=items, get_pseudocode=lambda: None,
                         find_item_coords=lambda item: (0, 3))
    def render(ea, *, fresh, line_addresses, raise_errors):
        assert raise_errors
        if line_addresses is not None:
            line_addresses.update({1: 50, 3: 50})
        return source if fresh else "stale"

    api = load_operations(decompile_function_safe=render, DecompilationError=RuntimeError,
                          parse_address=lambda value, **kw: int(value), ida_hexrays=SimpleNamespace(decompile=lambda ea: cf))
    assert api.decompile("40") == {"addr": "40", "code": source}
    window = api.decompile("40", match="needle", occurrence=2, context_lines=1)
    assert window == {"addr": "40", "code": "body\nneedle B\nend", "total_lines": 5,
                      "matching_lines": 2, "first_line": 3, "match_line": 4}
    mapped = api.decompile("40", at_ea="50", context_lines=0)
    assert mapped["code"] == "needle A" and mapped["matching_lines"] == 2
    assert api.decompile("40", at_ea="50", context_lines=0, occurrence=2)["code"] == "needle B"
    assert api.decompile("40", at_ea="51")["matching_lines"] == 0
    assert api.decompile("40", match="needle", occurrence=3)["code"] == ""
    assert "error" in api.decompile("40", match="needle", at_ea="50")

def test_batch_warning_failures_and_snapshot_baseline(monkeypatch):
    import sys

    context = {}
    module = SimpleNamespace(_get_python_context=lambda token: context)
    monkeypatch.setitem(sys.modules, "review.api_python", module)
    import json
    import zlib
    sections = {"locals": {"10:11:r1": [dict(type="old", definition="0x11")]}}
    def review(addr):
        if addr == "missing":
            raise ValueError("No function")
        return SimpleNamespace(entry_ea=int(addr, 16))

    api = load_operations(__package__="review", _review_cfunc=review,
                          _function_warnings=lambda cf: [], normalize_list_input=lambda x: x,
                          json=json, zlib=zlib,
                          _snapshot_function=lambda cf, cache: {k: api._pack_snapshot(v) for k,v in sections.items()},
                          CancelledError=KeyboardInterrupt)
    report = api.analyze_batch(["0x10", "missing"], warnings_only=True)[0]
    assert report == {"requested": 2, "checked": 1, "functions_with_warnings": [],
                      "errors": [{"addr": "missing", "error": "No function"}]}
    assert api.analysis_snapshot("capture", "ctx", ["0x10"])["captured"]
    assert not api.analysis_snapshot("capture", "ctx", ["missing"])["captured"]
    assert api.analysis_snapshot("compare", "ctx")["changed"] == []
    sections["locals"]["10:11:r1"][0]["type"] = "new"
    for _ in range(2):
        report = api.analysis_snapshot("compare", "ctx")
        assert report["changed"] == [{"addr": "0x10", "sections": ["locals"]}]
    detail = api.analysis_snapshot("details", "ctx", ["0x10"])["changed"][0]["details"]
    delta = detail["locals"]["10:11:r1"]
    assert delta == {"before": [{"definition": "0x11", "type": "old"}],
                     "after": [{"definition": "0x11", "type": "new"}]}
