"""Live tests of database settings and decompiler session isolation."""

import shutil
from pathlib import Path

import pytest

from test_decomp_scan_gui import build, live_session, pytestmark


def test_call_analysis_failure_identifies_only_a_direct_callee(build):
    with live_session(build("decomp_evidence")) as client:
        # Both call sites omit the stack arguments required by their applied prototypes.
        client.python(r"""
import ida_bytes, ida_funcs, ida_nalt, ida_segment, ida_typeinf, ida_ua, idc
base = 0x32010000
assert ida_segment.add_segm(0, base, base + 0x1000, 'badcall_test', 'CODE')
def function(ea, code):
    ida_bytes.put_bytes(ea, code)
    end = ea + len(code)
    start = ea
    while ea < end:
        size = ida_ua.create_insn(ea)
        assert size > 0
        ea += size
    assert ida_funcs.add_func(start, end)

target = base + 0x100
function(target, bytes.fromhex("b8 01 00 00 00 c2 20 00"))
params = "(int,int,int,int,int,int,int,int)"
assert idc.SetType(target, "int __stdcall wants_words" + params + ";")
direct = base + 0x20
function(direct, b'\xe8' + (target - direct - 5).to_bytes(4, 'little') + b'\xc3')
indirect = base + 0x80
function(indirect, bytes.fromhex("ff d0 c3"))
tif = ida_typeinf.tinfo_t()
assert ida_typeinf.parse_decl(tif, None, "int (__stdcall *fn)" + params + ";", ida_typeinf.PT_SIL)
assert ida_nalt.set_op_tinfo(indirect, 0, tif)
""")
        badcall = int(client.python("import ida_hexrays as h\nprint(h.MERR_BADCALL)"))
        for addr in ("0x32010020", "0x32010080"):
            result = client.call_result("decompile", addr=addr)
            assert result["code"] is None and result["error"]
            failure = result["failure"]
            assert failure["code"] == badcall and failure["ea"] == addr
            assert failure["instruction"].startswith("call") and failure["reason"]
            if addr == "0x32010020":
                callee = failure["direct_callee"]
                assert callee["addr"] == "0x32010100" and "__stdcall" in callee["prototype"]
            else:
                assert "direct_callee" not in failure


def test_masked_stack_update_requires_equal_masks(build):
    with live_session(build("decomp_evidence")) as client:
        client.python(r"""
import ida_segment, ida_bytes, ida_funcs, ida_ua, idc
base = 0x32020000
assert ida_segment.add_segm(0, base, base + 0x1000, "masked_word", "CODE")
for start, mask in [(base, "ff03"), (base + 0x80, "ff07")]:
    # Store the XOR update in the low word, set the high word and return both.
    code = bytes.fromhex("55 8bec 83ec04 668b4508 663345fc 6625ff03 663345fc 6625"
                         + mask + " 668945fc 66c745fe3412 8b45fc c9 c3")
    ida_bytes.put_bytes(start, code)
    ea = start
    while ea < start + len(code):
        size = ida_ua.create_insn(ea)
        assert size > 0
        ea += size
    assert ida_funcs.add_func(start, ea)
    assert idc.SetType(start, "unsigned __cdecl pack(int x);")
""")
        for enabled in (0, 1, 0):
            client.call("ida_settings", action="set", name="MCP_FOLD_MASKED_XOR", value=enabled)
            matching = client.call_result("decompile", addr="0x32020000")["code"]
            different = client.call_result("decompile", addr="0x32020080")["code"]
            assert ("^" in matching) == (enabled == 0)
            assert "^" in different


def test_settings_size_limit_and_isolation(build, tmp_path):
    dll = build("decomp_evidence")
    other = tmp_path / "settings-peer.dll"
    shutil.copyfile(dll, other)
    with live_session(dll) as first, live_session(other) as peer:
        seed = """import ida_bytes, ida_funcs, ida_segment, ida_ua
ea = 0x32000000
assert ida_segment.add_segm(0, ea, ea + 0x2000, 'size_test', 'CODE')
ida_bytes.put_bytes(ea, b'\\x90' * 2048 + b'\\xc3')
for address in range(ea, ea + 2049):
    assert ida_ua.create_insn(address)
assert ida_funcs.add_func(ea, ea + 2049)
"""
        first.python(seed)
        peer.python(seed)
        for client in (first, peer):
            assert client.call("decompile", addr="0x32000000")["code"]
        rows = first.call("ida_settings")["settings"]
        fold = "MCP_FOLD_MASKED_XOR"
        assert first.call("ida_settings", action="get", name=fold)["value"] == 0
        assert first.call("ida_settings", action="set", name=fold, value=1)["value"] == 1
        assert peer.call("ida_settings", action="get", name=fold)["value"] == 0
        size = next(setting for setting in rows if setting["name"] == "MAX_FUNCSIZE")
        assert size["unit"] == "KiB" and size["value_source"] == "unavailable"

        def set_limit(limit):
            return first.call("ida_settings", action="set", name="MAX_FUNCSIZE", value=limit)

        assert set_limit(1)["value"] == 1
        failed = first.call_result("decompile", addr="0x32000000")
        assert failed["code"] is None and "MAX_FUNCSIZE" in failed["error"] and "3 KiB" in failed["error"]
        details = failed["failure"]
        assert details["code"] == int(first.python("import ida_hexrays as h\nprint(h.MERR_FUNCSIZE)"))
        assert details["reason"] and "direct_callee" not in details
        assert first.python("import ida_hexrays as h\nf=h.hexrays_failure_t()\n"
                            "print(h.decompile(0x32000000,f) is None, f.code==h.MERR_FUNCSIZE)") == "True True"
        assert peer.call("decompile", addr="0x32000000")["code"]
        assert peer.call("ida_settings", action="get", name="MAX_FUNCSIZE")["value"] is None
        assert set_limit(4)["value_source"] == "last_applied_by_mcp"
        assert first.call("decompile", addr="0x32000000")["code"]
        orig = peer.call("ida_settings", action="get", name="IDA_XREFNUM")["value"]
        value = (orig + 1) % 256
        first.call("ida_settings", action="set", name="IDA_XREFNUM", value=value)
        assert first.python("import ida_ida\nprint(ida_ida.inf_get_xrefnum())") == str(value)
        assert peer.call("ida_settings", action="get", name="IDA_XREFNUM")["value"] == orig
        for name, new_value in (("RIGHT_MARGIN", 96), ("MAX_STRLIT_LENGTH", 256),
                                ("IDA_INDENT", 8), ("IDA_CMT_INDENT", 32)):
            reply = first.call("ida_settings", action="set", name=name, value=new_value)
            assert reply["value"] == new_value
            assert first.call("ida_settings", action="get", name=name) == reply
        with pytest.raises(AssertionError, match="requires an integer"):
            set_limit(0)
        db = Path(first.python("import idc\nprint(idc.get_idb_path())"))
        first.call("idb_save")
    with live_session(db) as reopened:
        assert reopened.call("ida_settings", action="get", name="IDA_XREFNUM")["value"] == value
        assert reopened.call("ida_settings", action="get", name=fold)["value"] == 1
        assert reopened.call("ida_settings", action="set", name=fold, value=0)["value"] == 0
        assert reopened.call("ida_settings", action="get", name="MAX_FUNCSIZE")["value"] is None
