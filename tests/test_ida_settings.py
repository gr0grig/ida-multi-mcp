"""Live tests of database settings and decompiler session isolation."""

import shutil
from pathlib import Path

import pytest

from test_decomp_scan_gui import build, live_session, pytestmark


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
        size = next(setting for setting in rows if setting["name"] == "MAX_FUNCSIZE")
        assert size["unit"] == "KiB" and size["value_source"] == "unavailable"

        def set_limit(limit):
            return first.call("ida_settings", action="set", name="MAX_FUNCSIZE", value=limit)

        assert set_limit(1)["value"] == 1
        with pytest.raises(AssertionError, match="MAX_FUNCSIZE.*3 KiB"):
            first.call("decompile", addr="0x32000000")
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
        assert reopened.call("ida_settings", action="get", name="MAX_FUNCSIZE")["value"] is None
