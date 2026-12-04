"""Headless regressions from the HD_MCR recovery field log."""
import pytest

from test_decomp_scan_gui import build, live_session, pytestmark


def test_global_preview_reports_each_reference_without_retyping(build):
    with live_session(build("decomp_evidence")) as c:
        base = 0x30000000
        c.python(f"""import ida_bytes as b, ida_segment as s, ida_xref as x, ida_name as n
assert s.add_segm(0,{base},{base}+0x2000,"table_test","DATA")
for p in ({base},{base}+4,{base}+8):
    assert b.create_dword(p,4)
    assert x.add_dref(p,{base}+64+p-{base},x.dr_O|x.XREF_USER)
assert n.set_name({base}+4,'second_slot',n.SN_NOWARN)
assert b.set_cmt({base}+4,'slot comment',False)
""")
        c.declare("typedef unsigned SlotTable[3];")
        edit = dict(kind="global", addr=hex(base), ty="SlotTable", preview=True)
        row, = c.call("set_type", edits=edit)
        assert row["physical_size"] == 4 and row["requested_size"] == 12
        middle = next(item for item in row["items"] if item["addr"] == hex(base + 4))
        assert middle["name"] == "second_slot" and middle["comments"] == ["slot comment"]
        assert middle["outgoing"][0]["to"] == hex(base + 68)
        assert middle["outgoing_owner_after_merge"] == hex(base)
        assert c.python(f"import ida_bytes as b\nprint(b.get_item_size({base}), b.get_item_head({base}+4))") == f"4 {base+4}"
