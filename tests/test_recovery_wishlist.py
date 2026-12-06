"""Headless regressions from the HD_MCR recovery field log."""
import pytest

from test_decomp_scan_gui import build, live_session, pytestmark


def test_enum_upsert_signed_retry(build):
    with live_session(build("decomp_evidence")) as c:
        c.declare("enum RetryCode : signed short { RetryBase = -1 };")
        enum_state = ("import ida_typeinf as t\nf=t.tinfo_t(); f.get_named_type(None,'RetryCode')\n"
                      "print(f.get_size(), f.is_signed())")
        assert c.python(enum_state) == "2 True"
        c.python("import ida_segment as s, ida_bytes as b, idc\n"
                 "assert s.add_segm(0,0x31000000,0x31001000,'enum_retry','DATA')\n"
                 "b.patch_word(0x31000000,0xffff); assert b.create_word(0x31000000,2)\n"
                 "assert idc.op_enum(0x31000000,0,idc.get_enum('RetryCode'),0)")
        rendered = "import idc\nprint(idc.generate_disasm_line(0x31000000,0))"
        assert "RetryBase" in c.python(rendered)

        def upsert(name, value):
            row, = c.call("enum_upsert", queries=dict(
                name="RetryCode", members=[dict(name=name, value=value)]))
            return row["members"][0]

        assert upsert("RetryDenorm", -2)["created"]
        for value in (-2, 65534):
            assert upsert("RetryDenorm", value)["skipped"]
        for value in (-3, -65538, 131070):
            assert "conflict" in upsert("RetryDenorm", value)["error"].lower()
        assert "conflict" in upsert("RetryAlias", -2)["error"].lower()
        assert upsert("RetryDenorm", -2)["skipped"]
        assert c.python(enum_state) == "2 True"
        assert "RetryBase" in c.python(rendered)
        fresh = dict(name="RetryFlags", bitfield=True, members=[dict(name="RetryFlagA", value=1)])
        row, = c.call("enum_upsert", queries=fresh)
        assert row["members"][0]["created"]
        row, = c.call("enum_upsert", queries=fresh)
        assert row["members"][0]["skipped"]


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


@pytest.mark.parametrize("as_array", [False, True])
def test_global_aggregate_retains_callback_slot_references(build, tmp_path, as_array):
    base = 0x30000000
    saved = tmp_path / "callbacks.i64"
    with live_session(build("decomp_evidence")) as c:
        targets = list(c.exports.values())[:2]
        c.declare("typedef int (__cdecl *CallbackSlot)(void);",
                  "struct CallbackPair { CallbackSlot first, second; };")
        c.python(f"""import ida_auto, ida_bytes as b, ida_segment as s, ida_offset as o, idc
assert s.add_segm(0,{base},{base}+0x1000,'callback_slots','DATA')
assert s.set_segm_addressing(s.getseg({base}),1)
for slot,target in zip(({base},{base}+4),{targets!r}):
    b.put_bytes(slot,int(target,16).to_bytes(4,'little'))
    assert b.create_dword(slot,4)
    assert o.op_plain_offset(slot,0,0)
assert idc.set_cmt({base}+4,'second callback',0)
ida_auto.plan_and_wait({base},{base}+8)
""")
        inspect = f"""import idautils, idc, ida_bytes as b
for slot in ({base},{base}+4):
    refs = [hex(t) for t in idautils.DataRefsFrom(slot)]
    print(hex(b.get_item_head(slot)), refs, idc.get_cmt(slot,0))
"""
        before = c.python(inspect)
        assert all(addr in before for addr in targets), (before, targets)
        edit = dict(kind="global", addr=hex(base), ty="CallbackSlot[2]" if as_array else "CallbackPair")
        for _ in range(2):
            row, = c.call("set_type", edits=edit)
            assert row["ok"] and row["preserved_reference_at"] == hex(base)
            assert (row["physical_size"], row["declared_size"]) == (4,8)
            assert c.python(inspect) == before
        assert c.call("idb_save",path=str(saved))["ok"]
    with live_session(saved) as c:
        assert c.python(inspect) == before
        assert "Callback" in c.python(f"import idc\nprint(idc.get_type({base}))")


def test_cached_reader_uses_new_global_member(build):
    with live_session(build("decomp_evidence")) as c:
        reader = c.exports["fetch_limit"]
        c.declare("struct ReaderConfig { int flags; int limit; };")
        c.python("""import ida_segment, ida_bytes, ida_name
assert ida_segment.add_segm(0,0x2ffff000,0x30001000,'reader_config','DATA')
assert ida_bytes.create_dword(0x2ffffffc,4)
assert ida_bytes.create_dword(0x30000000,4)
assert ida_name.set_name(0x2ffffffc,'reader_config_data',ida_name.SN_NOWARN)
""")
        render = f"import ida_hexrays as h\nprint(str(h.decompile({reader})))"
        assert "reader_config_data.limit" not in c.python(render)
        assert c.python(f"import ida_hexrays as h\nprint(h.has_cached_cfunc({reader}))") == "True"
        c.edit("set_type", edits=dict(kind="global", addr="0x2ffffffc", ty="ReaderConfig"))
        assert "reader_config_data.limit" in c.python(render)


def test_cached_reader_uses_completed_record(build):
    with live_session(build("decomp_evidence")) as c:
        reader = c.exports["single_field"]
        c.declare("struct PendingReaderLayout;")
        c.types(single_field="int __cdecl f(struct PendingReaderLayout *value)")
        render = f"import ida_hexrays as h\nprint(str(h.decompile({reader})))"
        assert "value->limit" not in c.python(render)
        assert c.python(f"import ida_hexrays as h\nprint(h.has_cached_cfunc({reader}))") == "True"
        c.declare("struct PendingReaderLayout { int flags; int limit; };")
        assert "value->limit" in c.python(render)


def test_pointer_declaration_over_larger_struct_reports_physical_item(build):
    with live_session(build("decomp_evidence")) as c:
        c.declare("struct CursorOwner { int first; int second; int third; };")
        c.python("import ida_segment as s, idc\n"
                 "assert s.add_segm(0,0x31000000,0x31001000,'owner_test','DATA')\n"
                 "assert idc.SetType(0x31000000,'struct CursorOwner')")
        edit = dict(kind="global", addr="0x31000000", ty="CursorOwner *")
        row, = c.call("set_type", edits=edit)
        assert row["ok"] and row["declared_size"] == 4
        assert row["physical_size"] == 12 and "preview=true" in row["warning"]
        row, = c.call("set_type", edits=dict(edit, preview=True))
        assert (row["declared_size"], row["physical_size"]) == (4, 12)


def test_global_array_dimensions_survive_retry_and_reopen(build, tmp_path):
    saved = tmp_path / "arrays.i64"
    cases = [(0x31000000, "char[32][1024]", 32768),
             (0x31008000, "unsigned short[2][3][4]", 48)]

    def verify(client, ea, declaration, size):
        state = client.python(
            "import ida_bytes, ida_nalt, ida_typeinf as t\n"
            "actual = t.tinfo_t()\n"
            f"assert ida_nalt.get_tinfo(actual, {ea})\n"
            f"print(actual.equals_to(t.tinfo_t({declaration!r})), ida_bytes.get_item_size({ea}))"
        )
        assert state == f"True {size}"

    with live_session(build("decomp_evidence")) as c:
        c.python("import ida_segment\nassert ida_segment.add_segm(0,0x31000000,0x31009000,'arrays','DATA')")
        for ea, declaration, size in cases:
            for _ in range(2):
                row, = c.call("set_type", edits=dict(kind="global", addr=hex(ea), ty=declaration))
                assert row["ok"] and row["declared_size"] == row["physical_size"] == size, row
                verify(c, ea, declaration, size)
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        for ea, declaration, size in cases:
            verify(c, ea, declaration, size)


def test_atomic_direct_callsite_types_preview_rollback_and_reopen(build, tmp_path):
    saved = tmp_path / "direct.i64"
    with live_session(build("decomp_callsite")) as c:
        c.declare("typedef int (__cdecl *WishUnary)(int);")
        entry = c.exports["grouped_calls"]
        sites = c.python(f"import idautils,idc\nprint(' '.join(hex(e) for e in idautils.FuncItems({entry}) if idc.print_insn_mnem(e)=='call'))").split()
        assert len(sites) == 2
        edits = [dict(kind="callsite", addr=site, ty="WishUnary") for site in sites]
        # The direct entry returns a signed int. Only these calls return unsigned.
        for site in sites:
            entry = c.python(f"import idautils\nprint(hex(next(idautils.CodeRefsFrom({site}, False))))")
            c.edit("set_type", edits=dict(kind="function", addr=entry, signature="int __cdecl f(int x)"))
        c.declare("typedef unsigned (__cdecl *WishUnsignedUnary)(int);")
        edits = [dict(e, ty="WishUnsignedUnary") for e in edits]
        c.types(separate_caller="int __cdecl f(int controlValue)")
        original = c.code("separate_caller")
        def stored():
            return c.python("import ida_nalt as n,ida_typeinf as t\nprint([n.get_op_tinfo(t.tinfo_t(),e,0) for e in "+str([int(s,16) for s in sites])+"])")
        before = stored()
        preview = c.call("set_type", edits=[dict(e, preview=True) for e in edits], atomic_calls=True)
        assert all(r.get("ok") and not r["applied"] for r in preview), preview
        assert [r["ida_sp_delta"] for r in preview] == [0, 0]
        assert stored() == before
        rejected = c.call("set_type", edits=[edits[0], dict(edits[1], ty="int")], atomic_calls=True)
        assert all(not r["ok"] for r in rejected) and stored() == before
        # Model a misattributed stack cleanup on the second call, then fail
        # the SDK write after the first operand has been updated.
        c.python(f"import ida_frame, ida_bytes\n"
                 f"assert ida_frame.add_user_stkpnt(ida_bytes.get_item_end({sites[1]}), 4)")
        c.python("import ida_nalt as n\nn._wish_set = n.set_op_tinfo\n"
                 f"n.set_op_tinfo = lambda ea, op, ty: False if ea == {int(sites[1], 16)} else n._wish_set(ea, op, ty)")
        try:
            rejected = c.call("set_type", edits=edits, atomic_calls=True)
            assert all(not r["ok"] and "rejected" in r["error"] for r in rejected)
            assert [(r["addr"], r["ida_sp_delta"]) for r in rejected] == list(zip(sites, [0, 4]))
            assert stored() == before
        finally:
            c.python("import ida_nalt as n\nn.set_op_tinfo = n._wish_set\ndel n._wish_set")
            c.python(f"import ida_frame, ida_bytes, ida_funcs\n"
                     f"assert ida_frame.del_stkpnt(ida_funcs.get_func({sites[1]}), ida_bytes.get_item_end({sites[1]}))")
        applied = c.call("set_type", edits=edits, atomic_calls=True)
        assert all(r["ok"] and r["argument_count"] == 1 for r in applied), applied
        assert c.code("separate_caller") == original
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        assert stored() == "[True, True]"
        assert c.code("separate_caller") == original


def test_operand_member_path_signed_bias_and_reopen(build, tmp_path):
    saved = tmp_path / "operand.i64"
    with live_session(build("decomp_callsite")) as c:
        c.declare("struct WishInner { int first; int selected; };",
                  "struct WishOuter { int prefix; WishInner inner; };")
        addr = c.exports["biased_field"]
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) if idc.get_operand_type(e,1)==4 and idc.get_operand_value(e,1)==4)))")
        request = dict(addr=site, operand=1, struct="WishOuter", members=["inner", "selected"], delta=4)
        original = c.call("operand_offset", addr=site, operand=1)
        c.declare("union WishWords { unsigned short halves[4]; unsigned raw[2]; };")
        words = dict(addr=site, operand=1, struct="WishWords", members=["halves[2]"])
        array_preview = c.call("operand_offset", **words, action="preview")
        assert "halves" in array_preview["after"]["expression"]
        assert len(array_preview["after"]["path_ids"]) == 2
        with pytest.raises(AssertionError, match="out of bounds"):
            c.call("operand_offset", **dict(words, members=["halves[4]"]), action="apply")
        with pytest.raises(AssertionError, match="do not select"):
            c.call("operand_offset", **dict(words, members=["halves[1]"]), action="apply")
        assert c.call("operand_offset", addr=site, operand=1) == original
        with pytest.raises(AssertionError, match="do not select"):
            c.call("operand_offset", **dict(request, delta=3), action="apply")
        preview = c.call("operand_offset", **request, action="preview")
        assert "selected" in preview["after"]["expression"] and preview["after"]["delta"] == 4
        assert c.call("operand_offset", addr=site, operand=1) == original
        applied = c.call("operand_offset", **request, action="apply")
        assert applied["applied"] and c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        assert c.call("operand_offset", addr=site, operand=1) == applied["after"]


def test_extra_return_register_requires_callee_and_caller_evidence(build):
    with live_session(build("decomp_return_results")) as c:
        c.types(two_results="int __cdecl f(int value)", scratch_only="int __cdecl f(void)",
                preserved_ebx="int __cdecl f(void)")
        findings = c.scan(kinds="additional_result", addrs=[c.exports[n] for n in ("two_results", "scratch_only", "preserved_ebx")])["findings"]
        assert [(r["function"], r["subject"]) for r in findings] == [(c.exports["two_results"], "ecx")]
        assert "Direct call at" in findings[0]["evidence"]
        c.types(two_results="unsigned __int64 __usercall f@<ecx:eax>(int value)")
        assert not c.scan(kinds="additional_result", addrs=c.exports["two_results"])["findings"]
