"""Regression for IDB-local type ordinals, dependent types and repeat transfers."""
import shutil

from test_decomp_scan_gui import build, live_session, pytestmark


def test_transfer_named_dependencies_across_type_ordinals(build, tmp_path):
    source_dll = build("decomp_round")
    target_dll = tmp_path / "second.dll"
    shutil.copyfile(source_dll, target_dll)
    saved = tmp_path / "transfer-result.i64"
    with live_session(source_dll) as source, live_session(target_dll) as target:
        ea = source.exports["round_remainder"]
        ta = target.exports["round_remainder"]
        source.declare("enum TransferMode { transferRed=2, transferBlue=7 };",
                       "union TransferWord { unsigned word; char bytes[4]; };",
                       "struct TransferPart { TransferMode mode; TransferWord payload; };",
                       "struct TransferBox { TransferPart pair[2]; };")
        target.declare("struct OrdinalPadding { short a, b; };",
                       "enum TransferMode { transferRed=2, transferBlue=7 };")
        plan = source.call("transfer_functions", action="match", source_instance=source.instance,
                           target_instance=target.instance)["plan_id"]
        args = dict(plan_id=plan, source_addr=ea, target_addr=ta, metadata={"types": ["TransferBox"]})
        def transfer(action):
            return source.call("transfer_functions", action=action, **args)["metadata"]
        preview = transfer("preview")
        assert preview["types"]["TransferPart"] == "pending"
        assert preview["types"]["TransferMode"] == "unchanged"
        assert target.python("import ida_typeinf as t\nprint(t.get_type_ordinal(None,'TransferBox'))") == "0"
        assert transfer("apply")["types"]["TransferBox"] == "applied"
        assert set(transfer("apply")["types"].values()) == {"unchanged"}
        source.declare("struct TransferCollision { unsigned x; };")
        target.declare("struct TransferCollision { float y; };")
        args["metadata"] = {"types": ["TransferCollision"]}
        assert transfer("apply")["types"] == {"TransferCollision": "conflict"}
        assert target.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as reloaded:
        assert reloaded.python("import ida_typeinf as t\n"
                               "s=t.get_idati().get_named_type('TransferPart')\n"
                               "print([(m.name,str(m.type)) for m in s.iter_udt()])") == (
                                   "[('mode', 'TransferMode'), ('payload', 'TransferWord')]")
        assert reloaded.python("import ida_typeinf as t\nprint(t.get_idati().get_named_type('TransferBox').get_size())") == "16"


def test_transfer_local_and_relocated_global(build, tmp_path):
    dll = build("decomp_evidence")
    copy = tmp_path / "other.dll"
    shutil.copyfile(dll, copy)
    with live_session(dll) as src, live_session(copy) as dst:
        a, b = src.exports["read_word"], dst.exports["read_word"]
        def argument(client, addr):
            return next(row for row in client.call("list_locals", addr=addr)["locals"] if row["argument"])
        lvar = argument(src, a)["local_id"]
        other = argument(dst, b)["local_id"]
        src.declare("enum TransferIndex { IndexZero=0, IndexTwo=2 };")
        src.edit("set_type", edits={"kind": "local", "addr": a, "local_id": lvar, "ty": "TransferIndex"})
        def rename(client, addr, key, name):
            result = client.call("rename", batch={"local": {"func_addr": addr, "old": key, "new": name}})
            assert result["local"][0]["ok"]
        rename(src, a, lvar, "inventoryIndex")
        for client, ea in [(src, 0x8000), (dst, 0x9000)]:
            client.python(f"import ida_segment,ida_bytes\nassert ida_segment.add_segm(0,{ea},{ea+128},'vars','DATA')\n"
                          f"assert ida_bytes.create_dword({ea},4)")
        src.python("import idc\nassert idc.set_name(0x8000,'inventorySlot') and idc.SetType(0x8000,'TransferIndex')")
        for client in (src, dst):
            assert client.call("analysis_wait", timeout_sec=60)["finished"]
        key = src.call("transfer_functions", action="match", source_instance=src.instance,
                       target_instance=dst.instance)["plan_id"]
        args = dict(plan_id=key, source_addr=a, target_addr=b, metadata={
            "locals": True, "globals": [{"source": "0x8000", "target": "0x9000"}]})
        preview = src.call("transfer_functions", action="preview", **args)["metadata"]
        row = next(r for r in preview["locals"] if r["source"] == lvar)
        assert row["target"] == other and row["fields"] == {"name": "pending", "type": "pending"}
        edits = src.call("transfer_functions", action="apply", **args)["metadata"]
        assert edits["globals"][0]["fields"] == {"name": "applied", "type": "applied"}
        observed = argument(dst, b)
        assert (observed["name"], observed["type"]) == ("inventoryIndex", "TransferIndex")
        rename(dst, b, other, "keepIndex")
        args["metadata"]["locals"] = [{"source": lvar, "target": other}]
        row, = src.call("transfer_functions", action="apply", **args)["metadata"]["locals"]
        assert row["fields"] == {"name": "conflict", "type": "unchanged"}
        rename(src, a, lvar, "v123")
        row, = src.call("transfer_functions", action="preview", **args)["metadata"]["locals"]
        assert set(row["values"]) == {"type"}

        rejected = src.call("rename", batch={"local": {"func_addr": a, "old": lvar, "new": "int[9]"}})
        assert not rejected["local"][0]["ok"] and "square brackets" in rejected["local"][0]["error"]
        assert argument(src, a)["name"] == "v123"

        # An older IDB can already contain a declaration in its saved name.
        src.python(f"""import ida_hexrays as h
cf = h.decompile({a})
cf.get_pseudocode()
var = next(v for v in cf.get_lvars() if v.name == 'v123')
entry = h.lvar_saved_info_t()
entry.ll = h.lvar_locator_t(var.location, var.defea)
entry.name = 'int[9]'
assert h.modify_user_lvar_info({a}, h.MLI_NAME, entry)
h.mark_cfunc_dirty({a})
""")
        findings = src.scan(addrs=a, kinds="argument_name")["findings"]
        assert any("int[9]" in f["evidence"] and f["status"] == "defect" for f in findings)
        row, = src.call("transfer_functions", action="apply", **args)["metadata"]["locals"]
        assert row["fields"] == {"type": "unchanged"} and argument(dst, b)["name"] == "keepIndex"
        # This argument inherits the bad spelling even without its saved name.
        clear = src.call("rename", batch={"local": {"func_addr": a, "old": lvar, "new": ""}})
        assert not clear["local"][0]["ok"] and "still renders" in clear["local"][0]["error"]
        rename(src, a, lvar, "sourceIndex")
        restored = argument(src, a)
        assert restored["name"] == "sourceIndex" and restored["type"] == "TransferIndex"
