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
