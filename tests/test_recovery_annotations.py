"""Exercise persistent recovery annotations through the MCP server and IDA."""
import pytest

from test_decomp_scan_gui import build, live_session, pytestmark


def test_instruction_intrinsic_preview_apply_clear_reopen(build, tmp_path):
    saved = tmp_path / "intrinsic.i64"
    with live_session(build("decomp_evidence")) as c:
        addr = c.exports["cpu_features"]
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) if idc.print_insn_mnem(e)=='cpuid')))")
        c.declare("struct CpuRegs { unsigned a,b,c,d; };")
        decl = ("CpuRegs __usercall __spoils<> readCpu@<0:eax,4:ebx,8:ecx,12:edx>"
                "(unsigned leaf@<eax>,unsigned subleaf@<ecx>);")
        def edit(action, declaration=""):
            return c.call("set_instruction_intrinsic", addr=site, action=action, declaration=declaration)
        assert edit("inspect")["current"] is None
        assert "readCpu" in edit("preview", decl)["diff"]
        assert edit("inspect")["current"] is None
        assert edit("apply", decl)["changed"]
        assert not edit("apply", decl)["changed"]
        assert "readCpu(" in c.code("cpu_features")
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        assert c.call("set_instruction_intrinsic", addr=site)["current"]["name"] == "readCpu"
        assert c.call("set_instruction_intrinsic", addr=site, action="clear")["current"] is None
        assert "readCpu(" not in c.code("cpu_features")


def test_constant_annotation_preserves_other_operands(build, tmp_path):
    saved = tmp_path / "numbers.i64"
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        addr = c.exports["large_comparisons"]
        c.declare("enum TestKey { TestFirst=601, TestSecond=701 };")
        site, op = c.python(f"""
import ida_hexrays as h
cf=h.decompile({addr})
cf.get_pseudocode()
x=next(i.cexpr for i in cf.treeitems if i.op==h.cot_num and i.cexpr.numval()==601)
print(hex(x.ea),ord(x.n.nf.opnum))
""").split()
        def edit(action, name="TestFirst"):
            return c.call("set_pseudocode_constant", addr=site, operand=int(op), enum_name="TestKey",
                          member=name, action=action)
        before = edit("inspect")["literals"]
        with pytest.raises(AssertionError, match="value differs"):
            edit("apply", "TestSecond")
        assert "TestFirst" in edit("preview")["diff"]
        assert edit("inspect")["literals"] == before
        assert edit("apply")["literals"][0]["label"] == "TestFirst"
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        assert c.call("set_pseudocode_constant", addr=site)["literals"][0]["label"] == "TestFirst"
        assert c.call("set_pseudocode_constant", addr=site, operand=int(op), action="clear")["literals"] == before


def test_abi_export_names_scattered_fields_and_stack_arguments(build):
    with live_session(build("decomp_evidence")) as c:
        c.declare("struct DivParts { unsigned __int64 quotient, remainder; };")
        c.types(halves="DivParts __usercall f@<0:eax,4:edx,8:ecx,12:ebx>(int x, int y)")
        row = c.call("export_funcs", addrs=c.exports["halves"], format="abi")["functions"][0]
        assert row["locations_available"]
        assert [(p["field"], p["offset"], p["location"]) for p in row["return"]["parts"]] == [
            ("quotient", 0, "eax"), ("quotient", 4, "edx"),
            ("remainder", 8, "ecx"), ("remainder", 12, "ebx")]
        assert [p["stack_offset"] for p in row["arguments"]] == [0, 4]
