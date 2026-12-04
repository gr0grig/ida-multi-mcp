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
