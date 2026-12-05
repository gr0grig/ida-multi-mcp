"""Exercise persistent recovery annotations through the MCP server and IDA."""
import pytest

from test_decomp_scan_gui import RECOVERY_CASES, build, live_session, pytestmark


def test_invalid_symbol_rename_preserves_names_and_continues_batch(build):
    with live_session(build("decomp_round")) as c:
        addr = next(iter(c.exports.values()))
        c.python("import ida_segment, ida_bytes, idc\n"
                 "assert ida_segment.add_segm(0,0x5000,0x6000,'rename_data','DATA')\n"
                 "assert ida_bytes.create_dword(0x5000,4) and idc.set_name(0x5000,'original_global')")
        original = c.python(f"import idc\nprint(idc.get_func_name({addr}))")
        bad = "??$call@V<lambda_1234>@@"
        result = c.call("rename", batch={
            "func": {"addr": addr, "name": bad},
            "data": [{"old": "original_global", "new": bad},
                     {"old": "original_global", "new": "renamed_global"}],
        })
        assert not result["func"][0]["ok"] and "Suggested spelling" in result["func"][0]["error"]
        assert not result["data"][0]["ok"] and result["data"][1]["ok"]
        diff = c.call_result("diff_before_after", addr=addr, action="rename_func", action_args={"name": bad})
        assert "Suggested spelling" in diff["error"]
        assert c.python(f"import idc\nprint(idc.get_name({addr}),idc.get_name(0x5000))") == original + " renamed_global"


def test_x87_rounding_cast_reports_only_rounding_mode_dependent_conversions(build):
    with live_session(build("decomp_round")) as c:
        # push ecx/edx; fild [esp+4]; fmul [esp]; convert into [esp+4]; pop twice; ret.
        prefix = "51 52 36 db 44 24 04 36 d8 0c 24"
        suffix = "58 58 c3"
        routines = {
            0x5000: f"{prefix} 36 db 5c 24 04 {suffix}",  # FISTP
            0x5040: f"{prefix} 36 db 4c 24 04 {suffix}",  # FISTTP
            0x5080: f"d9 6c 24 04 {prefix} 36 db 5c 24 04 {suffix}",  # FLDCW first
            0x50c0: "66 0f 6e c2 f3 0f 2c c0 c3",  # MOVD xmm0,edx; CVTTSS2SI eax,xmm0
        }
        c.python(f"""import ida_segment, ida_bytes, ida_ua, ida_funcs, ida_auto, idc
assert ida_segment.add_segm(0,0x5000,0x5100,'rounding','CODE')
ida_segment.set_segm_addressing(ida_segment.getseg(0x5000), 1)
for entry, encoded in {routines!r}.items():
    raw = bytes.fromhex(encoded)
    ida_bytes.put_bytes(entry, raw)
    ea = entry
    while ea < entry + len(raw):
        size = ida_ua.create_insn(ea)
        assert size
        ea += size
    assert ida_funcs.add_func(entry, ea)
    assert idc.SetType(entry,'int __usercall f@<eax>(int value@<ecx>, float scale@<edx>);')
ida_auto.auto_wait()
""")
        for ea in routines:
            assert c.call("decompile", addr=hex(ea))["code"]
        rule = RECOVERY_CASES["x87_rounding"]["scale"]
        rows = c.scan(addrs=list(map(hex, routines)), kinds=rule)["findings"]
        assert [(r["ea"], r["status"]) for r in rows] == [("0x500b", "review")]
        assert "FISTP" in rows[0]["evidence"]


def test_batch_rename_keeps_original_loop_indices(build):
    with live_session(build("decomp_nested_loops", optimization="/Od")) as c:
        ea = c.exports["weighted_sum"]
        def locals_by_name():
            return {v["name"]: v["local_id"] for v in c.call("list_locals", addr=ea)["locals"]}

        before = locals_by_name()
        def edit(old, new):
            return {"func_addr": ea, "old": old, "new": new}

        assert c.call("rename", batch={"local": edit("i", "outer_index")})["local"][0]["ok"]
        assert locals_by_name()["i"] == before["j"]
        assert c.call("rename", batch={"local": edit("outer_index", "")})["local"][0]["ok"]
        assert locals_by_name() == before
        ops = [edit("i", "outer_index"), edit("j", "inner_index"), edit("inner_index", "next_index")]
        rows = c.call("rename", batch={"local": ops})["local"]
        assert all(row["ok"] for row in rows), (before, rows)
        after = locals_by_name()
        assert after["outer_index"] == before["i"]
        assert after["next_index"] == before["j"]


def test_raw_fields_compared_prefix_passed_to_call(build):
    with live_session(build("decomp_buffer_prefix")) as c:
        c.types(check_prefix="int __cdecl f(void *data)", check_previous="int __cdecl f(void *data)")
        rows = c.scan(addrs=[c.exports["check_prefix"], c.exports["check_previous"]], kinds="raw_fields")
        assert [(r["function"], r["status"]) for r in rows["findings"]] == [
            (c.exports["check_prefix"], "review")
        ]
        assert "byte offset -4" in rows["findings"][0]["evidence"]
        assert "consume" in rows["findings"][0]["evidence"]
        c.declare("struct PrefixRecord { unsigned marker; unsigned char data[]; };")
        c.types(check_prefix="int __cdecl f(unsigned char *__shifted(PrefixRecord,4) data)")
        assert "ADJ(data)->marker" in c.code("check_prefix")
        assert not c.scan(addrs=c.exports["check_prefix"], kinds="raw_fields")["findings"]


def test_xadd_distinguishes_updated_and_previous_zero_tests(build):
    with live_session(build("decomp_xadd", native_entry="check_fixture")) as c:
        rule = RECOVERY_CASES["xadd"]["release_at_zero"]
        rows = c.scan(addrs=[c.exports["release_at_zero"], c.exports["test_previous"]], kinds=rule)
        assert [(r["function"], r["status"]) for r in rows["findings"]] == [
            (c.exports["release_at_zero"], "defect")
        ]
        assert "previous value == 1" in rows["findings"][0]["evidence"]
        site = rows["findings"][0]["ea"]
        annotation = dict(addr=site, declaration=(
            "bool __usercall __spoils<ecx> atomic_decrement_is_zero@<zf>(volatile long *count@<eax>);"
        ))
        preview = c.call("set_instruction_intrinsic", action="preview", **annotation)
        assert "atomic_decrement_is_zero" in preview["diff"] and not preview["changed"]
        assert c.call("set_instruction_intrinsic", action="apply", **annotation)["changed"]
        assert "if ( atomic_decrement_is_zero(" in c.code("release_at_zero")
        assert not c.scan(addrs=c.exports["release_at_zero"], kinds=rule)["findings"]
        assert c.call("set_instruction_intrinsic", addr=site, action="clear")["changed"]
        assert c.scan(addrs=c.exports["release_at_zero"], kinds=rule)["counts"] == {rule: 1}


def test_pseudocode_address_survives_colon_in_string_literal(build):
    with live_session(build("decomp_round")) as c:
        addr = c.exports["render_status"]
        window = c.call("decompile", addr=addr, match="status: ready", context_lines=0)
        line = window["code"]
        assert '"status: ready"' in line and line.endswith("*/")
        ea = line.rsplit(" /*", 1)[1][:-2]
        assert c.call("decompile", addr=addr, at_ea=ea, context_lines=0)["matching_lines"] >= 1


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
        preview = edit("preview", decl)
        assert "readCpu" in preview["diff"] and preview["call_after"].startswith("readCpu(")
        assert "call_before" not in preview
        assert edit("inspect")["current"] is None
        assert edit("apply", decl)["changed"]
        assert not edit("apply", decl)["changed"]
        assert "readCpu(" in c.code("cpu_features")
        assert c.call("set_instruction_intrinsic", addr=site, function_addr=addr)["current"]["name"] == "readCpu"
        with pytest.raises(AssertionError, match="outside this function"):
            c.call("set_instruction_intrinsic", addr=site, function_addr=c.exports["plus_reg"])
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        assert c.call("set_instruction_intrinsic", addr=site)["current"]["name"] == "readCpu"
        cleared = c.call("set_instruction_intrinsic", addr=site, action="clear")
        assert cleared["current"] is None and cleared["call_before"] == preview["call_after"]
        assert "call_after" not in cleared
        assert "readCpu(" not in c.code("cpu_features")


def test_shared_tail_intrinsics_are_per_owner(build, tmp_path):
    saved = tmp_path / "shared-intrinsic.i64"
    first, second, tail = 0x30000000, 0x30000008, 0x30000010

    def inspect(c, entry):
        return c.call("set_instruction_intrinsic", addr=hex(tail), function_addr=hex(entry))["current"]

    with live_session(build("decomp_evidence")) as c:
        c.python(f"""import ida_segment, ida_ua, ida_bytes, ida_funcs, idc
assert ida_segment.add_segm(0, {first}, {tail}+0x20, 'shared_intrinsic', 'CODE')
for entry, value in [({first}, 1), ({second}, 2)]:
    # mov eax, imm32; jmp short shared
    ida_bytes.put_bytes(entry, bytes([0xB8, value, 0, 0, 0, 0xEB, {tail}-entry-7]))
    assert ida_ua.create_insn(entry) and ida_ua.create_insn(entry+5)
    assert ida_funcs.add_func(entry, entry+7)
ida_bytes.put_bytes({tail}, bytes([0x40, 0xC3]))
assert ida_ua.create_insn({tail}) and ida_ua.create_insn({tail}+1)
for entry in [{first}, {second}]:
    assert ida_funcs.append_func_tail(ida_funcs.get_func(entry), {tail}, {tail}+2)
    assert idc.SetType(entry, 'int __cdecl f(void);')
""")
        args = dict(addr=hex(tail), function_addr=hex(second),
                    declaration="int __usercall __spoils<> increment@<eax>(int value@<eax>);")
        assert "increment" in c.call("set_instruction_intrinsic", action="preview", **args)["diff"]
        assert inspect(c, first) is None and inspect(c, second) is None
        applied = c.call("set_instruction_intrinsic", action="apply", **args)
        assert applied["shared_owners"] == [hex(first), hex(second)]
        assert inspect(c, first) is None and inspect(c, second)["name"] == "increment"
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        assert inspect(c, first) is None and inspect(c, second)["name"] == "increment"
        assert "increment(" in c.call("decompile", addr=hex(second))["code"]
        assert "increment(" not in c.call("decompile", addr=hex(first))["code"]
        c.call("set_instruction_intrinsic", addr=hex(tail), function_addr=hex(second), action="clear")
        assert inspect(c, first) is None and inspect(c, second) is None


def test_static_reads_distinguish_missing_code_bytes_from_bss(build):
    with live_session(build("decomp_round")) as c:
        c.python("import ida_segment as s, ida_bytes as b, idc\n"
                 "assert s.add_segm(0,0x5000,0x5100,'host','CODE')\n"
                 "assert s.add_segm(0,0x6000,0x6100,'zeros','BSS')\n"
                 "for ea,name in [(0x5000,'external_handle'),(0x6000,'zero_handle')]:\n"
                 " assert b.create_dword(ea,4) and idc.set_name(ea,name) and idc.SetType(ea,'int')\n"
                 "b.put_bytes(0x5010,b'abc\\0')\n"
                 "assert not b.is_loaded(0x5000) and not b.is_loaded(0x6000)")
        absent, zero = c.call("get_global_value", queries=["external_handle", "zero_handle"])
        assert absent["value"] is None and "No loaded byte at 0x5000" in absent["error"]
        assert zero["value"] == "0x0" and zero["error"] is None
        raw, = c.call("get_bytes", regions={"addr": "0x5010", "size": 5})
        assert raw["data"] is None and "0x5014" in raw["error"]
        value, = c.call("get_int", queries={"addr": "0x5000", "ty": "u32"})
        assert value["value"] is None and "0x5000" in value["error"]
        c.declare("struct PartialRecord { unsigned prefix; unsigned short gap; unsigned short tail; };")
        c.python("import ida_bytes as b\nb.put_bytes(0x5014,b'X');b.put_bytes(0x5016,b'YZ')")
        partial, empty, zeroed = c.call("read_struct", queries=[
            {"addr": a, "struct": "PartialRecord"} for a in ("0x5010", "0x5000", "0x6000")
        ])
        c.declare("union TaggedChoice { unsigned word; char bytes[4]; };")
        tagged, choice, mismatch = c.call("read_struct", queries=[
            {"addr": "0x5010", "struct": t}
            for t in ("struct PartialRecord", "union TaggedChoice", "union PartialRecord")
        ])
        assert tagged["members"] == partial["members"]
        assert choice["members"][0]["value"].startswith("0x00636261")
        assert mismatch["error"]
        first, gap, last = partial["members"]
        assert partial["unreadable_members"] == 1
        assert first["value"].startswith("0x00636261") and last["value"].startswith("0x5A59")
        assert "error" not in first and "error" not in last
        assert gap["value"] == "<failed to read>" and "0x5015" in gap["error"]
        assert empty["unreadable_members"] == 3
        assert "unreadable_members" not in zeroed and all("error" not in m for m in zeroed["members"])
        string, = c.call("get_string", addrs="0x5010", encoding="utf-8")
        assert string["value"] == "abc"
        c.types(round_remainder="double __usercall f@<st0>(double value@<st0>)")
        function, = c.call("get_global_value", queries=c.exports["round_remainder"])
        assert function["value"] is None and "Function at" in function["error"]


def test_untyped_global_fallback_uses_data_item_flags(build):
    with live_session(build("decomp_round")) as c:
        addr = c.exports["round_remainder"]
        label = c.python(
            "import ida_segment as s, ida_bytes as b, ida_nalt as n, ida_typeinf as t, idautils, idc\n"
            "assert s.add_segm(0,0x10000,0x14100,'named_data','DATA')\n"
            "for ea in (0x10000,0x14000):\n"
            " b.put_bytes(ea,bytes([0x78,0x56,0x34,0x12]));assert b.create_dword(ea,4)\n"
            " assert not n.get_tinfo(t.tinfo_t(),ea)\n"
            "assert idc.set_name(0x10000,'named_dword')\n"
            f"ea=next(e for e in idautils.FuncItems({addr}) if e>{addr} and not n.get_tinfo(t.tinfo_t(),e))\n"
            "assert idc.set_name(ea,'instruction_label');print(hex(ea))"
        )
        named, anonymous, code = c.call("get_global_value", queries=["named_dword", "0x14000", label])
        assert named["value"] == "0x12345678" and named["error"] is None
        assert anonymous["value"] is None and anonymous["error"]
        assert code["value"] is None and code["error"]


@pytest.mark.parametrize("order", ["le", "be"])
def test_wide_character_arrays_use_target_order_and_object_bounds(build, order):
    with live_session(build("decomp_round")) as c:
        c.python("import ida_segment as s\nassert s.add_segm(0,0x5000,0x7000,'array_data','DATA')")
        # The surrogate pair straddles the 4096-byte read boundary.
        text16 = "a" * 2047 + "\U0001f600"
        cases = [(0x5000, "wchar_t[2050]", text16, 16),
                 (0x6100, "WCHAR[3]", "\u0416\u042f", 16),
                 (0x6120, "char32_t[2]", "\U0001f600", 32),
                 (0x6140, "char16_t[1]", "", 16),
                 (0x6160, "wchar_t[2]", "AB", 16)]
        for ea, ty, value, bits in cases:
            raw = (value + "\0").encode(f"utf-{bits}-{order}")
            c.python(f"import idc,ida_bytes as b\nb.put_bytes({ea},{raw!r})\n"
                     f"assert idc.SetType({ea},{ty!r}) and not b.is_strlit(b.get_flags({ea}))")
        try:
            c.python(f"import ida_ida\nida_ida.inf_set_be({order == 'be'})")
            rows = c.call("get_string", addrs=[hex(ea) for ea, _, _, _ in cases])
            assert [r["value"] for r in rows[:-1]] == [value for _, _, value, _ in cases[:-1]]
            assert rows[-1]["value"] is None and "terminator" in rows[-1]["error"]
        finally:
            c.python("import ida_ida\nida_ida.inf_set_be(False)")


def test_length_prefixed_strings_preserve_nuls_and_respect_item_size(build):
    with live_session(build("decomp_round")) as c:
        c.python("import ida_segment as s\nassert s.add_segm(0,0x5000,0x5400,'pascal','DATA')")
        addresses = []
        for layout, prefix in enumerate((1, 2, 4), 1):
            for width_code, codec in enumerate(("utf-8", "utf-16le", "utf-32le")):
                payload = "Ж\0🎮".encode(codec)
                count = len(payload) // (1 << width_code)
                raw = count.to_bytes(prefix, "little") + payload
                ea = 0x5000 + 32 * len(addresses)
                c.python(f"import ida_bytes as b\nb.put_bytes({ea},{raw!r})\n"
                         f"assert b.create_strlit({ea},{len(raw)},{layout * 4 + width_code})")
                addresses.append(hex(ea))
        assert [r["value"] for r in c.call("get_string", addrs=addresses)] == ["Ж\0🎮"] * 9
        c.python("import ida_bytes as b\nb.put_byte(0x5000,0)\nb.put_byte(0x5020,255)")
        empty, malformed = c.call("get_string", addrs=addresses[:2])
        assert empty["value"] == ""
        assert malformed["value"] is None and "exceeds" in malformed["error"]


def test_length_prefix_byte_order_is_independent_of_payload_encoding(build):
    with live_session(build("decomp_round")) as c:
        c.python("import ida_segment as s,ida_ida\n"
                 "assert s.add_segm(0,0x5000,0x5400,'pascal_be','DATA')\n"
                 "ida_ida.inf_set_be(True)")
        try:
            addresses = []
            text = "Ж\0Я"
            for layout, prefix in enumerate((1, 2, 4), 1):
                for width_code, codec in ((0, "windows-1251"), (1, "utf-16le"),
                                          (1, "utf-16be"), (2, "utf-32le"), (2, "utf-32be")):
                    payload = text.encode(codec)
                    units = len(payload) // (1 << width_code)
                    raw = units.to_bytes(prefix, "big") + payload
                    ea = 0x5000 + 32 * len(addresses)
                    c.python(f"import ida_bytes as b,ida_nalt as n\n"
                             f"enc=n.add_encoding({codec!r});assert enc>0\n"
                             f"ty=n.make_str_type({layout * 4 + width_code},enc)\n"
                             f"b.put_bytes({ea},{raw!r});assert b.create_strlit({ea},{len(raw)},ty)")
                    addresses.append(hex(ea))
            assert [r["value"] for r in c.call("get_string", addrs=addresses)] == [text] * len(addresses)
        finally:
            c.python("import ida_ida\nida_ida.inf_set_be(False)")


def test_auto_string_uses_ida_width_and_recognizes_empty_char_arrays(build):
    with live_session(build("decomp_round")) as c:
        value = "Привет 🎮"
        data = value.encode("utf-16le") + b"\0\0"
        c.python("import idc,ida_bytes as b,ida_nalt as n,ida_segment as s\n"
                 "assert s.add_segm(0,0x5000,0x5100,'text_data','DATA')\n"
                 f"b.put_bytes(0x5000,{data!r})\n"
                 f"assert b.create_strlit(0x5000,{len(data)},n.STRTYPE_C_16)\n"
                 "b.put_bytes(0x5040,bytes(16))\n"
                 "assert idc.SetType(0x5040,'char[4]')\n"
                 "assert idc.SetType(0x5048,'int')")
        wide, empty, scalar = c.call("get_string", addrs=["0x5000","0x5040","0x5048"])
        assert wide["value"] == value
        assert empty["value"] == ""
        assert scalar["value"] is None and scalar["error"]
        text = "\x17Привет%s}"
        raw = text.encode("utf-8") + b"\0"
        c.python(f"import ida_bytes as b,idc\nb.put_bytes(0x5050,{raw!r})\n"
                 f"assert idc.SetType(0x5050,'const char[{len(raw)}]')\n"
                 "assert idc.SetType(0x5070,'char[3]')\nb.put_bytes(0x5070,bytes([23,66,67,0]))\nassert not b.is_strlit(b.get_flags(0x5070))")
        control, unterminated = c.call("get_string", addrs=["0x5050", "0x5070"])
        assert control["value"] == text
        assert unterminated["value"] is None and "terminator" in unterminated["error"]


def test_read_array_elements_without_separate_ida_items(build):
    with live_session(build("decomp_round")) as c:
        c.declare("struct Probe { unsigned value; };")
        c.python("""import ida_segment as s, ida_bytes as b, ida_name, ida_nalt, ida_typeinf as t
e=0x5000
assert s.add_segm(0,e,e+128,'partial_array','DATA')
b.put_bytes(e,bytes(range(32)))
assert b.create_dword(e,4) and ida_name.set_name(e,'sampleArray')
ty=t.tinfo_t()
assert t.parse_decl(ty,None,'Probe sampleArray[4];',t.PT_SIL)
assert ida_nalt.set_tinfo(e,ty)
ida_nalt.set_userti(e)
assert b.get_item_size(e)==4 and b.is_unknown(b.get_flags(e+4))
""")
        element, interior, outside = c.call("get_global_value", queries=["0x5004", "0x5005", "0x5010"])
        assert element["value"] == "0x7060504"
        assert interior["value"] is None and "without a distinct" in interior["error"]
        assert outside["value"] is None
        record, = c.call("read_struct", queries={"addr": "0x5008"})
        assert record["struct"] == "Probe" and record["members"][0]["value"].startswith("0x0B0A0908")
        c.python("import ida_name\nassert ida_name.set_name(0x500a,'separateObject')")
        valid, split = c.call("get_global_value", queries=["0x5004", "0x5008"])
        assert valid == element
        assert split["value"] is None and "crosses the named object at 0x500a" in split["error"]
        record, = c.call("read_struct", queries={"addr": "0x5008"})
        assert record["members"] is None and "0x500a" in record["error"]


def test_global_value_uses_enclosing_field_width(build):
    with live_session(build("decomp_round")) as c:
        c.declare("struct ValuePair { unsigned prefix, value; };",
                  "struct ValueTable { int count; ValuePair rows[2]; unsigned short words[3]; };")
        c.python("import ida_segment as s,ida_bytes as b,idc\n"
                 "assert s.add_segm(0,0x5000,0x5100,'values','DATA')\n"
                 "assert idc.SetType(0x5000,'ValueTable')\n"
                 "b.put_bytes(0x5000,bytes(range(28)))")
        c.declare("struct PaddedValue { char tag; unsigned value; };")
        c.python("import idc\nassert idc.SetType(0x5040,'PaddedValue')")
        for site in ("0x5009", "0x5017", "0x5042"):
            row, = c.call("get_global_value", queries=site)
            assert row["value"] is None and "without a distinct typed field" in row["error"]
        rows = c.call("get_global_value", queries=["0x5008", "0x5010", "0x5016"])
        assert [(r["value"], r["error"]) for r in rows] == [
            ("0xb0a0908", None), ("0x13121110", None), ("0x1716", None)
        ]


def test_binary_fingerprint_compares_the_loaded_input_on_request(build):
    with live_session(build("decomp_round")) as c:
        original = c.call("binary_fingerprint")
        assert "disk_input" not in original
        verified = c.call("binary_fingerprint", verify_disk=True)
        disk = verified.pop("disk_input")
        assert verified == original
        assert disk["status"] == "match"
        assert disk["digest"] == original[disk["algorithm"]]


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_wide_field_store_uses_declared_member_boundaries(build, arch):
    with live_session(build("decomp_field_store", arch)) as c:
        addr = c.exports["set_format"]
        c.declare("struct Format { unsigned header; unsigned short planes, bit_count; };",
                  "struct Padded { unsigned header; unsigned char low; unsigned short high; };")
        c.types(set_format="void __cdecl f(Format *fmt)")
        def evidence():
            page = c.scan(addrs=addr, kinds="packed_bits")
            assert not page["errors"]
            return [r["evidence"] for r in page["findings"]]
        assert any("planes=0x1, bit_count=0x20" in s for s in evidence())
        c.types(set_format="void __cdecl f(Padded *fmt)")
        assert not any("constant store" in s for s in evidence())


def test_eh4_data_target_preview_stops_before_handler(build):
    with live_session(build("decomp_seh_data")) as c:
        table = c.exports["scope_table"]
        target = int(c.exports["filter_bytes"], 0)
        c.declare("struct _EH4_SCOPETABLE { int cookies[4]; int enclosing; "
                  "void *filter; void *handler; };")
        c.python(f"import idc,ida_bytes as b,ida_auto\nida_auto.enable_auto(False)\n"
                 f"assert idc.SetType({table}, 'const _EH4_SCOPETABLE')\n"
                 f"assert b.del_items({target}, b.DELIT_SIMPLE, 4)\n"
                 f"assert b.create_data({target}, b.FF_BYTE, 4, -1)")
        addr = c.exports["get_scope_table"]
        page = c.scan(addrs=addr, kinds=RECOVERY_CASES["eh4_data"]["get_scope_table"])
        assert not page["errors"]
        rows = page["findings"]
        row = next(r for r in rows if "EH4 filter" in r["evidence"])
        assert row["ea"] == hex(target)
        assert any(r["ea"] == hex(target + 1) and "EH4 handler" in r["evidence"] for r in rows)
        assert row["evidence"].endswith(f"Preview: {target:#x} nop.")
        assert c.python(f"import ida_bytes as b\nprint(b.is_data(b.get_flags({target})))") == "True"


def test_missing_x87_environment_store_tracks_rendered_update(build):
    with live_session(build("decomp_x87_environment")) as c:
        control = c.scan(addrs=c.exports["update_control"], kinds="missing_x87_env_store")
        assert not control["errors"]
        control_row, = control["findings"]
        assert "x87 control slot write" in control_row["evidence"]
        assert "byte assignment" in control_row["evidence"]
        addr = c.exports["update_status"]
        def findings():
            page = c.scan(addrs=addr, kinds=RECOVERY_CASES["x87_environment"]["update_status"])
            assert not page["errors"]
            return page["findings"]

        row, = findings()
        assert "x87 status slot write" in row["evidence"]
        c.declare("struct TestEnvironment { unsigned control, status, remaining[5]; };")
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) "
                        "if idc.print_insn_mnem(e)=='fnstenv')))")
        c.call("set_instruction_intrinsic", addr=site, action="apply",
               declaration="void __usercall __spoils<> save_env(TestEnvironment *env@<esp>);")
        assert findings()
        reload_site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) "
                               "if idc.print_insn_mnem(e)=='fldenv')))")
        c.call("set_instruction_intrinsic", addr=reload_site, action="apply",
               declaration="void __usercall __spoils<> load_env(TestEnvironment env@<^0.28>);")
        assert ".status =" in c.code("update_status")
        assert not findings()


def test_folded_x87_word_argument(build):
    with live_session(build("decomp_x87_environment")) as c:
        def findings(name):
            page = c.scan(addrs=c.exports[name], kinds=RECOVERY_CASES["x87_environment"]["folded_control"])
            assert not page["errors"]
            return page["findings"]
        row, = findings("folded_control")
        assert "first stack argument" in row["evidence"]
        assert not findings("overwritten_control")
        assert not findings("bypassed_control")
        c.declare("struct SavedWord { unsigned other; unsigned short word; };")
        c.call("set_instruction_intrinsic", addr=row["ea"], action="apply",
               declaration="void __usercall __spoils<> save_word(SavedWord *frame@<esp>);")
        assert not findings("folded_control")


def test_intrinsic_folded_into_following_branch(build):
    with live_session(build("decomp_x87_environment")) as c:
        addr = c.exports["classify_control"]
        c.types(classify_control="unsigned __usercall f@<eax>(bool special@<zf>)")
        store, branch = c.python(f"import idautils,idc\nprint(' '.join(hex(e) for e in idautils.FuncItems({addr}) "
                                 "if idc.print_insn_mnem(e) in ('fnstcw','jz')))").split()
        decl = ("bool __usercall __spoils<> save_control_preserve_zf@<zf>"
                "(unsigned short *destination@<esp>, bool special@<zf>);")
        for action in ("preview", "apply"):
            result = c.call("set_instruction_intrinsic", addr=store, action=action, declaration=decl)
            assert result["pseudocode_ea"] == branch
            assert ("save_control_preserve_zf" in c.code("classify_control")) == (action == "apply")
        assert c.call("set_instruction_intrinsic", addr=store)["current"]["name"] == "save_control_preserve_zf"
        old = c.call("set_instruction_intrinsic", addr=store)["current"]
        revised = decl.replace("destination@", "outputWord@")
        for action in ("preview", "apply"):
            edited = c.call("set_instruction_intrinsic", addr=store, action=action, declaration=revised)
            assert edited["pseudocode_ea"] == branch
            saved = c.call("set_instruction_intrinsic", addr=store)["current"]
            assert (saved == old) == (action == "preview")
            assert "outputWord" in edited["proposed"]["type"]
        c.call("set_instruction_intrinsic", addr=store, action="clear")
        other = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) "
                         "if idc.print_insn_mnem(e)=='mov' and idc.get_operand_value(e,1)==0xDEAD)))")
        c.call("set_instruction_intrinsic", addr=other, action="apply",
               declaration="unsigned __usercall __spoils<> save_control_preserve_zf@<eax>();")
        with pytest.raises(AssertionError, match="absent from fresh pseudocode"):
            c.call("set_instruction_intrinsic", addr=store, action="apply", declaration=decl)
        assert c.call("set_instruction_intrinsic", addr=store)["current"] is None
        assert c.call("set_instruction_intrinsic", addr=other)["current"]["name"] == "save_control_preserve_zf"


def test_missing_nan_call_tracks_parity_annotation(build):
    with live_session(build("decomp_nan_call")) as c:
        addr = c.exports["classify_nan"]
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) "
                        "if idc.print_insn_mnem(e)=='ucomisd')))")
        def findings():
            page = c.scan(addrs=addr, kinds=RECOVERY_CASES["nan_call"]["classify_nan"])
            assert not page["errors"]
            return page["findings"]

        rows = findings()
        assert len(rows) == 1 and site in rows[0]["evidence"]
        decl = "bool __usercall __spoils<> is_nan@<pf>(double x@<xmm0>);"
        c.call("set_instruction_intrinsic", addr=site, action="apply", declaration=decl)
        assert not findings()
        assert "observe_nan" in c.code("classify_nan")


def test_intrinsic_preview_tracks_overlapping_ymm_views(build):
    with live_session(build("decomp_x87_stack")) as c:
        addr = c.exports["vector_find_zero"]
        c.types(vector_find_zero="unsigned __fastcall f(const char *source, unsigned blocks)")
        zero, compare, mask = c.python(
            f"import idautils,idc\nprint(' '.join(hex(e) for e in idautils.FuncItems({addr}) "
            "if idc.print_insn_mnem(e) in ('vxorps','vpcmpeqb','vpmovmskb')))"
        ).split()
        def edit(ea, decl, action="apply"):
            return c.call("set_instruction_intrinsic", addr=ea, declaration=decl, action=action)

        known_zero = "__m256i __usercall __spoils<> compare_zero@<ymm0>(const char *p@<ecx>);"
        both_regs = ("__m256i __usercall __spoils<> compare_bytes@<ymm0>"
                     "(__m256i pattern@<ymm1>, const char *p@<ecx>);")
        edit(compare, known_zero)
        edit(mask, "unsigned __usercall __spoils<> lane_mask@<eax>(__m256i bits@<ymm0>);")
        edit(zero, "__m256i __usercall __spoils<> zero_vector@<ymm1>();")
        before = c.code("vector_find_zero")
        row, = edit(compare, both_regs, "preview")["introduced_ymm_overlaps"]
        assert (row["register"], row["width"], row["byte_offsets"]) == ("xmm0", 32, [0, 16])
        assert c.code("vector_find_zero") == before
        edit(compare, both_regs)
        assert edit(compare, known_zero, "preview")["resolved_ymm_overlaps"] == [row]


def test_intrinsic_preview_tracks_undefined_reads(build):
    with live_session(build("decomp_round")) as c:
        addr = c.exports["round_remainder"]
        c.types(round_remainder="double __usercall f@<st0>(double value@<st0>)")
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) "
                        "if idc.print_insn_mnem(e)=='frndint')))")

        def edit(reg, action):
            decl = f"long double __usercall __spoils<> rounded@<{reg}>(long double x@<{reg}>);"
            return c.call("set_instruction_intrinsic", addr=site, action=action, declaration=decl)

        assert edit("st1", "preview")["resolved_reads"]
        edit("st1", "apply")
        before = c.code("round_remainder")
        assert edit("st0", "preview")["introduced_reads"][0]["ea"]
        assert c.code("round_remainder") == before


def test_shared_literal_reports_distinct_uses(build):
    with live_session(build("decomp_shared_literal")) as c:
        addr = c.exports["shared_limit"]
        c.types(shared_limit="int __cdecl f(unsigned n, int (__cdecl *consume)(unsigned, unsigned))")
        site = c.python(f"import idautils,idc\nprint(hex(next(e for e in idautils.FuncItems({addr}) "
                        "if idc.get_operand_type(e,1)==5 and idc.get_operand_value(e,1)==256)))")
        c.declare("enum SharedLimit { BufferLimit=256 };")
        args = dict(addr=site, operand=1, enum_name="SharedLimit", member="BufferLimit")
        before = c.call("set_pseudocode_constant", action="inspect", **args)["literals"]
        calls = [r for r in before if "call_argument_index" in r]
        assert sorted(r["call_argument_index"] for r in calls) == [0, 1]
        assert len({r["call_addr"] for r in calls}) == 1
        assert any("comparison" in r and "statement_addr" in r for r in before)
        assert {r["value"] for r in before} == {"0x100"}
        preview = c.call("set_pseudocode_constant", action="preview", **args)
        assert len(preview["literals"]) == len(before)
        assert c.call("set_pseudocode_constant", action="inspect", **args)["literals"] == before


def test_constant_label_hidden_by_handle_cast(build):
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        addr = c.exports["special_handle"]
        c.types(special_handle="int __cdecl f(int (__stdcall *callback)(HWND))")
        site, op = c.python(
            f"import ida_hexrays as h\nf=h.decompile({addr}); f.get_pseudocode()\n"
            "x=next(i.cexpr for i in f.treeitems if i.op==h.cot_num and i.cexpr.numval()&0xffffffff==0xffffffff)\n"
            "print(hex(x.ea),ord(x.n.nf.opnum))"
        ).split()
        before = c.code("special_handle")
        for action in ("preview", "apply"):
            with pytest.raises(AssertionError, match="the requested label.*is hidden"):
                c.call("set_pseudocode_constant", addr=site, operand=int(op), action=action,
                       enum_name="MACRO_HWND_TOP", member="HWND_TOPMOST")
            assert c.code("special_handle") == before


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
        c.declare("enum OtherKey { OtherFirst=601 };")
        alternate = dict(addr=site, operand=int(op), enum_name="OtherKey", member="OtherFirst")
        assert c.call("set_pseudocode_constant", **alternate, action="preview")["literals"][0]["label"] == "OtherFirst"
        assert edit("inspect")["literals"][0]["label"] == "TestFirst"
        assert c.call("set_pseudocode_constant", **alternate, action="apply")["literals"][0]["label"] == "OtherFirst"
        assert edit("apply")["literals"][0]["label"] == "TestFirst"
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        assert c.call("set_pseudocode_constant", addr=site)["literals"][0]["label"] == "TestFirst"
        assert c.call("set_pseudocode_constant", addr=site, operand=int(op), action="clear")["literals"] == before


def test_constant_annotation_tracks_saved_format_with_automatic_label(build):
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        addr = c.exports["large_comparisons"]
        c.declare("enum TestKey { TestFirst=601, TestSecond=701, TestThird=801 };")
        c.types(large_comparisons="unsigned __cdecl f(TestKey key, unsigned value)")
        site, operand = c.python(
            f"import ida_hexrays as h\nf=h.decompile({addr}); f.get_pseudocode()\n"
            "x=next(i.cexpr for i in f.treeitems if i.op==h.cot_num and i.cexpr.numval()==601)\n"
            "print(hex(x.ea),ord(x.n.nf.opnum))"
        ).split()
        args = dict(addr=site, operand=int(operand), enum_name="TestKey", member="TestFirst")
        for action, changed in [("preview", False), ("apply", True), ("apply", False),
                                ("clear", True), ("clear", False)]:
            result = c.call("set_pseudocode_constant", action=action, **args)
            assert result["literals"][0]["label"] == "TestFirst"
            assert result["changed"] is changed
            assert not result.get("diff")


def test_signed_enum_member_labels_unsigned_dword(build):
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        addr = c.exports["status_code"]
        c.types(status_code="int __cdecl f(unsigned int value)")
        c.declare("enum SignedStatus : int { SignedFailure=(int)0xc0000417, DifferentStatus=-1 };")
        site, operand = c.python(f"""
import ida_hexrays as h, ida_typeinf as t
cf=h.decompile({addr}); cf.get_pseudocode()
x=next(i.cexpr for i in cf.treeitems if i.op==h.cot_num and i.cexpr.numval()==0xc0000417)
ty=t.tinfo_t(); assert ty.get_named_type('SignedStatus')
assert ty.get_edm('SignedFailure')[1].value==0xffffffffc0000417
print(hex(x.ea),ord(x.n.nf.opnum))
""").split()
        args = dict(addr=site, operand=int(operand), enum_name="SignedStatus")
        with pytest.raises(AssertionError, match="value differs"):
            c.call("set_pseudocode_constant", **args, member="DifferentStatus", action="apply")
        result = c.call("set_pseudocode_constant", **args, member="SignedFailure", action="apply")
        assert result["literals"][0]["label"] == "SignedFailure"


def test_switch_enum_preview_restores_previous_labels(build):
    with live_session(build("decomp_switch_labels", optimization="/Od")) as c:
        addr = c.exports["integer_codes"]
        c.declare("enum OriginalCases { Original65=65, Original66=66 };",
                  "enum PreviewCases { Preview65=65, Preview67=67 };")
        site = c.python(f"""
import ida_bytes as b, ida_hexrays as h
cf=h.decompile({addr}); cf.get_pseudocode()
sw=next(i for i in cf.treeitems if i.op==h.cit_switch)
op=ord(sw.cinsn.cswitch.mvnf.nf.opnum)
nf=h.number_format_t(op); nf.flags=b.enum_flag(); nf.props=chr(h.NF_FIXED|h.NF_VALID)
nf.type_name='OriginalCases'; cf.numforms[h.operand_locator_t(sw.ea,op)]=nf
cf.save_user_numforms(); h.mark_cfunc_dirty({addr}); print(hex(sw.ea))
""")
        before = c.code("integer_codes")
        assert "Original65" in before
        preview = c.call("preview_switch_enum", addr=site, enum_name="PreviewCases")
        cases = {int(r["value"], 16): r for r in preview["cases"] if "value" in r}
        assert set(cases) == set(range(65, 70))
        assert cases[65]["label"] == "Preview65" and cases[65]["residual_bits"] == "0x0"
        assert int(cases[66]["residual_bits"], 16) != 0
        assert [(r.get("value"), r["target"]) for r in preview["before"]] == [
            (r.get("value"), r["target"]) for r in preview["cases"]]
        assert c.code("integer_codes") == before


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


def test_review_reopens_on_type_bytes_and_new_reference(build, tmp_path):
    saved = tmp_path / "reviews.i64"
    binary = build("decomp_switch_labels", optimization="/Od")
    with live_session(binary) as c:
        addr, related = (c.exports[n] for n in ("large_comparisons", "small_comparisons"))
        sig = "unsigned __cdecl f(int key, unsigned value)"
        c.types(large_comparisons=sig, small_comparisons=sig)
        args = dict(addrs=addr, kinds="untyped_constant")
        row, = c.scan(**args)["findings"]
        decision = c.call("review_finding", action="record", addr=row["ea"], function=addr,
                          rule=row["rule"], evidence=row["evidence"], related_addrs=[related],
                          note="Reviewed against the second implementation.")
        assert c.scan(**args)["reviewed_omitted"] == 1
        assert c.call("idb_save", path=str(saved))["ok"]
    with live_session(saved) as c:
        def state():
            row, = c.scan(**args, include_reviewed=True)["findings"]
            assert row["review_id"] == decision["review_id"]
            return row["review_state"]
        assert state() == "reviewed" and not c.scan(**args)["findings"]
        c.types(small_comparisons="int __cdecl f(int key, unsigned value)")
        assert state() == "reopened" and c.scan(**args)["findings"]
        c.types(small_comparisons=sig)
        assert state() == "reviewed"
        c.python(f"import ida_xref as x\nassert x.add_dref({related}, {addr}, x.dr_O | x.XREF_USER)")
        assert state() == "reopened"
        c.python(f"import ida_xref as x\nx.del_dref({related}, {addr})")
        assert state() == "reviewed"
        # Change an immediate inside the related function, preserving its item boundaries.
        site = c.python(f"""import idautils,idc
insn = next(e for e in idautils.FuncItems({related}) if idc.print_insn_mnem(e)=='cmp' and idc.get_operand_value(e,1)==3)
print(hex(insn + idc.get_item_size(insn) - 1))
""")
        c.python(f"import ida_bytes as b\nassert b.get_byte({site})==3 and b.patch_byte({site}, 6)")
        assert state() == "reopened"
        c.call("review_finding", action="forget", review_id=decision["review_id"])
        assert "review_state" not in c.scan(**args)["findings"][0]


def test_global_review_preserves_data_and_finding_pagination(build):
    with live_session(build("decomp_evidence")) as c:
        base = 0x30000000
        c.python(f"""
import ida_bytes, ida_segment
assert ida_segment.add_segm(0, {base}, {base}+0x40, "review_data", "DATA")
for i in range(3):
    assert ida_bytes.create_dword({base}+4*i, 4)
""")
        args = dict(kinds="globals", global_start=hex(base), count=3, limit=1)
        first = c.call("decomp_scan", **args)["findings"][0]
        decision = c.call("review_finding", action="record", addr=first["ea"], rule="global_name", note="fixture")
        page = c.call("decomp_scan", **args)
        assert page["reviewed_omitted"] == 1 and page["findings_total"] == 2
        assert page["findings"][0]["ea"] == hex(base+4) and page["next_finding_offset"] == 1
        assert c.call("decomp_scan", **args, finding_offset=1)["findings"][0]["ea"] == hex(base+8)
        c.python(f"import ida_bytes\nida_bytes.put_dword({base}, 0x1234)")
        reopened = c.call("decomp_scan", **args)["findings"][0]
        assert reopened["review_state"] == "reopened" and reopened["review_id"] == decision["review_id"]
