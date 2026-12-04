"""Compare Itanium member-pointer values with C++ calls and subobject addresses."""

import pytest

from test_cpp_artifacts_gui import ANDROID_CASES, compile_fixture
from test_decomp_scan_gui import FIXTURES, LIVE_IDA, live_session, save_and_verify

pytestmark = pytest.mark.skipif(
    not LIVE_IDA, reason="requires IDA_HEADLESS=1 or IDA_GUI"
)


def check_values(c, case, native, width, obj):
    image = (
        int(c.python("import ida_nalt;print(ida_nalt.get_imagebase())"))
        if "pie" in case or case.startswith("mingw")
        else 0
    )
    arm32 = "thumb" in case or "arm32" in case
    tag = "adjustment" if arm32 or "arm64" in case or "mips" in case else "pointer"
    mask = ~1 if arm32 else -1
    td, base_td, field_td = [image + a for a in native["types"]]
    methods, negative, fields = [image + a for a in native["values"]]
    plain_td, plain_fields = [image + a for a in native["plain"]]
    delta, left, right = native["layout"]
    # XL omits the inverse receiver adjustment in a call through the single-base type.
    assert native["inverse"] == ([0, 73] if case == "ibm-xl-elf" else [-delta, 47])

    def inspect(type_addr, ea, owner=None):
        args = {"object_addr": hex(owner)} if owner is not None else {}
        row = c.call("cpp_evidence", addr=hex(type_addr), member_value=hex(ea), **args)
        assert row["recognized"], row
        return row["value"]

    header = c.call("cpp_evidence", addr=hex(td))
    assert header["recognized"] and header["type_kind"] == "pointer_to_member", header
    assert header["owner_type"] == "Both" and header["pointee_kind"] == "function"
    discovery = c.call(
        "cpp_evidence", scope="member_pointers", start=hex(td), count=1, limit=1
    )
    assert [(r["address"], r["owner_type"]) for r in discovery["member_pointers"]] == [
        (hex(td), "Both")
    ]
    assert discovery["scanned"] == 1 and int(discovery["next_start"], 16) > td
    after = c.call(
        "cpp_evidence",
        scope="member_pointers",
        start=discovery["next_start"],
        count=1,
        limit=1,
    )
    assert all(r["address"] != hex(td) for r in after["member_pointers"])
    assert not c.call("cpp_evidence", scope="tables", addr=hex(td))["recognized"]
    for i, (t, a, adjustment) in enumerate(
        ((td, methods, delta), (base_td, negative, -delta))
    ):
        direct = inspect(t, a)
        assert direct["kind"] == "direct_member_function"
        assert int(direct["target"], 16) == image + (native["direct"][i] & mask)
        assert (
            direct["this_adjustment"] == adjustment
            and direct["virtual_tag_word"] == tag
        )
        if arm32:
            assert direct["instruction_set"] == ("thumb" if "thumb" in case else "arm")
        if "ppc64v1" in case:
            assert int(direct["function_descriptor"], 16) != int(direct["target"], 16)
    stride = 4 if "relative" in case else width
    for i in (0, 1):
        ea = methods + (i + 1) * 2 * width
        without_obj = inspect(td, ea)
        assert without_obj["kind"] == "virtual_member_function"
        assert without_obj["slot_offset"] == i * stride and "target" not in without_obj
        with_obj = inspect(td, ea, obj)
        assert with_obj["slot_index"] == i and with_obj["this_adjustment"] == delta
        assert int(with_obj["adjusted_receiver"], 16) == obj + delta
        assert (
            int(with_obj["slot_address"], 16)
            == image + native["tables"][1] + i * stride
        )
        assert int(with_obj["target"], 16) == image + (
            native["slot" + str(i)][0] & mask
        )
    assert inspect(td, methods + 6 * width)["kind"] == "null_member_function"
    for i, displacement in enumerate((left, right)):
        field = inspect(field_td, fields + i * width, obj)
        assert (
            field["member_offset"] == displacement
            and int(field["member_address"], 16) == obj + displacement
        )
    assert inspect(field_td, fields + 2 * width)["kind"] == "null_data_member"
    assert inspect(plain_td, plain_fields)["member_offset"] == 0
    assert inspect(plain_td, plain_fields + width)["kind"] == "null_data_member"
    base_field, inverse, const_field, qualified = [
        image + a for a in native["extra_fields"]
    ]
    expected_offset, signed_offset = native["field_delta"]
    if case == "ibm-xl-elf":
        assert (expected_offset, signed_offset) == (-7, -9)
    else:
        assert signed_offset == expected_offset
    result = inspect(base_field, inverse, obj + 64)
    assert result["member_offset"] == signed_offset
    assert result["member_address"] == hex(obj + 64 + signed_offset)
    if case in ("gcc-elf", "clang35-elf"):
        assert signed_offset < -1
    qualified_row = c.call(
        "cpp_evidence", addr=hex(const_field), member_value=hex(qualified)
    )
    assert qualified_row["recognized"] and qualified_row["qualifier_flags"] & 1
    assert qualified_row["value"]["member_offset"] == right


@pytest.mark.parametrize(
    "case",
    (
        *ANDROID_CASES,
        "gcc-elf",
        "open64-i386-elf",
        "open64-x64-elf",
        "open64-424-i386-elf",
        "open64-424-x64-elf",
        "gcc-elf-stripped",
        "gcc15-x64-elf",
        "gcc15-x64-elf-pie-stripped",
        "gcc16-x64-elf",
        "gcc16-x64-elf-pie-stripped",
        "clang35-elf",
        "clang35-elf-stripped",
        "clang22-x64-elf",
        "clang22-x64-elf-pie-stripped",
        "clang22-x64-elf-relative-pie-stripped",
        "clang23-x64-elf",
        "clang23-x64-elf-pie-stripped",
        "clang23-x64-elf-relative-pie-stripped",
        "nvhpc26-x64-elf",
        "nvhpc26-x64-elf-pie-stripped",
        "mingw-x64",
        "mingw-llvm-x86",
        "mingw-llvm-stripped-x86",
        "mingw-llvm-x64",
        "mingw-llvm-stripped-x64",
        "zig017-x64-elf",
        "zig017-x64-elf-pie-stripped",
        "zig017-x64-elf-relative-pie-stripped",
        "icpx26-x64-elf",
        "icpx26-x64-elf-pie-stripped",
        "icpx26-x64-elf-relative-pie-stripped",
        "clang-x64-elf-relative-pie-stripped",
        "gcc-arm32-elf",
        "gcc-thumb-elf",
        "clang-thumb-elf",
        "arm64-elf",
        "arm64-elf-relative",
        "gcc-mips-elf",
        "gcc-mipsel-elf",
        "gcc-riscv64-elf-stripped",
        "clang-riscv64-elf-relative",
        "gcc-sh4-elf",
        "gcc54-sh4-elf",
        "gcc64-sh4eb-elf",
        "gcc-m68k-elf",
        "gcc33-ppc32-elf-stripped",
        "gcc30-hppa-elf-stripped",
        "gcc33-hppa-elf-stripped",
        "gcc-hppa-elf-stripped",
        "gcc34-ppc32-elf",
        "gcc-ppc32-elf",
        "gcc41-ppc64v1-elf-stripped",
        "gcc-ppc64v1-elf-pie-stripped",
        "clang19-ppc64v1-elf",
        "ibm-xl-elf",
    ),
)
def test_member_pointer_values(case, tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(
        case, tmp_path, src=FIXTURES / "cpp_member_pointer.cpp"
    )
    with binary.open("rb") as f:
        ident = f.read(6)
    if case.startswith("mingw"):
        assert ident[:2] == b"MZ"
        width = 4 if case.endswith("x86") else 8
        order = "little"
    else:
        assert ident[:4] == b"\x7fELF"
        width = {1: 4, 2: 8}[ident[4]]
        order = {1: "little", 2: "big"}[ident[5]]
    obj = 0x30000000
    saved = tmp_path / "member.i64"
    with live_session(binary, load_exports=False) as c:
        image = (
            int(c.python("import ida_nalt;print(ida_nalt.get_imagebase())"))
            if "pie" in case or case.startswith("mingw")
            else 0
        )
        c.python(
            f"import ida_segment;assert ida_segment.add_segm(0,{obj},{obj + 4096},'member_object','DATA')"
        )
        for where, table in zip((obj, obj + native["layout"][0]), native["tables"]):
            c.python(
                f"import ida_bytes;ida_bytes.put_bytes({where},{(image + table).to_bytes(width, order)!r})"
            )
        check_values(c, case, native, width, obj)
        save_and_verify(c, saved)
    with live_session(saved, load_exports=False) as c:
        check_values(c, case, native, width, obj)
        if case.startswith("mingw"):
            td = image + native["types"][0]
            args = dict(addr=hex(td), member_value=hex(image + native["values"][0]))
            assert (
                c.call("cpp_evidence", scope="member_pointers", **args)["abi"]
                == "itanium"
            )
            assert not c.call("cpp_evidence", scope="throw", **args)["recognized"]
            # The class that owns the member is required, even if the type is named.
            c.python(
                f"import ida_bytes;ida_bytes.patch_bytes({td + 4 * width}, {bytes(width)!r})"
            )
            assert not c.call("cpp_evidence", **args)["recognized"]
            assert not c.call("cpp_evidence", addr=hex(td), scope="member_pointers")[
                "recognized"
            ]
        if case == "zig017-x64-elf-relative-pie-stripped":
            td = image + native["types"][0]
            args = dict(addr=hex(td), member_value=hex(image + native["values"][0]))

            def word(ea):
                return int(
                    c.python(f"import ida_bytes;print(ida_bytes.get_qword({ea}))")
                )

            # Relative user RTTI points at the native table's metadata cell.
            cell = word(td)
            meta = word(cell)
            assert word(cell - width) == 0
            name = word(meta + width)
            assert (
                c.python(
                    f"print(ida_bytes.get_strlit_contents({name}, -1, 0).decode())"
                ).strip()
                == "N10__cxxabiv129__pointer_to_member_type_infoE"
            )
            # IDA may independently synthesize a standard name during analysis.
            # Exercise byte-only recovery even with that alternate source removed.
            c.python(
                f"import ida_name;assert ida_name.set_name({cell - width}, 'runtime_table_fixture', ida_name.SN_NOWARN)"
            )
            assert c.call("cpp_evidence", **args)["recognized"]
            root = word(word(meta) - width)
            for site, replacement in (
                (cell - width, 16),
                (cell + width, td),
                (root, 0),
            ):
                original = word(site)
                c.python(f"ida_bytes.patch_qword({site}, {replacement})")
                row = c.call("cpp_evidence", **args)
                assert not row["recognized"], (hex(site), hex(cell), hex(root), row)
                c.python(f"ida_bytes.patch_qword({site}, {original})")
                assert c.call("cpp_evidence", **args)["recognized"]


def test_damaged_member_pointer(tmp_path, monkeypatch):
    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(
        "gcc-elf", tmp_path, src=FIXTURES / "cpp_member_pointer.cpp"
    )
    td = native["types"][0]
    ea = native["values"][0]
    with live_session(binary, load_exports=False) as c:

        def query():
            return c.call("cpp_evidence", addr=hex(td), member_value=hex(ea))

        good = query()
        assert good["recognized"]
        # A data address cannot be the target of a direct method.
        c.python(f"import ida_bytes;ida_bytes.patch_qword({ea},{td})")
        assert not query()["recognized"]
        # An odd word encodes offset + 1. Byte offset 2 is not a callable slot.
        c.python(f"import ida_bytes;ida_bytes.patch_qword({ea},3)")
        assert not query()["recognized"]
        # The adjustment in a standard null member-function pointer is unspecified.
        c.python(
            f"import ida_bytes;ida_bytes.patch_qword({ea},0);ida_bytes.patch_qword({ea + 8},17)"
        )
        null = query()["value"]
        assert null["kind"] == "null_member_function" and "this_adjustment" not in null
        empty = 0x30000000
        c.python(
            f"import ida_segment;assert ida_segment.add_segm(0,{empty},{empty + 4096},'empty','DATA')"
        )
        assert not c.call("cpp_evidence", addr=hex(td), member_value=hex(empty))[
            "recognized"
        ]
        # A valid fundamental descriptor cannot replace the expected function type.
        fp = c.call("cpp_evidence", addr=hex(native["types"][2]))["pointee"]
        c.python(f"import ida_bytes;ida_bytes.patch_qword({td + 24},{fp})")
        assert not query()["recognized"]
        c.python(f"import ida_bytes;ida_bytes.patch_qword({td + 24},{good['pointee']})")
        # A different valid class descriptor also cannot authenticate this owner.
        right = c.call("cpp_evidence", addr=hex(native["types"][1]))[
            "owner_type_descriptor"
        ]
        c.python(f"import ida_bytes;ida_bytes.patch_qword({td + 32},{right})")
        assert not query()["recognized"]


def test_ppc32_member_pointee_copy_relocation(tmp_path, monkeypatch):
    """The dynamic relocation preserves the type name when IDA labels the copy as _edata."""
    import os
    import struct
    from test_cpp_artifacts_gui import run

    monkeypatch.setenv("IDA_MULTI_MCP_REGISTRY_PATH", str(tmp_path / "instances.json"))
    binary, native = compile_fixture(
        "gcc-ppc32-elf", tmp_path, src=FIXTURES / "cpp_member_pointer.cpp"
    )
    relocs = run(
        [
            "wsl",
            "-d",
            os.environ["CPP_WSL_DISTRO"],
            "--exec",
            "readelf",
            "-rW",
            "fixture",
        ],
        tmp_path,
    )
    (entry,) = [
        line.split()
        for line in relocs.splitlines()
        if "R_PPC_COPY" in line and "_ZTIi@" in line
    ]
    target, info = (int(word, 16) for word in entry[:2])
    pattern = struct.pack(">III", target, info, 0)
    blob = binary.read_bytes()
    assert blob.count(pattern) == 1
    td, storage = native["types"][2], native["values"][2]
    with live_session(binary, load_exports=False) as c:
        relocation = int(
            c.python(
                f"import ida_loader;print(ida_loader.get_fileregion_ea({blob.index(pattern)}))"
            )
        )
        c.python(
            f"import ida_name;assert ida_name.set_name({target},'copied_object',ida_name.SN_NOWARN)"
        )

        def query():
            return c.call("cpp_evidence", addr=hex(td), member_value=hex(storage))

        assert query()["pointee_type"] == "int"
        c.python(
            f"import ida_bytes;ida_bytes.patch_dword({relocation + 4},{info & ~255})"
        )
        assert not query()["recognized"]
        c.python(f"import ida_bytes;ida_bytes.patch_dword({relocation + 4},{info})")
        assert query()["pointee_type"] == "int"
