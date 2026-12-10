from test_decomp_scan_gui import build, live_session, pytestmark


def test_global_copy_uses_destination_extent(build):
    with live_session(build("global_write_extent", "x64", "/Od")) as client:
        client.python("""
import idc
copy = idc.get_name_ea_simple("copy_bytes")
assert idc.set_name(copy, "memmove")
assert idc.SetType(copy, "void *memmove(void *dst, const void *src, unsigned int count);")
""")
        def set_storage(decl):
            client.python(f'import idc\nassert idc.SetType(idc.get_name_ea_simple("storage"), "{decl}")')

        def scan(name):
            result = client.call_result("decomp_scan", addrs=[name], kinds="global_write_extent")
            assert not result["errors"]
            return result["findings"]

        set_storage("unsigned __int64 storage;")
        finding, = scan("fixed_copy")
        assert finding["status"] == "review"
        assert "writes 32 bytes" in finding["evidence"] and "spans 8 bytes" in finding["evidence"]
        assert not scan("indirect_copy")
        assert not scan("variable_copy")
        set_storage("unsigned char storage[32];")
        assert not scan("fixed_copy")
