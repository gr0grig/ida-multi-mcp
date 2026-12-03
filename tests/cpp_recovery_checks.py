"""Live record, union, bitfield and prototype checks shared by every synthetic ABI fixture."""

import ast


def check_recovery(c, *, reopen=False, decompiler=True):
    ((match,),) = [
        r["matches"] for r in c.call("find_bytes", patterns='"MCP-layout-v1!"', limit=2)
    ]
    index = int(match, 16)
    values = ast.literal_eval(
        c.python(f"""import ida_bytes, ida_segment, idautils, ida_ida
layout=list(ida_bytes.get_bytes({index + 16},16))
width,fn_width=layout[:2]
order='big' if ida_ida.inf_is_be() else 'little'
dos=ida_ida.inf_is_16bit()
pos={index + 32}
pointers=[]
for i,size in enumerate([width,fn_width,fn_width]+[width]*4):
    value=int.from_bytes(ida_bytes.get_bytes(pos,size),order)
    pos+=size
    if dos:
        if size==4:
            value=(ida_segment.sel2para(value>>16)<<4)+(value&0xffff)
        else:
            seg=ida_segment.getseg({index})
            if i in (1,2):
                code=[ida_segment.getseg(ea) for ea in idautils.Segments() if ida_segment.getseg(ea).type==ida_segment.SEG_CODE]
                assert len(code)==1
                seg=code[0]
            value+=ida_segment.get_segm_base(seg)
    pointers.append(value)
layout[5:9]=[v-pointers[0] for v in pointers[3:]]
pointers=pointers[:3]
if width==4 and ida_ida.inf_get_procname().lower()=="arm":
    pointers[1:]=[address & ~1 for address in pointers[1:]]
if width == 8 and order == "big" and ida_ida.inf_get_procname().lower()=="ppc":
    for i in (1,2):
        section = ida_segment.getseg(pointers[i])
        if section and ida_segment.get_segm_name(section) == ".opd":
            pointers[i] = ida_bytes.get_qword(pointers[i])
if ida_ida.inf_get_procname().lower()=="ppc" and ida_ida.inf_get_filetype()==ida_ida.f_COFF:
    import ida_loader
    if "XCOFF" in ida_loader.get_file_type_name():
        pointers[1:]=[int.from_bytes(ida_bytes.get_bytes(p,width),order) for p in pointers[1:]]
if ida_ida.inf_get_procname().lower()=="hppa":
    # IDA stores an unapplied PA-RISC IPLT relocation as (zero, entry).
    pointers[1:]=[(ida_bytes.get_dword(p-2) or ida_bytes.get_dword(p+2)) if p & 3 == 2 else p for p in pointers[1:]]
if ida_ida.inf_get_procname().lower()=="ia64l":
    pointers[1:]=[ida_bytes.get_qword(descriptor) for descriptor in pointers[1:]]
print([layout,pointers,order,dos])""")
    )
    layout, (packet, reader, target), order, dos = values
    width, fn_width, bits_size, inner_size, packet_size, bits, inner, cb, tail = layout[
        :9
    ]
    assert (dos or width == fn_width) and bits_size in (2, 4) and inner_size == 4, (
        layout
    )
    data_dist = ("__near " if width == 2 else "__far ") if dos else ""
    code_dist = ("__near " if fn_width == 2 else "__far ") if dos else ""
    # Preserve the compiler's independently recorded padding, including the tail padding.
    fields = []
    prev = 0
    for start, size, decl in [
        (0, 1, "unsigned char version"),
        (bits, bits_size, "McpBits flags"),
        (inner, 4, "McpInner inner"),
        (cb, fn_width, "McpCallback callback"),
        (tail, 2, "short tail"),
    ]:
        assert start >= prev, (decl, layout)
        if start > prev:
            fields.append(f"unsigned char pad{prev}[{start - prev}]")
        fields.append(decl)
        prev = start + size
    if packet_size > prev:
        fields.append(f"unsigned char pad{prev}[{packet_size - prev}]")
    if not reopen:
        bit_unit = "short" if bits_size == 2 else "int"
        c.declare(
            f"struct McpBits {{ unsigned {bit_unit} kind:3; signed {bit_unit} delta:5; unsigned {bit_unit} count:8; }};",
            "union McpCell { unsigned short word; unsigned char bytes[2]; };",
            "struct McpInner { McpCell lane[2]; };",
            f"typedef int (__cdecl {code_dist}*McpCallback)(const McpInner {data_dist}*record, unsigned which);",
            "struct __attribute__((packed)) McpPacket { " + "; ".join(fields) + "; };",
        )
        # Small-model near calls can be invisible to autoanalysis. The native witness
        # records both real function entries independently, including in stripped builds.
        c.python(f"""import ida_funcs, ida_nalt
for ea in sorted({[reader, target]}):
    owner=ida_funcs.get_func(ea)
    if owner and owner.start_ea < ea:
        assert ida_funcs.set_func_end(owner.start_ea,ea),hex(ea)
    if not ida_funcs.get_func(ea):
        assert ida_funcs.add_func(ea),hex(ea)
    ida_nalt.del_tinfo(ea)""")
        entries = [hex(reader), hex(target)]
        scan = c.call(
            "decomp_scan", addrs=entries, kinds="function_prototype", count=2, limit=8
        )
        assert not scan["errors"] and {
            row["function"] for row in scan["findings"]
        } == set(entries), scan
        c.edit(
            "set_type",
            edits=[
                dict(kind="global", addr=hex(packet), ty="McpPacket"),
                dict(
                    kind="function",
                    addr=hex(reader),
                    signature=f"int __cdecl {code_dist}corpus_read(const McpPacket {data_dist}*packet, unsigned which)",
                ),
                dict(
                    kind="function",
                    addr=hex(target),
                    signature=f"int __cdecl {code_dist}corpus_target(const McpInner {data_dist}*record, unsigned which)",
                ),
            ],
        )
        if not dos and decompiler:

            def change_callback(ty):
                previous = c.python("""import ida_typeinf as t
owner=t.tinfo_t()
assert owner.get_named_type(None,'McpPacket')
idx,member=owner.get_udm('callback')
assert idx>=0
print(member.type)""")
                c.edit(
                    "set_type",
                    edits=[
                        dict(
                            kind="field",
                            struct="McpPacket",
                            field="callback",
                            ty=ty,
                            expected_type=previous,
                            preview=False,
                        )
                    ],
                )

            change_callback("void *")
            broken = c.call(
                "decomp_scan",
                addrs=hex(reader),
                kinds="callback_prototype",
                count=1,
                limit=20,
            )
            assert not broken["errors"] and any(
                f.get("subject") == "field McpPacket.callback"
                for f in broken["findings"]
            ), broken
            change_callback("McpCallback")
    types = c.call("search_structs", filter="McpPacket")
    assert any(t["name"] == "McpPacket" and t["size"] == packet_size for t in types), (
        types
    )
    exported = c.call(
        "export_funcs", addrs=[hex(reader), hex(target)], format="c_header"
    )["content"]
    assert "McpPacket" in exported and "McpInner" in exported, exported
    rows = c.call(
        "read_struct",
        queries=[
            {"addr": hex(packet)},
            {"addr": hex(packet + bits), "struct": "McpBits"},
            {"addr": hex(packet + inner), "struct": "McpCell"},
            {"addr": hex(packet + inner + 2), "struct": "McpCell"},
        ],
    )
    assert all(r.get("members") for r in rows), rows
    header, flags, cell0, cell1 = [{m["name"]: m for m in r["members"]} for r in rows]
    assert header["tail"]["value"].endswith(" (-151)") and header["version"][
        "value"
    ].endswith(" (9)"), (header, layout, hex(packet))
    assert {
        name: int(header[name]["offset"], 16)
        for name in ("flags", "inner", "callback", "tail")
    } == dict(flags=bits, inner=inner, callback=cb, tail=tail)
    assert [
        (flags[n]["bit_offset"], flags[n]["bit_size"], flags[n]["value"].split()[-1])
        for n in ("kind", "delta", "count")
    ] == [(0, 3, "(5)"), (3, 5, "(-3)"), (8, 8, "(159)")]
    assert cell0["word"]["value"].endswith(" (4660)") and cell1["word"][
        "value"
    ].endswith(" (22136)")
    assert cell1["bytes"]["value"] == ("[56 78]" if order == "big" else "[78 56]")
    c.python(f"""import ida_typeinf as t, ida_nalt as n
def at(addr):
    ty=t.tinfo_t()
    assert n.get_tinfo(ty,addr),hex(addr)
    return ty
packet=at({packet})
assert packet.get_size()=={packet_size}
member=t.udm_t()
member.name='callback'
assert packet.find_udm(member,t.STRMEM_NAME)>=0
assert member.type.is_funcptr() and member.type.get_size()=={fn_width}
for fn in [member.type.get_pointed_object(),at({reader}),at({target})]:
    args=t.func_type_data_t()
    assert fn.get_func_details(args,t.GTD_NO_ARGLOCS) and len(args)==2
    assert args[0].type.is_ptr() and args[0].type.get_size()=={width} and args[1].type.is_unsigned()
    assert args.rettype.is_signed()
""")
    if not dos and decompiler:
        # Run every scanner rule against the repaired functions on this actual ISA.
        scan = c.call(
            "decomp_scan",
            addrs=[hex(reader), hex(target)],
            count=2,
            limit=100,
            include_remnants=True,
        )
        assert not scan["errors"], scan["errors"]
        assert not any(
            f["rule"] in ("callback_prototype", "function_prototype")
            for f in scan["findings"]
        ), scan
        variables = c.call("list_locals", addr=hex(reader))["locals"]
        assert any(
            "McpPacket" in var["type"] and var["local_id"] for var in variables
        ), variables
        code = c.call("decompile", addr=hex(reader))["code"]
        assert "callback" in code and "McpPacket" in code, code
