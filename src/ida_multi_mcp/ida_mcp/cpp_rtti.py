"""Decode little-endian MSVC and Itanium class metadata in the current IDB."""

from struct import unpack

import ida_bytes
import ida_ida
import ida_idaapi
import ida_name
import ida_nalt
import ida_segment


class InvalidLayout(ValueError):
    """The bytes do not establish this RTTI layout."""


def read_bytes(ea, size):
    if ea < 0 or ea >= ida_idaapi.BADADDR:
        return None
    seg = ida_segment.getseg(ea)
    if not seg or ea + size > seg.end_ea:
        return None
    return ida_bytes.get_bytes(ea, size, 0)


def read_pointer(ea, width):
    data = read_bytes(ea, width)
    return int.from_bytes(data, "little") if data else None


def read_record(ea, fmt, size):
    data = read_bytes(ea, size)
    if not data:
        raise InvalidLayout(f"Unavailable {size}-byte record at {ea:#x}")
    return unpack("<" + fmt, data)


def _type_name(ea, width):
    pos = ea + 2 * width
    if read_bytes(pos, 4) not in (b".?AV", b".?AU"):
        raise InvalidLayout(f"Missing MSVC class or struct type name at {ea:#x}")
    # Stop at the terminator even when it is the last initialized byte of a segment.
    raw = bytearray()
    for i in range(1024):
        value = read_pointer(pos + i, 1)
        if value is None:
            break
        if value == 0:
            try:
                decorated = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise InvalidLayout("Invalid type name encoding") from exc
            if len(raw) < 7 or not raw.endswith(b"@@"):
                break
            parts = decorated[4:-2].split("@")
            if all(p.isidentifier() for p in parts):
                name = "::".join(reversed(parts))
            else:
                symbol = "??_7" + decorated[4:] + "6B@"
                pretty = ida_name.demangle_name(symbol, ida_name.MNG_SHORT_FORM) or ""
                name = (
                    pretty.split("::\x60vftable'")[0]
                    if "::\x60vftable'" in pretty
                    else decorated
                )
            return name, decorated
        if value < 32 or value == 127:
            break
        raw.append(value)
    raise InvalidLayout(f"Invalid or overlong type name at {ea:#x}")


class MsvcRtti:
    def __init__(self, width):
        self.width = width
        self.image = ida_nalt.get_imagebase() if width == 8 else 0
        self.hierarchies = {}
        self.names = {}

    def ref(self, value):
        if not value:
            raise InvalidLayout("Null RTTI link")
        return self.image + value

    def type_name(self, ea):
        if ea not in self.names:
            self.names[ea] = _type_name(ea, self.width)
        return self.names[ea]

    def hierarchy(self, ea, root):
        if (ea, root) in self.hierarchies:
            return self.hierarchies[ea, root]
        signature, flags, count, array_ref = read_record(ea, "4I", 16)
        if signature != 0 or flags & ~7 or not 1 <= count <= 1024:
            raise InvalidLayout(f"Invalid or unsupported hierarchy header at {ea:#x}")
        array = self.ref(array_ref)
        bases = self.base_array(array, root, count)
        result = dict(
            hierarchy=hex(ea),
            base_array=hex(array),
            hierarchy_attributes=flags,
            multiple=bool(flags & 1),
            virtual=bool(flags & 2),
            ambiguous=bool(flags & 4),
        )
        self.hierarchies[ea, root] = result, bases
        return result, bases

    def base_array(self, array, root, count):
        if not 1 <= count <= 1024:
            raise InvalidLayout("Unsupported base descriptor count")
        refs = read_record(array, f"{count}I", count * 4)
        bases = []
        # MSVC stores a preorder traversal. Each descriptor counts its descendants.
        ancestors = []
        for i, ref in enumerate(refs):
            bcd = self.ref(ref)
            td, nested, mdisp, pdisp, vdisp, attrs = read_record(bcd, "2I3iI", 24)
            td = self.ref(td)
            while ancestors and ancestors[-1][1] <= i:
                ancestors.pop()
            end = i + nested + 1
            if (i == 0 and (td != root or end != count)) or (
                i and (not ancestors or end > ancestors[-1][1])
            ):
                raise InvalidLayout(f"Inconsistent RTTI subtree at {bcd:#x}")
            if pdisp < -1 or (pdisp >= 0 and (vdisp < 0 or vdisp % 4)):
                raise InvalidLayout(f"Invalid virtual base displacement at {bcd:#x}")
            name, raw = self.type_name(td)
            bases.append(
                dict(
                    index=i,
                    parent=ancestors[-1][0] if ancestors else None,
                    name=name,
                    raw_name=raw,
                    descriptor=hex(bcd),
                    type_descriptor=hex(td),
                    mdisp=mdisp,
                    pdisp=pdisp,
                    vdisp=vdisp,
                    attributes=attrs,
                )
            )
            ancestors.append((i, end))
        return bases

    def table(self, address):
        locator = read_pointer(address - self.width, self.width)
        if not locator:
            raise InvalidLayout("Missing Complete Object Locator pointer")
        return self.locator(locator)

    def locator(self, locator):
        sig, offset, cd, td, chd = read_record(locator, "5I", 20)
        if sig not in ((0, 1) if self.width == 8 else (0,)):
            raise InvalidLayout("Unknown Complete Object Locator signature")
        if sig == 1 and self.ref(read_record(locator + 20, "I", 4)[0]) != locator:
            raise InvalidLayout("Incorrect Complete Object Locator self RVA")
        td = self.ref(td)
        name, raw = self.type_name(td)
        hierarchy, bases = self.hierarchy(self.ref(chd), td)
        return dict(
            locator=hex(locator),
            locator_revision=sig,
            class_name=name,
            raw_name=raw,
            type_descriptor=hex(td),
            vfptr_offset=offset,
            construction_displacement_offset=cd,
            **hierarchy,
        ), bases


_ITANIUM_KINDS = {
    "N10__cxxabiv117__class_type_infoE": "class",
    "N10__cxxabiv120__si_class_type_infoE": "si",
    "N10__cxxabiv121__vmi_class_type_infoE": "vmi",
}


def read_cstring(ea):
    if not ea or ea >= ida_idaapi.BADADDR:
        return ""
    data = bytearray()
    for pos in range(ea, ea + 1024, 32):
        chunk = read_bytes(pos, 32)
        if chunk is None:
            for i in range(32):
                byte = read_pointer(pos + i, 1)
                if byte is None:
                    return ""
                if byte == 0:
                    return data.decode("utf-8", "replace")
                data.append(byte)
        elif b"\0" in chunk:
            data.extend(chunk.split(b"\0", 1)[0])
            return data.decode("utf-8", "replace")
        else:
            data.extend(chunk)
    return ""


def signed_word(value, width):
    top = 1 << (width * 8 - 1)
    return (value ^ top) - top


class ItaniumRtti:
    def __init__(self, width):
        self.width = width
        self.nodes = {}
        # Darwin arm64 libc++ marks non-unique RTTI names with the pointer's top bit.
        self.tagged_names = (
            width == 8
            and ida_ida.inf_get_filetype() == ida_ida.f_MACHO
            and ida_ida.inf_get_procname().lower() == "arm"
        )

    def encoded_name(self, td):
        pointer = read_pointer(td + self.width, self.width)
        if self.tagged_names and pointer:
            pointer &= (1 << 63) - 1
        return read_cstring(pointer)

    def node(self, td):
        if td in self.nodes:
            return self.nodes[td]
        w = self.width
        vptr = read_pointer(td, w)
        if not vptr or vptr < 2 * w:
            raise InvalidLayout("Missing Itanium type_info vptr")
        sym = ida_name.get_ea_name(vptr - 2 * w).lstrip("_").split("@")[0]
        kind = _ITANIUM_KINDS.get(sym[3:]) if sym.startswith("ZTV") else None
        if not kind:
            # Statically linked and stripped: identify the runtime type by its own RTTI.
            meta = read_pointer(vptr - w, w)
            encoded = self.encoded_name(meta) if meta else ""
            kind = _ITANIUM_KINDS.get(encoded)
        if not kind:
            raise InvalidLayout("Unresolved Itanium class_type_info implementation")
        raw = self.encoded_name(td).removeprefix("*")
        if not raw or len(raw) > 1000:
            raise InvalidLayout("Invalid Itanium type name")
        pretty = ida_name.demangle_name("_ZTS" + raw, ida_name.MNG_SHORT_FORM)
        if not pretty:
            raise InvalidLayout("Invalid Itanium type encoding")
        name = pretty.removeprefix("\x60typeinfo name for'").removeprefix(
            "typeinfo name for "
        )
        links = []
        flags = 0
        if kind == "si":
            links.append((read_pointer(td + 2 * w, w), 0, False, True))
        elif kind == "vmi":
            flags, count = read_record(td + 2 * w, "2I", 8)
            if flags & ~3 or not 1 <= count <= 1024:
                raise InvalidLayout("Invalid Itanium multiple inheritance header")
            for i in range(count):
                pos = td + 2 * w + 8 + i * 2 * w
                entry = read_bytes(pos, 2 * w)
                if not entry:
                    raise InvalidLayout("Truncated Itanium base descriptor")
                desc = int.from_bytes(entry[w:], "little", signed=True)
                if desc & 0xFC:
                    raise InvalidLayout("Unknown Itanium base flags")
                links.append(
                    (
                        int.from_bytes(entry[:w], "little"),
                        desc >> 8,
                        bool(desc & 1),
                        bool(desc & 2),
                    )
                )
        self.nodes[td] = name, raw, kind, flags, links
        return self.nodes[td]

    def hierarchy(self, td):
        pending = [(td, None, 0, False, True, frozenset())]
        bases = []
        while pending:
            current, parent, disp, virtual, public, path = pending.pop()
            if not current or current in path or len(bases) + len(pending) >= 1024:
                raise InvalidLayout("Cyclic, null or oversized Itanium base graph")
            name, raw, kind, flags, links = self.node(current)
            index = len(bases)
            bases.append(
                dict(
                    index=index,
                    parent=parent,
                    name=name,
                    raw_name=raw,
                    type_descriptor=hex(current),
                    type_kind=kind,
                    virtual=virtual,
                    public=public,
                    offset=disp,
                )
            )
            pending.extend(
                (child, index, off, v, p, path | {current})
                for child, off, v, p in reversed(links)
            )
        return bases

    def table(self, address):
        td = read_pointer(address - self.width, self.width)
        top = read_pointer(address - 2 * self.width, self.width)
        if not td or top is None:
            raise InvalidLayout("Missing Itanium vtable prefix")
        top = signed_word(top, self.width)
        bases = self.hierarchy(td)
        name, raw, kind, flags, _ = self.node(td)
        return dict(
            class_name=name,
            raw_name=raw,
            type_descriptor=hex(td),
            type_kind=kind,
            hierarchy_attributes=flags,
            offset_to_top=top,
            vfptr_offset=-top,
        ), bases


class TableParser:
    def __init__(self, width):
        self.width = width
        self.msvc = MsvcRtti(width)
        self.itanium = ItaniumRtti(width)
