"""Decode compiler-specific C++ ABI metadata in the current IDB."""

import re
from struct import unpack

import ida_bytes
import ida_ida
import ida_idaapi
import ida_idp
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
    return (
        int.from_bytes(data, "big" if ida_ida.inf_is_be() else "little")
        if data
        else None
    )


def read_record(ea, fmt, size):
    data = read_bytes(ea, size)
    if not data:
        raise InvalidLayout(f"Unavailable {size}-byte record at {ea:#x}")
    return unpack((">" if ida_ida.inf_is_be() else "<") + fmt, data)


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

    def exception_type(self, ea):
        raw = read_cstring(ea + self.width * 2)
        if not raw.startswith(".") or not raw.isprintable() or "\ufffd" in raw:
            raise InvalidLayout("Invalid Microsoft exception type descriptor")
        if raw.startswith((".?AV", ".?AU")):
            name = self.type_name(ea)[0]
        else:
            decorated = "??_R0" + raw[1:] + "@8"
            pretty = ida_name.demangle_name(decorated, ida_name.MNG_SHORT_FORM)
            if not pretty:
                raise InvalidLayout("Invalid Microsoft exception type name")
            name = pretty.removesuffix(" `RTTI Type Descriptor'")
        return dict(type_descriptor=hex(ea), raw_name=raw, type_name=name)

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
            if attrs & 0x40:
                link = self.ref(read_record(bcd + 24, "I", 4)[0])
                bases[-1]["base_hierarchy"] = hex(link)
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


for _kind in (
    "fundamental",
    "array",
    "function",
    "enum",
    "pointer",
    "pointer_to_member",
    "pbase",
):
    _abi_name = f"__{_kind}_type_info"
    _ITANIUM_KINDS[f"N10__cxxabiv1{len(_abi_name)}{_abi_name}E"] = _kind


class ItaniumRtti:
    def __init__(self, width, m68k=False, relative=False):
        self.component = 4 if relative else width
        self.m68k = m68k
        self.copy_names = None
        self.hppa = width == 4 and ida_ida.inf_get_procname().lower() == "hppa"
        self.import_vptrs = None
        self.type_imports = None
        self.width = width
        self.nodes = {}
        # Darwin arm64 libc++ marks non-unique RTTI names with the pointer's top bit.
        self.tagged_names = (
            width == 8
            and ida_ida.inf_get_filetype() == ida_ida.f_MACHO
            and ida_ida.inf_get_procname().lower() == "arm"
        )

    def copy_name(self, ea):
        if (
            self.width != 4
            or (
                not ida_ida.inf_is_be()
                and ida_ida.inf_get_procname().lower() not in ("sh3", "sh4")
            )
            or ida_ida.inf_get_filetype() != ida_ida.f_ELF
        ):
            return ""
        if self.copy_names is None:
            from .cpp_elf_copy import rtti_names

            self.copy_names = rtti_names(endian=">" if ida_ida.inf_is_be() else "<")
        return self.copy_names.get(ea, "")

    def encoded_name(self, td):
        pointer = read_pointer(td + self.width, self.width)
        if self.tagged_names and pointer:
            pointer &= (1 << 63) - 1
        return read_cstring(pointer)

    def native_runtime_kind(self, vptr):
        """Check pointer-width libc++abi tables linked into a relative-vtable ELF."""
        w = self.width
        if not (
            self.component == 4
            and w == 8
            and ida_ida.inf_get_filetype() == ida_ida.f_ELF
            and ida_ida.inf_get_procname().lower() == "metapc"
            and vptr % w == 0
        ):
            return None
        # The relative frontend points eight bytes into the table. RTTI
        # supplied by the native runtime still points at its first method.
        cell = vptr if read_pointer(vptr - w, w) == 0 else vptr - w
        if read_pointer(cell - w, w) != 0:
            return None
        meta = read_pointer(cell, w)
        if not meta or meta % w:
            return None
        kind = _ITANIUM_KINDS.get(self.encoded_name(meta))
        if not kind:
            return None
        for slot in (cell + w, cell + 2 * w):
            method = read_pointer(slot, w)
            seg = ida_segment.getseg(method) if method else None
            if (
                not seg
                or not seg.perm & ida_segment.SEGPERM_EXEC
                or not ida_bytes.is_code(ida_bytes.get_flags(method))
            ):
                return None
        # These runtime implementation classes use the native single-inheritance
        # metaclass. Its descriptor points back to its own method address point.
        ap = read_pointer(meta, w)
        if not ap or ap % w or read_pointer(ap - 2 * w, w) != 0:
            return None
        root = read_pointer(ap - w, w)
        if (
            root
            and read_pointer(root, w) == ap
            and self.encoded_name(root) == "N10__cxxabiv120__si_class_type_infoE"
        ):
            return kind

    def type_header(self, td):
        w = self.width
        vptr = read_pointer(td, w)
        if not vptr or vptr < 2 * w:
            raise InvalidLayout("Missing Itanium type_info vptr")
        sym = ida_name.get_ea_name(vptr - 2 * self.component).lstrip("_").split("@")[0]
        if self.hppa:
            # Old PA-RISC RELA objects also contain the addend in the input word.
            # IDA may apply it twice, landing beside an unrelated imported symbol.
            candidates = (vptr - 8, vptr - 16)
            if any(
                (seg := ida_segment.getseg(a)) and seg.type == ida_segment.SEG_XTRN
                for a in candidates
            ):
                if self.import_vptrs is None:
                    from .cpp_elf_copy import rtti_names

                    self.import_vptrs = rtti_names(import_vptrs=True)
                name = self.import_vptrs.get(td)
                if not name or not any(
                    ida_name.get_ea_name(a).split("@")[0] == name for a in candidates
                ):
                    raise InvalidLayout("Unverified PA-RISC type_info vptr relocation")
                sym = name.lstrip("_")
        kind = _ITANIUM_KINDS.get(sym[3:]) if sym.startswith("ZTV") else None
        if not kind:
            alias = self.copy_name(vptr - 2 * w)
            if alias.startswith("_ZTV"):
                kind = _ITANIUM_KINDS.get(alias[4:])
        if not kind:
            # Statically linked and stripped: identify the runtime type by its own RTTI.
            try:
                meta, _ = self.descriptor_at(vptr)
            except InvalidLayout:
                meta = None
            encoded = self.encoded_name(meta) if meta else ""
            kind = _ITANIUM_KINDS.get(encoded)
            if encoded.startswith("$__cxxabiv1@"):
                # Clang-enhanced BCC32 retains Borland names in Itanium type_info.
                impl = encoded.split("@", 1)[1]
                kind = _ITANIUM_KINDS.get(f"N10__cxxabiv1{len(impl)}{impl}E")
        if not kind:
            kind = self.native_runtime_kind(vptr)
        if not kind:
            raise InvalidLayout("Unresolved Itanium class_type_info implementation")
        raw = self.encoded_name(td).removeprefix("*")
        if not raw or len(raw) > 1000:
            raise InvalidLayout("Invalid Itanium type name")
        if (
            raw.startswith("$")
            and all(ch.isprintable() for ch in raw)
            and "\ufffd" not in raw
        ):
            mask = (ida_name.MNG_LONG_FORM & ~ida_name.M_COMPILER) | ida_name.MT_BORLAN
            pretty = ida_name.demangle_name("@" + raw[1:] + "@probe$qqrv", mask) or ""
            name = (
                pretty.partition("::probe(")[0].removeprefix("__fastcall ")
                if "::probe(" in pretty
                else raw[1:].replace("@", "::")
            )
            return name, raw, kind
        pretty = ida_name.demangle_name("_ZTS" + raw, ida_name.MNG_SHORT_FORM)
        qualifiers = ""
        if not pretty and kind == "pointer_to_member":
            # IDA 9.2 rejects _ZTSM4BothKi but demangles its unqualified scalar form.
            owner = read_pointer(td + 4 * w, w)
            owner_raw = self.encoded_name(owner).removeprefix("*") if owner else ""
            prefix = "M" + owner_raw
            if owner_raw and raw.startswith(prefix):
                suffix = re.fullmatch(
                    r"(V?)(K?)([bcahstijlmxynofdegw])", raw[len(prefix) :]
                )
                if suffix and (suffix[1] or suffix[2]):
                    flags = read_record(td + 2 * w, "I", 4)[0]
                    if flags & 3 == (bool(suffix[1]) << 1) | bool(suffix[2]):
                        pretty = ida_name.demangle_name(
                            "_ZTS" + prefix + suffix[3], ida_name.MNG_SHORT_FORM
                        )
                        qualifiers = ("const " if suffix[2] else "") + (
                            "volatile " if suffix[1] else ""
                        )
        if not pretty:
            raise InvalidLayout("Invalid Itanium type encoding")
        name = pretty.removeprefix("\x60typeinfo name for'").removeprefix(
            "typeinfo name for "
        )
        return qualifiers + name, raw, kind

    def pe_type_import(self, ea):
        if ida_ida.inf_get_filetype() != ida_ida.f_PE:
            return {}
        if self.type_imports is None:
            self.type_imports = {}
            for i in range(ida_nalt.get_import_module_qty()):
                module = ida_nalt.get_import_module_name(i)

                def visit(slot, name, ordinal):
                    if name and name.startswith("_ZTI"):
                        self.type_imports[slot] = (name, module)
                    return True

                ida_nalt.enum_import_names(i, visit)
        imported = self.type_imports.get(ea)
        if not imported:
            return {}
        symbol, module = imported
        raw = symbol[4:]
        pretty = ida_name.demangle_name("_ZTS" + raw, ida_name.MNG_SHORT_FORM)
        if not pretty:
            return {}
        return dict(
            type_name=pretty.removeprefix("`typeinfo name for'").removeprefix(
                "typeinfo name for "
            ),
            raw_name=raw,
            type_evidence="pe_import",
            type_import_address=hex(ea),
            import_module=module,
        )

    def exception_type(self, td):
        result = dict(type_descriptor=hex(td))
        try:
            name, raw, kind = self.type_header(td)
            result.update(
                type_name=name, raw_name=raw, type_kind=kind, type_evidence="type_info"
            )
        except InvalidLayout:
            # Dynamic linking can leave just the imported type_info symbol in the IDB.
            symbol = ida_name.get_ea_name(td).split("@")[0].lstrip("_")
            if not symbol.startswith("ZTI"):
                symbol = self.copy_name(td).lstrip("_")
            if symbol.startswith("ZTI"):
                raw = symbol[3:]
                name = ida_name.demangle_name("_ZTS" + raw, ida_name.MNG_SHORT_FORM)
                if name:
                    result.update(
                        type_name=name.removeprefix("`typeinfo name for'").removeprefix(
                            "typeinfo name for "
                        ),
                        raw_name=raw,
                        type_evidence="symbol",
                    )
        return result

    def node(self, td):
        if td in self.nodes:
            return self.nodes[td]
        w = self.width
        name, raw, kind = self.type_header(td)
        if kind not in ("class", "si", "vmi"):
            raise InvalidLayout("Vtable prefix refers to a non-class type")
        links = []
        flags = 0
        if kind == "si":
            links.append((read_pointer(td + 2 * w, w), 0, False, True))
        elif kind == "vmi":
            flags, count = read_record(td + 2 * w, "2I", 8)
            # IBM XL sets bit 3 on ELFv2 PowerPC class hierarchies. Preserve it in the result.
            allowed = 11 if ida_ida.inf_get_procname().lower() == "ppcl" else 3
            # GNU 3.3 on 32-bit PowerPC and PA-RISC also encodes non-public (4) and public (8) bases.
            if (
                w == 4
                and ida_ida.inf_is_be()
                and ida_ida.inf_get_procname().lower() in ("ppc", "hppa")
            ):
                allowed |= 12
            if flags & ~allowed or not 1 <= count <= 1024:
                raise InvalidLayout("Invalid Itanium multiple inheritance header")
            for i in range(count):
                pos = td + 2 * w + 8 + i * 2 * w
                child, desc = read_record(pos, "Ii" if w == 4 else "Qq", 2 * w)
                if desc & 0xFC:
                    raise InvalidLayout("Unknown Itanium base flags")
                links.append(
                    (
                        child,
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

    def descriptor_at(self, address):
        entry = read_pointer(address - self.component, self.component)
        if self.component == self.width:
            return entry, None
        if not entry:
            raise InvalidLayout("Missing relative RTTI proxy displacement")
        proxy = address + signed_word(entry, self.component)
        if proxy % self.width:
            raise InvalidLayout("Unaligned relative RTTI proxy")
        return read_pointer(proxy, self.width), proxy

    def table(self, address):
        component = self.component
        td, proxy = self.descriptor_at(address)
        encoding = {}
        if proxy is not None:
            encoding.update(
                slot_encoding="relative32", slot_stride=component, rtti_proxy=hex(proxy)
            )
        top = read_pointer(address - 2 * component, component)
        if not td or top is None:
            raise InvalidLayout("Missing Itanium vtable prefix")
        top = signed_word(top, component)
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
            **encoding,
        ), bases


class WatcomRtti:
    """Open Watcom flat x86 RTTI, as emitted by cgbkrtti.c and used by rttisupp.cpp."""

    def __init__(self):
        self.names = {}

    def type_name(self, td):
        if td not in self.names:
            raw = read_cstring(td + 4)
            if not (raw.startswith("$") and raw.endswith("$$") and raw.isprintable()):
                raise InvalidLayout("Invalid Watcom class name")
            mask = (ida_name.MNG_LONG_FORM & ~ida_name.M_COMPILER) | ida_name.MT_WATCOM
            pretty = ida_name.demangle_name("W?probe$n" + raw, mask)
            if pretty and pretty.endswith(" probe"):
                name = pretty[:-6]
            else:
                # The selected program loader may disable Watcom demangling.
                pieces = raw[1:-2].split("$:")
                name = (
                    "::".join(reversed(pieces))
                    if all(p.isidentifier() for p in pieces)
                    else raw
                )
            self.names[td] = name, raw
        return self.names[td]

    def table(self, address):
        adjust = read_pointer(address - 4, 4)
        if not adjust:
            raise InvalidLayout("Missing Watcom RTTI adjustor")
        relative, delta = read_record(adjust, "2I", 8)
        distance = relative & ~1
        if not distance or distance % 8 or distance > 1024 * 8:
            raise InvalidLayout("Invalid Watcom class descriptor displacement")
        descriptor = adjust + distance
        td, vbptr = read_record(descriptor, "2I", 8)
        name, raw = self.type_name(td)
        bases = [
            dict(
                index=0,
                name=name,
                raw_name=raw,
                type_descriptor=hex(td),
                offset=0,
                virtual=False,
            )
        ]
        has_virtual = False
        if vbptr != 0xFFFFFFFF:
            for index in range(1, 1025):
                pos = descriptor + 8 + (index - 1) * 12
                vb_index, flags, offset, base = read_record(pos, "HHII", 12)
                if flags & ~15 or (index != 1 and flags & 8):
                    raise InvalidLayout("Invalid Watcom base flags")
                if index == 1:
                    has_virtual = bool(flags & 8)
                if bool(flags & 1) != bool(vb_index) or (vb_index and not has_virtual):
                    raise InvalidLayout("Inconsistent Watcom virtual-base index")
                base_name, base_raw = self.type_name(base)
                bases.append(
                    dict(
                        index=index,
                        name=base_name,
                        raw_name=base_raw,
                        type_descriptor=hex(base),
                        descriptor=hex(pos),
                        offset=offset,
                        virtual=bool(flags & 1),
                        vb_index=vb_index,
                        inaccessible_or_ambiguous=bool(flags & 2),
                        attributes=flags,
                    )
                )
                if flags & 4:
                    break
            else:
                raise InvalidLayout("Unterminated Watcom base list")
        return dict(
            class_name=name,
            raw_name=raw,
            type_descriptor=hex(td),
            adjustor=hex(adjust),
            class_descriptor=hex(descriptor),
            vfptr_offset=delta,
            construction_displacement=bool(relative & 1),
            vbptr_offset=vbptr if has_virtual else None,
            virtual=has_virtual,
        ), bases


def _display_name(ea):
    name = read_cstring(ea)
    if (
        not name
        or not name[0].isalpha()
        and name[0] != "_"
        or not name.isprintable()
        or "\ufffd" in name
    ):
        raise InvalidLayout("Invalid C++ type display name")
    return name


class BorlandRtti:
    """Classic BCC32 TPID and primary/secondary vtable group headers."""

    def __init__(self):
        self.nodes = {}

    def node(self, td):
        if td not in self.nodes:
            size, mask, name_off, vfptr, flags, ordinary, virtual = read_record(
                td, "IHHiiHH", 20
            )
            if (
                not size
                or mask != 3
                or not 20 <= name_off <= 4096
                or vfptr < -1
                or vfptr >= size
            ):
                raise InvalidLayout("Invalid Borland class TPID")
            name = _display_name(td + name_off)
            edges = []
            for table, is_virtual in ((ordinary, False), (virtual, True)):
                if not table:
                    continue
                if table < name_off + len(name.encode("utf-8")) + 1:
                    raise InvalidLayout("Overlapping Borland base list")
                for i in range(1024):
                    pos = td + table + i * 12
                    child = read_pointer(pos, 4)
                    if child == 0:
                        break
                    child, offset, attrs = read_record(pos, "IiI", 12)
                    if attrs & ~31 or offset < 0 or offset >= size:
                        raise InvalidLayout("Invalid Borland base entry")
                    edges.append((child, offset, attrs, is_virtual))
                else:
                    raise InvalidLayout("Unterminated Borland base list")
            self.nodes[td] = name, size, vfptr, flags, edges
        return self.nodes[td]

    def table(self, address):
        subobject, group_back = read_record(address - 8, "2I", 8)
        if group_back % 4 or group_back > 65536:
            raise InvalidLayout("Invalid Borland vtable group offset")
        primary = address - group_back
        td, zero, back = read_record(primary - 12, "3I", 12)
        if not td or zero or back:
            raise InvalidLayout("Missing Borland primary vtable header")
        name, size, root_vfptr, flags, _ = self.node(td)
        if subobject >= size or root_vfptr < 0:
            raise InvalidLayout("Invalid Borland vfptr offset")
        bases = []
        pending = [(td, None, 0, 0, False, frozenset())]
        while pending:
            child, parent, offset, attrs, virtual, path = pending.pop()
            if child in path or len(bases) + len(pending) >= 1024:
                raise InvalidLayout("Cyclic or oversized Borland hierarchy")
            cname, _, _, _, edges = self.node(child)
            i = len(bases)
            bases.append(
                dict(
                    index=i,
                    parent=parent,
                    name=cname,
                    type_descriptor=hex(child),
                    offset=offset,
                    virtual=virtual,
                    attributes=attrs,
                    indirect_virtual=virtual and bool(attrs & 8),
                )
            )
            pending.extend(
                (node, i, disp, control, v, path | {child})
                for node, disp, control, v in reversed(edges)
            )
        return dict(
            class_name=name,
            type_descriptor=hex(td),
            primary_table=hex(primary),
            object_size=size,
            vfptr_offset=subobject or root_vfptr,
            attributes=flags,
        ), bases


class DigitalMarsRtti:
    """Digital Mars Win32 type_info and its packed list of base offsets."""

    def descriptor(self, td):
        kind, count = read_record(td, "BH", 3)
        if kind != 2 or count > 1024:
            raise InvalidLayout("Invalid Digital Mars class descriptor")
        return _display_name(td + 3 + count * 8), count

    def table(self, address):
        obj = read_pointer(address - 4, 4)
        if not obj:
            raise InvalidLayout("Missing Digital Mars type_info pointer")
        vptr, td = read_record(obj, "2I", 8)
        # Type_info describes itself through a two-way link to its runtime vtable.
        meta = read_pointer(vptr, 4)
        if not meta or read_pointer(meta, 4) != vptr:
            raise InvalidLayout("Invalid Digital Mars type_info runtime vtable")
        meta_td = read_pointer(meta + 4, 4)
        if not meta_td or self.descriptor(meta_td)[0] not in (
            "Type_info",
            "std::type_info",
        ):
            raise InvalidLayout("Unknown Digital Mars type_info implementation")
        name, count = self.descriptor(td)
        bases = [dict(index=0, name=name, type_descriptor=hex(td), offset=0)]
        for i in range(count):
            pos = td + 3 + 8 * i
            offset, child = read_record(pos, "iI", 8)
            cname, _ = self.descriptor(child)
            bases.append(
                dict(index=i + 1, name=cname, offset=offset, type_descriptor=hex(child))
            )
        # Every table in a group can point to the exact same type_info object.
        return dict(
            class_name=name, type_descriptor=hex(td), type_info_object=hex(obj)
        ), bases


def gnu2_name(name):
    """Recognize GNU 2 thunk and non-thunk symbols in ELF and DJGPP COFF."""
    if name.startswith(("___tf", "___ti", "___vt_", "___rtti_")):
        return name[1:]
    if name.startswith("_vt."):
        return "__vt_" + name[4:]
    if name.startswith("__vt$"):
        return "__vt_" + name[5:]
    return name


def _gnu_push_args(call, count, floor):
    import idc
    import ida_regfinder

    args = []
    cursor = call
    for _ in range(count):
        cursor = idc.prev_head(cursor, floor)
        if cursor == ida_idaapi.BADADDR or idc.print_insn_mnem(cursor) != "push":
            raise InvalidLayout("Unresolved GNU v2 RTTI constructor arguments")
        kind = idc.get_operand_type(cursor, 0)
        value = idc.get_operand_value(cursor, 0)
        if kind == idc.o_reg:
            # Optimized getters can keep the descriptor in a callee-saved register.
            value = ida_regfinder.find_reg_value(cursor, value)
        if kind not in (idc.o_imm, idc.o_reg) or value is None:
            raise InvalidLayout("Unresolved GNU v2 RTTI constructor arguments")
        args.append(value)
    return args


def _gnu_stack_calls(getter, m68k):
    import idautils
    import idc
    from itertools import islice

    helpers = {"__rtti_user": 2, "__rtti_si": 3, "__rtti_class": 4}
    for pc in islice(idautils.FuncItems(getter), 256):
        mnemonic = idc.print_insn_mnem(pc).split(".")[0]
        if mnemonic not in (("bsr", "jsr") if m68k else ("call",)):
            continue
        helper = gnu2_name(ida_name.get_ea_name(idc.get_operand_value(pc, 0)))
        if helper not in helpers:
            continue
        if m68k:
            from .cpp_m68k import getter_arguments

            args = getter_arguments(pc, helpers[helper], getter)
        else:
            args = _gnu_push_args(pc, helpers[helper], getter)
        yield pc, helper, args


class Gnu2Rtti:
    """Pre-Itanium GNU vtables with getter-based or startup-initialized RTTI."""

    def __init__(self, m68k=False, sh=False):
        self.nodes = {}
        self.m68k = m68k
        self.sh = sh
        self.initializers = {}

    def _getter(self, getter, inline_storage=None):
        symbol = ida_name.get_ea_name(getter)
        if not gnu2_name(symbol).startswith("__tf"):
            raise InvalidLayout("Missing GNU v2 type_info getter symbol")
        storage = inline_storage
        if storage is None:
            storage = ida_name.get_name_ea(
                ida_idaapi.BADADDR, symbol.replace("__tf", "__ti", 1)
            )
        if storage == ida_idaapi.BADADDR:
            raise InvalidLayout("Missing GNU v2 type_info storage")
        raw = gnu2_name(ida_name.get_ea_name(storage))[4:]
        if self.sh:
            from .cpp_sh import dispatch
            import ida_funcs

            if getter not in self.initializers:
                calls = []
                func = ida_funcs.get_func(getter)
                if func and func.start_ea == getter:
                    dispatch(func, initializers=calls)
                self.initializers[getter] = calls
            calls = self.initializers[getter]
        else:
            calls = _gnu_stack_calls(getter, self.m68k)
        for pc, helper, args in calls:
            if args[0] != storage:
                # A derived getter may inline one or more base initializers.
                continue
            if read_cstring(args[1]) != raw:
                raise InvalidLayout("Inconsistent GNU v2 type_info initializer")
            links = []
            if helper == "__rtti_si":
                links.append((args[2], 0, False, 1))
            elif helper == "__rtti_class":
                if not 1 <= args[3] <= 1024:
                    raise InvalidLayout("Invalid GNU v2 RTTI base count")
                for i in range(args[3]):
                    child, word = read_record(args[2] + i * 8, "2I", 8)
                    if ida_ida.inf_is_be():
                        access, virtual, displacement = (
                            word & 3,
                            bool(word & 4),
                            word >> 3,
                        )
                    else:
                        access, virtual, displacement = (
                            word >> 30,
                            bool(word & 0x20000000),
                            word & 0x1FFFFFFF,
                        )
                    if not access:
                        raise InvalidLayout("Invalid GNU v2 base access")
                    links.append((child, displacement, virtual, access))
            return (
                dict(type_descriptor=hex(storage), type_initializer=hex(pc))
                if inline_storage is not None
                else dict(type_descriptor=hex(storage), type_getter=hex(getter)),
                raw,
                links,
            )
        raise InvalidLayout("Missing GNU v2 RTTI initialization call")

    def _inlined_getter(self, storage):
        import ida_funcs
        import idautils
        from itertools import islice

        owners = set()
        for ref in islice(idautils.DataRefsTo(storage), 256):
            fn = ida_funcs.get_func(ref)
            if not fn or fn.start_ea in owners:
                continue
            owners.add(fn.start_ea)
            if gnu2_name(ida_name.get_ea_name(fn.start_ea)).startswith("__tf"):
                try:
                    return self._getter(fn.start_ea, storage)
                except InvalidLayout:
                    continue
        raise InvalidLayout("Missing GNU v2 inlined type initializer")

    def _startup_descriptor(self, storage):
        import idautils
        import idc
        from itertools import islice

        segment = ida_segment.getseg(storage)
        if storage % 4 or not segment or storage + 28 > segment.end_ea:
            raise InvalidLayout("Truncated GNU 2.7 class descriptor")
        symbol = ida_name.get_ea_name(storage)
        ctor = "__17__class_type_infoPCcPP9type_infoPiT3PQ217__class_type_info11access_modei"
        for ref in islice(idautils.DataRefsTo(storage), 256):
            if idc.print_insn_mnem(ref) != "push":
                continue
            call = ref + ida_bytes.get_item_size(ref)
            if (
                idc.print_insn_mnem(call) != "call"
                or ida_name.get_ea_name(idc.get_operand_value(call, 0)) != ctor
            ):
                continue
            td, name, bases, offsets, virtuals, access, count = _gnu_push_args(
                call, 7, max(0, call - 36)
            )
            if td != storage or read_cstring(name) != symbol or count > 1024:
                raise InvalidLayout("Inconsistent GNU 2.7 class descriptor initializer")
            links = []
            for i in range(count):
                (child,) = read_record(bases + 4 * i, "I", 4)
                (disp,) = read_record(offsets + 4 * i, "i", 4)
                (virtual,) = read_record(virtuals + 4 * i, "I", 4)
                (level,) = read_record(access + 4 * i, "I", 4)
                if (
                    not ida_name.get_ea_name(child).startswith("TD.")
                    or virtual > 1
                    or level > 2
                ):
                    raise InvalidLayout("Invalid GNU 2.7 base record")
                links.append((child, disp, bool(virtual), level + 1))
            return (
                dict(type_descriptor=hex(storage), type_initializer=hex(call)),
                symbol[3:],
                links,
            )
        raise InvalidLayout("Missing GNU 2.7 class descriptor initializer")

    def node(self, ref):
        if ref not in self.nodes:
            if ida_name.get_ea_name(ref).startswith("TD."):
                fields, raw, edges = self._startup_descriptor(ref)
            elif gnu2_name(ida_name.get_ea_name(ref)).startswith("__ti"):
                fields, raw, edges = self._inlined_getter(ref)
            else:
                fields, raw, edges = self._getter(ref)
            mask = (ida_name.MNG_LONG_FORM & ~ida_name.M_COMPILER) | ida_name.MT_GNU
            pretty = ida_name.demangle_name("__vt_" + raw, mask) or raw
            fields.update(raw_name=raw, name=pretty.removesuffix("::`vtbl'"))
            self.nodes[ref] = fields, edges
        return self.nodes[ref]

    @staticmethod
    def is_type_reference(ea):
        return gnu2_name(ida_name.get_ea_name(ea)).startswith(("__tf", "TD."))

    def layout(self, ea, code_target):
        top_word = read_pointer(ea, 4)
        if top_word is None:
            return None
        getter = read_pointer(ea + 4, 4)
        if getter and self.is_type_reference(getter):
            # A compact table stores signed 16-bit deltas with a zero reserved
            # halfword. In low-address images, these words can also point into
            # .text. Use the table symbol or the negative subobject displacement
            # in its header before treating the first slot as a thunk pointer.
            name = ida_name.get_ea_name(ea)
            compact = name.startswith(("_vt.", "__vt$")) or (
                0x8000 <= top_word <= 0xFFFF and code_target(ea + 12, 4)
            )
            if not compact and code_target(ea + 8, 4):
                return (
                    getter,
                    signed_word(top_word, 4),
                    dict(
                        first_slot=hex(ea + 8),
                        slot_stride=4,
                        slot_encoding="gnu2_thunk_pointer",
                    ),
                )
            delta_size = 2
        elif getter == 0:
            getter = read_pointer(ea + 8, 4)
            if not getter or not self.is_type_reference(getter):
                return None
            delta_size = 4
        else:
            return None
        pointer_offset = 2 * delta_size
        packed = pointer_offset + 4
        strides = [packed]
        if delta_size == 4 and ida_ida.inf_get_filetype() == ida_ida.f_PE:
            # MinGW 2.95 huge-object records have a trailing four-byte pad.
            strides.append(16)
        if read_pointer(ea + delta_size, delta_size) != 0:
            return None
        for stride in strides:
            if read_pointer(ea + stride + delta_size, delta_size) != 0:
                continue
            if stride != packed and read_pointer(ea + packed, 4) != 0:
                continue
            target = code_target(ea + stride + pointer_offset, 4)
            if target and not self.is_type_reference(target):
                break
        else:
            return None
        top = signed_word(read_pointer(ea, delta_size), delta_size)
        return (
            getter,
            top,
            dict(
                first_slot=hex(ea + stride),
                slot_stride=stride,
                slot_encoding=f"gnu2_delta{8 * delta_size}",
            ),
        )

    def table(self, getter, top):
        pending = [(getter, None, 0, False, 1, frozenset())]
        bases = []
        while pending:
            current, parent, offset, virtual, access, path = pending.pop()
            if current in path or len(bases) + len(pending) >= 1024:
                raise InvalidLayout("Cyclic or oversized GNU v2 hierarchy")
            fields, edges = self.node(current)
            index = len(bases)
            bases.append(
                dict(
                    index=index,
                    parent=parent,
                    **fields,
                    offset=offset,
                    virtual=virtual,
                    access=("public", "protected", "private")[access - 1],
                )
            )
            for child, disp, v, a in reversed(edges):
                csym = ida_name.get_ea_name(child)
                if "type_initializer" in fields and csym.startswith("TD."):
                    fn = child
                elif gnu2_name(csym).startswith("__ti"):
                    fn = ida_name.get_name_ea(
                        ida_idaapi.BADADDR, csym.replace("__ti", "__tf", 1)
                    )
                    if fn == ida_idaapi.BADADDR:
                        fn = child
                else:
                    raise InvalidLayout("Invalid GNU v2 base type link")
                pending.append((fn, index, disp, v, a, path | {current}))
        info = self.node(getter)[0].copy()
        info["class_name"] = info.pop("name")
        return dict(**info, offset_to_top=top, vfptr_offset=-top), bases


class MetrowerksRtti:
    """PowerPC EABI RTTIVTableHeader and type_info_base_list (MWRTTI)."""

    def type_name(self, td):
        if not td or td % 4:
            raise InvalidLayout("Invalid Metrowerks type descriptor")
        name = read_cstring(read_pointer(td, 4))
        if not name or not re.fullmatch(r"[a-zA-Z_$][\w:$<>,*& ()\[\].+-]*", name):
            raise InvalidLayout("Invalid Metrowerks class name")
        return name

    def hierarchy(self, td):
        rows = [
            dict(index=0, type_descriptor=hex(td), name=self.type_name(td), offset=0)
        ]
        pos = read_pointer(td + 4, 4)
        if pos is None or pos % 4:
            raise InvalidLayout("Invalid Metrowerks base list")
        if not pos:
            return rows
        group_left = 0
        while len(rows) < 512:
            child = read_pointer(pos, 4)
            if child == 0 and not group_left:
                return rows
            disp = read_pointer(pos + 4, 4)
            if not child or disp is None:
                raise InvalidLayout("Truncated Metrowerks base list")
            row = dict(
                index=len(rows),
                name=self.type_name(child),
                type_descriptor=hex(child),
                offset=disp & 0x7FFFFFFF,
            )
            if disp & 0x80000000:
                count = read_pointer(pos + 8, 4)
                if group_left or count is None or count > 510 - len(rows):
                    raise InvalidLayout("Invalid Metrowerks ambiguous base group")
                group_left = count
                group = len(rows)
                row.update(ambiguous_or_inaccessible=True, public_base_count=count)
                pos += 4
            elif group_left:
                row["access_group"] = group
                group_left -= 1
            if row["offset"] > 0xFFFFFF:
                raise InvalidLayout("Implausible Metrowerks base displacement")
            rows.append(row)
            pos += 8
        raise InvalidLayout("Unterminated Metrowerks base list")

    def table(self, address):
        td, top = read_record(address, "Ii", 8)
        if top > 0 or top < -0xFFFFFF:
            raise InvalidLayout("Invalid Metrowerks complete-object displacement")
        rows = self.hierarchy(td)
        return dict(
            evidence="metrowerks_rtti",
            class_name=rows[0]["name"],
            type_descriptor=hex(td),
            vfptr_offset=-top,
            first_slot=hex(address + 8),
        ), rows


class TableParser:
    def __init__(self, width, opd=None):
        self.opd = opd
        self.width = width
        self.m68k = ida_idp.ph_get_id() == ida_idp.PLFM_68K
        self.alignment = 2 if self.m68k else width
        self.relative = (
            ItaniumRtti(width, relative=True)
            if width == 8
            and ida_ida.inf_get_filetype() == ida_ida.f_ELF
            and not ida_ida.inf_is_be()
            and ida_ida.inf_get_procname().lower() in ("metapc", "riscv", "arm")
            else None
        )
        self.msvc = MsvcRtti(width)
        self.itanium = ItaniumRtti(width, self.m68k)
        self.gnu2 = (
            Gnu2Rtti(self.m68k, ida_idp.ph_get_id() == ida_idp.PLFM_SH)
            if width == 4
            and (
                self.m68k
                or ida_idp.ph_get_id() == ida_idp.PLFM_SH
                or ida_ida.inf_get_procname() == "metapc"
            )
            else None
        )
        self.tendra = None
        if (
            width == 4
            and ida_idp.ph_get_id() == ida_idp.PLFM_386
            and ida_ida.inf_get_filetype() == ida_ida.f_ELF
        ):
            from .cpp_tendra import TenDraRtti

            self.tendra = TenDraRtti()
        self.metrowerks = (
            MetrowerksRtti()
            if width == 4
            and ida_ida.inf_is_be()
            and ida_ida.inf_get_procname().lower() == "ppc"
            else None
        )
        self.decoders = [("msvc", self.msvc)]
        if ida_ida.inf_get_procname().lower() != "ia64l":
            self.decoders.append(("itanium", self.itanium))
        if width == 4 and ida_ida.inf_get_procname() == "metapc":
            self.decoders.extend(
                [
                    ("watcom", WatcomRtti()),
                    ("borland", BorlandRtti()),
                    ("digital_mars", DigitalMarsRtti()),
                ]
            )
