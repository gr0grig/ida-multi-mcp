"""TenDRA 4.x i386 ELF class RTTI and virtual member records."""

from .cpp_rtti import (
    InvalidLayout,
    read_cstring,
    read_pointer,
    read_record,
    signed_word,
)


TYPE_KINDS = (
    "fundamental",
    "fundamental",
    "void",
    "class",
    "union",
    "enum",
    "pointer",
    "reference",
    "pointer_to_member",
    "array",
    "bitfield",
    "function",
    "function",
    "other",
)


class TenDraRtti:
    def __init__(self):
        self.anchors = set()

    def header(self, ea, code_target, kind_filter=3):
        if not ea or ea % 4:
            raise InvalidLayout("Unaligned TenDRA type descriptor")
        kind, name, bases, vptr = read_record(ea, "4I", 16)
        if (
            (kind_filter is not None and kind != kind_filter)
            or kind > 13
            or not vptr
            or vptr % 4
            or bases % 4
        ):
            raise InvalidLayout("Invalid TenDRA class descriptor")
        if vptr not in self.anchors:
            # Every TYPE_INFO contains the same vfptr. Its own class descriptor
            # points back to this table, even in a fully stripped executable.
            owner, top = read_record(vptr, "Ih", 6)
            tag, text, base, back = read_record(owner, "4I", 16)
            if (
                top != -12
                or tag != 3
                or base
                or back != vptr
                or read_cstring(text) != "std::type_info"
                or read_pointer(vptr + 10, 2) != 0xFFFF
                or code_target(vptr + 12, 4) is None
            ):
                raise InvalidLayout("Invalid TenDRA std::type_info table")
            self.anchors.add(vptr)
        name = read_cstring(name)
        if not name or not name.isprintable() or "\ufffd" in name:
            raise InvalidLayout("Invalid TenDRA class name")
        return name, bases, vptr, kind

    def hierarchy(self, ea, code_target):
        rows = []

        def visit(td, parent, offset, access, virtual, path, anchor):
            if td in path or len(path) >= 64 or len(rows) >= 1024:
                raise InvalidLayout("Cyclic or oversized TenDRA class hierarchy")
            name, link, vptr, _ = self.header(td, code_target)
            if anchor and vptr != anchor:
                raise InvalidLayout("Inconsistent TenDRA type_info vfptr")
            index = len(rows)
            rows.append(
                dict(
                    index=index,
                    parent=parent,
                    name=name,
                    type_descriptor=hex(td),
                    offset=offset,
                    access=access,
                    public=access == "public",
                    virtual=virtual,
                )
            )
            seen = set()
            while link:
                if link % 4 or link in seen:
                    raise InvalidLayout("Invalid TenDRA base list")
                seen.add(link)
                child, disp, link, mode, virt = read_record(link, "Ii3I", 20)
                if mode > 2 or virt > 1 or disp < 0:
                    raise InvalidLayout("Invalid TenDRA base attributes")
                visit(
                    child,
                    index,
                    disp,
                    ("public", "protected", "private")[mode],
                    bool(virt),
                    path | {td},
                    vptr,
                )

        visit(ea, None, 0, "public", False, set(), None)
        return rows

    def type_detail(self, ea, offset, limit, code_target):
        name, link, anchor, kind = self.header(ea, code_target, None)
        info = dict(type_kind=TYPE_KINDS[kind], type_name=name)
        end = offset + limit
        if kind == 3:
            rows = self.hierarchy(ea, code_target)
            return dict(
                info,
                class_name=name,
                bases=rows[offset:end],
                base_count=len(rows),
                next_offset=end if len(rows) > end else None,
            )
        if kind == 8:
            return self.member_type(ea, code_target)
        if kind in (11, 12):
            info["linkage"] = "C++" if kind == 11 else "C"
        rows, seen = [], set()
        while link:
            if link % 4 or link in seen or len(seen) >= 1024:
                raise InvalidLayout("Cyclic or oversized TenDRA subtype list")
            seen.add(link)
            td, disp, link, flags, extent = read_record(link, "5I", 20)
            child, _, child_anchor, subkind = self.header(td, code_target, None)
            if (
                td == ea
                or disp
                or flags > 3
                or child_anchor != anchor
                or (extent and kind not in (9, 10))
            ):
                raise InvalidLayout("Invalid TenDRA subtype link")
            row = dict(
                type_descriptor=hex(td),
                type_name=child,
                type_kind=TYPE_KINDS[subkind],
                qualifier_flags=flags,
            )
            if kind in (11, 12):
                row["role"] = "return_type" if not rows else "parameter"
                if child == "..." and subkind == 2:
                    if not rows or link:
                        raise InvalidLayout("Invalid TenDRA variadic parameter")
                    row["role"] = "ellipsis"
            if kind == 9:
                info["element_count"] = extent
            if kind == 10:
                info["bit_width"] = extent
            rows.append(row)
        if (
            kind in (6, 7, 9, 10)
            and len(rows) != 1
            or kind in (11, 12)
            and not rows
            or kind not in (6, 7, 9, 10, 11, 12)
            and rows
        ):
            raise InvalidLayout("Invalid TenDRA subtype count")
        return dict(
            info,
            subtypes=rows[offset:end],
            subtype_count=len(rows),
            next_offset=end if len(rows) > end else None,
        )

    def member_type(self, ea, code_target):
        name, link, anchor, _ = self.header(ea, code_target, 8)
        owner, off, link2, access, virt = read_record(link, "5I", 20)
        if off or access or virt or not link2 or link2 == link or link2 % 4:
            raise InvalidLayout("Invalid TenDRA member-pointer owner link")
        pointee, off, tail, qualifiers, virt = read_record(link2, "5I", 20)
        owner_name, _, owner_anchor, _ = self.header(owner, code_target)
        target, _, target_anchor, kind = self.header(pointee, code_target, None)
        if (
            off
            or tail
            or qualifiers > 3
            or virt
            or owner_anchor != anchor
            or target_anchor != anchor
        ):
            raise InvalidLayout("Invalid TenDRA member-pointer pointee link")
        return dict(
            abi="tendra",
            type_name=name,
            type_kind="pointer_to_member",
            owner_type=owner_name,
            owner_type_descriptor=hex(owner),
            pointee=hex(pointee),
            pointee_type=target,
            pointee_kind=TYPE_KINDS[kind],
            qualifier_flags=qualifiers,
        )

    def stored_method(self, info, ea, obj, value):
        from .api_cpp import _code_target

        delta, index, field = read_record(ea, "hhI", 8)
        if index == 0:
            return dict(value, kind="null_member_function")
        value["this_adjustment"] = delta
        if index == -1:
            target = _code_target(ea + 4, 4)
            if target is None:
                raise InvalidLayout("Invalid TenDRA direct member-function target")
            return dict(value, kind="direct_member_function", target=hex(target))
        if index < 0:
            raise InvalidLayout("Invalid TenDRA virtual method index")
        vfptr = signed_word(field & 0xFFFF, 2)
        value.update(
            kind="virtual_member_function",
            slot_index=index - 1,
            slot_offset=index * 8,
            vfptr_offset=vfptr,
        )
        if obj is None:
            return value
        table = read_pointer(obj + vfptr, 4)
        if not table:
            raise InvalidLayout("Missing TenDRA receiver vtable")
        _, bases = self.table(table, _code_target)
        if not any(
            b["type_descriptor"] == info["owner_type_descriptor"] for b in bases
        ):
            raise InvalidLayout(
                "TenDRA receiver hierarchy does not contain the member owner"
            )
        # Index is one-based. Stop at the first non-method, even when a later
        # adjacent table happens to have a valid target at the requested offset.
        for n in range(1, index + 1):
            slot = table + n * 8
            target = _code_target(slot + 4, 4)
            if read_pointer(slot + 2, 2) != 0xFFFF or target is None:
                raise InvalidLayout("TenDRA virtual index exceeds the method table")
        adjustment = read_record(slot, "h", 2)[0]
        return dict(
            value,
            vtable=hex(table),
            slot_address=hex(slot),
            target=hex(target),
            adjusted_receiver=hex(obj + adjustment),
            slot_this_adjustment=adjustment,
        )

    def table(self, ea, code_target):
        td, top = read_record(ea, "Ih", 6)
        if top > 0 or read_pointer(ea + 10, 2) != 0xFFFF or not code_target(ea + 12, 4):
            raise InvalidLayout("Invalid TenDRA method table")
        bases = self.hierarchy(td, code_target)
        return dict(
            evidence="tendra_rtti",
            abi="tendra",
            class_name=bases[0]["name"],
            type_descriptor=hex(td),
            offset_to_top=top,
            vfptr_offset=-top,
            slot_encoding="tendra_mptr",
            slot_stride=8,
            first_slot=hex(ea + 8),
        ), bases
