"""Read dynamic tags and RTTI relocations from linked ELF32 images."""

from struct import iter_unpack, unpack, unpack_from

import ida_idaapi
import ida_loader

from .cpp_rtti import read_bytes


def dynamic_image(machines, endian=">"):
    """Read loadable segments and dynamic tags from a linked ELF32 image."""
    header = read_bytes(ida_loader.get_fileregion_ea(0), 52)
    if (
        not header
        or header[:7]
        != (b"\x7fELF\x01\x02\x01" if endian == ">" else b"\x7fELF\x01\x01\x01")
        or unpack_from(endian + "H", header, 18)[0] not in machines
        or unpack_from(endian + "H", header, 16)[0] not in (2, 3)
    ):
        return None
    phoff = unpack_from(endian + "I", header, 28)[0]
    entsize, count = unpack_from(endian + "HH", header, 42)
    if entsize != 32 or not 1 <= count <= 1024:
        return None
    headers = read_bytes(ida_loader.get_fileregion_ea(phoff), 32 * count)
    if not headers:
        return None
    loads = []
    dynamic = None
    for kind, fileoff, va, _, filesz, memsz, _, _ in iter_unpack(
        endian + "8I", headers
    ):
        if kind == 1 and filesz and filesz <= memsz:
            loads.append((va, fileoff, filesz, memsz))
        elif kind == 2 and 0 < filesz <= 65536 and filesz % 8 == 0:
            dynamic = read_bytes(ida_loader.get_fileregion_ea(fileoff), filesz)
    if not dynamic:
        return None
    tags = {}
    for tag, value in iter_unpack(endian + "II", dynamic):
        if not tag:
            break
        tags[tag] = value
    else:
        return None

    def mapped(address, size, *, bss=False):
        for va, fileoff, filesz, memsz in loads:
            if va <= address and address + size <= va + (memsz if bss else filesz):
                if bss:
                    start = ida_loader.get_fileregion_ea(fileoff)
                    if start != ida_idaapi.BADADDR:
                        return start + address - va
                return ida_loader.get_fileregion_ea(fileoff + address - va)
        return ida_idaapi.BADADDR

    return unpack_from(endian + "H", header, 18)[0], tags, mapped


def dynamic_symbol_count(tags, mapped, endian=">"):
    # DT_HASH.nchain is the number of symbols in the dynamic symbol table.
    # GNU-hash-only images commonly place the string table directly after it.
    hash_header = read_bytes(mapped(tags[4], 8), 8) if 4 in tags else None
    return (
        unpack(endian + "II", hash_header)[1]
        if hash_header
        else (tags[5] - tags[6]) // 16
    )


def rtti_names(*, import_vptrs=False, endian=">"):
    """Map copy destinations or PA-RISC DIR32 vptr fields to their dynamic RTTI symbols."""
    machines = (15,) if import_vptrs else (42,) if endian == "<" else (4, 15, 20, 42)
    image = dynamic_image(machines, endian)
    if not image:
        return {}
    machine, tags, mapped = image
    copy_reloc = {4: 19, 15: 128, 20: 19, 42: 162}[machine]
    # DT_STRTAB, DT_SYMTAB, DT_RELA, DT_RELASZ, DT_RELAENT, DT_STRSZ, DT_SYMENT
    if not {5, 6, 7, 8, 9, 10, 11} <= tags.keys() or tags[9] != 12 or tags[11] != 16:
        return {}

    symbol_count = dynamic_symbol_count(tags, mapped, endian)
    if not 0 < tags[8] <= 4 * 1024 * 1024 or tags[8] % 12:
        return {}
    relocs = read_bytes(mapped(tags[7], tags[8]), tags[8])
    if not relocs:
        return {}
    names = {}
    expected_type, expected_addend = (1, 8) if import_vptrs else (copy_reloc, 0)
    for place, info, addend in iter_unpack(endian + "III", relocs):
        index = info >> 8
        if (
            info & 255 != expected_type
            or not 0 < index < symbol_count
            or addend != expected_addend
        ):
            continue
        sym = read_bytes(mapped(tags[6] + 16 * index, 16), 16)
        if not sym:
            continue
        name, value, size, symbol_info, _, section = unpack(endian + "IIIBBH", sym)
        if symbol_info & 15 != 1 or size < 8 or name >= tags[10]:
            continue
        if import_vptrs:
            if value or section:
                continue
        elif place != value or not section:
            continue
        length = min(128, tags[10] - name)
        text = read_bytes(mapped(tags[5] + name, length), length)
        if not text or b"\0" not in text:
            continue
        name = text.split(b"\0", 1)[0]
        if not (
            not import_vptrs
            and name.startswith(b"_ZTI")
            or (size >= 12 and name.startswith(b"_ZTVN10__cxxabiv1"))
        ):
            continue
        target = mapped(place, 4 if import_vptrs else size, bss=True)
        if target != ida_idaapi.BADADDR:
            if name.isascii():
                names[target] = name.decode("ascii")
    return names
