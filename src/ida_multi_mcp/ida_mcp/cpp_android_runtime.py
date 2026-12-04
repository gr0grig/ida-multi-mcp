"""Identify linked Android NDK runtime code by relocation-normalized fingerprints."""

from hashlib import sha256


def normalized_digest(data, masks):
    code = bytearray(data)
    for keep, offsets in masks:
        for i in offsets:
            value = int.from_bytes(code[i : i + 4], "little") & keep
            code[i : i + 4] = value.to_bytes(4, "little")
    return sha256(code).hexdigest()


def android_ident():
    """Find the Android ABI note in a mapped ELF PT_NOTE program header."""
    import ida_loader
    from .cpp_rtti import read_bytes

    header = read_bytes(ida_loader.get_fileregion_ea(0), 64)
    if (
        not header
        or header[:4] != b"\x7fELF"
        or header[4] not in (1, 2)
        or header[5] != 1
    ):
        return None
    wide = header[4] == 2
    table = int.from_bytes(header[32:40] if wide else header[28:32], "little")
    i = 54 if wide else 42
    stride = int.from_bytes(header[i : i + 2], "little")
    count = int.from_bytes(header[i + 2 : i + 4], "little")
    if stride != (56 if wide else 32) or count > 256 or table > 0x7FFFFFFF:
        return None
    for index in range(count):
        ph = read_bytes(ida_loader.get_fileregion_ea(table + index * stride), stride)
        if not ph or int.from_bytes(ph[:4], "little") != 4:
            continue
        pos = int.from_bytes(ph[8:16] if wide else ph[4:8], "little")
        size = int.from_bytes(ph[32:40] if wide else ph[16:20], "little")
        if not 16 <= size <= 65536 or pos > 0x7FFFFFFF:
            continue
        ea = ida_loader.get_fileregion_ea(pos)
        data = read_bytes(ea, size)
        if not data:
            continue
        cursor = 0
        while cursor + 12 <= size:
            namesz, descsz, kind = (
                int.from_bytes(data[cursor + x : cursor + x + 4], "little")
                for x in (0, 4, 8)
            )
            name = cursor + 12
            desc = name + ((namesz + 3) & ~3)
            end = desc + ((descsz + 3) & ~3)
            if end > size:
                break
            if kind == 1 and descsz >= 4 and data[name : name + namesz] == b"Android\0":
                return ea + cursor
            cursor = end
    return None


def runtime(ea):
    import ida_bytes
    import ida_funcs
    import ida_ida
    import idautils
    from .cpp_android_catalogue import RECORDS

    if ida_ida.inf_get_filetype() != ida_ida.f_ELF or ida_ida.inf_is_be():
        return None
    proc = ida_ida.inf_get_procname().lower()
    if proc not in ("metapc", "arm") or not (
        ida_ida.inf_is_32bit_exactly() or ida_ida.inf_is_64bit()
    ):
        return None
    arch = (
        ("arm64" if ida_ida.inf_is_64bit() else "thumb")
        if proc == "arm"
        else ("x64" if ida_ida.inf_is_64bit() else "x86")
    )
    records = RECORDS[arch]
    roles = {
        "__cxa_guard_acquire": "guard_acquire",
        "__cxa_guard_release": "guard_release",
        "__cxa_atexit": "atexit_registration",
        "__cxa_throw": "throw",
    }

    def match(address, record):
        name, prefix, size, masks, digest, init_call = record
        if ida_bytes.get_bytes(address, 4) != prefix:
            return False
        code = ida_bytes.get_bytes(address, size)
        return (
            code is not None
            and len(code) == size
            and normalized_digest(code, masks) == digest
        )

    func = ida_funcs.get_func(ea)
    if func and func.start_ea != ea:
        return None
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        return None
    for record in records:
        name, _, size, _, _, init_call = record
        if name not in roles or not match(ea, record):
            continue
        if not func and not any(
            (call := idautils.DecodeInstruction(ref))
            and call.get_canon_mnem() in ("BL", "BLX")
            for ref in idautils.CodeRefsTo(ea, False)
        ):
            continue
        note = android_ident()
        if note is None:
            continue
        evidence = dict(
            android_ident_note=hex(note),
            runtime_api=name,
            kind=roles[name],
            runtime_evidence="android_ndk_runtime_match",
            reference_runtime="Android NDK r30",
            matched_size=size,
        )
        if init_call is not None:
            targets = list(idautils.CodeRefsFrom(ea + init_call, False))
            initializer = next(
                r for r in records if r[0] == "__cxa_init_primary_exception"
            )
            if len(targets) != 1 or not match(targets[0], initializer):
                continue
            evidence["primary_initializer"] = hex(targets[0])
        return evidence
