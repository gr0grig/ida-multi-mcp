"""Named Cfront tables of __mptr records from the AT&T C++ translator."""

import re
from .cpp_rtti import InvalidLayout, read_bytes, read_record


def table(address, width, symbol, code_target):
    stride = 2 * width
    if read_bytes(address, stride) != bytes(stride):
        raise InvalidLayout("Missing Cfront null header")
    slots = []
    for i in range(1025):
        record = address + (i + 1) * stride
        data = read_bytes(record, stride)
        if data == bytes(stride) and slots:
            break
        if data is None or i == 1024:
            raise InvalidLayout("Unterminated Cfront method table")
        delta, index = read_record(record, "hh", 4)
        target = code_target(record + width, width)
        if target is None:
            raise InvalidLayout("Invalid Cfront method pointer")
        slots.append((record, target, delta, index))
    info = dict(
        evidence="cfront_symbol",
        symbol=symbol,
        first_slot=hex(address + stride),
        slot_encoding="cfront_mptr",
        slot_stride=stride,
    )
    # A secondary group encodes the base first and the complete class last.
    parts = symbol.removeprefix("__vtbl__").split("__")
    names = []
    for part in parts:
        match = re.fullmatch(r"(\d+)([A-Za-z_$][\w$]*)", part)
        if not match or int(match[1]) != len(match[2]):
            break
        names.append(match[2])
    if len(parts) == len(names):
        info["class_name"] = names[-1]
        if len(names) == 2:
            info["subobject_name"] = names[0]
    return info, slots
