"""Generic TLV reader and formatter, shared by the applications that receive TLV descriptors.

Tags and lengths use the DER style: a value below 0x80 is one byte, otherwise one byte 0x80 | n, then n bytes (big
endian).
The meaning of a tag depends on the command: each application selects a tag table by INS.
"""

from typing import Callable, Dict, List, Mapping, Optional, Tuple, Union

from dale.display import item_str, title

TEXT = "text"
INTEGER = "int"
HEX = "hex"
CHALLENGE = "challenge"

# The name and the kind of each tag. The kind selects the way the value is displayed.
TagTable = Dict[int, Tuple[str, str]]
# The names of the values of the kinds that are enumerations, by kind
EnumNames = Mapping[str, Mapping[int, str]]
# The lines of a nested value whose table depends on its content: (value, level, depth left) -> lines
NestedFormatter = Callable[[bytes, int, int], List[str]]
# How to show the nested values, by kind: with a tag table, or with a formatter
NestedFormats = Mapping[str, Union[TagTable, NestedFormatter]]


class TlvError(Exception):
    pass


def _read_der_number(payload: bytes, position: int) -> Tuple[int, int]:
    if position >= len(payload):
        raise TlvError(f"truncated at offset {position}")
    first = payload[position]
    position += 1
    if first < 0x80:
        return first, position
    size = first & 0x7F
    if size == 0 or size > 4 or position + size > len(payload):
        raise TlvError(f"bad long form number at offset {position - 1}")
    return int.from_bytes(payload[position:position + size], "big"), position + size


def read_tlv(payload: bytes) -> Tuple[List[Tuple[int, bytes]], Optional[str]]:
    """Returns the (tag, value) pairs read, and an error text when the payload is malformed"""
    fields: List[Tuple[int, bytes]] = []
    position = 0
    try:
        while position < len(payload):
            tag, position = _read_der_number(payload, position)
            length, position = _read_der_number(payload, position)
            if position + length > len(payload):
                raise TlvError(f"tag 0x{tag:02x} announces {length} bytes, {len(payload) - position} left")
            fields.append((tag, payload[position:position + length]))
            position += length
    except TlvError as error:
        return fields, str(error)
    return fields, None


def printable(value: bytes) -> bool:
    return all(0x20 <= byte <= 0x7E for byte in value)


# The whitespace that the application shows as text, with the printable characters (isprint or isspace)
WHITESPACE_ESCAPES = {ord("\t"): "\\t", ord("\n"): "\\n", ord("\v"): "\\v", ord("\f"): "\\f", ord("\r"): "\\r"}


def printable_or_space(value: bytes) -> bool:
    return all(0x20 <= byte <= 0x7E or byte in WHITESPACE_ESCAPES for byte in value)


def format_value(kind: str, value: bytes, enums: Optional[EnumNames] = None) -> str:
    if kind == TEXT and printable(value):
        return f"'{value.decode()}'"
    elif enums is not None and kind in enums and value:
        number = int.from_bytes(value, "big")
        return f"0x{number:02x} ({enums[kind].get(number, 'UNRECOGNIZED')})"
    elif kind == INTEGER and 0 < len(value) <= 8:
        return str(int.from_bytes(value, "big"))
    elif kind == CHALLENGE and 0 < len(value) <= 4:
        return f"0x{int.from_bytes(value, 'big'):08x}"
    elif len(value) == 0:
        return "(empty)"
    else:
        return value.hex()


# Past this many nested levels, a nested value is shown as hex: a recursive table cannot recurse without end
MAX_NESTING_DEPTH = 16


def format_tlv(payload: bytes, table: TagTable, level: int,
               value_formatter: Callable[[str, bytes], str] = format_value,
               nested: Optional[NestedFormats] = None, depth_left: int = MAX_NESTING_DEPTH) -> List[str]:
    """One line per field. A field whose kind is a key of nested holds a TLV of its own, shown with the table or the
    formatter of that key."""
    fields, error = read_tlv(payload)
    lines = []
    for tag, value in fields:
        name, kind = table.get(tag, (f"tag 0x{tag:02x}", HEX))
        # An empty nested value has no field to list: it shows as "(empty)", like any empty value
        if nested is not None and kind in nested and depth_left > 0 and value:
            lines.append(title(level, f"{name}:"))
            nested_format = nested[kind]
            if callable(nested_format):
                lines.extend(nested_format(value, level + 1, depth_left - 1))
            else:
                lines.extend(format_tlv(value, nested_format, level + 1, value_formatter, nested, depth_left - 1))
        else:
            lines.append(item_str(level, name, value_formatter(kind, value)))
    if error is not None:
        lines.append(item_str(level, "TLV error", error))
        lines.append(item_str(level, "Raw payload", payload.hex()))
    return lines
