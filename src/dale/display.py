from typing import Any, List, Mapping

INDENT = "    "


def summary(summary: str):
    return f"{summary}"


def title(level: int, title: str):
    return f"{INDENT * level}{title}"


def item_str(level: int, name: str, field: Any):
    return f"{INDENT * level}{name}: {str(field)}"


def status_word_text(code: int, names: Mapping[int, str]) -> str:
    return f"0x{code:04x} ({names.get(code, 'UNKNOWN')})"


def swap_error_lines(data: bytes, application_errors: Mapping[int, str]) -> List[str]:
    """The data of a swap error response: the common error code, the application error code, then an optional text"""
    name = application_errors.get(data[1], "UNKNOWN")
    lines = [item_str(1, "Swap common error code", f"0x{data[0]:02x}"),
             item_str(1, "Swap application error code", f"0x{data[1]:02x} ({name})")]
    if len(data) > 2:
        lines.append(item_str(1, "Swap error text", repr(data[2:].decode("utf-8", errors="replace"))))
    return lines
