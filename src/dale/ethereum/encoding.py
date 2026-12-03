"""Small encodings shared by the Ethereum decoders. No dependency on the rest of dale."""

from typing import List, Tuple

HARDENED = 0x80000000
WEI_DECIMALS = 18
BIP32_INDEX_SIZE = 4


class PathError(Exception):
    pass


def parse_derivation_path(data: bytes) -> Tuple[List[int], int]:
    """Returns the indexes and the number of bytes used: one count byte, then one big endian u32 per index"""
    if not data:
        raise PathError("no derivation path")
    count = data[0]
    size = 1 + BIP32_INDEX_SIZE * count
    if len(data) < size:
        raise PathError(f"derivation path of {count} indexes needs {size} bytes, {len(data)} available")
    indexes = [int.from_bytes(data[1 + BIP32_INDEX_SIZE * i:1 + BIP32_INDEX_SIZE * (i + 1)], "big")
               for i in range(count)]
    return indexes, size


def format_derivation_path(indexes: List[int]) -> str:
    return "/".join(f"{index & ~HARDENED}'" if index & HARDENED else str(index) for index in indexes)


def format_units(value: int, decimals: int) -> str:
    """The decimal text of value / 10 ** decimals, without trailing zeros"""
    whole, fraction = divmod(value, 10 ** decimals)
    text = f"{fraction:0{decimals}d}".rstrip("0")
    return f"{whole}.{text}" if text else str(whole)


def format_address(address: bytes) -> str:
    return "0x" + address.hex()
