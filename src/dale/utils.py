from typing import Tuple


def lv_digest(data: bytes) -> Tuple[int, bytes, bytes]:
    if len(data) == 0:
        return (0, b'', b'')
    size = data[0]
    return (size, data[1:1 + size], data[1 + size:])


def l_digest(data: bytes) -> Tuple[int, bytes]:
    return (data[0], data[1:])


def bytes_to_raw_str(b: bytes) -> str:
    return ''.join('{:02x}'.format(x) for x in b)


BASE_58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def base58_encode(data: bytes) -> str:
    """Bitcoin alphabet base58, as used for Solana addresses and hashes. Each leading zero byte gives a '1'."""
    leading_zeros = len(data) - len(data.lstrip(b"\x00"))
    number = int.from_bytes(data, "big")
    digits = ""
    while number > 0:
        number, remainder = divmod(number, 58)
        digits = BASE_58_ALPHABET[remainder] + digits
    return "1" * leading_zeros + digits
