"""Dependency-free QR Code encoder (ISO/IEC 18004) for uppercase BOLT-11 invoices.

Alphanumeric mode, error correction level L, versions 1-20 (up to ~1,200 characters).
The output is a compact inline SVG with a four-module quiet zone.
"""

from __future__ import annotations

from .bolt11 import verify_bech32

_ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_ALNUM_INDEX = {ch: i for i, ch in enumerate(_ALNUM)}

# Level L: error correction codewords per block and number of blocks per version (1-20).
_ECC_PER_BLOCK_L = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28]
_NUM_BLOCKS_L = [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8]
_ALIGN_POSITIONS = [
    [],
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70],
    [6, 26, 50, 74],
    [6, 30, 54, 78],
    [6, 30, 56, 82],
    [6, 30, 58, 86],
    [6, 34, 62, 90],
]
_MAX_VERSION = 20


def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
    return result


def _generator_poly(degree: int) -> list[int]:
    poly = [1]
    alpha = 1
    for _ in range(degree):
        nxt = [0] * (len(poly) + 1)
        for index, coefficient in enumerate(poly):
            nxt[index] ^= coefficient
            nxt[index + 1] ^= _gf_mul(coefficient, alpha)
        poly = nxt
        alpha = _gf_mul(alpha, 2)
    return poly


def _reed_solomon(data: list[int], ecc_len: int) -> list[int]:
    generator = _generator_poly(ecc_len)
    message = list(data) + [0] * ecc_len
    for index in range(len(data)):
        factor = message[index]
        if factor:
            for offset, coefficient in enumerate(generator):
                message[index + offset] ^= _gf_mul(coefficient, factor)
    return message[len(data) :]


def _raw_data_modules(version: int) -> int:
    result = (16 * version + 128) * version + 64
    if version >= 2:
        align = version // 7 + 2
        result -= (25 * align - 10) * align - 55
        if version >= 7:
            result -= 36
    return result


def _data_codewords(version: int) -> int:
    total = _raw_data_modules(version) // 8
    return total - _ECC_PER_BLOCK_L[version] * _NUM_BLOCKS_L[version]


def _alphanumeric_bits(text: str) -> list[int]:
    bits: list[int] = []
    index = 0
    while index + 1 < len(text):
        value = _ALNUM_INDEX[text[index]] * 45 + _ALNUM_INDEX[text[index + 1]]
        bits.extend((value >> shift) & 1 for shift in range(10, -1, -1))
        index += 2
    if index < len(text):
        value = _ALNUM_INDEX[text[index]]
        bits.extend((value >> shift) & 1 for shift in range(5, -1, -1))
    return bits


def _encode_data(text: str, version: int) -> list[int]:
    count_bits = 9 if version <= 9 else 11
    bits: list[int] = [0, 0, 1, 0]  # Alphanumeric mode indicator
    bits.extend((len(text) >> shift) & 1 for shift in range(count_bits - 1, -1, -1))
    bits.extend(_alphanumeric_bits(text))
    capacity = _data_codewords(version) * 8
    bits.extend([0] * min(4, capacity - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    codewords = [
        sum(bits[offset + bit] << (7 - bit) for bit in range(8))
        for offset in range(0, len(bits), 8)
    ]
    pad = 0xEC
    while len(codewords) < _data_codewords(version):
        codewords.append(pad)
        pad = 0x11 if pad == 0xEC else 0xEC
    return codewords


def _interleave(codewords: list[int], version: int) -> list[int]:
    blocks = _NUM_BLOCKS_L[version]
    ecc_len = _ECC_PER_BLOCK_L[version]
    short_length = len(codewords) // blocks
    long_count = len(codewords) % blocks
    data_blocks: list[list[int]] = []
    offset = 0
    for block_index in range(blocks):
        length = short_length + (1 if block_index >= blocks - long_count else 0)
        data_blocks.append(codewords[offset : offset + length])
        offset += length
    ecc_blocks = [_reed_solomon(block, ecc_len) for block in data_blocks]
    result: list[int] = []
    max_data = max(len(block) for block in data_blocks)
    for index in range(max_data):
        for block in data_blocks:
            if index < len(block):
                result.append(block[index])
    for index in range(ecc_len):
        for block in ecc_blocks:
            result.append(block[index])
    return result


def _format_bits(mask: int) -> int:
    # Error correction level L has format bits 01.
    data = (0b01 << 3) | mask
    remainder = data
    for _ in range(10):
        remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
    return ((data << 10) | remainder) ^ 0x5412


def _version_bits(version: int) -> int:
    remainder = version
    for _ in range(12):
        remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
    return (version << 12) | remainder


class _Matrix:
    def __init__(self, version: int) -> None:
        self.version = version
        self.size = 17 + 4 * version
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.function = [[False] * self.size for _ in range(self.size)]

    def set_function(self, row: int, col: int, dark: bool) -> None:
        if 0 <= row < self.size and 0 <= col < self.size:
            self.modules[row][col] = dark
            self.function[row][col] = True

    def draw_finder(self, top: int, left: int) -> None:
        for row in range(-1, 8):
            for col in range(-1, 8):
                if not (0 <= top + row < self.size and 0 <= left + col < self.size):
                    continue
                dark = (
                    0 <= row <= 6
                    and 0 <= col <= 6
                    and (row in (0, 6) or col in (0, 6) or (2 <= row <= 4 and 2 <= col <= 4))
                )
                self.set_function(top + row, left + col, dark)

    def draw_alignment(self, center_row: int, center_col: int) -> None:
        for row in range(-2, 3):
            for col in range(-2, 3):
                dark = max(abs(row), abs(col)) in (0, 2)
                self.set_function(center_row + row, center_col + col, dark)

    def draw_function_patterns(self) -> None:
        size = self.size
        self.draw_finder(0, 0)
        self.draw_finder(0, size - 7)
        self.draw_finder(size - 7, 0)
        for index in range(8, size - 8):
            dark = index % 2 == 0
            self.set_function(6, index, dark)
            self.set_function(index, 6, dark)
        positions = _ALIGN_POSITIONS[self.version]
        for center_row in positions:
            for center_col in positions:
                # Only the three finder corners are excluded. Alignment patterns on a
                # timing row/column (for example version 7 at row 6, column 22) are part
                # of the specification and overwrite the timing modules there.
                near_row = center_row <= 7 or center_row >= size - 8
                near_col = center_col <= 7 or center_col >= size - 8
                if near_row and near_col:
                    continue
                self.draw_alignment(center_row, center_col)
        # Reserve format information areas and the fixed dark module. The timing modules
        # at (8, 6) and (6, 8) are not format bits and must stay untouched.
        for index in range(6):
            self.set_function(8, index, False)
            self.set_function(index, 8, False)
        self.set_function(8, 7, False)
        self.set_function(8, 8, False)
        self.set_function(7, 8, False)
        for index in range(8):
            self.set_function(8, size - 1 - index, False)
            self.set_function(size - 1 - index, 8, False)
        self.set_function(4 * self.version + 9, 8, True)
        if self.version >= 7:
            for index in range(18):
                row = size - 11 + (index % 3)
                col = index // 3
                self.set_function(row, col, False)
                self.set_function(col, row, False)

    def draw_codewords(self, codewords: list[int]) -> None:
        bit_index = 0
        total_bits = len(codewords) * 8
        right = self.size - 1
        upward = True
        while right > 0:
            if right == 6:
                right -= 1
            rows = range(self.size - 1, -1, -1) if upward else range(self.size)
            for row in rows:
                for offset in range(2):
                    col = right - offset
                    if self.function[row][col]:
                        continue
                    dark = False
                    if bit_index < total_bits:
                        dark = bool((codewords[bit_index >> 3] >> (7 - (bit_index & 7))) & 1)
                        bit_index += 1
                    if (row + col) % 2 == 0:
                        dark = not dark
                    self.modules[row][col] = dark
            upward = not upward
            right -= 2

    def draw_format(self, mask: int) -> None:
        bits = _format_bits(mask)
        size = self.size
        for index in range(6):
            self.set_function(index, 8, bool((bits >> index) & 1))
        self.set_function(7, 8, bool((bits >> 6) & 1))
        self.set_function(8, 8, bool((bits >> 7) & 1))
        self.set_function(8, 7, bool((bits >> 8) & 1))
        for index in range(9, 15):
            self.set_function(8, 14 - index, bool((bits >> index) & 1))
        for index in range(8):
            self.set_function(8, size - 1 - index, bool((bits >> index) & 1))
        for index in range(8, 15):
            self.set_function(size - 15 + index, 8, bool((bits >> index) & 1))
        self.set_function(4 * self.version + 9, 8, True)

    def draw_version(self) -> None:
        if self.version < 7:
            return
        bits = _version_bits(self.version)
        size = self.size
        for index in range(18):
            dark = bool((bits >> index) & 1)
            a = size - 11 + (index % 3)
            b = index // 3
            self.set_function(b, a, dark)
            self.set_function(a, b, dark)


def encode_qr_matrix(text: str) -> list[list[bool]]:
    """Return a square boolean QR matrix for uppercase alphanumeric text."""
    if not isinstance(text, str) or not text:
        raise ValueError("QR text must be a non-empty string.")
    if any(ch not in _ALNUM_INDEX for ch in text):
        raise ValueError("QR text must use the uppercase QR alphanumeric character set.")
    chosen_version = None
    for version in range(1, _MAX_VERSION + 1):
        count_bits = 9 if version <= 9 else 11
        needed = 4 + count_bits + len(_alphanumeric_bits(text))
        if needed <= _data_codewords(version) * 8:
            chosen_version = version
            break
    if chosen_version is None:
        raise ValueError("QR text is too long.")
    version = chosen_version
    codewords = _encode_data(text, version)
    interleaved = _interleave(codewords, version)
    matrix = _Matrix(version)
    matrix.draw_function_patterns()
    matrix.draw_codewords(interleaved)
    matrix.draw_format(0)
    matrix.draw_version()
    return matrix.modules


def invoice_qr_svg(invoice: str, *, border: int = 4) -> str:
    """Build an inline SVG QR for a valid uppercase (or mixed-case) BOLT-11 invoice."""
    verify_bech32(invoice)
    upper = invoice.upper()
    matrix = encode_qr_matrix(upper)
    size = len(matrix)
    extent = size + border * 2
    segments: list[str] = []
    for row, values in enumerate(matrix):
        col = 0
        while col < size:
            if not values[col]:
                col += 1
                continue
            start = col
            while col < size and values[col]:
                col += 1
            y = row + border
            x = start + border
            length = col - start
            segments.append(f"M{x} {y}h{length}v1h-{length}z")
    dark_path = "".join(segments)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {extent} {extent}" '
        f'width="{extent * 6}" height="{extent * 6}" role="img" aria-label="Lightning invoice QR code" '
        'shape-rendering="crispEdges">'
        f'<rect width="{extent}" height="{extent}" fill="#ffffff"/>'
        f'<path d="{dark_path}" fill="#000000"/>'
        "</svg>"
    )
