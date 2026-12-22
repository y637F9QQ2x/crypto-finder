"""The signature catalog, generated from the algorithm specifications on every run.

``build_catalog()`` turns the generators of :mod:`.mathgen`, :mod:`.spec` and
:mod:`.pqc` into

* table patterns: every table in every stored layout (bytes, 16/32/64-bit
  words in both byte orders, T-table rotations, doubled and interleaved
  T-tables, 64-bit values as pairs of 32-bit words, Keccak's bit-interleaved
  form, big numbers in every limb order, radix-2^51 and radix-2^25.5 limbs);
  byte-identical patterns are merged into one whose labels form an
  ambiguity group;
* a code index: constant value -> the named constants it can be, including
  negated and byte-swapped values and the halves of 64-bit constants;
* the key set of the data-scan prefilter (one 32-bit word per pattern).

Nothing is bundled and nothing is cached here; the adapter keeps the one
catalog a session needs.
"""

from __future__ import annotations

from array import array
from dataclasses import dataclass
from types import MappingProxyType
from typing import Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from . import mathgen as mg
from . import spec
from .bytesrc import u32_typecode
from .families import by_id
from .pqc import PqcSet, build_sets, pqc_tables, wildcard_index

__all__ = (
    "ANCHOR",
    "Catalog",
    "CodeRef",
    "CodeSpec",
    "TablePattern",
    "TableSpec",
    "build_catalog",
    "code_specs",
    "des_sp_tables",
    "group_name",
    "is_generic",
    "layout_info",
    "serialize",
    "table_specs",
)

#: Length of the anchor searched for in the data; the prefilter key is its first 32-bit word.
ANCHOR = 8
#: Shortest prefix of a table (in bytes) that is accepted as a truncated copy of it.
MIN_PREFIX = 64
#: Fewest distinct bytes an anchor may have; :data:`GOOD_DISTINCT` and more are preferred, fewer is accepted
#: only for low-entropy tables (the Keccak round constants), and then the key needs two distinct bytes.
MIN_DISTINCT = 3
GOOD_DISTINCT = 5
_DENYLIST = frozenset({
    0x55555555, 0xAAAAAAAA, 0x33333333, 0xCCCCCCCC, 0x0F0F0F0F, 0xF0F0F0F0, 0x00FF00FF, 0xFF00FF00, 0x0000FFFF,
    0xFFFF0000, 0x01010101, 0x80808080, 0x7F7F7F7F, 0xFEFEFEFF, 0x7EFEFEFF, 0x81010100, 0x01000193, 0x811C9DC5,
    0x00000000FFFFFFFF, 0xFFFFFFFF00000000, 0x7EFEFEFEFEFEFEFF, 0x8101010101010100, 0x100000001B3,
    0xCBF29CE484222325,
})


@dataclass(frozen=True, slots=True)
class TableSpec:
    name: str
    family: str
    elements: Tuple[int, ...]
    elem_size: int
    signed: bool = False
    layouts: Tuple[str, ...] = ("le", "be")
    #: Only a complete copy counts: big numbers (a prefix of a number is another number), the Blowfish P array
    #: (its first 64 bytes are the BLAKE-256 constants) and the ML-KEM/ML-DSA tables (whose reordered copies the
    #: multiset search finds).
    whole: bool = False


@dataclass(frozen=True, slots=True)
class CodeSpec:
    name: str
    family: str
    value: int
    width: int
    interleave: bool = False


@dataclass(frozen=True, slots=True)
class CodeRef:
    """One named constant a code value can be; ``partner`` is the other half a split constant needs."""

    family: str
    name: str
    width: int
    variant: str
    partner: Optional[int] = None

    @property
    def label(self) -> str:
        if self.variant == "plain":
            return self.name
        if self.variant == "negated":
            return f"-{self.name}"
        if self.variant == "byteswapped":
            return f"bswap({self.name})"
        return f"{self.name}_{self.variant.upper()}"


@dataclass(frozen=True, slots=True)
class TablePattern:
    pid: int
    labels: Tuple[Tuple[str, str], ...]
    name: str
    layout: str
    elem_size: int
    type_width: int
    order: Optional[str]
    signed: bool
    data: bytes
    min_bytes: int
    anchor_off: int
    anchor: bytes
    key: int

    @property
    def families(self) -> Tuple[str, ...]:
        seen: List[str] = []
        for family, _name in self.labels:
            if family not in seen:
                seen.append(family)
        return tuple(seen)

    @property
    def length(self) -> int:
        return len(self.data)


@dataclass(frozen=True, slots=True)
class Catalog:
    patterns: Tuple[TablePattern, ...]
    keys: frozenset
    by_key: Mapping[int, Tuple[int, ...]]
    code_index: Mapping[int, Tuple[CodeRef, ...]]
    code_specs: Tuple[CodeSpec, ...]
    pqc_sets: Tuple[PqcSet, ...]
    max_pattern_len: int
    max_anchor_off: int
    typecode: str
    #: ``(name, layout)`` of the tables left out because no 8 bytes of them make a usable anchor.
    dropped: Tuple[Tuple[str, str], ...] = ()

    def pattern(self, pid: int) -> TablePattern:
        return self.patterns[pid]


# --------------------------------------------------------------------------- helpers


def _words(text: str) -> Tuple[int, ...]:
    raw = text.encode("ascii")
    return tuple(int.from_bytes(raw[i:i + 4], "little") for i in range(0, len(raw), 4))


def group_name(names: Sequence[str]) -> str:
    """``SHA256_BLAKE2S_IV`` for ``("SHA256_IV", "BLAKE2S_IV")``: distinct prefixes, then the shared suffix."""
    unique: List[str] = []
    for name in names:
        if name not in unique:
            unique.append(name)
    if len(unique) == 1:
        return unique[0]
    parts = [name.split("_") for name in unique]
    suffix: List[str] = []
    while all(len(p) > len(suffix) + 1 for p in parts) and len({p[-1 - len(suffix)] for p in parts}) == 1:
        suffix.insert(0, parts[0][-1 - len(suffix)])
    heads = ["_".join(p[:len(p) - len(suffix)]) for p in parts]
    return "_".join(heads + suffix)


def is_generic(value: int, bits: int) -> bool:
    """True for values too common to identify anything: small numbers, sparse or dense bit patterns, repeats."""
    mask = (1 << bits) - 1
    value &= mask
    if value < 0x10000 or ((-value) & mask) < 0x10000:
        return True
    ones = bin(value).count("1")
    if ones < 4 or ones > bits - 4:
        return True
    if value in _DENYLIST:
        return True
    raw = value.to_bytes(bits // 8, "little")
    return len(set(raw)) == 1 or raw == raw[:2] * (len(raw) // 2)


def layout_info(layout: str, elem_size: int) -> Tuple[int, Optional[str]]:
    """``(type width, byte order)`` a layout is typed with; byte order ``None`` for byte strings."""
    if layout in ("u8", "bn_be", "bn_le"):
        return 1, None
    if layout in ("le", "be"):
        return elem_size, layout
    if layout.startswith(("w4_", "w8_")):
        return int(layout[1]), layout[-2:]
    if layout in ("hl_le", "lh_be", "dbl_le", "dbl_be") or layout.startswith("ilv_"):
        return 4, layout[-2:]
    if layout in ("dup16_le", "dup16_be"):
        return elem_size, layout[-2:]
    raise ValueError(f"unknown layout {layout!r}")


def serialize(table: TableSpec, layout: str) -> bytes:
    """The bytes of ``table`` stored in ``layout``."""
    size = table.elem_size
    out = bytearray()
    if layout == "u8":
        out += bytes(e & 0xFF for e in table.elements)
    elif layout in ("le", "be"):
        order = "little" if layout == "le" else "big"
        for element in table.elements:
            out += element.to_bytes(size, order, signed=table.signed)
    elif layout in ("dbl_le", "dbl_be"):
        order = "little" if layout == "dbl_le" else "big"
        for element in table.elements:
            out += element.to_bytes(size, order) * 2
    elif layout in ("dup16_le", "dup16_be"):
        # Every 16-byte row stored twice, so that a 256-bit load sees the row in both lanes (OpenSSL x86-64 SHA-2).
        order = "little" if layout == "dup16_le" else "big"
        per_row = 16 // size
        for start in range(0, len(table.elements), per_row):
            out += b"".join(e.to_bytes(size, order) for e in table.elements[start:start + per_row]) * 2
    elif layout in ("hl_le", "lh_be"):
        for element in table.elements:
            hi, lo = element >> 32, element & 0xFFFFFFFF
            out += hi.to_bytes(4, "little") + lo.to_bytes(4, "little") if layout == "hl_le" else \
                lo.to_bytes(4, "big") + hi.to_bytes(4, "big")
    elif layout.startswith("ilv_"):
        order = "little" if layout.endswith("le") else "big"
        for element in table.elements:
            even, odd = mg.keccak_interleave(element)
            first, second = (even, odd) if layout.startswith("ilv_eo") else (odd, even)
            out += first.to_bytes(4, order) + second.to_bytes(4, order)
    elif layout in ("bn_be", "bn_le"):
        for element in table.elements:
            out += element.to_bytes(size, "big" if layout == "bn_be" else "little")
    elif layout.startswith(("w4_", "w8_")):
        word = int(layout[1])
        word_order, byte_order = layout[3:5], layout[-2:]
        for element in table.elements:
            out += mg.limbs(element, size, word, word_order, byte_order)
    else:
        raise ValueError(f"unknown layout {layout!r}")
    return bytes(out)


_U64_LAYOUTS = ("le", "be", "hl_le", "lh_be")
_BIGNUM_LAYOUTS = ("bn_be", "bn_le", "w4_ms_le", "w4_ls_be", "w8_ms_le", "w8_ls_be")


def _bignum(name: str, family: str, value: int, nbytes: int) -> TableSpec:
    # Whole: the leading bytes of the 6144-bit MODP prime are those of the 4096-bit one (both are pi digits).
    return TableSpec(name, family, (value,), nbytes, False, _BIGNUM_LAYOUTS, whole=True)


# --------------------------------------------------------------------------- generated tables


def _aes() -> Iterator[TableSpec]:
    def affine(b: int) -> int:
        return b ^ mg.rotl(b, 1, 8) ^ mg.rotl(b, 2, 8) ^ mg.rotl(b, 3, 8) ^ mg.rotl(b, 4, 8) ^ 0x63

    sbox = tuple(affine(mg.gf_inv(x)) for x in range(256))
    inv = [0] * 256
    for x, s in enumerate(sbox):
        inv[s] = x
    inv_sbox = tuple(inv)

    def word(*parts: int) -> int:
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]

    te0 = tuple(word(mg.gf_mul(s, 2), s, s, mg.gf_mul(s, 3)) for s in sbox)
    td0 = tuple(word(mg.gf_mul(s, 14), mg.gf_mul(s, 9), mg.gf_mul(s, 13), mg.gf_mul(s, 11)) for s in inv_sbox)
    yield TableSpec("AES_SBOX", "aes", sbox, 1, layouts=("u8",))
    yield TableSpec("AES_INV_SBOX", "aes", inv_sbox, 1, layouts=("u8",))
    rcon = []
    value = 1
    for _ in range(10):
        rcon.append(value)
        value = mg.gf_mul(value, 2)
    yield TableSpec("AES_RCON", "aes", tuple(rcon), 1, layouts=("u8",))
    for prefix, base in (("TE", te0), ("TD", td0)):
        rotated = [tuple(mg.rotr(v, 8 * k, 32) for v in base) for k in range(4)]
        for k in range(4):
            yield TableSpec(f"AES_{prefix}{k}", "aes", rotated[k], 4)
        yield TableSpec(f"AES_{prefix}0_DOUBLED", "aes", base, 4, layouts=("dbl_le", "dbl_be"))
        yield TableSpec(f"AES_{prefix}", "aes", tuple(rotated[k][x] for x in range(256) for k in range(4)), 4)


def _des() -> Iterator[TableSpec]:
    def indexed(box: Sequence[int]) -> Tuple[int, ...]:
        return tuple(box[(((i >> 4) & 2) | (i & 1)) * 16 + ((i >> 1) & 15)] for i in range(64))

    boxes = spec.DES_SBOXES
    yield TableSpec("DES_SBOXES", "des", tuple(v for box in boxes for v in box), 1, layouts=("u8",))
    yield TableSpec("DES_SBOXES_INDEXED", "des", tuple(v for box in boxes for v in indexed(box)), 1, layouts=("u8",))
    for number, box in enumerate(boxes, 1):
        yield TableSpec(f"DES_S{number}", "des", box, 1, layouts=("u8",))
        yield TableSpec(f"DES_S{number}_INDEXED", "des", indexed(box), 1, layouts=("u8",))
    final = [0] * 64
    for position, source in enumerate(spec.DES_IP):
        final[source - 1] = position + 1
    for name, table in (("IP", spec.DES_IP), ("FP", tuple(final)), ("E", spec.DES_E), ("P", spec.DES_P),
                        ("PC1", spec.DES_PC1), ("PC2", spec.DES_PC2)):
        yield TableSpec(f"DES_{name}", "des", table, 1, layouts=("u8",))
        yield TableSpec(f"DES_{name}_ZERO_BASED", "des", tuple(v - 1 for v in table), 1, layouts=("u8",))
    # SP1..SP8 stored one after another. Only whole sets count: a single SP table is sparse (few bits per word),
    # so 8 of its bytes make no distinctive anchor, while the whole set has one.
    sp = des_sp_tables()
    for suffix, tables in (("", sp), ("_ROL1", tuple(tuple(mg.rotl(v, 1, 32) for v in t) for t in sp))):
        yield TableSpec(f"DES_SP{suffix}", "des", tuple(v for t in tables for v in t), 4, whole=True)


def des_sp_tables() -> Tuple[Tuple[int, ...], ...]:
    """The combined S-box and P tables SP1..SP8 of table-driven DES (FIPS 46-3 S-boxes followed by P).

    ``SP<n>[b]`` is P applied to the output of S<n> for the 6-bit input ``b``
    (first bit most significant), placed at the 4 bits S<n> fills.  The
    ``_ROL1`` variants are these words rotated left by one bit, the layout of
    Outerbridge's d3des and of the libraries derived from it (mbedTLS
    ``SB1``..``SB8``, libtomcrypt), which keep both halves rotated by one bit.
    """
    tables = []
    for number, box in enumerate(spec.DES_SBOXES):
        table = []
        for b in range(64):
            value = box[(((b >> 4) & 2) | (b & 1)) * 16 + ((b >> 1) & 15)] << (28 - 4 * number)
            word = 0
            for position, source in enumerate(spec.DES_P):
                word |= ((value >> (32 - source)) & 1) << (31 - position)
            table.append(word)
        tables.append(tuple(table))
    return tuple(tables)


def _blowfish_words() -> Tuple[int, ...]:
    count = 18 + 4 * 256
    bits = 32 * count
    fraction = mg.pi_fixed(bits) - (3 << bits)
    return tuple((fraction >> (32 * (count - 1 - i))) & 0xFFFFFFFF for i in range(count))


def _blowfish() -> Iterator[TableSpec]:
    words = _blowfish_words()
    # Whole: P[0..15] are also the BLAKE-256 constants, so only P[16] and P[17] make it Blowfish's.
    yield TableSpec("BLOWFISH_P", "blowfish", words[:18], 4, whole=True)
    for box in range(4):
        yield TableSpec(f"BLOWFISH_S{box}", "blowfish", words[18 + 256 * box:18 + 256 * (box + 1)], 4)


def twofish_q(t: Sequence[Sequence[int]]) -> Tuple[int, ...]:
    """A Twofish fixed permutation q0 or q1 built from its four 4-bit tables (Twofish paper 4.3.5)."""
    def ror4(value: int, amount: int) -> int:
        return ((value >> amount) | (value << (4 - amount))) & 0xF

    out = []
    for x in range(256):
        a0, b0 = x >> 4, x & 0xF
        a1, b1 = a0 ^ b0, a0 ^ ror4(b0, 1) ^ ((8 * a0) & 0xF)
        a2, b2 = t[0][a1], t[1][b1]
        a3, b3 = a2 ^ b2, a2 ^ ror4(b2, 1) ^ ((8 * a2) & 0xF)
        out.append((t[3][b3] << 4) | t[2][a3])
    return tuple(out)


def _twofish() -> Iterator[TableSpec]:
    yield TableSpec("TWOFISH_Q0", "twofish", twofish_q(spec.TWOFISH_Q0_T), 1, layouts=("u8",))
    yield TableSpec("TWOFISH_Q1", "twofish", twofish_q(spec.TWOFISH_Q1_T), 1, layouts=("u8",))


def whirlpool_sbox() -> Tuple[int, ...]:
    """The Whirlpool S-box from its E, E^-1 and R mini-boxes."""
    e = spec.WHIRLPOOL_E
    e_inv = [0] * 16
    for i, v in enumerate(e):
        e_inv[v] = i
    out = []
    for x in range(256):
        u, low = e[x >> 4], e_inv[x & 0xF]
        r = spec.WHIRLPOOL_R[u ^ low]
        out.append((e[u ^ r] << 4) | e_inv[low ^ r])
    return tuple(out)


def whirlpool_tables() -> Tuple[Tuple[int, ...], Tuple[Tuple[int, ...], ...], Tuple[int, ...]]:
    """``(S-box, (C0 .. C7), round constants rc[1..10])`` as in the reference implementation."""
    sbox = whirlpool_sbox()
    c0 = []
    for s in sbox:
        value = 0
        for factor in spec.WHIRLPOOL_CIRCULANT:
            value = (value << 8) | mg.gf_mul(s, factor, 0x11D)
        c0.append(value)
    tables = tuple(tuple(mg.rotr(v, 8 * k, 64) for v in c0) for k in range(8))
    rc = tuple(int.from_bytes(bytes(sbox[8 * r:8 * r + 8]), "big") for r in range(10))
    return sbox, tables, rc


def _whirlpool() -> Iterator[TableSpec]:
    sbox, tables, rc = whirlpool_tables()
    yield TableSpec("WHIRLPOOL_SBOX", "whirlpool", sbox, 1, layouts=("u8",))
    for k, table in enumerate(tables):
        yield TableSpec(f"WHIRLPOOL_C{k}", "whirlpool", table, 8)
    yield TableSpec("WHIRLPOOL_RC", "whirlpool", rc, 8, layouts=_U64_LAYOUTS)


def sha_constants() -> Dict[str, Tuple[int, ...]]:
    """The MD5, SHA-1, RIPEMD-160 and SHA-2 constants, by name."""
    p = mg.primes(80)
    md_iv = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    return {
        "MD5_T": mg.md5_t(),
        "MD_IV": md_iv,
        "SHA1_IV": md_iv + (0xC3D2E1F0,),
        "SHA1_K": tuple(mg.iroot(n << 60, 2) for n in (2, 3, 5, 10)),
        "RIPEMD160_KL": (0,) + tuple(mg.iroot(n << 60, 2) for n in (2, 3, 5, 7)),
        "RIPEMD160_KR": tuple(mg.iroot(n << 90, 3) for n in (2, 3, 5, 7)) + (0,),
        "SHA256_K": tuple(mg.frac_root_bits(x, 3, 32) for x in p[:64]),
        "SHA256_IV": tuple(mg.frac_root_bits(x, 2, 32) for x in p[:8]),
        "SHA224_IV": tuple(mg.frac_root_bits(x, 2, 64) & 0xFFFFFFFF for x in p[8:16]),
        "SHA512_K": tuple(mg.frac_root_bits(x, 3, 64) for x in p[:80]),
        "SHA512_IV": tuple(mg.frac_root_bits(x, 2, 64) for x in p[:8]),
        "SHA384_IV": tuple(mg.frac_root_bits(x, 2, 64) for x in p[8:16]),
    }


def camellia_sigma() -> Tuple[int, ...]:
    """Sigma1..Sigma6: the 2nd to 17th hex digits of the square roots of 2, 3, 5, 7, 11 and 13 (RFC 3713 2.2)."""
    return tuple(mg.frac_root_bits(n, 2, 68) & ((1 << 64) - 1) for n in (2, 3, 5, 7, 11, 13))


def _hashes() -> Iterator[TableSpec]:
    c = sha_constants()
    yield TableSpec("MD5_T", "md5", c["MD5_T"], 4)
    yield TableSpec("MD5_IV", "md5", c["MD_IV"], 4)
    yield TableSpec("MD4_IV", "md4", c["MD_IV"], 4)
    yield TableSpec("SHA1_IV", "sha1", c["SHA1_IV"], 4)
    yield TableSpec("RIPEMD160_IV", "ripemd160", c["SHA1_IV"], 4)
    yield TableSpec("SHA1_K", "sha1", c["SHA1_K"], 4)
    yield TableSpec("RIPEMD160_KL", "ripemd160", c["RIPEMD160_KL"], 4)
    yield TableSpec("RIPEMD160_KR", "ripemd160", c["RIPEMD160_KR"], 4)
    yield TableSpec("SHA256_K", "sha256", c["SHA256_K"], 4, layouts=("le", "be", "dup16_le", "dup16_be"))
    yield TableSpec("SHA256_IV", "sha256", c["SHA256_IV"], 4)
    yield TableSpec("BLAKE2S_IV", "blake2s", c["SHA256_IV"], 4)
    yield TableSpec("SHA224_IV", "sha256", c["SHA224_IV"], 4)
    yield TableSpec("SHA512_K", "sha512", c["SHA512_K"], 8, layouts=_U64_LAYOUTS + ("dup16_le", "dup16_be"))
    yield TableSpec("SHA512_IV", "sha512", c["SHA512_IV"], 8, layouts=_U64_LAYOUTS)
    yield TableSpec("BLAKE2B_IV", "blake2b", c["SHA512_IV"], 8, layouts=_U64_LAYOUTS)
    yield TableSpec("SHA384_IV", "sha512", c["SHA384_IV"], 8, layouts=_U64_LAYOUTS)
    yield TableSpec("SHA512_224_IV", "sha512", spec.SHA512_224_IV, 8, layouts=_U64_LAYOUTS)
    yield TableSpec("SHA512_256_IV", "sha512", spec.SHA512_256_IV, 8, layouts=_U64_LAYOUTS)
    yield TableSpec("KECCAK_RC", "sha3", mg.keccak_rc(), 8,
                    layouts=_U64_LAYOUTS + ("ilv_eo_le", "ilv_oe_le", "ilv_eo_be", "ilv_oe_be"))
    yield TableSpec("BLAKE256_C", "blake256", _blowfish_words()[:16], 4)
    sigma10 = tuple(v for row in spec.BLAKE2_SIGMA for v in row)
    yield TableSpec("BLAKE2S_SIGMA", "blake2s", sigma10, 1, layouts=("u8",))
    yield TableSpec("BLAKE2B_SIGMA", "blake2b", sigma10, 1, layouts=("u8",))
    yield TableSpec("BLAKE2B_SIGMA_12", "blake2b", sigma10 + sigma10[:32], 1, layouts=("u8",))


def _ciphers() -> Iterator[TableSpec]:
    yield from _aes()
    yield from _des()
    yield from _blowfish()
    yield from _twofish()
    yield TableSpec("CAMELLIA_SIGMA", "camellia", camellia_sigma(), 8, layouts=_U64_LAYOUTS)
    for family in ("chacha20", "salsa20"):
        prefix = family.upper()
        yield TableSpec(f"{prefix}_SIGMA", family, _words(spec.CHACHA_SIGMA), 4)
        yield TableSpec(f"{prefix}_TAU", family, _words(spec.CHACHA_TAU), 4)


def crc_slicing(table: Sequence[int], count: int) -> Tuple[int, ...]:
    """``count`` tables of reflected 32-bit slicing-by-N CRC, the plain table first."""
    tables = [list(table)]
    for _ in range(count - 1):
        previous = tables[-1]
        tables.append([(previous[x] >> 8) ^ table[previous[x] & 0xFF] for x in range(256)])
    return tuple(v for t in tables for v in t)


def _checksums() -> Iterator[TableSpec]:
    yield TableSpec("CRC16_ARC_TABLE", "crc16", mg.crc_table(16, 0x8005, True), 2)
    yield TableSpec("CRC16_CCITT_TABLE", "crc16", mg.crc_table(16, 0x1021, False), 2)
    yield TableSpec("CRC16_KERMIT_TABLE", "crc16", mg.crc_table(16, 0x1021, True), 2)
    crc32 = mg.crc_table(32, 0x04C11DB7, True)
    yield TableSpec("CRC32_TABLE", "crc32", crc32, 4)
    yield TableSpec("CRC32_SLICE8_TABLES", "crc32", crc_slicing(crc32, 8), 4)
    yield TableSpec("CRC32_BZIP2_TABLE", "crc32", mg.crc_table(32, 0x04C11DB7, False), 4)
    yield TableSpec("CRC32C_TABLE", "crc32c", mg.crc_table(32, 0x1EDC6F41, True), 4)
    yield TableSpec("CRC64_XZ_TABLE", "crc64", mg.crc_table(64, 0x42F0E1EBA9EA3693, True), 8)
    yield TableSpec("CRC64_ECMA_TABLE", "crc64", mg.crc_table(64, 0x42F0E1EBA9EA3693, False), 8)


def _public_key() -> Iterator[TableSpec]:
    for family, names, values, size in (("p256", ("B", "N", "GX", "GY"), spec.P256, 32),
                                        ("p384", ("B", "N", "GX", "GY"), spec.P384, 48),
                                        ("secp256k1", ("N", "GX", "GY"), spec.SECP256K1, 32)):
        for name, value in zip(names, values):
            yield _bignum(f"{family.upper()}_{name}", family, value, size)
    d, d2, sqrt_m1, bx, by = mg.ed25519_constants()
    radix51 = (51,) * 5
    radix25 = (26, 25) * 5
    for name, value in (("D", d), ("D2", d2), ("SQRTM1", sqrt_m1), ("BX", bx), ("BY", by)):
        yield _bignum(f"ED25519_{name}", "curve25519", value, 32)
        yield TableSpec(f"ED25519_{name}_R51", "curve25519", mg.radix_limbs(value, radix51), 8)
        yield TableSpec(f"ED25519_{name}_R25", "curve25519", mg.radix_limbs(value, radix25), 4)
    for bits, k in spec.MODP_GROUPS:
        yield _bignum(f"MODP{bits}_P", "dh_modp", mg.modp_prime(bits, k), bits // 8)
    for name, oid, size in spec.DIGEST_OIDS:
        yield TableSpec(f"DIGESTINFO_{name}", "rsa_pkcs1", tuple(mg.digest_info(oid, size)), 1, layouts=("u8",))


def _pqc() -> Iterator[TableSpec]:
    for table in pqc_tables():
        yield TableSpec(table.name, table.family, table.values, table.width, table.signed, whole=True)
        index = wildcard_index(table)
        if index is not None:
            # The element no NTT reads, stored as 0 (the ML-DSA reference code does so for zetas[0]).
            values = list(table.values)
            values[index] = 0
            yield TableSpec(table.name, table.family, tuple(values), table.width, table.signed, whole=True)


def table_specs(include_pqc: bool = True) -> Tuple[TableSpec, ...]:
    """Every generated table (ML-KEM and ML-DSA only with ``include_pqc``)."""
    specs: List[TableSpec] = []
    specs.extend(_hashes())
    specs.extend(_ciphers())
    specs.extend(_whirlpool())
    specs.extend(_checksums())
    specs.extend(_public_key())
    if include_pqc:
        specs.extend(_pqc())
    return tuple(specs)


# --------------------------------------------------------------------------- code constants


def code_specs() -> Tuple[CodeSpec, ...]:
    """Every named constant that code can hold as an immediate."""
    c = sha_constants()
    out: List[CodeSpec] = []

    def add(family: str, prefix: str, values: Sequence[int], width: int, start: int = 0, interleave: bool = False,
            skip_zero: bool = True) -> None:
        for index, value in enumerate(values, start):
            if skip_zero and value == 0:
                continue
            out.append(CodeSpec(f"{prefix}{index}", family, value, width, interleave))

    add("md4", "MD4_IV", c["MD_IV"], 4)
    out.append(CodeSpec("MD4_K1", "md4", c["SHA1_K"][0], 4))
    out.append(CodeSpec("MD4_K2", "md4", c["SHA1_K"][1], 4))
    add("md5", "MD5_IV", c["MD_IV"], 4)
    add("md5", "MD5_T", c["MD5_T"], 4)
    add("sha1", "SHA1_IV", c["SHA1_IV"], 4)
    add("sha1", "SHA1_K", c["SHA1_K"], 4)
    add("ripemd160", "RIPEMD160_IV", c["SHA1_IV"], 4)
    add("ripemd160", "RIPEMD160_KL", c["RIPEMD160_KL"], 4)
    add("ripemd160", "RIPEMD160_KR", c["RIPEMD160_KR"], 4)
    add("sha256", "SHA256_K", c["SHA256_K"], 4)
    add("sha256", "SHA256_IV", c["SHA256_IV"], 4)
    add("sha256", "SHA224_IV", c["SHA224_IV"], 4)
    add("sha512", "SHA512_K", c["SHA512_K"], 8)
    add("sha512", "SHA512_IV", c["SHA512_IV"], 8)
    add("sha512", "SHA384_IV", c["SHA384_IV"], 8)
    add("sha512", "SHA512_224_IV", spec.SHA512_224_IV, 8)
    add("sha512", "SHA512_256_IV", spec.SHA512_256_IV, 8)
    add("sha3", "KECCAK_RC", mg.keccak_rc(), 8, interleave=True)
    add("blake2s", "BLAKE2S_IV", c["SHA256_IV"], 4)
    out.append(CodeSpec("BLAKE2S_256_H0", "blake2s", c["SHA256_IV"][0] ^ 0x01010020, 4))
    add("blake2b", "BLAKE2B_IV", c["SHA512_IV"], 8)
    out.append(CodeSpec("BLAKE2B_512_H0", "blake2b", c["SHA512_IV"][0] ^ 0x01010040, 8))
    add("blake256", "BLAKE256_C", _blowfish_words()[:16], 4)
    add("whirlpool", "WHIRLPOOL_RC", whirlpool_tables()[2], 8, start=1)
    add("blowfish", "BLOWFISH_P", _blowfish_words()[:18], 4)
    add("camellia", "CAMELLIA_SIGMA", camellia_sigma(), 8, start=1)
    delta = mg.golden_bits(32)
    total = (delta * 32) & 0xFFFFFFFF
    for family, prefix in (("tea", "TEA"), ("xtea", "XTEA"), ("xxtea", "XXTEA")):
        out.append(CodeSpec(f"{prefix}_DELTA", family, delta, 4))
        if family != "xxtea":
            out.append(CodeSpec(f"{prefix}_SUM", family, total, 4))
    p32 = mg.odd_nearest_floor(mg.e_fixed(32) - (2 << 32))
    p64 = mg.odd_nearest_floor(mg.e_fixed(64) - (2 << 64))
    q32 = mg.odd_nearest_floor(mg.golden_bits(32))
    q64 = mg.odd_nearest_floor(mg.golden_bits(64))
    for family in ("rc5", "rc6"):
        prefix = family.upper()
        out += [CodeSpec(f"{prefix}_P32", family, p32, 4), CodeSpec(f"{prefix}_Q32", family, q32, 4)]
        if family == "rc5":
            out += [CodeSpec("RC5_P64", "rc5", p64, 8), CodeSpec("RC5_Q64", "rc5", q64, 8)]
    sigma, tau = _words(spec.CHACHA_SIGMA), _words(spec.CHACHA_TAU)
    for family in ("chacha20", "salsa20"):
        prefix = family.upper()
        add(family, f"{prefix}_SIGMA", sigma, 4)
        out += [CodeSpec(f"{prefix}_TAU1", family, tau[1], 4), CodeSpec(f"{prefix}_TAU2", family, tau[2], 4)]
    for family, prefix, poly, width in (("crc32", "CRC32", 0x04C11DB7, 32), ("crc32c", "CRC32C", 0x1EDC6F41, 32),
                                        ("crc64", "CRC64", 0x42F0E1EBA9EA3693, 64)):
        out.append(CodeSpec(f"{prefix}_POLY", family, poly, width // 8))
        out.append(CodeSpec(f"{prefix}_POLY_REFLECTED", family, mg.bitrev(poly, width), width // 8))
    _n, _m, matrix, temper_b, temper_c, multiplier = spec.MT19937
    out += [CodeSpec("MT19937_MATRIX_A", "mt19937", matrix, 4), CodeSpec("MT19937_TEMPER_B", "mt19937", temper_b, 4),
            CodeSpec("MT19937_TEMPER_C", "mt19937", temper_c, 4),
            CodeSpec("MT19937_INIT_MULT", "mt19937", multiplier, 4)]
    _n, _m, matrix, temper_b, temper_c, temper_d, multiplier = spec.MT19937_64
    out += [CodeSpec("MT19937_64_MATRIX_A", "mt19937_64", matrix, 8),
            CodeSpec("MT19937_64_TEMPER_B", "mt19937_64", temper_b, 8),
            CodeSpec("MT19937_64_TEMPER_C", "mt19937_64", temper_c, 8),
            CodeSpec("MT19937_64_TEMPER_D", "mt19937_64", temper_d, 8),
            CodeSpec("MT19937_64_INIT_MULT", "mt19937_64", multiplier, 8)]
    return tuple(out)


def _code_index(specs: Sequence[CodeSpec]) -> Mapping[int, Tuple[CodeRef, ...]]:
    index: Dict[int, List[CodeRef]] = {}

    def put(key: int, ref: CodeRef) -> None:
        refs = index.setdefault(key, [])
        if ref not in refs:
            refs.append(ref)

    for item in specs:
        bits = 8 * item.width
        mask = (1 << bits) - 1
        value = item.value & mask
        if not is_generic(value, bits):
            put(value, CodeRef(item.family, item.name, item.width, "plain"))
        negated = (-value) & mask
        if negated != value and not is_generic(negated, bits):
            put(negated, CodeRef(item.family, item.name, item.width, "negated"))
        swapped = mg.bswap(value, item.width)
        if swapped != value and not is_generic(swapped, bits):
            put(swapped, CodeRef(item.family, item.name, item.width, "byteswapped"))
        if item.width == 8:
            halves = [("hi", value >> 32, value & 0xFFFFFFFF), ("lo", value & 0xFFFFFFFF, value >> 32)]
            if item.interleave:
                even, odd = mg.keccak_interleave(value)
                halves += [("even", even, odd), ("odd", odd, even)]
            for variant, half, partner in halves:
                if not is_generic(half, 32):
                    put(half, CodeRef(item.family, item.name, 4, variant, partner))
    return MappingProxyType({key: tuple(refs) for key, refs in index.items()})


# --------------------------------------------------------------------------- patterns


def _lcp(a: bytes, b: bytes) -> int:
    lo, hi = 0, min(len(a), len(b))
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if a[:mid] == b[:mid]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _anchor(data: bytes, limit: int, unit: int) -> Optional[int]:
    """Offset of the 8 bytes inside ``data[:limit]`` with the most distinct bytes (element-aligned preferred)."""
    best: Optional[Tuple[int, int, int, int, int]] = None
    best_off: Optional[int] = None
    for offset in range(0, max(0, limit - ANCHOR) + 1):
        window = data[offset:offset + ANCHOR]
        if len(window) < ANCHOR:
            break
        distinct = len(set(window))
        key_distinct = len(set(window[:4]))
        if distinct < MIN_DISTINCT or key_distinct < 2:
            continue
        score = (min(distinct, GOOD_DISTINCT), key_distinct, 1 if offset % unit == 0 else 0, distinct, -offset)
        if best is None or score > best:
            best, best_off = score, offset
            if score[:4] == (GOOD_DISTINCT, 4, 1, ANCHOR):
                break  # nothing later can score higher
    return best_off


def build_catalog(include_pqc: bool = True) -> Catalog:
    """Generate every pattern, the prefilter keys and the code index (pure; about half a second)."""
    families = by_id()
    typecode = u32_typecode()
    merged: Dict[bytes, List] = {}
    order: List[bytes] = []
    for table in table_specs(include_pqc):
        if table.family not in families:
            raise ValueError(f"table {table.name} names the unknown family {table.family}")
        for layout in table.layouts:
            data = serialize(table, layout)
            entry = merged.get(data)
            if entry is None:
                merged[data] = [[(table.family, table.name)], layout, table]
                order.append(data)
            elif (table.family, table.name) not in entry[0]:
                entry[0].append((table.family, table.name))
    ranked = sorted(order)
    neighbour: Dict[bytes, int] = {}
    for index, data in enumerate(ranked):
        best = 0
        if index:
            best = _lcp(data, ranked[index - 1])
        if index + 1 < len(ranked):
            best = max(best, _lcp(data, ranked[index + 1]))
        neighbour[data] = best
    lengths = sorted({len(data) for data in order})
    rank = {family: index for index, family in enumerate(families)}
    patterns: List[TablePattern] = []
    dropped: List[Tuple[str, str]] = []
    for data in order:
        labels, layout, table = merged[data]
        labels = sorted(labels, key=lambda label: rank[label[0]])
        type_width, byte_order = layout_info(layout, table.elem_size)
        base = len(data) if len(data) < MIN_PREFIX or table.whole else MIN_PREFIX
        floor = neighbour[data] + 1
        # A whole shorter table followed by a few bytes (zero padding) must not pass for a truncated copy of a
        # longer table that starts with it (CRC-32 and its slicing-by-8 set, the BLAKE2s and BLAKE2b schedules).
        prefix = max((n for n in lengths if n < len(data) and data[:n] in merged), default=0)
        if prefix:
            floor = max(floor, prefix + MIN_PREFIX)
        min_bytes = min(len(data), max(base, floor))
        anchor_off = _anchor(data, min_bytes, type_width)
        if anchor_off is None:
            dropped.extend((name, layout) for _family, name in labels)
            continue
        anchor = data[anchor_off:anchor_off + ANCHOR]
        key = array(typecode, anchor[:4])[0]
        name = group_name([n for _f, n in labels])
        patterns.append(TablePattern(len(patterns), tuple(labels), name, layout, table.elem_size, type_width,
                                     byte_order, table.signed, data, min_bytes, anchor_off, anchor, key))
    by_key: Dict[int, List[int]] = {}
    for pattern in patterns:
        by_key.setdefault(pattern.key, []).append(pattern.pid)
    codes = code_specs()
    for item in codes:
        if item.family not in families:
            raise ValueError(f"constant {item.name} names the unknown family {item.family}")
    return Catalog(
        patterns=tuple(patterns),
        keys=frozenset(by_key),
        by_key=MappingProxyType({k: tuple(v) for k, v in by_key.items()}),
        code_index=_code_index(codes),
        code_specs=codes,
        pqc_sets=build_sets(pqc_tables()) if include_pqc else (),
        max_pattern_len=max(p.length for p in patterns),
        max_anchor_off=max(p.anchor_off for p in patterns),
        typecode=typecode,
        dropped=tuple(dropped),
    )
