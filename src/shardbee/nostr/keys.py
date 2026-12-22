"""BIP-340 Schnorr keys (via coincurve/libsecp256k1) and NIP-19 npub/nsec Bech32 encoding."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

import coincurve

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_MAP = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        b, chk = chk >> 25, ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= _GEN[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(
    data: bytes | list[int], from_bits: int, to_bits: int, pad: bool = True
) -> list[int]:
    acc, bits, ret, maxv = 0, 0, [], (1 << to_bits) - 1
    for v in data:
        if v < 0 or (v >> from_bits):
            raise ValueError("invalid bit-group value")
        acc, bits = (acc << from_bits) | v, bits + from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        raise ValueError("invalid bech32 padding")
    return ret


def bech32_encode(hrp: str, raw: bytes) -> str:
    data5 = _convert_bits(raw, 8, 5, pad=True)
    pm = _polymod(_hrp_expand(hrp) + data5 + [0] * 6) ^ 1
    return (
        hrp
        + "1"
        + "".join(_BECH32_CHARSET[d] for d in data5 + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])
    )


def bech32_decode(bech: str) -> tuple[str, bytes]:
    if (
        not bech
        or any(not (33 <= ord(x) <= 126) for x in bech)
        or (bech.lower() != bech and bech.upper() != bech)
    ):
        raise ValueError("invalid bech32 string")
    s, pos = bech.lower(), bech.lower().rfind("1")
    if pos < 1 or pos + 7 > len(s) or any(c not in _BECH32_MAP for c in s[pos + 1 :]):
        raise ValueError("invalid bech32 format")
    hrp, data5 = s[:pos], [_BECH32_MAP[c] for c in s[pos + 1 :]]
    if _polymod(_hrp_expand(hrp) + data5) != 1:
        raise ValueError("invalid bech32 checksum")
    return hrp, bytes(_convert_bits(data5[:-6], 5, 8, pad=False))


def _hex32(val: str) -> bytes:
    if len(raw := bytes.fromhex(val)) != 32:
        raise ValueError("expected 32-byte hex string")
    return raw


def encode_npub(pubkey_hex: str) -> str:
    return bech32_encode("npub", _hex32(pubkey_hex))


def encode_nsec(seckey_hex: str) -> str:
    return bech32_encode("nsec", _hex32(seckey_hex))


def decode_nip19(bech: str) -> tuple[str, str]:
    hrp, raw = bech32_decode(bech)
    if hrp not in ("npub", "nsec") or len(raw) != 32:
        raise ValueError(f"unsupported or malformed NIP-19 entity: {hrp!r}")
    return hrp, raw.hex()


def pubkey_from_seckey(seckey: bytes) -> bytes:
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    return coincurve.PublicKeyXOnly.from_secret(seckey).format()


def schnorr_sign(seckey: bytes, msg32: bytes, aux_rand: bytes | None = None) -> bytes:
    if len(seckey) != 32 or len(msg32) != 32:
        raise ValueError("seckey and message must be 32 bytes")
    return coincurve.PrivateKey(seckey).sign_schnorr(msg32, b"" if aux_rand is None else aux_rand)


def schnorr_verify(pubkey32: bytes, msg32: bytes, sig64: bytes) -> bool:
    if len(pubkey32) != 32 or len(msg32) != 32 or len(sig64) != 64:
        return False
    try:
        return bool(coincurve.PublicKeyXOnly(pubkey32).verify(sig64, msg32))
    except Exception:
        return False


@dataclass(frozen=True)
class KeyPair:
    seckey: bytes = field(repr=False)
    pubkey: bytes

    @classmethod
    def generate(cls) -> KeyPair:
        return cls(sk := os.urandom(32), pubkey_from_seckey(sk))

    @classmethod
    def from_hex(cls, seckey_hex: str) -> KeyPair:
        return cls(sk := bytes.fromhex(seckey_hex), pubkey_from_seckey(sk))

    @classmethod
    def from_nsec(cls, nsec: str) -> KeyPair:
        hrp, hex_val = decode_nip19(nsec)
        if hrp != "nsec":
            raise ValueError(f"expected nsec, got {hrp}")
        return cls.from_hex(hex_val)

    @property
    def pubkey_hex(self) -> str:
        return self.pubkey.hex()

    @property
    def npub(self) -> str:
        return encode_npub(self.pubkey_hex)

    def sign(self, msg32: bytes, aux_rand: bytes | None = None) -> bytes:
        return schnorr_sign(self.seckey, msg32, aux_rand=aux_rand)
