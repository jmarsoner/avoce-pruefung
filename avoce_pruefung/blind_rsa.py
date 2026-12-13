"""Blinde RSA-Signaturen nach RFC 9474 („RSA Blind Signatures“).

Das ist der „Blindstempel“ aus dem Sicherheitskonzept (docs/plan.md):

1. Die App bereitet ihr Stimmzettel-Pseudonym vor (prepare) und verblendet es
   mit einer Zufallszahl r (blind). Der Server sieht nur das verblendete
   Ergebnis.
2. Der Server unterschreibt das verblendete Pseudonym (blind_sign), nachdem er
   die Berechtigung geprüft hat.
3. Die App entfernt die Verblendung (finalize) und erhält eine ganz normale
   RSA-PSS-Unterschrift über ihr Pseudonym, die der Server nie gesehen hat.
4. Jeder kann die Unterschrift mit dem öffentlichen Schlüssel prüfen (verify).

Verwendete Variante: RSABSSA-SHA384-PSS-Randomized (vom RFC empfohlen,
Abschnitt 5): SHA-384, MGF1 mit SHA-384, Salz 48 Byte, zufälliges Präfix von
32 Byte vor der Nachricht. Die anderen drei Varianten des RFC sind nur
eingebaut, damit alle vier offiziellen Testvektoren geprüft werden können.

Hinweise:
- Die Prüfung der fertigen Unterschrift (verify) nutzt die Bibliothek
  `cryptography`, also eine unabhängige Umsetzung von RSASSA-PSS.
- Python rechnet `pow` nicht in konstanter Zeit. Vor dem öffentlichen Start
  prüft eine externe Fachstelle die Umsetzung (Phase 11 im Plan).
"""

from __future__ import annotations

import hashlib
import math
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HASH = hashlib.sha384
H_LEN = 48  # Länge eines SHA-384-Hashwerts in Byte
PREFIX_LEN = 32  # zufälliges Präfix (PrepareRandomize)

# Schlüssellänge für neue Schlüssel. RFC 9474 verlangt mindestens 2048 Bit;
# 3072 Bit entsprechen der Empfehlung des BSI für Verfahren über 2030 hinaus.
DEFAULT_KEY_BITS = 3072


class BlindRsaError(Exception):
    """Fehler laut RFC 9474, z. B. "invalid input" oder "invalid signature"."""


@dataclass(frozen=True)
class Variant:
    name: str
    salt_len: int
    randomize: bool


PSS_RANDOMIZED = Variant("RSABSSA-SHA384-PSS-Randomized", 48, True)
PSSZERO_RANDOMIZED = Variant("RSABSSA-SHA384-PSSZERO-Randomized", 0, True)
PSS_DETERMINISTIC = Variant("RSABSSA-SHA384-PSS-Deterministic", 48, False)
PSSZERO_DETERMINISTIC = Variant("RSABSSA-SHA384-PSSZERO-Deterministic", 0, False)
VARIANTS = {
    v.name: v
    for v in (PSS_RANDOMIZED, PSSZERO_RANDOMIZED, PSS_DETERMINISTIC, PSSZERO_DETERMINISTIC)
}
DEFAULT = PSS_RANDOMIZED


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def modulus_len(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def to_cryptography(self) -> rsa.RSAPublicKey:
        return rsa.RSAPublicNumbers(self.e, self.n).public_key()

    @classmethod
    def from_cryptography(cls, key: rsa.RSAPublicKey) -> PublicKey:
        numbers = key.public_numbers()
        return cls(n=numbers.n, e=numbers.e)


def generate_private_key(bits: int = DEFAULT_KEY_BITS) -> rsa.RSAPrivateKey:
    if bits < 2048:
        raise ValueError("RFC 9474 verlangt mindestens 2048 Bit")
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


# ---- Hilfsfunktionen aus RFC 8017 -------------------------------------------


def int_to_bytes(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def mgf1(seed: bytes, length: int) -> bytes:
    """MGF1 mit SHA-384 (RFC 8017, Anhang B.2.1)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += HASH(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def emsa_pss_encode(msg: bytes, em_bits: int, salt: bytes) -> bytes:
    """EMSA-PSS-ENCODE (RFC 8017, Abschnitt 9.1.1) mit SHA-384 und MGF1-SHA-384."""
    em_len = (em_bits + 7) // 8
    m_hash = HASH(msg).digest()
    if em_len < H_LEN + len(salt) + 2:
        raise BlindRsaError("encoding error")
    h = HASH(b"\x00" * 8 + m_hash + salt).digest()
    ps = b"\x00" * (em_len - len(salt) - H_LEN - 2)
    db = ps + b"\x01" + salt
    masked_db = bytearray(a ^ b for a, b in zip(db, mgf1(h, em_len - H_LEN - 1), strict=True))
    # Die obersten 8*emLen - emBits Bits auf null setzen
    masked_db[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(masked_db) + h + b"\xbc"


# ---- Protokoll nach RFC 9474, Abschnitt 4 ------------------------------------


def prepare(msg: bytes, variant: Variant = DEFAULT, prefix: bytes | None = None) -> bytes:
    """4.1 Prepare: bei den Randomized-Varianten 32 Zufallsbytes voranstellen."""
    if not variant.randomize:
        return msg
    prefix = secrets.token_bytes(PREFIX_LEN) if prefix is None else prefix
    if len(prefix) != PREFIX_LEN:
        raise ValueError("Präfix muss 32 Byte lang sein")
    return prefix + msg


def blind(
    pk: PublicKey,
    msg: bytes,
    variant: Variant = DEFAULT,
    *,
    salt: bytes | None = None,
    r: int | None = None,
) -> tuple[bytes, bytes]:
    """4.2 Blind: liefert (blinded_msg, inv). `msg` ist die vorbereitete Nachricht.

    `salt` und `r` nur für Tests mit festen Werten; sonst zufällig.
    """
    salt = secrets.token_bytes(variant.salt_len) if salt is None else salt
    if len(salt) != variant.salt_len:
        raise ValueError("falsche Salzlänge")
    encoded = emsa_pss_encode(msg, pk.n.bit_length() - 1, salt)
    m = bytes_to_int(encoded)
    if math.gcd(m, pk.n) != 1:
        raise BlindRsaError("invalid input")
    while True:
        r_value = secrets.randbelow(pk.n - 1) + 1 if r is None else r
        try:
            inv = pow(r_value, -1, pk.n)
            break
        except ValueError:
            if r is not None:
                raise BlindRsaError("blinding error") from None
            # Laut RFC erneut mit einem anderen r versuchen
    x = pow(r_value, pk.e, pk.n)
    z = (m * x) % pk.n
    return int_to_bytes(z, pk.modulus_len), int_to_bytes(inv, pk.modulus_len)


def blind_sign(sk: rsa.RSAPrivateKey, blinded_msg: bytes) -> bytes:
    """4.3 BlindSign: der Server unterschreibt, ohne die Nachricht zu kennen."""
    numbers = sk.private_numbers()
    pub = numbers.public_numbers
    modulus_len = (pub.n.bit_length() + 7) // 8
    if len(blinded_msg) != modulus_len:
        raise BlindRsaError("unexpected input size")
    m = bytes_to_int(blinded_msg)
    if m >= pub.n:
        raise BlindRsaError("message representative out of range")
    # RSASP1 mit dem chinesischen Restsatz (RFC 8017, 5.2.1)
    s1 = pow(m % numbers.p, numbers.dmp1, numbers.p)
    s2 = pow(m % numbers.q, numbers.dmq1, numbers.q)
    s = s2 + numbers.q * ((numbers.iqmp * (s1 - s2)) % numbers.p)
    # Gegenprobe schützt vor Rechenfehlern, die den Schlüssel verraten könnten
    if pow(s, pub.e, pub.n) != m:
        raise BlindRsaError("signing failure")
    return int_to_bytes(s, modulus_len)


def finalize(
    pk: PublicKey, msg: bytes, blind_sig: bytes, inv: bytes, variant: Variant = DEFAULT
) -> bytes:
    """4.4 Finalize: Verblendung entfernen und Ergebnis prüfen."""
    if len(blind_sig) != pk.modulus_len:
        raise BlindRsaError("unexpected input size")
    s = (bytes_to_int(blind_sig) * bytes_to_int(inv)) % pk.n
    sig = int_to_bytes(s, pk.modulus_len)
    if not verify(pk, msg, sig, variant):
        raise BlindRsaError("invalid signature")
    return sig


def verify(pk: PublicKey, msg: bytes, sig: bytes, variant: Variant = DEFAULT) -> bool:
    """4.5 Prüfen: normale RSASSA-PSS-Prüfung (über die Bibliothek `cryptography`)."""
    if len(sig) != pk.modulus_len:
        return False
    try:
        pk.to_cryptography().verify(
            sig,
            msg,
            padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=variant.salt_len),
            hashes.SHA384(),
        )
    except InvalidSignature:
        return False
    return True
