"""Primitivas criptográficas estándar. Nada inventado.

Esquema (ver docs/SCHEME.md):
- Identidades: X25519 (RFC 7748). Clave privada 32 bytes aleatorios,
  pública derivada. Distribución en base64-url sin padding ambiguo (usamos
  base64 estándar con padding, o urlsafe — aceptamos ambos al leer).
- Acuerdo de clave: X25519(priv_a, pub_b) -> secreto compartido 32 bytes.
- Derivación: HKDF-SHA256 (RFC 5869), salt=None (sal cero de HASHLEN),
  info = b"secmgr-v1-dek-wrap" || eph_pub(32) || recip_pub(32), L=32.
- Cifrado: AES-256-GCM (NIST SP 800-38D), nonce 12 bytes aleatorios
  (os.urandom / secrets), tag 16 bytes (incluido en ct por la lib).
- DEK por fichero: 32 bytes aleatorios (secrets.token_bytes).
- Valores: AES-256-GCM(DEK, nonce12, plaintext_utf8, AAD="secmgr-v1:<keypath>").
"""

from __future__ import annotations

import base64
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WRAP_INFO_PREFIX = b"secmgr-v1-dek-wrap"
VALUE_AAD_PREFIX = "secmgr-v1:"


# --- helpers base64 -------------------------------------------------------

def b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def b64u_decode(s: str) -> bytes:
    # Acepta urlsafe y estándar, con o sin padding.
    s = s.strip()
    pad = "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s + pad)
    except Exception:
        return base64.b64decode(s + pad)


# --- identidades ----------------------------------------------------------

def generate_x25519_keypair() -> tuple[bytes, bytes]:
    """Genera (priv_bytes, pub_bytes), 32 bytes cada uno."""
    priv = X25519PrivateKey.generate()
    pub = priv.public_key()
    return (
        priv.private_bytes_raw(),
        pub.public_bytes_raw(),
    )


def pub_from_priv(priv_bytes: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv_bytes).public_key().public_bytes_raw()


def derive_wrap_key(shared: bytes, eph_pub: bytes, recip_pub: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=WRAP_INFO_PREFIX + eph_pub + recip_pub,
    )
    return hkdf.derive(shared)


# --- envoltura de DEK (ECIES) ----------------------------------------------

def wrap_dek(dek: bytes, recip_pub_bytes: bytes) -> dict:
    """Cifra la DEK para un destinatario. Devuelve dict con ephem_pub/nonce/ct (b64)."""
    if len(dek) != 32:
        raise ValueError("DEK debe ser de 32 bytes")
    recip_pub = X25519PublicKey.from_public_bytes(recip_pub_bytes)
    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes_raw()
    shared = eph_priv.exchange(recip_pub)
    wk = derive_wrap_key(shared, eph_pub_bytes, recip_pub_bytes)
    nonce = secrets.token_bytes(12)
    ct = AESGCM(wk).encrypt(nonce, dek, None)
    return {
        "ephem_pub": b64u_encode(eph_pub_bytes),
        "nonce": b64u_encode(nonce),
        "ct": b64u_encode(ct),
    }


def unwrap_dek(envelope: dict, priv_bytes: bytes) -> bytes:
    """Descifra la DEK con la clave privada del destinatario."""
    eph_pub_bytes = b64u_decode(envelope["ephem_pub"])
    nonce = b64u_decode(envelope["nonce"])
    ct = b64u_decode(envelope["ct"])
    priv = X25519PrivateKey.from_private_bytes(priv_bytes)
    eph_pub = X25519PublicKey.from_public_bytes(eph_pub_bytes)
    recip_pub_bytes = pub_from_priv(priv_bytes)
    shared = priv.exchange(eph_pub)
    wk = derive_wrap_key(shared, eph_pub_bytes, recip_pub_bytes)
    try:
        return AESGCM(wk).decrypt(nonce, ct, None)
    except InvalidTag as e:
        raise ValueError("No se pudo desenvolver la DEK: clave incorrecta o datos corruptos") from e


# --- cifrado de valores ----------------------------------------------------

def encrypt_value(dek: bytes, plaintext: str, keypath: str) -> str:
    """Cifra un valor string. Devuelve token 'ENC1.<nonce_b64>.<ct_b64>'."""
    if len(dek) != 32:
        raise ValueError("DEK debe ser de 32 bytes")
    nonce = secrets.token_bytes(12)
    aad = (VALUE_AAD_PREFIX + keypath).encode("utf-8")
    ct = AESGCM(dek).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return f"ENC1.{b64u_encode(nonce)}.{b64u_encode(ct)}"


def decrypt_value(dek: bytes, token: str, keypath: str) -> str:
    """Descifra un token 'ENC1.<nonce>.<ct>' verificando AAD=keypath."""
    try:
        prefix, nonce_b64, ct_b64 = token.split(".", 2)
    except ValueError as e:
        raise ValueError(f"Token malformado: {token[:30]!r}") from e
    if prefix != "ENC1":
        raise ValueError(f"Prefijo desconocido: {prefix!r}")
    nonce = b64u_decode(nonce_b64)
    ct = b64u_decode(ct_b64)
    aad = (VALUE_AAD_PREFIX + keypath).encode("utf-8")
    try:
        pt = AESGCM(dek).decrypt(nonce, ct, aad)
    except InvalidTag as e:
        raise ValueError(f"Fallo de autenticación para {keypath!r} (¿keypath o DEK incorrecta?)") from e
    return pt.decode("utf-8")


def is_encrypted_token(s: str) -> bool:
    return isinstance(s, str) and s.startswith("ENC1.") and s.count(".") == 2
