"""secmgr: gestor de secretos con cifrado por valor."""
from .crypto import (
    generate_x25519_keypair,
    derive_wrap_key,
    wrap_dek,
    unwrap_dek,
    encrypt_value,
    decrypt_value,
    b64u_encode,
    b64u_decode,
)
from .store import (
    EncryptedStore,
    load_store,
    RECIPIENTS_KEY,
)

__all__ = [
    "generate_x25519_keypair",
    "derive_wrap_key",
    "wrap_dek",
    "unwrap_dek",
    "encrypt_value",
    "decrypt_value",
    "EncryptedStore",
    "load_store",
]
