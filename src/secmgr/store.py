"""Almacén de secretos con cifrado por valor (formato YAML legible en diffs).

Formato del fichero cifrado (YAML):
  secmgr: 1
  recipients:
    - id: alice
      public_key: "<b64>"
      enc_dek: {ephem_pub, nonce, ct}
  data:
    CLAVE: "ENC1.<nonce>.<ct>"   # solo hojas cifradas
    ANIDADO: {TOKEN: "ENC1..."}
    PUERTO: 5432                  # no-secretos en claro -> diff legible

- Solo los valores hoja que sean secretos se cifran; claves y estructura
  quedan en claro para que `git diff` sea legible.
- AAD incluye el keypath ("a.b.c") para impedir copiar/pegar entre claves.
- Si un valor no cambia en `edit`, se conserva el token original para no
  ensuciar el diff con un nonce fresco.
"""

from __future__ import annotations

import copy
import os
import secrets
from pathlib import Path

import yaml

from . import crypto

FORMAT_VERSION = 1
RECIPIENTS_KEY = "recipients"


def _flatten(data: dict, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in data.items():
        path = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten(v, path))
        else:
            out[path] = v
    return out


def _get_path(data: dict, keypath: str):
    parts = keypath.split(".")
    cur = data
    for p in parts:
        if not isinstance(cur, dict) or p not in cur:
            raise KeyError(f"Clave no encontrada: {keypath!r}")
        cur = cur[p]
    return cur


def _set_path(data: dict, keypath: str, value) -> None:
    parts = keypath.split(".")
    cur = data
    for p in parts[:-1]:
        nxt = cur.get(p)
        if nxt is None:
            nxt = {}
            cur[p] = nxt
        if not isinstance(nxt, dict):
            raise KeyError(f"Intermedio no es mapa en {keypath!r}: {p!r}")
        cur = cur[p]
    cur[parts[-1]] = value


def _del_path(data: dict, keypath: str) -> None:
    parts = keypath.split(".")
    cur = data
    for p in parts[:-1]:
        cur = cur[p]
        if not isinstance(cur, dict):
            raise KeyError(f"Intermedio no es mapa en {keypath!r}")
    del cur[parts[-1]]


class EncryptedStore:
    def __init__(self, recipients: list[dict], data: dict):
        # recipients: [{id, public_key(b64), enc_dek:{...}}]
        self.recipients = recipients
        self.data = data

    # -- construcción / serialización -------------------------------------

    @classmethod
    def create(cls, recipient_map: dict[str, bytes]) -> "EncryptedStore":
        """Crea almacén vacío con DEK fresca envuelta para cada destinatario."""
        dek = secrets.token_bytes(32)
        recipients = []
        for rid, pub in recipient_map.items():
            recipients.append({
                "id": rid,
                "public_key": crypto.b64u_encode(pub),
                "enc_dek": crypto.wrap_dek(dek, pub),
            })
        return cls(recipients, {})

    @classmethod
    def from_dict(cls, raw: dict) -> "EncryptedStore":
        if raw.get("secmgr") != FORMAT_VERSION:
            raise ValueError(f"Versión no soportada: {raw.get('secmgr')!r}")
        return cls(copy.deepcopy(raw.get("recipients", [])), copy.deepcopy(raw.get("data", {}) or {}))

    def to_dict(self) -> dict:
        return {"secmgr": FORMAT_VERSION, "recipients": copy.deepcopy(self.recipients), "data": copy.deepcopy(self.data)}

    @classmethod
    def load(cls, path: os.PathLike | str) -> "EncryptedStore":
        with open(path, encoding="utf-8") as f:
            return cls.from_dict(yaml.safe_load(f) or {})

    def save(self, path: os.PathLike | str) -> None:
        p = Path(path)
        if p.parent != Path("") and not p.parent.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            yaml.safe_dump(self.to_dict(), f, sort_keys=True, allow_unicode=True)

    # -- DEK ---------------------------------------------------------------

    def recipient_ids(self) -> list[str]:
        return [r["id"] for r in self.recipients]

    def _find_recipient(self, rid: str) -> dict:
        for r in self.recipients:
            if r["id"] == rid:
                return r
        raise KeyError(f"Destinatario desconocido: {rid!r}")

    def decrypt_dek(self, priv_bytes: bytes) -> bytes:
        """Prueba cada envelope hasta que una clave privada abra la DEK."""
        errors = []
        for r in self.recipients:
            try:
                return crypto.unwrap_dek(r["enc_dek"], priv_bytes)
            except Exception as e:  # noqa: BLE001 — probar siguiente
                errors.append(f"{r['id']}: {e}")
        raise ValueError("Ningún envelope abrió con esa identidad. Probados: " + "; ".join(errors))

    # -- valores -----------------------------------------------------------

    def set_secret(self, dek: bytes, keypath: str, plaintext: str) -> None:
        _set_path(self.data, keypath, crypto.encrypt_value(dek, plaintext, keypath))

    def get_secret(self, dek: bytes, keypath: str) -> str:
        token = _get_path(self.data, keypath)
        if not crypto.is_encrypted_token(token):
            raise ValueError(f"{keypath!r} no es un secreto cifrado (está en claro o no existe como secreto)")
        return crypto.decrypt_value(dek, token, keypath)

    def decrypt_all(self, dek: bytes) -> dict:
        """Devuelve copia de data con todos los ENC1.* descifrados."""
        flat = _flatten(self.data)
        out = copy.deepcopy(self.data)
        for path, val in flat.items():
            if crypto.is_encrypted_token(val):
                _set_path(out, path, crypto.decrypt_value(dek, val, path))
        return out

    def encrypt_all_from_plaintext(self, dek: bytes, plain_data: dict, keep_old_tokens: bool = True) -> dict:
        """Re-cifra un árbol en claro.

        Las claves que ya existían como ENC1.* y cuyo plaintext no cambió
        conservan el token original (para diffs mínimos). El resto obtiene
        nonce fresco. Las claves nuevas en claro se cifran SOLO si ya eran
        secretas antes; las claves totalmente nuevas se dejan en claro salvo
        que vengan marcadas (ver CLI edit).
        """
        old_flat = _flatten(self.data)
        new_flat = _flatten(plain_data)
        out = copy.deepcopy(plain_data)
        for path, val in new_flat.items():
            old_token = old_flat.get(path)
            was_secret = crypto.is_encrypted_token(old_token) if isinstance(old_token, str) else False
            if was_secret and isinstance(val, str):
                # Comprobar si cambió: descifrar token viejo y comparar.
                try:
                    old_pt = crypto.decrypt_value(dek, old_token, path)  # type: ignore[arg-type]
                except Exception:
                    old_pt = None
                if keep_old_tokens and old_pt == val:
                    _set_path(out, path, old_token)
                else:
                    _set_path(out, path, crypto.encrypt_value(dek, val, path))
            # si no era secreto antes -> se deja en claro (el usuario usa `set` para cifrarlo)
        return out

    # -- destinatarios / rotación ------------------------------------------

    def add_recipient(self, dek: bytes, rid: str, pub_bytes: bytes) -> None:
        if any(r["id"] == rid for r in self.recipients):
            raise ValueError(f"Destinatario {rid!r} ya existe")
        self.recipients.append({
            "id": rid,
            "public_key": crypto.b64u_encode(pub_bytes),
            "enc_dek": crypto.wrap_dek(dek, pub_bytes),
        })

    def remove_recipient(self, rid: str) -> None:
        before = len(self.recipients)
        self.recipients = [r for r in self.recipients if r["id"] != rid]
        if len(self.recipients) == before:
            raise KeyError(f"Destinatario desconocido: {rid!r}")

    def rotate_dek(self, old_dek: bytes) -> bytes:
        """Genera DEK nueva, re-cifra todos los valores, re-envuelve.

        NOTA: tras eliminar un destinatario se recomienda rotar, porque el
        eliminado podría conservar una copia vieja del fichero/DEK.
        """
        plain = self.decrypt_all(old_dek)
        new_dek = secrets.token_bytes(32)
        # Re-cifrar todo lo que era secreto (forzar nonce fresco).
        old_flat = _flatten(self.data)
        out = copy.deepcopy(plain)
        new_flat = _flatten(plain)
        for path, val in new_flat.items():
            old_token = old_flat.get(path)
            if isinstance(old_token, str) and crypto.is_encrypted_token(old_token) and isinstance(val, str):
                _set_path(out, path, crypto.encrypt_value(new_dek, val, path))
        self.data = out
        # Re-envolver para todos los destinatarios actuales.
        pubs = {r["id"]: crypto.b64u_decode(r["public_key"]) for r in self.recipients}
        for r in self.recipients:
            r["enc_dek"] = crypto.wrap_dek(new_dek, pubs[r["id"]])
        return new_dek

    def rewrap_dek(self, dek: bytes) -> None:
        """Re-envuelve la misma DEK (p. ej. tras add/remove sin rotar)."""
        pubs = {r["id"]: crypto.b64u_decode(r["public_key"]) for r in self.recipients}
        for r in self.recipients:
            r["enc_dek"] = crypto.wrap_dek(dek, pubs[r["id"]])


def load_store(path: os.PathLike | str) -> EncryptedStore:
    return EncryptedStore.load(path)
