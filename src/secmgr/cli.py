"""CLI del gestor de secretos: secmgr."""

from __future__ import annotations

import argparse
import base64
import glob
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from . import crypto
from .store import EncryptedStore

DEFAULT_GLOB = "*.enc.yaml"


# --- identidades ------------------------------------------------------------

def _load_privkey(spec: str) -> bytes:
    """Acepta ruta a fichero o base64 de 32 bytes. También lee ~/.config/secmgr."""
    p = Path(spec)
    if p.exists():
        txt = p.read_text(encoding="utf-8").strip()
        # fichero puede contener b64 con o sin prefijo
        for line in txt.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                txt = line
                break
        try:
            raw = crypto.b64u_decode(txt)
        except Exception as e:
            raise SystemExit(f"Clave privada ilegible en {spec}: {e}")
        if len(raw) != 32:
            raise SystemExit(f"Clave privada inválida en {spec}: longitud {len(raw)}")
        return raw
    # probar como b64 directo
    try:
        raw = crypto.b64u_decode(spec)
        if len(raw) == 32:
            return raw
    except Exception:
        pass
    raise SystemExit(f"No se encontró clave privada: {spec!r} (¿ruta o base64 de 32 bytes?)")


def _collect_identities(args) -> list[bytes]:
    keys: list[bytes] = []
    for k in (args.key or []):
        keys.append(_load_privkey(k))
    env = os.environ.get("SECMGR_KEY")
    if env:
        # permite "ruta1:ruta2" o b64 separados por :
        for part in env.split(os.pathsep):
            part = part.strip()
            if part:
                keys.append(_load_privkey(part))
    if not keys:
        # intento por defecto: ~/.config/secmgr/*.priv
        cfg = Path.home() / ".config" / "secmgr"
        if cfg.exists():
            for f in sorted(cfg.glob("*.priv")):
                try:
                    keys.append(_load_privkey(str(f)))
                except SystemExit:
                    pass
    if not keys:
        raise SystemExit("Sin identidad: usa --key PRIV | $SECMGR_KEY | ~/.config/secmgr/*.priv")
    return keys


def _decrypt_dek_with_any(store: EncryptedStore, identities: list[bytes]) -> bytes:
    for priv in identities:
        try:
            return store.decrypt_dek(priv)
        except ValueError:
            continue
    raise SystemExit("Ninguna identidad (--key) abre este fichero. ¿Eres destinatario?")


def _parse_recipient(spec: str) -> tuple[str, bytes]:
    """Formato id=ruta.pub | id:b64 | ruta (id=stem)."""
    if "=" in spec:
        rid, rest = spec.split("=", 1)
    elif ":" in spec and not Path(spec.split(":")[0]).exists():
        # cuidado: rutas windows no aplican aquí; linux ok
        rid, rest = spec.split(":", 1)
    else:
        rest, rid = spec, Path(spec).stem.replace(".pub", "")
    p = Path(rest)
    if p.exists():
        txt = p.read_text(encoding="utf-8").strip().splitlines()
        txt = [ln.strip() for ln in txt if ln.strip() and not ln.strip().startswith("#")]
        pub = crypto.b64u_decode(txt[0])
    else:
        pub = crypto.b64u_decode(rest)
    if len(pub) != 32:
        raise SystemExit(f"Clave pública inválida para {rid!r}: longitud {len(pub)}")
    return rid.strip(), pub


# --- comandos ----------------------------------------------------------------

def cmd_keygen(args) -> None:
    priv, pub = crypto.generate_x25519_keypair()
    outdir = Path(args.out or ".")
    outdir.mkdir(parents=True, exist_ok=True)
    priv_f = outdir / f"{args.id}.priv"
    pub_f = outdir / f"{args.id}.pub"
    if priv_f.exists() and not args.force:
        raise SystemExit(f"Ya existe {priv_f} (usa --force)")
    priv_f.write_text(crypto.b64u_encode(priv) + "\n", encoding="utf-8")
    pub_f.write_text(crypto.b64u_encode(pub) + "\n", encoding="utf-8")
    try:
        os.chmod(priv_f, 0o600)
    except OSError:
        pass
    print(f"priv: {priv_f} (0600, NO commitear)")
    print(f"pub:  {pub_f} (esta sí se comparte)")
    print(f"id:   {args.id}")


def cmd_init(args) -> None:
    recips: dict[str, bytes] = {}
    for spec in args.recipient or []:
        rid, pub = _parse_recipient(spec)
        recips[rid] = pub
    if not recips:
        raise SystemExit("init requiere al menos --recipient id=clave.pub")
    store = EncryptedStore.create(recips)
    store.save(args.file)
    print(f"Creado {args.file} con destinatarios: {', '.join(store.recipient_ids())}")


def cmd_set(args) -> None:
    store = EncryptedStore.load(args.file)
    dek = _decrypt_dek_with_any(store, _collect_identities(args))
    store.set_secret(dek, args.keypath, args.value)
    store.save(args.file)
    print(f"{args.keypath} cifrado en {args.file}")


def cmd_get(args) -> None:
    store = EncryptedStore.load(args.file)
    dek = _decrypt_dek_with_any(store, _collect_identities(args))
    try:
        print(store.get_secret(dek, args.keypath), end="" if args.no_newline else "\n")
    except (KeyError, ValueError) as e:
        raise SystemExit(f"get: {e}")


def cmd_decrypt(args) -> None:
    store = EncryptedStore.load(args.file)
    dek = _decrypt_dek_with_any(store, _collect_identities(args))
    plain = store.decrypt_all(dek)
    txt = yaml.safe_dump(plain, sort_keys=True, allow_unicode=True)
    if args.to:
        Path(args.to).write_text(txt, encoding="utf-8")
        print(f"Descifrado volcado en {args.to} (¡no commitear!)")
    else:
        print(txt, end="")


def cmd_edit(args) -> None:
    store = EncryptedStore.load(args.file)
    dek = _decrypt_dek_with_any(store, _collect_identities(args))
    identities = _collect_identities(args)
    plain = store.decrypt_all(dek)
    # Conjunto de keypaths que eran secretos (para re-cifrar al guardar).
    from .store import _flatten  # interno estable
    old_flat = _flatten(store.data)
    secret_paths = {p for p, v in old_flat.items() if crypto.is_encrypted_token(v)}

    with tempfile.NamedTemporaryFile("w", suffix=".yaml", prefix="secmgr-", delete=False, encoding="utf-8") as tf:
        tf.write(
            "# SECMGR edición en claro. Guarda y cierra para re-cifrar.\n"
            "# Para añadir un secreto nuevo: añade CLAVE: valor y usa --encrypt-new,\n"
            "# o escribe SECRET_CLAVE: valor (se cifrará como CLAVE).\n"
            "# Claves que ya eran secretas se re-cifran solas. Borra una clave para eliminarla.\n"
        )
        yaml.safe_dump(plain, tf, sort_keys=True, allow_unicode=True)
        tmp = tf.name
    try:
        editor = args.editor or os.environ.get("EDITOR") or os.environ.get("VISUAL") or "vi"
        rc = subprocess.call([editor, tmp])
        if rc != 0:
            raise SystemExit(f"Editor salió con código {rc}; no se guardó nada")
        edited = yaml.safe_load(Path(tmp).read_text(encoding="utf-8") or "") or {}
        if not isinstance(edited, dict):
            raise SystemExit("El YAML editado debe ser un mapa en la raíz")
        edited, promoted = _promote_secret_markers(edited)
        from .store import _flatten as _fl
        new_flat = _fl(edited)
        # 1) re-cifrar las que ya eran secretas (conservar token si no cambió)
        reciphered = store.encrypt_all_from_plaintext(dek, edited, keep_old_tokens=True)
        # 2) cifrar claves nuevas si se pide (o las marcadas SECRET_)
        if args.encrypt_new or promoted:
            reciphered = _encrypt_new_strings(dek, store.data, reciphered, only=promoted if not args.encrypt_new else None)
        else:
            for path, val in new_flat.items():
                if path not in old_flat and isinstance(val, str):
                    print(f"aviso: {path!r} nueva en claro (usa `set` o --encrypt-new para cifrarla)", file=sys.stderr)
        store.data = reciphered
        # re-envolver por si cambió algo (misma DEK)
        store.rewrap_dek(dek)
        store.save(args.file)
        print(f"Re-cifrado {args.file} ({len(secret_paths)} secretos previos)")
    finally:
        # Limpieza best-effort del temporal en claro.
        try:
            Path(tmp).unlink()
        except OSError:
            pass
    _ = identities  # (reservado para futura selección de identidad de guardado)


def _promote_secret_markers(data: dict) -> tuple[dict, set[str]]:
    """Convierte claves SECRET_X en X. Devuelve (nuevo_dict, {keypaths promovidos})."""
    promoted: set[str] = set()

    def rec(node: dict, prefix: str) -> dict:
        out: dict = {}
        for k, v in node.items():
            if isinstance(v, dict):
                out[k] = rec(v, f"{prefix}.{k}" if prefix else str(k))
            elif isinstance(k, str) and k.startswith("SECRET_") and isinstance(v, str):
                real = k[len("SECRET_"):]
                if not real:
                    raise SystemExit("Clave 'SECRET_' vacía")
                path = f"{prefix}.{real}" if prefix else real
                promoted.add(path)
                # fusionar con el mapa ya promovido de ese nivel
                out[real] = v
            else:
                out[k] = v
        return out

    return rec(data, ""), promoted


def _encrypt_new_strings(dek: bytes, old_data: dict, new_data: dict, only: set[str] | None = None) -> dict:
    """Cifra strings nuevos en claro. Si only=None cifra TODOS los nuevos; si no, solo esos paths."""
    from .store import _flatten, _set_path
    import copy as _copy
    old_flat = _flatten(old_data)
    new_flat = _flatten(dict(new_data))
    out = yaml.safe_load(yaml.safe_dump(new_data)) or {}
    if not isinstance(out, dict):
        out = _copy.deepcopy(new_data)
    for path, val in new_flat.items():
        if not isinstance(val, str) or crypto.is_encrypted_token(val):
            continue
        if path in old_flat:
            continue
        if only is not None and path not in only:
            continue
        _set_path(out, path, crypto.encrypt_value(dek, val, path))
    return out


def cmd_add_recipient(args) -> None:
    store = EncryptedStore.load(args.file)
    dek = _decrypt_dek_with_any(store, _collect_identities(args))
    for spec in args.recipient:
        rid, pub = _parse_recipient(spec)
        store.add_recipient(dek, rid, pub)
        print(f"+ {rid}")
    store.save(args.file)


def cmd_remove_recipient(args) -> None:
    store = EncryptedStore.load(args.file)
    # No hace falta DEK para eliminar, pero la pedimos para verificar acceso.
    _decrypt_dek_with_any(store, _collect_identities(args))
    store.remove_recipient(args.recipient)
    store.save(args.file)
    print(f"- {args.recipient}")
    print("NOTA: rota la DEK (`rotate`) para que el eliminado no lea futuros valores con una copia vieja.")


def cmd_rotate(args) -> None:
    targets = _expand_targets(args)
    for t in targets:
        store = EncryptedStore.load(t)
        dek = _decrypt_dek_with_any(store, _collect_identities(args))
        store.rotate_dek(dek)
        store.save(t)
        print(f"rotada DEK de {t}")


def cmd_reencrypt(args) -> None:
    """Re-envuelve la misma DEK para el juego actual de destinatarios (masivo)."""
    targets = _expand_targets(args)
    for t in targets:
        store = EncryptedStore.load(t)
        dek = _decrypt_dek_with_any(store, _collect_identities(args))
        # Re-cifrar valores con nonces frescos si --force-nonce, si no solo re-envolver.
        if args.force_nonce:
            plain = store.decrypt_all(dek)
            from .store import _flatten, _set_path
            old_flat = _flatten(store.data)
            out = dict(plain)
            out = yaml.safe_load(yaml.safe_dump(plain)) or {}
            for path, val in _flatten(plain).items():
                old_token = old_flat.get(path)
                if isinstance(old_token, str) and crypto.is_encrypted_token(old_token) and isinstance(val, str):
                    _set_path(out, path, crypto.encrypt_value(dek, val, path))
            store.data = out
        store.rewrap_dek(dek)
        store.save(t)
        print(f"re-cifrado {t}")


def _expand_targets(args) -> list[str]:
    if getattr(args, "all", False):
        root = Path(getattr(args, "root", "."))
        found = sorted(str(p) for p in root.rglob(DEFAULT_GLOB))
        if not found:
            raise SystemExit(f"No se encontró ningún {DEFAULT_GLOB} bajo {root}")
        return found
    f = getattr(args, "file", None)
    if f:
        return [f]
    raise SystemExit("Indica FILE o --all")


# --- pre-commit / check -------------------------------------------------------

SECRET_PATTERNS = [
    ("AWS access key", r"AKIA[0-9A-Z]{16}"),
    ("AWS secret key", r"aws_secret_access_key\s*=\s*.+"),
    ("clave privada PEM", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("token GitHub", r"gh[pousr]_[A-Za-z0-9]{20,}"),
    ("password en claro", r"(?i)\bpassword\s*[:=]\s*['\"]?[^'\"\s]{3,}"),
]

ENC_FILE_VALUES_OK = True


def _scan_text_for_secrets(text: str) -> list[str]:
    import re
    hits = []
    for name, pat in SECRET_PATTERNS:
        if re.search(pat, text):
            hits.append(name)
    return hits


def cmd_check(args) -> int:
    """Comprueba (ficheros staged o dados) que no haya secretos en claro. Retorna 1 si falla."""
    if args.files:
        files = args.files
    else:
        # staged
        r = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print("check: no es un repo git o git falló; comprobando árbol actual", file=sys.stderr)
            files = [str(p) for p in Path(".").rglob(DEFAULT_GLOB)]
        else:
            files = [f for f in r.stdout.split("\0") if f]
    failures: list[str] = []
    for f in files:
        p = Path(f)
        if not p.exists():
            continue
        # 1) ficheros *.enc.yaml: todo valor bajo data que sea string no-ENC es sospechoso
        if p.suffix in (".yaml", ".yml") and ".enc." in p.name:
            try:
                raw = yaml.safe_load(p.read_text(encoding="utf-8") or "") or {}
            except Exception as e:
                failures.append(f"{f}: YAML ilegible ({e})")
                continue
            data = raw.get("data", {})
            from .store import _flatten
            for path, val in _flatten(data if isinstance(data, dict) else {}).items():
                if isinstance(val, str) and not crypto.is_encrypted_token(val) and val.strip() != "":
                    # permitir no-secretos explícitos solo si llevan marca? Por defecto fallar
                    # salvo allowlist de claves obviamente públicas.
                    if path.upper() not in {s.upper() for s in (args.allow_clear or [])} and not _looks_public(path, val):
                        failures.append(f"{f}:{path}: valor en claro en fichero cifrado (usa `secmgr set`)")
        # 2) patrones de alta confianza en cualquier staged
        try:
            text = p.read_text(encoding="utf-8", errors="strict")
        except Exception:
            continue  # binario: ignorar
        # ignorar los propios tokens ENC1 y las claves públicas
        for hit in _scan_text_for_secrets(text):
            # si el fichero es *.enc.yaml y el hit es password en claro, ya reportado arriba; igual reportar
            failures.append(f"{f}: posible secreto en claro ({hit})")
    if failures:
        print("SECMGR pre-commit: BLOQUEADO — posibles secretos en claro:", file=sys.stderr)
        for x in failures:
            print(f"  - {x}", file=sys.stderr)
        print("Cifra con `secmgr set/edit` y vuelve a intentar.", file=sys.stderr)
        return 1
    print("SECMGR pre-commit: OK")
    return 0


def _looks_public(path: str, val: str) -> bool:
    lp = path.lower()
    if any(k in lp for k in ("host", "port", "user", "name", "url", "endpoint", "region", "public")):
        return True
    if val.strip() in ("", "null", "None", "true", "false"):
        return True
    try:
        float(val)
        return True  # números (puertos, timeouts) no son secretos
    except ValueError:
        return False


HOOK_BODY = """#!/bin/sh
# SECMGR pre-commit: impide subir secretos en claro.
# Instalado por `secmgr install-hook`. No editar a mano.
exec secmgr check "$@"
"""


def cmd_install_hook(args) -> None:
    # localizar raíz git
    r = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    root = Path(r.stdout.strip()) if r.returncode == 0 else Path(".")
    hook = root / ".git" / "hooks" / "pre-commit"
    if hook.exists() and not args.force:
        # encadenar: añadir llamada si hay hook previo distinto
        cur = hook.read_text(encoding="utf-8", errors="replace")
        if "secmgr check" in cur:
            print(f"Hook ya instalado en {hook}")
            return
        print(f"Hook previo detectado en {hook}; añadiendo llamada a secmgr (usa --force para sobrescribir).")
        with open(hook, "a", encoding="utf-8") as f:
            f.write("\n# SECMGR: bloquea secretos en claro\nsecmgr check || exit 1\n")
        return
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK_BODY, encoding="utf-8")
    try:
        os.chmod(hook, 0o755)
    except OSError:
        pass
    print(f"Hook instalado en {hook}")


# --- main ---------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="secmgr", description="Gestor de secretos con cifrado por valor (X25519 + AES-GCM).")
    ap.add_argument("--key", action="append", default=[], dest="global_key",
                    help="Clave privada (ruta o b64). Repetible. También $SECMGR_KEY. Vale antes o después del subcomando.")
    key_parent = argparse.ArgumentParser(add_help=False)
    key_parent.add_argument("--key", action="append", default=None, help="Clave privada (ruta o b64). Repetible. También $SECMGR_KEY.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("keygen", help="Generar par X25519", parents=[key_parent])
    p.add_argument("--id", required=True); p.add_argument("--out", default="."); p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("init", help="Crear fichero *.enc.yaml vacío", parents=[key_parent])
    p.add_argument("file"); p.add_argument("--recipient", action="append", default=[], help="id=clave.pub (repetible)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("set", help="Cifrar un valor (clave en notación puntos)", parents=[key_parent])
    p.add_argument("file"); p.add_argument("keypath"); p.add_argument("value")
    p.set_defaults(fn=cmd_set)

    p = sub.add_parser("get", help="Descifrar un valor a stdout", parents=[key_parent])
    p.add_argument("file"); p.add_argument("keypath"); p.add_argument("--no-newline", action="store_true")
    p.set_defaults(fn=cmd_get)

    p = sub.add_parser("decrypt", help="Volcar YAML descifrado (¡no commitear!)", parents=[key_parent])
    p.add_argument("file"); p.add_argument("--to", default=None)
    p.set_defaults(fn=cmd_decrypt)

    p = sub.add_parser("edit", help="Editar descifrado con $EDITOR y re-cifrar al guardar", parents=[key_parent])
    p.add_argument("file"); p.add_argument("--editor", default=None); p.add_argument("--encrypt-new", action="store_true",
        help="Cifrar también claves nuevas en claro (por defecto solo avisa)")
    p.set_defaults(fn=cmd_edit)

    p = sub.add_parser("add-recipient", help="Añadir destinatario (re-cifra DEK)", parents=[key_parent])
    p.add_argument("file"); p.add_argument("--recipient", action="append", required=True)
    p.set_defaults(fn=cmd_add_recipient)

    p = sub.add_parser("remove-recipient", help="Quitar destinatario (rota después)", parents=[key_parent])
    p.add_argument("file"); p.add_argument("--recipient", required=True)
    p.set_defaults(fn=cmd_remove_recipient)

    p = sub.add_parser("rotate", help="Rotar DEK y re-cifrar valores (uno o --all)", parents=[key_parent])
    p.add_argument("file", nargs="?"); p.add_argument("--all", action="store_true"); p.add_argument("--root", default=".")
    p.set_defaults(fn=cmd_rotate)

    p = sub.add_parser("reencrypt", help="Re-envolver DEK / re-cifrar masivo", parents=[key_parent])
    p.add_argument("file", nargs="?"); p.add_argument("--all", action="store_true"); p.add_argument("--root", default=".")
    p.add_argument("--force-nonce", action="store_true", help="Nonces frescos para todos los valores")
    p.set_defaults(fn=cmd_reencrypt)

    p = sub.add_parser("check", help="Hook pre-commit: bloquea secretos en claro", parents=[key_parent])
    p.add_argument("files", nargs="*"); p.add_argument("--allow-clear", action="append", default=[])
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("install-hook", help="Instalar hook pre-commit en .git/hooks", parents=[key_parent])
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_install_hook)

    return ap


def main(argv=None) -> None:
    ap = build_parser()
    args = ap.parse_args(argv)
    # fusionar --key global (antes del subcomando) y local (después)
    merged: list[str] = []
    merged.extend(getattr(args, "global_key", None) or [])
    merged.extend(getattr(args, "key", None) or [])
    args.key = merged
    fn = getattr(args, "fn", None)
    if fn in (cmd_check,):
        raise SystemExit(fn(args))
    fn(args)


if __name__ == "__main__":
    main()
