"""Tests del gestor de secretos (roundtrip, multi-destinatario, rotación, hook, edit)."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secmgr import crypto
from secmgr.store import EncryptedStore


def _keypair():
    priv, pub = crypto.generate_x25519_keypair()
    return priv, pub


def test_value_roundtrip_y_aad_liga_keypath():
    dek = os.urandom(32)
    tok = crypto.encrypt_value(dek, "hola", "db.pass")
    assert crypto.decrypt_value(dek, tok, "db.pass") == "hola"
    with pytest.raises(ValueError):
        crypto.decrypt_value(dek, tok, "db.otro")  # AAD impide cut-paste


def test_dek_wrap_multi_recipient(tmp_path):
    alice_priv, alice_pub = _keypair()
    bob_priv, bob_pub = _keypair()
    store = EncryptedStore.create({"alice": alice_pub, "bob": bob_pub})
    # cada identidad abre la MISMA dek
    dek_a = store.decrypt_dek(alice_priv)
    dek_b = store.decrypt_dek(bob_priv)
    assert dek_a == dek_b
    # un tercero no abre
    eve_priv, _ = _keypair()
    with pytest.raises(ValueError):
        store.decrypt_dek(eve_priv)


def test_store_set_get_y_diffs_legibles(tmp_path):
    a_priv, a_pub = _keypair()
    b_priv, b_pub = _keypair()
    f = tmp_path / "s.enc.yaml"
    store = EncryptedStore.create({"alice": a_pub, "bob": b_pub})
    dek = store.decrypt_dek(a_priv)
    store.set_secret(dek, "DB_HOST", "localhost")  # noqa: queda cifrado; ejemplo didáctico
    store.set_secret(dek, "DB_PASSWORD", "s3cr3t")
    store.save(f)
    raw = yaml.safe_load(f.read_text())
    assert raw["data"]["DB_PASSWORD"].startswith("ENC1.")
    assert "DB_PASSWORD" in f.read_text()  # la clave sigue legible en el diff
    # bob lee con la suya
    store2 = EncryptedStore.load(f)
    assert store2.get_secret(store2.decrypt_dek(b_priv), "DB_PASSWORD") == "s3cr3t"


def test_edit_conserva_token_si_no_cambia(tmp_path):
    a_priv, a_pub = _keypair()
    f = tmp_path / "s.enc.yaml"
    store = EncryptedStore.create({"alice": a_pub})
    dek = store.decrypt_dek(a_priv)
    store.set_secret(dek, "K", "v1")
    tok_antes = store.data["K"]
    store.save(f)
    # simular edit sin cambios: encrypt_all_from_plaintext conserva token
    store2 = EncryptedStore.load(f)
    dek2 = store2.decrypt_dek(a_priv)
    plain = store2.decrypt_all(dek2)
    recifrado = store2.encrypt_all_from_plaintext(dek2, plain, keep_old_tokens=True)
    assert recifrado["K"] == tok_antes
    # y si cambia, el token cambia pero descifra al nuevo valor
    plain["K"] = "v2"
    recifrado2 = store2.encrypt_all_from_plaintext(dek2, plain, keep_old_tokens=True)
    assert recifrado2["K"] != tok_antes
    store2.data = recifrado2
    assert store2.get_secret(dek2, "K") == "v2"


def test_remove_mas_rotate_deja_fuera_al_eliminado(tmp_path):
    a_priv, a_pub = _keypair()
    b_priv, b_pub = _keypair()
    f = tmp_path / "s.enc.yaml"
    store = EncryptedStore.create({"alice": a_pub, "bob": b_pub})
    dek = store.decrypt_dek(a_priv)
    store.set_secret(dek, "K", "secreto")
    store.remove_recipient("bob")
    new_dek = store.rotate_dek(dek)
    assert new_dek != dek
    with pytest.raises(ValueError):
        store.decrypt_dek(b_priv)  # bob ya no abre
    assert store.get_secret(store.decrypt_dek(a_priv), "K") == "secreto"


def test_reencrypt_masivo_y_cli(tmp_path):
    from secmgr.cli import main as cli
    import secmgr.cli as cli_mod
    a_priv, a_pub = _keypair()
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "alice.priv").write_text(crypto.b64u_encode(a_priv) + "\n")
    (keys / "alice.pub").write_text(crypto.b64u_encode(a_pub) + "\n")
    for name in ("a.enc.yaml", "sub/b.enc.yaml"):
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        cli(["init", str(p), "--recipient", f"alice={keys/'alice.pub'}"])
        cli(["set", str(p), "K", "v", "--key", str(keys / "alice.priv")])
    cli(["reencrypt", "--all", "--root", str(tmp_path), "--key", str(keys / "alice.priv")])
    cli(["rotate", "--all", "--root", str(tmp_path), "--key", str(keys / "alice.priv")])
    for name in ("a.enc.yaml", "sub/b.enc.yaml"):
        s = EncryptedStore.load(tmp_path / name)
        assert s.get_secret(s.decrypt_dek(a_priv), "K") == "v"


def test_check_bloquea_plaintext(tmp_path, monkeypatch):
    from secmgr.cli import cmd_check
    import argparse
    a_priv, a_pub = _keypair()
    f = tmp_path / "s.enc.yaml"
    store = EncryptedStore.create({"alice": a_pub})
    dek = store.decrypt_dek(a_priv)
    store.set_secret(dek, "K", "x")
    store.data["OTRA"] = "supuesto-password-en-claro"  # simula fuga
    store.save(f)
    args = argparse.Namespace(files=[str(f)], allow_clear=[])
    assert cmd_check(args) == 1
    # fichero limpio pasa
    del store.data["OTRA"]
    store.save(f)
    assert cmd_check(argparse.Namespace(files=[str(f)], allow_clear=[])) == 0
    # patrón AWS en cualquier fichero también bloquea
    evil = tmp_path / "nota.txt"
    evil.write_text("mi clave AKIAIOSFODNN7EXAMPLE\n")
    assert cmd_check(argparse.Namespace(files=[str(evil)], allow_clear=[])) == 1


def test_cli_edit_flujo_con_editor_falso(tmp_path):
    from secmgr.cli import main as cli
    a_priv, a_pub = _keypair()
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "alice.priv").write_text(crypto.b64u_encode(a_priv) + "\n")
    (keys / "alice.pub").write_text(crypto.b64u_encode(a_pub) + "\n")
    f = tmp_path / "s.enc.yaml"
    cli(["init", str(f), "--recipient", f"alice={keys/'alice.pub'}"])
    cli(["set", str(f), "K", "v1", "--key", str(keys / "alice.priv")])
    # editor falso: añade SECRET_NUEVA y cambia K
    fake_editor = tmp_path / "ed.sh"
    fake_editor.write_text(
        "#!/bin/sh\n"
        "python3 - \"$1\" <<'PY'\n"
        "import sys, yaml\n"
        "p=sys.argv[1]\n"
        "d=yaml.safe_load(open(p).read()) or {}\n"
        "# quitar comentarios es automático (yaml); modificar:\n"
        "d={'K':'v2','SECRET_NUEVA':'nuevo-secreto','CLARA':'hola'}\n"
        "open(p,'w').write(yaml.safe_dump(d, sort_keys=True))\n"
        "PY\n"
    )
    fake_editor.chmod(0o755)
    cli(["edit", str(f), "--editor", str(fake_editor), "--encrypt-new", "--key", str(keys / "alice.priv")])
    s = EncryptedStore.load(f)
    dek = s.decrypt_dek(a_priv)
    assert s.get_secret(dek, "K") == "v2"
    assert s.get_secret(dek, "NUEVA") == "nuevo-secreto"
    assert s.get_secret(dek, "CLARA") == "hola"  # --encrypt-new la cifró
