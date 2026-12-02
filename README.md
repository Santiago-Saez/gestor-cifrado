# secmgr — gestor de secretos por valor

Cifra **valores**, no ficheros enteros: los diffs siguen siendo legibles,
varios destinatarios (personas/entornos) descifran con su propia clave X25519.

- Estándar: X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) + AES-256-GCM
  (SP 800-38D). Detalle en [`docs/SCHEME.md`](docs/SCHEME.md).
- Ficheros `*.enc.yaml` autocontenidos (DEK envuelta por destinatario + `ENC1.*`).
- `edit` descifra a temporal, abre `$EDITOR` y re-cifra al guardar.
- Rotación de DEK y re-cifrado masivo; hook pre-commit anti-plaintext.

## Instalación

```bash
pip install -e .        # expone `secmgr`
# o sin instalar:
PYTHONPATH=src python3 -m secmgr.cli --help
```

## Flujo mínimo

```bash
# 1. Identidades (una por persona/entorno; el .priv NO se commitea)
secmgr keygen --id alice --out keys/
secmgr keygen --id prod  --out keys/

# 2. Crear almacén con destinatarios iniciales
secmgr init secrets.enc.yaml --recipient alice=keys/alice.pub --recipient prod=keys/prod.pub

# 3. Cifrar valores (notación de puntos para anidados)
secmgr set secrets.enc.yaml DB_HOST localhost --key keys/alice.priv
secmgr set secrets.enc.yaml DB_PASSWORD 's3cr3t!' --key keys/alice.priv
secmgr set secrets.enc.yaml api.token 'tok-123' --key keys/alice.priv

# 4. Leer (cualquiera con su priv abre)
secmgr get secrets.enc.yaml DB_PASSWORD --key keys/prod.priv
secmgr decrypt secrets.enc.yaml --key keys/alice.priv   # vuelca YAML (¡no commitear!)

# 5. Editar con tu $EDITOR y re-cifrar al cerrar
secmgr edit secrets.enc.yaml --key keys/alice.priv
# dentro del editor: añade SECRET_NUEVA: valor  -> se cifrará como NUEVA
# o usa --encrypt-new para cifrar toda clave nueva en claro.

# 6. Alta/baja + rotación
secmgr add-recipient    secrets.enc.yaml --recipient bob=keys/bob.pub --key keys/alice.priv
secmgr remove-recipient secrets.enc.yaml --recipient bob --key keys/alice.priv
secmgr rotate secrets.enc.yaml --key keys/alice.priv          # DEK nueva
secmgr reencrypt --all --root . --key keys/alice.priv        # masivo
secmgr rotate --all --root . --key keys/alice.priv

# 7. Hook pre-commit (bloquea secretos en claro en `git commit`)
secmgr install-hook
```

El `SECMGR_KEY` (ruta o b64, separadas por `:`) evita repetir `--key`.
Por defecto también se leen `~/.config/secmgr/*.priv`.

## Ejemplo de fichero cifrado

```yaml
data:
  DB_HOST: localhost
  DB_PASSWORD: ENC1.cXZ7aA8J9k0L1m2n3.R2Vu...tag...
recipients:
- enc_dek: {ct: ..., ephem_pub: ..., nonce: ...}
  id: alice
  public_key: ...
secmgr: 1
```

`git diff` muestra qué clave cambió sin revelar valores.

## Hook pre-commit

`secmgr check` (invocado por el hook) falla si:

1. Algún `*.enc.yaml` staged trae valores en claro bajo `data:` (salvo
   pinta de público: host/port/números), o
2. Cualquier staged coincide con patrones de alta confianza
   (AWS `AKIA…`, `-----BEGIN PRIVATE KEY-----`, tokens `ghp_…`, `password = …`).

## Tests

```bash
pip install pytest
python3 -m pytest tests/ -q
```

## No hacer

- No commitear `*.priv`, temporales de `edit` ni salidas de `decrypt`.
- Tras una baja, rotar (`rotate`): el eliminado puede conservar copias viejas.
- Ver límites en `docs/SCHEME.md` (metadatos y longitudes visibles).
