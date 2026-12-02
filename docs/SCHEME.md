# Esquema criptográfico de secmgr

> Principio: **nada inventado**. Solo composición estándar de primitivas
> (KEM híbrido ECIES + cifrado autenticado). Equivalente en espíritu a
> [age](https://age-encryption.org/) y [SOPS](https://github.com/getsops/sops).

## 1. Primitivas (con referencias)

| Uso | Primitiva | Referencia |
|---|---|---|
| Acuerdo de clave | X25519 (ECDH sobre Curve25519) | RFC 7748 §4.1 |
| Derivación de clave | HKDF-SHA256, L=32, salt cero, info con contexto | RFC 5869 |
| Cifrado autenticado | AES-256-GCM, nonce 12 B, tag 16 B | NIST SP 800-38D |
| Aleatoriedad | CSPRNG del SO (`secrets.token_bytes`) | — |

Prohibido: CBC sin MAC, ECB, RSA-PKCS#1 v1.5, curvas propias, KDF caseros,
reutilización de nonce, cifrado determinista.

## 2. Identidades

- Privada: 32 B aleatorios (X25519). Se guarda en base64 (1 línea) con modo
  `0600`. **Nunca** se commitea.
- Pública: 32 B derivados (`X25519(priv).pub`). Se comparte y se commitea en
  el propio `*.enc.yaml`.

## 3. Envoltura de la DEK (por fichero, por destinatario)

Cada fichero tiene una DEK aleatoria `D` de 32 B. Para cada destinatario `R`
con pública `pkR`:

```
eph_priv, eph_pub ← X25519.Generate()
shared ← X25519(eph_priv, pkR)
wrap_key ← HKDF-SHA256(salt="", info="secmgr-v1-dek-wrap" || eph_pub || pkR, L=32).Derive(shared)
nonceW ← rand(12)
ctW ← AES-GCM-Enc(wrap_key, nonceW, D, AAD="")   # tag incluido
envelope_R = {ephem_pub: b64(eph_pub), nonce: b64(nonceW), ct: b64(ctW)}
```

Descifrado: `shared ← X25519(privR, ephem_pub)`, se deriva igual y
`AES-GCM-Dec`. Un tag inválido → error (no se distingue corrupción de clave
equivocada, a propósito).

Propiedades: seguridad IND-CCA2 del híbrido si X25519/HKDF/AES-GCM lo son;
comprometer una DEK solo afecta a un fichero; cada `wrap` usa efímero fresco
(forward secrecy del envío: filtrar `eph_priv` no sirve, no se guarda).

## 4. Cifrado por valor

Cada hoja secreta `P` en `keypath` (p. ej. `db.password`):

```
nonceV ← rand(12)
AAD ← "secmgr-v1:" || keypath (utf-8)
ctV ← AES-GCM-Enc(D, nonceV, UTF8(P), AAD)
token ← "ENC1." || b64url(nonceV) || "." || b64url(ctV)
```

- Nonce aleatorio por valor → el mismo plaintext produce tokens distintos
  (IND-CPA); el diff muestra **qué clave** cambió pero no el contenido ni si
  dos valores son iguales.
- El AAD liga el ciphertext a su `keypath`: copiar `ENC1...` de `a` a `b`
  falla al descifrar (anti cut-and-paste).
- Solo las hojas secretas se cifran; claves, estructura y no-secretos quedan
  en claro → `git diff` legible.

## 5. Formato del fichero

```yaml
secmgr: 1
recipients:
  - id: alice
    public_key: "<b64 32B>"
    enc_dek: {ephem_pub, nonce, ct}
data:
  DB_HOST: localhost        # en claro
  DB_PASSWORD: "ENC1...."   # cifrado
```

## 6. Rotación y re-cifrado

- `add-recipient`: desenvuelve `D` y la envuelve para el nuevo (sin tocar valores).
- `remove-recipient`: borra el envelope. **No** es retroactivo: quien guardó
  una copia vieja aún la lee → por eso se recomienda `rotate` después.
- `rotate`: `D' ← rand(32)`; descifra todo con `D`, cifra con `D'`, re-envuelve
  para los destinatarios vigentes. Invalida copias viejas hacia adelante.
- `reencrypt --all`: recorre `**/*.enc.yaml` y re-envuelve (y con
  `--force-nonce` refresca nonces). Sirve tras altas/bajas masivas.

## 7. Modelo de amenazas / límites honestos

- Protege confidencialidad en reposo y en git (GitHub, backups, clones).
- **NO** protege metadatos: nombres de claves, nº de secretos, quién es
  destinatario, cuándo cambia un valor (por el diff) quedan visibles.
- No hay ocultación de longitud (GCM no la oculta; un observador estima
  longitudes). Aceptado para priorizar diffs legibles.
- La seguridad cae a la custodia de las `.priv` y a $EDITOR/swap del `edit`
  (se usa temporal con borrado best-effort; en discos con journaling pueden
  quedar restos: usar cifrado de disco).
- Sin gestión de compromiso de `D` vieja: rotar tras bajas.
- El hook pre-commit es defensa en profundidad (regex + regla
  "nada en claro bajo `data:`"), no prueba de ausencia de fugas.
