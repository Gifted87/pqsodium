# `pqsodium` — The "Libsodium" of Post-Quantum Cryptography

An opinionated, **zero-footgun** Post-Quantum Cryptography (PQC) SDK.  
Developers shouldn't have to choose between `ML-KEM-512`, `768`, or `1024`, design hybrid KEM combiners, manage nonces, or worry about breaking wire formats when algorithms evolve.

`pqsodium` wraps a single memory-safe **Rust core** with native bindings for **Python**, **Node.js / TypeScript**, **Elixir**, and **C / C++**, exposing just **four core operations**:

- `encrypt()`
- `decrypt()`
- `sign()`
- `verify()`

Under the hood, it hardcodes battle-tested **hybrid** post-quantum + classical defaults and stamps every payload with a **versioned, authenticated envelope header** for automatic crypto-agility and transparent key rotation.

---

## Table of Contents

- [Why `pqsodium`?](#why-pqsodium)
- [Installation (GitHub Releases)](#installation-github-releases)
- [Architecture](#architecture)
- [Cryptographic Specification (Suite v1)](#cryptographic-specification-suite-v1)
- [Versioned Envelope & Crypto-Agility](#versioned-envelope--crypto-agility)
- [Quick Start by Language](#quick-start-by-language)
  - [Rust](#rust)
  - [Python](#python)
  - [Node.js / TypeScript](#nodejs--typescript)
  - [Elixir](#elixir)
  - [C / C++ (FFI)](#c--c-ffi)
- [Key Rotation with `KeyRing`](#key-rotation-with-keyring)
- [Building & Testing from Source](#building--testing-from-source)
- [Publishing to Package Registries](#publishing-to-package-registries)
- [Repository Layout](#repository-layout)
- [Security & Threat Model](#security--threat-model)

---

## Why `pqsodium`?

| Problem in Raw PQC Libraries | How `pqsodium` Solves It |
| --- | --- |
| Too many parameter sets (`512`, `768`, `1024`, `44`, `65`, `87`) | Hardcodes safe NIST-recommended defaults (**ML-KEM-768**, **ML-DSA-65**). |
| Risk of new PQ schemes having classical weaknesses | Always **hybrid**: pairs PQ primitives with **X25519** and **Ed25519**. |
| Nonce reuse & KDF mistakes | Fresh CSPRNG 96-bit nonces + domain-separated **HKDF-SHA256** combiner. |
| Header tampering / version-downgrade attacks | Full 15-byte envelope header is authenticated as **AES-256-GCM AAD**. |
| Painful algorithm migrations & key rotation | Versioned `PQSD` header + `Key ID` routing + `KeyRing` multi-key decryption. |
| Divergent crypto implementations per language | **One Rust core** compiled to native extensions (`PyO3`, `napi-rs`, `Rustler`, `C-ABI`). |

---

## Installation (GitHub Releases)

You can install directly from the [`v0.1.0` GitHub Release](https://github.com/Gifted87/pqsodium/releases/tag/v0.1.0):

### Python (`pip`)
- **Windows (Python 3.14, prebuilt wheel)**:
  ```bash
  pip install https://github.com/Gifted87/pqsodium/releases/download/v0.1.0/pqsodium-0.1.0-cp314-cp314-win_amd64.whl
  ```
- **Other OS / Python versions (source build, requires Rust)**:
  ```bash
  pip install https://github.com/Gifted87/pqsodium/releases/download/v0.1.0/pqsodium-0.1.0.tar.gz
  ```

### Node.js / TypeScript (`npm`)
```bash
npm install https://github.com/Gifted87/pqsodium/releases/download/v0.1.0/pqsodium-sdk-0.1.0.tgz
```

### C / C++ (FFI)
Download [`pqsodium-ffi-windows-x86_64.zip`](https://github.com/Gifted87/pqsodium/releases/download/v0.1.0/pqsodium-ffi-windows-x86_64.zip), extract `pqsodium_ffi.dll` and `pqsodium.h`, and link against `pqsodium_ffi.dll`.

### Elixir
Download [`pqsodium-elixir-0.1.0.zip`](https://github.com/Gifted87/pqsodium/releases/download/v0.1.0/pqsodium-elixir-0.1.0.zip) or add the `bindings/elixir` path/git dependency to `mix.exs`.

### Rust
Add `pqsodium-core` via Git in `Cargo.toml`:
```toml
[dependencies]
pqsodium-core = { git = "https://github.com/Gifted87/pqsodium.git", tag = "v0.1.0" }
```

---

## Architecture

```text
+-------------------------------------------------------------------+
|                   Language Bindings (Identical UX)                |
|  Python (PyO3)  |  Node/TS (napi-rs)  |  Elixir (Rustler) | C-ABI |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                     pqsodium-core (Pure Rust)                     |
|  - encrypt() / decrypt() / decrypt_with_keyring()                 |
|  - sign() / verify()                                              |
|  - Versioned Envelope Codec ("PQSD" + Version + Suite + Key ID)   |
|  - ZeroizeOnDrop secret keys & opaque CryptoError                 |
+-------------------------------------------------------------------+
```

Because every language binding wraps `pqsodium-core`, a payload encrypted or signed in **Python** can be decrypted or verified in **Node.js**, **Elixir**, **Rust**, or **C** with zero configuration.

---

## Cryptographic Specification (Suite v1: `0x01`)

### Hybrid Authenticated Encryption (`encrypt` / `decrypt`)
1. **Ephemeral Classical Key Exchange**: **X25519** (`x25519-dalek`) generates a fresh ephemeral keypair per message and computes `ss_x25519`.
2. **Post-Quantum Key Encapsulation**: **ML-KEM-768** (FIPS 203, `ml-kem`) encapsulates against the recipient's ML-KEM-768 public key, producing `ct_mlkem` and `ss_mlkem`.
3. **Hybrid Key Combiner**: **HKDF-SHA256** derives a 256-bit Data Encryption Key (DEK):
   - `IKM = ss_x25519 || ss_mlkem`
   - `Info = "pqsodium-v1-hybrid-kem-aes256gcm" || x25519_ephemeral_pk || x25519_recipient_pk`
4. **Bulk AEAD**: **AES-256-GCM** (`aes-gcm`) with a fresh 96-bit OS CSPRNG nonce.
   - **AAD Binding**: `full_aad = envelope_header_15B || user_associated_data` — any modification to the envelope version, suite ID, flags, or key ID fails authentication.

### Hybrid Digital Signatures (`sign` / `verify`)
- **Algorithms**: **Ed25519** (`ed25519-dalek`) + **ML-DSA-65** (FIPS 204, `ml-dsa`).
- **Transcript**: `"pqsodium-v1-hybrid-sig:" || envelope_header_15B || message`.
- **Dual Verification**: `verify()` checks **both** the Ed25519 signature and the ML-DSA-65 signature. If either fails, verification returns `false` / `AuthenticationFailed`.

### Key Sizes (Suite v1)

| Key Type | Classical | Post-Quantum | Total Size |
| --- | --- | --- | --- |
| Encryption Public Key | X25519 (`32 B`) | ML-KEM-768 (`1,184 B`) | **1,216 bytes** |
| Encryption Secret Key | X25519 (`32 B`) | ML-KEM-768 (`2,400 B`) | **2,432 bytes** |
| Signing Public Key | Ed25519 (`32 B`) | ML-DSA-65 (`1,952 B`) | **1,984 bytes** |
| Signing Secret Key | Ed25519 (`32 B`) | ML-DSA-65 (`4,032 B`) | **4,064 bytes** |

---

## Versioned Envelope & Crypto-Agility

Every ciphertext and signature begins with a **15-byte self-describing header**:

```text
 0       4         5          6       7               15
 +-------+---------+----------+-------+----------------+------------------------+
 | Magic | Version | Suite ID | Flags |     Key ID     |  Suite Payload         |
 |  4 B  |   1 B   |   1 B    |  1 B  |      8 B       |  Variable              |
 | "PQSD"|  0x01   |   0x01   | 0x01/2| SHA256(pk)[..8]|  KEM/AEAD or Dual Sig  |
 +-------+---------+----------+-------+----------------+------------------------+
```

- **Encrypted Payload Layout**: `ephemeral_x25519_pk (32 B)` + `mlkem768_ct (1088 B)` + `nonce (12 B)` + `aes_gcm_ciphertext_and_tag (N + 16 B)`.
- **Signed Payload Layout**: `ed25519_sig (64 B)` + `mldsa65_sig (3309 B)`.
- **Crypto-Agility**: When a future `Suite v2` (`0x02`) is introduced, `decrypt()` and `verify()` inspect `Version` and `Suite ID` from the header and dispatch to the matching decoder automatically—enabling seamless backward compatibility without application code changes.

---

## Quick Start by Language

### Rust

Add `pqsodium-core` to `Cargo.toml`:
```rust
use pqsodium_core::{
    decrypt, encrypt, generate_encryption_keypair, generate_signing_keypair, sign, verify,
};

fn main() -> pqsodium_core::Result<()> {
    // Encryption
    let enc_kp = generate_encryption_keypair();
    let ct = encrypt(b"quantum-safe secret", &enc_kp.public, b"context-aad")?;
    let pt = decrypt(&ct, &enc_kp.secret, b"context-aad")?;
    assert_eq!(pt, b"quantum-safe secret");

    // Signatures
    let sig_kp = generate_signing_keypair();
    let sig = sign(b"authenticate me", &sig_kp.secret)?;
    verify(b"authenticate me", &sig, &sig_kp.public)?;
    Ok(())
}
```

### Python

```python
import pqsodium

# Encryption
pk, sk = pqsodium.generate_encryption_keypair()
ciphertext = pqsodium.encrypt(b"quantum-safe secret", pk, b"context-aad")
plaintext = pqsodium.decrypt(ciphertext, sk, b"context-aad")

# Signatures
sig_pk, sig_sk = pqsodium.generate_signing_keypair()
signature = pqsodium.sign(b"authenticate me", sig_sk)
assert pqsodium.verify(b"authenticate me", signature, sig_pk) is True
```

### Node.js / TypeScript

```typescript
import {
  generateEncryptionKeypair,
  generateSigningKeypair,
  encrypt,
  decrypt,
  sign,
  verify,
} from '@pqsodium/sdk';

// Encryption
const { publicKey, secretKey } = generateEncryptionKeypair();
const ct = encrypt(Buffer.from('quantum-safe secret'), publicKey, Buffer.from('context-aad'));
const pt = decrypt(ct, secretKey, Buffer.from('context-aad'));

// Signatures
const sigKeys = generateSigningKeypair();
const sig = sign(Buffer.from('authenticate me'), sigKeys.secretKey);
const isValid = verify(Buffer.from('authenticate me'), sig, sigKeys.publicKey);
```

### Elixir

```elixir
# Encryption
{pk, sk} = PQSodium.generate_encryption_keypair()
{:ok, ct} = PQSodium.encrypt("quantum-safe secret", pk, "context-aad")
{:ok, "quantum-safe secret"} = PQSodium.decrypt(ct, sk, "context-aad")

# Signatures
{sig_pk, sig_sk} = PQSodium.generate_signing_keypair()
{:ok, sig} = PQSodium.sign("authenticate me", sig_sk)
true = PQSodium.verify("authenticate me", sig, sig_pk)
```

### C / C++ (FFI)

Include [`crates/pqsodium-ffi/include/pqsodium.h`](crates/pqsodium-ffi/include/pqsodium.h) and link against `pqsodium_ffi`:

```c
#include "pqsodium.h"

PqBuffer pk = {0}, sk = {0}, ct = {0}, pt = {0};
pqsodium_keygen_encryption(&pk, &sk);

const uint8_t msg[] = "quantum-safe secret";
pqsodium_encrypt(msg, sizeof(msg) - 1, pk.data, pk.len, NULL, 0, &ct);
pqsodium_decrypt(ct.data, ct.len, sk.data, sk.len, NULL, 0, &pt);

pqsodium_buffer_free(pt);
pqsodium_buffer_free(ct);
pqsodium_buffer_free(sk);
pqsodium_buffer_free(pk);
```

---

## Key Rotation with `KeyRing`

When rotating encryption keys, apps can pass a `KeyRing` containing both the current secret key and retired secret keys. `pqsodium` reads the 8-byte `Key ID` from the envelope header to select the matching key automatically:

```python
ring = pqsodium.KeyRing()
ring.add_key(old_sk, old_pk)
ring.add_key(new_sk, new_pk)

# Transparently decrypts payloads encrypted with either old_pk or new_pk
plaintext = pqsodium.decrypt(legacy_or_new_ciphertext, ring)
```

---

## Building & Testing from Source

### 1. Rust Core & C-ABI FFI
```bash
cargo test --workspace
cargo build --release -p pqsodium-ffi
```

### 2. Python (`maturin` + `pytest`)
```bash
cd bindings/python
python -m venv .venv
# Activate venv, then:
pip install maturin pytest
maturin develop --release
pytest -v
```

### 3. Cross-Language Interop (Python <-> C-ABI DLL)
```bash
pytest -v tests/interop/test_ffi_and_python_interop.py
```

### 4. Node.js / TypeScript (`napi-rs`)
```bash
cd bindings/node
npm install
npm run build
npm test
```

### 5. Elixir (`Rustler`)
```bash
cd bindings/elixir
mix deps.get
mix test
```

---

## Publishing to Package Registries

A multi-platform GitHub Actions workflow template is included in [`docs/release-workflow.yml`](docs/release-workflow.yml) (copy to `.github/workflows/release.yml` to trigger on `v*` git tags). Manual publishing commands per ecosystem:

- **Rust (`crates.io`)**: `cargo publish -p pqsodium-core && cargo publish -p pqsodium-ffi`
- **Python (`PyPI`)**: `cd bindings/python && maturin publish`
- **Node.js (`npm`)**: `cd bindings/node && npx napi prepublish -t npm && npm publish --access public`
- **Elixir (`hex.pm`)**: `cd bindings/elixir && mix hex.publish`

---

## Repository Layout

```text
pqsodium/
├── Cargo.toml                  # Rust workspace root
├── README.md                   # Documentation
├── .github/workflows/          # Multi-platform release CI
├── crates/
│   ├── pqsodium-core/          # Core Rust crypto, envelopes, keyrings, tests
│   └── pqsodium-ffi/           # C-ABI shared library + pqsodium.h
├── bindings/
│   ├── python/                 # PyO3 + maturin package + .pyi stubs + pytest
│   ├── node/                   # napi-rs native addon + TypeScript types + tests
│   └── elixir/                 # Rustler NIF + Elixir module + ExUnit tests
└── tests/
    └── interop/                # Cross-language interop tests
```

---

## Security & Threat Model

- **Zeroization**: Secret keys (`EncryptionSecretKey`, `SigningSecretKey`) and intermediate shared secrets/DEKs implement `Zeroize` + `ZeroizeOnDrop`.
- **Opaque Errors**: `decrypt()` and `verify()` return a single `AuthenticationFailed` error on cryptographic failure to prevent oracle leaks.
- **No Algorithm Negotiation**: Callers cannot downgrade to classical-only or weaker parameter sets.
- **Disclaimer**: While built on audited RustCrypto primitives (`x25519-dalek`, `ed25519-dalek`, `aes-gcm`, `ml-kem`, `ml-dsa`), this SDK has not undergone a formal third-party security audit.
