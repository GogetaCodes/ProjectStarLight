# AEGIS Firewall — FIPS Cryptographic Scope

**Phase:** SBIR Phase II (Kiroba Systems)
**Applies to:** `backend/utils/fips_crypto.py`, `backend/utils/audit_chain.py`,
TLS material, Docker secrets envelope, and all at-rest hashing.

---

## Honest posture statement

AEGIS Phase I does **not** claim FIPS 140-2/140-3 *validated module* status.
Phase I uses **FIPS-approved algorithms** — AES-256-GCM, SHA-256, HMAC-SHA256,
and Ed25519 — sourced exclusively from the Python `cryptography` package. The
OpenSSL provider embedded in the distributed `cryptography` wheels is not
itself a FIPS 140-validated module.

Phase II (deployment target) swaps the `cryptography` wheel for one built
against validated OpenSSL 3 on the RHEL UBI base image. The FIPS 140-3
certificate number will be recorded in the Phase II technical volume. When
`FIPS_MODE=1` is set, the backend fails closed at startup if the validated
provider is not loaded.

## Algorithm map

| Purpose                         | Algorithm / Library             | Phase I (approved) | Phase II (validated) |
|---------------------------------|--------------------------------|:------------------:|:--------------------:|
| Symmetric encryption (secrets)  | AES-256-GCM (cryptography)     | ✅                 | ✅                   |
| Data-in-transit                 | TLS 1.3 (nginx OpenSSL)        | ✅                 | ✅                   |
| Password/key hashing at rest    | SHA-256 (hashlib / cryptography)| ✅                 | ✅                   |
| API key comparison              | HMAC-SHA256 (`hmac` stdlib)    | ✅                 | ✅                   |
| Audit hash chain                | SHA-256                        | ✅                 | ✅                   |
| Audit Merkle root signing       | Ed25519 (cryptography)         | ✅                 | ✅                   |
| LLM weight manifest signing     | Ed25519 (cryptography)         | ✅                 | ✅                   |
| KDF (future: key derivation)    | PBKDF2-SHA256 ≥600k iterations | ✅                 | ✅                   |

## Key custody

* `audit_signing_key` — Ed25519 PEM private key, Docker secret. Rotated
  quarterly. Public component published in `audit.merkle.*.json` manifests
  for offline verification.
* `llm_manifest_signing_key` — separate Ed25519 key, different trust
  domain, never shared with the audit signer.
* `api_key` (legacy) and `API_KEYS` (per-principal SHA-256 digests) — never
  stored in plaintext; principal identity resolved in constant time via
  `hmac.compare_digest`.

## What Phase I explicitly does **not** claim

* No FIPS 140-2/140-3 validated module status.
* No CMVP certificate at the Phase I milestone.
* No endorsement of specific cryptographic agility beyond documented
  algorithm set.

Phase II deliverables include the CMVP certificate number, validated
module name/version, and the signed integrity manifest for the distributed
RHEL UBI backend image.
