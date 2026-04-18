# AEGIS AI Firewall — Secure Coding Standards

**Stack:** Python 3.11 (Backend), TypeScript/React 18 (Frontend)  
**Version:** 1.0  

---

## 1. Input Validation

### Python (Backend)
- All API inputs MUST use Pydantic models with strict type validation
- IP addresses: use `ipaddress.ip_address()` / Pydantic `IPvAnyAddress`
- Port numbers: validate range 0-65535
- String inputs: enforce maximum length, reject null bytes
- File paths: canonicalize with `os.path.realpath()`, validate against allowed base directories, reject `..` sequences
- CIDR notation: validate with `ipaddress.ip_network(strict=False)`

### TypeScript (Frontend)
- All form inputs validated client-side (UX) AND server-side (security)
- Use Zod or Yup schemas for form validation
- Sanitize any HTML content before rendering (no `dangerouslySetInnerHTML` without sanitization)
- Validate URL parameters before use

## 2. Output Encoding

- API responses: JSON-only, Content-Type: application/json
- Never interpolate user input into log messages without sanitization
- HTML output: React's JSX auto-escapes by default — never bypass without sanitization
- Error responses: generic messages only, no stack traces, no internal paths

## 3. Authentication & Authorization

- All management endpoints MUST require `X-API-Key` header
- API keys: minimum 32 characters, stored as SHA-256 hashes
- Key comparison: constant-time only (`hmac.compare_digest`)
- Failed auth attempts: log with hashed key ID, rate-limit per IP
- Health check (`/health`) is the ONLY unauthenticated endpoint

## 4. Cryptography

### Approved Algorithms (FIPS 140-2 Compatible)
| Purpose | Algorithm | Minimum |
|---------|-----------|---------|
| Hashing | SHA-256, SHA-384, SHA-512 | SHA-256 |
| HMAC | HMAC-SHA256 | HMAC-SHA256 |
| Symmetric encryption | AES-256-GCM | AES-256 |
| Asymmetric | RSA-3072+, ECDSA P-256+ | RSA-3072 |
| Key derivation | PBKDF2-SHA256 (600k+ iterations), Argon2id | PBKDF2-SHA256 |
| Random generation | `secrets` module (Python), `crypto.randomBytes` (Node) | OS CSPRNG |

### Prohibited
- MD5, SHA-1 (any purpose)
- DES, 3DES, RC4, Blowfish
- RSA < 2048 bits
- ECB mode
- `random` module for security-sensitive operations
- Hardcoded keys or passwords

## 5. Error Handling

- No bare `except:` — always catch specific exception types
- No swallowed exceptions — all caught exceptions MUST be logged
- Security-sensitive operations: log at WARNING or ERROR level
- Never return internal error details to client in production
- Use structured error responses: `{"error": "category", "detail": "user-safe message"}`

## 6. Logging

### MUST Log
- Authentication attempts (success and failure) with hashed identity
- Authorization failures
- Admin configuration changes (before/after values)
- ML model loads, retraining events, version changes
- Rule changes (create/modify/delete)
- System startup/shutdown
- External service call failures

### MUST NOT Log
- Raw API keys or passwords
- Full packet payloads (summary only)
- PII (personally identifiable information)
- Encryption keys or secrets
- Database credentials

## 7. Dependency Management

- All dependencies MUST be pinned to exact versions in requirements.txt / package-lock.json
- Approved licenses only: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, PSF
- SCA scan (pip-audit, npm audit) MUST pass in CI before merge
- No dependencies from untrusted registries
- Review changelogs before major version upgrades

## 8. Container Security

- Run as non-root user where possible
- Read-only root filesystem (`read_only: true`)
- No `privileged: true` unless required (capture service only)
- Drop all capabilities, add only needed ones (`CAP_NET_RAW` for capture)
- No SSH, no package managers in production images
- Use multi-stage builds to minimize image size

## 9. ML-Specific Security

- Model files: HMAC-SHA256 integrity verification before loading
- PyTorch: `weights_only=True` on all `torch.load()` calls
- Joblib: verify HMAC signature before `joblib.load()`
- Feature validation: range checks on all input features, reject statistical impossibilities
- Inference rate limiting: prevent model extraction attacks
- No `pickle.load()` on untrusted data — ever
- Adversarial input detection: isolation forest on feature vectors

## 10. Secrets Management

- All secrets via environment variables or secrets manager
- `.env` files: never committed to git (in .gitignore)
- `.env.example`: template with placeholder values only
- Docker secrets or Kubernetes secrets for production
- Rotate all keys if any secret is exposed
