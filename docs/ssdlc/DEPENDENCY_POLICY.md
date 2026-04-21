# AEGIS AI Firewall — Dependency Policy

**Version:** 1.0  

---

## 1. Version Pinning

All dependencies MUST be pinned to exact versions:
- Python: `package==X.Y.Z` in requirements.txt (no `>=`, `~=`, or `^`)
- Node.js: `package-lock.json` committed to repository
- Docker: specific image tags (no `:latest`)

## 2. Approved Licenses

Only the following open-source licenses are approved for production dependencies:
- MIT
- Apache License 2.0
- BSD 2-Clause
- BSD 3-Clause
- ISC
- PSF (Python Software Foundation)
- MPL 2.0 (Mozilla Public License — review required)

**Prohibited:** GPL, LGPL, AGPL, SSPL, Commons Clause, any copyleft license.

## 3. SCA Scanning

Before any dependency is added or upgraded:
1. Run `pip-audit` (Python) and verify zero critical/high findings
2. Run `npm audit` (Node.js) and verify zero critical/high findings
3. Verify license compliance with approved list
4. Review changelog for breaking changes or security implications

CI pipeline enforces SCA scan on every PR.

## 4. Dependency Review Process

- **New dependency**: Requires justification (why existing packages can't do it), license check, security review
- **Major version upgrade**: Review changelog, run full test suite, verify API compatibility
- **Security patch**: Apply immediately, no waiting for review cycle
- **Transitive dependencies**: Monitored via lock files, audited in SCA scan

## 5. Supply Chain Protections

- Use hash verification where supported (`pip install --require-hashes`)
- Docker images: use digest-pinned base images in production
- npm: use `npm ci` (not `npm install`) in CI to respect lockfile exactly
- Verify package provenance for critical dependencies (PyPI/npm attestations where available)

## 6. Current Dependency Inventory

See `backend/requirements.txt` and `frontend/package.json` for complete pinned dependency lists.

Last full audit: 2026-04-17
