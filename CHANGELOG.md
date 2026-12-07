# Changelog

## [2.0.0] - 2026-12-07

### Security & Cryptography
- Replaced scaffold HMAC/unverified proof check in `verify_presented_credential` with real fail-closed **Ed25519 (`eddsa-jcs-2022`)** cryptographic verification over **RFC 8785 (JCS)** canonical JSON (`cryptography>=42.0.0`). Empty, forged, or post-signing mutated presentations now fail closed (`verified: False`, `cryptographic_verified: False`).
- Implemented **RFC 9901 SD-JWT** cryptographic selective disclosure (`prepare_credential_offer`, `generate_selective_disclosure`, `verify_presented_credential`) using 128-bit random salts and constant-time SHA-256 `_sd` commitment checks.
- Implemented **W3C Bitstring Status List v1.0** GZIP + base64url bit-index evaluation in `check_revocation_status` and stopped returning `"active"` when no bitstring was inspected (now returns `"not_measured"`).
- Removed unreachable `remotes` URL (`HTTP 530`) from `server.json` and removed compliance-certification boilerplate from `README.md`.

### Added
- `verify_measurement_capsule`: offline Class-1 JCS `capsule_id` + Ed25519 signature verifier (`csoai.measurement-capsule/v1`).
- `fetch_council_gspc_board`: read-only query to Council of AI's public GSPC verification feed (`https://councilof.ai/api/gspc`).

## [1.0.3] - 2026-05-21
- Initial scaffold release.
