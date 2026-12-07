<!-- mcp-name: io.github.CSOAI-ORG/eudi-wallet-mcp -->

# EUDI Wallet MCP (`v2.0.0`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/badge/PyPI-eudi--wallet--mcp-3775a9)](https://pypi.org/project/eudi-wallet-mcp/)
[![SCITT Capsules](https://img.shields.io/badge/SCITT-RFC%208785%20JCS%20%2B%20Ed25519-0f766e)](https://councilof.ai)

Cryptographic **European Digital Identity Wallet (EUDI Wallet, eIDAS 2.0 / ARF v1.7)** Model Context Protocol (MCP) server for AI agent authentication, selective disclosure, and offline-verifiable **SCITT Measurement Capsules**.

> **Measurement, not certification:** Every verification tool reports exact checks executed (`checked`, `failed`, `not_measured`) and emits a content-addressed RFC 8785 (JCS) + Ed25519 capsule. Missing, malformed, or forged signatures fail closed (`verified: false`). Independent AI benchmark & free capsule verification: **[councilof.ai](https://councilof.ai)** (`GET https://councilof.ai/api/gspc`).

---

## Standards Implemented (`v2.0.0`)

- **W3C Verifiable Credentials 2.0 (`eddsa-jcs-2022`):** Real Ed25519 (`OKP` JWK) asymmetric signing and offline verification over RFC 8785 canonical JSON.
- **RFC 9901 (SD-JWT Selective Disclosure):** 128-bit random cryptographic salts, `[salt, claim_name, claim_value]` base64url disclosures, and SHA-256 `_sd` commitment verification.
- **W3C Bitstring Status List v1.0:** Offline GZIP + base64url MSB-first bit-index revocation evaluation (never fabricates `"active"` when unmeasured — explicitly returns `"not_measured"` unless a bitstring is evaluated).
- **OID4VCI & OID4VP Flows:** Replay-nonce-bound presentation requests and pre-authorized issuance descriptors.
- **SCITT Measurement Capsules (`csoai.measurement-capsule/v1`):** Deterministic `capsule_id = SHA-256(JCS(body))` + detached Ed25519 signature, verifiable offline via `verify_measurement_capsule()`.

---

## Quick Start

```bash
pip install eudi-wallet-mcp
```

Add to `claude_desktop_config.json` or any MCP client:

```json
{
  "mcpServers": {
    "eudi-wallet-mcp": {
      "command": "uvx",
      "args": ["eudi-wallet-mcp"],
      "env": {
        "EUDI_ED25519_SEED_HEX": ""
      }
    }
  }
}
```

*(If `EUDI_ED25519_SEED_HEX` is unset, an ephemeral Ed25519 keypair is generated per server process and exposed via `list_credential_types().issuer_public_jwk`.)*

---

## MCP Tools (`9` Tools)

| Tool | Purpose |
| :--- | :--- |
| `list_credential_types` | Lists EUDI ARF v1.7 credential types and the active Ed25519 `issuer_public_jwk`. |
| `prepare_credential_offer` | Signs a W3C VC 2.0 / EUDI ARF offer (`eddsa-jcs-2022`) and emits RFC 9901 SD-JWT disclosures (`_sd`). |
| `create_presentation_request` | Signs an OID4VP presentation request bound to a 128-bit cryptographic replay `nonce`. |
| `generate_selective_disclosure` | Produces an Ed25519-signed minimal Verifiable Presentation with selected RFC 9901 disclosures. |
| `verify_presented_credential` | Verifies Ed25519 proof, challenge nonce, expiry, and RFC 9901 `_sd` digests (fail-closed) + emits a SCITT Measurement Capsule. |
| `check_revocation_status` | Evaluates W3C Bitstring Status List revocation indices (`valid`, `revoked`, or `not_measured`). |
| `verify_measurement_capsule` | Offline Class-1 RFC 8785 JCS `capsule_id` + Ed25519 signature verifier. |
| `bridge_to_w3c_vc` | Maps EUDI ARF credentials to W3C VC 2.0 envelopes while preserving cryptographic proofs. |
| `bridge_to_oid4vc` | Generates OID4VCI 1.0 pre-authorized code flow metadata. |
| `fetch_council_gspc_board` | Read-only query to Council of AI's free public GSPC verification endpoint (`https://councilof.ai/api/gspc`). |

---

## Ecosystem

| Surface | Role |
| :--- | :--- |
| **[councilof.ai](https://councilof.ai)** | Independent AI measurement body, signed GSPC records & free capsule verifier (*Measurement, not certification*) |
| **[meok.ai](https://meok.ai)** | MEOK AI Labs — EU AI Act Article 50 watermarking, C2PA provenance & sovereign agent tooling |

## License

MIT © [CSOAI-ORG](https://github.com/CSOAI-ORG) (CSOAI Ltd, UK Companies House `16939677`)
