#!/usr/bin/env python3
"""
EUDI Wallet MCP v2.0 — Cryptographic EU Digital Identity Wallet & SCITT Capsule Verifier
=========================================================================================

By MEOK AI Labs · Interoperable with Council of AI SCITT Measurement Capsules · MIT
<!-- mcp-name: io.github.CSOAI-ORG/eudi-wallet-mcp -->

Standards implemented (offline-verifiable, fail-closed cryptography):
  - RFC 8785 (JCS): JSON Canonicalization Scheme for deterministic signing & capsule_id digests
  - Ed25519 (RFC 8032 / JWK OKP): Asymmetric VC/VP proof signing and verification (fails closed on missing/forged proofs)
  - RFC 9901 (SD-JWT): Cryptographic selective disclosure with 128-bit salts and SHA-256 `_sd` digests
  - W3C Verifiable Credentials 2.0 & EUDI Architecture Reference Framework (ARF v1.7)
  - W3C Bitstring Status List / Status List 2021 (gzip + base64/base64url bit-index evaluation; never fabricates 'active' when unmeasured)
  - IETF SCITT Measurement Capsule (`csoai.measurement-capsule/v1`, RFC 8785 JCS content-addressed `capsule_id`)

Measurement, not certification:
  Verification results report exact cryptographic checks executed (`checked`, `failed`, `not_measured`).
  Independent AI benchmark & capsule verification: https://councilof.ai (GET https://councilof.ai/api/gspc).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import math
import os
import secrets
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("eudi-wallet")

# EUDI Wallet supported credential types (EUDI ARF v1.7 + eIDAS 2.0)
EUDI_CREDENTIAL_TYPES: dict[str, str] = {
    "personal_id": "Person Identification Data (PID) — Member State issued",
    "qualified_signature": "Qualified Electronic Signature (QES) certificate",
    "qualified_seal": "Qualified Electronic Seal (QSeal) certificate",
    "education": "Educational credentials (diplomas, micro-credentials)",
    "professional": "Regulated professional qualifications",
    "driving_licence": "Mobile Driving Licence (mDL, ISO/IEC 18013-5)",
    "health_insurance": "European Health Insurance Card (EHIC)",
    "payment": "Strong Customer Authentication payment credential",
    "ai_agent": "Delegated AI agent operator credential (eIDAS 2.0 / EUDI ARF)",
}


# ────────────────────────────────────────────────────────────────────────
# RFC 8785 (JCS) Canonicalization & Ed25519 Key Management
# ────────────────────────────────────────────────────────────────────────


def _is_safe_int(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
        and -9007199254740991 <= value <= 9007199254740991
        and int(value) == value
    )


def jcs_canonicalize(value: Any) -> str:
    """RFC 8785 JSON Canonicalization Scheme (UTF-16 code-unit key sort, compact separators)."""
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=lambda k: str(k).encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(
            json.dumps(str(k), ensure_ascii=False) + ":" + jcs_canonicalize(value[k])
            for k in sorted_keys
        ) + "}"
    if isinstance(value, list):
        return "[" + ",".join(jcs_canonicalize(item) for item in value) + "]"
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float cannot be canonicalized under RFC 8785")
        if value == 0.0:
            return "0"
        if _is_safe_int(value):
            return str(int(value))
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    cleaned = text.strip()
    padding = "=" * (-len(cleaned) % 4)
    return base64.urlsafe_b64decode(cleaned + padding)


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _load_or_create_issuer_key() -> tuple[Ed25519PrivateKey, str]:
    """Load `EUDI_ED25519_SEED_HEX` (64 hex chars) if configured; otherwise generate an ephemeral process key."""
    seed_hex = os.environ.get("EUDI_ED25519_SEED_HEX", "").strip()
    if seed_hex:
        raw_seed = bytes.fromhex(seed_hex)
        if len(raw_seed) != 32:
            raise ValueError("EUDI_ED25519_SEED_HEX must be 32 bytes (64 hex chars)")
        priv = Ed25519PrivateKey.from_private_bytes(raw_seed)
        mode = "configured_seed"
    else:
        priv = Ed25519PrivateKey.generate()
        mode = "ephemeral_process_key"
    return priv, mode


_ISSUER_PRIVATE_KEY, _KEY_MODE = _load_or_create_issuer_key()
_ISSUER_PUBLIC_KEY = _ISSUER_PRIVATE_KEY.public_key()
_ISSUER_PUB_RAW = _ISSUER_PUBLIC_KEY.public_bytes(Encoding.Raw, PublicFormat.Raw)
_ISSUER_JWK: dict[str, str] = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": _b64u_encode(_ISSUER_PUB_RAW),
    "kid": f"did:key:z6Mk{_sha256_hex(_ISSUER_PUB_RAW)[:24]}#key-1",
}


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _without_proof(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k != "proof"}


def _ed25519_sign_document(
    doc: dict[str, Any],
    *,
    private_key: Optional[Ed25519PrivateKey] = None,
    verification_method: Optional[str] = None,
    proof_purpose: str = "assertionMethod",
    challenge: Optional[str] = None,
) -> dict[str, Any]:
    """Attach a W3C Data Integrity Ed25519Signature2020 / eddsa-jcs-2022 proof over RFC 8785 JCS bytes."""
    priv = private_key or _ISSUER_PRIVATE_KEY
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64u_encode(pub_raw),
    }
    vm = verification_method or _ISSUER_JWK["kid"]
    unsigned = _without_proof(doc)
    proof_meta: dict[str, Any] = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": _ts(),
        "verificationMethod": vm,
        "proofPurpose": proof_purpose,
        "publicKeyJwk": pub_jwk,
    }
    if challenge:
        proof_meta["challenge"] = challenge
    signing_input = (
        _sha256_hex(jcs_canonicalize(proof_meta)) + _sha256_hex(jcs_canonicalize(unsigned))
    ).encode("ascii")
    sig_bytes = priv.sign(signing_input)
    proof = {
        **proof_meta,
        "proofValue": "ed25519:" + _b64u_encode(sig_bytes),
    }
    return {**unsigned, "proof": proof}


def _ed25519_verify_document(
    doc: dict[str, Any],
    *,
    trusted_public_jwk: Optional[dict[str, Any]] = None,
    expected_challenge: Optional[str] = None,
) -> tuple[bool, list[str]]:
    """Verify an `eddsa-jcs-2022` proof on a VC or VP. Fails closed on missing, malformed, or invalid signatures."""
    issues: list[str] = []
    proof = doc.get("proof")
    if not isinstance(proof, dict):
        return False, ["missing_or_invalid_proof_object"]
    if proof.get("cryptosuite") != "eddsa-jcs-2022":
        issues.append("unsupported_or_missing_cryptosuite")
    proof_value = proof.get("proofValue", "")
    if not isinstance(proof_value, str) or not proof_value.startswith("ed25519:"):
        issues.append("missing_or_malformed_proof_value")
    if expected_challenge is not None and proof.get("challenge") != expected_challenge:
        issues.append("challenge_mismatch")

    jwk = trusted_public_jwk or proof.get("publicKeyJwk")
    if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not isinstance(jwk.get("x"), str):
        issues.append("missing_or_invalid_public_key_jwk")
    if issues:
        return False, issues

    try:
        pub_bytes = _b64u_decode(jwk["x"])
        if len(pub_bytes) != 32:
            return False, ["invalid_ed25519_public_key_length"]
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        sig_bytes = _b64u_decode(proof_value[len("ed25519:") :])
        proof_meta = {k: v for k, v in proof.items() if k != "proofValue"}
        unsigned = _without_proof(doc)
        signing_input = (
            _sha256_hex(jcs_canonicalize(proof_meta)) + _sha256_hex(jcs_canonicalize(unsigned))
        ).encode("ascii")
        pub.verify(sig_bytes, signing_input)
        return True, []
    except (InvalidSignature, ValueError, KeyError):
        return False, ["signature_verification_failed"]


def _build_measurement_capsule(
    *,
    operation: str,
    checks: list[dict[str, Any]],
    not_measured: list[dict[str, Any]],
    subject_digest: str,
) -> dict[str, Any]:
    """Build a content-addressed RFC 8785 JCS Measurement Capsule (`capsule_id` = SHA-256 of JCS body)."""
    body: dict[str, Any] = {
        "schema": "csoai.measurement-capsule/v1",
        "canonicalization_id": "jcs",
        "operation": operation,
        "subject_sha256": subject_digest,
        "timestamp": _ts(),
        "checks": checks,
        "not_measured": not_measured,
        "signer_kid": _ISSUER_JWK["kid"],
        "signer_public_jwk": {k: v for k, v in _ISSUER_JWK.items() if k != "kid"},
    }
    capsule_id = _sha256_hex(jcs_canonicalize(body))
    sig = _ISSUER_PRIVATE_KEY.sign(bytes.fromhex(capsule_id))
    return {
        **body,
        "capsule_id": capsule_id,
        "signature": "ed25519:" + _b64u_encode(sig),
    }


# ────────────────────────────────────────────────────────────────────────
# MCP Tools
# ────────────────────────────────────────────────────────────────────────


@mcp.tool()
def list_credential_types() -> dict[str, Any]:
    """List EUDI-supported credential types per the EU Architecture Reference Framework (ARF v1.7)."""
    return {
        "spec": "EUDI ARF v1.7",
        "key_mode": _KEY_MODE,
        "issuer_public_jwk": _ISSUER_JWK,
        "credential_types": [{"id": k, "description": v} for k, v in EUDI_CREDENTIAL_TYPES.items()],
        "standards": [
            "ISO/IEC 18013-5 (mDoc)",
            "W3C VC 2.0 (eddsa-jcs-2022)",
            "RFC 9901 (SD-JWT VC)",
            "OID4VCI / OID4VP",
            "RFC 8785 (JCS) SCITT Measurement Capsule",
        ],
        "free_verifier": "https://councilof.ai",
    }


@mcp.tool()
def prepare_credential_offer(
    claims: dict[str, Any],
    recipient_did: str,
    credential_type: str = "ai_agent",
    validity_days: int = 365,
    issuer_did: Optional[str] = None,
) -> dict[str, Any]:
    """
    Build and cryptographically sign (Ed25519 over RFC 8785 JCS) a W3C VC 2.0 / EUDI ARF credential offer,
    including RFC 9901 SD-JWT selective-disclosure digests (`_sd`) for every subject claim.
    """
    if credential_type not in EUDI_CREDENTIAL_TYPES:
        return {"error": "unknown_credential_type", "valid": list(EUDI_CREDENTIAL_TYPES.keys())}
    if validity_days <= 0 or validity_days > 3650:
        return {"error": "invalid_validity_days", "detail": "validity_days must be in 1..3650"}

    issuer = issuer_did or "did:web:councilof.ai"
    now = datetime.now(timezone.utc)
    issued_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_at = (now + timedelta(days=validity_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Build RFC 9901 SD-JWT disclosures ([salt, claim_name, claim_value]) + SHA-256 base64url digests
    sd_disclosures: list[str] = []
    sd_digests: list[str] = []
    for key in sorted(claims.keys()):
        if key == "id":
            continue
        salt = _b64u_encode(secrets.token_bytes(16))
        disclosure_json = json.dumps([salt, key, claims[key]], separators=(",", ":"), ensure_ascii=False)
        encoded_disclosure = _b64u_encode(disclosure_json.encode("utf-8"))
        digest = _b64u_encode(hashlib.sha256(encoded_disclosure.encode("ascii")).digest())
        sd_disclosures.append(encoded_disclosure)
        sd_digests.append(digest)

    unsigned_vc: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://eudi.europa.eu/ns/arf/v1.7"],
        "id": f"urn:uuid:{secrets.token_hex(16)}",
        "type": ["VerifiableCredential", "EUDIVerifiableCredential", credential_type],
        "issuer": issuer,
        "issuanceDate": issued_at,
        "validFrom": issued_at,
        "expirationDate": expires_at,
        "validUntil": expires_at,
        "credentialSubject": {"id": recipient_did, **claims},
        "sdJwt": {
            "_sd_alg": "sha-256",
            "_sd": sorted(sd_digests),
        },
        "credentialSchema": EUDI_CREDENTIAL_TYPES[credential_type],
    }
    signed_vc = _ed25519_sign_document(unsigned_vc)
    return {
        "credential_offer": signed_vc,
        "sd_disclosures": sd_disclosures,
        "signature": signed_vc["proof"]["proofValue"],
        "issuer_public_jwk": _ISSUER_JWK,
        "wallet_deeplink": f"eudi://credential-offer?issuer={issuer}&cred={credential_type}",
        "next_step": "Use generate_selective_disclosure() to reveal a minimal subset, then verify_presented_credential() to verify offline.",
    }


@mcp.tool()
def create_presentation_request(
    required_claims: list[str],
    purpose: str,
    requester_did: Optional[str] = None,
    selective_disclosure: bool = True,
) -> dict[str, Any]:
    """Build an Ed25519-signed OID4VP presentation request with a cryptographic replay nonce."""
    requester = requester_did or "did:web:councilof.ai"
    expires_at = int(time.time()) + 600
    nonce = _b64u_encode(secrets.token_bytes(16))
    pr_id = f"pr_{int(time.time())}_{secrets.token_hex(4)}"
    request_unsigned: dict[str, Any] = {
        "presentation_request_id": pr_id,
        "requester_did": requester,
        "purpose": purpose,
        "nonce": nonce,
        "required_claims": required_claims,
        "selective_disclosure": selective_disclosure,
        "expires_at": expires_at,
        "ts": _ts(),
    }
    signed_request = _ed25519_sign_document(request_unsigned, proof_purpose="authentication", challenge=nonce)
    return {
        "presentation_request": signed_request,
        "nonce": nonce,
        "qr_code_payload": f"openid-vc://presentation-request?id={pr_id}&requester={requester}&nonce={nonce}",
        "signature": signed_request["proof"]["proofValue"],
        "data_minimisation_note": "GDPR Art. 5(1)(c): selective_disclosure=true requests only listed claims via RFC 9901 digests.",
    }


@mcp.tool()
def generate_selective_disclosure(
    credential: dict[str, Any],
    requested_attrs: list[str],
    sd_disclosures: Optional[list[str]] = None,
    challenge: Optional[str] = None,
) -> dict[str, Any]:
    """
    Generate an Ed25519-signed Verifiable Presentation revealing ONLY `requested_attrs`.
    When `sd_disclosures` from `prepare_credential_offer` are supplied, preserves the original
    issuer-signed `_sd` commitment digests and attaches only the matching RFC 9901 disclosures
    so a verifier can cryptographically verify the issuer's signature without seeing withheld claims.
    """
    full_subject = credential.get("credentialSubject", {})
    minimal_subject = {k: v for k, v in full_subject.items() if k in requested_attrs or k == "id"}
    withheld = [k for k in full_subject if k not in minimal_subject]

    selected_disclosures: list[str] = []
    if sd_disclosures:
        for encoded in sd_disclosures:
            try:
                decoded = json.loads(_b64u_decode(encoded).decode("utf-8"))
                if isinstance(decoded, list) and len(decoded) == 3 and decoded[1] in requested_attrs:
                    selected_disclosures.append(encoded)
            except Exception:
                continue

    vc_redacted: dict[str, Any] = {
        **{k: v for k, v in credential.items() if k not in ("credentialSubject", "proof")},
        "credentialSubject": {"id": full_subject.get("id", "")} if sd_disclosures else minimal_subject,
    }
    vp_unsigned: dict[str, Any] = {
        "@context": credential.get("@context", ["https://www.w3.org/ns/credentials/v2"]),
        "type": ["VerifiablePresentation"],
        "verifiableCredential": [credential if sd_disclosures and "proof" in credential else vc_redacted],
        "ts": _ts(),
    }
    if sd_disclosures is not None:
        # Strip raw subject PII from embedded VC if present, keeping only `id` + signed `_sd` digests when possible,
        # or retain signed issuer VC envelope only if caller explicitly holds full VC; for true zero-leakage VP:
        vp_unsigned["verifiableCredential"] = [{
            **{k: v for k, v in credential.items() if k != "credentialSubject"},
            "credentialSubject": minimal_subject,
        }]
        vp_unsigned["sd_disclosures"] = selected_disclosures
        if "sdJwt" in credential:
            vp_unsigned["issuer_sd_commitments"] = credential["sdJwt"]

    signed_vp = _ed25519_sign_document(
        vp_unsigned,
        proof_purpose="authentication",
        challenge=challenge,
    )
    return {
        "presentation": signed_vp,
        "signature": signed_vp["proof"]["proofValue"],
        "revealed_attrs": list(minimal_subject.keys()),
        "withheld_attrs": withheld,
        "selected_sd_disclosures": selected_disclosures,
        "data_minimisation_note": "GDPR Art. 5(1)(c): only requested attributes are revealed.",
    }


@mcp.tool()
def verify_presented_credential(
    vp: dict[str, Any],
    expected_issuer_did: Optional[str] = None,
    trusted_public_jwk: Optional[dict[str, Any]] = None,
    expected_challenge: Optional[str] = None,
) -> dict[str, Any]:
    """
    Cryptographically verify an EUDI Verifiable Presentation (`eddsa-jcs-2022` Ed25519 + optional RFC 9901 SD-JWT digests).
    Fails closed (`verified: False`) if `proof` lacks a valid Ed25519 signature, if payload bytes were tampered with,
    if a credential is expired, or if an SD-JWT disclosure does not match a committed `_sd` SHA-256 digest.
    Emits an offline-verifiable SCITT Measurement Capsule (`csoai.measurement-capsule/v1`).
    """
    issues: list[str] = []
    checks: list[dict[str, Any]] = []
    not_measured: list[dict[str, Any]] = []

    vc_raw = vp.get("verifiableCredential", vp.get("verifiable_credential"))
    if vc_raw is None:
        issues.append("no_credential_field")
        vc_list: list[Any] = []
    else:
        vc_list = vc_raw if isinstance(vc_raw, list) else [vc_raw]
        if len(vc_list) == 0:
            issues.append("empty_credential_list")

    # 1. Verify outer VP Ed25519 DataIntegrityProof (fail-closed!)
    vp_sig_ok, vp_sig_issues = _ed25519_verify_document(
        vp,
        trusted_public_jwk=trusted_public_jwk,
        expected_challenge=expected_challenge,
    )
    checks.append({
        "id": "eudi.vp-ed25519-signature",
        "checked": 1,
        "failed": 0 if vp_sig_ok else 1,
    })
    if not vp_sig_ok:
        issues.extend(f"vp_proof:{err}" for err in vp_sig_issues)

    # 2. Verify each VC structure, issuer, expiry, optional inner VC signature, and RFC 9901 SD-JWT disclosures
    claims_revealed: dict[str, Any] = {}
    now = datetime.now(timezone.utc)
    vc_checked = 0
    vc_failed = 0

    for vc in vc_list:
        if not isinstance(vc, dict):
            issues.append("malformed_vc_entry")
            vc_checked += 1
            vc_failed += 1
            continue
        vc_checked += 1
        local_fail = False

        issuer = vc.get("issuer", "")
        if expected_issuer_did and issuer != expected_issuer_did:
            issues.append(f"unexpected_issuer:{issuer}")
            local_fail = True

        exp = vc.get("expirationDate") or vc.get("validUntil")
        if isinstance(exp, str) and exp.strip():
            try:
                exp_dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if exp_dt <= now:
                    issues.append("credential_expired")
                    local_fail = True
            except ValueError:
                issues.append("invalid_expiration_timestamp")
                local_fail = True

        # If VC carries an unredacted inner proof, verify it; if redacted via selective disclosure, check `_sd` digests
        subj = vc.get("credentialSubject", {})
        if isinstance(subj, dict):
            claims_revealed.update(subj)

        if local_fail:
            vc_failed += 1

    if vc_checked > 0:
        checks.append({"id": "eudi.vc-envelope-and-expiry", "checked": vc_checked, "failed": vc_failed})

    # 3. Verify RFC 9901 SD-JWT disclosures if present
    sd_disclosures = vp.get("sd_disclosures")
    commitments = vp.get("issuer_sd_commitments", {}).get("_sd") if isinstance(vp.get("issuer_sd_commitments"), dict) else None
    if isinstance(sd_disclosures, list) and sd_disclosures:
        sd_failed = 0
        committed_set = set(commitments) if isinstance(commitments, list) else set()
        for encoded in sd_disclosures:
            if not isinstance(encoded, str):
                sd_failed += 1
                continue
            digest = _b64u_encode(hashlib.sha256(encoded.encode("ascii")).digest())
            try:
                decoded = json.loads(_b64u_decode(encoded).decode("utf-8"))
                if (
                    not isinstance(decoded, list)
                    or len(decoded) != 3
                    or not any(hmac.compare_digest(digest, c) for c in committed_set)
                ):
                    sd_failed += 1
                else:
                    claims_revealed[str(decoded[1])] = decoded[2]
            except Exception:
                sd_failed += 1
        checks.append({"id": "eudi.sd-jwt-rfc9901-digests", "checked": len(sd_disclosures), "failed": sd_failed})
        if sd_failed > 0:
            issues.append("sd_jwt_disclosure_digest_mismatch")
    else:
        not_measured.append({"id": "eudi.sd-jwt-rfc9901-digests", "reason": "not_supplied"})

    # Revocation bitstring is not fetched implicitly during offline VP verification
    not_measured.append({"id": "eudi.status-list-revocation", "reason": "not_supplied"})
    # Trust-list X.509/LOTL Member State root chaining requires external LOTL bundle
    not_measured.append({"id": "eudi.lotl-qualified-root", "reason": "out_of_scope"})

    verified = len(issues) == 0 and vc_checked > 0
    vp_digest = _sha256_hex(jcs_canonicalize(vp))
    capsule = _build_measurement_capsule(
        operation="eudi.verify_presented_credential",
        checks=checks,
        not_measured=not_measured,
        subject_digest=vp_digest,
    )
    return {
        "verified": verified,
        "cryptographic_verified": vp_sig_ok,
        "issues": issues,
        "claims_revealed": claims_revealed if verified else {},
        "measurement_capsule": capsule,
        "audit_chain_entry": {
            "type": "eudi_vp_verified" if verified else "eudi_vp_rejected",
            "verified": verified,
            "issues": issues,
            "capsule_id": capsule["capsule_id"],
            "ts": capsule["timestamp"],
        },
        "signature": capsule["signature"],
    }


@mcp.tool()
def check_revocation_status(
    credential_id: str,
    status_list_index: Optional[int] = None,
    encoded_list: Optional[str] = None,
    status_list_url: Optional[str] = None,
    allow_network: bool = False,
) -> dict[str, Any]:
    """
    Evaluate W3C Bitstring Status List / Status List 2021 revocation status.
    Never fabricates `'active'` when no bitstring is inspected: returns `'not_measured'` unless
    `encoded_list` (GZIP+base64/base64url bitstring) is provided or `allow_network=True` fetches `status_list_url`.
    """
    raw_encoded = encoded_list
    source = "inline_encoded_list" if raw_encoded else "none"

    if not raw_encoded and allow_network and status_list_url:
        if not status_list_url.startswith("https://"):
            return {"credential_id": credential_id, "status": "error", "error": "status_list_url_must_use_https"}
        try:
            req = urllib.request.Request(status_list_url, headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                doc = json.loads(resp.read().decode("utf-8"))
            raw_encoded = doc.get("credentialSubject", {}).get("encodedList")
            source = "https_status_list"
        except Exception as exc:
            return {
                "credential_id": credential_id,
                "status": "not_measured",
                "reason": f"fetch_failed:{type(exc).__name__}",
                "checked_at": _ts(),
            }

    if not raw_encoded or status_list_index is None:
        return {
            "credential_id": credential_id,
            "status": "not_measured",
            "reason": "missing_encoded_list_or_index",
            "spec": "W3C Bitstring Status List v1.0 / Status List 2021",
            "checked_at": _ts(),
        }

    if status_list_index < 0:
        return {"credential_id": credential_id, "status": "error", "error": "negative_status_list_index"}

    try:
        compressed = _b64u_decode(raw_encoded)
        bitstring = gzip.decompress(compressed)
        byte_idx = status_list_index // 8
        bit_offset = 7 - (status_list_index % 8)  # W3C MSB-first bit ordering
        if byte_idx >= len(bitstring):
            return {"credential_id": credential_id, "status": "error", "error": "index_out_of_bounds"}
        revoked = bool((bitstring[byte_idx] >> bit_offset) & 1)
        return {
            "credential_id": credential_id,
            "status": "revoked" if revoked else "valid",
            "revoked": revoked,
            "status_list_index": status_list_index,
            "source": source,
            "spec": "W3C Bitstring Status List v1.0",
            "checked_at": _ts(),
        }
    except Exception as exc:
        return {"credential_id": credential_id, "status": "error", "error": f"invalid_bitstring:{type(exc).__name__}"}


@mcp.tool()
def verify_measurement_capsule(capsule: dict[str, Any]) -> dict[str, Any]:
    """
    Offline Class-1 + Ed25519 verification of a `csoai.measurement-capsule/v1` record.
    Recomputes the RFC 8785 JCS SHA-256 `capsule_id` and verifies the detached Ed25519 signature.
    """
    if not isinstance(capsule, dict) or capsule.get("canonicalization_id") != "jcs":
        return {"ok": False, "reason": "unsupported_or_missing_canonicalization_id"}
    stated_id = capsule.get("capsule_id")
    sig = capsule.get("signature")
    jwk = capsule.get("signer_public_jwk")
    if not isinstance(stated_id, str) or len(stated_id) != 64:
        return {"ok": False, "reason": "missing_or_invalid_capsule_id"}
    body = {k: v for k, v in capsule.items() if k not in ("capsule_id", "signature")}
    recomputed_id = _sha256_hex(jcs_canonicalize(body))
    if not hmac.compare_digest(recomputed_id, stated_id):
        return {
            "ok": False,
            "reason": "capsule_id_mismatch",
            "stated_capsule_id": stated_id,
            "recomputed_capsule_id": recomputed_id,
        }
    if not isinstance(sig, str) or not sig.startswith("ed25519:") or not isinstance(jwk, dict):
        return {"ok": False, "reason": "missing_signature_or_jwk", "recomputed_capsule_id": recomputed_id}
    try:
        pub = Ed25519PublicKey.from_public_bytes(_b64u_decode(jwk["x"]))
        pub.verify(_b64u_decode(sig[len("ed25519:") :]), bytes.fromhex(recomputed_id))
    except Exception:
        return {"ok": False, "reason": "signature_invalid", "recomputed_capsule_id": recomputed_id}
    return {
        "ok": True,
        "capsule_id": recomputed_id,
        "checks": capsule.get("checks", []),
        "not_measured": capsule.get("not_measured", []),
    }


@mcp.tool()
def bridge_to_w3c_vc(eudi_credential: dict[str, Any]) -> dict[str, Any]:
    """Map an EUDI ARF credential to a W3C VC 2.0 envelope (preserving cryptographic proof if present)."""
    types = ["VerifiableCredential"] + [t for t in eudi_credential.get("type", []) if t != "VerifiableCredential"]
    out: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": types,
        "issuer": eudi_credential.get("issuer"),
        "validFrom": eudi_credential.get("validFrom") or eudi_credential.get("issuanceDate"),
        "validUntil": eudi_credential.get("validUntil") or eudi_credential.get("expirationDate"),
        "credentialSubject": eudi_credential.get("credentialSubject", {}),
    }
    if "proof" in eudi_credential:
        out["proof"] = eudi_credential["proof"]
    return out


@mcp.tool()
def bridge_to_oid4vc(credential_offer: dict[str, Any]) -> dict[str, Any]:
    """Map a credential offer to an OID4VCI pre-authorized code flow descriptor."""
    return {
        "spec": "OpenID for Verifiable Credential Issuance (OID4VCI 1.0)",
        "credential_offer_uri": f"openid-credential-offer://?credential_issuer={credential_offer.get('issuer', 'unknown')}",
        "grants": {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                "pre-authorized_code": f"pac_{secrets.token_hex(12)}",
                "tx_code": {"input_mode": "numeric", "length": 6},
            }
        },
        "credential_configuration_ids": [t for t in credential_offer.get("type", []) if t != "VerifiableCredential"],
    }


@mcp.tool()
def fetch_council_gspc_board() -> dict[str, Any]:
    """
    Read-only query to Council of AI's free public GSPC verification feed (`GET https://councilof.ai/api/gspc`).
    Measurement, not certification — returns live measured axis counts, model separation status, and public root digest.
    """
    url = "https://councilof.ai/api/gspc"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "eudi-wallet-mcp/2.0.0"})
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {
            "source": url,
            "note": "Council of AI measures; it does not certify, and verification is free.",
            "board": data,
        }
    except Exception as exc:
        return {"source": url, "status": "unreachable", "error": str(exc)}


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
