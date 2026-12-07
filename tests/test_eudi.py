"""Cryptographic conformance & negative-control test suite for eudi-wallet-mcp v2.0.0."""
import base64
import copy
import gzip
import inspect
import os
import sys
import types
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

try:
    import mcp.server.fastmcp  # noqa: F401
except ImportError:
    mcp_mod = types.ModuleType("mcp")
    mcp_server_mod = types.ModuleType("mcp.server")
    fastmcp_mod = types.ModuleType("mcp.server.fastmcp")

    class _StubFastMCP:
        def __init__(self, name: str, instructions: str = ""):
            self.name = name

        def tool(self, **kwargs):
            def _decorator(fn):
                return fn
            return _decorator

        def run(self):
            return None

    fastmcp_mod.FastMCP = _StubFastMCP
    mcp_server_mod.fastmcp = fastmcp_mod
    mcp_mod.server = mcp_server_mod
    sys.modules["mcp"] = mcp_mod
    sys.modules["mcp.server"] = mcp_server_mod
    sys.modules["mcp.server.fastmcp"] = fastmcp_mod

from server import (  # noqa: E402
    bridge_to_oid4vc,
    bridge_to_w3c_vc,
    check_revocation_status,
    create_presentation_request,
    generate_selective_disclosure,
    jcs_canonicalize,
    list_credential_types,
    prepare_credential_offer,
    verify_measurement_capsule,
    verify_presented_credential,
)


def _encode_status_bitstring(revoked_indices: list[int], byte_len: int = 16) -> str:
    buf = bytearray(byte_len)
    for idx in revoked_indices:
        buf[idx // 8] |= 1 << (7 - (idx % 8))
    compressed = gzip.compress(bytes(buf))
    return base64.urlsafe_b64encode(compressed).rstrip(b"=").decode("ascii")


class TestEudiWalletCryptographicV2(unittest.TestCase):
    def test_list_types_includes_ai_agent_and_public_jwk(self):
        r = list_credential_types()
        types_list = [t["id"] for t in r["credential_types"]]
        self.assertIn("ai_agent", types_list)
        self.assertIn("personal_id", types_list)
        self.assertEqual(r["issuer_public_jwk"]["crv"], "Ed25519")

    def test_offer_unknown_type_errors(self):
        r = prepare_credential_offer({"x": "y"}, "did:web:holder.example", "made_up_type")
        self.assertIn("error", r)

    def test_end_to_end_ed25519_and_rfc9901_selective_disclosure_pass(self):
        offer_res = prepare_credential_offer(
            {"role": "compliance-auditor", "clearance": "tier-2", "department": "risk"},
            "did:web:holder.example",
            "ai_agent",
        )
        pr = create_presentation_request(["role"], "Audit authorization check")
        sd = generate_selective_disclosure(
            offer_res["credential_offer"],
            requested_attrs=["role"],
            sd_disclosures=offer_res["sd_disclosures"],
            challenge=pr["nonce"],
        )
        subject = sd["presentation"]["verifiableCredential"][0]["credentialSubject"]
        self.assertIn("role", subject)
        self.assertNotIn("department", subject)
        self.assertEqual(len(sd["selected_sd_disclosures"]), 1)

        verified = verify_presented_credential(
            sd["presentation"],
            expected_issuer_did="did:web:councilof.ai",
            expected_challenge=pr["nonce"],
        )
        self.assertTrue(verified["verified"])
        self.assertTrue(verified["cryptographic_verified"])
        self.assertEqual(verified["claims_revealed"]["role"], "compliance-auditor")
        self.assertNotIn("department", verified["claims_revealed"])

        cap_check = verify_measurement_capsule(verified["measurement_capsule"])
        self.assertTrue(cap_check["ok"])

    def test_forged_empty_proof_fails_closed(self):
        """Regression control: stub proof without valid Ed25519 signature MUST NOT verify."""
        forged_vp = {
            "verifiableCredential": [{
                "issuer": "did:web:councilof.ai",
                "credentialSubject": {"id": "did:user:1", "role": "admin"},
            }],
            "proof": {"type": "Ed25519Signature2020"},
        }
        r = verify_presented_credential(forged_vp)
        self.assertFalse(r["verified"])
        self.assertFalse(r["cryptographic_verified"])
        self.assertEqual(r["claims_revealed"], {})

    def test_payload_tampering_after_signing_fails_closed(self):
        offer_res = prepare_credential_offer({"role": "viewer"}, "did:web:holder.example", "ai_agent")
        sd = generate_selective_disclosure(offer_res["credential_offer"], requested_attrs=["role"])
        tampered = copy.deepcopy(sd["presentation"])
        tampered["verifiableCredential"][0]["credentialSubject"]["role"] = "superadmin"
        r = verify_presented_credential(tampered)
        self.assertFalse(r["verified"])
        self.assertIn("vp_proof:signature_verification_failed", r["issues"])

    def test_tampered_sd_jwt_disclosure_fails_digest_check(self):
        offer_res = prepare_credential_offer({"role": "viewer"}, "did:web:holder.example", "ai_agent")
        forged_disc = base64.urlsafe_b64encode(b'["fakesalt","role","admin"]').rstrip(b"=").decode("ascii")
        sd = generate_selective_disclosure(
            offer_res["credential_offer"],
            requested_attrs=["role"],
            sd_disclosures=[forged_disc],
        )
        # Force the forged disclosure into the presentation before re-checking
        bad_vp = copy.deepcopy(sd["presentation"])
        bad_vp["sd_disclosures"] = [forged_disc]
        r = verify_presented_credential(bad_vp)
        self.assertFalse(r["verified"])

    def test_status_list_never_fabricates_active_when_unmeasured(self):
        unmeasured = check_revocation_status("vc_12345")
        self.assertEqual(unmeasured["status"], "not_measured")

        encoded = _encode_status_bitstring([5, 42])
        valid_res = check_revocation_status("vc_ok", status_list_index=4, encoded_list=encoded)
        self.assertEqual(valid_res["status"], "valid")
        self.assertFalse(valid_res["revoked"])

        revoked_res = check_revocation_status("vc_rev", status_list_index=42, encoded_list=encoded)
        self.assertEqual(revoked_res["status"], "revoked")
        self.assertTrue(revoked_res["revoked"])

    def test_capsule_tamper_breaks_jcs_capsule_id(self):
        offer_res = prepare_credential_offer({"role": "auditor"}, "did:web:holder.example", "ai_agent")
        sd = generate_selective_disclosure(offer_res["credential_offer"], requested_attrs=["role"])
        verified = verify_presented_credential(sd["presentation"])
        capsule = copy.deepcopy(verified["measurement_capsule"])
        capsule["checks"][0]["failed"] = 99
        res = verify_measurement_capsule(capsule)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "capsule_id_mismatch")

    def test_jcs_utf16_key_sort(self):
        self.assertEqual(jcs_canonicalize({"b": 1, "a": 2}), '{"a":2,"b":1}')

    def test_bridges(self):
        offer_res = prepare_credential_offer({"role": "auditor"}, "did:web:holder.example", "ai_agent")
        w3c = bridge_to_w3c_vc(offer_res["credential_offer"])
        self.assertIn("validFrom", w3c)
        self.assertIn("proof", w3c)
        oid = bridge_to_oid4vc(offer_res["credential_offer"])
        self.assertIn("credential_offer_uri", oid)


if __name__ == "__main__":
    unittest.main()
