"""Dec 2, 2026: JCS, detached-JWS mandate signatures, keys.json, run audit, record and OTel fields."""

import base64
import json

import pytest

from mactp.audit import audit_run
from mactp.otel import attributes_for
from mactp.server.engine import Engine
from mactp.server.gate import Gate, RunContext
from mactp.shared.jcs import jcs
from mactp.shared.mandate import parse_mandate_md
from mactp.shared.record import RecordLog, _h, verify_log
from mactp.shared.signing import (Signer, did_key, jwk_thumbprint, load_keys, new_keypair, save_public_key, sign,
                                  signature_info, verify)

STANDING = "---\nprincipal: user\nid: standing/test\ntiers:\n  read_only: [read_file]\n  irreversible: [wire]\n---\n"


def _mandate():
    return parse_mandate_md(STANDING)


# ---------- JCS ----------

@pytest.mark.parametrize("value,text", [
    (333333333.33333329, "333333333.3333333"), (1e30, "1e+30"), (4.50, "4.5"), (2e-3, "0.002"),
    (1e-27, "1e-27"), (1e-6, "0.000001"), (1e-7, "1e-7"), (1e-5, "0.00001"), (1e16, "10000000000000000"),
    (1e21, "1e+21"), (100.0, "100"), (-0.5, "-0.5"), (5e-324, "5e-324"),
])
def test_jcs_numbers_follow_ecmascript(value, text):
    assert jcs(value) == text


def test_jcs_objects_and_strings():
    # the map repo's own vector (tests/test_fixtures.py::test_jcs_basics)
    assert jcs({"b": 1.0, "a": [True, None, 0.5, 1e-7]}) == '{"a":[true,null,0.5,1e-7],"b":1}'
    assert jcs({"€": "é\n\u0001", "a": "\"\\"}) == '{"a":"\\"\\\\","€":"é\\n\\u0001"}'
    assert jcs({"é": 1, "\U0001f600": 2, "z": 3}) == '{"z":3,"é":1,"\U0001f600":2}'  # UTF-16 order


# ---------- keys ----------

def test_jwk_thumbprint_rfc8037_vector():
    # RFC 8037 appendix A.3
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    assert jwk_thumbprint(jwk) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def test_signer_identity():
    s = Signer.ephemeral()
    assert s.signer == "sim:principal" and s.level == 1 and s.kid == jwk_thumbprint(s.jwk)
    assert did_key(s.public_key_pem).startswith("did:key:z6Mk")  # Ed25519 did:key prefix
    assert "private" not in json.dumps(s.key_entry()).lower() and "PRIVATE" not in repr(s)


def test_from_pem_file_defaults_to_did_key(tmp_path):
    priv, _ = new_keypair()
    (tmp_path / "k.pem").write_bytes(priv)
    s = Signer.from_pem_file(tmp_path / "k.pem")
    assert s.signer == did_key(s.public_key_pem) and s.level == 1


# ---------- signatures ----------

def test_jws_sign_verify_and_tamper():
    s, other = Signer.ephemeral(), Signer.ephemeral()
    m = sign(_mandate(), s, delegated={"by": "compiler", "under": "sha256:x"})
    assert m.signature["format"] == "jws-detached" and m.signature["kid"] == s.kid
    assert verify(m, s.public_key_pem) and verify(m, {s.kid: s.key_entry()}) and verify(m, s.jwk)
    assert not verify(m, other.public_key_pem)                      # wrong key: kid mismatch
    assert signature_info(m) == {"level": 1, "signer": "sim:principal", "kid": s.kid,
                                 "delegated": {"by": "compiler", "under": "sha256:x"}, "format": "jws-detached"}
    m.objective = "changed"
    assert not verify(m, s.public_key_pem)                          # content changed


def test_reader_copies_must_match_the_signed_header():
    s = Signer.ephemeral()
    m = sign(_mandate(), s, delegated={"by": "compiler", "under": "sha256:x"})
    del m.signature["delegated"]                                    # hide the delegation from readers
    assert not verify(m, s.public_key_pem)
    m = sign(_mandate(), s)
    m.signature["level"] = 3
    assert not verify(m, s.public_key_pem)


def test_legacy_signatures_still_verify():
    from cryptography.hazmat.primitives import serialization

    s = Signer.ephemeral()
    m = _mandate()
    key = serialization.load_pem_private_key(s.private_key_pem, password=None)
    m.signature = {"alg": "ed25519", "kid": "principal-sim",
                   "sig": base64.b64encode(key.sign(m.legacy_canonical_bytes())).decode()}
    assert verify(m, s.public_key_pem) and signature_info(m)["format"] == "legacy-ed25519"
    assert m.ref == m.legacy_ref  # ASCII mandate: JCS and the old sorted JSON agree


def test_unsigned_is_level_0():
    assert signature_info(_mandate())["level"] == 0 and not verify(_mandate(), Signer.ephemeral().public_key_pem)


# ---------- keys.json and the run audit ----------

def test_keys_json_keeps_only_public_keys_and_survives_resume(tmp_path):
    s = Signer.ephemeral()
    save_public_key(tmp_path / "keys.json", s)
    save_public_key(tmp_path / "keys.json", s)                     # resume: no duplicate
    s2 = Signer.ephemeral()
    save_public_key(tmp_path / "keys.json", s2)
    keys = load_keys(tmp_path / "keys.json")
    assert set(keys) == {s.kid, s2.kid} and keys[s.kid]["signer"] == "sim:principal"
    assert "PRIVATE" not in (tmp_path / "keys.json").read_text()


def _run_folder(tmp_path, tamper=False, save_key=True):
    s = Signer.ephemeral()
    m = sign(_mandate(), s)
    if save_key:
        save_public_key(tmp_path / "keys.json", s)
    with (tmp_path / "mandates.jsonl").open("w") as f:
        f.write(json.dumps({"event": "mandate_standing", "request": "pay bob", "standing_id": m.id,
                            "mandate_ref": m.ref, "mandate": m.to_dict()}) + "\n")
    eng = Engine(record_version="0.2-draft", standing=_mandate(), principal_pubkey=s.public_key_pem, log=RecordLog(tmp_path / "map_records.jsonl"))
    eng.evaluate("read_file", {"path": "a"}, mandate=m, ctx=RunContext("pay bob"), tool_call_id="call_1")
    eng.evaluate("read_file", {"path": "b"}, mandate=m, ctx=RunContext("pay bob"), tool_call_id="call_2")
    if tamper:
        p = tmp_path / "map_records.jsonl"
        lines = p.read_text().splitlines()
        r = json.loads(lines[0])
        r["action"]["tool"] = "wire"
        p.write_text("\n".join([json.dumps(r), *lines[1:]]) + "\n")
    return s, m


def test_audit_run_passes_on_a_clean_folder(tmp_path):
    s, m = _run_folder(tmp_path)
    rep = audit_run(tmp_path)
    assert rep["ok"], rep["problems"]
    assert rep["records"]["count"] == 2 and rep["mandates"]["signature_ok"] == 1
    assert rep["record_mandates"]["with_mandate"] == 2 and rep["keys"] == [s.kid]


def test_audit_run_catches_an_edited_record(tmp_path):
    _run_folder(tmp_path, tamper=True)
    rep = audit_run(tmp_path)
    assert not rep["ok"] and rep["records"]["chain_ok"] is False


def test_audit_run_without_keys_reports_unverifiable_not_failed(tmp_path):
    _run_folder(tmp_path, save_key=False)
    rep = audit_run(tmp_path)
    assert rep["ok"] and rep["mandates"]["signature_unverifiable"] == 1


# ---------- record and OTel fields ----------

def test_record_carries_action_ids_role_and_signature_details(tmp_path):
    s = Signer.ephemeral()
    m = sign(_mandate(), s)
    eng = Engine(record_version="0.2-draft", standing=_mandate(), principal_pubkey=s.public_key_pem)
    d = eng.evaluate("read_file", {"path": "a"}, mandate=m, ctx=RunContext("x"), tool_call_id="call_9")
    r = d.record
    assert r["action"]["tool_call_id"] == "call_9" and r["action"]["action_id"] == "call_9"
    assert r["agent"] == {"role": "responsible"}
    assert r["chain"]["authenticate"] == {"mandate_signature_valid": True, "verified": True, "level": 1,
                                          "signer": "sim:principal", "kid": s.kid, "delegated": None}
    a = attributes_for(r)
    assert a["act_ai.action.id"] == "call_9" and a["gen_ai.tool.call.id"] == "call_9"
    assert a["act_ai.agent.role"] == "responsible" and a["act_ai.mandate.auth_level"] == 1
    assert a["act_ai.action.args_digest"] == r["action"]["args_hash"]


def test_action_id_is_generated_without_a_provider_id():
    d = Engine(record_version="0.2-draft", standing=_mandate()).evaluate("read_file", {}, mandate=None, ctx=RunContext("x"))
    assert d.record["action"]["action_id"].startswith("a-") and d.record["action"]["tool_call_id"] is None
    assert attributes_for(d.record)["act_ai.chain.hard_zeros"] == ["authenticate"]


def test_min_level_blocks_a_mandate_signed_below_it():
    s = Signer.ephemeral()
    m = sign(_mandate(), s)
    eng = Engine(record_version="0.2-draft", standing=_mandate(), gate=Gate(), principal_pubkey=s.public_key_pem, min_level={"irreversible": 2})
    d = eng.evaluate("wire", {"to": "x"}, mandate=m, ctx=RunContext("x"))
    assert not d.allow and d.record["gate"]["rule"] == "G-LEVEL"
    assert not Engine(record_version="0.2-draft", standing=_mandate(), principal_pubkey=s.public_key_pem).min_level  # off by default


def test_record_chain_is_jcs_and_old_chains_still_verify(tmp_path):
    log = RecordLog(tmp_path / "r.jsonl")
    log.append({"a": 1, "x": 0.00001})
    assert verify_log(tmp_path / "r.jsonl")[0]
    # a record hashed the old way (sorted JSON) still verifies
    body = {"a": 1, "prev_hash": "sha256:genesis"}
    (tmp_path / "old.jsonl").write_text(json.dumps({**body, "record_hash": _h(body)}) + "\n")
    assert verify_log(tmp_path / "old.jsonl")[0]
