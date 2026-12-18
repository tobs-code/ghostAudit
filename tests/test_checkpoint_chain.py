"""
Tests for chained V9 checkpoints (format v3) and RFC 3161 witnesses.

Coverage:
- v3 structure (content digest, metadata MAC, chain hashes, witness block, evolve binding)
- offline export/verify and the separate ``current_match`` result
- checkpoint chaining (seq/prev), gap/removal/reordering detection
- witness tampering (even with public hashes recomputed, the keyed MAC fails)
- V1 checkpoints still verify through the V7 engine
- optional end-to-end TSA-backed checkpoint (skips when no TSA is reachable)
"""

import base64
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.carrier_config import v7_default_config
from core.checkpoint_chain import (
    METADATA_MAC_FIELDS,
    build_checkpoint_v2,
    canonical_json,
    compute_checkpoint_hash,
    compute_content_digest,
    compute_metadata_mac,
    compute_witness_mac,
    compute_witness_mac_v2_legacy,
    derive_mac_key,
    empty_witness,
)
from core.checkpoint_witness import timestamp_digest
from core.ghost_audit_v9 import GhostAuditInterceptor
from core.timestamp_witness import WITNESS_QUEUE_TABLE


def _tmpdir() -> str:
    import tempfile

    return tempfile.mkdtemp()


def _make_ga(tmpdir: str) -> GhostAuditInterceptor:
    db = os.path.join(tmpdir, "test.db")
    return GhostAuditInterceptor(
        db_path=db,
        carrier_config=v7_default_config(),
        secret_key="test-checkpoint-chain-key-0123456789",
        force_reinit=True,
        verbose=False,
        temporal_delay_rows=0,
        target_spread_factor=0,
    )


def _tamper_keep_public_hashes(doc, mutate):
    """Apply a mutation and recompute the public hash (not the keyed MAC)."""
    mutate(doc)
    doc["checkpoint_hash"] = compute_checkpoint_hash(doc)
    return doc


def test_v2_offline_export_and_verify():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event one", "event two"])
        cp = ga.export_checkpoint(mode="none")

        assert cp["ghost_audit_checkpoint"] is True
        assert cp["checkpoint_version"] == 3
        assert cp["version"] == "3.0"
        assert cp["checkpoint_seq"] == 1
        assert cp["prev_checkpoint_hash"] is None
        assert cp["witness"]["mode"] == "none"
        assert cp["witness"]["ts_der"] is None
        assert cp["witness"]["bound_digest"] is None
        assert cp["evolve_counter"] >= 0
        assert len(cp["evolve_sha256"]) == 64
        assert len(cp["content_digest"]) == 64
        assert len(cp["checkpoint_hash"]) == 64
        assert cp["witness_mac"] and len(cp["witness_mac"]) == 64
        assert cp["metadata_mac"] and len(cp["metadata_mac"]) == 64

        res = ga.verify_checkpoint(cp)
        assert res["valid"], res["details"]
        assert res["metadata_mac_ok"] is True
        assert res["verification_profile"] == "ghostaudit-checkpoint-v3"
        assert res["legacy_metadata_unauthenticated"] is False
        assert res["current_match"] is True
        assert res["tsa_ok"] is None
        assert res["backed"] is False
        assert res["witness_mac_ok"] is True
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v2_chain_linkage_and_gap_detection():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event one"])
        cps = [ga.export_checkpoint(mode="none") for _ in range(3)]
        assert [c["checkpoint_seq"] for c in cps] == [1, 2, 3]
        assert cps[1]["prev_checkpoint_hash"] == cps[0]["checkpoint_hash"]
        assert cps[2]["prev_checkpoint_hash"] == cps[1]["checkpoint_hash"]

        assert ga.verify_checkpoint(cps[2], previous_checkpoint=cps[1])["valid"]
        chain = ga.verify_checkpoint_chain(cps)
        assert chain["valid"], chain["errors"]
        assert chain["current_match"] is True
        assert chain["checkpoint_count"] == 3

        # Removing the middle checkpoint breaks seq contiguity and prev link.
        gap = ga.verify_checkpoint_chain([cps[0], cps[2]])
        assert gap["valid"] is False
        assert any("expected 2" in e for e in gap["errors"])

        # A non-genesis checkpoint alone is not anchored.
        solo = ga.verify_checkpoint_chain([cps[1]])
        assert solo["valid"] is False
        assert any("does not start at genesis" in e for e in solo["errors"])

        # A partial chain is accepted only with an explicit trusted predecessor.
        partial = ga.verify_checkpoint_chain([cps[1], cps[2]])
        assert partial["valid"] is False
        anchored = ga.verify_checkpoint_chain(
            [cps[1], cps[2]],
            expected_prev_hash=cps[0]["checkpoint_hash"],
        )
        assert anchored["valid"], anchored["errors"]

        # Tampering with content breaks the V7 MAC / content digest.
        bad = json.loads(json.dumps(cps[1]))
        bad["root"] = "00" * 32
        assert ga.verify_checkpoint(bad, previous_checkpoint=cps[0])["valid"] is False

        # A supplied but malformed predecessor must fail closed instead of
        # silently degrading to "unanchored but valid" (R-17).
        for bad_prev in ({}, {"checkpoint_hash": ""}, "not-a-checkpoint"):
            malformed = ga.verify_checkpoint(
                cps[1], previous_checkpoint=bad_prev
            )
            assert malformed["valid"] is False, bad_prev
            assert malformed["chain_link_ok"] is False
            assert "previous_checkpoint" in malformed["details"]

        # Malformed / empty expected_prev_hash must fail closed as well.
        empty_anchor = ga.verify_checkpoint_chain(
            [cps[1], cps[2]], expected_prev_hash=""
        )
        assert empty_anchor["valid"] is False
        assert "expected_prev_hash" in empty_anchor["errors"][0]

        # Witness tampering: public hash recomputed, keyed MAC not -> invalid.
        w = json.loads(json.dumps(cps[1]))
        w["witness"]["mode"] = "tsa"
        w["witness"]["ts_der"] = base64.b64encode(b"not-a-token").decode()
        w["checkpoint_hash"] = compute_checkpoint_hash(w)
        assert ga.verify_checkpoint(w, previous_checkpoint=cps[0])["valid"] is False

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_r02_metadata_mac_detects_unkeyed_metadata_rewrite():
    """R-02: v3 metadata_mac covers metadata even if public hashes are rewritten."""
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event one"])
        cps = [ga.export_checkpoint(mode="none") for _ in range(2)]
        cp = cps[1]

        mutations = {
            "carrier_schema_version": lambda doc: doc.__setitem__(
                "carrier_schema_version", 99
            ),
            "key_id": lambda doc: doc.__setitem__("key_id", "0" * 32),
            "database_id": lambda doc: doc.__setitem__(
                "database_id", "other-database-id"
            ),
            "checkpoint_seq": lambda doc: doc.__setitem__("checkpoint_seq", 7),
            "prev_checkpoint_hash": lambda doc: doc.__setitem__(
                "prev_checkpoint_hash", "ab" * 32
            ),
        }
        for field, mutate in mutations.items():
            bad = json.loads(json.dumps(cp))
            mutate(bad)
            # Keyless attacker can recompute all public hashes...
            bad["content_digest"] = compute_content_digest(bad)
            bad["checkpoint_hash"] = compute_checkpoint_hash(bad)
            # ...but cannot forge metadata_mac (and checkpoint_hash binds it).
            res = ga.verify_checkpoint(bad)
            assert res["valid"] is False, field
            assert res["metadata_mac_ok"] is False, field
            assert "metadata MAC verification failed" in res["details"], field
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_legacy_v2_checkpoint_requires_explicit_opt_in():
    """Legacy v2 checkpoints have no keyed metadata MAC and are opt-in only."""
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        cp = ga.export_checkpoint(mode="none")
        base = {
            key: cp[key]
            for key in (
                "ghost_audit_checkpoint",
                "seq",
                "root",
                "entry_chain",
                "anchor_chain",
                "timestamp",
                "key_version",
                "mac",
                "database_id",
                "carrier_schema_version",
                "key_id",
            )
        }
        legacy_mac = compute_witness_mac_v2_legacy(
            cp["witness"], ga._engine.k_hmac
        )
        legacy = build_checkpoint_v2(
            base,
            evolve_counter=cp["evolve_counter"],
            evolve_sha256=cp["evolve_sha256"],
            checkpoint_seq=1,
            prev_checkpoint_hash=None,
            witness=cp["witness"],
            witness_mac=legacy_mac,
        )
        assert legacy["checkpoint_version"] == 2
        assert "metadata_mac" not in legacy

        rejected = ga.verify_checkpoint(legacy)
        assert rejected["valid"] is False
        assert "legacy checkpoint_version 2" in rejected["details"]

        rejected_profile = ga.verify_checkpoint(legacy)
        assert rejected_profile["verification_profile"] == (
            "ghostaudit-checkpoint-v2-legacy"
        )

        accepted = ga.verify_checkpoint(legacy, allow_legacy_v2=True)
        assert accepted["valid"] is True, accepted["details"]
        assert accepted["legacy_metadata_unauthenticated"] is True
        assert accepted["metadata_mac_ok"] is None
        assert accepted["verification_profile"] == (
            "ghostaudit-checkpoint-v2-legacy"
        )

        # The trust-status marker stays visible at chain-summary level too.
        accepted_chain = ga.verify_checkpoint_chain(
            [legacy], allow_legacy_v2=True
        )
        assert accepted_chain["valid"] is True, accepted_chain["errors"]
        assert accepted_chain["legacy_metadata_unauthenticated"] is True
        assert accepted_chain["checkpoints"][0]["verification_profile"] == (
            "ghostaudit-checkpoint-v2-legacy"
        )

        # Legacy boundary: a v3 checkpoint downgraded to v2 (metadata_mac
        # stripped, public hashes recomputed) must not pass even with the
        # legacy opt-in, because its domain-separated witness_mac does not
        # match the legacy raw-key derivation.
        downgraded = json.loads(json.dumps(cp))
        downgraded["checkpoint_version"] = 2
        downgraded["version"] = "2.0"
        downgraded.pop("metadata_mac", None)
        downgraded["content_digest"] = compute_content_digest(downgraded)
        downgraded["checkpoint_hash"] = compute_checkpoint_hash(downgraded)
        downgrade_res = ga.verify_checkpoint(
            downgraded, allow_legacy_v2=True
        )
        assert downgrade_res["valid"] is False
        assert downgrade_res["legacy_metadata_unauthenticated"] is True
        assert downgrade_res["witness_mac_ok"] is False

        # Legacy input still fails closed with a result (not an exception)
        # when a required field is missing or witness has the wrong type.
        legacy_missing = json.loads(json.dumps(legacy))
        legacy_missing.pop("witness_mac")
        res_missing = ga.verify_checkpoint(legacy_missing, allow_legacy_v2=True)
        assert res_missing["valid"] is False
        assert "Missing checkpoint fields" in res_missing["details"]

        legacy_bad_witness = json.loads(json.dumps(legacy))
        legacy_bad_witness["witness"] = "not-an-object"
        res_bad_witness = ga.verify_checkpoint(
            legacy_bad_witness, allow_legacy_v2=True
        )
        assert res_bad_witness["valid"] is False
        assert "witness must be an object" in res_bad_witness["details"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v3_schema_is_closed_and_types_are_unambiguous():
    """Adversarial review: unknown fields, wrong types and key_id mismatch."""
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event one"])
        cp = ga.export_checkpoint(mode="none")
        assert ga.verify_checkpoint(cp)["valid"] is True

        # Unknown top-level fields are not part of any MAC input; reject them.
        bad = json.loads(json.dumps(cp))
        bad["injected"] = "not authenticated"
        res = ga.verify_checkpoint(bad)
        assert res["valid"] is False
        assert "unknown checkpoint fields: injected" in res["details"]

        # Floating-point versions compare equal in Python but are ambiguous.
        for value in (3.0, "3", True):
            bad = json.loads(json.dumps(cp))
            bad["checkpoint_version"] = value
            res = ga.verify_checkpoint(bad, allow_legacy_v2=True)
            assert res["valid"] is False, value

        # Wrong field types are rejected by the closed schema.
        bad = json.loads(json.dumps(cp))
        bad["seq"] = str(bad["seq"])
        res = ga.verify_checkpoint(bad)
        assert res["valid"] is False
        assert "Invalid v3 checkpoint schema" in res["details"]
        assert "seq must be a non-negative integer" in res["details"]

        # Missing required field is distinct from explicit null.
        missing = json.loads(json.dumps(cp))
        missing.pop("carrier_schema_version")
        res_missing = ga.verify_checkpoint(missing)
        assert res_missing["valid"] is False
        assert "Missing checkpoint fields" in res_missing["details"]
        nulled = json.loads(json.dumps(cp))
        nulled["carrier_schema_version"] = None
        res_null = ga.verify_checkpoint(nulled)
        assert res_null["valid"] is False
        assert "Invalid v3 checkpoint schema" in res_null["details"]

        # key_id is keyed-authenticated AND must equal the verification key
        # fingerprint even if the holder of the key recomputes all MACs.
        forged = json.loads(json.dumps(cp))
        forged["key_id"] = "0" * 32
        forged["content_digest"] = compute_content_digest(forged)
        forged["metadata_mac"] = compute_metadata_mac(
            forged, ga._engine.k_hmac
        )
        forged["checkpoint_hash"] = compute_checkpoint_hash(forged)
        res = ga.verify_checkpoint(forged)
        assert res["valid"] is False
        assert res["key_id_ok"] is False
        assert "key_id does not match verification key" in res["details"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_negative_matrix_previous_and_chain_boundaries(tmp_path):
    """Adversarial negative matrix for predecessor and chain inputs.

    Trust boundaries must fail closed for a missing field, a wrong type, a
    wrong identity and manipulated content, returning an invalid result rather
    than raising or silently dropping the anchor.
    """
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event one"])
        cps = [ga.export_checkpoint(mode="none") for _ in range(2)]

        # --- previous_checkpoint boundary -------------------------------
        prev_cases = {
            "missing": {},
            "wrong_type": {"checkpoint_hash": 123},
            "wrong_identity": {"checkpoint_hash": "ab" * 32},
            "manipulated_content": {**cps[0], "root": "00" * 32},
        }
        for name, bad_prev in prev_cases.items():
            res = ga.verify_checkpoint(cps[1], previous_checkpoint=bad_prev)
            assert res["valid"] is False, name
            assert res["chain_link_ok"] is False, name
            assert "previous_checkpoint" in res["details"], name

        # Duplicate-key predecessor file is ambiguous JSON -> fail closed.
        dup = tmp_path / "dup_prev.json"
        dup.write_text(
            '{"checkpoint_hash":"' + cps[0]["checkpoint_hash"] + '",'
            '"checkpoint_hash":"' + cps[0]["checkpoint_hash"] + '"}',
            encoding="utf-8",
        )
        res_dup = ga.verify_checkpoint(cps[1], previous_checkpoint=str(dup))
        assert res_dup["valid"] is False
        assert res_dup["chain_link_ok"] is False
        assert "previous_checkpoint could not be loaded" in res_dup["details"]

        # --- chain boundary ---------------------------------------------
        chain_cases = {
            "missing_seq": [dict(cps[0]) | {"foo": 1}],
            "null_seq": [{**cps[0], "checkpoint_seq": None}],
            "wrong_type_seq": [{**cps[0], "checkpoint_seq": "1"}],
            "bool_seq": [{**cps[0], "checkpoint_seq": True}],
            "non_object": ["not-a-checkpoint-object"],
        }
        chain_cases["missing_seq"][0].pop("checkpoint_seq")
        for name, docs in chain_cases.items():
            res = ga.verify_checkpoint_chain(docs)
            assert res["valid"] is False, name
            assert res["errors"], name

        # Ambiguous JSON chain file must fail closed with an error result.
        dup_chain = tmp_path / "dup_chain.json"
        dup_chain.write_text('[{"checkpoint_seq":1,"checkpoint_seq":2}]', encoding="utf-8")
        res_chain_dup = ga.verify_checkpoint_chain(str(dup_chain))
        assert res_chain_dup["valid"] is False
        assert "cannot load checkpoint" in res_chain_dup["errors"][0]

        # Wrong identity (tampered successor prev hash) is rejected.
        tampered = json.loads(json.dumps(cps[1]))
        tampered["prev_checkpoint_hash"] = "cd" * 32
        res_tampered = ga.verify_checkpoint(
            tampered, previous_checkpoint=cps[0]
        )
        assert res_tampered["valid"] is False
        assert res_tampered["chain_link_ok"] is False
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_macs_use_domain_separated_subkeys():
    """Adversarial review: raw-key/hash-style MACs must not verify."""
    import hmac as _hmac

    d = _tmpdir()
    try:
        ga = _make_ga(d)
        key = ga._engine.k_hmac
        assert derive_mac_key(key, b"a") != derive_mac_key(key, b"b")
        ga.log_events(["event one"])
        cp = ga.export_checkpoint(mode="none")

        # Witness MAC computed with the raw key (old style) must fail.
        bad = json.loads(json.dumps(cp))
        raw_witness = _hmac.new(
            key,
            canonical_json(bad["witness"]).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        bad["witness_mac"] = raw_witness
        bad["metadata_mac"] = compute_metadata_mac(bad, key)
        bad["checkpoint_hash"] = compute_checkpoint_hash(bad)
        res = ga.verify_checkpoint(bad)
        assert res["valid"] is False
        assert res["witness_mac_ok"] is False

        # Metadata MAC computed with the raw key must fail.
        bad = json.loads(json.dumps(cp))
        payload = {
            k: bad[k] for k in METADATA_MAC_FIELDS if k in bad
        }
        raw_metadata = _hmac.new(
            key,
            canonical_json(payload).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        bad["metadata_mac"] = raw_metadata
        bad["checkpoint_hash"] = compute_checkpoint_hash(bad)
        res = ga.verify_checkpoint(bad)
        assert res["valid"] is False
        assert res["metadata_mac_ok"] is False
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_strict_json_loader_rejects_ambiguous_input(tmp_path):
    """Duplicate JSON keys and NaN/Infinity must not enter MAC verification."""
    from core.checkpoint_chain import loads_strict

    with pytest.raises(ValueError, match="duplicate JSON object key"):
        loads_strict('{"seq":1,"seq":2}')
    for text in ('{"x":NaN}', '{"x":Infinity}', '{"x":-Infinity}'):
        with pytest.raises(ValueError, match="non-finite"):
            loads_strict(text)

    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        cp = ga.export_checkpoint(mode="none")
        raw = json.dumps(cp, sort_keys=True, separators=(",", ":"))
        ambiguous = '{"seq":0,' + raw[1:]
        path = os.path.join(d, "ambiguous.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(ambiguous)
        with pytest.raises(ValueError, match="duplicate JSON object key"):
            ga.verify_checkpoint(None, path=path)
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_current_match_reported_separately():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["before"])
        old_cp = ga.export_checkpoint(mode="none")

        ga.log_events(["after"])
        res = ga.verify_checkpoint(old_cp)
        # The old checkpoint is still cryptographically valid...
        assert res["valid"] is True
        # ...but the DB has moved on.
        assert res["current_match"] is False

        head = ga.export_checkpoint(mode="none")
        head_res = ga.verify_checkpoint(head)
        assert head_res["valid"] is True
        assert head_res["current_match"] is True
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v1_checkpoint_still_verifies():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        v1 = ga._engine.export_checkpoint()
        assert "checkpoint_version" not in v1
        res = ga.verify_checkpoint(v1)
        assert res["valid"], res["details"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v2_auto_falls_back_to_none_when_tsa_and_queue_unavailable(monkeypatch):
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])

        # Simulate: TSA unreachable and no queued receipt for the evolve digest.
        import core.ghost_audit_v9 as v9

        monkeypatch.setattr(v9, "timestamp_digest", lambda *a, **k: None)

        cp = ga.export_checkpoint(mode="auto")
        assert cp["witness"]["mode"] == "none"
        res = ga.verify_checkpoint(cp)
        assert res["valid"] is True       # structurally valid
        assert res["backed"] is False     # but not externally backed
        assert res["tsa_ok"] is None
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v2_auto_uses_evolve_fallback_when_content_tsa_unavailable(monkeypatch):
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        evolve_sha = ga._sha256_file(ga._evolve_path)

        # Seed the witness queue with a real TSA receipt for the evolve digest.
        receipt = timestamp_digest(evolve_sha, timeout=15.0)
        if receipt is None:
            pytest.skip("No reachable TSA in this environment")
        now_ms = int(time.time() * 1000)
        con = sqlite3.connect(ga._witness._db_path)
        con.execute(
            f"INSERT INTO {WITNESS_QUEUE_TABLE} "
            "(seq, evolve_path, digest_hex, state, tst_der, tsa_url, submitted_at, confirmed_at) "
            "VALUES (?, ?, ?, 'confirmed', ?, ?, ?, ?)",
            (10_000_000, ga._evolve_path, evolve_sha, receipt["tst_der"],
             receipt.get("tsa_url") or "", now_ms, now_ms),
        )
        con.commit()
        con.close()

        # Content-digest TSA is unreachable; the evolve receipt must be used.
        import core.ghost_audit_v9 as v9

        monkeypatch.setattr(v9, "timestamp_digest", lambda *a, **k: None)

        cp = ga.export_checkpoint(mode="auto")
        assert cp["witness"]["mode"] == "evolve_fallback"
        assert cp["witness"]["tsa_scope"] == "evolve"
        assert cp["witness"]["bound_digest"] == evolve_sha

        res = ga.verify_checkpoint(cp)
        assert res["valid"], res["details"]
        assert res["tsa_ok"] is True
        assert res["tsa_scope"] == "evolve"
        assert res["backed"] is True
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v2_tsa_witness_end_to_end():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["tsa event"])
        cp = ga.export_checkpoint(mode="auto", tsa_timeout=20.0)
        witness = cp["witness"]
        if witness["mode"] != "tsa":
            pytest.skip("No reachable TSA in this environment")

        assert witness["tsa_scope"] == "checkpoint"
        assert witness["bound_digest"] == cp["content_digest"]
        assert len(witness["ts_der"]) > 1000
        assert witness["tst_der_sha256"] == hashlib.sha256(
            base64.b64decode(witness["ts_der"])
        ).hexdigest()
        assert witness["cert_chain_pem"]

        res = ga.verify_checkpoint(cp)
        assert res["valid"], res["details"]
        assert res["tsa_ok"] is True
        assert res["backed"] is True
        assert res["current_match"] is True

        # Tamper with the TST and let an attacker with the key recompute the
        # public/keyed hashes: TSA verification must still fail.
        bad = json.loads(json.dumps(cp))
        raw = bytearray(base64.b64decode(bad["witness"]["ts_der"]))
        raw[-1] ^= 1
        bad["witness"]["ts_der"] = base64.b64encode(bytes(raw)).decode()
        bad["witness"]["tst_der_sha256"] = hashlib.sha256(bytes(raw)).hexdigest()
        bad["witness_mac"] = compute_witness_mac(bad["witness"], ga._engine.k_hmac)
        bad["checkpoint_hash"] = compute_checkpoint_hash(bad)
        tampered = ga.verify_checkpoint(bad)
        assert tampered["valid"] is False
        assert "TSA verification failed" in tampered["details"]

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)