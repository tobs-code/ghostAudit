"""
Tests for chained V9 checkpoints (format v2) and RFC 3161 witnesses.

Coverage:
- v2 structure (content digest, chain hashes, witness block, evolve binding)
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
    compute_checkpoint_hash,
    compute_witness_mac,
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
        assert cp["checkpoint_version"] == 2
        assert cp["version"] == "2.0"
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

        res = ga.verify_checkpoint(cp)
        assert res["valid"], res["details"]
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

        # Tampering with content breaks the V7 MAC / content digest.
        bad = json.loads(json.dumps(cps[1]))
        bad["root"] = "00" * 32
        assert ga.verify_checkpoint(bad, previous_checkpoint=cps[0])["valid"] is False

        # Witness tampering: public hash recomputed, keyed MAC not -> invalid.
        w = json.loads(json.dumps(cps[1]))
        w["witness"]["mode"] = "tsa"
        w["witness"]["ts_der"] = base64.b64encode(b"not-a-token").decode()
        w["checkpoint_hash"] = compute_checkpoint_hash(w)
        assert ga.verify_checkpoint(w, previous_checkpoint=cps[0])["valid"] is False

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