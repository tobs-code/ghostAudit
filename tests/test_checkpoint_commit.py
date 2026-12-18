"""
Crash-safety and conflict tests for the V2 checkpoint commit protocol.

Coverage (B1/B2/B3):
* sidecar commit, intent cleanup, default checkpoint paths
* crash after sidecar but before intent removal (duplicate pending)
* crash after checkpoint file but before sidecar (auto-adopt after full validation)
* crash before checkpoint publish (discard uncommitted intent, seq reuse allowed)
* crash before intent (nothing written)
* duplicate pending requires matching transaction_id / head file
* tampered pending candidate is rejected (MAC/validity, not just public hashes)
* existing checkpoint paths are never overwritten (identical = no-op, else conflict)
* ChainAdvanced when the head moves during the TSA window
* cross-process lock (busy, release after normal exit and after hard kill)
* lock file stability and the exact single-byte lock region (Windows)
* verification is read-only (no implicit recovery)
* explicit reset with backup and pending refusal
* corrupt sidecar/pending is a hard error, never a silent reset
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core import checkpoint_commit as commit_mod
from core.carrier_config import v7_default_config
from core.checkpoint_chain import (
    compute_content_digest,
    compute_checkpoint_hash,
    compute_witness_mac,
)
from core.checkpoint_commit import (
    ChainAdvanced,
    ChainStateConflict,
    ChainStateCorrupt,
    new_pending_intent,
    recover_chain_state,
    reset_chain_state,
)
from core.ghost_audit_v9 import GhostAuditInterceptor


class SimulatedCrash(BaseException):
    """BaseException so production best-effort handlers do not swallow it."""


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tmpdir() -> str:
    import tempfile

    return tempfile.mkdtemp()


def _make_ga(tmpdir: str, name: str = "test.db") -> GhostAuditInterceptor:
    return GhostAuditInterceptor(
        db_path=os.path.join(tmpdir, name),
        carrier_config=v7_default_config(),
        secret_key="test-checkpoint-commit-key-0123456789",
        force_reinit=True,
        verbose=False,
        temporal_delay_rows=0,
        target_spread_factor=0,
    )


def _state_path(tmpdir: str) -> str:
    return os.path.join(tmpdir, "chain.json")


def _pending_path(state_path: str) -> str:
    return state_path + ".pending"


def _lock_path(state_path: str) -> str:
    return state_path + ".lock"


def _read_json(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_json(path: str, obj) -> None:
    commit_mod.atomic_write_json(path, obj)


def _sidecar(state_path: str) -> dict:
    return _read_json(state_path)


def _validator(ga: GhostAuditInterceptor):
    return lambda doc: ga._validate_commit_candidate(doc, None)


def _export(ga, path: str, state_path: str, **kwargs):
    kwargs.setdefault("mode", "none")
    kwargs.setdefault("chain_state_path", state_path)
    return ga.export_checkpoint(path, **kwargs)


def _sha256_file(path: str) -> str:
    import hashlib

    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


# ---------------------------------------------------------------------------
# Happy path / default paths
# ---------------------------------------------------------------------------

def test_commit_writes_sidecar_uses_default_path_and_chains():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["one", "two"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")

        cp1 = _export(ga, cp1_path, state)
        sid = _sidecar(state)
        assert sid["schema_version"] == commit_mod.COMMIT_SCHEMA_VERSION
        assert sid["last_seq"] == 1
        assert sid["last_checkpoint_hash"] == cp1["checkpoint_hash"]
        assert sid["last_content_digest"] == cp1["content_digest"]
        assert sid["last_path"] == os.path.abspath(cp1_path)
        assert sid.get("last_transaction_id")
        assert not os.path.exists(_pending_path(state))
        assert _read_json(cp1_path) == cp1

        cp2 = _export(ga, os.path.join(d, "cp2.json"), state)
        assert cp2["checkpoint_seq"] == 2
        assert cp2["prev_checkpoint_hash"] == cp1["checkpoint_hash"]

        # Default path when no explicit path is given (content-addressed name).
        cp3 = ga.export_checkpoint(mode="none", chain_state_path=state)
        default_path = f"{state}.{cp3['checkpoint_hash'][:16]}.json"
        assert cp3["checkpoint_seq"] == 3
        assert os.path.exists(default_path)
        assert _read_json(default_path) == cp3

        chain = ga.verify_checkpoint_chain([cp1, cp2, cp3])
        assert chain["valid"], chain["errors"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# Crash injection
# ---------------------------------------------------------------------------

def test_crash_after_sidecar_before_pending_removal_cleans_and_next_is_n_plus_2(
    monkeypatch,
):
    """Exact scenario: N+1 committed, crash before pending removal, next is N+2."""
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp3_path = os.path.join(d, "cp3.json")

        cp1 = _export(ga, cp1_path, state)

        original_remove = commit_mod._remove_pending
        armed = {"active": False}

        def flaky_remove(pending_path):
            if armed["active"]:
                raise SimulatedCrash("crash after sidecar commit, before pending removal")
            return original_remove(pending_path)

        monkeypatch.setattr(commit_mod, "_remove_pending", flaky_remove)
        armed["active"] = True
        with pytest.raises(SimulatedCrash):
            _export(ga, cp2_path, state)
        armed["active"] = False
        monkeypatch.setattr(commit_mod, "_remove_pending", original_remove)

        sid = _sidecar(state)
        assert sid["last_seq"] == 2
        assert sid["last_checkpoint_hash"] == _read_json(cp2_path)["checkpoint_hash"]
        pending_path = _pending_path(state)
        assert os.path.exists(pending_path)
        pending = _read_json(pending_path)
        assert pending["checkpoint_seq"] == 2
        assert pending["checkpoint_hash"] == sid["last_checkpoint_hash"]
        assert pending["transaction_id"] == sid["last_transaction_id"]

        cp2 = _read_json(cp2_path)
        cp2_bytes_before = _sha256_file(cp2_path)

        cp3 = _export(ga, cp3_path, state)
        assert cp3["checkpoint_seq"] == 3, "no sequence reuse after a commit"
        assert cp3["prev_checkpoint_hash"] == cp2["checkpoint_hash"]
        assert not os.path.exists(pending_path), "redundant pending was removed"
        assert _sha256_file(cp2_path) == cp2_bytes_before, "committed file not modified"
        assert _sidecar(state)["last_seq"] == 3

        chain = ga.verify_checkpoint_chain([cp1, cp2, cp3])
        assert chain["valid"], chain["errors"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_crash_after_file_before_sidecar_adopts_after_full_validation(monkeypatch):
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp3_path = os.path.join(d, "cp3.json")

        cp1 = _export(ga, cp1_path, state)

        original_write = commit_mod._write_sidecar

        def flaky_sidecar(*args, **kwargs):
            raise SimulatedCrash("crash between checkpoint file and sidecar")

        monkeypatch.setattr(commit_mod, "_write_sidecar", flaky_sidecar)
        with pytest.raises(SimulatedCrash):
            _export(ga, cp2_path, state)
        monkeypatch.setattr(commit_mod, "_write_sidecar", original_write)

        # Sidecar still on N, pending N+1, checkpoint file N+1 fully written.
        assert _sidecar(state)["last_seq"] == 1
        pending_path = _pending_path(state)
        assert os.path.exists(pending_path)
        cp2 = _read_json(cp2_path)
        assert cp2["checkpoint_seq"] == 2
        cp2_bytes_before = _sha256_file(cp2_path)

        result = recover_chain_state(state, validate_candidate=_validator(ga))
        assert result["outcome"] == "adopted"
        assert _sidecar(state)["last_seq"] == 2
        assert _sidecar(state)["last_checkpoint_hash"] == cp2["checkpoint_hash"]
        assert not os.path.exists(pending_path)
        assert _sha256_file(cp2_path) == cp2_bytes_before, "adopted file not modified"

        # The next export is N+2, built on top of the adopted N+1.
        cp3 = _export(ga, cp3_path, state)
        assert cp3["checkpoint_seq"] == 3
        assert cp3["prev_checkpoint_hash"] == cp2["checkpoint_hash"]
        chain = ga.verify_checkpoint_chain([cp1, cp2, cp3])
        assert chain["valid"], chain["errors"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_crash_before_publish_discards_uncommitted_intent_and_reuses_seq(monkeypatch):
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")

        cp1 = _export(ga, cp1_path, state)

        original_publish = commit_mod._publish_checkpoint

        def flaky_publish(*args, **kwargs):
            raise SimulatedCrash("crash after intent, before checkpoint publish")

        monkeypatch.setattr(commit_mod, "_publish_checkpoint", flaky_publish)
        with pytest.raises(SimulatedCrash):
            _export(ga, cp2_path, state)
        monkeypatch.setattr(commit_mod, "_publish_checkpoint", original_publish)

        assert _sidecar(state)["last_seq"] == 1
        pending_path = _pending_path(state)
        assert os.path.exists(pending_path)
        assert not os.path.exists(cp2_path), "no checkpoint file was published"

        # The seq was never committed; reusing it is correct.  The next export
        # must discard the pending intent and commit N+1 (seq 2 here).
        cp2 = _export(ga, cp2_path, state)
        assert cp2["checkpoint_seq"] == 2
        assert cp2["prev_checkpoint_hash"] == cp1["checkpoint_hash"]
        assert not os.path.exists(pending_path)
        assert _read_json(cp2_path)["checkpoint_seq"] == 2
        assert _sidecar(state)["last_seq"] == 2
        chain = ga.verify_checkpoint_chain([cp1, cp2])
        assert chain["valid"], chain["errors"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_crash_before_intent_writes_nothing(monkeypatch):
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        pending_path = _pending_path(state)

        cp1 = _export(ga, cp1_path, state)

        original_atomic = commit_mod.atomic_write_json

        def flaky_atomic(path, obj, **kwargs):
            if os.path.abspath(path) == os.path.abspath(pending_path):
                raise SimulatedCrash("crash before intent")
            return original_atomic(path, obj, **kwargs)

        monkeypatch.setattr(commit_mod, "atomic_write_json", flaky_atomic)
        with pytest.raises(SimulatedCrash):
            _export(ga, cp2_path, state)
        monkeypatch.setattr(commit_mod, "atomic_write_json", original_atomic)

        assert not os.path.exists(pending_path)
        assert not os.path.exists(cp2_path)
        assert _sidecar(state)["last_seq"] == 1

        cp2 = _export(ga, cp2_path, state)
        assert cp2["checkpoint_seq"] == 2
        assert _sidecar(state)["last_seq"] == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# Duplicate pending / full validation / conflicts
# ---------------------------------------------------------------------------

def test_duplicate_pending_requires_transaction_id_and_head_file(monkeypatch):
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state)
        cp2 = _export(ga, cp2_path, state)
        sid = _sidecar(state)
        pending_path = _pending_path(state)
        validator = _validator(ga)

        def make_pending(transaction_id: str) -> dict:
            return new_pending_intent(
                checkpoint_seq=2,
                checkpoint_hash=cp2["checkpoint_hash"],
                prev_checkpoint_hash=cp1["checkpoint_hash"],
                content_digest=cp2["content_digest"],
                path=cp2_path,
                timestamp=cp2["timestamp"],
                transaction_id=transaction_id,
            )

        # Same seq/hash/content, different transaction id -> conflict.
        bad_sidecar = dict(sid)
        bad_sidecar["last_transaction_id"] = "some-other-transaction"
        _write_json(state, bad_sidecar)
        _write_json(pending_path, make_pending("pending-transaction"))
        with pytest.raises(ChainStateConflict):
            recover_chain_state(state, validate_candidate=validator)
        assert os.path.exists(pending_path)
        assert _sidecar(state)["last_transaction_id"] == "some-other-transaction"

        # Restore the real sidecar, but keep a pending with another txid.
        _write_json(state, sid)
        _write_json(pending_path, make_pending("pending-transaction"))
        with pytest.raises(ChainStateConflict):
            recover_chain_state(state, validate_candidate=validator)
        assert os.path.exists(pending_path)

        # Matching txid, but the committed head file is gone -> conflict.
        _write_json(pending_path, make_pending(sid["last_transaction_id"]))
        os.remove(cp2_path)
        with pytest.raises(ChainStateConflict):
            recover_chain_state(state, validate_candidate=validator)
        assert os.path.exists(pending_path)
        assert _sidecar(state)["last_seq"] == 2

        # Restored head file + matching transaction id -> duplicate cleanup.
        _write_json(cp2_path, cp2)
        result = recover_chain_state(state, validate_candidate=validator)
        assert result["outcome"] == "duplicate_pending"
        assert not os.path.exists(pending_path)
        assert _sidecar(state)["last_seq"] == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_pending_candidate_with_wrong_seq_is_rejected():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state)
        sidecar_after_cp1 = _sidecar(state)
        cp2 = _export(ga, cp2_path, state)

        # Put the sidecar back on cp1, then create a seq-2 intent pointing at
        # cp1 whose file is actually cp1 (seq 1).  The explicit field check
        # must reject it before any adoption.
        _write_json(state, sidecar_after_cp1)
        pending = new_pending_intent(
            checkpoint_seq=2,
            checkpoint_hash=cp2["checkpoint_hash"],
            prev_checkpoint_hash=cp1["checkpoint_hash"],
            content_digest=cp2["content_digest"],
            path=cp1_path,
            timestamp=cp1["timestamp"],
            transaction_id="wrong-seq-tx",
        )
        _write_json(_pending_path(state), pending)
        with pytest.raises(commit_mod.CheckpointCandidateInvalid):
            recover_chain_state(state, validate_candidate=_validator(ga))
        assert _sidecar(state)["last_seq"] == 1
        assert os.path.exists(_pending_path(state))
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_tampered_pending_candidate_fails_full_validation_not_only_public_hash():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state)
        cp2 = _export(ga, cp2_path, state)

        # Explicit administrative reset to genesis, keeping the files.
        reset_chain_state(state, reason="tamper-test")
        assert _sidecar(state)["last_seq"] == 0

        # Tamper cp1, recompute public hashes but leave the keyed MAC stale.
        doc = _read_json(cp1_path)
        doc["root"] = ("00" if doc["root"][:2] != "00" else "11") + doc["root"][2:]
        doc["content_digest"] = compute_content_digest(doc)
        doc["checkpoint_hash"] = compute_checkpoint_hash(doc)
        # mac and witness_mac intentionally NOT recomputed
        _write_json(cp1_path, doc)

        pending = new_pending_intent(
            checkpoint_seq=1,
            checkpoint_hash=doc["checkpoint_hash"],
            prev_checkpoint_hash=None,
            content_digest=doc["content_digest"],
            path=cp1_path,
            timestamp=doc["timestamp"],
            transaction_id="tampered-tx",
        )
        _write_json(_pending_path(state), pending)

        with pytest.raises(commit_mod.CheckpointCandidateInvalid):
            recover_chain_state(state, validate_candidate=_validator(ga))
        assert _sidecar(state)["last_seq"] == 0
        assert os.path.exists(_pending_path(state))
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_tsa_witness_commit_and_adopt_requires_valid_tsa(monkeypatch):
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["tsa event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp3_path = os.path.join(d, "cp3.json")

        cp1 = _export(ga, cp1_path, state, mode="auto", tsa_timeout=20.0)
        if cp1["witness"]["mode"] != "tsa":
            pytest.skip("no reachable TSA for this test")

        original_write = commit_mod._write_sidecar

        def flaky_sidecar(*args, **kwargs):
            raise SimulatedCrash("crash between TSA-backed file and sidecar")

        monkeypatch.setattr(commit_mod, "_write_sidecar", flaky_sidecar)
        with pytest.raises(SimulatedCrash):
            _export(ga, cp2_path, state, mode="auto", tsa_timeout=20.0)
        monkeypatch.setattr(commit_mod, "_write_sidecar", original_write)

        cp2 = _read_json(cp2_path)
        assert cp2["witness"]["mode"] == "tsa"
        assert _sidecar(state)["last_seq"] == 1

        # Adoption must verify the real TSA token, not just the public hash.
        result = recover_chain_state(state, validate_candidate=_validator(ga))
        assert result["outcome"] == "adopted"
        assert _sidecar(state)["last_seq"] == 2
        assert _sidecar(state)["last_checkpoint_hash"] == cp2["checkpoint_hash"]

        cp3 = _export(ga, cp3_path, state, mode="auto", tsa_timeout=20.0)
        assert cp3["checkpoint_seq"] == 3
        assert cp3["prev_checkpoint_hash"] == cp2["checkpoint_hash"]
        chain = ga.verify_checkpoint_chain([cp1, cp2, cp3])
        assert chain["valid"], chain["errors"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_tampered_tsa_witness_is_rejected_during_adopt():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["tsa event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state, mode="auto", tsa_timeout=20.0)
        if cp1["witness"]["mode"] != "tsa":
            pytest.skip("no reachable TSA for this test")
        # Make cp2's content different from cp1's so a swapped TST cannot be
        # valid for both.
        ga.log_events(["second event"])
        cp2 = _export(ga, cp2_path, state, mode="auto", tsa_timeout=20.0)

        # Reset to genesis and swap in a different valid TST (cp1's) while
        # keeping cp2's content binding.  Public hashes/MAC are recomputed so
        # only the TSA imprint check can reject it.
        reset_chain_state(state, reason="tsa-tamper-test")
        doc = _read_json(cp2_path)
        other_ts_der = base64.b64decode(cp1["witness"]["ts_der"])
        doc["witness"]["ts_der"] = cp1["witness"]["ts_der"]
        doc["witness"]["tst_der_sha256"] = hashlib.sha256(other_ts_der).hexdigest()
        doc["witness_mac"] = compute_witness_mac(doc["witness"], ga._engine.k_hmac)
        doc["checkpoint_hash"] = compute_checkpoint_hash(doc)
        _write_json(cp2_path, doc)

        _write_json(
            state,
            {
                "schema_version": commit_mod.COMMIT_SCHEMA_VERSION,
                "last_seq": 1,
                "last_checkpoint_hash": cp1["checkpoint_hash"],
                "last_content_digest": cp1["content_digest"],
                "last_timestamp": cp1["timestamp"],
                "last_path": os.path.abspath(cp1_path),
                "last_transaction_id": "cp1-tx",
                "updated_at": _sidecar(state).get("updated_at"),
            },
        )
        _write_json(
            _pending_path(state),
            new_pending_intent(
                checkpoint_seq=2,
                checkpoint_hash=doc["checkpoint_hash"],
                prev_checkpoint_hash=cp1["checkpoint_hash"],
                content_digest=doc["content_digest"],
                path=cp2_path,
                timestamp=doc["timestamp"],
                transaction_id="tsa-swapped-tx",
            ),
        )

        with pytest.raises(commit_mod.CheckpointCandidateInvalid):
            recover_chain_state(state, validate_candidate=_validator(ga))
        assert _sidecar(state)["last_seq"] == 1
        assert os.path.exists(_pending_path(state))
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_identical_existing_checkpoint_path_is_noop_not_rewrite():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp1 = _export(ga, cp1_path, state)
        before = _sha256_file(cp1_path)
        mtime_before = os.stat(cp1_path).st_mtime_ns

        # Roll the sidecar back to genesis but keep the identical cp1 file.
        reset_chain_state(state, reason="noop-test")
        assert _sidecar(state)["last_seq"] == 0

        result = commit_mod.commit_checkpoint_locked(
            state,
            _pending_path(state),
            checkpoint=cp1,
            path=cp1_path,
            expected_seq=1,
            expected_prev_hash=None,
        )
        assert result["path"] == os.path.abspath(cp1_path)
        assert _sidecar(state)["last_seq"] == 1
        assert _sidecar(state)["last_checkpoint_hash"] == cp1["checkpoint_hash"]
        assert not os.path.exists(_pending_path(state))
        assert _sha256_file(cp1_path) == before
        assert os.stat(cp1_path).st_mtime_ns == mtime_before, "identical file rewritten"
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_export_chain_advanced_when_head_moves_during_tsa_window(monkeypatch):
    d = _tmpdir()
    try:
        import core.ghost_audit_v9 as v9

        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state)

        original_recover = v9.recover_commit_locked
        calls = {"n": 0}

        def recover_with_concurrent_commit(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:  # phase 3, after the TSA/build window
                sid = _sidecar(state)
                sid["last_seq"] = 2
                sid["last_checkpoint_hash"] = "f" * 64
                _write_json(state, sid)
            return original_recover(*args, **kwargs)

        monkeypatch.setattr(v9, "recover_commit_locked", recover_with_concurrent_commit)

        with pytest.raises(ChainAdvanced):
            _export(ga, cp2_path, state)

        assert not os.path.exists(cp2_path)
        assert not os.path.exists(_pending_path(state))
        assert _sidecar(state)["last_seq"] == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_existing_checkpoint_path_with_different_content_is_conflict():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp1 = _export(ga, cp1_path, state)
        before = _sha256_file(cp1_path)

        with pytest.raises(ChainStateConflict):
            _export(ga, cp1_path, state)  # seq 2, different content, same path

        assert _sha256_file(cp1_path) == before
        assert _sidecar(state)["last_seq"] == 1
        assert not os.path.exists(_pending_path(state))
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_chain_advanced_aborts_without_writes():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp3_new_path = os.path.join(d, "cp3.json")
        cp1 = _export(ga, cp1_path, state)
        cp2 = _export(ga, cp2_path, state)
        assert _sidecar(state)["last_seq"] == 2

        # Stale expected head: sidecar is already at 2, we try to commit seq 2
        # as if it were still 1 -> must refuse before writing intent/file.
        with pytest.raises(ChainAdvanced):
            commit_mod.commit_checkpoint_locked(
                state,
                _pending_path(state),
                checkpoint=cp2,
                path=cp3_new_path,
                expected_seq=1,
                expected_prev_hash=cp1["checkpoint_hash"],
            )
        assert not os.path.exists(cp3_new_path)
        assert not os.path.exists(_pending_path(state))
        assert _sidecar(state)["last_seq"] == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# Cross-process locking and hard-kill recovery
# ---------------------------------------------------------------------------

def _holder_script(tmpdir: str) -> str:
    script = os.path.join(tmpdir, "hold_lock.py")
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(
            "import os, sys, time\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from core.checkpoint_commit import state_lock\n"
            "state, ready, release = sys.argv[2], sys.argv[3], sys.argv[4]\n"
            "with state_lock(state, timeout=10):\n"
            "    open(ready, 'w').close()\n"
            "    while not os.path.exists(release):\n"
            "        time.sleep(0.02)\n"
        )
    return script


def _spawn_holder(repo_root: str, script: str, state: str, ready: str, release: str):
    env = os.environ.copy()
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.Popen(
        [sys.executable, script, repo_root, state, ready, release],
        cwd=repo_root,
        env=env,
    )


def _run_kill(repo_root: str, script: str, state: str, pending: str, target: str, cp_path: str, ready: str) -> int:
    env = os.environ.copy()
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.Popen(
        [sys.executable, script, repo_root, state, pending, target, cp_path, ready],
        cwd=repo_root,
        env=env,
    )
    _wait_for_file(ready)
    return proc.wait(timeout=10)


def _wait_for_file(path: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.02)


def test_cross_process_lock_is_busy_and_released_after_exit():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1 = _export(ga, os.path.join(d, "cp1.json"), state)

        script = _holder_script(d)
        ready = os.path.join(d, "ready")
        release = os.path.join(d, "release")
        holder = _spawn_holder(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), script, state, ready, release)
        try:
            _wait_for_file(ready)
            with pytest.raises(commit_mod.ChainBusy):
                ga.export_checkpoint(
                    os.path.join(d, "cp2.json"),
                    mode="none",
                    chain_state_path=state,
                    lock_timeout=1.0,
                )
            # No writes while the lock was held.
            assert _sidecar(state)["last_seq"] == 1
            assert not os.path.exists(os.path.join(d, "cp2.json"))
        finally:
            open(release, "w").close()
            assert holder.wait(timeout=10) == 0

        cp2 = ga.export_checkpoint(
            os.path.join(d, "cp2.json"), mode="none", chain_state_path=state
        )
        assert cp2["checkpoint_seq"] == 2
        assert cp2["prev_checkpoint_hash"] == cp1["checkpoint_hash"]
        assert ga.verify_checkpoint_chain([cp1, cp2])["valid"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _kill_script(tmpdir: str) -> str:
    script = os.path.join(tmpdir, "kill_commit.py")
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(
            "import json, os, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from core.checkpoint_commit import (\n"
            "    state_lock, new_pending_intent, atomic_write_json,\n"
            ")\n"
            "repo, state, pending, target, cp_path, ready = sys.argv[1:7]\n"
            "with open(cp_path, encoding='utf-8') as fh:\n"
            "    cp = json.load(fh)\n"
            "intent = new_pending_intent(\n"
            "    checkpoint_seq=cp['checkpoint_seq'],\n"
            "    checkpoint_hash=cp['checkpoint_hash'],\n"
            "    prev_checkpoint_hash=cp['prev_checkpoint_hash'],\n"
            "    content_digest=cp['content_digest'],\n"
            "    path=target,\n"
            "    timestamp=cp['timestamp'],\n"
            "    transaction_id='hard-kill-tx',\n"
            ")\n"
            "with state_lock(state, timeout=10):\n"
            "    atomic_write_json(pending, intent)\n"
            "    open(ready, 'w').close()\n"
            "    os._exit(9)  # hard kill: no cleanup, no lock release by Python\n"
        )
    return script


def test_lock_release_after_hard_kill_and_recovery_adopts():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state)

        # Administrative reset to genesis; cp1 file remains on disk.
        reset_chain_state(state, reason="kill-test-setup")
        assert _sidecar(state)["last_seq"] == 0

        script = _kill_script(d)
        ready = os.path.join(d, "ready")
        pending_path = _pending_path(state)
        returncode = _run_kill(
            REPO_ROOT, script, state, pending_path, cp1_path, cp1_path, ready
        )
        assert returncode == 9

        result = recover_chain_state(state, validate_candidate=_validator(ga))
        assert result["outcome"] == "adopted"
        assert _sidecar(state)["last_seq"] == 1
        assert _sidecar(state)["last_checkpoint_hash"] == cp1["checkpoint_hash"]
        assert not os.path.exists(pending_path)

        cp2 = _export(ga, cp2_path, state)
        assert cp2["checkpoint_seq"] == 2
        assert cp2["prev_checkpoint_hash"] == cp1["checkpoint_hash"]
        assert ga.verify_checkpoint_chain([cp1, cp2])["valid"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_lock_release_after_hard_kill_discards_intent_without_file():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        missing_path = os.path.join(d, "never_written.json")
        cp1 = _export(ga, cp1_path, state)
        reset_chain_state(state, reason="kill-test-setup-discard")
        assert _sidecar(state)["last_seq"] == 0

        script = _kill_script(d)
        ready = os.path.join(d, "ready")
        pending_path = _pending_path(state)
        returncode = _run_kill(
            REPO_ROOT, script, state, pending_path, missing_path, cp1_path, ready
        )
        assert returncode == 9

        result = recover_chain_state(state, validate_candidate=_validator(ga))
        assert result["outcome"] == "discarded_missing_file"
        assert _sidecar(state)["last_seq"] == 0
        assert not os.path.exists(pending_path)

        # The seq was never committed, so it may be reused with a new file.
        cp1_new_path = os.path.join(d, "cp1_new.json")
        cp1_new = _export(ga, cp1_new_path, state)
        assert cp1_new["checkpoint_seq"] == 1
        assert cp1_new["prev_checkpoint_hash"] is None
        assert ga.verify_checkpoint(cp1_new)["valid"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# Verification is read-only / lock file stability / reset / corruption
# ---------------------------------------------------------------------------

def test_verify_does_not_recover_or_mutate_state():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state)
        cp2 = _export(ga, cp2_path, state)

        # Create a recoverable orphan: sidecar back at cp1, pending cp2.
        sid = _sidecar(state)
        orphan_sidecar = {
            "schema_version": commit_mod.COMMIT_SCHEMA_VERSION,
            "last_seq": 1,
            "last_checkpoint_hash": cp1["checkpoint_hash"],
            "last_content_digest": cp1["content_digest"],
            "last_timestamp": cp1["timestamp"],
            "last_path": os.path.abspath(cp1_path),
            "last_transaction_id": "old-tx",
            "updated_at": sid.get("updated_at"),
        }
        _write_json(state, orphan_sidecar)
        _write_json(
            _pending_path(state),
            new_pending_intent(
                checkpoint_seq=2,
                checkpoint_hash=cp2["checkpoint_hash"],
                prev_checkpoint_hash=cp1["checkpoint_hash"],
                content_digest=cp2["content_digest"],
                path=cp2_path,
                timestamp=cp2["timestamp"],
                transaction_id="orphan-tx",
            ),
        )
        sidecar_before = _sha256_file(state)
        pending_before = _sha256_file(_pending_path(state))

        assert ga.verify_checkpoint(cp2, previous_checkpoint=cp1)["valid"]
        assert ga.verify_checkpoint_chain([cp1, cp2])["valid"]
        assert _sha256_file(state) == sidecar_before
        assert _sha256_file(_pending_path(state)) == pending_before
        assert _sidecar(state)["last_seq"] == 1
        assert os.path.exists(_pending_path(state))
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_lock_file_is_stable_and_not_replaced_with_sidecar():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1 = _export(ga, os.path.join(d, "cp1.json"), state)
        lock = _lock_path(state)
        assert lock != state
        assert os.path.getsize(lock) == 1

        before = os.stat(lock)
        cp2 = _export(ga, os.path.join(d, "cp2.json"), state)
        after = os.stat(lock)
        assert (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_size) == (
            after.st_dev,
            after.st_ino,
            after.st_mtime_ns,
            after.st_size,
        )
        assert _sidecar(state)["last_seq"] == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


@pytest.mark.skipif(os.name != "nt", reason="msvcrt byte-range locks are Windows-specific")
def test_windows_lock_region_is_exactly_one_byte_at_offset_zero():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        _export(ga, os.path.join(d, "cp1.json"), state)

        script = _holder_script(d)
        ready = os.path.join(d, "ready")
        release = os.path.join(d, "release")
        holder = _spawn_holder(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), script, state, ready, release
        )
        try:
            _wait_for_file(ready)
            import msvcrt

            lock = _lock_path(state)
            fd = os.open(lock, os.O_RDWR)
            try:
                # Ensure a second byte exists so locking it is meaningful.
                os.lseek(fd, 1, os.SEEK_SET)
                os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                with pytest.raises(OSError):
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # byte 0 held by holder
                os.lseek(fd, 1, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # byte 1 is free
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)
        finally:
            open(release, "w").close()
            assert holder.wait(timeout=10) == 0
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_reset_chain_backs_up_refuses_pending_and_restarts_seq():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp1 = _export(ga, cp1_path, state)
        cp2 = _export(ga, cp2_path, state)
        old_sidecar = _read_json(state)
        old_sidecar_bytes = _sha256_file(state)
        cp1_bytes = _sha256_file(cp1_path)
        cp2_bytes = _sha256_file(cp2_path)

        # Pending present -> explicit reset refuses (no auto-cleanup).
        _write_json(
            _pending_path(state),
            new_pending_intent(
                checkpoint_seq=3,
                checkpoint_hash="00" * 32,
                prev_checkpoint_hash=cp2["checkpoint_hash"],
                content_digest="00" * 32,
                path=os.path.join(d, "cp3.json"),
                timestamp=cp2["timestamp"],
                transaction_id="reset-block-tx",
            ),
        )
        with pytest.raises(ChainStateConflict):
            reset_chain_state(state, reason="should-fail")
        assert _sidecar(state)["last_seq"] == 2
        assert os.path.exists(_pending_path(state))

        os.remove(_pending_path(state))
        genesis = reset_chain_state(state, reason="explicit test reset")
        assert genesis["last_seq"] == 0
        assert genesis["last_checkpoint_hash"] is None
        assert genesis["reset_reason"] == "explicit test reset"
        assert genesis["previous_sidecar_backup"]
        assert os.path.exists(genesis["previous_sidecar_backup"])
        assert _sha256_file(genesis["previous_sidecar_backup"]) == old_sidecar_bytes

        cp_new = _export(ga, os.path.join(d, "cp_new.json"), state)
        assert cp_new["checkpoint_seq"] == 1
        assert cp_new["prev_checkpoint_hash"] is None
        # Old checkpoint files are untouched (still evidence, just unreferenced).
        assert _sha256_file(cp1_path) == cp1_bytes
        assert _sha256_file(cp2_path) == cp2_bytes
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_export_reset_chain_is_admin_backup_and_refuses_pending():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        cp2_path = os.path.join(d, "cp2.json")
        cp3_path = os.path.join(d, "cp3.json")
        cp1 = _export(ga, cp1_path, state)
        cp2 = _export(ga, cp2_path, state)
        old_sidecar_bytes = _sha256_file(state)
        cp1_bytes = _sha256_file(cp1_path)
        cp2_bytes = _sha256_file(cp2_path)

        # Pending present -> export-level reset refuses, no writes.
        _write_json(
            _pending_path(state),
            new_pending_intent(
                checkpoint_seq=3,
                checkpoint_hash="00" * 32,
                prev_checkpoint_hash=cp2["checkpoint_hash"],
                content_digest="00" * 32,
                path=os.path.join(d, "cp3.json"),
                timestamp=cp2["timestamp"],
                transaction_id="reset-block-tx",
            ),
        )
        with pytest.raises(ChainStateConflict):
            ga.export_checkpoint(
                cp3_path,
                mode="none",
                chain_state_path=state,
                reset_chain=True,
                reset_reason="should-fail",
            )
        assert _sidecar(state)["last_seq"] == 2
        assert os.path.exists(_pending_path(state))
        assert not os.path.exists(cp3_path)

        os.remove(_pending_path(state))
        cp3 = ga.export_checkpoint(
            cp3_path,
            mode="none",
            chain_state_path=state,
            reset_chain=True,
            reset_reason="explicit test reset",
        )
        assert cp3["checkpoint_seq"] == 1
        assert cp3["prev_checkpoint_hash"] is None
        sid = _sidecar(state)
        assert sid["last_seq"] == 1
        assert sid["reset_reason"] == "explicit test reset"
        assert sid["previous_sidecar_backup"]
        assert _sha256_file(sid["previous_sidecar_backup"]) == old_sidecar_bytes
        # Old checkpoint files remain untouched evidence.
        assert _sha256_file(cp1_path) == cp1_bytes
        assert _sha256_file(cp2_path) == cp2_bytes
        assert ga.verify_checkpoint(cp3)["valid"]
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_corrupt_sidecar_or_pending_is_hard_error_not_silent_reset():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event"])
        state = _state_path(d)
        cp1_path = os.path.join(d, "cp1.json")
        _export(ga, cp1_path, state)

        with open(state, "w", encoding="utf-8") as fh:
            fh.write("{ not json")
        with pytest.raises(ChainStateCorrupt):
            ga.export_checkpoint(os.path.join(d, "cp2.json"), mode="none", chain_state_path=state)
        assert open(state, encoding="utf-8").read() == "{ not json"

        # Schema 1 without the required head keys is corrupt, not genesis.
        _write_json(state, {"schema_version": 1})
        with pytest.raises(ChainStateCorrupt):
            ga.export_checkpoint(
                os.path.join(d, "cp2.json"), mode="none", chain_state_path=state
            )

        _write_json(state, {"schema_version": 1, "last_seq": 1, "last_checkpoint_hash": "ab" * 32})
        with open(_pending_path(state), "w", encoding="utf-8") as fh:
            fh.write("{}")
        with pytest.raises(ChainStateCorrupt):
            ga.export_checkpoint(os.path.join(d, "cp2.json"), mode="none", chain_state_path=state)
        assert _sidecar(state)["last_seq"] == 1
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)