"""Tests for the external append-only checkpoint anchor.

Covers the four trust-boundary properties:
1. independence metadata (database_id, schema version, TSA token binding)
2. append-only sink semantics (no overwrite, monotonic gap-free chain)
3. progress monitoring (stale / missing anchor detection)
4. verifiability against the local state, including a real local rollback
   of the database and every local sidecar.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import shutil
import tempfile
import time

import pytest

import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.carrier_config import v7_default_config
from core.checkpoint_chain import (
    canonical_json,
    compute_checkpoint_hash,
    compute_content_digest,
)
from core.checkpoint_commit import ChainStateConflict
from core.checkpoint_export import (
    AppendOnlyFileSink,
    ExternalAnchorAppendRejected,
    ExternalAnchorCorrupt,
    ExternalAnchorError,
    ExternalCheckpointSink,
    build_export_record,
    compute_record_mac,
    verify_external_anchor,
    verify_external_anchor_offline,
)
from core.ghost_audit_v9 import GhostAuditInterceptor

KEY = "external-anchor-test-key-0123456789"


def _tmpdir() -> str:
    return tempfile.mkdtemp(prefix="ga_external_anchor_")


def _make_ga(local_dir: str, *, force_reinit: bool) -> GhostAuditInterceptor:
    return GhostAuditInterceptor(
        db_path=os.path.join(local_dir, "app.db"),
        carrier_config=v7_default_config(),
        secret_key=KEY,
        force_reinit=force_reinit,
        verbose=False,
        temporal_delay_rows=0,
        target_spread_factor=0,
    )


def _snapshot(local_dir: str, backup_dir: str) -> None:
    os.makedirs(backup_dir, exist_ok=True)
    for name in os.listdir(local_dir):
        src = os.path.join(local_dir, name)
        dst = os.path.join(backup_dir, name)
        if os.path.isfile(src):
            shutil.copy2(src, dst)


def _restore(local_dir: str, backup_dir: str) -> None:
    for name in os.listdir(local_dir):
        path = os.path.join(local_dir, name)
        if os.path.isfile(path):
            os.remove(path)
    for name in os.listdir(backup_dir):
        src = os.path.join(backup_dir, name)
        dst = os.path.join(local_dir, name)
        if os.path.isfile(src):
            shutil.copy2(src, dst)


def test_external_export_contains_verification_metadata():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        ga.log_event("first event")
        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))
        record = ga.export_external_checkpoint(
            sink, os.path.join(local, "cp1.json"), mode="none"
        )

        assert record["record_type"] == "ghostaudit.external_checkpoint"
        assert record["schema_version"] == 2
        assert record["database_id"] == ga.database_id
        assert record["checkpoint_seq"] == 1
        assert record["prev_checkpoint_hash"] is None
        assert record["checkpoint_hash"] == record["checkpoint"]["checkpoint_hash"]
        assert record["checkpoint_schema_version"] == 3
        assert record["carrier_schema_version"] == ga._carrier_schema_version
        assert record["tsa_token"] == record["checkpoint"]["witness"]["ts_der"]
        assert record["checkpoint"]["database_id"] == ga.database_id
        assert record["checkpoint"]["carrier_schema_version"] == ga._carrier_schema_version
        assert len(record["record_mac"]) == 64
        assert len(record["checkpoint"]["metadata_mac"]) == 64

        stored = sink.read_all()
        assert stored == [record]
        res = verify_external_anchor(
            ga, sink, pinned_head=record["checkpoint_hash"]
        )
        assert res["valid"], res["errors"]
        assert res["stream_valid"] is True
        assert res["database_id_match"] is True
        assert res["current_match"] is True
        assert res["rollback_detected"] is False
        assert res["pinned_head_match"] is True
        assert res["healthy"] is True
        assert res["healthy_with_external_timestamp"] is False
        assert res["policy"]["require_pinned_head"] is True
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_append_only_sink_preserves_bytes_and_rejects_gaps_or_duplicates():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)

        ga.log_event("one")
        rec1 = ga.export_external_checkpoint(sink, mode="none")
        bytes_after_first = open(sink_path, "rb").read()

        ga.log_event("two")
        rec2 = ga.export_external_checkpoint(sink, mode="none")
        bytes_after_second = open(sink_path, "rb").read()
        assert bytes_after_second.startswith(bytes_after_first)
        assert len(bytes_after_second) > len(bytes_after_first)

        # Re-appending the exact same transaction is an idempotent no-op:
        # no overwrite, no duplicate line.
        sink.append(rec1)
        assert open(sink_path, "rb").read() == bytes_after_second
        assert [r["checkpoint_seq"] for r in sink.read_all()] == [1, 2]

        # Reusing a transaction_id with different content is rejected.
        conflicting = dict(rec1)
        conflicting["checkpoint_hash"] = "f" * 64
        with pytest.raises(ExternalAnchorAppendRejected):
            sink.append(conflicting)

        # A gap in the sequence is rejected as well.
        gap = build_export_record(
            {**rec2["checkpoint"], "checkpoint_seq": 4},
            database_id=ga.database_id,
            k_hmac=ga._engine.k_hmac,
        )
        with pytest.raises(ExternalAnchorAppendRejected):
            sink.append(gap)

        # The stored anchor is unchanged after rejected appends.
        assert open(sink_path, "rb").read() == bytes_after_second
        assert [r["checkpoint_seq"] for r in sink.read_all()] == [1, 2]
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_external_anchor_detects_local_db_and_sidecar_rollback():
    """Targeted security test: rollback DB + all local sidecars after export."""
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        backup = os.path.join(root, "backup")
        external = os.path.join(root, "external")
        os.makedirs(local)

        # Baseline state: one event, no checkpoint exported yet.
        ga = _make_ga(local, force_reinit=True)
        ga.log_event("baseline-event")
        ga.close()

        # Snapshot the complete local state (DB, WAL/SHM, .evolve, sidecars).
        _snapshot(local, backup)

        # New activity that is anchored externally.
        ga = _make_ga(local, force_reinit=False)
        ga.log_event("sensitive-event-after-baseline")
        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))
        record = ga.export_external_checkpoint(
            sink, os.path.join(local, "cp1.json"), mode="none"
        )
        assert record["event_seq"] == 2
        ga.close()

        # Attacker rolls back the local DB and every local sidecar to the
        # baseline snapshot.  The external sink is outside that domain.
        _restore(local, backup)

        # Local application restarts on the rolled-back state.
        ga2 = _make_ga(local, force_reinit=False)
        assert ga2.database_id == record["database_id"]

        res = verify_external_anchor(
            ga2, sink, pinned_head=record["checkpoint_hash"]
        )
        assert res["stream_valid"] is True, res["errors"]
        assert res["database_id_match"] is True
        assert res["pinned_head_match"] is True
        assert res["anchor_event_seq"] == 2
        assert res["local_event_seq"] == 1
        assert res["rollback_detected"] is True
        assert res["current_match"] is False
        assert res["healthy"] is False
        assert any("rollback" in e.lower() for e in res["errors"])
        ga2.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_external_anchor_progress_monitoring_detects_suppressed_exports():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        ga.log_event("event")
        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))

        # Missing anchor: a monitor must not treat "no export" as healthy.
        empty = verify_external_anchor(ga, sink, max_age_seconds=60)
        assert empty["valid"] is False
        assert empty["healthy"] is False
        assert any("empty" in e.lower() for e in empty["errors"])

        record = ga.export_external_checkpoint(sink, mode="none")
        pinned = record["checkpoint_hash"]
        fresh = verify_external_anchor(
            ga, sink, max_age_seconds=60, pinned_head=pinned
        )
        assert fresh["healthy"] is True

        # Simulate a long period with no new external checkpoint.
        stale = verify_external_anchor(
            ga, sink, max_age_seconds=60, now=time.time() + 3600,
            pinned_head=pinned,
        )
        assert stale["stream_valid"] is True
        assert stale["freshness_ok"] is False
        assert stale["healthy"] is False
        assert any("stale" in e.lower() for e in stale["errors"])
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_external_anchor_rejects_other_database_identity():
    root = _tmpdir()
    try:
        local_a = os.path.join(root, "a")
        local_b = os.path.join(root, "b")
        external = os.path.join(root, "external")
        os.makedirs(local_a)
        os.makedirs(local_b)

        ga_a = _make_ga(local_a, force_reinit=True)
        ga_a.log_event("a")
        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))
        rec_a = ga_a.export_external_checkpoint(sink, mode="none")
        ga_a.close()

        ga_b = _make_ga(local_b, force_reinit=True)
        ga_b.log_event("b")
        res = verify_external_anchor(
            ga_b, sink, pinned_head=rec_a["checkpoint_hash"]
        )
        assert res["valid"] is False
        assert res["database_id_match"] is False
        assert res["healthy"] is False
        assert any("database_id" in e for e in res["errors"])
        ga_b.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_shared_local_and_external_rollback_detected_by_pinned_head():
    """Rollback local DB+sidecars AND external sink to checkpoint 1.

    Both remaining states are internally consistent.  Only the independently
    pinned head from checkpoint 3 reveals the rollback.
    """
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        backup = os.path.join(root, "backup")
        external = os.path.join(root, "external")
        os.makedirs(local)

        ga = _make_ga(local, force_reinit=True)
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        ga.log_event("event-1")
        rec1 = ga.export_external_checkpoint(
            sink, os.path.join(local, "cp1.json"), mode="none"
        )
        snapshot_cp1 = open(sink_path, "rb").read()
        _snapshot(local, backup)

        ga.log_event("event-2")
        ga.export_external_checkpoint(
            sink, os.path.join(local, "cp2.json"), mode="none"
        )
        ga.log_event("event-3")
        rec3 = ga.export_external_checkpoint(
            sink, os.path.join(local, "cp3.json"), mode="none"
        )
        assert rec3["checkpoint_seq"] == 3

        # Independent monitor pins the latest head outside local DB and sink.
        pinned = {
            "checkpoint_hash": rec3["checkpoint_hash"],
            "checkpoint_seq": 3,
            "database_id": ga.database_id,
        }
        pre = verify_external_anchor(ga, sink, pinned_head=pinned)
        assert pre["healthy"] is True, pre["errors"]
        ga.close()

        # Attacker rolls back BOTH local state and external sink to cp1.
        with open(sink_path, "wb") as fh:
            fh.write(snapshot_cp1)
        _restore(local, backup)

        ga2 = _make_ga(local, force_reinit=False)
        res = verify_external_anchor(ga2, sink, pinned_head=pinned)
        assert res["stream_valid"] is True
        assert res["valid"] is True
        assert res["current_match"] is True
        assert res["anchor_head"]["checkpoint_seq"] == 1
        assert res["pinned_head_match"] is False
        assert res["anchor_rollback_detected"] is True
        assert res["healthy"] is False
        assert any("pinned head mismatch" in e for e in res["errors"])

        # Without a pin, the default policy refuses to call it healthy.
        unpinned = verify_external_anchor(ga2, sink)
        assert unpinned["pinned_head_match"] is None
        assert unpinned["healthy"] is False
        assert any("pinned head is required" in e for e in unpinned["errors"])
        ga2.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


class _FailOnceSink(ExternalCheckpointSink):
    """Sink whose append fails after the local checkpoint commit."""

    def __init__(self):
        self.calls = 0

    def append(self, record):
        self.calls += 1
        raise ExternalAnchorError("simulated transport outage")

    def read_all(self):
        return []


def test_outbox_reconciliation_and_idempotent_retry_after_restart():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        state = os.path.join(local, "chain.json")

        ga = _make_ga(local, force_reinit=True)
        ga.log_event("outbox-event")
        failing = _FailOnceSink()
        with pytest.raises(ExternalAnchorError):
            ga.export_external_checkpoint(
                failing, mode="none", chain_state_path=state
            )

        # Checkpoint commit and pending export job were written atomically
        # into the sidecar; the failed delivery left the job pending.
        sidecar = json.load(open(state, "r", encoding="utf-8"))
        assert sidecar["last_seq"] == 1
        assert len(sidecar["pending_exports"]) == 1
        pending_record = sidecar["pending_exports"][0]
        assert pending_record["transaction_id"]
        ga.close()

        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))

        # Simulate a crash after the sink accepted the append but before the
        # local outbox job could be acknowledged: the sink already has it.
        sink.append(pending_record)
        assert len(sink.read_all()) == 1

        # Restart: reconciliation retries the pending job idempotently.
        ga2 = _make_ga(local, force_reinit=False)
        result = ga2.reconcile_external_exports(sink, chain_state_path=state)
        assert result["errors"] == []
        assert result["delivered"] == [pending_record["transaction_id"]]
        assert result["pending"] == 0
        assert len(sink.read_all()) == 1
        sidecar2 = json.load(open(state, "r", encoding="utf-8"))
        assert "pending_exports" not in sidecar2

        res = verify_external_anchor(
            ga2, sink, pinned_head=pending_record["checkpoint_hash"]
        )
        assert res["healthy"] is True, res["errors"]
        ga2.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_tsa_policy_is_explicit_in_result():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        ga.log_event("policy-event")
        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))
        rec = ga.export_external_checkpoint(sink, mode="none")

        res = verify_external_anchor(
            ga, sink, pinned_head=rec["checkpoint_hash"], require_tsa=False
        )
        assert res["healthy"] is True, res["errors"]
        assert res["healthy_with_external_timestamp"] is False
        assert res["tsa_backed"] is False
        assert res["policy"]["require_tsa"] is False

        strict = verify_external_anchor(
            ga, sink, pinned_head=rec["checkpoint_hash"], require_tsa=True
        )
        assert strict["policy"]["require_tsa"] is True
        assert strict["valid"] is False
        assert strict["healthy"] is False
        assert strict["healthy_with_external_timestamp"] is False
        assert any("TSA-backed" in e for e in strict["errors"])
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_torn_tail_fails_closed_without_truncating():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        ga.log_event("torn-tail-event")
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        rec = ga.export_external_checkpoint(sink, mode="none")

        # Simulate a crash midway through appending a second JSONL record.
        partial = b'{"record_type":"ghostaudit.external'
        with open(sink_path, "ab") as fh:
            fh.write(partial)
        exact = open(sink_path, "rb").read()
        assert exact.endswith(partial)

        with pytest.raises(ExternalAnchorCorrupt):
            sink.read_all()
        res = verify_external_anchor(
            ga, sink, pinned_head=rec["checkpoint_hash"]
        )
        assert res["valid"] is False
        assert res["healthy"] is False
        assert any("not valid JSON" in e for e in res["errors"])

        # Appending refuses too (fail-closed, queued for retry) and never
        # silently truncates the torn tail.
        ga.log_event("next-event")
        with pytest.raises(ExternalAnchorError):
            ga.export_external_checkpoint(sink, mode="none")
        assert open(sink_path, "rb").read() == exact
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_external_sink_rejects_ambiguous_json():
    """Duplicate keys and NaN/Infinity are ambiguous and fail closed."""
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        key = ga._engine.k_hmac
        database_id = ga.database_id
        ga.log_event("ambiguous-json-event")
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        rec = ga.export_external_checkpoint(sink, mode="none")
        canonical = json.dumps(
            rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )

        variants = {
            "duplicate_key": '{"schema_version":2,' + canonical[1:] + "\n",
            "nan": canonical.replace(
                '"exported_at":', '"injected_nan":NaN,"exported_at":'
            ) + "\n",
            "infinity": canonical.replace(
                '"exported_at":', '"injected_inf":Infinity,"exported_at":'
            ) + "\n",
        }
        for name, payload in variants.items():
            with open(sink_path, "w", encoding="utf-8") as fh:
                fh.write(payload)
            with pytest.raises(ExternalAnchorCorrupt):
                sink.read_all()
            res = verify_external_anchor_offline(
                AppendOnlyFileSink(sink_path),
                keys=key,
                database_id=database_id,
                pinned_head=None,
                require_pinned_head=False,
            )
            assert res["stream_valid"] is False, name
            assert res["valid"] is False, name
            assert res["healthy"] is False, name
            assert any(
                "not valid JSON or is ambiguous" in e
                for e in res["errors"]
            ), (name, res["errors"])

        # Valid canonical record still verifies after restoring it.
        with open(sink_path, "w", encoding="utf-8") as fh:
            fh.write(canonical + "\n")
        restored = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=key,
            database_id=database_id,
            pinned_head=rec["checkpoint_hash"],
        )
        assert restored["healthy"] is True, restored["errors"]
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_offline_verification_without_running_installation():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        key = ga._engine.k_hmac
        database_id = ga.database_id
        ga.log_event("offline-event-1")
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        ga.export_external_checkpoint(sink, mode="none")
        ga.log_event("offline-event-2")
        rec2 = ga.export_external_checkpoint(sink, mode="none")
        ga.close()

        # A third party only has the exported stream, the archived HMAC key
        # and the pinned head.  No local DB or running GhostAudit is needed.
        archive_sink = AppendOnlyFileSink(sink_path)
        res = verify_external_anchor_offline(
            archive_sink,
            keys=key,
            database_id=database_id,
            pinned_head=rec2["checkpoint_hash"],
        )
        assert res["stream_valid"] is True, res["errors"]
        assert res["valid"] is True
        assert res["healthy"] is True
        assert res["current_match"] is None
        assert res["anchor_head"]["checkpoint_seq"] == 2
        assert res["anchor_head"]["key_id"] == rec2["key_id"]

        wrong = verify_external_anchor_offline(
            archive_sink,
            keys=b"not-the-archived-key-0123456789",
            database_id=database_id,
            pinned_head=rec2["checkpoint_hash"],
        )
        assert wrong["valid"] is False
        assert wrong["healthy"] is False
        assert any("verification failed" in e for e in wrong["errors"])
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_checkpoint_chain_remains_verifiable_after_key_rotation():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)

        ga_old = _make_ga(local, force_reinit=True)
        old_key = ga_old._engine.k_hmac
        database_id = ga_old.database_id
        ga_old.log_event("before-rotation")
        rec1 = ga_old.export_external_checkpoint(sink, mode="none")
        assert rec1["key_id"]
        ga_old.close()

        rotated = GhostAuditInterceptor(
            db_path=os.path.join(local, "app.db"),
            carrier_config=v7_default_config(),
            secret_key="external-anchor-rotated-key-9876543210",
            force_reinit=False,
            verbose=False,
            temporal_delay_rows=0,
            target_spread_factor=0,
        )
        new_key = rotated._engine.k_hmac
        assert new_key != old_key
        assert rotated.database_id == database_id
        rotated.log_event("after-rotation")
        rec2 = rotated.export_external_checkpoint(sink, mode="none")
        assert rec2["key_id"] != rec1["key_id"]
        pinned = rec2["checkpoint_hash"]

        # Online verification accepts archived keys for old checkpoints.
        online = verify_external_anchor(
            rotated, sink, pinned_head=pinned, verification_keys=[old_key]
        )
        assert online["valid"] is True, online["errors"]
        assert online["healthy"] is True

        # With both archived keys the complete historical chain verifies.
        both = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=[old_key, new_key],
            database_id=database_id,
            pinned_head=pinned,
        )
        assert both["valid"] is True, both["errors"]
        assert both["healthy"] is True

        # With only the new key the pre-rotation checkpoint cannot be
        # verified: fail closed instead of silently skipping it.
        only_new = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=[new_key],
            database_id=database_id,
            pinned_head=pinned,
        )
        assert only_new["valid"] is False
        assert only_new["healthy"] is False
        assert any("no archived verification key" in e for e in only_new["errors"])
        rotated.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_reset_chain_refuses_while_external_exports_are_pending():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        os.makedirs(local)
        state = os.path.join(local, "chain.json")
        ga = _make_ga(local, force_reinit=True)
        ga.log_event("queued-event")
        with pytest.raises(ExternalAnchorError):
            ga.export_external_checkpoint(
                _FailOnceSink(), mode="none", chain_state_path=state
            )
        with pytest.raises(ChainStateConflict) as excinfo:
            ga.export_checkpoint(
                mode="none", chain_state_path=state, reset_chain=True
            )
        assert "pending external export" in str(excinfo.value)
        sidecar = json.load(open(state, "r", encoding="utf-8"))
        assert sidecar["last_seq"] == 1
        assert len(sidecar["pending_exports"]) == 1
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_outbox_reconciles_multiple_jobs_in_order_and_is_idempotent():
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        state = os.path.join(local, "chain.json")
        ga = _make_ga(local, force_reinit=True)
        failing = _FailOnceSink()
        ga.log_event("queued-1")
        with pytest.raises(ExternalAnchorError):
            ga.export_external_checkpoint(
                failing, mode="none", chain_state_path=state
            )
        ga.log_event("queued-2")
        with pytest.raises(ExternalAnchorError):
            ga.export_external_checkpoint(
                failing, mode="none", chain_state_path=state
            )
        sidecar = json.load(open(state, "r", encoding="utf-8"))
        pending = sidecar["pending_exports"]
        assert [p["checkpoint_seq"] for p in pending] == [1, 2]
        assert pending[0]["prev_checkpoint_hash"] is None
        assert pending[1]["prev_checkpoint_hash"] == pending[0]["checkpoint_hash"]
        ga.close()

        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))
        ga2 = _make_ga(local, force_reinit=False)
        result = ga2.reconcile_external_exports(sink, chain_state_path=state)
        assert result["errors"] == []
        assert result["pending"] == 0
        assert result["delivered"] == [p["transaction_id"] for p in pending]
        stored = sink.read_all()
        assert [r["checkpoint_seq"] for r in stored] == [1, 2]

        # Repeated reconciliation has nothing left to do and does not duplicate.
        again = ga2.reconcile_external_exports(sink, chain_state_path=state)
        assert again["delivered"] == []
        assert again["pending"] == 0
        assert len(sink.read_all()) == 2

        res = verify_external_anchor_offline(
            sink,
            keys=ga2._engine.k_hmac,
            database_id=ga2.database_id,
            pinned_head=pending[-1]["checkpoint_hash"],
        )
        assert res["healthy"] is True, res["errors"]
        ga2.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


# ---------------------------------------------------------------------------
# Threat-model invariant coverage and limitation reproductions
# ---------------------------------------------------------------------------

def test_inv005_policy_exposes_max_age_and_freshness_controls():
    """INV-005: applied policy is returned; max_age controls freshness."""
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        ga.log_event("freshness-event")
        sink = AppendOnlyFileSink(os.path.join(external, "checkpoints.jsonl"))
        rec = ga.export_external_checkpoint(sink, mode="none")
        pinned = rec["checkpoint_hash"]

        fresh = verify_external_anchor(
            ga, sink, pinned_head=pinned, max_age_seconds=3600,
            now=time.time(),
        )
        assert fresh["policy"] == {
            "require_pinned_head": True,
            "require_tsa": False,
            "max_age_seconds": 3600,
            "require_complete_chain": True,
            "trusted_anchor": None,
        }
        assert fresh["freshness_ok"] is True
        assert fresh["healthy"] is True, fresh["errors"]

        stale = verify_external_anchor(
            ga, sink, pinned_head=pinned, max_age_seconds=60,
            now=time.time() + 3600,
        )
        assert stale["policy"]["max_age_seconds"] == 60
        assert stale["freshness_ok"] is False
        assert stale["healthy"] is False
        assert any("stale" in e.lower() for e in stale["errors"])

        offline = verify_external_anchor_offline(
            sink,
            keys=ga._engine.k_hmac,
            database_id=ga.database_id,
            pinned_head=pinned,
            max_age_seconds=60,
            now=time.time() + 3600,
        )
        assert offline["policy"] == {
            "require_pinned_head": True,
            "require_tsa": False,
            "max_age_seconds": 60,
            "require_complete_chain": True,
            "trusted_anchor": None,
        }
        assert offline["freshness_ok"] is False
        assert offline["healthy"] is False
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_inv014_offline_verification_policy_parity_and_local_fields():
    """INV-014: offline verifier applies the same policy checks, no fake local state."""
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        key = ga._engine.k_hmac
        database_id = ga.database_id
        ga.log_event("offline-1")
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        ga.export_external_checkpoint(sink, mode="none")
        ga.log_event("offline-2")
        rec2 = ga.export_external_checkpoint(sink, mode="none")
        ga.close()

        archive = AppendOnlyFileSink(sink_path)

        no_pin = verify_external_anchor_offline(
            archive, keys=key, database_id=database_id
        )
        assert no_pin["stream_valid"] is True, no_pin["errors"]
        assert no_pin["valid"] is True
        assert no_pin["pinned_head_match"] is None
        assert no_pin["healthy"] is False
        assert any("pinned head is required" in e for e in no_pin["errors"])
        # Local-only fields must not be fabricated.
        assert no_pin["current_match"] is None
        assert no_pin["rollback_detected"] is False
        assert no_pin["anchor_rollback_detected"] is False
        assert no_pin["state_mismatch"] is False

        wrong_pin = verify_external_anchor_offline(
            archive, keys=key, database_id=database_id, pinned_head="0" * 64
        )
        assert wrong_pin["pinned_head_match"] is False
        assert wrong_pin["healthy"] is False

        wrong_db = verify_external_anchor_offline(
            archive,
            keys=key,
            database_id="some-other-database",
            pinned_head=rec2["checkpoint_hash"],
        )
        assert wrong_db["database_id_match"] is False
        assert wrong_db["valid"] is False
        assert wrong_db["healthy"] is False

        strict = verify_external_anchor_offline(
            archive,
            keys=key,
            database_id=database_id,
            pinned_head=rec2["checkpoint_hash"],
            require_tsa=True,
        )
        assert strict["policy"]["require_tsa"] is True
        assert strict["valid"] is False
        assert strict["healthy"] is False
        assert any("TSA-backed" in e for e in strict["errors"])

        stale = verify_external_anchor_offline(
            archive,
            keys=key,
            database_id=database_id,
            pinned_head=rec2["checkpoint_hash"],
            max_age_seconds=10,
            now=time.time() + 3600,
        )
        assert stale["freshness_ok"] is False
        assert stale["healthy"] is False
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_inv004_verifier_rejects_gap_duplicate_and_reordered_stream():
    """INV-004: corrupt streams fail closed; verifier never repairs or skips."""
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        key = ga._engine.k_hmac
        database_id = ga.database_id
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        for idx in range(3):
            ga.log_event(f"stream-{idx}")
            ga.export_external_checkpoint(sink, mode="none")
        original_lines = open(sink_path, "rb").read().splitlines(keepends=True)
        assert len(original_lines) == 3

        variants = {
            "gap": original_lines[0] + original_lines[2],
            "duplicate": original_lines[0] + original_lines[0],
            "reordered": original_lines[1] + original_lines[0] + original_lines[2],
        }
        for name, data in variants.items():
            with open(sink_path, "wb") as fh:
                fh.write(data)
            before = open(sink_path, "rb").read()
            res = verify_external_anchor_offline(
                AppendOnlyFileSink(sink_path),
                keys=key,
                database_id=database_id,
                require_pinned_head=False,
            )
            assert res["stream_valid"] is False, name
            assert res["valid"] is False, name
            assert res["healthy"] is False, name
            assert res["errors"], name
            assert open(sink_path, "rb").read() == before

        with open(sink_path, "wb") as fh:
            fh.write(b"".join(original_lines))
        restored = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=key,
            database_id=database_id,
            require_pinned_head=False,
        )
        assert restored["healthy"] is True, restored["errors"]
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_inv009_outer_record_metadata_must_match_embedded_checkpoint():
    """INV-009: record envelope metadata is cross-checked against the checkpoint."""
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        key = ga._engine.k_hmac
        database_id = ga.database_id
        ga.log_event("metadata-event")
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        rec = ga.export_external_checkpoint(sink, mode="none")

        mutations = {
            "event_seq": lambda r: r.__setitem__("event_seq", 999),
            "checkpoint_hash": lambda r: r.__setitem__("checkpoint_hash", "0" * 64),
            "key_id": lambda r: r.__setitem__("key_id", "0" * 32),
            "carrier_schema_version": lambda r: r.__setitem__(
                "carrier_schema_version", 999
            ),
            "checkpoint_seq": lambda r: r.__setitem__("checkpoint_seq", 99),
        }
        for field, mutate in mutations.items():
            bad = copy.deepcopy(rec)
            mutate(bad)
            with open(sink_path, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        bad, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                    )
                    + "\n"
                )
            res = verify_external_anchor_offline(
                AppendOnlyFileSink(sink_path),
                keys=key,
                database_id=database_id,
                require_pinned_head=False,
            )
            assert res["stream_valid"] is False, field
            assert res["valid"] is False, field
            assert any(
                "does not match" in e or "expected checkpoint_seq" in e
                for e in res["errors"]
            ), (field, res["errors"])
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_r02_keyed_metadata_authentication_rejects_tampering():
    """R-02: v3 checkpoints and export records have keyed metadata MACs.

    A keyless attacker may rewrite metadata and recompute all public hashes,
    but cannot produce matching ``metadata_mac`` (checkpoint) or
    ``record_mac`` (export envelope).  All metadata tampering therefore fails
    closed, including envelope-only fields such as ``exported_at``.
    """
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        key = ga._engine.k_hmac
        database_id = ga.database_id
        ga.log_event("r02-event")
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        rec = ga.export_external_checkpoint(sink, mode="none")
        assert rec["checkpoint"]["witness"]["mode"] == "none"
        assert rec["checkpoint"]["checkpoint_version"] == 3
        assert rec["schema_version"] == 2

        baseline = verify_external_anchor(
            ga, sink, pinned_head=rec["checkpoint_hash"]
        )
        assert baseline["valid"] is True, baseline["errors"]
        assert baseline["healthy"] is True, baseline["errors"]

        def verify_raw(record):
            with open(sink_path, "w", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        record, sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            online = verify_external_anchor(
                ga, sink, pinned_head=record["checkpoint_hash"]
            )
            offline = verify_external_anchor_offline(
                sink,
                keys=key,
                database_id=database_id,
                pinned_head=record["checkpoint_hash"],
            )
            return online, offline

        def rewrite_with_recomputed_public_hashes(mutator):
            bad = copy.deepcopy(rec)
            cp = bad["checkpoint"]
            mutator(bad, cp)
            cp["content_digest"] = compute_content_digest(cp)
            cp["checkpoint_hash"] = compute_checkpoint_hash(cp)
            # Synchronise the envelope copies so only keyed MACs remain as
            # the barrier (the attacker cannot recompute them without a key).
            bad["database_id"] = cp.get("database_id")
            bad["key_id"] = cp.get("key_id")
            bad["carrier_schema_version"] = cp.get("carrier_schema_version")
            bad["checkpoint_seq"] = cp.get("checkpoint_seq")
            bad["prev_checkpoint_hash"] = cp.get("prev_checkpoint_hash")
            bad["checkpoint_hash"] = cp["checkpoint_hash"]
            bad["content_digest"] = cp["content_digest"]
            bad["event_seq"] = cp.get("seq")
            return bad

        mutations = {
            "carrier_schema_version": lambda r, cp: cp.__setitem__(
                "carrier_schema_version", 99
            ),
            "key_id_removed": lambda r, cp: (
                cp.pop("key_id", None), r.__setitem__("key_id", None)
            ),
            "chain_position": lambda r, cp: (
                cp.__setitem__("checkpoint_seq", 7),
                cp.__setitem__("prev_checkpoint_hash", "ab" * 32),
            ),
            "database_id": lambda r, cp: cp.__setitem__(
                "database_id", "other-database-id"
            ),
        }
        for name, mutate in mutations.items():
            bad = rewrite_with_recomputed_public_hashes(mutate)
            online, offline = verify_raw(bad)
            assert online["valid"] is False, (name, online["errors"])
            assert online["healthy"] is False, name
            assert offline["valid"] is False, (name, offline["errors"])
            assert offline["healthy"] is False, name
            assert offline["stream_valid"] is False, name

            # Replacing the keyed MAC after recomputing public hashes must
            # still fail because the attacker lacks k_hmac.
        bad = rewrite_with_recomputed_public_hashes(
            lambda r, cp: cp.__setitem__("carrier_schema_version", 99)
        )
        bad["checkpoint"]["metadata_mac"] = "00" * 32
        bad["checkpoint"]["checkpoint_hash"] = compute_checkpoint_hash(
            bad["checkpoint"]
        )
        bad["checkpoint_hash"] = bad["checkpoint"]["checkpoint_hash"]
        online, offline = verify_raw(bad)
        assert online["valid"] is False
        assert offline["valid"] is False

        # Envelope-only metadata is authenticated by record_mac.
        for field, value in (
            ("exported_at", "2030-01-01T00:00:00Z"),
            ("transaction_id", "0" * 32),
            ("tsa_ok", True),
        ):
            envelope = copy.deepcopy(rec)
            envelope[field] = value
            online, offline = verify_raw(envelope)
            assert online["valid"] is False, (field, online["errors"])
            assert offline["valid"] is False, (field, offline["errors"])
            assert any(
                "record metadata MAC" in e or "does not match" in e
                for e in offline["errors"]
            ), (field, offline["errors"])

        # record_mac must use the domain-separated subkey, not raw k_hmac.
        raw_record_mac = hmac.new(
            key,
            canonical_json(
                {k: v for k, v in rec.items() if k != "record_mac"}
            ).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        raw_mac_rec = copy.deepcopy(rec)
        raw_mac_rec["record_mac"] = raw_record_mac
        online, offline = verify_raw(raw_mac_rec)
        assert online["valid"] is False
        assert offline["valid"] is False
        assert any(
            "record metadata MAC" in e for e in offline["errors"]
        ), offline["errors"]

        # The external record schema is closed and typed.  Recompute the
        # valid keyed record_mac so rejection proves schema enforcement.
        bad_shapes = {
            "unknown": lambda r: r.__setitem__("injected", "x"),
            "missing": lambda r: r.pop("exported_at", None),
            "null_exported_at": lambda r: r.__setitem__("exported_at", None),
            "bool_checkpoint_seq": lambda r: r.__setitem__(
                "checkpoint_seq", True
            ),
        }
        for name, mutate in bad_shapes.items():
            bad = copy.deepcopy(rec)
            mutate(bad)
            bad["record_mac"] = compute_record_mac(bad, key)
            online, offline = verify_raw(bad)
            assert online["valid"] is False, name
            assert offline["valid"] is False, name

        # Missing/wrong-typed record_mac are rejected before any MAC recompute.
        for name, mutate in {
            "missing_record_mac": lambda r: r.pop("record_mac", None),
            "wrong_type_record_mac": lambda r: r.__setitem__("record_mac", 123),
        }.items():
            bad = copy.deepcopy(rec)
            mutate(bad)
            online, offline = verify_raw(bad)
            assert online["valid"] is False, name
            assert offline["valid"] is False, name
            assert any(
                "record_mac" in e for e in offline["errors"]
            ), (name, offline["errors"])

        # Restoring the original untouched record verifies healthy again.
        online, offline = verify_raw(rec)
        assert online["healthy"] is True, online["errors"]
        assert offline["healthy"] is True, offline["errors"]
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_g08_stream_completeness_requires_genesis_or_trusted_anchor():
    """G-08/R-17: prefix deletion is rejected unless a trusted start anchor
    explicitly authorizes a later start.

    Without ``trusted_anchor`` the stream must start at genesis, so deleting
    the first records while keeping the head and a matching head pin no longer
    verifies.  A sink that legitimately begins at seq > 1 is accepted only
    when the caller supplies the independent start anchor.  Tail truncation
    remains detectable only with a later independent pin.
    """
    root = _tmpdir()
    try:
        local = os.path.join(root, "local")
        external = os.path.join(root, "external")
        os.makedirs(local)
        ga = _make_ga(local, force_reinit=True)
        key = ga._engine.k_hmac
        database_id = ga.database_id
        sink_path = os.path.join(external, "checkpoints.jsonl")
        sink = AppendOnlyFileSink(sink_path)
        recs = []
        for idx in range(3):
            ga.log_event(f"completeness-{idx}")
            recs.append(ga.export_external_checkpoint(sink, mode="none"))
        lines = open(sink_path, "rb").read().splitlines(keepends=True)
        pin_head = {
            "checkpoint_hash": recs[2]["checkpoint_hash"],
            "checkpoint_seq": 3,
            "database_id": database_id,
        }

        # Prefix deletion: remove checkpoint 1, keep checkpoints 2 and 3.
        with open(sink_path, "wb") as fh:
            fh.write(b"".join(lines[1:]))
        online = verify_external_anchor(ga, sink, pinned_head=pin_head)
        assert online["stream_valid"] is False
        assert online["healthy"] is False
        assert any("does not start at genesis" in e for e in online["errors"])

        # A trusted anchor is the deleted checkpoint 1 itself; the stream now
        # starts at checkpoint 2, so it still fails the anchor check.
        wrong_anchor = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=key,
            database_id=database_id,
            pinned_head=pin_head,
            trusted_anchor={
                "checkpoint_hash": recs[0]["checkpoint_hash"],
                "checkpoint_seq": 1,
                "database_id": database_id,
            },
        )
        assert wrong_anchor["stream_valid"] is False
        assert wrong_anchor["healthy"] is False

        # A stream legitimately starting at checkpoint 2 is accepted when the
        # independent trusted start anchor names checkpoint 2 itself.
        legit_anchor = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=key,
            database_id=database_id,
            pinned_head=pin_head,
            trusted_anchor={
                "checkpoint_hash": recs[1]["checkpoint_hash"],
                "checkpoint_seq": 2,
                "database_id": database_id,
            },
        )
        assert legit_anchor["stream_valid"] is True, legit_anchor["errors"]
        assert legit_anchor["healthy"] is True, legit_anchor["errors"]
        assert legit_anchor["policy"]["trusted_anchor"] == {
            "checkpoint_hash": recs[1]["checkpoint_hash"],
            "checkpoint_seq": 2,
            "database_id": database_id,
        }

        # A trusted anchor must bind all three identity fields explicitly;
        # string or partial anchors are rejected, as are mismatches.
        valid_anchor = {
            "checkpoint_hash": recs[1]["checkpoint_hash"],
            "checkpoint_seq": 2,
            "database_id": database_id,
        }
        malformed_anchors = [
            recs[1]["checkpoint_hash"],
            {"checkpoint_hash": recs[1]["checkpoint_hash"]},
            {"checkpoint_hash": recs[1]["checkpoint_hash"], "checkpoint_seq": 2},
            {**valid_anchor, "checkpoint_seq": "2"},
            {**valid_anchor, "checkpoint_seq": True},
            {**valid_anchor, "database_id": ""},
        ]
        for bad_anchor in malformed_anchors:
            res = verify_external_anchor_offline(
                AppendOnlyFileSink(sink_path),
                keys=key,
                database_id=database_id,
                pinned_head=pin_head,
                trusted_anchor=bad_anchor,
            )
            assert res["stream_valid"] is False, bad_anchor
            assert res["valid"] is False, bad_anchor
            assert res["healthy"] is False, bad_anchor
            assert any("trusted_anchor" in e for e in res["errors"]), (
                bad_anchor,
                res["errors"],
            )

        mismatched_anchors = {
            "hash": {**valid_anchor, "checkpoint_hash": recs[2]["checkpoint_hash"]},
            "seq": {**valid_anchor, "checkpoint_seq": 1},
            "db": {**valid_anchor, "database_id": "other-database-id"},
        }
        for name, bad_anchor in mismatched_anchors.items():
            res = verify_external_anchor_offline(
                AppendOnlyFileSink(sink_path),
                keys=key,
                database_id=database_id,
                pinned_head=pin_head,
                trusted_anchor=bad_anchor,
            )
            assert res["stream_valid"] is False, name
            assert res["valid"] is False, name
            assert res["healthy"] is False, name
            assert any("trusted anchor" in e for e in res["errors"]), (
                name,
                res["errors"],
            )

        # Tail truncation: without a later pin the shorter stream is healthy.
        with open(sink_path, "wb") as fh:
            fh.write(b"".join(lines[:2]))
        no_pin = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=key,
            database_id=database_id,
            require_pinned_head=False,
        )
        assert no_pin["stream_valid"] is True
        assert no_pin["healthy"] is True, no_pin["errors"]

        # With the later independent pin, the truncation is detected.
        with_pin = verify_external_anchor_offline(
            AppendOnlyFileSink(sink_path),
            keys=key,
            database_id=database_id,
            pinned_head=pin_head,
        )
        assert with_pin["pinned_head_match"] is False
        assert with_pin["anchor_rollback_detected"] is True
        assert with_pin["healthy"] is False
        ga.close()
    finally:
        shutil.rmtree(root, ignore_errors=True)
