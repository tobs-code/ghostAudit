"""
Tests for GhostAuditV9 interceptor architecture.

Covers:
- CarrierConfig validation
- SemanticCalibrator fit + encode/decode roundtrip
- _PendingPayload bit draining
- intercept() applies HMAC-shuffled stego overlay, no DB write
- intercept() consumes bits in order
- Calibration shifts synonym distribution
- log_event() + intercept() + recover_events() end-to-end
- recovery survives DELETE/DROP of the visible audit_log (carrier is source of truth)
- pending_bit_count() / pending_event_count()
- V7 pass-through (log_event / recover_events via engine)
"""

import os
import logging
import shutil
import sqlite3
import tempfile
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.carrier_config import CarrierConfig, v7_default_config
from core.ghost_audit_v6 import GhostAuditV6
from core.ghost_audit_v7 import GhostAuditV7
from core.ghost_audit_v9 import (
    SemanticCalibrator,
    TextShapeCarrier,
    GhostAuditInterceptor,
    QueueOverflowError,
    _PendingPayload,
    _encode_bit_into_fields,
    _decode_bit_from_fields,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _tmpdir():
    d = tempfile.mkdtemp()
    return d


def _make_ga(tmpdir: str, **kwargs) -> GhostAuditInterceptor:
    db = os.path.join(tmpdir, "test.db")
    kwargs.setdefault("temporal_delay_rows", 0)
    kwargs.setdefault("target_spread_factor", 0) # Disable scheduler for tests
    kwargs.setdefault("secret_key", "test-v9-interceptor-key-0123456789")
    return GhostAuditInterceptor(
        db_path=db,
        carrier_config=v7_default_config(),
        force_reinit=True,
        verbose=False,
        **kwargs,
    )


# ---------------------------------------------------------------------------
# CarrierConfig
# ---------------------------------------------------------------------------

def test_carrier_config_valid():
    cfg = CarrierConfig(
        table="users",
        id_field="id",
        semantic_field="bio",
        float_a_field="trust_score",
        float_b_field="profile_score",
        tilde_field="avatar_url",
    )
    assert cfg.table == "users"
    assert cfg.payload_rows_per_slot == 1600 - 72
    assert cfg.total_carrier_rows == 1600 * 5


def test_carrier_config_rejects_same_float_fields():
    try:
        CarrierConfig(
            table="users", id_field="id",
            semantic_field="bio",
            float_a_field="score", float_b_field="score",
            tilde_field="avatar_url",
        )
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert "float_a_field and float_b_field" in str(e)


def test_v7_default_config():
    cfg = v7_default_config()
    assert cfg.table == "sys_cache"
    assert cfg.float_a_field == "trust_score"


def test_carrier_config_rejects_empty_id_field():
    with pytest.raises(ValueError, match="id_field"):
        CarrierConfig(
            table="users",
            id_field="",
            semantic_field="bio",
            float_a_field="trust_score",
            float_b_field="profile_score",
            tilde_field="avatar_url",
        )


def test_supported_row_id_boundaries():
    assert CarrierConfig.validate_row_id(0) == 0
    assert CarrierConfig.validate_row_id(0xFFFFFFFF) == 0xFFFFFFFF
    for bad in (-1, 0x100000000, "1", 1.0, True, None):
        with pytest.raises(ValueError):
            CarrierConfig.validate_row_id(bad)


# ---------------------------------------------------------------------------
# SemanticCalibrator
# ---------------------------------------------------------------------------

def test_calibrator_fit_and_roundtrip():
    cal = SemanticCalibrator()
    texts = ["I am currently working here."] * 80 + \
            ["I am presently working here."] * 20
    cal.fit(texts)
    assert cal.dominant(0) == 0          # 'currently' is dominant

    out0 = cal.encode_bit("She is currently active.", 0)
    assert "currently" in out0.lower()

    out1 = cal.encode_bit("She is currently active.", 1)
    assert "presently" in out1.lower()

    assert cal.decode_bit(out0) == 0
    assert cal.decode_bit(out1) == 1


def test_calibrator_unfitted_no_crash():
    cal = SemanticCalibrator()
    out = cal.encode_bit("I am currently working.", 1)
    bit = cal.decode_bit(out)
    assert bit in (0, 1)


def test_calibrator_no_keyword_unchanged():
    cal = SemanticCalibrator()
    cal.fit(["hello world"] * 10)
    assert cal.encode_bit("hello world", 1) == "hello world"


# ---------------------------------------------------------------------------
# TextShapeCarrier
# ---------------------------------------------------------------------------

def test_text_shape_carrier_oxford_roundtrip():
    base = "She works on auth, billing and analytics."
    enc0 = TextShapeCarrier.encode_bit(base, 0)
    enc1 = TextShapeCarrier.encode_bit(base, 1)

    assert enc0.written
    assert enc1.written
    assert TextShapeCarrier.decode_bit(enc0.text) == 0
    assert TextShapeCarrier.decode_bit(enc1.text) == 1
    assert "billing, and analytics" in enc1.text


def test_text_shape_carrier_rejects_unsafe_text():
    base = "She is currently working on the system."
    enc = TextShapeCarrier.encode_bit(base, 1)
    assert not enc.written
    assert enc.text == base
    assert TextShapeCarrier.decode_bit(base) is None


# ---------------------------------------------------------------------------
# _PendingPayload
# ---------------------------------------------------------------------------

def test_pending_payload_drains_correctly():
    # 2 bytes per channel → 16 bits
    channel_blocks = {c: bytes([0b10101010, 0b11001100]) for c in range(5)}
    p = _PendingPayload(channel_blocks, seq=1, nsym=4,
                        stored_msg_len=2, compressed=False)

    assert p.max_bits == 16
    assert not p.exhausted

    bits = []
    while not p.exhausted:
        lb = p.next_logical_bits()
        assert lb is not None
        assert set(lb.keys()) == {0, 1, 2, 3, 4}
        bits.append(lb)

    assert len(bits) == 16
    assert p.exhausted
    assert p.next_logical_bits() is None


# ---------------------------------------------------------------------------
# Bit-level encode/decode helpers
# ---------------------------------------------------------------------------

def test_encode_decode_bit_roundtrip():
    cfg = v7_default_config()
    fields = {
        "bio":           "She is currently working on the system.",
        "trust_score":   0.500000,
        "profile_score": 0.600000,
        "avatar_url":    "http://example.com/pic",
    }
    for bit in (0, 1):
        enc = _encode_bit_into_fields(42, fields, bit, cfg, calibrator=None)
        dec = _decode_bit_from_fields(42, enc, cfg, calibrator=None)
        assert dec == bit, f"Roundtrip failed for bit={bit}"


# ---------------------------------------------------------------------------
# GhostAuditInterceptor — intercept() basics
# ---------------------------------------------------------------------------

def test_intercept_no_pending_passthrough():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        fields = {"bio": "Hello.", "trust_score": 0.5,
                  "profile_score": 0.6, "avatar_url": "http://x.com"}
        assert ga.intercept(1, fields) == fields
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_intercept_does_not_write_db():
    """intercept() must not UPDATE the carrier table.

    The MAC manifest write toggles the internal write-gate — that is expected.
    Carrier-table UPDATEs (bio, trust_score, etc.) must never come from intercept.
    """
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        carrier_updates = []
        ga._engine.conn.set_trace_callback(
            lambda s: carrier_updates.append(s)
            if s.strip().upper().startswith("UPDATE")
            and "sys_cache_write_gate" not in s
            else None
        )

        ga.log_event("test event")
        before = len(carrier_updates)

        fields = {"bio": "Currently working.", "trust_score": 0.5,
                  "profile_score": 0.5, "avatar_url": "http://x.com"}
        ga.intercept(row_id=1, fields=fields)

        # Only write-gate toggles are acceptable — no carrier-table UPDATEs
        assert len(carrier_updates) == before, (
            f"intercept() wrote to carrier table: {carrier_updates[before:]}"
        )
        ga._engine.conn.set_trace_callback(None)
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_intercept_modifies_fields_when_bits_pending():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_event("event that queues bits")
        # Row ids are not indices (sys_cache uses a sparse id space); resolve
        # through the ordered index and pick a real payload row (not header).
        slot_size = ga.config.slot_size
        slot = ga._payload_queue[0].slot_idx
        row_id = next(
            rid for rid, row_idx in ga._row_id_index.items()
            if row_idx // slot_size == slot
            and (row_idx % slot_size) >= ga.config.header_row_count
        )
        fields = {"bio": "She is currently active on auth, billing and analytics.",
                  "trust_score": 0.5, "profile_score": 0.6,
                  "avatar_url": "http://x.com"}
        result = ga.intercept(row_id=row_id, fields=fields)
        assert result != fields, "intercept() with pending bits must modify fields"
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_intercept_drains_queue_over_multiple_calls():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_event("event")
        initial_bits = ga.pending_bit_count()
        assert initial_bits > 0

        fields = {"bio": "Currently working on auth, billing and analytics.",
                  "trust_score": 0.5, "profile_score": 0.5,
                  "avatar_url": "http://x.com"}

        # Each intercept call should drain bits
        prev = ga.pending_bit_count()
        for row_id in range(1, 10):
            ga.intercept(row_id=row_id, fields=fields)
            now = ga.pending_bit_count()
            if now == 0:
                break
            assert now <= prev, "pending_bit_count must not increase"
            prev = now

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_intercept_result_reports_carrier_gating_without_consuming_bit():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_event("event")
        before = ga.pending_bit_count()

        # Find a real, non-header row in the payload's own slot that uses
        # the TextShape carrier (physical carrier 2) for its target channel.
        slot_size = ga.config.slot_size
        slot = ga._payload_queue[0].slot_idx
        found_rid = None
        for rid, row_idx in ga._row_id_index.items():
            if row_idx // slot_size != slot:
                continue
            local_idx = row_idx % slot_size
            if local_idx < ga.config.header_row_count:
                continue
            mapping = ga._engine._get_row_carrier_mapping(rid)
            target_channel = local_idx % 5
            # Pick a row whose target logical channel is carried by physical
            # carrier 2 (TextShape) and whose mapping is a permutation.  The
            # old loose check (mapping[2] == target) could select a row where
            # the target is mapped earlier, which would embed via another
            # carrier instead of exercising the TextShape gate.
            if target_channel not in mapping:
                continue
            if mapping.index(target_channel) != 2:
                continue
            if sorted(mapping) != [0, 1, 2, 3, 4]:
                continue
            found_rid = rid
            break
        
        assert found_rid is not None, "Could not find a row mapping to TextShapeCarrier"

        fields = {"bio": "No safe shape here.",
                  "trust_score": 0.5, "profile_score": 0.5,
                  "avatar_url": "http://x.com"}
        result = ga.intercept_result(row_id=found_rid, fields=fields)

        assert not result.modified
        assert result.reason.startswith("carrier_gating:")
        assert result.fields == fields
        assert ga.pending_bit_count() == before
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_temporal_delay_defers_initial_payload_rows():
    d = _tmpdir()
    ga = None
    try:
        fields = {"bio": "She is currently active on auth, billing and analytics.",
                  "trust_score": 0.5, "profile_score": 0.5,
                  "avatar_url": "http://x.com"}

        # Find a payload whose temporal delay is non-zero.  The delay seed
        # varies with the message length, so retry on a fresh DB (one event
        # per attempt keeps the slot budget irrelevant here).
        head = None
        for attempt in range(50):
            ga = _make_ga(d, temporal_delay_rows=3)
            ga.log_event(f"delayed-event-{attempt}")
            head = ga._payload_queue[0] if ga._payload_queue else None
            if head is not None and head.start_after_rows > 0:
                break
            ga.close()
            ga = None
            shutil.rmtree(d, ignore_errors=True)
            d = _tmpdir()

        assert head is not None, "Need a payload with non-zero temporal delay"
        # Pick a real payload row (not a header row) in the payload's slot.
        # Row IDs are not necessarily indices (sys_cache uses synthetic IDs),
        # so resolve through the ordered row index.
        slot_size = ga.config.slot_size
        slot_start = head.slot_idx * slot_size
        row_id = next(
            rid for idx, rid in enumerate(ga._row_id_list)
            if slot_start <= idx < slot_start + slot_size
            and (idx % slot_size) >= ga.config.header_row_count
        )

        before = ga.pending_bit_count()
        r1 = ga.intercept_result(row_id=row_id, fields=fields)
        assert r1.reason == "temporal_delay"
        assert ga.pending_bit_count() <= before

        # After the per-slot delay is satisfied, the same slot accepts bits.
        embedded = False
        for _ in range(head.start_after_rows + 5):
            r = ga.intercept_result(row_id=row_id, fields=fields)
            if r.reason == "embedded":
                embedded = True
                break
        assert embedded, "Expected embedding after the temporal delay elapsed"
        ga.close()
    finally:
        if ga is not None:
            ga.close()
        shutil.rmtree(d, ignore_errors=True)


def test_text_shape_coverage_reports_empirical_ratio():
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)
        stats = ga.measure_text_shape_coverage(sample_size=200)

        assert stats["sample_size"] > 0
        assert 0.0 <= stats["coverage_ratio"] <= 1.0
        # Our fixture rows all contain a list-like text shape, so the first-cut
        # carrier should be broadly eligible.
        assert stats["coverage_ratio"] > 0.5

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_float_coverage_reports_warmup_state():
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = GhostAuditInterceptor(
            db_path=db,
            carrier_config=CarrierConfig(
                table="users",
                id_field="id",
                semantic_field="bio",
                float_a_field="trust_score",
                float_b_field="profile_score",
                tilde_field="avatar_url",
                slot_size=1600,
                slot_count=1,
            ),
            force_reinit=True,
            verbose=False,
            secret_key="test-v9-interceptor-key-0123456789",
            temporal_delay_rows=0,
            float_warmup_samples=50,
        )

        stats_before = ga.measure_float_coverage()
        assert not stats_before["ready"]

        ga.calibrate_floats(sample_size=200)
        stats_after = ga.measure_float_coverage()
        assert stats_after["count"] > 0
        assert 0.0 <= stats_after["coverage_ratio"] <= 1.0

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_pending_event_count():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        assert ga.pending_event_count() == 0
        ga.log_event("one")
        assert ga.pending_event_count() == 1
        ga.log_event("two")
        assert ga.pending_event_count() == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# Calibration integration
# ---------------------------------------------------------------------------

def test_calibration_shifts_synonym_distribution():
    """After calibration with skewed corpus, bit=0 uses dominant synonym."""
    d = _tmpdir()
    try:
        ga = _make_ga(d)

        # Inject skewed bio texts into sys_cache so calibrate() picks them up
        conn = ga._engine.conn
        conn.execute("PRAGMA journal_mode=WAL")
        # Update enough rows with biased bios so the sample is deterministic.
        bios_dominant = "She is currently working on the platform." * 1
        bios_rare     = "She is presently working on the system." * 1
        rows = conn.execute("SELECT id FROM sys_cache").fetchall()
        ga._engine._set_sys_cache_write_mode(True)
        for i, (rid,) in enumerate(rows):
            bio = bios_dominant if i < int(len(rows) * 0.8) else bios_rare
            conn.execute("UPDATE sys_cache SET bio=? WHERE id=?", (bio, rid))
        conn.commit()
        ga._engine._set_sys_cache_write_mode(False)

        ga.calibrate(sample_size=len(rows))
        assert ga._calibrated

        # After calibration, dominant pair for index 0 should be 0 ('currently')
        assert ga._calibrator.dominant(0) == 0

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# End-to-end: log → intercept → recover
# ---------------------------------------------------------------------------

def test_v9_log_intercept_recover_roundtrip():
    """log_events() → intercept() → recover_events() end-to-end."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)
        ga.calibrate()

        seq = ga.log_event("alpha beta gamma roundtrip test")
        assert seq is not None

        # Drain the queue via intercept() on carrier rows
        con = sqlite3.connect(db, timeout=30)
        con.execute("PRAGMA journal_mode=WAL")
        rows = con.execute(
            "SELECT id, bio, trust_score, profile_score, avatar_url "
            "FROM users ORDER BY id"
        ).fetchall()
        con.close()

        for row in rows:
            rid, bio, ts, ps, av = row
            fields = {"bio": bio, "trust_score": ts,
                      "profile_score": ps, "avatar_url": av}
            final = ga.intercept(rid, fields)
            con2 = sqlite3.connect(db, timeout=30)
            con2.execute("PRAGMA journal_mode=WAL")
            con2.execute(
                "UPDATE users SET bio=?, trust_score=?, profile_score=?, avatar_url=? WHERE id=?",
                (final["bio"], final["trust_score"],
                 final["profile_score"], final["avatar_url"], rid),
            )
            con2.commit()
            con2.close()
            if ga.pending_bit_count() == 0:
                break

        assert ga.pending_bit_count() == 0

        recovered = ga.recover_events()
        msgs = [m for _, m in recovered]
        assert any("alpha" in m for m in msgs), f"expected 'alpha' in {msgs}"
        assert len(recovered) >= 1

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_log_event_returns_sequence_number():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        seq = ga.log_event("hello")
        assert seq == 1, f"Expected seq=1, got {seq}"
        seq2 = ga.log_event("world")
        assert seq2 == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_checkpoint_valid_after_log():
    d = _tmpdir()
    try:
        ga = _make_ga(d)
        ga.log_events(["event one", "event two"])
        cp = ga.export_checkpoint(mode="none")
        result = ga.verify_checkpoint(cp)
        assert result["valid"], f"Checkpoint invalid: {result['details']}"
        assert cp["seq"] == 2
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# External carrier table (real app table, no sys_cache created)
# ---------------------------------------------------------------------------

def _make_app_db(tmpdir: str) -> str:
    """Create a realistic 'users' table with enough rows for 1 slot."""
    db_path = os.path.join(tmpdir, "app.db")
    con = sqlite3.connect(db_path, timeout=30)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            bio TEXT NOT NULL DEFAULT '',
            trust_score REAL NOT NULL DEFAULT 0.5,
            profile_score REAL NOT NULL DEFAULT 0.5,
            avatar_url TEXT NOT NULL DEFAULT ''
        )
    """)
    import random
    rng = random.Random(42)
    bios = [
        "She is currently working on auth, billing and analytics.",
        "He is presently active on search, storage and sync.",
        "The system is currently operating across api, cache and workers.",
        "User is online and working on deploys, metrics and alerts.",
        "Currently focused on database, indexing and migration tasks.",
    ]
    rows = []
    for i in range(1, 5001):  # 1 full slot (increased to 5000 for capacity)
        bio = bios[i % len(bios)]
        ts  = max(0.01, min(0.99, rng.gauss(0.75, 0.12)))
        ps  = max(0.01, min(0.99, rng.gauss(0.50, 0.15)))
        av  = f"https://cdn.example.com/avatars/{i}.jpg"
        rows.append((i, bio, ts, ps, av))
    con.executemany("INSERT INTO users VALUES (?,?,?,?,?)", rows)
    con.commit()
    con.close()
    return db_path


def _make_external_ga(db_path: str) -> GhostAuditInterceptor:
    cfg = CarrierConfig(
        table="users",
        id_field="id",
        semantic_field="bio",
        float_a_field="trust_score",
        float_b_field="profile_score",
        tilde_field="avatar_url",
        slot_size=5000, # increased to 5000 for capacity
        slot_count=1,   # 1 slot = 5000 rows, fits our test table
    )
    return GhostAuditInterceptor(
        db_path=db_path,
        carrier_config=cfg,
        secret_key="test-v9-interceptor-key-0123456789",
        force_reinit=True,
        verbose=False,
        temporal_delay_rows=6,
        target_spread_factor=0,  # Disable scheduler for tests
    )


def _make_custom_carrier_db(tmpdir: str, id_sql: str, ids: list) -> str:
    db_path = os.path.join(tmpdir, "custom_app.db")
    con = sqlite3.connect(db_path, timeout=30)
    con.execute(
        f"CREATE TABLE users (id {id_sql}, bio TEXT, trust_score REAL, "
        "profile_score REAL, avatar_url TEXT)"
    )
    con.executemany(
        "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
        [(rid, "She is currently working.", 0.5, 0.5, "https://x/") for rid in ids],
    )
    con.commit()
    con.close()
    return db_path


def test_v9_rejects_unsupported_carrier_ids(tmp_path):
    cases = [
        ("TEXT PRIMARY KEY", ["user-1"], "unsupported type"),
        ("INTEGER PRIMARY KEY", [-1], "unsupported row ID"),
        ("INTEGER PRIMARY KEY", [0x100000000], "unsupported row ID"),
        ("INT PRIMARY KEY", [1], "unsupported type"),
        ("BIGINT PRIMARY KEY", [1], "unsupported type"),
        ("INTEGER", ["user-1"], "sole primary key"),
    ]
    for idx, (id_sql, ids, needle) in enumerate(cases):
        case_dir = tmp_path / f"case_{idx}"
        case_dir.mkdir()
        db_path = _make_custom_carrier_db(str(case_dir), id_sql, ids)
        cfg = CarrierConfig(
            table="users", id_field="id", semantic_field="bio",
            float_a_field="trust_score", float_b_field="profile_score",
            tilde_field="avatar_url", slot_size=144, slot_count=1,
        )
        with pytest.raises(ValueError, match=needle):
            GhostAuditInterceptor(
                db_path=db_path, carrier_config=cfg,
                secret_key="test-v9-interceptor-key-0123456789",
                force_reinit=True, verbose=False,
            )
        con = sqlite3.connect(db_path)
        tables = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )}
        con.close()
        assert "ghostaudit_pending_queue" not in tables


def test_v9_accepts_unsigned_32bit_boundary_ids(tmp_path):
    ids = [0] + list(range(1, 144)) + [0xFFFFFFFF]
    db_path = _make_custom_carrier_db(str(tmp_path), "INTEGER PRIMARY KEY", ids)
    cfg = CarrierConfig(
        table="users", id_field="id", semantic_field="bio",
        float_a_field="trust_score", float_b_field="profile_score",
        tilde_field="avatar_url", slot_size=144, slot_count=1,
    )
    ga = GhostAuditInterceptor(
        db_path=db_path, carrier_config=cfg,
        secret_key="test-v9-interceptor-key-0123456789",
        force_reinit=True, verbose=False, temporal_delay_rows=0,
        target_spread_factor=0,
    )
    try:
        assert 0 in ga._row_id_list
        assert 0xFFFFFFFF in ga._row_id_list
    finally:
        ga.close()


def test_missing_key_fails_closed_for_v6_v7_v9(monkeypatch, tmp_path):
    monkeypatch.delenv("GHOST_AUDIT_KEY", raising=False)
    with pytest.raises(ValueError, match="requires a master key"):
        GhostAuditV6(db_path=str(tmp_path / "v6.db"), verbose=False)
    with pytest.raises(ValueError, match="requires a master key"):
        GhostAuditV7(db_path=str(tmp_path / "v7.db"), verbose=False)
    with pytest.raises(ValueError, match="requires a master key"):
        GhostAuditInterceptor(
            db_path=str(tmp_path / "v9.db"),
            carrier_config=v7_default_config(),
            verbose=False,
        )


def test_empty_key_sources_fail_closed(monkeypatch, tmp_path):
    monkeypatch.setenv("GHOST_AUDIT_KEY", "")
    with pytest.raises(ValueError, match="requires a master key"):
        GhostAuditV6(db_path=str(tmp_path / "v6.db"), verbose=False)
    with pytest.raises(ValueError, match="requires a master key"):
        GhostAuditV7(db_path=str(tmp_path / "v7.db"), verbose=False)
    with pytest.raises(ValueError, match="requires a master key"):
        GhostAuditInterceptor(
            db_path=str(tmp_path / "v9.db"),
            carrier_config=v7_default_config(),
            verbose=False,
        )
    with pytest.raises(ValueError, match="requires a master key"):
        GhostAuditV7(
            db_path=str(tmp_path / "v7-empty.db"),
            secret_key="",
            verbose=False,
        )

    class _EmptyProvider:
        def get_master_key(self):
            return b""

    with pytest.raises(ValueError, match="requires a non-empty master key"):
        GhostAuditV7(
            db_path=str(tmp_path / "v7-provider.db"),
            key_provider=_EmptyProvider(),
            verbose=False,
        )
    with pytest.raises(ValueError, match="requires a non-empty master key"):
        GhostAuditInterceptor(
            db_path=str(tmp_path / "v9-provider.db"),
            carrier_config=v7_default_config(),
            key_provider=_EmptyProvider(),
            verbose=False,
        )


def _make_external_ga_slots(db_path: str, slot_size: int, slot_count: int,
                           force_reinit: bool = True,
                           **kwargs) -> GhostAuditInterceptor:
    cfg = CarrierConfig(
        table="users",
        id_field="id",
        semantic_field="bio",
        float_a_field="trust_score",
        float_b_field="profile_score",
        tilde_field="avatar_url",
        slot_size=slot_size,
        slot_count=slot_count,
    )
    kwargs.setdefault("temporal_delay_rows", 0)
    kwargs.setdefault("target_spread_factor", 0)  # Disable scheduler for tests
    # Keep completed payloads from auto-flushing so tests control the flush.
    kwargs.setdefault("auto_flush_completed", 10**9)
    kwargs.setdefault("auto_flush_interval", 3600)
    # Explicit key so restart tests use the same HMAC key deterministically.
    kwargs.setdefault("secret_key", "test-multi-event-key-0123456789")
    return GhostAuditInterceptor(
        db_path=db_path,
        carrier_config=cfg,
        force_reinit=force_reinit,
        verbose=False,
        **kwargs,
    )


def _drain_external_carrier_bits(db_path: str, ga: GhostAuditInterceptor,
                                max_passes: int = 50) -> int:
    """Embed queued bits into the app table with app-style row updates.

    Mirrors how the real application advances the stego overlay: one
    ``UPDATE`` per carrier row, stopping once the bit queue is drained.
    """
    cfg = ga.config
    fields = [
        cfg.semantic_field,
        cfg.float_a_field,
        cfg.float_b_field,
        cfg.tilde_field,
    ]
    if cfg.integer_channel_field:
        fields.append(cfg.integer_channel_field)
    select_cols = ", ".join(fields)
    set_cols = ", ".join(f"{c}=?" for c in fields)

    for _ in range(max_passes):
        if ga.pending_bit_count() == 0:
            break
        con = sqlite3.connect(db_path, timeout=30)
        con.execute("PRAGMA journal_mode=WAL")
        rows = con.execute(
            f"SELECT {cfg.id_field}, {select_cols} FROM {cfg.table} "
            f"ORDER BY {cfg.id_field}"
        ).fetchall()
        con.close()

        progressed = False
        for row in rows:
            rid = row[0]
            field_values = dict(zip(fields, row[1:]))
            final = ga.intercept(rid, field_values)
            if not final:
                continue
            if any(final[c] != field_values[c] for c in fields):
                progressed = True
            con = sqlite3.connect(db_path, timeout=30)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute(
                f"UPDATE {cfg.table} SET {set_cols} WHERE {cfg.id_field}=?",
                (*[final[c] for c in fields], rid),
            )
            con.commit()
            con.close()
            if ga.pending_bit_count() == 0:
                break
        if not progressed:
            break
    return ga.pending_bit_count()


def _drain_external_carrier_rows(db_path: str, ga: GhostAuditInterceptor,
                                 max_passes: int = 100) -> int:
    """Drain queued bits using one app-style connection per pass.

    Faster than opening a connection per row; semantically identical for
    regression tests (one UPDATE per carrier row, same overlay logic).
    """
    cfg = ga.config
    fields = [
        cfg.semantic_field,
        cfg.float_a_field,
        cfg.float_b_field,
        cfg.tilde_field,
    ]
    if cfg.integer_channel_field:
        fields.append(cfg.integer_channel_field)
    select_cols = ", ".join(fields)
    set_cols = ", ".join(f"{c}=?" for c in fields)

    for _ in range(max_passes):
        if ga.pending_bit_count() == 0:
            break
        con = sqlite3.connect(db_path, timeout=30)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            rows = con.execute(
                f"SELECT {cfg.id_field}, {select_cols} FROM {cfg.table} "
                f"ORDER BY {cfg.id_field}"
            ).fetchall()
            for row in rows:
                rid = row[0]
                field_values = dict(zip(fields, row[1:]))
                final = ga.intercept(rid, field_values)
                con.execute(
                    f"UPDATE {cfg.table} SET {set_cols} WHERE {cfg.id_field}=?",
                    (*[final[c] for c in fields], rid),
                )
                con.commit()
                if ga.pending_bit_count() == 0:
                    break
            if ga.pending_bit_count() == 0:
                break
        finally:
            con.close()
        if ga.pending_bit_count() == 0:
            break
    return ga.pending_bit_count()


def test_external_carrier_does_not_create_sys_cache():
    """When an external table is used, sys_cache must NOT be created."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)

        con = sqlite3.connect(db)
        tables = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        con.close()

        assert "sys_cache" not in tables, (
            f"sys_cache should not exist in external-carrier mode, got: {tables}"
        )
        assert "users" in tables
        assert "audit_log" in tables
        assert "merkle_anchor" in tables
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_external_carrier_orig_ids_from_real_table():
    """_orig_ids must be populated from real table PKs, not HMAC arithmetic."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)

        # Real PKs are 1..5000
        assert len(ga._engine._orig_ids) == 5000
        assert ga._engine._orig_ids[0] == 1
        assert ga._engine._orig_ids[-1] == 5000
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_external_carrier_no_write_gate_on_app_table():
    """The app table must not have write-gate triggers attached to it."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)

        con = sqlite3.connect(db)
        triggers = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='users'"
        ).fetchall()}
        con.close()

        # GhostAudit must not install gate triggers on the app table
        gate_triggers = {t for t in triggers if "gate" in t.lower()}
        assert not gate_triggers, (
            f"Write-gate triggers must not be on app table 'users': {gate_triggers}"
        )
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_external_carrier_intercept_and_log():
    """Full flow: log_event → intercept → recover with external app table."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)
        ga.calibrate()

        # Log an event — bits enter the queue
        seq = ga.log_event("user=alice action=login ip=10.0.0.1")
        assert seq == 1
        assert ga.pending_event_count() >= 1

        # Simulate app updating users rows — stego bits get embedded
        con = sqlite3.connect(db, timeout=30)
        con.execute("PRAGMA journal_mode=WAL")
        rows = con.execute(
            "SELECT id, bio, trust_score, profile_score, avatar_url "
            "FROM users ORDER BY id"
        ).fetchall()
        con.close() # Close connection to release any locks

        for row in rows:
            rid, bio, ts, ps, av = row
            fields = {"bio": bio, "trust_score": ts,
                      "profile_score": ps, "avatar_url": av}
            
            # intercept() will write to ghostaudit_pending_queue via ga's internal connection
            final = ga.intercept(rid, fields)
            
            # Update the app table
            con2 = sqlite3.connect(db, timeout=30)
            con2.execute("PRAGMA journal_mode=WAL")
            con2.execute(
                "UPDATE users SET bio=?, trust_score=?, profile_score=?, avatar_url=? WHERE id=?",
                (final["bio"], final["trust_score"],
                 final["profile_score"], final["avatar_url"], rid),
            )
            con2.commit()
            con2.close()
            
            if ga.pending_bit_count() == 0:
                break
        
        assert ga.pending_bit_count() == 0

        # Recovery
        recovered = ga.recover_events()
        assert len(recovered) >= 1
        assert any("alice" in msg for _, msg in recovered)

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_external_carrier_recovers_after_delete_audit_log():
    """DELETE FROM audit_log must not discard events that live in the carrier.

    Regression: recovery used to filter decoded events by the sequence numbers
    present in the visible audit_log.  With an emptied decoy table that filter
    returned zero events even though every event was recoverable from the
    external carrier.
    """
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)
        ga.calibrate()

        ga.log_event("carrier-survives-DELETE-audit_log")
        assert _drain_external_carrier_bits(db, ga) == 0

        recovered_before = ga.recover_events()
        assert any("carrier-survives-DELETE-audit_log" in m
                   for _, m in recovered_before)

        con = sqlite3.connect(db, timeout=30)
        con.execute("DELETE FROM audit_log")
        con.execute("DELETE FROM audit_archive")
        con.commit()
        con.close()

        recovered_after = ga.recover_events()
        msgs = [msg for _, msg in recovered_after]
        assert any("carrier-survives-DELETE-audit_log" in msg for msg in msgs), msgs
        assert len(recovered_after) >= len(recovered_before)

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_external_carrier_recovers_after_drop_audit_log():
    """DROP TABLE audit_log must not discard carrier events either."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)
        ga.calibrate()

        ga.log_event("carrier-survives-DROP-audit_log")
        assert _drain_external_carrier_bits(db, ga) == 0

        con = sqlite3.connect(db, timeout=30)
        con.execute("DROP TABLE audit_log")
        con.execute("DROP TABLE audit_archive")
        con.commit()
        con.close()

        recovered = ga.recover_events()
        msgs = [msg for _, msg in recovered]
        assert any("carrier-survives-DROP-audit_log" in msg for msg in msgs), msgs

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _modified_carrier_ids(db_path: str, ga: GhostAuditInterceptor) -> list[int]:
    con = sqlite3.connect(db_path, timeout=30)
    try:
        return [
            row[0]
            for row in con.execute(
                f"SELECT id FROM {ga._engine.AUX_MANIFEST_TABLE} "
                "WHERE was_modified=1 ORDER BY id"
            ).fetchall()
        ]
    finally:
        con.close()


def test_recovery_keeps_bit_positions_when_modified_row_is_deleted():
    """A missing modified row is an erasure at its original bit position.

    Regression: the decoder used to advance a channel's bit counter only when
    a row decoded successfully.  Deleting one modified payload row therefore
    shifted all later bits left and gave Reed-Solomon wrong erasure positions,
    losing an event even though one erased bit is trivially recoverable.
    """
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)
        ga.calibrate()

        ga.log_event("recover-after-row-deletion")
        assert _drain_external_carrier_bits(db, ga) == 0
        assert any(
            "recover-after-row-deletion" in msg
            for _, msg in ga.recover_events()
        )

        modified = _modified_carrier_ids(db, ga)
        assert len(modified) > 10
        victim = modified[len(modified) // 2]

        con = sqlite3.connect(db, timeout=30)
        con.execute(
            f"DELETE FROM {ga.config.table} "
            f"WHERE {ga.config.id_field}=?",
            (victim,),
        )
        con.commit()
        con.close()

        recovered = ga.recover_events()
        assert any(
            "recover-after-row-deletion" in msg for _, msg in recovered
        ), recovered
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_recovery_keeps_bit_positions_when_modified_row_mac_fails():
    """A modified row whose MAC no longer matches is an erasure, not a shift."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)
        ga.calibrate()

        ga.log_event("recover-after-row-tamper")
        assert _drain_external_carrier_bits(db, ga) == 0
        assert any(
            "recover-after-row-tamper" in msg
            for _, msg in ga.recover_events()
        )

        modified = _modified_carrier_ids(db, ga)
        assert len(modified) > 10
        victim = modified[len(modified) // 2]

        con = sqlite3.connect(db, timeout=30)
        con.execute(
            f"UPDATE {ga.config.table} "
            f"SET {ga.config.semantic_field} = "
            f"{ga.config.semantic_field} || ' tampered' "
            f"WHERE {ga.config.id_field}=?",
            (victim,),
        )
        con.commit()
        con.close()

        recovered = ga.recover_events()
        assert any(
            "recover-after-row-tamper" in msg for _, msg in recovered
        ), recovered
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v9_recovers_multiple_events_in_distinct_slots():
    """Regression: each flushed event must keep its own slot/header.

    Before the fix every payload header was written to slot 0, so recovering
    after several events returned only the last one.
    """
    d = _tmpdir()
    try:
        db = _make_app_db(d)  # 5000 rows, enough for 3 x 1600-row slots
        ga = _make_external_ga_slots(db, slot_size=1600, slot_count=3)
        ga.calibrate()

        messages = ["event-alpha", "event-bravo", "event-charlie"]
        for msg in messages:
            seq = ga.log_event(msg)
            assert seq is not None
            assert _drain_external_carrier_rows(db, ga) == 0
            assert ga.flush_headers() == 1

        assert ga.pending_event_count() == 0
        assert ga._used_slots == {0, 1, 2}

        recovered = ga.recover_events()
        assert [s for s, _ in recovered] == [1, 2, 3]
        assert [m for _, m in recovered] == messages
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v9_slot_capacity_rejects_instead_of_overwriting():
    """Capacity exhaustion must raise, never silently replace an old event."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga_slots(db, slot_size=1600, slot_count=2)
        ga.calibrate()

        ga.log_event("keep-me-1")
        assert _drain_external_carrier_rows(db, ga) == 0
        ga.flush_headers()

        ga.log_event("keep-me-2")
        assert _drain_external_carrier_rows(db, ga) == 0
        ga.flush_headers()

        with pytest.raises(QueueOverflowError):
            ga.log_event("overflow-must-not-be-stored")

        recovered = ga.recover_events()
        msgs = [m for _, m in recovered]
        assert len(recovered) == 2
        assert "keep-me-1" in msgs
        assert "keep-me-2" in msgs
        assert "overflow-must-not-be-stored" not in msgs
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v9_restart_recovers_flushed_events():
    """A new instance (no force_reinit) must not reuse flushed slots."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        messages = ["restart-one", "restart-two", "restart-three"]

        ga = _make_external_ga_slots(db, slot_size=1600, slot_count=3)
        ga.calibrate()
        for msg in messages:
            ga.log_event(msg)
            assert _drain_external_carrier_rows(db, ga) == 0
            ga.flush_headers()
        ga.close()

        ga2 = _make_external_ga_slots(
            db, slot_size=1600, slot_count=3, force_reinit=False
        )
        ga2.calibrate()
        recovered = ga2.recover_events()
        assert [s for s, _ in recovered] == [1, 2, 3]
        assert [m for _, m in recovered] == messages
        ga2.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_v9_restart_recovers_completed_event_before_header_flush():
    """A crash between last bit and header flush must not lose the event.

    The completed payload stays in the pending queue with its slot; on the
    next start the header is rewritten from that durable queue row.
    """
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga_slots(db, slot_size=1600, slot_count=3)
        ga.calibrate()

        ga.log_event("flushed-first")
        assert _drain_external_carrier_rows(db, ga) == 0
        ga.flush_headers()

        # Bits for this event are embedded, but the header is intentionally
        # not flushed here (close() does not flush either).
        ga.log_event("crash-before-header")
        assert _drain_external_carrier_rows(db, ga) == 0
        assert len(ga._completed_payloads) == 1
        ga.close()

        ga2 = _make_external_ga_slots(
            db, slot_size=1600, slot_count=3, force_reinit=False
        )
        ga2.calibrate()
        recovered = ga2.recover_events()
        assert [s for s, _ in recovered] == [1, 2]
        msgs = [m for _, m in recovered]
        assert "flushed-first" in msgs
        assert "crash-before-header" in msgs
        ga2.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_r03_divergent_evolve_root_fails_closed_and_explicit_resync_verifies(
    capsys,
):
    """R-03: equal counter/divergent root fails closed unless explicitly resynced.

    Default startup raises STATE_ROOT_MISMATCH and leaves .evolve untouched.
    An explicit resync writes the committed counter/root, verifies it by
    reading it back, and only then reports success.
    """
    d = _tmpdir()
    try:
        db = os.path.join(d, "test.db")
        key = "r03-fix-key-0123456789"
        ga = GhostAuditInterceptor(
            db_path=db,
            carrier_config=v7_default_config(),
            secret_key=key,
            force_reinit=True,
            verbose=False,
            temporal_delay_rows=0,
            target_spread_factor=0,
        )
        ga.log_event("r03-event-1")
        ga.log_event("r03-event-2")
        count = ga._engine._key_evolve_count
        assert count > 0
        evolve_path = os.path.splitext(db)[0] + ".evolve"
        db_root = ga._engine.get_verification_digest()
        if isinstance(db_root, bytes):
            db_root = db_root.hex()
        original = open(evolve_path, "r", encoding="utf-8").read().strip()
        parts = original.split(" ", 2)
        assert parts[0] == "committed" and int(parts[1]) == count
        assert parts[2] == db_root
        ga.close()

        bad_root = "00" * 32
        tampered = f"committed {count} {bad_root}\n"
        with open(evolve_path, "w", encoding="utf-8") as fh:
            fh.write(tampered)
        capsys.readouterr()

        # Default startup fails closed without claiming a resync.
        with pytest.raises(RuntimeError, match="STATE_ROOT_MISMATCH"):
            GhostAuditInterceptor(
                db_path=db,
                carrier_config=v7_default_config(),
                secret_key=key,
                force_reinit=False,
                verbose=True,
                temporal_delay_rows=0,
                target_spread_factor=0,
            )
        out = capsys.readouterr().out
        assert "resynced" not in out
        assert open(evolve_path, "r", encoding="utf-8").read() == tampered

        # Explicit resync actually persists and read-back verifies the root.
        ga2 = GhostAuditInterceptor(
            db_path=db,
            carrier_config=v7_default_config(),
            secret_key=key,
            force_reinit=False,
            resync_external_state=True,
            verbose=True,
            temporal_delay_rows=0,
            target_spread_factor=0,
        )
        out = capsys.readouterr().out
        assert "Merkle root mismatch" in out
        assert "resynced and verified" in out
        persisted = open(evolve_path, "r", encoding="utf-8").read()
        assert persisted == f"committed {count} {db_root}\n"
        assert bad_root not in persisted
        assert ga2._engine._key_evolve_count == count

        ga2.log_event("r03-event-3")
        ga2.close()
        after = open(evolve_path, "r", encoding="utf-8").read().strip()
        assert after.startswith(f"committed {count + 1} ")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_r03_resync_errors_are_not_swallowed_and_success_requires_readback(
    monkeypatch,
):
    """R-03: write failures propagate and unpersisted resync is not success."""
    from core.ghost_audit_v7 import ExternalStateCounter

    d = _tmpdir()
    try:
        path = os.path.join(d, ".evolve")
        counter = ExternalStateCounter(path)
        root = "ab" * 32

        def fail_write(_path, _content):
            raise OSError("simulated disk full")

        monkeypatch.setattr(counter, "_write_atomic", fail_write)
        with pytest.raises(OSError, match="simulated disk full"):
            counter.write(1, root)

        # A no-op write makes read-back disagree with the requested state; the
        # write must report failure instead of claiming success.
        monkeypatch.setattr(counter, "_write_atomic", lambda _path, _content: None)
        with pytest.raises(RuntimeError, match="EXTERNAL_STATE_WRITE_VERIFY_FAILED"):
            counter.write(1, root)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_force_reinit_refuses_to_destroy_existing_events():
    """force_reinit=True must not silently destroy recoverable carrier events."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga_slots(db, slot_size=1600, slot_count=3)
        ga.calibrate()
        ga.log_event("do-not-destroy")
        assert _drain_external_carrier_rows(db, ga) == 0
        ga.flush_headers()
        ga.close()

        with pytest.raises(RuntimeError, match="Refusing to force-reinitialise"):
            _make_external_ga_slots(db, slot_size=1600, slot_count=3,
                                    force_reinit=True)

        # Explicit opt-in still allows a deliberate wipe.
        ga2 = _make_external_ga_slots(
            db, slot_size=1600, slot_count=3, force_reinit=True,
            allow_destructive_reinit=True,
        )
        ga2.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_calibrate_floats_warns_after_events(caplog):
    """calibrate_floats() after embedding must warn about recovery risk."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga_slots(db, slot_size=1600, slot_count=3)
        ga.calibrate()
        ga.log_event("float-warning-event")
        assert _drain_external_carrier_rows(db, ga) == 0
        ga.flush_headers()

        with caplog.at_level(logging.WARNING):
            ga.calibrate_floats(sample_size=100)

        assert any(
            "calibrate_floats() called with existing" in record.message
            for record in caplog.records
        )
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_integer_channel_resolves_column():
    """_resolve_channels detects integer_channel_field and sets the flag."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        # Add ui_prefs column
        con = sqlite3.connect(db, timeout=30)
        con.execute("ALTER TABLE users ADD COLUMN ui_prefs INTEGER DEFAULT 0")
        con.commit()
        con.close()

        cfg = CarrierConfig(
            table="users", id_field="id", semantic_field="bio",
            float_a_field="trust_score", float_b_field="profile_score",
            tilde_field="avatar_url", integer_channel_field="ui_prefs",
            slot_size=5000, slot_count=1,
        )
        ga = GhostAuditInterceptor(
            db_path=db, carrier_config=cfg,
            secret_key="test-v9-interceptor-key-0123456789",
            force_reinit=True, verbose=False,
            temporal_delay_rows=0, target_spread_factor=0,
        )
        assert ga._engine._use_integer_ch0
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_integer_channel_fallback_when_column_missing():
    """When integer_channel_field column doesn't exist, fallback to semantic Ch0."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)

        cfg = CarrierConfig(
            table="users", id_field="id", semantic_field="bio",
            float_a_field="trust_score", float_b_field="profile_score",
            tilde_field="avatar_url", integer_channel_field="ui_prefs",
            slot_size=5000, slot_count=1,
        )
        ga = GhostAuditInterceptor(
            db_path=db, carrier_config=cfg,
            secret_key="test-v9-interceptor-key-0123456789",
            force_reinit=True, verbose=False,
            temporal_delay_rows=0, target_spread_factor=0,
        )
        assert not ga._engine._use_integer_ch0
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_integer_channel_write_to_field_instead_of_bio():
    """Ch0 bit is written to integer field LSB, bio stays unchanged."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        con = sqlite3.connect(db, timeout=30)
        con.execute("ALTER TABLE users ADD COLUMN ui_prefs INTEGER DEFAULT 0")
        con.commit()
        con.close()

        cfg = CarrierConfig(
            table="users", id_field="id", semantic_field="bio",
            float_a_field="trust_score", float_b_field="profile_score",
            tilde_field="avatar_url", integer_channel_field="ui_prefs",
            slot_size=5000, slot_count=1,
        )
        ga = GhostAuditInterceptor(
            db_path=db, carrier_config=cfg,
            secret_key="test-v9-interceptor-key-0123456789",
            force_reinit=True, verbose=False,
            temporal_delay_rows=0, target_spread_factor=0,
        )
        ga.calibrate()

        fields = {"bio": "She is currently working on the platform.",
                  "trust_score": 0.75, "profile_score": 0.50,
                  "avatar_url": "https://cdn.example.com/1.jpg",
                  "ui_prefs": 2}   # binary 10 — LSB = 0

        original_bio = fields["bio"]
        original_ui = fields["ui_prefs"]

        # Log an event so bits are pending
        ga.log_event("test")

        # Use a payload row (not header row). Row 73 is the first payload row.
        result = ga.intercept_result(73, fields)

        # bio must never change when integer_ch0 is active
        assert result.fields["bio"] == original_bio, "bio must not change with integer Ch0"

        # ui_prefs must only have its LSB modified (bits 1+ unchanged)
        assert result.fields["ui_prefs"] in (original_ui, original_ui ^ 1), (
            f"ui_prefs changed to {result.fields['ui_prefs']}, expected {original_ui} or {original_ui ^ 1}"
        )

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_integer_channel_roundtrip():
    """Full write→recover cycle preserves data with integer Ch0."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        con = sqlite3.connect(db, timeout=30)
        con.execute("ALTER TABLE users ADD COLUMN ui_prefs INTEGER DEFAULT 0")
        con.commit()
        con.close()

        cfg = CarrierConfig(
            table="users", id_field="id", semantic_field="bio",
            float_a_field="trust_score", float_b_field="profile_score",
            tilde_field="avatar_url", integer_channel_field="ui_prefs",
            slot_size=5000, slot_count=1,
        )
        ga = GhostAuditInterceptor(
            db_path=db, carrier_config=cfg,
            secret_key="test-v9-interceptor-key-0123456789",
            force_reinit=True, verbose=False,
            temporal_delay_rows=0, target_spread_factor=0,
        )
        ga.calibrate()

        ga.log_event("user=alice action=login")

        con = sqlite3.connect(db, timeout=30)
        rows = con.execute("SELECT id, bio, trust_score, profile_score, avatar_url, ui_prefs FROM users ORDER BY id").fetchall()
        con.close()

        for row in rows:
            rid, bio, ts, ps, av, uip = row
            fields = {"bio": bio, "trust_score": ts,
                      "profile_score": ps, "avatar_url": av,
                      "ui_prefs": uip or 0}
            result = ga.intercept(rid, fields)

            con2 = sqlite3.connect(db, timeout=30)
            con2.execute("PRAGMA journal_mode=WAL")
            con2.execute(
                "UPDATE users SET bio=?, trust_score=?, profile_score=?, avatar_url=?, ui_prefs=? WHERE id=?",
                (result["bio"], result["trust_score"],
                 result["profile_score"], result["avatar_url"],
                 result["ui_prefs"], rid),
            )
            con2.commit()
            con2.close()

            if ga.pending_bit_count() == 0:
                break

        assert ga.pending_bit_count() == 0

        recovered = ga.recover_events()
        assert len(recovered) >= 1
        assert any("alice" in msg for _, msg in recovered)

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_semantic_ch0_roundtrip_without_integer_field():
    """When integer_channel_field is empty, synonym Ch0 roundtrip still works."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        cfg = CarrierConfig(
            table="users", id_field="id", semantic_field="bio",
            float_a_field="trust_score", float_b_field="profile_score",
            tilde_field="avatar_url",
            integer_channel_field="",
            slot_size=5000, slot_count=1,
        )
        ga = GhostAuditInterceptor(
            db_path=db, carrier_config=cfg,
            secret_key="test-v9-interceptor-key-0123456789",
            force_reinit=True, verbose=False,
            temporal_delay_rows=0, target_spread_factor=0,
        )
        ga.calibrate()
        assert not ga._engine._use_integer_ch0

        ga.log_event("fallback test message")

        con = sqlite3.connect(db, timeout=30)
        rows = con.execute(
            "SELECT id, bio, trust_score, profile_score, avatar_url "
            "FROM users ORDER BY id"
        ).fetchall()
        con.close()

        for rid, bio, ts, ps, av in rows:
            fields = {"bio": bio, "trust_score": ts,
                      "profile_score": ps, "avatar_url": av}
            r = ga.intercept_result(rid, fields)

            con2 = sqlite3.connect(db, timeout=30)
            con2.execute("PRAGMA journal_mode=WAL")
            con2.execute(
                "UPDATE users SET bio=?, trust_score=?, profile_score=?, avatar_url=? WHERE id=?",
                (r.fields["bio"], r.fields["trust_score"],
                 r.fields["profile_score"], r.fields["avatar_url"], rid),
            )
            con2.commit()
            con2.close()

            if ga.pending_bit_count() == 0:
                break

        assert ga.pending_bit_count() == 0

        recovered = ga.recover_events()
        assert len(recovered) >= 1
        assert any("fallback" in msg for _, msg in recovered)

        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_app_table_write_is_single_statement():
    """After intercept(), the app makes ONE update — no double-write."""
    d = _tmpdir()
    try:
        db = _make_app_db(d)
        ga = _make_external_ga(db)

        ga.log_event("sentinel event")

        updates_on_users = []
        ga._engine.conn.set_trace_callback(
            lambda s: updates_on_users.append(s)
            if "UPDATE" in s.upper() and "users" in s.lower() else None
        )

        fields = {"bio": "She is currently working on the platform.",
                  "trust_score": 0.75, "profile_score": 0.50,
                  "avatar_url": "https://cdn.example.com/1.jpg"}

        before = len(updates_on_users)
        ga.intercept(row_id=1, fields=fields)
        after = len(updates_on_users)

        assert after == before, (
            f"intercept() must not write to DB, saw {after - before} UPDATE(s)"
        )
        ga._engine.conn.set_trace_callback(None)
        ga.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    tests = [
        test_carrier_config_valid,
        test_carrier_config_rejects_same_float_fields,
        test_v7_default_config,
        test_calibrator_fit_and_roundtrip,
        test_calibrator_unfitted_no_crash,
        test_calibrator_no_keyword_unchanged,
        test_text_shape_carrier_oxford_roundtrip,
        test_text_shape_carrier_rejects_unsafe_text,
        test_pending_payload_drains_correctly,
        test_encode_decode_bit_roundtrip,
        test_intercept_no_pending_passthrough,
        test_intercept_does_not_write_db,
        test_intercept_modifies_fields_when_bits_pending,
        test_intercept_drains_queue_over_multiple_calls,
        test_intercept_result_reports_carrier_gating_without_consuming_bit,
        test_text_shape_coverage_reports_empirical_ratio,
        test_pending_event_count,
        test_calibration_shifts_synonym_distribution,
        test_v7_passthrough_log_and_recover,
        test_log_event_returns_sequence_number,
        test_checkpoint_valid_after_log,
        # External carrier tests
        test_external_carrier_does_not_create_sys_cache,
        test_external_carrier_orig_ids_from_real_table,
        test_external_carrier_no_write_gate_on_app_table,
        test_external_carrier_intercept_and_log,
        test_app_table_write_is_single_statement,
        test_integer_channel_resolves_column,
        test_integer_channel_fallback_when_column_missing,
        test_integer_channel_write_to_field_instead_of_bio,
        test_integer_channel_roundtrip,
        test_semantic_ch0_roundtrip_without_integer_field,
    ]
    passed = failed = 0
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
            passed += 1
        except Exception as e:
            import traceback
            print(f"  FAIL  {t.__name__}: {e}")
            traceback.print_exc()
            failed += 1

    print(f"\n{passed}/{passed+failed} passed")
