#!/usr/bin/env python3
"""
GhostAudit — Quickstart Demo (V9 external carrier + V9.14 checkpoints)

Shows the core workflow:
  1. Create a realistic app table and initialise the V9 interceptor on it
  2. Log an event; the interceptor embeds it steganographically in the app
     rows (one UPDATE per row via intercept())
  3. Recover the event from the hidden carrier layer
  4. Export chained, TSA-backed V2 checkpoints as external witnesses
  5. Simulate an attacker deleting the visible log tables, recover the event
     from the external carrier (the source of truth), and show that the old
     checkpoint is still valid but no longer matches the current DB
     (``current_match`` — a TSA proves existence at a point in time, not
     that the database still matches)

Run:
    python quickstart.py
"""

import json
import secrets
import sqlite3
import os
import random
from core.carrier_config import CarrierConfig
from core.ghost_audit_v9 import GhostAuditInterceptor
from core.checkpoint_chain import compute_checkpoint_hash

DB       = "quickstart_demo.db"
EVOLVE   = "quickstart_demo.evolve"
CKPT     = "quickstart_demo_checkpoint.json"
CKPT2    = "quickstart_demo_checkpoint_2.json"
CHAIN    = "quickstart_demo.checkpoint_chain.json"
DB_FILES = (DB, DB + "-wal", DB + "-shm")
STATE_FILES = (CHAIN, CHAIN + ".pending", CHAIN + ".lock")

SLOT_SIZE = 5000

# Clean slate
for f in (*DB_FILES, EVOLVE, CKPT, CKPT2, *STATE_FILES):
    if os.path.exists(f):
        os.remove(f)

# --- 1. Setup: realistic app table + V9 interceptor ---
con = sqlite3.connect(DB, timeout=30)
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
rng = random.Random(42)
bios = [
    "She is currently working on auth, billing and analytics.",
    "He is presently active on search, storage and sync.",
    "The system is currently operating across api, cache and workers.",
    "User is online and working on deploys, metrics and alerts.",
    "Currently focused on database, indexing and migration tasks.",
]
rows = []
for i in range(1, SLOT_SIZE + 1):
    ts = max(0.01, min(0.99, rng.gauss(0.75, 0.12)))
    ps = max(0.01, min(0.99, rng.gauss(0.50, 0.15)))
    rows.append((i, bios[i % len(bios)], ts, ps, f"https://cdn.example.com/avatars/{i}.jpg"))
con.executemany("INSERT INTO users VALUES (?,?,?,?,?)", rows)
con.commit()
con.close()

cfg = CarrierConfig(
    table="users",
    id_field="id",
    semantic_field="bio",
    float_a_field="trust_score",
    float_b_field="profile_score",
    tilde_field="avatar_url",
    slot_size=SLOT_SIZE,
    slot_count=1,
)

key = secrets.token_hex(32)   # 256-bit master key — keep this secret!
ga = GhostAuditInterceptor(
    db_path=DB,
    carrier_config=cfg,
    secret_key=key,
    external_state_path=EVOLVE,
    force_reinit=True,
    verbose=False,
    temporal_delay_rows=0,
    target_spread_factor=0,  # embed immediately (demo; production may spread)
)
print("GhostAudit V9 initialised on external carrier 'users'.\n")

# --- 2. Log an audit event (embedded via intercept()) ---
event = "user=alice action=login ip=192.168.1.10"
ga.calibrate()
ga.log_event(event)

def _drain_pending_bits(ga, max_passes: int = 50) -> int:
    """Simulate the app writing rows with the returned stego overlay.

    The queue is drained one bit-tuple per app write, so several passes over
    the carrier rows may be needed for larger payloads.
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

    for _ in range(max_passes):
        if ga.pending_bit_count() == 0:
            break
        con = sqlite3.connect(DB, timeout=30)
        rows = con.execute(
            f"SELECT {cfg.id_field}, {select_cols} FROM {cfg.table} ORDER BY {cfg.id_field}"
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
            set_cols = ", ".join(f"{c}=?" for c in fields)
            con = sqlite3.connect(DB, timeout=30)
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


remaining = _drain_pending_bits(ga)
print(f"  logged: {event}")
print(f"  carrier bits drained (remaining pending: {remaining})")

# --- 3. Recovery from hidden carrier layer ---
recovered = ga.recover_events()
print(f"\nRecovered {len(recovered)} event(s) from the '{cfg.table}' carrier layer:")
for seq, msg in recovered:
    print(f"  [{seq}] {msg}")

mac_ok = all(r["valid"] for r in ga.verify_all_event_macs())
print(f"Per-event MACs (visible audit_log): {'ALL VALID ✓' if mac_ok else 'TAMPERING DETECTED ✗'}")

# --- 4. Chained, TSA-backed V2 checkpoints ---
print("\n--- Checkpoint v2 (chained + RFC 3161 witness) ---")
cp1 = ga.export_checkpoint(CKPT, mode="auto", tsa_timeout=15.0)
w1 = cp1["witness"]
print(f"Checkpoint 1: seq={cp1['checkpoint_seq']} root={cp1['root'][:16]}...")
print(f"  witness     : {w1['mode']} (scope={w1.get('tsa_scope') or 'n/a'}, backed={w1.get('tsa_ok') is True})")
print(f"  gen_time    : {w1.get('gen_time_iso')}")
print(f"  content     : {cp1['content_digest'][:24]}…")
print(f"  chain hash  : {cp1['checkpoint_hash'][:24]}…")

res1 = ga.verify_checkpoint(cp1)
print(f"  verify      : valid={res1['valid']} current_match={res1['current_match']} backed={res1['backed']}")
print(f"  details     : {res1['details']}")

cp2 = ga.export_checkpoint(CKPT2, mode="auto", tsa_timeout=15.0)
print(f"\nCheckpoint 2: seq={cp2['checkpoint_seq']} prev={str(cp2['prev_checkpoint_hash'])[:24]}…")
chain = ga.verify_checkpoint_chain([cp1, cp2])
print(f"Chain verify : valid={chain['valid']} current_match={chain['current_match']} "
      f"head={str(chain['head_checkpoint_hash'])[:24]}…")
if not chain["valid"]:
    print(f"  errors      : {chain['errors']}")

# Demonstrate tamper detection: modify a content field, keep public hashes.
tampered = json.loads(json.dumps(cp2))
tampered["root"] = "00" * 32
tampered["checkpoint_hash"] = compute_checkpoint_hash(tampered)
res_t = ga.verify_checkpoint(tampered, previous_checkpoint=cp1)
print(f"\nTamper demo  : valid={res_t['valid']} (expected False) — {res_t['details']}")

# --- 5. Attacker deletes the visible log tables ---
print("\nAttacker deleted audit_log and audit_archive.")
attacker_con = sqlite3.connect(DB)
attacker_con.execute("DELETE FROM audit_log")
attacker_con.execute("DELETE FROM audit_archive")
attacker_con.commit()
attacker_con.close()

# Recovery after deletion: the external carrier is the source of truth and
# must not be filtered by the (now emptied) visible log.
recovered_after_delete = ga.recover_events()
print(f"\nRecovered {len(recovered_after_delete)} event(s) from the carrier "
      f"after the visible log was deleted:")
for seq, msg in recovered_after_delete:
    print(f"  [{seq}] {msg}")
print("Recovery does not depend on the visible log; the carrier is authoritative.")

res_after = ga.verify_checkpoint(cp1)
print(f"Old checkpoint after deletion: valid={res_after['valid']} "
      f"current_match={res_after['current_match']} (expected valid=True, current_match=False)")
print("A TSA proves existence of the digest at a point in time — not that the")
print("database still matches it. Keep checkpoints in an external location.")

# --- Cleanup ---
ga.close()
for f in (*DB_FILES, EVOLVE, CKPT, CKPT2, *STATE_FILES):
    if os.path.exists(f):
        os.remove(f)
