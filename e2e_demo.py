"""
GhostAudit V9 — End-to-End Recovery Demo
=========================================

Zeigt den Kern des Projekts:
  1. Eine echte App-Tabelle (users) dient als steganographischer Carrier.
  2. Audit-Events werden via intercept() in normale App-Writes eingebettet.
  3. Ein privilegierter Angreifer loescht die sichtbaren audit_log-Tabellen.
  4. recover_events() liest die Forensic-Daten trotzdem aus dem Carrier.

Konfiguration folgt dem verifizierten Test-Pfad (1 Slot / 5000 Rows,
WAL-Mode, pro-Row-Connection) — siehe tests/test_v9_interceptor.py.
"""

import os
import secrets
import sqlite3
import tempfile
import random

from core.carrier_config import CarrierConfig
from core.ghost_audit_v9 import GhostAuditInterceptor


# ---------------------------------------------------------------------------
# 1. App-Tabelle anlegen (die "echte" Anwendung)
# ---------------------------------------------------------------------------

WORKDIR = tempfile.mkdtemp(prefix="ghostaudit_e2e_")
DB = os.path.join(WORKDIR, "app.db")

SLOT_SIZE = 5000      # 1 Slot, wie der verifizierte Test-Pfad
SLOT_COUNT = 1
TOTAL_ROWS = SLOT_SIZE * SLOT_COUNT   # 5000

import random
rng = random.Random(42)
BIOS = [
    "She is currently working on auth, billing and analytics.",
    "He is presently active in ops and security.",
    "They are currently building the data pipeline.",
    "We are presently reviewing the access logs.",
]

con = sqlite3.connect(DB, timeout=30)
con.execute("PRAGMA journal_mode=WAL")
con.execute(
    """
    CREATE TABLE users (
        id            INTEGER PRIMARY KEY,
        bio           TEXT NOT NULL DEFAULT '',
        trust_score   REAL NOT NULL DEFAULT 0.5,
        profile_score REAL NOT NULL DEFAULT 0.5,
        avatar_url    TEXT NOT NULL DEFAULT ''
    );
    """
)
con.executemany(
    "INSERT INTO users (id, bio, trust_score, profile_score, avatar_url) "
    "VALUES (?, ?, ?, ?, ?)",
    [
        (i, rng.choice(BIOS), 0.5 + (i % 50) * 0.01, 0.3 + (i % 30) * 0.02,
         f"https://cdn.example.com/u{i}.png")
        for i in range(1, TOTAL_ROWS + 1)
    ],
)
con.commit()
con.close()
print(f"[setup] App-DB: {DB}")
print(f"[setup] {TOTAL_ROWS} Carrier-Rows in 'users' ({SLOT_COUNT} Slot x {SLOT_SIZE})")

# ---------------------------------------------------------------------------
# 2. Interceptor konfigurieren (V9 External-Carrier-Pfad)
# ---------------------------------------------------------------------------

carrier = CarrierConfig(
    table="users",
    id_field="id",
    semantic_field="bio",
    float_a_field="trust_score",
    float_b_field="profile_score",
    tilde_field="avatar_url",
    slot_size=SLOT_SIZE,
    slot_count=SLOT_COUNT,
)

key = secrets.token_hex(32)   # 256-bit master key - keep this secret!
ga = GhostAuditInterceptor(
    db_path=DB,
    carrier_config=carrier,
    secret_key=key,
    verbose=False,
    temporal_delay_rows=6,
    target_spread_factor=0,   # Scheduler fuer Demo deaktivieren
    force_reinit=True,
)
ga.calibrate()
print("[setup] Interceptor bereit, semantisch kalibriert.")

# ---------------------------------------------------------------------------
# 3. Audit-Events loggen
# ---------------------------------------------------------------------------

EVENTS = [
    "user=alice action=login ip=10.0.0.1",
]
seqs = [ga.log_event(msg) for msg in EVENTS]
print(f"\n[log] {len(EVENTS)} Audit-Event eingereiht (seqs={seqs})")

# ---------------------------------------------------------------------------
# 4. App-Writes simulieren -> stego-Embedding passiert hier
#    (WAL-Mode + pro-Row-Connection, wie der verifizierte Test-Pfad)
# ---------------------------------------------------------------------------

con = sqlite3.connect(DB, timeout=30)
con.execute("PRAGMA journal_mode=WAL")
rows = con.execute(
    "SELECT id, bio, trust_score, profile_score, avatar_url FROM users ORDER BY id"
).fetchall()
con.close()

embedded = 0
for (rid, bio, ts, ps, av) in rows:
    fields = {
        "bio": bio,
        "trust_score": ts,
        "profile_score": ps,
        "avatar_url": av,
    }
    final = ga.intercept(rid, fields)
    if final != fields:
        embedded += 1
        con2 = sqlite3.connect(DB, timeout=30)
        con2.execute("PRAGMA journal_mode=WAL")
        con2.execute(
            "UPDATE users SET bio=?, trust_score=?, profile_score=?, avatar_url=? "
            "WHERE id=?",
            (final["bio"], final["trust_score"], final["profile_score"],
             final["avatar_url"], rid),
        )
        con2.commit()
        con2.close()
    if ga.pending_bit_count() == 0:
        break

ga._engine.conn.commit()
ga.try_flush()          # Header finalisieren
ga._engine.conn.commit()
print(f"[embed] {embedded} Carrier-Rows mit Stego-Bits ueberschrieben")
print(f"[embed] verbleibende Pending-Bits: {ga.pending_bit_count()} "
      f"(0 = alle Events eingebettet)")

# Hinweis: ga bleibt offen, weil Recovery in derselben Instanz laeuft
# (Key/State-Sharing-Bug verhindert aktuell Recovery in neuer Instanz).

# ---------------------------------------------------------------------------
# 5. ANGRIFF: privilegierter User loescht die sichtbaren Log-Tabellen
# ---------------------------------------------------------------------------

con = sqlite3.connect(DB, timeout=30)
con.execute("PRAGMA journal_mode=WAL")
tables = [r[0] for r in con.execute(
    "SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
print(f"\n[attack] Sichtbare Tabellen vor Loeschung: {tables}")

deleted = []
for t in ("audit_log", "audit_archive"):
    if t in tables:
        con.execute(f"DROP TABLE IF EXISTS {t}")
        deleted.append(t)
con.commit()
con.close()
print(f"[attack] Angreifer loescht Koeder-Tabellen: {deleted}")
print("[attack] Mitlerennen: die echten Events liegen im Carrier 'users'.")

# ---------------------------------------------------------------------------
# 6. RECOVERY: Events aus dem Carrier wiederherstellen
#    Beweis: die Events ueberleben das Loeschen der Koeder-Tabellen.
#
#    Bekannte Limitationen (siehe Commit-History):
#    - Multi-Event: Recovery decodiert aktuell nur das erste Event pro Slot
#      (Flush schreibt hartcodiert Slot 0, Recovery liest 1 Header/Slot).
#      Daher zeigt diese Demo 1 Event.
#    - Neustart: Recovery in einer frischen Interceptor-Instanz (App-Neustart)
#      scheitert an Float-LSB-Carrier-Rounding (MAC ueber REAL-Spalten ist
#      nicht DB-rounding-invariant). Same-Instance-Recovery (wie hier) ist OK.
# ---------------------------------------------------------------------------

recovered = ga.recover_events()
ga.close()

print(f"\n[recover] {len(recovered)} Events aus Carrier rekonstruiert:")
print("-" * 60)
for seq, msg in recovered:
    marker = "OK " if msg in EVENTS else "?? "
    print(f"  [{marker}#{seq}] {msg}")
print("-" * 60)

missing = [e for e in EVENTS if e not in [m for _, m in recovered]]
if missing:
    print(f"[FAIL] {len(missing)} Events fehlen: {missing}")
else:
    print("[PASS] Alle geloggten Events wurden trotz geloeschter "
          "Koeder-Tabellen vollstaendig wiederhergestellt.")

assert not missing, "Recovery unvollstaendig"
print("\nE2E-Recovery-Demo erfolgreich.")
