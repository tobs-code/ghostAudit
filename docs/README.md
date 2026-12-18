# GhostAudit

> Research project — not intended for production use.
>
> **Normative security reference:** [docs/THREAT_MODEL.md](THREAT_MODEL.md). It defines attacker profiles, trust boundaries, guarantees, failure semantics, invariants and residual risks. Where this README states a stronger claim, the threat model is authoritative.

GhostAudit hides audit logs **steganographically inside ordinary SQLite user data**. In the current V10 path, the carrier is a real application table supplied by the caller, and GhostAudit overlays bits on normal app writes. A privileged attacker who deletes the visible log tables finds nothing — the real forensic data is invisibly embedded in carrier fields and cryptographically secured.

```python
from core.carrier_config import CarrierConfig
from core.ghost_audit_v9 import GhostAuditInterceptor
import secrets

carrier = CarrierConfig(
    table="users",
    id_field="id",
    semantic_field="bio",
    float_a_field="trust_score",
    float_b_field="profile_score",
    tilde_field="avatar_url",
    timestamp_field="created_at",     # V9.3: Ch2 Timestamp-LSB (kein Bio-SPOF)
integer_channel_field="ui_prefs", # V9.9: Ch0 Integer-LSB (kein Synonym-Fingerabdruck)
)

# Option A: Direkter Key (einfach)
ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,
    secret_key=secrets.token_hex(32),
)

# Option B: Threshold Cryptography (V10) — Key nie vollständig an einem Ort
# python scripts/init_shares.py --shares 3 --threshold 2 --out /mnt/a/share.db /mnt/b/share.db /mnt/c/share.db
ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,
    shares=[("/mnt/a/share.db","shamir_shares",1),
            ("/mnt/b/share.db","shamir_shares",2)],
    share_threshold=2,
)
ga.log_event("user=alice action=login ip=10.0.0.1")

# App write hook: one UPDATE, with stego overlay folded into the app fields.
fields = {"bio": bio, "trust_score": trust, "profile_score": profile, "avatar_url": url}
fields = ga.intercept(row_id=user_id, fields=fields)
# UPDATE users SET bio=?, trust_score=?, profile_score=?, avatar_url=? WHERE id=?

# attacker deletes audit_log — recovery still reads the carrier table
events = ga.recover_events()   # → [( 1, "user=alice action=login ip=10.0.0.1")]
```

**How it works:** Events are encoded into synonym choices in bio text, LSBs of float score columns, timestamp-LSB of a write-once datetime column, and URL tilde suffixes — spread across 5 logical channels with RAID-6 erasure coding and Reed-Solomon ECC. An attacker who doesn't know the master key cannot undetectably modify the logs without detection under the stated threat model. Event content is compressed but **not encrypted**; do not log secrets. See [docs/THREAT_MODEL.md](THREAT_MODEL.md).

```
pip install reedsolo cryptography numpy rfc3161ng requests
```

See [quickstart.py](../quickstart.py) for the legacy standalone demo including attack simulation and recovery.

---

> Forschungsprojekt — nicht für den Produktionseinsatz gedacht.

GhostAudit versteckt Audit-Logs steganographisch in normalen SQLite-Nutzerdaten. Der aktuelle V9-Pfad nutzt dafür eine echte Applikationstabelle als Carrier und legt Stego-Bits als minimale Overlays auf normale App-Writes. Ein privilegierter Angreifer, der die sichtbaren Log-Tabellen löscht, findet die echten forensischen Daten nicht — sie sind unsichtbar in Carrier-Feldern eingebettet und kryptographisch gesichert.

---

## Inhaltsverzeichnis

1. [Schnellstart](#schnellstart)
2. [Architektur](#architektur)
3. [Stego-Kanäle](#stego-kanäle)
4. [Schutzschichten](#schutzschichten)
5. [Feature-Übersicht nach Version](#feature-übersicht-nach-version)
6. [Konfiguration & Env-Vars](#konfiguration--env-vars)
7. [API-Referenz](#api-referenz)
8. [Tests ausführen](#tests-ausführen)
9. [Testergebnisse](#testergebnisse)
10. [Bekannte Grenzen](#bekannte-grenzen)
11. [Projektstruktur](#projektstruktur)
12. [Threat Model](THREAT_MODEL.md)

---

## Schnellstart

```bash
pip install reedsolo cryptography numpy
```

```python
from core.carrier_config import CarrierConfig
from core.ghost_audit_v9 import GhostAuditInterceptor
import secrets

# Generiere einen sicheren 256-Bit Schlüssel
my_key = secrets.token_hex(32)

carrier = CarrierConfig(
    table="users",
    id_field="id",
    semantic_field="bio",
    float_a_field="trust_score",
    float_b_field="profile_score",
    tilde_field="avatar_url",
    timestamp_field="created_at",      # V9.3: Ch2 wird via Timestamp-LSB kodiert
    integer_channel_field="ui_prefs",  # V9.9: Ch0 via Integer-LSB, kein Synonym-Fingerabdruck
)

ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,
    secret_key=my_key,
    verbose=False,
    target_spread_factor=10.0, # (V9.1) Streckfaktor relativ zum Event-Intervall
    max_queue_size=100,        # (V9.2) Obergrenze für pending Payloads (pro Prozess)
)
```

> **Hinweis zu Multi-Process Deployments:** In Umgebungen mit mehreren Workern (z.B. Gunicorn) führt jeder Prozess eine eigene In-Memory Queue. Die Persistenz in SQLite sorgt dafür, dass jeder Worker seinen Teil der Audit-Last unabhängig und crash-sicher abarbeitet. Für den Carrier-Slot-Budget siehe unten.

> **Kapazität / Slot-Budget:** Jedes Event belegt einen eigenen Carrier-Slot
> (`slot_count`). Slots werden nicht wiederverwendet, solange ein Event
> wiederherstellbar sein soll. Die maximale Anzahl wiederherzbarer Events ist
> daher `slot_count` (Standard 5). Ist das Budget voll, lehnt `log_event()`
> mit `QueueOverflowError` ab, statt ein altes Event still zu überschreiben.
> `slot_count * slot_size` muss zur verfügbaren Zeilenanzahl der Carrier-Tabelle
> passen; für mehr History `slot_count` (und entsprechend viele Zeilen) erhöhen.
> `max_queue_size` begrenzt zusätzlich noch die Anzahl der pending (noch nicht
> fertig embedden) Events.

ga.calibrate()  # optional: Synonym-Verteilung aus echten Rows lernen
```

Mit Rollback-Schutz und Heartbeat:

```python
ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,
    shares=[("/mnt/a/share.db","shamir_shares",1),
            ("/mnt/b/share.db","shamir_shares",2)],
    share_threshold=2,
    external_state_path="E:\\secure_mount\\audit.evolve",
    metronome_interval=300,   # Heartbeat alle 5 Minuten
    siem_export_path="audit.jsonl",
    siem_export_format="jsonl",
)
```

---

## Architektur

```
SQLite-Datenbank
│
├── audit_log          ← sichtbarer Köder (Angreifer löscht hier)
├── audit_archive      ← zweiter Köder
│
└── users              ← echte App-Tabelle als Carrier (V9)
    │
    ├── Slot 0..4      ← je 1.600 Zeilen
    │   ├── 72 Header-Bits  (keyed Magic, Länge, nsym, Sequence)
    │   └── 1.528 Payload-Zeilen
    │       └── Jede Zeile kodiert alle 5 logischen Streams gleichzeitig (V8 Multiplexing)
    │           {Data0, Data1, Data2, P-Parity, Q-Parity} via HMAC-Permutation auf 5 Carrier
    │
    ├── sys_cache_manifest        ← Row-MACs (5×8 Byte pro Zeile)
    ├── sys_cache_pending_queue   ← Persistente ECC-Bits (V9.1)
    ├── sys_cache_scheduler_state ← Persistente EMA-Raten (V9.1)
    ├── sys_channel_quality       ← EMA-Degradationshistorie pro Kanal
    ├── sys_witness_queue         ← TSA-Witness pending Entries (V9.4)
    ├── merkle_anchor            ← kryptographische Slot-Fingerabdrücke
    ├── event_mac_tags           ← per-Event HMAC-Tags
    └── fs_key_state             ← Forward-Secrecy evolve_count
```

Im V7/V8-Kompatibilitätsmodus heißt die Carrier-Tabelle weiterhin `sys_cache`.
V9 ist der steganalytisch härtere Pfad: Die Carrier-Rows stammen aus einer echten
Applikationstabelle, `sys_cache` wird in diesem Modus nicht synthetisch angelegt,
und das App-Schema wird über `CarrierConfig` beschrieben.

**V8 Multiplexing vs. V7 Round-Robin:**

```
V7: Zeile 0→Ch0, Zeile 1→Ch1, Zeile 2→Ch2, Zeile 3→Parity, Zeile 4→Ch0 (Rep)
V8: Zeile 0→{Ch0,Ch1,Ch2,Ch3,P}, Zeile 1→{Ch0,Ch1,Ch2,Ch3,P} (Rep), Zeile 2→{...}
```

Jeder Kanal nutzt damit alle Zeilen statt ¼ → **4× ECC-Kapazität pro Kanal**.

---

## Stego-Kanäle

Fünf physische Carrier, per HMAC-Permutation pro Zeile auf logische Kanäle gemappt:

| Kanal | Feld | Methode | ORM-Risiko |
|-------|------|---------|------------|
| Ch0 | `ui_prefs` (Integer-LSB, V9.9) | `(current & ~1) \| (bit & 1)` — andere Bits unberührt | Keines — App schreibt es nie, kein statistischer Fingerabdruck |
| Ch1 | `trust_score` | Float LSB-Matching ±1 (stochastisch) | Float-Rounding |
| Ch2 | `created_at` (Timestamp-LSB) | Float/Integer/TEXT → `_parse_timestamp_to_int` → LSB-Embedding (scale=1 für ms, scale=1000 für s) | Keines — write-once, kein ORM-Touch |
| Ch3 | `profile_score` | Float LSB-Matching ±1 (ORM-unabhängig von `bio`) | Float-Rounding |
| Ch4 | `avatar_url` | Tilde-Suffix (`~` = Bit 1) — RFC-3986 unreserved | URL-Normalisierung |

**Carrier-Shuffling:** Die Zuordnung physischer Carrier zu logischen Kanälen wechselt per HMAC pro Zeile. Ein Angriff auf einen physischen Carrier verteilt den Schaden gleichmäßig auf alle 5 logischen Kanäle (~20% pro Kanal).

**Adaptive Probability Scheduler (V9.1):** Um zeitliche Korrelationen zwischen Audit-Events und Carrier-Writes zu unterdrücken, misst der Interceptor via EMA die App-Schreibfrequenz und das Event-Intervall. Die Embedding-Wahrscheinlichkeit $p$ wird dynamisch so angepasst, dass Payloads über einen längeren Zeitraum (`target_spread_factor`) gestreckt werden.

**Persistent Queue Manager (V9.1):** Die `_payload_queue` und der Scheduler-State werden in SQLite persistiert. Audit-Events überleben dadurch Prozess-Restarts ohne Bit-Verlust (Zero-Loss-Integrity).

**Reject-New Overflow Strategy (V9.2):** Bei Erreichen von `max_queue_size` **oder** des Carrier-Slot-Budgets (`slot_count`, ein Event pro Slot, keine Wiederverwendung) werden neue Events mit einem `QueueOverflowError` abgelehnt und ein `SYSTEM_WARNING` im sichtbaren Log erzeugt. Dies verhindert, dass Angreifer alte Events durch Bursts aus der Queue drängen (Anti-History-Flushing) oder still überschreiben.

**Thread-Safety (V9.2):** Der Interceptor ist durch ein internes `threading.Lock` gegen Race-Conditions in Multi-Threaded-Umgebungen (WSGI/ASGI) geschützt.

**Bio-SPOF Fix (V8 → V9 → V9.9):** Carrier 3 war ursprünglich Case-Switching auf `bio` (V7). V8 zog Ch2 auf `profile_score`. V9.3 eliminierte Ch2 per Timestamp-LSB. **V9.9 eliminiert Ch0 endgültig:** Ch0 liegt jetzt auf `ui_prefs` (Integer-LSB), einem Integer-Feld das GhostAudit exklusiv kontrolliert. ORM-Normalisierung betrifft **null** Carrier. Alle 5 Kanäle sind ORM-resistent.

**TextShapeCarrier (V9, Fallback):** Der frühere Trailing-Space-Carrier wurde im V9-Payload-Pfad durch einen opportunistischen Textform-Carrier ersetzt. Seit V9.3 ist er **Fallback** für Ch2: primär wird Ch2 via Timestamp-LSB kodiert. Fallback nur wenn `timestamp_field=""`.

**Synonym-Ch0 (V9.9, Fallback):** Wenn `integer_channel_field=""` oder das konfigurierte Integer-Feld nicht in der Tabelle existiert, fällt Ch0 automatisch auf das alte Synonym-Switching in `bio` zurück. Ein `logger.warning` inkludiert das `ALTER TABLE`-Statement für den manuellen Migrationsschritt.

**Temporal Delay (V9):** Payloads starten nicht immer sofort auf der ersten elegiblen Row. Ein kleiner deterministischer `temporal_delay_rows`-Puffer glättet den direkten `log_event()` → `intercept()`-Pfad, damit das Schreibmuster weniger eng an einzelne Audit-Events gebunden ist.

**Float Warm-up (V9):** Float-LSB-Carrier können optional erst nach `float_warmup_samples` echten Werten aktiviert werden. `calibrate_floats()` lädt die Baseline, `measure_float_coverage()` zeigt den aktuellen Warm-up-Stand.

---

## Schutzschichten

Von innen nach außen:

| # | Schicht | Beschreibung |
|---|---------|--------------|
| 1 | **Reed-Solomon ECC** | Per-Channel RS, nsym=36 Baseline (adaptiv bis 60). Erasures werden doppelt so effizient korrigiert wie Errors. |
| 2 | **Replikation** | Jedes Bit-Tupel wird in 1–5 konsekutive Zeilen geschrieben. Majority-Vote + MAC-Verifikation bei Extraktion. |
| 3 | **Per-Channel Row-MAC** | 5×8-Byte HMACs pro Zeile. Fehlgeschlagener MAC oder fehlende modifizierte Zeile → Bit als Erasure an der ursprünglichen Position markiert (RS-Bonus, keine Bit-Verschiebung). |
| 4 | **HMAC-SHA256** | 16-Byte-MAC pro Payload-Block. Verhindert unentdeckte Korruption (0% CORRUPTED_LEAK). |
| 5 | **RAID-6 P+Q Parität** | XOR-Parität (P) + GF(2⁸)-gewichtete Parität (Q). Toleriert Verlust beliebiger 2/5 Kanäle. |
| 6 | **Carrier-Shuffling** | HMAC-basierte Permutation pro Zeile. Angreifer kennt Carrier-Zuordnung nicht. |
| 7 | **Forward-Secure Slot-Keys** | HKDF-abgeleitete Subkeys pro Slot. Kompromittierung eines Slots gefährdet keine anderen. |
| 8 | **SQLite Write-Gate** | Trigger blockiert unkontrollierte interne Carrier-Writes im Legacy-Pfad; V9 legt keine Gate-Trigger auf die App-Tabelle. |
| 9 | **Merkle-Root** | HMAC-SHA256-Baum über alle 5 Slots. Erkennt jede nachträgliche Manipulation. |
| 10 | **Forward Secrecy (Anchor-Keys)** | `k_write_merkle` evolviert nach jedem Event via HMAC. Alter Key wird überschrieben. |
| 11 | **Proactive Self-Healing** | Degradierte Slots werden im Hintergrund mit erhöhten ECC-Parametern neu geschrieben. |
| 12 | **TSA Witness (V9.4 / V9.14)** | Ein RFC-3161-Token beweist nur die Existenz des jeweiligen Digests zu `genTime`, nicht Aktualität, Vollständigkeit oder Korrektheit. Ein gemeinsamer Rollback von DB und `.evolve` wird erst durch einen unabhängigen externen Anker plus Pin erkannt (siehe [Threat Model](THREAT_MODEL.md)). |

---

## Feature-Übersicht nach Version

### V7.1 — Forward Secrecy, Metronome, Per-Entry MACs

**Forward Secrecy (Anchor-Keys)**
- `_k_write_merkle` evolviert nach jedem `log_event()`: `k_n = HMAC(k_{n-1}, "evolve")`
- Alter Key wird überschrieben → kein Fälschen alter Anchor-MACs mit aktuellem Speicherdump
- `evolve_count` in `fs_key_state` persistiert → Key wird nach Neustart automatisch nachgezogen
- Verifikation evolviert `k_merkle` von der Basis auf `key_version` → alte Anchors bleiben prüfbar

**Metronome Heartbeats**
- `metronome_interval` (Sekunden, default 0=aus) aktiviert periodische `[METRONOME] beat=N`-Events
- `detect_truncation(recovered_events)` erkennt Heartbeat-Lücken (Hinweis auf gelöschte Events)
- Heartbeat-Zustand in `fs_metronome` persistiert, überlebt Neustarts

**Per-Entry MAC-Tags**
- Jeder `log_event()` speichert `HMAC(k_hmac, seq + event_msg)` in `event_mac_tags`
- `verify_event_mac(seq)` / `verify_all_event_macs()` für feingranulare Verifikation
- Ergänzt Merkle-Root: Merkle sagt *dass* etwas geändert wurde, MAC-Tags sagen *welches* Event

### V8 — Multiplexing & RAID-6

- Alle 5 Kanäle simultan in jede Zeile (statt Round-Robin) → 4× ECC-Kapazität
- Per-Channel Row-MAC (5×8 Byte) für Erasure-Detection auf Kanal-Ebene
- Per-Fragment RS Decode: jedes Replikat wird unabhängig decodiert, erstes sauberes gewinnt
- Keyed Magic-Bytes (kein fixer Marker mehr), Gaussian Seed aus Master-Key, Zufalls-Padding
- Slot-Sequence-Header-Cache: spart 360 SQL-Queries bei sequentiellen Writes

### V8.1 — Bulk-Staging (Performance)

Statt 13.500 Einzel-Statements pro Event: 1× Bulk-SELECT → RAM-Verarbeitung → 2× `executemany`.

| Metrik | Vorher | Nachher | Speedup |
|--------|--------|---------|---------|
| Write (5B) | 345 ms | 126 ms | 2,7× |
| Write (200B) | 393 ms | 129 ms | 3,0× |
| Recovery (5B) | 2.183 ms | 336 ms | 6,5× |
| Recovery (1KB) | 1.496 ms | 355 ms | 4,2× |
| Batch 10× (100B) | 3.050 ms | 1.461 ms | 2,1× |

SQLite-PRAGMAs: `journal_mode=WAL`, `synchronous=NORMAL`, `cache_size=-10000`.

### V8.2 — Adaptive Feedback Loop

Das System passt ECC-Stärke und Replikationen automatisch an die beobachtete Carrier-Qualität an.

**Write-Pfad:** `_probe_carrier_integrity` prüft 15 HMAC-deterministisch gewählte Zeilen. Bei Unsicherheit (D=0.2–0.8) werden 25 weitere nachgezogen (total 40).

**Extract-Pfad:** Row-MAC-Verifikationen liefern per-channel Erasure-Raten → asymmetrischer EMA (α_attack=0.6, α_release=0.1) → persistiert in `sys_channel_quality`.

**Parametermapping:**

| Max Degradation D | nsym-Bump | Min Reps |
|-------------------|-----------|----------|
| < 15% | 0 (→ 36) | 1 |
| 15–40% | +8 (→ 44) | 2 |
| 40–60% | +16 (→ 52) | 3 |
| > 60% | +24 (→ 60) | 4 |

Weitere Fixes: nsym-Baseline auf 36 erhöht, Kaskadenschwelle auf 0.15 gesenkt, nsym-Bugfix (`start_nsym = ecc_symbols + min_nsym` statt `max()`).

### V8.3 — Rollback-Schutz (External State Counter)

`ExternalStateCounter` persistiert `evolve_count + merkle_root` in einer separaten Datei außerhalb der SQLite-DB. Wird die DB auf einen alten Snapshot zurückgesetzt, erkennt das System die Diskrepanz beim nächsten Start und wirft `RuntimeError`.

**Two-Phase Write Protocol** — kein False-Positive bei Systemabsturz:

```
committed 5 abc123...
pending   6 def456...    ← nur während des Write-Fensters
```

| Crash-Zeitpunkt | DB | .evolve | Beim nächsten Start |
|-----------------|----|---------|---------------------|
| Vor begin_write | N | committed=N | OK |
| Nach begin_write, vor DB-commit | N | committed=N, pending=N+1 | pending verworfen |
| Nach DB-commit, vor finalize | N+1 | committed=N, pending=N+1 | pending promoted (Crash Recovery) |
| Nach finalize | N+1 | committed=N+1 | OK |

**Erkennungsmatrix:**

| Angriff | Ergebnis |
|---------|----------|
| Nur DB geklont (DB alt, .evolve neu) | `ROLLBACK_DETECTED` |
| Beide aus gleichem Snapshot | Lokal kein Fehler (dokumentierte Grenze); Erkennung nur über externen Anker + unabhängigen Pin |
| Nur .evolve gelöscht (DB-Counter > 0) | `STATE_FILE_MISSING` (außer `force_reinit=True`) |
| Gleicher Counter, abweichender Merkle-Root | Fail-Closed: `RuntimeError("STATE_ROOT_MISMATCH")`, `.evolve` bleibt unverändert. Nur ein expliziter Admin-Resync (`resync_external_state=True` oder `force_reinit=True`) schreibt per `ExternalStateCounter.write()` atomar, prüft das Persistieren durch Read-Back und meldet Erfolg erst danach; Schreib-/Verify-Fehler werden durchgereicht (Threat Model R-03) |

### V8.4 — Proactive Self-Healing

Während V8.2 ECC-Parameter *reaktiv* beim nächsten Write erhöht, schreibt V8.4 degradierte Slots **proaktiv** neu — bevor ein weiterer Angriff die verbleibende RS-Kapazität aufbraucht.

**Flow:**

```
log_event() [nach Write-Gate]
    └── _idle_restore_check()        rate-limitiert: 1× alle 50 Events
            └── sys_channel_quality scannen
                    └── MAX(erasure_pct) >= 0.35?
                            └── _migrate_slot(slot_idx)
                                    ├── _recover_single_slot()   Header → RS → RAID-6 → HMAC
                                    ├── rebuild_nsym = max(adaptive+8, 52), cap auf Slot-Kapazität
                                    ├── _write_sys_cache_slot_v8()   direkt, kein Event-Pipeline-Eingriff
                                    └── log_event("[GHOST_REBUILD] slot=N seq=M old_nsym=X new_nsym=Y reps=Z")
```

**nsym-Berechnung:** Rebuild ist immer mindestens so stark wie der aktuelle adaptive State:

```python
target_nsym  = max(adaptive_nsym + 8, ECC_REBUILD_NSYM)  # nie schwächer als adaptiv
rebuild_nsym = min(target_nsym, payload_rows // 8)         # Kapazitäts-Cap
```

**Forensische Transparenz:** Jeder Rebuild erzeugt ein vollwertiges Audit-Event:
```
[GHOST_REBUILD] slot=2 seq=17 old_nsym=36 new_nsym=52 reps=4
[GHOST_REBUILD_FAILED] slot=2 carrier_total_loss=True   ← bei Totalverlust
```

**Rekursionsschutz:** `[GHOST_REBUILD*]`- und `[METRONOME]`-Events inkrementieren den Rate-Limit-Counter nicht und lösen keinen weiteren Check aus.

### V9.14 — Gekettete, TSA-backed Checkpoints (v3)

Ein Checkpoint ist ein kompaktes JSON-Dokument, das den DB-Zustand zu einem bestimmten Zeitpunkt festhält und für eine **externe, read-only Location** gedacht ist (Git-Repo, separate Datei, Objekt-Speicher). Format v3 (seit Hardening; v2 nur noch explizit per `allow_legacy_v2=True` prüfbar) enthält:

1. **Alle V7-Felder** (`seq`, `root`, `entry_chain`, `anchor_chain`, `timestamp`, `key_version`, `mac`) — die MAC schützt die Feldinhalte mit dem HMAC-Key.
2. **Evolve-Bindung:** `evolve_counter` und `evolve_sha256` (SHA-256 der `.evolve`-Hash-Kette).
3. **Content-Digest:** `content_digest` = SHA-256 über die kanonischen Content-Felder inklusive `checkpoint_seq` und `prev_checkpoint_hash`. Der TSA-Token muss exakt diesen Digest imprinten — so bindet die Zeitstempelung Inhalt und Kettenposition, nicht nur eine Datei.
4. **Metadata-MAC (R-02):** `metadata_mac` = HMAC-SHA256 mit einem zweckgebundenen, domänengetrennten Subkey (`checkpoint-metadata-v3`, abgeleitet via `derive_mac_key(k_hmac, ...)`) über alle sicherheitsrelevanten Checkpoint-Metadaten (Content-/Identitätsfelder, `checkpoint_seq`, `prev_checkpoint_hash`, `content_digest`, `witness_mac`). Ein Keyless-Angreifer kann Metadaten daher auch dann nicht verändern, wenn er alle öffentlichen Hashes neu berechnet. Das v3-Schema ist geschlossen: Pflichtfelder müssen vorhanden und korrekt typisiert sein, unbekannte Felder werden abgelehnt, fehlende Felder sind nicht äquivalent zu `null`; `key_id` muss zum Prüfschlüssel passen. Kanonisches JSON ist strikt (`allow_nan=False`), Datei-/Stream-Parser lehnen doppelte Schlüssel und NaN/Infinity ab. Legacy-v2-Checkpoints nutzen nur unter `allow_legacy_v2=True` die alte Raw-Key-`witness_mac`-Ableitung; die getrennten Ableitungen verhindern ein stilles v3→v2-Downgrade.
5. **Chain-Position:** `checkpoint_seq`, `prev_checkpoint_hash` und `checkpoint_hash` (öffentliche Hash-Kette; `checkpoint_hash` umfasst Content, Vorgänger, `witness_mac`, `metadata_mac` und den TST-Digest). Damit erkennt ein Prüfer **Entfernen, Einfügen, Vertauschen und Neu-Ordnen** in einer Checkpoint-Folge (solange Nachbarn oder eine externe Kopf-Referenz vorliegen).
6. **Witness (RFC 3161):** Original-TST als Base64 (`witness.ts_der`, unverändert), Zertifikatskette als PEM (`witness.cert_chain_pem`), TSA-URL, genTime, Policy, Serial, Subjecten, `bound_digest` und das Verifikations-Ergebnis. Zusätzlich ein keyed, domänengetrennter `witness_mac` (`witness-v1`) über den Witness-Block — so kann der Witness nicht stichprobenartig entfernt/ersetzt werden, ohne den Key zu haben (öffentliche Hashes allein würde ein Keyless-Attacker nachrechnen können).

**Witness-Modes:**

| mode | Bedeutung | Stärke |
|---|---|---|
| `tsa` | `content_digest` wurde von einer TSA mit vertrauenswürdiger Root signiert | Stark: exacter Checkpoint-Inhalt zu `genTime` |
| `evolve_fallback` | TSA für den Content-Digest nicht erreichbar, aber ein bestätigter Timestamp für `evolve_sha256` existiert | Schwach: beweist die `.evolve`-Datei, nicht den Checkpoint-Inhalt (`tsa_scope="evolve"`) |
| `none` | Offline-Export ohne TSA | Strukturell gültig, aber nicht extern backed (`backed=false`) |

`export_checkpoint()` nutzt Standardmäßig `mode="auto"` (Content-Digest → Evolve-Fallback → offline). `mode="tsa"` unterbindet den Fallback, `mode="none"` ist für deterministische/offline Tests.

**Checkpoint-Format (gekürzt):**

```json
{
  "ghost_audit_checkpoint": true,
  "checkpoint_version": 3,
  "version": "3.0",
  "seq": 42,
  "root": "a3f9...",
  "entry_chain": "b7c2...",
  "anchor_chain": "d4e1...",
  "timestamp": "2026-06-02T14:30:00Z",
  "key_version": 42,
  "mac": "f8a3...",
  "evolve_counter": 42,
  "evolve_sha256": "9c1d...",
  "content_digest": "7e2f...",
  "checkpoint_seq": 7,
  "prev_checkpoint_hash": "1a3b...",
  "checkpoint_hash": "5c6d...",
  "witness_mac": "8e9f...",
  "metadata_mac": "4d5e...",
  "witness": {
    "mode": "tsa",
    "ts_der": "MIIC... (Original-TST, Base64)",
    "tst_der_sha256": "0a1b...",
    "cert_chain_pem": "-----BEGIN CERTIFICATE-----...",
    "tsa_url": "https://freetsa.org/tsr",
    "gen_time_iso": "2026-06-02T14:30:01Z",
    "policy_id": "1.2.3.4.1",
    "serial_number": 182446912,
    "signer_subject": "CN=www.freetsa.org,OU=TSA,O=Free TSA",
    "root_subject": "CN=www.freetsa.org,OU=Root CA,O=Free TSA",
    "bound_digest": "7e2f...",
    "tsa_scope": "checkpoint",
    "tsa_ok": true,
    "verification": {"valid": true, "digest_ok": true, "signature_ok": true,
                     "chain_ok": true, "time_ok": true, "error": null}
  }
}
```

Die lokale Chain-Head-Referenz liegt standardmäßig in `<db>.checkpoint_chain.json` (abgeleitet aus dem `.evolve`-Pfad). Sie ist kein externer Anchor, sondern ein **Commit-Record** mit `schema_version`, `last_seq`, `last_checkpoint_hash`, `last_content_digest`, `last_path`, `last_transaction_id` und `updated_at`. Ein transienter Intent `<state>.pending` enthält zusätzlich `transaction_id`, `checkpoint_seq`, `checkpoint_hash`, `prev_checkpoint_hash`, `content_digest`, `path` und `timestamp`.

### Commit-Protokoll (B) — Absturz- und Konfliktverhalten

`export_checkpoint()` führt ein kleines Commit-Protokoll aus, kein bloßes Schreiben:

1. **Lock A:** optional `reset_chain`, Recovery eines verwaisten Intent, Head lesen (`seq-1`/`prev`).
2. **Build + TSA außerhalb des Locks.**
3. **Lock B:** Recovery erneut, Head erneut prüfen, dann Intent → Checkpoint-Datei (temp + fsync + no-clobber-Publish) → Sidecar-Commit (fsync) → Intent entfernen.

Erst der Sidecar-Update ist der Commit. Die Checkpoint-Datei ist vorher vollständig und fsynced. Beim Wechsel des Heads während des TSA-Aufrufs kommt `ChainAdvanced` ohne Schreiben; der bereits erzeugte Witness wird **nicht** still einer neuen Sequenz zugeordnet — der Aufrufer exportiert neu.

| Crash-Punkt | Recovery |
|---|---|
| vor Intent | nichts committed, neuer Export startet bei N+1 |
| nach Intent, vor Datei | Pending verwerfen (nicht committed), Sequenz darf wiederverwendet werden |
| nach Datei, vor Sidecar | Datei vollständig validieren (s. u.) und als N+1 übernehmen (adopt), Sidecar reparieren |
| nach Sidecar, vor Intent-Entfernung | Duplicate Pending nur bei identischem Seq/Hash/Content/**`transaction_id`** und passendem Head-File entfernen |
| während Sidecar-Replace | atomar: alter Stand (adopt) oder neuer Stand (duplicate-Cleanup) |

Recovery verlangt für den Adopt-Fall mehr als den öffentlichen Hash: vollständiges, syntaktisch gültiges JSON, `checkpoint_seq`, `prev_checkpoint_hash`, `checkpoint_hash`, `content_digest`, V7-MAC, Witness-MAC und Witness-Prüfung gemäß Modus (TSA-Signatur/Kette/Imprint oder offline). Fehlt die Datei, war der Commit nicht abgeschlossen → Pending verwerfen. Existiert die Datei aber ungültig/abweichend, ist das **kein** Automatismus, sondern harter Fehler. Ambigue Zustände (Fork, Lücke, alter Pending, Sidecar-Rollback ohne Pending/externe Referenz) werden nicht geraten, sondern als `ChainStateConflict` / `ChainStateCorrupt` gemeldet.

`reset_chain=True` bleibt eine explizite administrative Operation: sie verweigert sich bei vorhandenem Pending, backupiert den alten Sidecar, schreibt einen Genesis-Record mit `reset_reason` und `previous_sidecar_backup`; alte Checkpoint-Dateien werden weder gelöscht noch verändert.

**Lock:** `<state>.lock` ist stabil und wird nie vom Sidecar-Atomic-Replace mitbetroffen. Gesperrt wird exakt ein Byte ab Offset 0 (Windows `msvcrt.locking`) bzw. die Open-File-Description (POSIX `fcntl.flock`); der OS gibt den Lock bei Prozessende auch nach hard kill frei. Der Lock umschließt Recovery/Commit, nicht den TSA-Aufruf. Netzwerkdateisysteme (NFS/SMB) sind ausgenommen: Lock- und Rename-Semantik dort nicht zuverlässig — lokales Dateisystem oder Single-Writer mit externer Koordination voraussetzen.

**Pfad-Regel:** Der übergebene `path` (oder ein content-addierter Default neben dem Sidecar) ist autoritativ. Bestehender Inhalt identisch → No-op; abweichend → `ChainStateConflict`, kein stilles Überschreiben.

**Read-only vs. mutierend:** `verify_checkpoint()` und `verify_checkpoint_chain()` verändern keinen Zustand — kein Recovery, kein Pending-Delete, kein Head-Update, kein Lock-seitiger Commit. Recovery passiert implizit beim Export (Phase A/B unter Lock) oder explizit über `core.checkpoint_commit.recover_chain_state()`.

**Durability/Grenzen:** Checkpoint-Datei und Sidecar werden vor dem Commit fsynced; der Verzeichnis-Fsync ist best effort (auf Windows nicht überall verfügbar). **Prozessabsturz:** durch Recovery abgedeckt, sofern die bereits bestätigten Schreiboperationen erhalten sind. **OS-Absturz/Stromausfall:** hängt von Dateisystem, Betriebssystem und Speichermedium ab; bei fehlendem Verzeichnis-Fsync gibt es keine vollständige Garantie für die Persistenz der Umbenennung. Ein Sidecar-Rollback ohne Pending und ohne externe Kopf-Referenz ist lokal nicht unterscheidbar (offener Punkt A; erfordert extern gespeicherte Heads/`expected_head_hash` und unabhängige Kopien).

**Verifikation (V9):**

```python
cp = ga.export_checkpoint("checkpoint.json")   # mode="auto"
res = ga.verify_checkpoint(cp)
# res["valid"]                → Struktur, Content-Digest, Checkpoint-Hash,
#                             V7-MAC, Metadata-MAC, Witness-MAC und
#                             (falls Witness vorhanden) TSA
# res["mac_valid"]            → V7-Felder nicht manipuliert?
# res["metadata_mac_ok"]      → Metadata-MAC gültig? (v2-Legacy: None)
# res["verification_profile"] → "ghostaudit-checkpoint-v3" bzw.
#                             "ghostaudit-checkpoint-v2-legacy"
# res["legacy_metadata_unauthenticated"] → True nur bei v2-Legacy-Opt-in
# res["content_digest_ok"]    → content_digest passt zu den Content-Feldern?
# res["checkpoint_hash_ok"]   → Hash-Kette/Vorgänger/TST-Digest passt?
# res["chain_link_ok"]        → True (angekernd), None (Vorgänger nicht
#                             geliefert), False (fremder/fremder Vorgänger)
# res["tsa_ok"]               → True/False/None (kein Witness)
# res["backed"]               → externe Zeit-Proof vorhanden?
# res["current_match"]        → entspricht der DB JETZT? (nicht Teil von valid!)
# res["details"]              → "OK" oder Fehlerbeschreibung
```

Wichtig: `valid` ist die kryptographisch/formatbezogene Gültigkeit eines **historischen** Checkpoints. `current_match` wird bewusst getrennt berichtet — ein alter Checkpoint bleibt gültig, wenn sich die DB später ändert. Ein TSA beweist nur die Existenz des Digests zu einem Zeitpunkt, nicht dass die DB-INHALTE korrekt oder aktuell sind; das ist die im Projekt angewandte Einschränkung.

**Ketten-Verifikation (Entfernen/Aus-tauschen erkennen):**

```python
cps = [cp1, cp2, cp3]                     # oldest → newest (oder Dateiliste)
res = ga.verify_checkpoint_chain(cps)     # erwartet Genesis (seq 1) am Anfang
# res["valid"]              → Lücken, Duplikate, falsche Vorgänger, Tamper?
# res["errors"]             → u.a. "does not start at genesis" bei Teilketten
# res["legacy_metadata_unauthenticated"] → True, wenn irgendein Glied per
#                             v2-Legacy-Opt-in geprüft wurde

# Teilkette ab bekanntem Vorgänger explizit ankern:
res = ga.verify_checkpoint_chain(
    [cp2, cp3], expected_prev_hash=cp1["checkpoint_hash"]
)
# res["current_match"]      → nur der Head wird mit der DB verglichen
# res["head_checkpoint_hash"]
# res["errors"]             → konkrete Grenzen

# Einzelner Checkpoint mit Vorgängeranker:
res = ga.verify_checkpoint(cp2, previous_checkpoint=cp1)
# Der übergebene Vorgänger wird selbst vollständig verifiziert; ein ungültiger,
# fehlender, falsch typisierter oder mehrdeutiger Vorgänger lässt die Prüfung
# fail-closed scheitern (nie stillschweigend als "nicht angegeben").
```

**Kompatibilität:** Ältere Checkpoints (`version: "1.0"`, ohne `checkpoint_version`) werden weiterhin über die V7-Verifikation geprüft (MAC + Root/Chain-Abgleich). V2-Checkpoints werden standardmäßig abgelehnt (`legacy checkpoint_version 2`), da ihnen der keyed `metadata_mac` fehlt; nur explizit `allow_legacy_v2=True` erlaubt die Altprüfung (Metadaten dann unauthentifiziert). V3-Checkpoints werden nicht an der V7-Logik vorbei verifiziert.

**Warum kein vollständiger Event-Level Merkle-Tree?**
Ein Inclusion Proof (O(log n) Sibling-Hashes pro Event) wäre nur dann stärker, wenn der Root-Hash extern gesichert ist — was der Checkpoint bereits leistet. Der vollständige Umbau würde Komplexität hinzufügen ohne zusätzlichen Schutz im GhostAudit-Threat-Model: Ein privilegierter Angreifer, der die DB kontrolliert, kann einen neuen konsistenten Tree berechnen. Der externe Checkpoint ist die eigentliche Vertrauensgrenze.

### V9.18 — Recovery nach Löschung des sichtbaren Logs (C)

Die V9-Recovery liest ausschließlich den externen Carrier (Slots, Header, Payloads, RS- und HMAC-Verifikation). Der sichtbare `audit_log`/`audit_archive` ist eine Decoy-Referenz und **darf nicht als Filter dienen**. Ein früherer Bug hat dekodierte Events nach den `sequence_number`-Werten in `audit_log` gefiltert; ein `DELETE FROM audit_log` (Tabelle vorhanden, aber leer) oder ein `DROP TABLE` hätte damit legitime Carrier-Events vernichten. Seit V9.15 werden alle dekodierten, HMAC-verifizierten Events zurückgegeben und nur nach Sequenznummer sortiert.

Regressionstests:

- `test_external_carrier_recovers_after_delete_audit_log`
- `test_external_carrier_recovers_after_drop_audit_log`

Beide loggen ein Event, embedden die Bits über App-UPDATES in die Carrier-Tabelle, löschen bzw. droppen die sichtbaren Tabellen und erwarten, dass `recover_events()` das Event weiterhin liefert. `quickstart.py` zeigt denselben Ablauf: nach `DELETE FROM audit_log` / `DELETE FROM audit_archive` wird das Event aus dem Carrier rekonstruiert, während der alte Checkpoint weiterhin `valid=True, current_match=False` bleibt.

**Abgrenzung:** Recovery beweist, dass die Events im Carrier noch liegen — nicht, dass ein Angreifer nichts gelöscht hat. Der Sicht-Log kann geleert worden sein; die Erkennung erfolgt über einen vorher exportierten Checkpoint gegen die aktuelle DB (`current_match=False`) bzw. über externe Kopien/Heads. `verify_pending_queue_integrity()` vergleicht weiterhin mit dem Decoy; ist der Decoy leer, ist ein Gap dagegen lokal nicht unterscheidbar (dokumentierte Grenze, kein stiller Reset). Checkpoint-Integrität (TSA/Hash-Kette) und Recovery (Carrier-Decode) bleiben getrennte Garantien.

### V9 — Real-Carrier Interceptor

- `GhostAuditInterceptor` nutzt eine vorhandene App-Tabelle statt synthetischer `sys_cache`-Rows
- `CarrierConfig` macht Tabellen- und Feldnamen konfigurierbar (`users.bio`, `trust_score`, `profile_score`, `avatar_url`, ...)
- `intercept(row_id, fields)` faltet Stego-Bits in den normalen App-Write ein: ein App-UPDATE, kein separater Carrier-Write pro Row
- Header-Rows werden pro Slot reserviert; Payload-Bits werden nur in Payload-Rows eingebettet
- Vollständig eingebettete Payloads werden später per `flush_headers()` bzw. automatisch vor `recover_events()` mit V7-Headern versehen
- Synonym-Encoding kann via `calibrate()` aus echten Rows an die lokale Textverteilung angepasst werden
- V7 ECC/RAID-6, HMAC-Shuffling, Merkle, Rollback-Schutz und Checkpoints bleiben als Engine-Primitiven erhalten
- `timestamp_field` in `CarrierConfig`: Ch2 wechselt von `bio` (TextShape) auf Timestamp-LSB (`created_at` o.ä.) — kein Bio-SPOF mehr
- `carrier_schema_version` migriert automatisch von V1 → V2 beim ersten Start mit `timestamp_field`
- `_parse_timestamp_to_int`: Typ-sicheres Parsen von INTEGER (ms), REAL (Sekunden vs. ms via `<1e11`-Heuristik), TEXT (ISO-8601)
- **V9.4 — TSA Witness (RFC 3161):** Background-Thread (30s Poll) submitte SHA256(.evolve)-Digest an Public Time-Stamp Authority (Multi-TSA-Fallback: freetsa.org → digicert → sectigo). Der signierte Timestamp-Token (TST) persistiert in `sys_witness_queue`; `latest_confirmed_for_digest()` / `verify()` nutzen die gepinnte FreeTSA-Root und prüfen Signatur, Chain, Zeit und Imprint (ECDSA/RSA/EdDSA). Best-Effort — bei TSA-Down bleiben Entries `pending`.
- **V9.14 — Gekettete, TSA-backed Checkpoints:** `export_checkpoint()` schreibt Format v3 mit `content_digest` (inklusive `checkpoint_seq`/`prev_checkpoint_hash`, vom TSA imprintiert), `checkpoint_seq`/`prev_checkpoint_hash`/`checkpoint_hash` (öffentliche Hash-Kette), `evolve_counter`/`evolve_sha256`, Original-TST-DER + Zertifikatskette + `witness_mac` (keyed), `metadata_mac` (keyed über alle sicherheitsrelevanten Metadaten) und Fallback auf Evolve-Timestamps. Externe Records nutzen Schema v2 mit keyed `record_mac`. `verify_checkpoint()` prüft MAC, Metadata-MAC, Hashes, Vorgänger und TSA; `current_match` wird separat berichtet. `verify_checkpoint_chain()` erkennt Lücken/Vertauschen innerhalb der vorhandenen Kette und verlangt Genesis bzw. `expected_prev_hash`; externe Streams verlangen Genesis bzw. einen expliziten `trusted_anchor` (Präfix-Löschung wird abgelehnt; Tail-Kürzung braucht weiterhin einen unabhängigen Pin, Threat Model G-08/R-17). Das Commit-Protokoll schreibt Intent → Datei (fsync/no-clobber) → Sidecar → Intent, recovert nach Absturz (adopt/discard), verlangt für Duplicate-Pending auch die `transaction_id` und meldet Konflikte hart, ohne Auto-Reset oder Überschreiben.
- **V9.5 — Capacity Metrics:** `get_capacity_metrics()` liefert Row-Defizit, effective_payload_rows, Coverage-Schätzung, Queue-Auslastung. Early-Warning bei Queue >50%.
- **V9.6 — Witness Health Alarm:** `get_status()` gibt `health`: healthy/degraded/stale (max_pending_age=300s). Once-per-cycle `logger.warning()` bei stale-Transition, kein Spam.
- **V9.7 — App-Contract Verification:** `verify_write(row_id, fields_written)` prüft MAC nach App-UPDATE. One-shot pro Row (MAC wird aus `_pending_verify` entfernt). Bei Mismatch → `logger.warning`. `max_queue_size`-Cap verhindert unbeschränktes Wachstum.
- **V9.8 — Multi-Process Desync:** `process_id`/`process_count`-Parameter. Modulo-basierte Row-Partitionierung (`rid % count == id`). Atomic Sequence Counter per `UPDATE sys_sequence_counter SET next_seq = next_seq + N`. Per-Process Key-Evolution (`fs_key_state.id = 1 + process_id`).
- **V9.9 — Integer Channel Ch0:** `integer_channel_field` ersetzt Synonym-Switching durch Integer-LSB (`(current & ~1) | (bit & 1)`). Kein statistischer Fingerabdruck mehr — Ch0-Verteilung ist nicht von natürlichem Bitmask-Rauschen unterscheidbar. Fallback auf Synonym-Ch0 wenn das Feld nicht existiert. Alle 5 Kanäle jetzt ORM-resistent und statistisch unauffällig.
- **V9.10 — Carrier Discovery:** `ghostaudit discover app.db users` → PRAGMA-basierter Schema-Scanner. Whitelist-Pattern-Matching für alle Carrier-Rollen mit Confidence-Scoring (0–100). `CarrierConfig.from_config_dict()` baut Config aus JSON. `schema_version` im generated Config.
- **V9.11 — Metriken:** `MetricRegistry(ABC)` mit `NoopMetricRegistry` (zero overhead) und `PrometheusMetricRegistry` (prometheus_client). Drei Metriken im Interceptor: `carrier_erasure_total{channel}`, `recovery_total{status}`, `pending_payloads` (Gauge).
- **V9.12 — try_flush():** Size-Trigger (`auto_flush_completed`, default 5) und Time-Trigger (`auto_flush_interval`, default 2.0s). Kein Timer-Daemon — embedded-library-safe. Aufruf nach `intercept_result()` und `_enqueue_event_bits()`.
- **V9.13 — API-Glättung:** `CarrierConfig.from_config_dict(d)` filtert `schema_version`. `log_structured_event(**kwargs)` serialisiert nach JSON. QUICKSTART.md: 6 Schritte, erster Audit-Event in 5 Minuten.
- **V9.14 — Docstrings:** Happy-Path in der Klasse, vollständiger `__init__`-Docstring (20 Parameter). Alle public-Methoden englisch, mit Return-Format und Querverweisen.
- **V9.15 — Pending Queue Attack Detection:** `verify_pending_queue_integrity()` prüft ob die persistierte Bit-Queue konsistent ist. Erkennt Manipulationen an `sys_cache_pending_queue` (Bit-Flips, truncation, reorder).
- **V9.16 — Tabellen-Klarheit:** `sys_cache_pending_queue` → `ghostaudit_pending_queue` um Verwechslung mit `sys_cache` zu vermeiden. Rückwärtskompatibel via `ALTER TABLE IF EXISTS`.
- **V9.18 — Recovery nach Löschung des sichtbaren Logs (C):** `recover_events()` liest ausschließlich den externen Carrier und filtert nicht mehr nach `sequence_number` aus dem Decoy-`audit_log`. `DELETE FROM audit_log` bzw. `DROP TABLE audit_log` verlieren keine mehr; Regressionstests und Quickstart-Demo eingefügt. Abgrenzung: Recovery beweist Carrier-Verlustfreiheit, nicht Abwesenheit von Löschungen; Checkpoint-`current_match`/externe Heads bleiben die Detektion.

### V9.17 — Active-Analyst Test Suite

V9.17 erweitert das Threat-Model um einen **aktiven Analysten** mit Schreibrechten, der gezielt Carrier-Rows manipuliert, um die Reaktion des Systems zu provozieren. Die Test-Suite in [`tests/test_v9_active_analyst.py`](file:///c:/Users/tobs/.cursor/workspace/err/tests/test_v9_active_analyst.py) deckt fünf Angriffsvektoren ab:

| Vektor | Angriff | Erwartete Reaktion |
|--------|---------|--------------------|
| **A** — Probe & Tamper | Analyst flippt Bits in `trust_score` (5% der Rows) | RS+RAID-6 toleriert Verlust, Recovery findet Event |
| **B** — Column Wipe | Analyst setzt `trust_score = 0.0` für alle Rows | RAID-6 P+Q kompensiert 1/5 Kanal-Verlust |
| **C** — Timing & Correlation | Analyst beobachtet Schreib-Bursts nach `log_event()` | Adaptive Scheduler streut Writes (siehe V9.1) |
| **D** — Forensic Injection | Analyst injiziert Tilde-Noise in `avatar_url` | HMAC-shuffled Positionen verhindern Decodierung |
| **E** — Erasure Challenge | Analyst löscht 15% der Carrier-Rows | RS+RAID-6 toleriert Erasures bis zur Kapazitätsgrenze |

**Ausführen:**

```bash
python tests/test_v9_active_analyst.py
```

**Erwartete Ausgabe:**

```
=== Running Active Analyst Threat Model Tests ===
  PASS Vector A: Embedding + Tampering completed
  PASS Vector B: Column Wipe completed
  PASS Vector C: Timing Correlation check completed
  PASS Vector D: Forensic Injection completed
  PASS Vector E: Erasure Challenge completed
=== All Active Analyst Tests Passed ===
```

**Architektur-Implikation:** Die Tests verwenden `ga._engine.conn` direkt für Datenbank-Manipulationen, um Transaktionsisolierung mit dem Interceptor zu gewährleisten. Separate `sqlite3.connect()`-Verbindungen können in WAL-Mode zu Konflikten mit dem `_write_gate` führen.

**Manifest-Integrität:** Die `_sys_cache_row_mac`-Funktion in [`ghost_audit_v9.py`](file:///c:/Users/tobs/.cursor/workspace/err/core/ghost_audit_v9.py) hasht 5 separate 8-Byte-MACs über die rohen Carrier-Feldwerte (mit 6-stelliger Float-Rundung) plus optional den `timestamp_value` (als `>q` packed, wenn nicht `None`), sodass das Manifest konsistent bleibt, auch wenn die Carrier-Rows durch steganografische Operationen modifiziert werden. Der Timestamp wird nur dann in den MAC einbezogen, wenn ein `timestamp_field` konfiguriert und der Wert ein `int` ist (`None` = Backward Compat).

### V10 — Threshold Cryptography (Shamir's Secret Sharing)

Der Master-Key ist nicht länger ein Single Point of Failure. GhostAudit kann den Key aus N Shares rekonstruieren, von denen beliebige K ausreichen (K-of-N Threshold). Der vollständige Key existiert nie an einem Ort.

**Konzept:**
- `split_secret(secret, N, K)` zerlegt den Master-Key in N Shares über GF(256) mit Lagrange-Interpolation
- Jedes Share wird in einer **separaten SQLite-Datenbank** gespeichert (z.B. verschiedene Laufwerke/Mounts)
- Bei Initialisierung müssen mindestens K Shares verfügbar sein → Rekonstruktion in memory
- Der rekonstruierte Key wird nie persisted — nur die Shares existieren auf Disk

**Nutzen:**
- Ein Angreifer muss **K verschiedene Datenbanken** kompromittieren, nicht nur eine
- Verlust eines einzelnen Shares ist harmlos (solange noch K verfügbar sind)
- Physikalische Trennung der Share-DBs auf verschiedenen Datenträgern

**Beispiel:**
```python
from core.shamir_secret_sharing import split_secret, create_share_db, write_share

master_key = b"my-32-byte-master-key-for-ghost-audit!!"
n, k = 5, 3
shares = split_secret(master_key, n, k)

for i in range(n):
    create_share_db(f"/mnt/usb{i+1}/share.db")
    write_share(f"/mnt/usb{i+1}/share.db", "shamir_shares", i+1, shares[i][1])

# Später: initialisieren mit 3 beliebigen Shares
ga = GhostAuditV7(db_path="app.db", shares=[
    ("/mnt/usb1/share.db", "shamir_shares", 1),
    ("/mnt/usb2/share.db", "shamir_shares", 2),
    ("/mnt/usb3/share.db", "shamir_shares", 3),
], share_threshold=3)
```

**CLI-Tool:**
```bash
python scripts/init_shares.py --shares 5 --threshold 3 \
    --out /mnt/usb1/share.db /mnt/usb2/share.db /mnt/usb3/share.db \
    /mnt/usb4/share.db /mnt/usb5/share.db
```

**Implementierung:**
- Reines Python über GF(256) mit Generator 3 (primitives Element für Poly 0x11B)
- Keine externen Abhängigkeiten — nur `os` + `sqlite3` + `struct`
- Jedes Byte des Keys wird als Polynom-Koeffizient behandelt (byteweises SSS)
- Kompatibel mit `key_provider=` und `secret_key=` — Shares haben höchste Priorität

### V10.1 — Channel-Weighted Stripping (Adaptive Bit Distribution)

Die Datenbits eines Events werden nicht mehr gleichmäßig auf die 5 logischen Kanäle verteilt, sondern gemäß den gemessenen Kanalqualitäten gewichtet. Ein Kanal mit niedriger Degradation bekommt mehr Bits zugewiesen (weil er zuverlässiger ist), ein stark degradierter Kanal entsprechend weniger.

**Konzept:**
- `sys_channel_quality` (Slot 0) speichert EMA-basierte Degradationswerte pro Kanal (0.0 = perfekt, 1.0 = vollständig degradiert)
- `_get_channel_weights(slot_idx)` liest Slot 0 als kanonische Referenz und berechnet normierte Gewichte: `w_i = (1 - q_i) / Σ(1 - q_j)`
- Bei fehlender Qualitätshistorie (`quality=None`) werden keine Gewichte verwendet → gleichmäßige Verteilung (Round-Robin)
- `has_weights`-Flag im Header (Bit 6) signalisiert der Recovery, dass Gewichte via `sys_channel_quality` nachgeschlagen werden müssen — die Gewichte selbst werden **nicht** im Payload gespeichert

**Weighted-Fair-Queuing Plan:**
- `_weighted_plan(channel_weights)` erzeugt einen interleaved Plan der Länge `DATA_CHANNEL_COUNT * 5` (z.B. 15 Einträge), der Kanäle proportional zu ihrem Gewicht fair queued
- Beispiel: Gewichte `(0.5, 0.3, 0.2)` → Plan der Länge 15 (z.B. `[0,1,0,2,0,1,0,2,0,1,0,2,0,1,0]`)
- Kein Kanal verhungert (Starvation): jeder Kanal erscheint mindestens einmal pro Plan-Fenster

**Vorteile:**
- Degradierte Kanäle erhalten weniger Bits → weniger RS-Fehler auf diesen Kanälen
- Intakte Kanäle tragen mehr Last → bessere Gesamt-Effizienz
- Automatische Anpassung an Carrier-Umgebungen mit asymmetrischer Feld-Stabilität
- Rückwärtskompatibel: Alte Events ohne `has_weights`-Flag werden mit Round-Robin decodiert

**Betroffene Methoden:**
- `_get_channel_weights()` (neu) — liest Slot 0 Quality, gibt `(w0,w1,w2)` oder `None`
- `_weighted_plan()` (neu) — Fair-Queuing Plan Builder
- `_encode_payload_per_channel_v7` — akzeptiert `channel_weights`
- `_per_channel_rs_encoded_bit_count` — akzeptiert `channel_weights`
- `_rebuild_payload_from_channel_bytes` — per-channel `ch_consumed[c]` Counter
- `_build_legacy_header` / `_decode_header` — `has_weights`-Bit (Bit 6)
- `_prepare_event` — gibt 6-Tuple zurück (added `channel_weights`)
- `_write_event_to_slots` — schreibt `has_weights` in Header
- `_seed_carrier_quality` — early-return wenn Slot 0 Quality existiert
- Recovery (`_recover_single_slot`, `_recover_from_aux`) — liest `has_weights`, berechnet cw aus Quality
- Recovery Quality-Update: überspringt Slot 0 (`if slot_idx == 0: continue`)

---

## Konfiguration & Env-Vars

Alle Parameter haben sinnvolle Defaults und können per Env-Var überschrieben werden:

| Env-Var | Default | Beschreibung |
|---------|---------|--------------|
| `GHOST_AUDIT_KEY` | — | Master-Key (bevorzugt gegenüber `secret_key`-Parameter) |
| `GHOST_AUDIT_SLOT_SIZE` | `1600` | Carrier-Zeilen pro Slot |
| `GHOST_AUDIT_PER_CHANNEL_MIN_REPS` | `5` | Max. Stego-Replikationen |
| `GHOST_AUDIT_ECC_SYMBOLS` | `36` | RS-Paritätssymbole (Baseline) |
| `GHOST_AUDIT_REPLICA_COUNT` | `3` | Anzahl Slot-Repliken pro Event |
| `GHOST_AUDIT_EXTERNAL_STATE` | `<db>.evolve` | Pfad zur Rollback-Erkennungsdatei |
| `GHOST_AUDIT_REBUILD_ECC_SYMBOLS` | `52` | Rebuild-nsym (Untergrenze, V8.4) |
| `GHOST_AUDIT_REBUILD_MIN_REPS` | `4` | Rebuild-Replikationen (Untergrenze, V8.4) |
| `GHOST_AUDIT_REBUILD_THRESHOLD` | `0.35` | Degradations-Schwelle für Rebuild-Trigger (V8.4) |
| `GHOST_AUDIT_REBUILD_INTERVAL` | `50` | Events zwischen zwei Idle-Checks (V8.4) |
| `GHOST_AUDIT_SHARES` | — | Komma-separierte `db:table:id`-Triple für SSS (z.B. `/mnt/a/share.db:shamir_shares:1,/mnt/b/share.db:shamir_shares:2`) |

**Beispiele (PowerShell):**

```powershell
# Höhere ECC-Stärke für sensible Umgebungen
$env:GHOST_AUDIT_ECC_SYMBOLS="48"

# Aggressiveres Self-Healing
$env:GHOST_AUDIT_REBUILD_THRESHOLD="0.20"
$env:GHOST_AUDIT_REBUILD_INTERVAL="25"

# Rollback-Schutz auf separatem Datenträger
$env:GHOST_AUDIT_EXTERNAL_STATE="E:\secure_mount\audit.evolve"
```

**TSA-Witness (V9.4, ersetzt Git-Witness):**

Seit V9.4 ist der **TSA-Witness** der primäre externe Zeuge. Der lokale Git-Witness aus V8.6 wird davon abgelöst: Der Background-Thread in `TimestampWitness` submitte SHA256(.evolve)-Digests an eine RFC 3161 Time-Stamp Authority (TSA) und persistiert die signierten Timestamp-Token in `sys_witness_queue`. Der Write-Pfad blockiert nie — bei TSA-Ausfall bleiben Entries `pending` und werden beim nächsten Poll-Zyklus nachgeholt.

```python
# Witness-Status abfragen:
status = ga.get_witness_status()
# → {"evolve_path": "app.evolve", "pending_count": 0,
#     "recent": [...], "thread_alive": True}
```

---

## API-Referenz

### V9 Konstruktor

```python
from core.carrier_config import CarrierConfig
from core.ghost_audit_v9 import GhostAuditInterceptor

carrier = CarrierConfig(
    table="users",
    id_field="id",
    semantic_field="bio",
    float_a_field="trust_score",
    float_b_field="profile_score",
    tilde_field="avatar_url",
    timestamp_field="created_at",  # V9.3: Ch2 Timestamp-LSB (optional, "" deaktiviert)
    slot_size=1600,
    slot_count=5,
)

ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,    # None nutzt Legacy-sys_cache-Layout
    secret_key=None,           # oder GHOST_AUDIT_KEY env-var
    key_provider=None,         # DPAPI / EnvKeyProvider (niedrigste Priorität)
    ecc_symbols=36,
    verbose=True,
    siem_export_path=None,     # Auto-Export bei jedem log_event()
    siem_export_format="jsonl",# "jsonl" oder "cef"
    metronome_interval=0,      # Heartbeat-Intervall in Sekunden (0=aus)
    external_state_path=None,  # Rollback-Erkennungsdatei
    force_reinit=False,        # Admin-Override: überspringt Rollback-Checks. Blockiert aber das
                                   # Löschen vorhandener Audit-Daten, es sei denn
                                   # allow_destructive_reinit=True (expliziter Wipe).
    allow_destructive_reinit=False, # Nur force_reinit=True + bewusster Wipe erlauben.
    shares=None,               # [(db_path, table, share_id), ...] — V10 Threshold Cryptography
    share_threshold=2,         # K (Schwellwert) — wie viele Shares für Rekonstruktion nötig
)
```

### V9 App-Write-Hook

```python
ga.log_event("user=alice action=login")

# fields sind die Werte, die du in die DB schreiben willst.
# Der Caller muss sicherstellen, dass alle relevanten Felder vollständig
# übergeben werden — auch wenn die App nur ein Subset updatet.
fields = {
    "bio": new_bio,              # der Wert, den das UPDATE gleich setzen wird
    "trust_score": new_score,
    "profile_score": new_profile,
    "avatar_url": new_avatar,
    "created_at": current_ts,    # V9.3: Ch2 Timestamp-LSB — write-once, nie vom ORM berührt
}
fields = ga.intercept(row_id=user_id, fields=fields)
# ↑ intercept() darf die Werte minimal transformieren (TextShape, Synonym,
#   Float-LSB). Der Rückgabewert ist das, was tatsächlich geschrieben wird.

# Die App schreibt genau diesen Rückgabewert mit ihrem normalen UPDATE.
# Nach dem Commit kann optional explizit geflusht werden; recover_events()
# ruft flush_headers() ebenfalls automatisch auf.
ga.flush_headers()
```

**`intercept()` — Caller Contract (in einem Satz):**

> `fields` sind die Werte, die du schreiben willst; `intercept()` gibt dir
> zurück, was du tatsächlich schreiben sollst.

**Daraus folgt:**

- Der Caller baut `fields` aus *seinen* neuen Werten auf (oder liest erst
  die DB, wenn das Update nur ein Subset betrifft — das ist Sache der App,
  nicht von GhostAudit).
- `intercept()` kennt **keinen** Vorher-Wert. Es arbeitet ausschließlich auf
  dem übergebenen Dict. Wenn ein Carrier-Feld (z.B. `bio` für Ch0) keine
  geeignete Embedding-Form trägt oder der Timestamp-Wert nicht parsbaren
  Typs ist (INTEGER/REAL/TEXT ISO-8601), wird die Row übersprungen und das
  pending Bit auf eine andere elegible Row verteilt.
- Der Rückgabewert ist **immer** ein vollständiges Dict mit denselben Keys
  wie `fields`. Auch wenn kein Bit eingebettet wurde, ist `returned == input`
  mit identischen Werten — die App kann bedingungslos schreiben.
- Es gibt **keinen** `current_fields`-Parameter. Wer Carrier-Kontext aus
  dem Vorher-Zustand braucht, muss den DB-Read vor `intercept()` machen.

### Logging

```python
ga.log_event("event message")           # gibt Sequenznummer zurück
ga.log_event("event", immediate_commit=False)  # deferred commit
ga.log_events(["msg1", "msg2"])          # Batch — gibt Liste von Sequenznummern zurück
```

### Recovery

```python
events = ga.recover_events()          # → [(seq, msg), ...]
gaps   = ga.detect_truncation(events) # Heartbeat-Lücken
```

Recovery liest den externen Carrier (V9: die App-Tabelle, Legacy: `sys_cache`) und nicht den Decoy-`audit_log`; `DELETE`/`DROP` des sichtbaren Logs lässt rekonstruierbare Events unberührt (V9.18). Im V9-Pfad reserviert jede als `was_modified=1` markierte Zeile ihre Kanal-Bitposition vor dem Row-Lookup: Eine gelöschte Zeile oder eine Zeile mit fehlgeschlagenem Row-MAC wird als Erasure an der ursprünglichen Position behandelt; nachfolgende Bits rutschen nicht nach links und Reed-Solomon erhält korrekte Erasure-Positionen.

### Verifikation

```python
ga.get_verification_digest()          # Merkle-Root als hex-String
ga.verify_event_mac(seq)              # einzelnes Event
ga.verify_all_event_macs()            # alle Events
ga.verify_merkle_root()               # aktueller Anchor
ga.list_merkle_anchors(limit=10)
```

### Checkpoint (externer Witness, V9.14)

```python
# Checkpoint exportieren (mit TSA-Witness, automatisch) — in eine
# externe, read-only Location speichern
cp = ga.export_checkpoint("checkpoint.json")
# cp enthält v3-Felder: seq/root/entry_chain/anchor_chain/mac,
# evolve_counter/evolve_sha256, content_digest, checkpoint_seq,
# prev_checkpoint_hash, checkpoint_hash, witness_mac, metadata_mac und
# witness (witness.ts_der = Original-TST als Base64, cert_chain_pem,
# genTime, Policy, Serial, Subjects, bound_digest, verification).

result = ga.verify_checkpoint(cp)                         # aus dict
result = ga.verify_checkpoint(None, path="checkpoint.json")  # aus Datei
# result["valid"]           → Format/MAC/Hashes/Metadata-MAC/Witness-MAC/TSA?
# result["metadata_mac_ok"] → keyed Metadata-MAC gültig? (v2-Legacy: None)
# result["verification_profile"] → "ghostaudit-checkpoint-v3" oder
#                             "ghostaudit-checkpoint-v2-legacy"
# result["legacy_metadata_unauthenticated"] → True nur bei v2-Legacy-Opt-in
# result["current_match"]   → entspricht die DB JETZT? (getrennt von valid!)
# result["tsa_ok"]          → TSA-Verifikation (True/False/None)
# result["backed"]          → externer Zeit-Proof vorhanden?
# result["chain_link_ok"]   → True/None (Vorgänger nicht geliefert)/False
# result["details"]         → "OK" oder Fehlerbeschreibung

# Kettenprüfung: erkennt Lücken, Entfernen, Vertauschen, Duplikate;
# erwartet Genesis (checkpoint_seq=1, prev_checkpoint_hash=None) am Anfang.
chain = ga.verify_checkpoint_chain([cp1, cp2, cp3])
assert chain["valid"]

# Einzelner Checkpoint mit Vorgängeranker:
result = ga.verify_checkpoint(cp2, previous_checkpoint=cp1)
```

Offline/deterministisch: `ga.export_checkpoint(path, mode="none")`. TSA für den Content-Digest nicht erreichbar? `mode="auto"` fällt auf einen bestätigten Evolve-Timestamp zurück (`witness.mode="evolve_fallback"`, schwächer) oder auf `none`.

Der Export ist ein Commit-Protokoll: Intent → Checkpoint-Datei (fsync, no-clobber) → Sidecar-Commit → Intent-Entfernung, mit Recovery nach Absturz und harten Fehlern bei Konflikten (kein Auto-Reset, kein stilles Überschreiben). `verify_checkpoint()`/`verify_checkpoint_chain()` sind read-only; Recovery passiert beim Export (unter Lock) oder explizit. `reset_chain=True` ist administrativ (Backup, verweigert sich bei Pending) und setzt die Sequenz auf 1 zurück, ohne alte Checkpoint-Dateien zu löschen. Sidecar und Checkpoints gehören in eine externe Location; ein Sidecar-Rollback ohne externe Kopf-Referenz ist lokal nicht erkennbar.

### Externer Append-only-Anker (`core/checkpoint_export.py`)

Für eine echte externe Vertrauensgrenze kann jeder Checkpoint zusätzlich in einen unabhängigen, append-only Sink geschrieben werden. Der Record (Schema v2) enthält den vollständigen v3-Checkpoint plus Metadaten: stabile `database_id`, `key_id`, `carrier_schema_version`, `checkpoint_schema_version`, `checkpoint_seq`, `prev_checkpoint_hash`, `checkpoint_hash`, `content_digest`, `event_seq`, `exported_at`, `transaction_id`, `tsa_token`, `tsa_ok` und `record_mac`. `record_mac` ist ein HMAC-SHA256 mit domänengetrenntem Subkey (`external-record-v2`) über den vollständigen Record (außer `record_mac` selbst) und authentifiziert damit auch Envelope-Felder wie `exported_at` und `tsa_ok` (R-02). Das Record-Schema ist geschlossen und typisiert; unbekannte oder fehlende Felder, falsche Typen sowie mehrdeutiges JSONL (doppelte Schlüssel, NaN/Infinity) werden fail-closed abgelehnt.

```python
from core.checkpoint_export import (
    AppendOnlyFileSink, verify_external_anchor,
)

# Ziel liegt außerhalb der lokalen Angreiferdomäne (z.B. WORM-Mount/Remote-Log)
sink = AppendOnlyFileSink("/mnt/immutable/ghostaudit-checkpoints.jsonl")

# Beim Start: liegengebliebene Export-Aufträge idempotent nachliefern
ga.reconcile_external_exports(sink)

# Checkpoint lokal committen + Export-Auftrag atomar in der Outbox
# persistieren + an den Sink zustellen:
record = ga.export_external_checkpoint(sink, mode="auto")

# Später (z.B. nach Neustart/Rollback-Verdacht) gegen den lokalen Zustand
# prüfen. Der pinned_head muss außerhalb von lokaler DB und Sink liegen
# (z.B. im unabhängigen Monitor):
pinned = {"checkpoint_hash": record["checkpoint_hash"],
          "checkpoint_seq": record["checkpoint_seq"],
          "database_id": record["database_id"]}
res = verify_external_anchor(
    ga, sink, pinned_head=pinned, max_age_seconds=300, require_tsa=True,
)
# res["valid"], res["current_match"], res["pinned_head_match"],
# res["rollback_detected"], res["anchor_rollback_detected"],
# res["state_mismatch"], res["freshness_ok"], res["healthy"],
# res["healthy_with_external_timestamp"], res["policy"], res["errors"]
```

`AppendOnlyFileSink` öffnet die Datei nur mit `O_APPEND`, fsynct jeden Record und verweigert nicht-monotone/konfliktäre Sequenzen; ein erneuter Append mit derselben `transaction_id` und identischem Inhalt ist ein idempotenter No-op. Die Outbox (`pending_exports`) liegt im Checkpoint-Sidecar und wird im selben atomaren Write wie der Checkpoint-Commit geschrieben; sie garantiert Wiederholbarkeit nach Prozessabbrüchen, aber keine Vollständigkeit gegen einen Angreifer mit vollständiger lokaler Kontrolle. Ein abgeschnittener letzter JSONL-Record (torn tail) wird fail-closed als `ExternalAnchorCorrupt` behandelt und weder still überschrieben noch truncatet.

`verify_external_anchor()` prüft `record_mac` und die Metadaten gegen den eingebetteten Checkpoint, die lückenlose Vorgänger-Kette, HMAC/Metadata-MAC/TSA (bei `require_tsa=True` zwingend mit Signatur-/Chain-Prüfung) und meldet `rollback_detected=True`, wenn die lokale Event-Sequenz hinter dem externen Anker liegt. **Vollständigkeit (R-17):** Ohne `trusted_anchor` muss der Stream bei Genesis beginnen (`checkpoint_seq == 1`, `prev_checkpoint_hash is None`); Präfix-Löschung wird daher auch bei passendem Head-Pin abgelehnt. Ein Sink, der legitim später beginnt, muss den unabhängig gespeicherten Startanker explizit als `trusted_anchor={"checkpoint_hash": ..., "checkpoint_seq": ..., "database_id": ...}` übergeben; alle drei Felder sind Pflicht, String-/Teil-Anker und Nichtübereinstimmungen werden abgelehnt, und der erste Record muss exakt dazu passen. Standardmäßig (`require_pinned_head=True`) wird `healthy=True` nur mit passendem `pinned_head` geliefert; ohne Pin bleibt `healthy` False. Damit wird auch ein gemeinsamer Rollback von lokaler DB und Sink auf einen älteren, intern konsistenten Checkpoint erkannt (`anchor_rollback_detected=True`). `max_age_seconds` deckt unterdrückte Exporte durch einen unabhängigen Monitor auf. `policy` weist die angewandte Policy aus (`require_pinned_head`, `require_tsa`, `max_age_seconds`, `require_complete_chain`, `trusted_anchor`); `healthy_with_external_timestamp` ist nur bei `healthy` plus gültigem TSA-Witness True. Der Regressionstest `tests/test_external_anchor_rollback.py` deckt Einzel- und gemeinsamen Rollback, Outbox-Reconciliation, TSA-Policy, Torn-Tail, Metadata-/Record-MAC-Tampering und Genesis/Trusted-Anchor-Vollständigkeit ab.

#### Langzeitprüfung, Schlüsselrotation und Vertrauensgrenzen

- **Offline-Verifikation:** `verify_external_anchor_offline(sink, keys=..., database_id=..., pinned_head=..., trusted_anchor=...)` prüft einen exportierten Stream ohne laufende GhostAudit-Installation, ohne lokale DB und ohne Receipt-Queue. Benötigt werden nur die externen Records, die archivierten HMAC-Keys und optional die TSA-Roots; dieselben Vollständigkeits-, `record_mac`-, Pin-, TSA- und Freshness-Regeln gelten wie online.
- **Schlüsselrotation:** Neue Checkpoints enthalten `key_id` (Fingerprint des HMAC-Keys, nicht der Key selbst) im authentifizierten Inhalt und im Export-Record. Ein Verifier mit mehreren archivierten Keys wählt den passenden Key pro Checkpoint; fehlt ein Key, schlägt die Prüfung fail-closed fehl. `verify_external_anchor(..., verification_keys=[...])` akzeptiert archivierte Keys zusätzlich zum aktuellen Engine-Key.
- **Legacy-Grenze:** Export-Records mit `schema_version=1` werden abgelehnt. Checkpoints mit `checkpoint_version=2` werden standardmäßig abgelehnt und können nur explizit über `verify_checkpoint(..., allow_legacy_v2=True)` geprüft werden; sie bleiben ohne keyed Metadata-MAC (dokumentierte R-02-Restgrenze) und akzeptieren nur die alte Raw-Key-`witness_mac`-Ableitung. Erfolgreiche Legacy-Ergebnisse tragen `verification_profile="ghostaudit-checkpoint-v2-legacy"` und `legacy_metadata_unauthenticated=True` (auch aggregiert in Ketten-Ergebnissen), damit sie nicht denselben Vertrauensstatus wie v3 suggerieren. Ein v3-Checkpoint mit entfernter `metadata_mac` und neu berechneten öffentlichen Hashes ist damit nicht auf den Legacy-Pfad downgradebar.
- **Pin-Vertrauensmodell:** Der `pinned_head` gehört in einen unabhängigen Monitor (andere Instanz/Account/Credentials), nicht in die lokale DB oder neben den lokalen Sink. Der Monitor darf seinen Pin nur vorwärts aktualisieren, nachdem er die Kette gegen den bisherigen Pin verifiziert hat; ein Rückschritt oder Fork ist ein Alarm.
- **Outbox-Grenzen:** Die Outbox liegt im lokalen Sidecar und schützt gegen Prozessabbrüche, nicht gegen einen Angreifer mit vollständiger lokaler Kontrolle. `reset_chain` verweigert sich, solange `pending_exports` existieren, damit queued Exporte nicht still verloren gehen.
- **Policy-Bypass:** Die Policy-Parameter sind Aufrufer-Sache. Eine Bibliothek kann nicht verhindern, dass ko-lokalisierter Code schwächere Argumente übergibt. Wer eine strenge Policy benötigt, darf nur einen fest konfigurierten Wrapper bzw. den separaten Monitor-Prozess exponieren und die Rohfunktion nicht an untrusted Aufrufer weiterreichen.

### Export

```python
ga.export_recovered_logs("out.jsonl", format="jsonl")
ga.export_recovered_logs("out.cef",   format="cef")

### App-Contract Verification (V9.7)

```python
# After intercept() and the app UPDATE, optionally verify the write
result = ga.intercept(row_id=user_id, fields=fields)
# → app writes result to DB
ok = ga.verify_write(row_id=user_id, fields_written=result)
# True  → MAC matches, contract honoured
# False → MAC mismatch, app modified carrier fields after intercept
```

`verify_write` ist **optional** und hat keine Seiteneffekte. Ein Fehlschlag erzeugt einen `logger.warning` und bedeutet: die App hat Carrier-Felder nach `intercept()` verändert oder weggelassen → die Row-MAC passt nicht → Recovery sieht ein Erasure. RAID-6 fängt einzelne Erasures ab, aber der Admin bekommt eine Warnung.

### Capacity Metrics (V9.5)

```python
m = ga.get_capacity_metrics()
# m = {
#     "total_rows": 200,              # Zeilen in der Carrier-Tabelle
#     "required_rows": 8000,          # slot_count * slot_size
#     "deficit": 7800,                # Fehlende Zeilen
#     "capacity_pct": 2.5,            # Prozent der benötigten Zeilen
#     "slot_count": 5,
#     "slot_size": 1600,
#     "header_rows_per_slot": 72,
#     "payload_rows_total": 7640,     # 5 * (1600-72)
#     "coverage_estimate": 0.04,      # ~4% Rows sind elegibel
#     "effective_payload_rows": 305,  # payl. * coverage
#     "queue_size": 0,                # Aktuell eingereihte Events
#     "max_queue_size": 100,
# }
```

Bei einem Defizit >0 wird beim Start (`verbose=True`) eine Capacity-Warnung ausgegeben. Sobald die Queue >50% voll ist, erscheint alle 10 Events eine Early-Warning.

### Witness-Status (V9.4)

```python
status = ga.get_witness_status()
# status = {
#     "evolve_path": "app.evolve",
#     "pending_count": 0,                # noch nicht an TSA gesendet
#     "total_entries": 42,
#     "oldest_pending_age_ms": 0,        # 0 = keine pending
#     "health": "healthy",                # healthy | degraded | stale
#     "max_pending_age_s": 300,          # 5 min bis stale
#     "recent": [
#         {"seq": 42, "state": "confirmed", "tsa_url": "...", "confirmed_at": ...},
#         {"seq": 41, "state": "pending", "tsa_url": "", "confirmed_at": 0},
#     ],
#     "thread_alive": True,
# }
```

**Health-Zustände:**
- `healthy` — keine pending Entries, alles sauber
- `degraded` — pending Entries, aber jünger als `max_pending_age` (5 min) → TSA kurzzeitig nicht erreichbar
- `stale` — älteste pending Entry älter als `max_pending_age` → TSA länger ausgefallen, **einmalige Warnung via logger**
```
```

---

## Tests ausführen

```bash
# Interaktives Menü (Einstiegspunkt)
python tests/quickstart_tests.py

# Resilienz-Benchmark (5 quantitative Tests)
python tests/resilience_benchmark_v7.py

# Angriffssimulation V8 (5 Vektoren)
python tests/attack_simulator_v8.py

# Gradual Decay Ramp (50 BER-Stufen 0–49%)
python tests/gradual_decay_ramp_v82.py

# MUX Row-Wipe Sweep (5/10/15/20%)
python tests/sweep_wipe_v8.py

# Rollback-Erkennung
python tests/test_rollback_v82.py

# V9 Interceptor / echter Carrier
python -m pytest tests/test_v9_interceptor.py -q

# Härtungs-Tests (LSB, Forward Security, Merkle, Export)
python tests/test_hardenings_v7.py

# Multi-Kanal-Degradation (7 Szenarien)
python tests/test_multichannel_degradation.py

# Master-Testsuite (alle Läufe, JSON-Report)
python tests/master_test_suite_v7.py

# Shamir Secret Sharing (SSS) Tests
python -m pytest tests/test_shamir_secret_sharing.py -v

# Threshold Cryptography — Shares initialisieren
python scripts/init_shares.py --shares 5 --threshold 3 --out /pfad/zu/share_1.db /pfad/zu/share_2.db /pfad/zu/share_3.db /pfad/zu/share_4.db /pfad/zu/share_5.db

# Durchsatz-Benchmark
python tests/benchmark_throughput_v8.py
```

---

## Testergebnisse

### Gesamtsuite — 127 PASSED, 4 skipped (Stand V9 mit Multi-Event-Regression)

| Bereich | Tests | Status |
|---------|-------|--------|
| V9 Interceptor (CarrierConfig, Calibration, Intercept, Temporal Delay, Float Coverage, External Carrier, Multi-Process, Integer Channel Ch0, MAC-Verify, try_flush, Multi-Event/Slot-Capacity/Recovery-Restart/force_reinit-Guard) | 41 | ok |
| Active-Analyst (Probe&Tamper, Column Wipe, Timing, Injection, Erasure) | 5 | ok |
| Carrier Discovery (PRAGMA, Pattern-Matching, Warning-Branches, generated Config) | 7 | ok |
| Metrics (Noop-Registry, Interceptor-Integration, Size-Trigger, Time-Trigger) | 4 | ok |
| Hardware Resilience (Basic, Truncation, Corruption, Multi-Event, Physical) | 5 | ok |
| Avatar Carrier V8 (StegoEngine, MAC, Shuffling, Bio-Normalize, Schema, ORM) | 10 | ok |
| Härtungs-Tests V7 (LSB, Forward Security, Merkle, Export, Metronome, SIEM) | 1 | ok |
| Partial Fragment Loss (RS Recovery, Labels, Mixed, Header, XOR Guard) | 6 | ok |
| Stateful Recovery (Boundary, Partial, Close, Multi-Rotation) | 4 | ok |
| Rollback Detection V8.2 | 1 | ok |
| **Shamir SSS (Split, Reconstruct, SQL, GA-Integration)** | **10** | ok |
| Debug-Skripte (keine Testsuiten) | 4 | skipped |

### Angriffssimulation V8

| Angriff | Vektor | Ergebnis |
|---------|--------|----------|
| MAC-Strip | `row_mac` aus Manifest gelöscht | 3/3 RECOVERED |
| MUX Row-Wipe 15% | 15% der Payload-Zeilen gelöscht | 3/3 RECOVERED |
| Bio-Normalize | `bio` lowercase+trim+synonym (2/5 Carrier) | 3/3 RECOVERED |
| Both-Floats Round | `trust_score`+`profile_score` gerundet (2/5 Carrier) | 3/3 RECOVERED |
| Gaussian Seed | Seed-Recovery-Versuch (Positive Control) | 3/3 RECOVERED |

### Resilienz-Benchmark V7

| Test | Schwelle | Ergebnis |
|------|----------|----------|
| Erasure Tolerance | ≥90% bei 8% Row-Erasure | 100% |
| Bit-Flip Resistance | ≥80% bei 10% BER | 100% |
| Channel Isolation | ≥90% bei partieller Ch0-Korruption | 100% |
| Multi-Column Erasure | ≥70% bei 50% Trailing-Space-Wipe | 100% |
| High BER Tolerance | ≥70% bei 10% Float-BER | 100% |

**5/5 — 100% PASSED**

### Gradual Decay Ramp (V8.2)

50-stufiger BER-Sweep (0–49%):

| Metrik | Ergebnis |
|--------|----------|
| CORRUPTED_LEAK | **0%** |
| Erster UNCORRECTABLE | Schritt 7 (BER=7%) — RS-mathematische Grenze |
| nsym-Bereich | 36–56 (adaptiv) |
| min_reps | 2–4 (stabil, keine Oszillation) |

---

## Bekannte Grenzen

- **Forschungsprototyp** — kein produktionsreifes Auditsystem
- V9 benötigt genügend echte Carrier-Rows und App-Writes, um pending Payload-Bits vollständig einzubetten.
- Header-Rows werden aktuell slotweise direkt über die GhostAudit-Engine geschrieben; Payload-Writes laufen über den App-Hook.
- ORM-Textnormalisierung betrifft **keinen** Carrier mehr (V9.9: Ch0 via Integer-LSB, alle 5 Kanäle ORM-resistent).
- RAID-6 toleriert **beliebige** 2/5 Carrier-Kill. Bei 3/5 ist keine Recovery möglich.
- Forward Security schützt Slots voneinander, nicht vor Verlust des Master-Keys. **Seit V10 kann der Master-Key via Shamir's Secret Sharing auf N SQLite-DBs verteilt werden (K-of-N Threshold).** Der vollständige Key existiert nie an einem Ort — ein Angreifer muss mindestens K Datenbanken gleichzeitig kompromittieren.
- Rollback-Schutz: Werden DB und `.evolve`-Datei gemeinsam aus demselben Snapshot wiederhergestellt, wird das lokal **nicht** erkannt. Der TSA-Witness schließt diese Lücke nicht, weil er nur die frühere Existenz eines Digests beweist. Die Erkennung eines gemeinsamen Rollbacks von lokalem Zustand und externem Sink erfordert einen unabhängig gespeicherten Pin (`pinned_head`); die Monitor-/Pin-Implementierung ist noch offen. Details und alle Grenzen: [docs/THREAT_MODEL.md](THREAT_MODEL.md).
- Vollständigkeit externer Streams: Ohne `trusted_anchor` muss ein Stream bei Genesis beginnen; ein `trusted_anchor` muss alle drei Felder `checkpoint_hash`, `checkpoint_seq`, `database_id` enthalten. Tail-Kürzung am Ende bleibt nur mit einem unabhängigen, vorwärts gerichteten Pin erkennbar. Legacy-Checkpoints (v2) sind nur per Opt-in prüfbar, ohne keyed Metadata-MAC, mit alter `witness_mac`-Ableitung und getrenntem `verification_profile`.
- `audit_archive` ist absichtlicher Köder — echte Recovery kommt aus der Carrier-Tabelle (`users` in V9, `sys_cache` im Legacy-Modus).

---

## Projektstruktur

```
ghostaudit.py                   CLI Entry Point (discover, ...)

core/
├── ghost_audit_v9.py          Interceptor-Architektur mit echtem App-Carrier
├── carrier_config.py          Konfiguration für Carrier-Tabelle und Felder
├── discovery.py               Carrier-Discovery (PRAGMA-basiert, CLI+API)
├── metrics.py                 MetricRegistry-Interface + Noop + Prometheus-Impl
├── ghost_audit_v7.py          Engine und Legacy-sys_cache-Modus (V7–V8.x)
├── shamir_secret_sharing.py   Threshold Cryptography (V10) — GF(256) SSS + SQL-Store
├── ecc_layer.py               Reed-Solomon Utilities
├── key_provider.py            DPAPI / EnvKeyProvider
├── timestamp_witness.py       RFC 3161 TSA-Witness (V9.4)
├── worker_erasure.py          Erasure-Recovery
└── security_suite_support.py  Factory, CLI-Flags, Test-Gate-Bypass

tests/
├── test_v9_interceptor.py     V9 Hook, echter Carrier, External-Carrier-Recovery
├── test_discovery.py          Carrier-Discovery (PRAGMA, Pattern-Matching, Warnungen)
├── test_metrics.py            Metric-Interface (Noop-Registry + Interceptor-Integration)
├── test_shamir_secret_sharing.py SSS Split/Reconstruct, SQL-Store, GA-Integration (10 Tests)
├── quickstart_tests.py        Interaktives Testmenü
├── master_test_suite_v7.py    Orchestrator, erzeugt JSON-Report
├── attack_simulator_v8.py     5 Angriffsvektoren (MITRE ATT&CK)
├── resilience_benchmark_v7.py 5 quantitative Robustheitstests
├── gradual_decay_ramp_v82.py  50-Stufen BER-Sweep
├── sweep_wipe_v8.py           MUX Row-Wipe Sweep
├── test_rollback_v82.py       Rollback-Erkennung
├── test_hardenings_v7.py      LSB, Forward Security, Merkle, Export, Metronome, SIEM
├── test_avatar_carrier_v8.py  V8 Avatar/Tilde-Carrier (10 Tests)
├── test_partial_fragment_loss.py Fragment-Verlust, RS-Recovery, Labels (6 Tests)
├── test_stateful_recovery.py  Stateful Buffer, Padding, Rotation (4 Tests)
├── test_multichannel_degradation.py  7 ORM-Szenarien
├── benchmark_throughput_v8.py Durchsatz-Benchmark
├── test_v9_active_analyst.py  Active Analyst (5 Vektoren)
└── hardware_resilience_test.py FileCarrier (binäre Datei statt SQLite)

scripts/
└── init_shares.py             CLI: Master-Key in N SQLite-Shards aufteilen (V10)

docs/
├── README.md                  Diese Datei
├── QUICKSTART.md              Erster Audit-Event in 5 Minuten (discover → config → intercept → verify → log → recover)
├── README_GHOST_AUDIT.md      Ausführliche Vorgänger-Dokumentation
├── QUICK_REFERENCE.md         Kurzbefehle auf einen Blick
├── TEST_SUITE_OVERVIEW.md     Testfluss und Interpretation
└── HARDWARE_CARRIER_TEST.md   FileCarrier-Architektur

analysis/                      Sweep-Runner, Kapazitätsanalyse, Steganalyse
tools/                         Slot-Größen-Vergleich, Sweep-Aggregation, Key-Utilities
```
