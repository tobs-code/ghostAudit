# GhostAudit Changelog

Dieses Dokument enthält die versionsbezogene Feature- und Änderungshistorie,
die zuvor im [README](README.md) unter „Feature-Übersicht nach Version“ stand.
Normative Sicherheitsgarantien und Restrisiken stehen im
[Threat Model](THREAT_MODEL.md).

---

## Versionshistorie

### Review-Hardening (2026-12-18)

- **Kein Dev-Fallback-Master-Key mehr:** `GhostAuditV7`, `GhostAuditInterceptor` (V9) und `GhostAuditV6` brechen bei der Initialisierung mit `ValueError` ab, wenn weder `secret_key`, `key_provider`, `shares` (nur V7) noch `GHOST_AUDIT_KEY` eine gültige Schlüsselquelle liefern. Die zuvor eingebauten öffentlichen Fallback-Schlüssel wurden vollständig entfernt (Threat Model R-16/INV-018).
- **Carrier-ID-Vertrag eingegrenzt:** V9-Carrier unterstützen nur einen einzelnen `INTEGER PRIMARY KEY` mit Row-IDs im Bereich `0..4294967295` (unsigned 32-bit). `TEXT`-/`INT`-/`BIGINT`-/Composite-PKs, nicht-integer Werte, negative IDs und IDs oberhalb `4294967295` werden bei der V9-Initialisierung fail-closed abgelehnt; `discover_carrier()` schlägt nur `INTEGER PRIMARY KEY` vor und warnt bei anderen PK-Typen. Das Manifest-Schema bleibt `id INTEGER PRIMARY KEY` und damit kompatibel (Threat Model R-19/INV-019).
- Tests und Beispiele übergeben explizite Test-Schlüssel statt sich auf einen Fallback zu verlassen; Regressionstests decken fehlende Schlüssel, Grenz-IDs (`0`, `4294967295`) und ungültige ID-Typen/Schemata ab.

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
- **V9.9 — Integer Channel Ch0:** `integer_channel_field` ersetzt Synonym-Switching durch Integer-LSB (`(current & ~1) | (bit & 1)`). Ziel ist ein geringerer statistischer Fingerabdruck als bei Text-Synonymen; eine formale Unauffälligkeits- oder ORM-Resistenzgarantie besteht nicht (G-18/G-19). Fallback auf Synonym-Ch0 wenn das Feld nicht existiert; dabei gelten die Textnormalisierungsrisiken erneut.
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

Der Master-Key ist nicht länger ein Single Point of Failure. GhostAudit kann den Key aus N Shares rekonstruieren, von denen beliebige K ausreichen (K-of-N Threshold). Der vollständige Key wird nicht dauerhaft an einem Ort gespeichert; zur Nutzung wird er aus K Shares im Prozessspeicher rekonstruiert (dort greift AP-4).

**Konzept:**
- `split_secret(secret, N, K)` zerlegt den Master-Key in N Shares über GF(256) mit Lagrange-Interpolation
- Jedes Share wird in einer **separaten SQLite-Datenbank** gespeichert (z.B. verschiedene Laufwerke/Mounts)
- Bei Initialisierung müssen mindestens K Shares verfügbar sein → Rekonstruktion in memory
- Der rekonstruierte Key wird nicht persistiert — auf Disk existieren nur die Shares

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
