# GhostAudit

> Forschungsprojekt — nicht für den Produktionseinsatz gedacht.
>
> **Normative Sicherheitsreferenz:** [docs/THREAT_MODEL.md](THREAT_MODEL.md). Dort sind Angreiferprofile, Trust Boundaries, Garantien, Fehlersemantik, Invarianten und Restrisiken definiert. Wo dieses README eine stärkere Aussage trifft, ist das Threat Model maßgeblich.

GhostAudit versteckt Audit-Logs **steganographisch in normalen SQLite-Nutzerdaten**. Der aktuelle Carrier-Pfad ist **V9**: Als Carrier dient eine echte Applikationstabelle, die der Caller konfiguriert; GhostAudit legt Stego-Bits als minimale Overlays auf normale App-Writes. **V10** (optionale Threshold Cryptography für den Master-Key) und **V10.1** (adaptive Kanalgewichtung) sind Erweiterungen; der Carrier-Pfad bleibt V9. Ein privilegierter Angreifer, der die sichtbaren Log-Tabellen löscht, findet dort keine Einträge — die forensischen Daten liegen steganographisch in Carrier-Feldern und sind kryptographisch authentifiziert (Integrität per HMAC, nicht verschlüsselt; keine formale Unsichtbarkeits-/Unauffälligkeitsgarantie).

---

## Inhaltsverzeichnis

1. [Schnellstart](#schnellstart)
2. [Architektur](#architektur)
3. [Stego-Kanäle](#stego-kanäle)
4. [Schutzschichten](#schutzschichten)
5. [Changelog](#changelog)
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
pip install rfc3161ng requests   # optional: TSA-Witness
```

```python
from core.carrier_config import CarrierConfig
from core.ghost_audit_v9 import GhostAuditInterceptor
import secrets

# Option A: direkter 256-Bit-Schlüssel
my_key = secrets.token_hex(32)

carrier = CarrierConfig(
    table="users",
    id_field="id",                  # INTEGER PRIMARY KEY, Row-IDs 0..4294967295 (kein TEXT/INT/BIGINT-PK)
    semantic_field="bio",
    float_a_field="trust_score",
    float_b_field="profile_score",
    tilde_field="avatar_url",
    timestamp_field="created_at",      # V9.3: Carrier 2 via Timestamp-LSB
    integer_channel_field="ui_prefs",  # V9.9: Carrier 0 via Integer-LSB
)

ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,
    secret_key=my_key,
    verbose=False,
    target_spread_factor=10.0, # (V9.1) Streckfaktor relativ zum Event-Intervall
    max_queue_size=100,        # (V9.2) Obergrenze für pending Payloads (pro Prozess)
)
ga.calibrate()  # optional: Synonym-Verteilung aus echten Rows lernen
```

> **Schlüssel:** `GhostAuditInterceptor` (und `GhostAuditV7`/`GhostAuditV6`) initialisiert ohne gültigen `secret_key`, `key_provider`, `shares` (nur V7) bzw. `GHOST_AUDIT_KEY` **nicht**; es gibt keinen eingebauten Dev-Fallback-Schlüssel. Einen eigenen 256-Bit-Schlüssel sicher erzeugen/aufbewahren.

> **Hinweis zu Multi-Process Deployments:** In Umgebungen mit mehreren Workern (z.B. Gunicorn) führt jeder Prozess eine eigene In-Memory Queue. Die Persistenz in SQLite unterstützt die unabhängige Verarbeitung je Worker; Prozessabstürze sind nur im Rahmen der dokumentierten SQLite-/Dateisystem-Annahmen abgedeckt (keine Verfügbarkeits-/Durability-Garantie, siehe Threat Model G-17). Für das Carrier-Slot-Budget siehe unten.

> **Kapazität / Slot-Budget:** Jedes Event belegt einen eigenen Carrier-Slot
> (`slot_count`). Slots werden nicht wiederverwendet, solange ein Event
> wiederherstellbar sein soll. Die maximale Anzahl wiederherzbarer Events ist
> daher `slot_count` (Standard 5). Ist das Budget voll, lehnt `log_event()`
> mit `QueueOverflowError` ab, statt ein altes Event still zu überschreiben.
> `slot_count * slot_size` muss zur verfügbaren Zeilenanzahl der Carrier-Tabelle
> passen; für mehr History `slot_count` (und entsprechend viele Zeilen) erhöhen.
> `max_queue_size` begrenzt zusätzlich noch die Anzahl der pending (noch nicht
> fertig embedden) Events.

```python
# Audit-Event schreiben
ga.log_event("user=alice action=login ip=10.0.0.1")

# App-Write-Hook: die Werte übergeben, die das UPDATE schreiben soll.
# Die Rückgabe muss unverändert persistiert werden (kein ORM-Rounding/-Normalisierung).
fields = {
    "bio": "Alice works on distributed systems.",
    "trust_score": 0.82,
    "profile_score": 0.74,
    "avatar_url": "https://example.com/alice",
    "created_at": "2026-12-18T12:00:00Z",
    "ui_prefs": 42,
}
fields = ga.intercept(row_id=42, fields=fields)
# UPDATE users SET bio=?, trust_score=?, profile_score=?, avatar_url=?,
#   created_at=?, ui_prefs=? WHERE id=?

# Recovery liest den Carrier, nicht den sichtbaren Decoy-Log.
events = ga.recover_events()
```

**Variante mit Threshold Cryptography (V10), Rollback-Schutz und Heartbeat**
(Shares vorher mit `scripts/init_shares.py` erzeugen):

```python
from core.ghost_audit_v7 import GhostAuditV7

# V10-Shares werden aktuell nur von GhostAuditV7 (Legacy-sys_cache-Pfad)
# unterstützt. GhostAuditInterceptor (V9) akzeptiert weder `shares` noch
# `share_threshold`; der V9-Carrier-Pfad bleibt davon unberührt.
ga = GhostAuditV7(
    db_path="app.db",
    shares=[("/mnt/a/share.db", "shamir_shares", 1),
            ("/mnt/b/share.db", "shamir_shares", 2)],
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
    ├── Slot 0..4      ← je 1.600 Zeilen (Default; konfigurierbar via CarrierConfig)
    │   ├── 72 Header-Zeilen (keyed Magic, Länge, nsym, Sequence)
    │   └── 1.528 Payload-Zeilen
    │       ├── V9-App-Hook: Round-Robin, eine Zeile trägt genau einen logischen
    │       │   Kanal; nur der zugehörige physische Carrier wird verändert
    │       └── Legacy V7/V8-Engine (sys_cache): V8-Multiplexing, alle 5
    │           logischen Streams pro Zeile via HMAC-Permutation
    │
    ├── sys_cache_manifest        ← Row-MACs (5×8 Byte pro Zeile)
    ├── ghostaudit_meta           ← stabile database_id (V9)
    ├── ghostaudit_pending_queue  ← persistente Payload-/ECC-Queue (V9.1)
    ├── sys_cache_scheduler_state ← persistente EMA-Raten (V9.1)
    ├── sys_cache_write_gate      ← internes Write-Gate; keine Trigger auf die App-Tabelle
    ├── sys_channel_quality       ← EMA-Degradationshistorie pro Kanal
    ├── sys_witness_queue         ← TSA-Witness pending Entries (V9.4)
    ├── sys_sequence_counter      ← Sequenzzähler (nur bei process_count > 1)
    ├── merkle_anchor            ← kryptographische Slot-Fingerabdrücke
    ├── event_mac_tags           ← per-Event HMAC-Tags
    └── fs_key_state             ← Forward-Secrecy evolve_count
```

Im V7/V8-Kompatibilitätsmodus heißt die Carrier-Tabelle weiterhin `sys_cache`.
V9 ist der steganalytisch härtere Pfad: Die Carrier-Rows stammen aus einer echten
Applikationstabelle, `sys_cache` wird in diesem Modus nicht synthetisch angelegt,
und das App-Schema wird über `CarrierConfig` beschrieben.

**Carrier-Layout: V9-App-Hook vs. Legacy-Engine (V7/V8):**

```
V9-App-Hook (aktueller Pfad):
  Payload-Zeile 0 → nur Ch0 (gemappter physischer Carrier)
  Payload-Zeile 1 → nur Ch1
  ...              → local_idx % 5 (Round-Robin innerhalb des Event-Slots)

Legacy V7/V8-Engine (sys_cache):
  V7 Round-Robin: Zeile 0→Ch0, Zeile 1→Ch1, Zeile 2→Ch2, Zeile 3→Parity, Zeile 4→Ch0 (Rep)
  V8 Multiplexing: Zeile 0→{Ch0,Ch1,Ch2,Ch3,P}, Zeile 1→{Ch0,Ch1,Ch2,Ch3,P} (Rep), ...
```

Im **V9-App-Hook** codiert eine Payload-Zeile genau einen logischen Kanal; die
Phasen/Rolle wechselt per `local_idx % 5`, und `intercept()` verändert nur den
einen physischen Carrier, auf den dieser logische Kanal in der Zeile gemappt
ist. Die 4×-ECC-Aussage gilt daher **nicht** für den V9-Carrier-Pfad. Im
Legacy-V8-Multiplexing (`sys_cache`) kodiert jede Zeile dagegen alle 5
logischen Streams gleichzeitig; dort nutzt jeder Kanal alle Zeilen statt ¼ →
**4× ECC-Kapazität pro Kanal** gegenüber dem früheren Legacy-Round-Robin.

---

## Stego-Kanäle

Fünf physische Carrier, per HMAC-Permutation pro Zeile auf logische Kanäle
(Data0, Data1, Data2, P-Parity, Q-Parity) gemappt. Die folgende Tabelle listet
die **physischen Carrier-Indizes** (0–4); welche logische Rolle ein Carrier in
einer konkreten Zeile trägt, legt die HMAC-Permutation fest.

| Physischer Carrier | Feld | Methode | Persistenz-/ORM-Risiko |
|--------------------|------|---------|------------------------|
| Carrier 0 | `ui_prefs` (Integer-LSB, V9.9; Fallback `bio`-Synonym, wenn Feld fehlt) | `(current & ~1) \| (bit & 1)` — andere Bits unberührt; Fallback: Synonym-Switching | Geringer bei unverändertem Integer; Custom-Typen, Validatoren oder Full-Row-Saves des ORM können das Feld dennoch überschreiben; Fallback mit Text-/Synonym-Risiken |
| Carrier 1 | `trust_score` | Float LSB-Matching ±1 (stochastisch) | Hoch — Float-Rundung, `DECIMAL`/`NUMERIC`-Konvertierung oder Serialisierung kann die LSB zerstören |
| Carrier 2 | `created_at` (Timestamp-LSB; Fallback `bio`-TextShape, wenn `timestamp_field=""`) | Float/Integer/TEXT → `_parse_timestamp_to_int` → LSB-Embedding (scale=1 für ms, scale=1000 für s) | Mittel/hoch — Zeitzonen-/Präzisionsnormalisierung oder Auto-Update-Hooks; „write-once“ ist App-Konvention, keine Garantie |
| Carrier 3 | `profile_score` | Float LSB-Matching ±1 | Hoch — wie Carrier 1 (Float-Rundung/Konvertierung) |
| Carrier 4 | `avatar_url` | Tilde-Suffix (`~` = Bit 1) — RFC-3986 unreserved | Mittel — URL-Validierung/-Normalisierung kann Suffix oder Kodierung verändern |

**ORM-Grenze (keine Garantie):** `intercept()` verändert nur das zurückgegebene
Feld-Dict und schreibt nicht in die DB. Ob diese Werte unverändert in SQLite
landen, liegt allein beim Caller. Gängige Python-ORMs wie SQLAlchemy oder Django
ORM können Float-Werte runden, in `Decimal`/`NUMERIC` umwandeln, URLs und Texte
normalisieren, Zeitzonen/Präzision von Timestamps vereinheitlichen oder beim
Speichern weitere Spalten überschreiben. GhostAudit kann das weder verhindern
noch zuverlässig vor dem Schreiben erkennen. Der Caller muss die Rückgabe
unverändert persistieren (z. B. Raw-SQL/Treiber ohne Type-Cast) oder eine
Persistenzschicht verwenden, die die Werte nachweislich unverändert schreibt.
Werden Bits durch ORM-/Treiber-Normalisierung verändert, schlagen Row-MACs fehl
und die betroffenen Rows werden zu Erasures; jenseits der RS/RAID-6-Redundanz
wird das Event unlesbar. Details und offener Restrisikopunkt: [docs/THREAT_MODEL.md](THREAT_MODEL.md) G-18/R-18.

**Carrier-Shuffling:** Die Zuordnung physischer Carrier zu logischen Kanälen wechselt per HMAC pro Zeile. Ein Angriff auf einen physischen Carrier verteilt den Schaden näherungsweise gleichmäßig auf alle 5 logischen Kanäle (~20% pro Kanal).

**Adaptive Probability Scheduler (V9.1):** Um zeitliche Korrelationen zwischen Audit-Events und Carrier-Writes zu unterdrücken, misst der Interceptor via EMA die App-Schreibfrequenz und das Event-Intervall. Die Embedding-Wahrscheinlichkeit $p$ wird dynamisch so angepasst, dass Payloads über einen längeren Zeitraum (`target_spread_factor`) gestreckt werden.

**Persistent Queue Manager (V9.1):** Die `_payload_queue` und der Scheduler-State werden in SQLite persistiert. Das soll pending Payloads über Prozess-Restarts hinweg erhalten; eine Zero-Loss-Garantie besteht nicht (siehe Threat Model G-16/G-17 und Kapazitätsgrenzen).

**Reject-New Overflow Strategy (V9.2):** Bei Erreichen von `max_queue_size` **oder** des Carrier-Slot-Budgets (`slot_count`, ein Event pro Slot, keine Wiederverwendung) werden neue Events mit einem `QueueOverflowError` abgelehnt und ein `SYSTEM_WARNING` im sichtbaren Log erzeugt. Das verhindert das stille Überschreiben bestehender Event-Slots durch Bursts (Anti-History-Flushing); es schützt nicht vor gezielter Überlastung/DoS, bei der neue Events abgelehnt werden.

**Thread-Safety (V9.2):** Der Interceptor ist durch ein internes `threading.Lock` gegen Race-Conditions in Multi-Threaded-Umgebungen (WSGI/ASGI) geschützt.

**Bio-SPOF Fix (V8 → V9 → V9.9):** Ursprünglich hing ein Kanal an `bio`-Textmanipulation (Case-Switching/Synonyme). Seit V9.9 nutzt Carrier 0 standardmäßig Integer-LSB auf `ui_prefs`; fehlt das Feld oder ist `integer_channel_field=""`, greift der Synonym-Fallback auf `bio`. Carrier 2 nutzt seit V9.3 Timestamp-LSB auf `created_at` (Fallback TextShape, wenn `timestamp_field=""`). Das reduziert die Abhängigkeit von Text-Synonymen, ist aber **keine** ORM-Resistenz-Garantie: ORM-/Treiber-Normalisierung kann weiterhin jeden der 5 Kanäle beschädigen (siehe **ORM-Grenze** oben und Threat Model G-18/R-18).

**TextShapeCarrier (V9, Fallback):** Der frühere Trailing-Space-Carrier wurde im V9-Payload-Pfad durch einen opportunistischen Textform-Carrier ersetzt. Seit V9.3 ist er **Fallback für Carrier 2**: primär wird Carrier 2 via Timestamp-LSB auf `created_at` kodiert. Fallback nur wenn `timestamp_field=""`.

**Synonym-Fallback für Carrier 0 (V9.9):** Wenn `integer_channel_field=""` oder das konfigurierte Integer-Feld nicht in der Tabelle existiert, fällt Carrier 0 automatisch auf das alte Synonym-Switching in `bio` zurück; damit gelten wieder die Text-/Synonym-Normalisierungsrisiken von ORMs. Ein `logger.warning` inkludiert das `ALTER TABLE`-Statement für den manuellen Migrationsschritt.

**Temporal Delay (V9):** Payloads starten nicht immer sofort auf der ersten geeigneten Row. Ein kleiner deterministischer `temporal_delay_rows`-Puffer glättet den direkten `log_event()` → `intercept()`-Pfad, damit das Schreibmuster weniger eng an einzelne Audit-Events gebunden ist.

**Float Warm-up (V9):** Float-LSB-Carrier können optional erst nach `float_warmup_samples` echten Werten aktiviert werden. `calibrate_floats()` lädt die Baseline, `measure_float_coverage()` zeigt den aktuellen Warm-up-Stand.

---

## Schutzschichten

Von innen nach außen:

| # | Schicht | Beschreibung |
|---|---------|--------------|
| 1 | **Reed-Solomon ECC** | Per-Channel RS, nsym=36 Baseline (adaptiv bis 60). Erasures werden doppelt so effizient korrigiert wie Errors. |
| 2 | **Replikation** | Jedes Bit-Tupel wird in 1–5 konsekutive Zeilen geschrieben. Majority-Vote + MAC-Verifikation bei Extraktion. |
| 3 | **Per-Channel Row-MAC** | 5×8-Byte HMACs pro Zeile. Fehlgeschlagener MAC oder fehlende modifizierte Zeile → Bit als Erasure an der ursprünglichen Position markiert (RS-Bonus, keine Bit-Verschiebung). |
| 4 | **HMAC-SHA256** | 16-Byte-MAC (128 Bit) pro Payload-Block. Ein MAC-Mismatch verwirft das Event, statt korrupte Daten zu liefern. Erkennt RS-Miscorrections mit hoher Wahrscheinlichkeit; im getesteten BER-Sweep (0–49 %) wurden keine unentdeckt korrupten Events beobachtet (Messwert, keine formale Garantie). |
| 5 | **RAID-6 P+Q Parität** | XOR-Parität (P) + GF(2⁸)-gewichtete Parität (Q). Toleriert innerhalb der RS-/RAID-6-Grenzen bis zu 2/5 erkannte Kanal-Erasures. |
| 6 | **Carrier-Shuffling** | HMAC-basierte Permutation pro Zeile. Angreifer kennt Carrier-Zuordnung nicht. |
| 7 | **Forward-Secure Slot-Keys** | HKDF-getrennte Subkeys pro Slot; ein einzelner Slot-Subkey soll keine anderen Slots offenlegen (Master-Key- oder Prozessspeicher-Kompromittierung bleibt AP-4). |
| 8 | **SQLite Write-Gate** | Trigger blockiert unkontrollierte interne Carrier-Writes im Legacy-Pfad; V9 legt keine Gate-Trigger auf die App-Tabelle. |
| 9 | **Merkle-Root** | HMAC-SHA256-Baum über alle 5 Slots. Soll nachträgliche Manipulationen an den erfassten Slot-Daten erkennen; belastbar ist die Aussage nur mit vertrauenswürdigem Root/Anker, Rollback decken Checkpoints/externe Anker ab. |
| 10 | **Forward Secrecy (Anchor-Keys)** | `k_write_merkle` evolviert nach jedem Event via HMAC. Alter Key wird überschrieben. |
| 11 | **Proactive Self-Healing** | Degradierte Slots werden im Hintergrund mit erhöhten ECC-Parametern neu geschrieben. |
| 12 | **TSA Witness (V9.4 / V9.14)** | Ein RFC-3161-Token beweist nur die Existenz des jeweiligen Digests zu `genTime`, nicht Aktualität, Vollständigkeit oder Korrektheit. Ein gemeinsamer Rollback von DB und `.evolve` wird erst durch einen unabhängigen externen Anker plus Pin erkannt (siehe [Threat Model](THREAT_MODEL.md)). |

---

## Changelog

Die versionsbezogene Feature- und Änderungshistorie (V7.1 bis V10.1, inklusive
Checkpoint-/Commit-Protokoll-Details) ist in [CHANGELOG.md](CHANGELOG.md)
ausgelagert. Dieses README beschreibt den aktuellen Stand; normative
Sicherheitsgarantien und Restrisiken stehen im [Threat Model](THREAT_MODEL.md).

---

## Konfiguration & Env-Vars

Die wichtigsten Parameter haben sinnvolle Defaults; ein Teil ist per Env-Var überschreibbar. Die folgenden Variablen werden von der V7-Engine (auch im Legacy-`sys_cache`-Pfad) gelesen; wo V9 abweicht, ist es vermerkt:

| Env-Var | Default | Beschreibung |
|---------|---------|--------------|
| `GHOST_AUDIT_KEY` | — | Primärer Env-Master-Key, gelesen nur wenn `secret_key is None` und weder `key_provider` noch `shares` greift. Priorität: `shares` (nur `GhostAuditV7`) > `key_provider` > `secret_key` > `GHOST_AUDIT_KEY`. Ist keine gültige Quelle gesetzt, bricht die Initialisierung von V6/V7/V9 mit `ValueError` ab; es gibt **keinen** eingebauten Dev-Fallback-Schlüssel. |
| `GHOST_AUDIT_SLOT_SIZE` | `1600` | Zeilen pro Legacy-Slot (`GhostAuditV7`/`sys_cache`), beim Klassenimport gelesen. V9 nutzt stattdessen `CarrierConfig.slot_size` (Default `1600`); diese Env-Var steuert den V9-Carrier nicht. |
| `GHOST_AUDIT_PER_CHANNEL_MIN_REPS` | `5` | Setzt `GhostAuditV7.PER_CHANNEL_MIN_BIT_REPETITIONS`; Planungsannahme für die Fragment-/Kapazitätsberechnung bei gespeicherten Messages ≥ 200 Bytes in `_prepare_event` (kein Maximum der Stego-Replikationen). |
| `GHOST_AUDIT_REPLICA_COUNT` | `3` | Anzahl Slot-Repliken pro Event (V7-Engine, auf 1–5 begrenzt). |
| `GHOST_AUDIT_REBUILD_ECC_SYMBOLS` | `52` | Rebuild-nsym (Untergrenze, V8.4, beim Modulimport gelesen). |
| `GHOST_AUDIT_REBUILD_MIN_REPS` | `4` | Rebuild-Replikationen (Untergrenze, V8.4, beim Modulimport gelesen). |
| `GHOST_AUDIT_REBUILD_THRESHOLD` | `0.35` | Degradations-Schwelle für Rebuild-Trigger (V8.4, beim Modulimport gelesen). |
| `GHOST_AUDIT_REBUILD_INTERVAL` | `50` | Events zwischen zwei Idle-Checks (V8.4, beim Modulimport gelesen). |

Keine Runtime-Env-Vars: `GHOST_AUDIT_ECC_SYMBOLS`, `GHOST_AUDIT_EXTERNAL_STATE` und `GHOST_AUDIT_SHARES` werden vom Laufzeitcode nicht gelesen. ECC-Stärke wird über `ecc_symbols`, der Evolve-/Rollback-Pfad über `external_state_path` und Threshold-Shares über `shares`/`share_threshold` (nur `GhostAuditV7`) gesetzt. `GHOST_AUDIT_ECC_SYMBOLS` taucht lediglich in Test-/Worker-Skript-Setups auf.

**Beispiele (PowerShell):**

```powershell
# Aggressiveres Self-Healing (V7-Engine)
$env:GHOST_AUDIT_REBUILD_THRESHOLD="0.20"
$env:GHOST_AUDIT_REBUILD_INTERVAL="25"

# Legacy-sys_cache-Slotgröße (nicht für V9 CarrierConfig)
$env:GHOST_AUDIT_SLOT_SIZE="1600"
```

```python
# ECC-Stärke und externer State-Pfad werden per Konstruktor gesetzt:
ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,
    ecc_symbols=48,
    external_state_path=r"E:\secure_mount\audit.evolve",
)
```

**TSA-Witness (V9.4, ersetzt Git-Witness):**

Seit V9.4 ist der **TSA-Witness** der primäre externe Zeuge. Der lokale Git-Witness aus V8.6 wird davon abgelöst: Der Background-Thread in `TimestampWitness` submitte SHA256(.evolve)-Digests an eine RFC 3161 Time-Stamp Authority (TSA) und persistiert die signierten Timestamp-Token in `sys_witness_queue`. Der Write-Pfad wartet nicht auf den TSA-Aufruf — bei TSA-Ausfall bleiben Entries `pending` und werden beim nächsten Poll-Zyklus nachgeholt.

```python
# Witness-Status abfragen:
status = ga.get_witness_status()
# → {"evolve_path": "app.evolve", "pending_count": 0,
#     "total_entries": 42, "oldest_pending_age_ms": 0,
#     "health": "healthy", "max_pending_age_s": 300,
#     "recent": [...], "latest_receipt": {...} | None,
#     "thread_alive": True}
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
    timestamp_field="created_at",  # V9.3: Carrier 2 Timestamp-LSB (optional, "" deaktiviert)
    integer_channel_field="ui_prefs",  # V9.9: Carrier 0 Integer-LSB (Fallback: Synonym in bio)
    slot_size=1600,
    slot_count=5,
)

ga = GhostAuditInterceptor(
    db_path="app.db",
    carrier_config=carrier,    # None nutzt Legacy-sys_cache-Layout
    secret_key="<256-bit-secret>", # Pflicht: Schlüssel; alternativ key_provider oder GHOST_AUDIT_KEY
    key_provider=None,         # optionaler KeyProvider; hat Vorrang vor secret_key/GHOST_AUDIT_KEY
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
)
```

`GhostAuditInterceptor` (V9) akzeptiert **keine** Parameter `shares` oder `share_threshold`. Threshold-Shares (V10) werden nur von `GhostAuditV7` unterstützt (siehe Schnellstart); die Priorität der Schlüsselquellen ist dort `shares` > `key_provider` > `secret_key` > `GHOST_AUDIT_KEY`. `key_provider` hat auch in V9 Vorrang vor `secret_key`. Fehlt jede gültige Schlüsselquelle, bricht die Initialisierung mit `ValueError` ab; ein Dev-Fallback existiert nicht (Threat Model R-16/INV-018).

**Carrier-ID-Vertrag (V9):** `CarrierConfig.id_field` muss auf einen einzelnen `INTEGER PRIMARY KEY` zeigen; alle Row-IDs der Carrier-Tabelle müssen Integer im Bereich `0..4294967295` (unsigned 32-bit) sein. `TEXT`-, `INT`-, `BIGINT`- oder zusammengesetzte Primärschlüssel, negative IDs und IDs oberhalb `4294967295` werden bei der V9-Initialisierung fail-closed mit `ValueError` abgelehnt. Das gilt nur für den V9-External-Carrier-Pfad; das Manifest-Schema bleibt `id INTEGER PRIMARY KEY` und damit kompatibel (Threat Model 1.4/INV-019/R-19). `discover_carrier()` schlägt nur `INTEGER PRIMARY KEY` vor und warnt bei anderen Primärschlüsseltypen.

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
    "created_at": current_ts,    # V9.3: Carrier 2 Timestamp-LSB — „write-once“ ist App-Konvention, keine ORM-Garantie
    "ui_prefs": new_ui_prefs,    # V9.9: Carrier 0 Integer-LSB; Feld nur nötig, wenn konfiguriert
}
fields = ga.intercept(row_id=user_id, fields=fields)
# ↑ intercept() darf die Werte minimal transformieren (TextShape, Synonym,
#   Float-LSB). Der Rückgabewert ist das, was tatsächlich geschrieben wird.

# Die App muss genau diesen Rückgabewert unverändert schreiben. Kein ORM-Rounding,
# keine Decimal-/URL-/Text-Normalisierung, kein Auto-Update des Timestamps.
# Nach dem Commit kann optional explizit geflusht werden; recover_events()
# ruft flush_headers() ebenfalls automatisch auf.
ga.flush_headers()
```

**`intercept()` — Caller Contract (in einem Satz):**

> `fields` sind die Werte, die du schreiben willst; `intercept()` gibt dir
> zurück, was du tatsächlich **unverändert** schreiben musst.

**Daraus folgt:**

- Der Caller baut `fields` aus *seinen* neuen Werten auf (oder liest erst
  die DB, wenn das Update nur ein Subset betrifft — das ist Sache der App,
  nicht von GhostAudit).
- `intercept()` kennt **keinen** Vorher-Wert. Es arbeitet ausschließlich auf
  dem übergebenen Dict. Wenn ein Carrier-Feld (z.B. `bio` für den Carrier-0-Synonym-Fallback) keine
  geeignete Embedding-Form trägt oder der Timestamp-Wert nicht parsbaren
  Typs ist (INTEGER/REAL/TEXT ISO-8601), wird die Row übersprungen und das
  pending Bit auf eine andere geeignete Row verteilt.
- Der Rückgabewert ist **immer** ein vollständiges Dict mit denselben Keys
  wie `fields`. Auch wenn kein Bit eingebettet wurde, ist `returned == input`
  mit identischen Werten — die App kann bedingungslos schreiben.
- **ORM-/Persistenzgrenze:** SQLAlchemy, Django ORM, Validatoren und
  DB-Treiber können Werte beim Speichern stillschweigend runden, typisieren,
  normalisieren oder Spalten überschreiben. GhostAudit kann das nicht
  verhindern. Der Caller muss die Rückgabe unverändert persistieren (z. B.
  Raw-SQL/Treiber ohne Type-Cast) oder die tatsächlich geschriebenen Werte per
  Read-back/`verify_write()` prüfen. `verify_write()` ist nur beratend, sieht
  nur die vom Caller übergebenen Felder und nur Rows, die der laufende Prozess
  selbst über `intercept()` verfolgt. Siehe Threat Model G-18/R-18.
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
# cp enthält v3-Felder: checkpoint_version/version, database_id,
# carrier_schema_version, key_id, seq/root/entry_chain/anchor_chain/mac,
# evolve_counter/evolve_sha256, content_digest, checkpoint_seq,
# prev_checkpoint_hash, checkpoint_hash, witness_mac, metadata_mac und
# witness (mode, ts_der = Original-TST als Base64, tst_der_sha256,
# cert_chain_pem, tsa_url, gen_time_iso, policy_id, serial_number,
# signer_subject, root_subject, bound_digest, tsa_scope, tsa_ok, verification).

result = ga.verify_checkpoint(cp)                         # aus dict
result = ga.verify_checkpoint(None, path="checkpoint.json")  # aus Datei
# result-Felder: valid, details, verification_profile,
#   legacy_metadata_unauthenticated, mac_valid, metadata_mac_ok,
#   key_id_ok, content_digest_ok, checkpoint_hash_ok, chain_link_ok,
#   witness_mac_ok, tsa_ok, tsa_scope, backed, current_match,
#   seq, checkpoint_seq, content_digest, checkpoint_hash,
#   gen_time_iso, witness_mode
# result["valid"]           → Format/MAC/Hashes/Metadata-MAC/Witness-MAC/TSA?
# result["metadata_mac_ok"] → keyed Metadata-MAC gültig? (v2-Legacy: None)
# result["verification_profile"] → "ghostaudit-checkpoint-v3" oder
#                             "ghostaudit-checkpoint-v2-legacy"
# result["legacy_metadata_unauthenticated"] → True nur bei v2-Legacy-Opt-in
# result["current_match"]   → entspricht die DB JETZT? (getrennt von valid!)
# result["tsa_ok"]          → TSA-Verifikation (True/False/None)
# result["backed"]          → externer Zeit-Proof vorhanden?
# result["chain_link_ok"]   → True/False/None (Vorgänger nicht geliefert)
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
```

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
#     "coverage_estimate": 0.04,      # fixe, konservative Planungsannahme
#                                     # (EXTERNAL_COVERAGE_ESTIMATE), kein Messwert
#     "effective_payload_rows": 305,  # int(payload_rows_total * coverage_estimate)
#     "used_slots": 0,                # belegte Carrier-Slots
#     "free_slots": 5,                # freie Carrier-Slots
#     "queue_size": 0,                # aktuell pending Payloads
#     "completed_queue_size": 0,      # fertig embeddete, noch nicht geflushte Payloads
#     "max_queue_size": 100,
# }
```

Bei einem Defizit >0 wird beim Start (`verbose=True`) eine Capacity-Warnung ausgegeben. Sobald die Queue >50% voll ist, erscheint alle 10 Events eine Early-Warning. `coverage_estimate` ist die feste Konstante `EXTERNAL_COVERAGE_ESTIMATE = 0.04` für deterministische Kapazitätsplanung, keine gemessene Eignungsquote der Carrier-Rows.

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
#     "latest_receipt": {...} | None,    # letztes bestätigtes Receipt oder None
# }
```

**Health-Zustände:**
- `healthy` — keine pending Entries, alles sauber
- `degraded` — pending Entries, aber jünger als `max_pending_age` (5 min) → TSA kurzzeitig nicht erreichbar
- `stale` — älteste pending Entry älter als `max_pending_age` → TSA länger ausgefallen, **einmalige Warnung via logger**

---

## Tests ausführen

```bash
# Gesamte von pytest erfasste Suite (157 Tests; 4 Modul-Skips)
python -m pytest tests -q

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

# Checkpoint-Kette, Commit-Protokoll und externer Anker
python -m pytest tests/test_checkpoint_chain.py tests/test_checkpoint_commit.py tests/test_external_anchor_rollback.py -q

# Härtungs-Tests (LSB, Forward Security, Merkle, Export)
python tests/test_hardenings_v7.py

# Multi-Kanal-Degradation (7 Szenarien; eigenständiges Skript, nicht pytest-collected)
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

Einzelne TSA-Live-Tests in `test_checkpoint_chain.py`/`test_checkpoint_commit.py` werden per `pytest.skip` übersprungen, wenn keine TSA erreichbar ist.

---

## Testergebnisse

Die folgenden Tabellen fassen konkrete Testläufe zusammen (soweit nicht anders datiert, historische Stände). Es sind Messwerte und Regressionsnachweise, keine allgemeinen Garantien; maßgeblich sind das [Threat Model](THREAT_MODEL.md) und die dort genannten Grenzen.

### Gesamtsuite - 165 passed, 4 skipped (`python -m pytest tests -q`, 2026-12-18)

| Bereich | Tests | Status |
|---------|-------|--------|
| V9 Interceptor (CarrierConfig, Calibration, Intercept, Temporal Delay, Float Coverage, External Carrier, Multi-Process, Integer Channel Ch0, MAC-Verify, try_flush, Multi-Event/Slot-Capacity/Recovery-Restart/force_reinit-Guard) | 51 | ok |
| Active-Analyst (Probe&Tamper, Column Wipe, Timing, Injection, Erasure) | 5 | ok |
| Carrier Discovery (PRAGMA, Pattern-Matching, Warning-Branches, generated Config) | 7 | ok |
| Metrics (Noop-Registry, Interceptor-Integration, Size-Trigger, Time-Trigger) | 6 | ok |
| Hardware Resilience (Basic, Truncation, Corruption, Multi-Event, Physical) | 5 | ok |
| Avatar Carrier V8 (StegoEngine, MAC, Shuffling, Bio-Normalize, Schema, ORM-Simulation) | 11 | ok |
| Härtungs-Tests V7 (LSB, Forward Security, Merkle, Export, Metronome, SIEM) | 1 | ok |
| Partial Fragment Loss (RS Recovery, Labels, Mixed, Header, XOR Guard) | 6 | ok |
| Stateful Recovery (Boundary, Partial, Close, Multi-Rotation) | 4 | ok |
| Rollback Detection V8.2 | 1 | ok |
| Shamir SSS (Split, Reconstruct, SQL, GA-Integration) | 10 | ok |
| Checkpoint-Kette (`test_checkpoint_chain.py`) | 13 | ok |
| Checkpoint-Commit-Protokoll (`test_checkpoint_commit.py`) | 23 | ok |
| Externer Anker / Rollback (`test_external_anchor_rollback.py`) | 20 | ok |
| Debug-/Script-Module (Modul-Skip: `test_compare_current_message.py`, `test_rebuild.py`, `test_rs_decode_run.py`, `key_provider_credman_test.py`) | 4 | skipped |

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

**5/5 Schwellen in diesem Testlauf erreicht**

### Gradual Decay Ramp (V8.2)

50-stufiger BER-Sweep (0–49 %, 1 %/Schritt). Die Werte sind Messergebnisse dieses Laufs, keine formalen Garantien:

| Metrik | Ergebnis |
|--------|----------|
| Beobachtete unentdeckt korrupte Events (`CORRUPTED_LEAK`) | **0 %** (keines in diesem Lauf) |
| Erster UNCORRECTABLE | Schritt 7 (BER=7 %) — beobachtete RS-Korrekturgrenze |
| nsym-Bereich | 36–56 (adaptiv) |
| min_reps | 2–4 (stabil, keine Oszillation) |

Die Integrität stützt sich auf den 16-Byte-HMAC pro Payload-Block: Ein Mismatch verwirft das Event, statt es als gültig zurückzugeben. Das schließt unentdeckte Fehlausgaben mit sehr hoher Wahrscheinlichkeit aus, ist aber keine mathematische Garantie für alle Fehlermuster — und ein verworfenes Event geht verloren (UNCORRECTABLE).

---

## Bekannte Grenzen

- **Forschungsprototyp** — kein produktionsreifes Auditsystem
- V9 benötigt genügend echte Carrier-Rows und App-Writes, um pending Payload-Bits vollständig einzubetten.
- Header-Rows werden aktuell slotweise direkt über die GhostAudit-Engine geschrieben; Payload-Writes laufen über den App-Hook.
- **Keine ORM-Resistenz-Garantie:** Alle 5 V9-Kanäle können durch ORM-,
  Validator- oder Treiber-Normalisierung beschädigt werden — insbesondere
  Float-LSBs (Rundung, `Decimal`/`NUMERIC`), Text/Synonyme (Trim, Lowercase,
  Umkodierung), URL-Tilde-Suffixe (URL-Normalisierung) und Timestamps
  (Zeitzone/Präzision/Auto-Update). `intercept()` liefert nur ein Dict; der
  Caller muss es unverändert persistieren (z. B. Raw-SQL ohne Type-Cast) und
  sollte die tatsächliche Persistenz per Read-back prüfen. `verify_write()` ist
  beratend und deckt nur in-process verfolgte Rows ab. Die vorhandenen
  „ORM“-Tests simulieren einzelne Transformationen mit direktem SQL; echte
  SQLAlchemy-/Django-Modelle werden nicht getestet. Siehe Threat Model
  G-18/R-18.
- RAID-6 toleriert innerhalb der RS-/RAID-6-Redundanzgrenzen bis zu 2/5 erkannte Carrier-Kanalerasures. Bei 3/5 ist die Paritätsrekonstruktion überlastet; eine Recovery ist dann nicht garantiert.
- Forward Security schützt Slots voneinander, nicht vor Verlust des Master-Keys. **Seit V10 kann der Master-Key via Shamir's Secret Sharing auf N SQLite-DBs verteilt werden (K-of-N Threshold).** Der vollständige Key wird nicht dauerhaft an einem Ort gespeichert; zur Nutzung wird er aus K Shares im Prozessspeicher rekonstruiert (dort greift AP-4). Ein Angreifer muss mindestens K Share-Speicherorte gleichzeitig kompromittieren; physische Trennung und Laufzeitisolierung bleiben Deployment-Annahmen.
- Rollback-Schutz: Werden DB und `.evolve`-Datei gemeinsam aus demselben Snapshot wiederhergestellt, wird das lokal **nicht** erkannt. Der TSA-Witness schließt diese Lücke nicht, weil er nur die frühere Existenz eines Digests beweist. Die Erkennung eines gemeinsamen Rollbacks von lokalem Zustand und externem Sink erfordert einen unabhängig gespeicherten Pin (`pinned_head`); die Monitor-/Pin-Implementierung ist noch offen. Details und alle Grenzen: [docs/THREAT_MODEL.md](THREAT_MODEL.md).
- Vollständigkeit externer Streams: Ohne `trusted_anchor` muss ein Stream bei Genesis beginnen; ein `trusted_anchor` muss alle drei Felder `checkpoint_hash`, `checkpoint_seq`, `database_id` enthalten. Tail-Kürzung am Ende bleibt nur mit einem unabhängigen, vorwärts gerichteten Pin erkennbar. Legacy-Checkpoints (v2) sind nur per Opt-in prüfbar, ohne keyed Metadata-MAC, mit alter `witness_mac`-Ableitung und getrenntem `verification_profile`.
- `audit_archive` ist absichtlicher Köder — echte Recovery kommt aus der Carrier-Tabelle (`users` in V9, `sys_cache` im Legacy-Modus).

---

## Projektstruktur

```
ghostaudit.py                   CLI Entry Point (nur Subcommand `discover`)

core/
├── ghost_audit_v9.py          Interceptor-Architektur mit echtem App-Carrier
├── carrier_config.py          Konfiguration für Carrier-Tabelle und Felder
├── discovery.py               Carrier-Discovery (PRAGMA-basiert, CLI+API)
├── metrics.py                 MetricRegistry-Interface + Noop + Prometheus-Impl
├── ghost_audit_v7.py          Engine und Legacy-sys_cache-Modus (V7–V8.x)
├── checkpoint_chain.py        Checkpoint-v1/v2/v3-Format, Verify und Hash-Kette
├── checkpoint_commit.py       Atomares Checkpoint-Commit-Protokoll (Intent/Sidecar)
├── checkpoint_export.py       Externer Append-only-Anker und Offline-Verifikation
├── checkpoint_witness.py      Checkpoint-Witness (RFC 3161/TSA-Prüfung)
├── shamir_secret_sharing.py   Threshold Cryptography (V10) — GF(256) SSS + SQL-Store
├── ecc_layer.py               Reed-Solomon Utilities
├── key_provider.py            DPAPI / EnvKeyProvider
├── timestamp_witness.py       RFC 3161 TSA-Witness (V9.4)
├── tsa_trust.py               TSA-Vertrauensanker / Root-Handling
├── worker_erasure.py          Erasure-Recovery
└── security_suite_support.py  Factory, CLI-Flags, Test-Gate-Bypass

tests/
├── test_v9_interceptor.py     V9 Hook, echter Carrier, External-Carrier-Recovery (45 Tests)
├── test_discovery.py          Carrier-Discovery (PRAGMA, Pattern-Matching, Warnungen) (7 Tests)
├── test_metrics.py            Metric-Interface (Noop-Registry + Interceptor-Integration) (6 Tests)
├── test_shamir_secret_sharing.py SSS Split/Reconstruct, SQL-Store, GA-Integration (10 Tests)
├── test_checkpoint_chain.py   Checkpoint-Kette, Legacy-/v3-Grenzen (13 Tests)
├── test_checkpoint_commit.py  Commit-Protokoll, Sidecar, Recovery (23 Tests)
├── test_external_anchor_rollback.py Externer Anker, Rollback, Policy, Outbox (20 Tests)
├── quickstart_tests.py        Interaktives Testmenü
├── master_test_suite_v7.py    Orchestrator, erzeugt JSON-Report
├── attack_simulator_v8.py     5 Angriffsvektoren (MITRE ATT&CK)
├── resilience_benchmark_v7.py 5 quantitative Robustheitstests
├── gradual_decay_ramp_v82.py  50-Stufen BER-Sweep
├── sweep_wipe_v8.py           MUX Row-Wipe Sweep
├── test_rollback_v82.py       Rollback-Erkennung
├── test_hardenings_v7.py      LSB, Forward Security, Merkle, Export, Metronome, SIEM
├── test_avatar_carrier_v8.py  V8 Avatar/Tilde-Carrier (11 Tests)
├── test_partial_fragment_loss.py Fragment-Verlust, RS-Recovery, Labels (6 Tests)
├── test_stateful_recovery.py  Stateful Buffer, Padding, Rotation (4 Tests)
├── test_multichannel_degradation.py  7 simulierte Normalisierungs-Szenarien (eigenständiges Skript, nicht pytest-collected)
├── benchmark_throughput_v8.py Durchsatz-Benchmark
├── test_v9_active_analyst.py  Active Analyst (5 Vektoren)
└── hardware_resilience_test.py FileCarrier (binäre Datei statt SQLite) (5 Tests)

scripts/
└── init_shares.py             CLI: Master-Key in N SQLite-Shards aufteilen (V10)

docs/
├── README.md                  Diese Datei (aktueller Stand)
├── CHANGELOG.md               Versionsbezogene Feature- und Änderungshistorie
├── THREAT_MODEL.md            Normative Sicherheitsgarantien und Restrisiken
├── QUICKSTART.md              Erster Audit-Event in 5 Minuten (discover → config → intercept → verify → log → recover)
├── README_GHOST_AUDIT.md      Ausführliche Vorgänger-Dokumentation
├── QUICK_REFERENCE.md         Kurzbefehle auf einen Blick
├── TEST_SUITE_OVERVIEW.md     Testfluss und Interpretation
└── HARDWARE_CARRIER_TEST.md   FileCarrier-Architektur

analysis/                      Sweep-Runner, Kapazitätsanalyse, Steganalyse
tools/                         Slot-Größen-Vergleich, Sweep-Aggregation, Key-Utilities
```
