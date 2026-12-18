# GhostAudit Threat Model

| Field | Value |
| --- | --- |
| Document | `docs/THREAT_MODEL.md` |
| Version | 1.6 |
| Status | Normative security reference |
| Date | 2026-12-18 |
| Scope baseline | Repository state at date above: V7/V9/V10 engine, checkpoint format v3 (legacy v2 explicit opt-in only), external export schema 2, checkpoint commit sidecar schema 1, carrier schema 1/2 |
| Precedence | This document overrides descriptive claims in `README.md` and module docstrings where they conflict |

This document defines **under which assumptions GhostAudit provides which security
properties**. It is not a feature overview. Descriptive documents explain what the
system does; this document states what may and may not be claimed as a security
guarantee.

Normative keywords **MUST**, **MUST NOT**, **SHOULD** and **MAY** are used as in
RFC 2119.

---

## 1. Scope

### 1.1 In scope

- Steganographic carrier storage of audit events in the application table
  (`core/ghost_audit_v7.py`, `core/ghost_audit_v9.py`).
- Master-key handling, HKDF subkey derivation and optional Shamir share
  reconstruction (`core/ghost_audit_v7.py`, `core/key_provider.py`,
  `core/shamir_secret_sharing.py`).
- Event MACs, row MACs, Merkle anchors, local `.evolve` counter and
  `ExternalStateCounter`.
- V3 checkpoints (legacy V2 verification only behind explicit opt-in), their
  chained commit protocol and local sidecar
  (`core/checkpoint_chain.py`, `core/checkpoint_commit.py`).
- TSA witness creation and verification (`core/checkpoint_witness.py`,
  `core/timestamp_witness.py`).
- External checkpoint export, outbox reconciliation, pinned-head and rollback
  detection, offline verification (`core/checkpoint_export.py`).
- Key identification for verification (`key_id`) across master-key rotation.

### 1.2 Out of scope

- Product features, performance, capacity planning and UI.
- Legal or regulatory qualification of timestamps (for example eIDAS, qualified
  timestamps, retention laws).
- Security of the operating system, Python runtime, SQLite, cryptographic
  libraries, TSA operators or cloud infrastructure beyond the explicit trust
  assumptions in Section 5.
- A complete implementation of every planned control. Implementation status is
  stated explicitly in every guarantee. A planned control is **not** a guarantee.

### 1.3 Implementation baseline checked for this version

| Component | Identifier / version in code |
| --- | --- |
| Checkpoint format | `CHECKPOINT_VERSION = 3`, `version = "3.0"`; legacy `checkpoint_version = 2` / `"2.0"` rejected unless `allow_legacy_v2=True` |
| External export record | `EXTERNAL_EXPORT_SCHEMA_VERSION = 2`, `record_type = "ghostaudit.external_checkpoint"`; schema 1 rejected |
| Checkpoint metadata authentication | `metadata_mac`: HMAC-SHA256 with purpose-derived subkey (`checkpoint-metadata-v3`) over all security-relevant checkpoint metadata; closed v3 schema |
| External record authentication | `record_mac`: HMAC-SHA256 with purpose-derived subkey (`external-record-v2`) over the complete record except `record_mac`; closed schema 2 |
| Witness MAC | `witness_mac`: HMAC-SHA256 with purpose-derived subkey (`witness-v1`) for v3; legacy v2 (opt-in only) keeps the old raw-key derivation |
| Commit sidecar / pending intent | `COMMIT_SCHEMA_VERSION = 1` |
| Carrier layout | `carrier_schema_version` 1 or 2 |
| Checkpoint HMAC | HMAC-SHA256 with `k_hmac` |
| Checkpoint key identifier | `key_id_for(k_hmac)`: domain-separated SHA-256, truncated to 32 hex characters (128 bits) |
| Timestamping | RFC 3161, SHA-256 message imprint; default trusted root is pinned FreeTSA |
| External sink reference adapter | `AppendOnlyFileSink` (JSONL, `O_APPEND` + `fsync`, cross-process lock) |
| Independent monitor / pin store | **Not implemented** (verifier API exists; ownership and update protocol are deployment responsibility) |

### 1.4 Deployment assumptions

Guarantees in this document hold only if all of the following hold:

1. A non-default master key is supplied via `secret_key`, `key_provider`,
   `shares` or the `GHOST_AUDIT_KEY` environment variable. If no valid key
   source is supplied, initialization of V6, V7 and V9 fails closed with
   `ValueError`; there is no built-in development fallback key.
2. The local filesystem supports the advisory locking and atomic rename
   semantics used by the commit protocol. Network filesystems (NFS/SMB) are
   **not** supported for lock/commit/outbox atomicity.
3. The carrier table contains enough rows for the configured slots, and the
   application actually persists the field dict returned by `intercept()`
   **verbatim** — without ORM, model-validator or DB-driver coercion that
   changes carrier values (for example float rounding or `Decimal`/`NUMERIC`
   conversion, datetime precision/timezone rewriting, URL/text/synonym
   normalization, or full-row saves overwriting carrier columns). GhostAudit
   cannot enforce this and does not claim ORM resistance.
4. Secret keys and archived `k_hmac` keys are protected from the attacker
   profiles that are supposed to lack them.
5. An independent sink, monitor and pin store are operated outside the local
   trust domain when rollback resistance is claimed.
6. TSA trust roots are configured explicitly where the default FreeTSA root is
   not the intended trust anchor.
7. For the V9 external-carrier path, `CarrierConfig.id_field` names a
   single-column `INTEGER PRIMARY KEY` and every row ID in the carrier table is
   an integer in `0..4294967295` (unsigned 32-bit). `TEXT`, `INT`, `BIGINT` or
   composite primary keys, negative IDs and IDs above `4294967295` are
   unsupported and rejected fail-closed during V9 initialization.

---

## 2. Assets

| Asset | Description |
| --- | --- |
| Audit events | Event messages, their sequence, order and existence at a point in time |
| Carrier / application data | Application rows whose fields carry steganographic payloads; must remain usable app data |
| Master key and subkeys | `master_key`, `k_hmac`, `k_shuffling`, `k_merkle`, `k_magic`, evolving `_k_write_merkle` |
| Archived verification keys | Previous `k_hmac` values retained for long-term checkpoint verification |
| Checkpoints | V3 checkpoint files/documents containing roots, chains, content digest, witness, `witness_mac`, `metadata_mac` and MAC |
| Local chain state | `<db>.checkpoint_chain.json` sidecar, pending intent `<state>.pending`, outbox `pending_exports` |
| Local anti-rollback state | `.evolve` counter file and DB `fs_key_state` counter |
| External anchor stream | Exported external checkpoint records in a sink outside the local domain |
| Independent pin | Last-known head stored and updated by an independent monitor |
| TSA evidence | RFC 3161 token, TSA certificate chain, configured trust roots |

---

## 3. Security Objectives

| ID | Objective | Meaning |
| --- | --- | --- |
| OBJ-1 | Event authenticity | Unmodified events were produced by an actor able to invoke the logging API; modifications without the key are detected |
| OBJ-2 | Event integrity and recoverability | Corruption/erasure within ECC/parity limits is repaired or rejected; deleted visible decoy logs do not destroy carrier recovery |
| OBJ-3 | Checkpoint authenticity | Historical checkpoints remain verifiable and cannot be silently altered without detection under the stated assumptions |
| OBJ-4 | Ordering and completeness | Gaps, reordering or removal inside a checkpoint/external sequence are detected; prefix deletion is rejected by requiring genesis or a trusted start anchor; terminal truncation is detected with an independent pin |
| OBJ-5 | Rollback detection | Local rollback is detected when an independent reference (`.evolve` or external pin) is newer; shared rollback is detected only with an independent pin |
| OBJ-6 | External timestamping | When a valid TSA witness is present and required, the checkpoint content is proven to have existed at `genTime` |
| OBJ-7 | Long-term verifiability | A third party can verify an exported stream using archived keys, optional TSA roots and the pin, without a live GhostAudit database |
| OBJ-8 | Crash consistency | Checkpoint commits, outbox entries and crash recovery never silently discard or overwrite committed state |
| OBJ-9 | Confidentiality | Event content should not become readable to an attacker without the key; see guarantee G-15 (currently **not** cryptographically guaranteed by encryption) |
| OBJ-10 | Operability / non-detectability | Carrier writes remain compatible with the application and steganographic changes are not trivially distinguishable; no formal guarantee is claimed |

---

## 4. Attacker Profiles

Attacker profiles describe **capabilities**, not job titles. A profile that can do
more is not automatically able to attack every component; for example, local root
control does not imply control of an independently operated remote monitor or
TSA.

### AP-1: Offline data-at-rest attacker (no key)

**Can:** read, copy, modify, delete or restore the database, WAL/SHM files,
carrier tables, decoy log tables, `.evolve`, checkpoint files, sidecars, pending
intents and the local outbox while no trusted process is protecting them. Can
roll back the complete local domain to an older snapshot.

**Cannot (assumed):** access `k_hmac`/master key; modify the independent external
sink or independent pin; forge a trusted TSA token or alter a TSA-protected
content digest.

**Typical outcomes:** carrier corruption beyond ECC limits may make events
unrecoverable; content/witness tampering fails MAC verification; a complete local
rollback is invisible locally but is detected by an external anchor plus pin;
metadata fields not covered by the HMAC are handled only as described in
Section 10.

### AP-2: Local database/SQL attacker (no key)

**Can:** issue arbitrary SQL against the application database, modify or delete
carrier columns/rows, drop or empty `audit_log`/`audit_archive`, change
`sys_cache_manifest`, `event_mac_tags`, `merkle_anchor`, `sys_key_state` and
application data, and change local sidecar/outbox files if it also has file
access.

**Cannot (assumed):** compute valid keyed MACs; read the key from memory unless
it also has process/memory access (AP-4); modify an independent remote sink/pin.

**Typical outcomes:** detected as MAC failures/erasures or decode failure;
recoverable only within ECC/RAID-6 tolerance. Deleting the visible decoy tables
does not prevent carrier recovery. A local rollback of DB plus `.evolve` is not
detectable locally. Suppressing exports or deleting the local outbox is not
prevented, but a monitor observing the external sink sees missing or stale
progress.

### AP-3: Co-located caller / compromised application code without key access

**Can:** call all public library functions, pass weaker verification policies,
ignore return values, skip `log_event()` or `intercept()` calls, call
`log_event()` with forged event messages through the legitimate API, call
`verify_write()` and ignore failures, choose `force_reinit=True` or
`reset_chain=True`, and read application memory reachable to it. In-process
Python cannot isolate the library from this caller.

**Cannot (assumed):** read the master key/subkeys from process memory (if it can,
this becomes AP-4); forge MACs or TSA tokens; modify the independent monitor.

**Typical outcomes:** event logging is only as complete as the application's
use of the API, so omission is **not** detectable by GhostAudit itself (it is a
logging system, not a mandatory-call enforcement sandbox). Policy parameters are
caller-controlled; a strict operator must expose only a fixed-policy wrapper or
separate monitor process. A compromised app can suppress new events, skip
exports, or produce valid events with false content through `log_event()`.

### AP-4: Master-key / subkey / process-memory attacker

**Can:** derive `k_hmac` and all subkeys, forge row/event/checkpoint/witness MACs,
construct arbitrary internally consistent histories, and create new valid TSA
requests for any content digest. If an archived key is compromised, it can forge
historical checkpoints for that `key_id`.

**Cannot (assumed):** alter already-issued TSA tokens or signatures without the
TSA key; rewrite an already-written independent pin or immutable external sink
unless it also controls them.

**Typical outcomes:** authenticity and integrity guarantees no longer hold for
new or forged history. Consistency with previously pinned history and TSA
timestamps can still reveal divergence; a compromised key must be treated as a
security incident distinct from routine rotation.

### AP-5: External sink attacker (without monitor/pin control)

**Can:** read, append, truncate, reorder or replace records in the sink if the
sink is not actually append-only or if it is the local `AppendOnlyFileSink`
accessed with filesystem permissions. Can try to suppress or roll back the
external stream.

**Cannot (assumed):** modify the independent pin or forge a fork that satisfies
the pin, unless it also has the HMAC key or the monitor is not independent.

**Typical outcomes:** tampering with records fails record/checkpoint/TSA
verification; truncation or stream rollback is detected by the independent pin
when the pin carries a later sequence/hash; a torn tail is rejected fail-closed.
A JSONL file is a reference transport adapter, **not** a WORM guarantee.

### AP-6: Pin/monitor attacker

**Can:** rewrite the pinned head, suppress monitor alerts, or accept a rolled
back/forked stream.

**Impact:** rollback and truncation detection against a shared local+sink
rollback is defeated. The pin and monitor are therefore a separate trust
boundary; GhostAudit provides the verifier API, not the monitor's security.

### AP-7: TSA / network adversary

**Can:** block DNS/HTTP, delay or deny timestamp requests, return malformed
tokens, or replay old tokens for the same digest. If a configured trust root or
TSA signing key is compromised, it can issue valid tokens for arbitrary content.

**Cannot (assumed):** forge a token that verifies against a pinned trusted root
without compromising that root/TSA key; alter a valid token's imprinted digest
without breaking signature verification.

**Typical outcomes:** `mode="auto"` falls back to `evolve_fallback` or `none`,
so a verifier that needs timestamp backing **MUST** use `require_tsa=True` or
`mode="tsa"`; otherwise absence of TSA evidence is accepted for structural
validity. The code checks imprint, signature, chain, certificate validity and
time-stamping EKU, but does not perform CRL/OCSP revocation checks.

### AP-8: OS / hypervisor / supply chain / dependency attacker

Out of scope. Compromise of the OS, Python runtime, SQLite, `cryptography`,
`rfc3161ng`, or the deployment toolchain can defeat all in-process guarantees.

---

## 5. Trust Boundaries and Assumptions

```
+--------------------------- Local trust domain ---------------------------+
|  Application process                                                     |
|    - public API, policy arguments selected by caller                     |
|    - master key / subkeys in memory (AP-4 if exposed)                    |
|    - SQLite DB + WAL + carrier rows + decoy log tables                   |
|    - .evolve counter file + checkpoint files                             |
|    - checkpoint_chain.json sidecar + pending intent + pending_exports    |
|    - sys_witness_queue (local TSA receipt cache)                         |
+---------------------------------+----------------------------------------+
                                  |
                    export records | (append, retry outbox)
                                  v
+------------------ External append-only sink -----------------------------+
|  Must be independent of local domain for rollback guarantees.            |
|  AppendOnlyFileSink is a reference adapter, not a WORM store.            |
+---------------------------------+----------------------------------------+
                                  ^
                                  | read stream + expected database_id
+------------------ Independent monitor / pin store ----------------------+
|  Stores last verified head; advances only forward after verification.   |
|  MUST be in a different trust domain / credentials from local app.       |
|  Implementation status: OPEN (verifier API only).                        |
+-------------------------------------------------------------------------+

+------------------ TSA and pinned trust roots ---------------------------+
|  Proves digest existence at genTime; does NOT prove correctness,        |
|  completeness, currentness, or that the DB was not already compromised.  |
+-------------------------------------------------------------------------+
```

### TB-1: Local domain

Database, carrier, `.evolve`, checkpoint files, sidecar, pending intent, outbox
and TSA receipt queue are one trust domain. Any attacker with full control of
this domain can delete or rewrite all of them together. `pinned_head` stored in
the local DB, next to the sink, or in a file writable by the local application
does **not** establish independence.

### TB-2: External append-only sink

The sink is trusted to preserve appended bytes and ordering for the retention
period. `ExternalCheckpointSink` is an abstraction; `AppendOnlyFileSink` uses
`O_APPEND`, `fsync` and a local cross-process lock and rejects gaps,
non-monotonic sequences, conflicting duplicates and differing `database_id`.
It does not prevent a local privileged attacker from truncating or replacing the
file, and it does not provide WORM semantics. A remote/WORM sink must provide
those properties out of band.

### TB-3: Independent monitor and pin (OPEN)

The pin must be owned and updated by an independent monitor outside both local
and sink domains. The monitor must (a) verify the previous pin before advancing,
(b) advance monotonically, (c) detect forks and sequence regression, (d) persist
updates durably, and (e) fail closed on verification or storage errors. The
verifier accepts `pinned_head` (hash string or mapping with `checkpoint_hash`,
optional `checkpoint_seq` and `database_id`) and defaults to
`require_pinned_head=True`. A `trusted_anchor` that authorizes a late-starting
stream must also come from this independent trust domain and must carry all
three mandatory fields (`checkpoint_hash`, `checkpoint_seq`, `database_id`).
The monitor implementation itself is **not yet present**.

### TB-4: Verifier policy boundary

`require_pinned_head`, `require_tsa`, `max_age_seconds`, `trusted_roots_pem`,
`keys` and `database_id` are arguments to the verification functions. A caller
with code execution can pass weaker values. The result exposes the applied
`policy` so an auditor can detect a weaker profile, but the library cannot
enforce a policy against its own caller. A deployment that requires a strict
policy must expose only a fixed-configuration wrapper or monitor process and not
pass the raw verification function to untrusted callers.

### TB-5: TSA and trust roots

A timestamp token proves existence of the imprinted digest at `genTime` when
verified against a configured trust root. Default trust is the pinned FreeTSA
root; other TSAs require explicit `trusted_roots_pem`. A certificate embedded in
the token is not trusted by itself. TSA evidence does not prove that audit
events were not already omitted, that content is truthful, or that this was the
latest state.

### TB-6: Key retention domain

Verification keys (`k_hmac`) and archived keys are secrets. Possession of an
archived key allows forging checkpoints for that `key_id`; verification is a
symmetric-MAC trust model, not a public-key signature model. The key archive
must be protected for the required retention period.

---

## 6. Security Guarantees

Status vocabulary:

- **Tested** - implemented and covered by executable assertions in the cited suites.
- **Partially tested** - implemented, but evidence is incomplete, conditional, or
  covers only part of the claim.
- **Not guaranteed** - explicitly excluded or unproven.

| ID | Property | Guarantee / boundary | Status |
| --- | --- | --- | --- |
| G-01 | Carrier event integrity | A modified carrier row fails its row MAC and is treated as an erasure; payload MAC mismatch prevents accepting unauthenticated content. Recovery succeeds only within RS/RAID-6 redundancy limits. | Not end-to-end tested in external carrier path; active-analyst suite exercises embedding + tampering without recovery assertions (see Section 12 / E-06) |
| G-02 | Decoy-resilient recovery | Deleting or dropping visible `audit_log` does not filter carrier recovery; recovery decodes carrier slots and HMAC-verifies payloads. In V9 external recovery, every row marked modified reserves its channel bit position before row lookup, so a deleted or MAC-failing modified row becomes an erasure at the original offset instead of shifting later bits. | Tested (`test_v9_interceptor.py`, including `test_recovery_keeps_bit_positions_when_modified_row_is_deleted` and `test_recovery_keeps_bit_positions_when_modified_row_mac_fails`) |
| G-03 | Capacity safety | When queue/slot capacity is exhausted, `log_event(s)` raises `QueueOverflowError` instead of overwriting an existing event slot. | Tested (`test_v9_interceptor.py::test_v9_slot_capacity_rejects_instead_of_overwriting`) |
| G-04 | Checkpoint field authenticity | V7 fields (`seq`, `root`, `entry_chain`, `anchor_chain`, `timestamp`, `key_version`) are covered by HMAC-SHA256 `mac`; witness block is covered by keyed, domain-separated `witness_mac`; `metadata_mac` covers all security-relevant checkpoint metadata (content fields, `database_id`, `carrier_schema_version`, `key_id`, `checkpoint_seq`, `prev_checkpoint_hash`, `content_digest`, `witness_mac`) using its own domain-separated subkey. Public `content_digest` and `checkpoint_hash` bind the TSA imprint and sequence linkage; `metadata_mac` prevents a keyless attacker from rewriting metadata even if public hashes are recomputed. The v3 field set is closed; unknown fields, missing required fields, wrong types and a `key_id` that does not match the verification key are rejected. Canonical JSON is strict RFC 8259 (`allow_nan=False`); file/stream inputs reject duplicate keys and NaN/Infinity. | Tested for MAC/witness/metadata tampering, closed schema, `key_id` mismatch, strict JSON and domain separation; legacy v2 has no `metadata_mac` and keeps the old raw-key `witness_mac` derivation only behind opt-in (see G-05 and R-02) |
| G-05 | Metadata and envelope binding | In v3, `content_digest` covers all content fields including `checkpoint_seq` and `prev_checkpoint_hash`; `metadata_mac` (keyed, domain-separated) covers all security-relevant checkpoint metadata (identity, schema, key id, chain position, content digest and witness MAC); all of these fields are mandatory and typed (missing field is not equivalent to JSON null). Export-envelope metadata (`database_id`, `key_id`, `carrier_schema_version`, `checkpoint_seq`, `prev_checkpoint_hash`, `checkpoint_hash`, `content_digest`, `event_seq`, `exported_at`, `transaction_id`, `tsa_token`, `tsa_ok`, embedded checkpoint) is covered by keyed, domain-separated `record_mac`; schema 2 is closed and typed, so unknown fields are rejected and missing required fields are not treated as null. A valid `mode="tsa"` token imprints v3 `content_digest` (thus content metadata and chain position) but not witness block internals (keyed) or export-envelope fields (keyed `record_mac`). Verifiers also cross-check envelope copies against the embedded checkpoint and can enforce expected `database_id` and a pin. Legacy v2 checkpoints are rejected unless the caller explicitly opts in with `allow_legacy_v2=True`; with that opt-in metadata remains unauthenticated (R-02), and the legacy raw-key `witness_mac` derivation blocks a keyless v3-to-v2 downgrade. | Tested (`test_r02_keyed_metadata_authentication_rejects_tampering`, `test_r02_metadata_mac_detects_unkeyed_metadata_rewrite`, `test_v3_schema_is_closed_and_types_are_unambiguous`, `test_macs_use_domain_separated_subkeys`, `test_strict_json_loader_rejects_ambiguous_input`); legacy v2 opt-in caveat remains |
| G-06 | Local rollback (`.evolve` counter) | At startup, if DB evolve counter is lower than `.evolve` counter, `ROLLBACK_DETECTED` is raised. If `.evolve` is missing while DB counter > 0, `STATE_FILE_MISSING` is raised unless `force_reinit=True`. If counters are equal but roots differ, startup fails closed with `STATE_ROOT_MISMATCH` and leaves `.evolve` untouched. Only an explicit `resync_external_state=True` (or `force_reinit=True`) writes the current counter/root via `ExternalStateCounter.write()` and reports success after reading the persisted value back exactly; I/O errors and read-back mismatches propagate (`EXTERNAL_STATE_WRITE_VERIFY_FAILED` / `STATE_ROOT_RESYNC_FAILED`). Restoring DB and `.evolve` from the same snapshot is still **not** detected locally. | Tested (`test_r03_divergent_evolve_root_fails_closed_and_explicit_resync_verifies`, `test_r03_resync_errors_are_not_swallowed_and_success_requires_readback`); shared-snapshot limitation documented |

| G-07 | External rollback detection | `verify_external_anchor()` reports `rollback_detected=True` when the anchored event sequence is ahead of the local event sequence, and `state_mismatch` on divergence at the same sequence. Shared rollback of local DB + sidecar + sink yields `pinned_head_match=False` when an independent pin names the later head; `anchor_rollback_detected=True` is set when that pin mapping also carries a later `checkpoint_seq` (a hash-only pin still rejects via `pinned_head_match=False`). Without a pin, default `require_pinned_head=True` yields `healthy=False`. | Tested (`test_external_anchor_rollback.py`) |
| G-08 | Stream chain continuity and prefix completeness | External records must form a contiguous chain **among the records present**: matching predecessor hashes, expected sequence increments and one `database_id`; gaps, duplicates/conflicts and torn JSONL records are rejected fail-closed and never truncated or skipped. Without `trusted_anchor` the stream MUST start at genesis (`checkpoint_seq == 1`, `prev_checkpoint_hash is None`), so deleting earlier records (prefix deletion) is rejected even if the remaining head matches a pin. If a sink legitimately starts later, the caller must supply an independently stored `trusted_anchor` matching the first present record; all three fields (`checkpoint_hash`, `checkpoint_seq`, non-empty `database_id`) are mandatory, and hash-string/partial/ill-typed anchors are rejected. This proves completeness only from that anchor onward. Tail truncation remains detectable only with a later independent pin/freshness check. Chain verification likewise requires genesis unless `expected_prev_hash` anchors a partial chain; a malformed supplied predecessor or empty `expected_prev_hash` fails closed. | Tested (`test_g08_stream_completeness_requires_genesis_or_trusted_anchor`, `test_inv004_verifier_rejects_gap_duplicate_and_reordered_stream`, `test_v2_chain_linkage_and_gap_detection`); tail completeness still requires independent pin (R-01/R-17) |
| G-09 | Atomic outbox and retry | The external export record is persisted in the same atomic sidecar commit as the checkpoint (`pending_exports`). Failed delivery remains pending and is retried in order; sink append is idempotent per `transaction_id` with identical content. This protects against process crashes, not an attacker with full local control. | Tested |
| G-10 | Reset safety | `reset_chain` refuses while a pending checkpoint intent or pending external exports exist, backs up the old sidecar, and never deletes old checkpoint files. An explicit administrative reset can still abandon the old chain; it must be treated as an operational event. | Tested |
| G-11 | TSA timestamp claims | `tsa_backed` and `healthy_with_external_timestamp` require `witness.mode=="tsa"`, a valid RFC 3161 token, matching digest imprint, signature, chain to a configured trust root, certificate validity/genTime and time-stamping EKU. `evolve_fallback` is weaker and does not set `tsa_backed`. Default `require_tsa=False`; a strict verifier MUST set `require_tsa=True`. | Tested for policy distinction and unit TSA verification; no CRL/OCSP revocation |
| G-12 | Key rotation verification | V3 checkpoints carry a `key_id` fingerprint; verifiers select the matching archived `k_hmac` and additionally require the declared `key_id` to equal the fingerprint of the key actually used. Legacy v2 checkpoints without `key_id` are tried against supplied keys only when the caller opts in via `allow_legacy_v2=True`; external verification remains v3/schema 2 only. A missing archived key fails closed. Key rotation of the master key does **not** migrate or re-encode existing carrier events; old events require the old master key/subsystem or explicit re-import. | Tested for v3 checkpoint streams (`test_checkpoint_chain_remains_verifiable_after_key_rotation`); event-log migration and key registry are not implemented |
| G-13 | Offline verification | `verify_external_anchor_offline()` verifies an exported stream using only the stream, archived keys, optional TSA roots, expected `database_id`, pin and optional `trusted_anchor` (mandatory hash/seq/database_id when supplied); it needs no running interceptor or local DB. Local-only fields (`current_match`, local rollback flags) remain `None`/`False`; stream/pin/freshness/TSA/completeness policy are enforced identically. | Tested (including policy parity and non-fabricated local fields) |
| G-14 | Fail-closed verification result | `healthy=True` requires valid stream, matching `database_id` (when enforced), pin policy, TSA policy if required, freshness if configured, completeness from genesis or trusted anchor, and for online verification `current_match` with no rollback/state mismatch. The applied `policy` is always returned. | Tested for pin/TSA/freshness/torn-tail/completeness; not every flag combination has a dedicated test |
| G-15 | Confidentiality | Event messages are compressed plaintext hidden by steganography and key-derived placement, not encrypted. No cryptographic confidentiality guarantee is claimed; treat logs as readable if an attacker can recover carrier bits, and do not store secrets in audit events. | Not guaranteed |
| G-16 | Completeness of audit logging | Only events the application explicitly submits through `log_event`/`log_events`/`log_structured_event` are logged. Skipped calls, suppressed failures, ignored `QueueOverflowError`, or a compromised app can omit events without GhostAudit detecting the omission. | Not guaranteed |
| G-17 | Availability and durability | No backup/replication guarantee. SQLite uses WAL with `synchronous=NORMAL`; process crash recovery is handled for checkpoint commits, but OS/power loss depends on filesystem/storage and directory fsync is best-effort (notably on Windows). Network filesystems are unsupported for locking/atomicity. | Not guaranteed |
| G-18 | App-write interception | `intercept()` does not write to the DB; the application must persist the returned fields **verbatim** in one UPDATE. Common Python ORMs (SQLAlchemy, Django ORM), validators and DB drivers may silently round/coerce floats, convert `Decimal`/`NUMERIC`, rewrite datetime precision/timezones, normalize URLs/text/synonyms or overwrite carrier columns on save. GhostAudit cannot prevent this and does not guarantee ORM resistance; changed carrier bits can fail row MAC and become erasures, and events become unrecoverable beyond redundancy limits. `verify_write()` is advisory, only checks caller-supplied fields, and only detects changes for rows tracked by that process. | Partially tested; no real-ORM tests; not guaranteed |
| G-19 | Unobtrusiveness / anti-detection | The scheduler and steganographic channels aim to reduce obvious write correlation, but no formal detectability or timing-resistance guarantee exists; timing assertion is commented out in the active-analyst suite. | Not guaranteed |
| G-20 | Long-term evidentiary reproducibility | Reproducible verification requires retaining archived `k_hmac` keys, trust roots, policy, schema/profile metadata and independent pins. The versioned verification manifest described in Section 11 is planned, **not yet emitted**. | Open / not implemented |

---

## 7. Failure Semantics

The system is designed to fail closed in the following cases. "Fail closed" means
no success/healthy result and no silent repair, truncation, overwrite or
sequence reuse unless explicitly marked otherwise.

| Condition | Behaviour |
| --- | --- |
| Missing master key (`secret_key`, `key_provider`, `shares` and `GHOST_AUDIT_KEY` all absent/invalid) | V6/V7/V9 initialization raises `ValueError`; no public development fallback key exists |
| V9 external carrier table missing, `id_field` not a single-column `INTEGER PRIMARY KEY`, or non-integer / `<0` / `>4294967295` row ID present | V9 initialization raises `ValueError` fail-closed before creating or altering internal GhostAudit tables; `TEXT`/`INT`/`BIGINT`/composite primary keys are unsupported; manifest schema remains `id INTEGER PRIMARY KEY` |
| Row ID outside `0..4294967295` or non-integer passed to V9 row MAC / carrier selection | `ValueError` fail-closed (`CarrierConfig.validate_row_id` / `validate_supported_row_id`) |
| Carrier row MAC mismatch | Treated as erasure at its original bit position for RS/RAID-6; if unrecoverable, event is not returned as valid; `verify_write` returns `False` with warning (advisory) |
| Missing modified carrier row (V9 external recovery) | Its bit position is reserved as an erasure before the row lookup; later bits in the same channel never shift, so RS/RAID-6 can reconstruct within redundancy limits |
| ORM, validator or DB driver alters `intercept()` values before/while persisting | GhostAudit cannot prevent it; altered carrier bits can fail row MAC and become erasures, and events become unrecoverable if redundancy limits are exceeded; `verify_write()` is advisory and only sees caller-supplied fields for tracked rows |
| Event payload MAC mismatch | Payload not accepted as authenticated; recovery cannot claim the event |
| Checkpoint V7 MAC / witness MAC failure | Checkpoint verification returns `valid=False`; cannot be adopted, stream verification fails |
| Unknown checkpoint schema version, unknown top-level fields, wrong field types, missing required fields or wrong `key_id` | Hard error / `valid=False`; no best-effort parsing; missing field is not treated as null |
| Ambiguous checkpoint JSON (duplicate keys, NaN/Infinity) | Strict loader raises `ValueError`; verification aborts fail-closed instead of parsing ambiguously |
| Malformed or invalid `previous_checkpoint` or empty/non-string `expected_prev_hash` | Fails closed (`valid=False`, `chain_link_ok=False`); a supplied predecessor must itself verify (content/MAC/witness), and an unloadable or ambiguous predecessor never degrades to "unanchored but valid" |
| Malformed chain input (missing/ill-typed `checkpoint_seq`, non-object entry, ambiguous JSON file) | `verify_checkpoint_chain` returns `valid=False` with an error instead of raising or silently sorting/skipping |
| Checkpoint file exists with different content | `ChainStateConflict`; never overwritten; identical content is a no-op |
| Corrupt sidecar or pending intent | `ChainStateCorrupt` / `ChainStateConflict`; never auto-reset or silently discarded |
| Pending intent exists during reset | `ChainStateConflict`; reset refused |
| Pending external exports exist during reset | `ChainStateConflict`; reset refused (INV-003) |
| Export delivery fails after local commit | Local checkpoint committed, outbox job stays pending, `ExternalAnchorError` raised; retry via reconcile `transaction_id` idempotently |
| Torn/malformed external JSONL line (including duplicate keys or NaN/Infinity) | `ExternalAnchorCorrupt`; verification invalid; append also fails and leaves existing bytes untouched |
| Gap, duplicate with conflicting content, wrong `database_id`, non-monotonic seq in sink append | `ExternalAnchorAppendRejected`; existing bytes unchanged |
| Empty external anchor | `valid=False`, `healthy=False`, error "external anchor is empty" |
| Missing pin under default policy | `pinned_head_match=None`, `healthy=False`; error explains required pin |
| Pin head mismatch / lower seq | `pinned_head_match=False`, `healthy=False`; `anchor_rollback_detected=True` when pinned sequence is ahead of sink head |
| Local state behind anchored event seq | `rollback_detected=True`, `current_match=False`, `healthy=False` |
| Local state diverges at same event seq | `state_mismatch=True`, `healthy=False` |
| Missing archived key for checkpoint `key_id` | Verification fails closed with "no archived verification key"; no skip |
| TSA required but missing/invalid/`evolve_fallback`/`none` | `valid=False` for stream requirement; `healthy=False`; `tsa_backed=False` |
| Stale anchor under `max_age_seconds` | `freshness_ok=False`, `healthy=False` |
| Local DB counter < `.evolve` counter | Startup raises `RuntimeError` (`ROLLBACK_DETECTED`) unless `force_reinit=True` |
| `.evolve` missing with DB counter > 0 | Startup raises `RuntimeError` (`STATE_FILE_MISSING`) unless `force_reinit=True` |
| Equal counter, divergent Merkle root | Startup raises `RuntimeError` (`STATE_ROOT_MISMATCH`) and leaves `.evolve` untouched; explicit `resync_external_state=True` writes via `ExternalStateCounter.write()` and reports success only after exact read-back verification; write errors propagate |
| External stream with deleted earlier records (prefix deletion) | Rejected (`does not start at genesis`) unless an explicit `trusted_anchor` matches the first present record; tail truncation still needs an independent later pin (G-08, R-17) |
| Metadata or envelope changed with public hashes recomputed | Keyed `metadata_mac` (checkpoint) or `record_mac` (export envelope) verification fails closed; a missing/forged MAC is rejected; unknown record fields, missing fields and wrong types fail closed; legacy v2 is rejected unless explicit opt-in |
| Exported stream starts at `checkpoint_seq > 1` | Rejected by default with a genesis error; accepted only when `trusted_anchor` carries all three of `checkpoint_hash`, `checkpoint_seq`, `database_id` and matches the first present record (`policy.trusted_anchor` records them) |
| Malformed or partial `trusted_anchor` (string, missing/ill-typed field) | Error result with `valid=False`, `stream_valid=False`, `healthy=False`; error names the invalid `trusted_anchor` requirement |
| Queue/slot capacity exhausted | `QueueOverflowError`; no slot overwrite; synthetic overflow warning is logged via visible log path (if that path itself is compromised, completeness remains unguaranteed) |
| Commit crash before publish | Pending intent discarded; sequence may be reused; nothing committed |
| Commit crash after file before sidecar | Recovery adopts only after full validation (JSON, seq, predecessor/hash, content digest, MAC, witness MAC, witness/TSA) |
| Commit crash after sidecar before intent removal | Duplicate pending removed only with matching transaction id/head; otherwise conflict |
| `force_reinit=True` / `allow_destructive_reinit` | Administrative escape hatch; disables/bypasses safety checks by design; MUST NOT be reachable by untrusted callers |

---

## 8. Security Invariants

These invariants are intended to be directly testable and MUST remain true
across changes to the implementation.

| ID | Invariant | Primary evidence |
| --- | --- | --- |
| INV-001 | A checkpoint MUST NOT be accepted if its MAC or witness MAC cannot be verified with an explicitly identified key; a missing key for a declared `key_id` MUST fail closed. | `test_checkpoint_chain.py::test_v2_chain_linkage_and_gap_detection`, `test_checkpoint_commit.py::test_tampered_pending_candidate_fails_full_validation_not_only_public_hash`, `test_external_anchor_rollback.py::test_checkpoint_chain_remains_verifiable_after_key_rotation` |
| INV-002 | An external anchor MUST NOT be reported healthy without satisfying the configured independent pin policy; `require_pinned_head` defaults to `True`, and a missing pin MUST yield `healthy=False`. | `test_external_anchor_rollback.py::test_shared_local_and_external_rollback_detected_by_pinned_head`, `test_external_anchor_rollback.py::test_external_export_contains_verification_metadata` |
| INV-003 | Pending checkpoint intents and pending external exports MUST NOT be silently discarded, reset, or overwritten. | `test_external_anchor_rollback.py::test_reset_chain_refuses_while_external_exports_are_pending`, `test_checkpoint_commit.py::test_reset_chain_backs_up_refuses_pending_and_restarts_seq`, `test_checkpoint_commit.py::test_export_reset_chain_is_admin_backup_and_refuses_pending` |
| INV-004 | Malformed, torn, gap, conflicting-duplicate or non-monotonic external records MUST be rejected fail-closed and MUST NEVER be silently repaired, truncated, or skipped. | `test_external_anchor_rollback.py::test_torn_tail_fails_closed_without_truncating`, `test_external_anchor_rollback.py::test_append_only_sink_preserves_bytes_and_rejects_gaps_or_duplicates`, `test_external_anchor_rollback.py::test_inv004_verifier_rejects_gap_duplicate_and_reordered_stream` |
| INV-005 | Every verification result MUST expose the policy actually applied, and `healthy_with_external_timestamp`/`tsa_backed` MUST be true only for a valid `mode="tsa"` witness, never for `evolve_fallback` or `none`. | `test_external_anchor_rollback.py::test_tsa_policy_is_explicit_in_result`, `test_external_anchor_rollback.py::test_external_export_contains_verification_metadata`, `test_external_anchor_rollback.py::test_inv005_policy_exposes_max_age_and_freshness_controls`; positive TSA path is network-dependent (`test_checkpoint_chain.py::test_v2_tsa_witness_end_to_end`), and the `evolve_fallback` branch in the external verifier is covered by code inspection |
| INV-006 | Verification MUST be read-only: it must not recover, mutate, delete intents, or advance chain state. | `test_checkpoint_commit.py::test_verify_does_not_recover_or_mutate_state` |
| INV-007 | An existing checkpoint path MUST NOT be overwritten: identical content is a no-op, different content is a `ChainStateConflict`. | `test_checkpoint_commit.py::test_identical_existing_checkpoint_path_is_noop_not_rewrite`, `test_checkpoint_commit.py::test_existing_checkpoint_path_with_different_content_is_conflict` |
| INV-008 | Checkpoint chains MUST reject gaps, reordering, duplicate sequence numbers and wrong predecessor links; external streams MUST reject gaps and database-id changes. | `test_checkpoint_chain.py::test_v2_chain_linkage_and_gap_detection`, `test_external_anchor_rollback.py::test_external_anchor_rejects_other_database_identity`, `test_external_anchor_rollback.py::test_append_only_sink_preserves_bytes_and_rejects_gaps_or_duplicates` |
| INV-009 | External export records MUST bind one database identity and cross-check record metadata against the embedded checkpoint; a different database's anchor MUST NOT verify as this database's anchor. | `test_external_anchor_rollback.py::test_external_export_contains_verification_metadata`, `test_external_anchor_rollback.py::test_external_anchor_rejects_other_database_identity`, `test_external_anchor_rollback.py::test_inv009_outer_record_metadata_must_match_embedded_checkpoint` |
| INV-010 | A shared rollback of local state and external sink MUST NOT be reported healthy when an independent pin names a later head; it MUST be reported as an anchor rollback/pin mismatch. | `test_external_anchor_rollback.py::test_shared_local_and_external_rollback_detected_by_pinned_head` |
| INV-011 | A TSA-backed claim MUST require a valid RFC 3161 token whose digest imprint, signature and chain to a configured trust root verify as RFC 3161 SHA-256; `evolve_fallback` does not prove checkpoint content. | `test_external_anchor_rollback.py::test_tsa_policy_is_explicit_in_result`, `test_checkpoint_chain.py::test_v2_tsa_witness_end_to_end`, `test_checkpoint_commit.py::test_tsa_witness_commit_and_adopt_requires_valid_tsa` |
| INV-012 | Outbox delivery MUST be ordered and idempotent per `transaction_id`; retry after a crash between sink append and local acknowledgement MUST NOT duplicate records or lose pending jobs. | `test_external_anchor_rollback.py::test_outbox_reconciliation_and_idempotent_retry_after_restart`, `test_external_anchor_rollback.py::test_outbox_reconciles_multiple_jobs_in_order_and_is_idempotent` |
| INV-013 | A master-key rotation MUST leave pre-rotation exported checkpoints verifiable when archived keys are supplied, and MUST fail closed when a required archived key is missing. | `test_external_anchor_rollback.py::test_checkpoint_chain_remains_verifiable_after_key_rotation` |
| INV-014 | Offline verification MUST work without a running interceptor or local DB and MUST apply the same stream, database-id, pin, TSA, completeness and freshness checks as the online path; local-only fields MUST NOT be fabricated. | `test_external_anchor_rollback.py::test_offline_verification_without_running_installation`, `test_external_anchor_rollback.py::test_inv014_offline_verification_policy_parity_and_local_fields` |
| INV-015 | Security-relevant checkpoint metadata and export-envelope fields MUST be keyed-authenticated (`metadata_mac` / `record_mac`) with domain-separated purpose subkeys; a missing or forged MAC MUST fail closed even if public hashes were recomputed. Schemas MUST be closed and typed, ambiguous JSON MUST be rejected, missing fields MUST NOT be treated as null, and `key_id` MUST match the verification key. Legacy v2 checkpoints MUST be rejected unless explicitly opted in, MUST be reported as metadata-unauthenticated with a distinct verification profile, and MUST not accept a downgraded v3 `witness_mac`. | `test_checkpoint_chain.py::test_r02_metadata_mac_detects_unkeyed_metadata_rewrite`, `test_checkpoint_chain.py::test_v3_schema_is_closed_and_types_are_unambiguous`, `test_checkpoint_chain.py::test_macs_use_domain_separated_subkeys`, `test_checkpoint_chain.py::test_strict_json_loader_rejects_ambiguous_input`, `test_checkpoint_chain.py::test_legacy_v2_checkpoint_requires_explicit_opt_in`, `test_external_anchor_rollback.py::test_r02_keyed_metadata_authentication_rejects_tampering`, `test_external_anchor_rollback.py::test_external_sink_rejects_ambiguous_json` |
| INV-016 | External stream completeness MUST be checked from genesis (`checkpoint_seq == 1`, `prev_checkpoint_hash is None`) unless a matching independent `trusted_anchor` with all three mandatory fields (`checkpoint_hash`, `checkpoint_seq`, `database_id`) is supplied; prefix deletion MUST NOT verify healthy merely because the remaining head matches a pin. Checkpoint chains MUST likewise require genesis unless `expected_prev_hash` anchors the partial chain; malformed anchors, malformed chain inputs and invalid supplied predecessors MUST fail closed. | `test_external_anchor_rollback.py::test_g08_stream_completeness_requires_genesis_or_trusted_anchor`, `test_checkpoint_chain.py::test_v2_chain_linkage_and_gap_detection`, `test_checkpoint_chain.py::test_negative_matrix_previous_and_chain_boundaries` |
| INV-017 | An equal `.evolve` counter with a divergent root MUST fail closed; resynchronisation MUST be an explicit operation, MUST persist the value through `ExternalStateCounter.write()`, MUST verify by read-back, and MUST propagate write/verification errors without printing success. | `test_v9_interceptor.py::test_r03_divergent_evolve_root_fails_closed_and_explicit_resync_verifies`, `test_v9_interceptor.py::test_r03_resync_errors_are_not_swallowed_and_success_requires_readback` |
| INV-018 | Initialization of V6, V7 and V9 MUST fail closed when no valid master key is available from `secret_key`, `key_provider`, `shares` or `GHOST_AUDIT_KEY`; no public/development fallback key MUST exist. | `test_v9_interceptor.py::test_missing_key_fails_closed_for_v6_v7_v9`, `test_v9_interceptor.py::test_empty_key_sources_fail_closed` |
| INV-019 | V9 external carriers MUST use a single-column `INTEGER PRIMARY KEY` with row IDs in `0..4294967295`; non-integer values, negative IDs, IDs above `4294967295`, and `TEXT`/`INT`/`BIGINT`/composite primary keys MUST be rejected fail-closed during initialization, and discovery MUST NOT suggest unsupported primary-key types. | `test_v9_interceptor.py::test_supported_row_id_boundaries`, `test_v9_interceptor.py::test_v9_rejects_unsupported_carrier_ids`, `test_v9_interceptor.py::test_v9_accepts_unsigned_32bit_boundary_ids`, `test_discovery.py::test_discover_text_pk_not_supported` |

---

## 9. Non-Goals

GhostAudit explicitly does **not** claim:

1. **Tamper-proofness.** It provides detection and bounded recovery under stated
   assumptions, never immunity from a local attacker with full control.
2. **Confidentiality by encryption.** Events are steganographically hidden and
   compressed, not encrypted.
3. **Completeness of logging** when the application or an attacker with code
   execution can skip logging calls or suppress errors.
4. **Protection against a caller that chooses a weaker policy** or ignores
   verification results in the same process.
5. **WORM storage** from `AppendOnlyFileSink`; it is a reference adapter.
6. **Protection against a pin/monitor attacker** or a compromise of the
   independent monitor's storage.
7. **Automatic key lifecycle management**: no registry, no collision-resolution
   protocol, no distinction enforced by code between routine rotation and key
   compromise, no HSM/K-of-N enforcement in the checkpoint verifier. (V10
   Shamir shares reduce single-location key exposure at rest; once reconstructed,
   the master key exists in process memory and AP-4 applies.)
8. **Online migration/re-encryption of existing carrier events on master-key
   rotation.** Changing the master key changes all HKDF-derived subkeys and
   carrier layout; old event recovery requires the old key or an explicit
   migration. `key_id` only enables checkpoint verification with archived keys.
9. **Repair of a torn external sink.** A torn tail is an operator-visible,
   fail-closed condition; the code never truncates it automatically.
10. **Availability, backup, disaster recovery, or protection from data
    destruction.**
11. **Formal verification.** Passing tests demonstrate tested properties, not
    absence of other defects.
12. **Legal admissibility or qualified timestamp status.**

---

## 10. Residual Risks and Open Items

| ID | Risk / gap | Impact | Status / required action |
| --- | --- | --- | --- |
| R-01 | Independent monitor / pin persistence and update protocol not implemented | Rollback of local DB + sidecar + external sink cannot be reliably detected in deployment despite verifier support | **OPEN**; implement monitor with verify-before-advance, monotonic pin, fork/regression alerts, durable store, fail-closed behaviour, separate trust domain |
| R-02 | Metadata authentication gap from v2/schema 1 (unkeyed metadata and envelope fields) | Fixed in v3/schema 2: `metadata_mac` with `checkpoint-metadata-v3` subkey authenticates all security-relevant checkpoint metadata and `record_mac` with `external-record-v2` subkey authenticates the complete closed export record; `witness_mac` uses `witness-v1`; raw-key/other-purpose MACs fail. Closed schemas, strict JSON parsing, field typing, `key_id` matching and tests (`test_r02_keyed_metadata_authentication_rejects_tampering`, `test_r02_metadata_mac_detects_unkeyed_metadata_rewrite`, `test_v3_schema_is_closed_and_types_are_unambiguous`, `test_macs_use_domain_separated_subkeys`) prove keyless rewrites fail closed even with recomputed public hashes | **ADDRESSED for v3/schema 2**. Residual: legacy v2 checkpoints accepted only behind `allow_legacy_v2=True` remain unauthenticated in metadata and use the old raw-key `witness_mac` only; v3-to-v2 downgrade is rejected by the distinct witness MAC derivation. Archived keys can still forge (see R-06) |
| R-03 | Equal `.evolve` counter with divergent Merkle root | Fixed: default startup raises `STATE_ROOT_MISMATCH` and leaves `.evolve` untouched; explicit `resync_external_state=True` (or `force_reinit=True`) performs a real atomic write via `ExternalStateCounter.write()`, verifies persisted read-back and only then prints success; I/O errors and read-back mismatches propagate. Tests: `test_r03_divergent_evolve_root_fails_closed_and_explicit_resync_verifies`, `test_r03_resync_errors_are_not_swallowed_and_success_requires_readback` | **ADDRESSED** for the local mismatch path; shared rollback of DB + `.evolve` snapshot remains undetected locally (R-04) |
| R-04 | Shared rollback of local domain + sink without pin; or pin stored in local domain | Undetected rollback to an older internally consistent state | Deployment responsibility; default verifier refuses healthy without pin |
| R-05 | Policy bypass by co-located caller (AP-3) | Caller can pass weaker `require_pinned_head`/`require_tsa`/`max_age_seconds` or ignore results | Architectural boundary; expose only fixed-policy wrapper/monitor; `policy` field allows auditor detection |
| R-06 | Key lifecycle: archived keys must be retained; no registry/collision check/compromise flag; archived key can forge history; old carrier events not migrated | Loss of archived key breaks verification; compromised archived key forges historical checkpoints; master-key rotation breaks old event decode without old key | Operational requirement; key registry planned. Note `_normalize_keys` maps by `key_id` and would overwrite a collision; fingerprint is 128-bit truncated SHA-256, collision probability negligible for honest random keys but not explicitly detected |
| R-07 | Outbox lives in local sidecar; local full-control attacker can delete it; reconciliation holds chain lock during sink append | Queue can lose jobs under full local compromise; slow remote sink blocks checkpoint commits | Known limitation; async worker is future work |
| R-08 | `AppendOnlyFileSink` is not WORM; torn tail requires operator repair; lock semantics local FS only; non-cooperating writers out of scope | Local privileged attacker or FS failure can truncate/forge; torn tail causes fail-closed outage | Deploy real WORM/remote sink for high assurance; manual recovery procedure |
| R-09 | Freshness without TSA uses `exported_at` | In schema 2 `exported_at` is covered by keyed `record_mac`, so a keyless sink writer cannot alter it without failing verification. Still semantic (not TSA-anchored time) when `mode="none"`/`evolve_fallback`; a holder of `k_hmac` can forge it, and legacy v2 records lack record authentication. TSA `genTime` remains preferred for freshness-sensitive deployments | Enforce `require_tsa=True` where trusted wall-clock time is required; record_mac addresses tampering by a keyless sink writer |
| R-10 | Test evidence gaps: active-analyst recovery assertions are commented out; `test_rollback_v82.py` is a script with no pytest-collected test; no tests for monitor, real remote sink or key registry; network TSA tests can flake | Overstating test results could hide regressions | Keep CI deterministic/crypto tests separate from network TSA tests; add tests as gaps close; see Section 12 |
| R-11 | TSA trust: default only FreeTSA root pinned; no CRL/OCSP revocation; TSA/root compromise | Compromised TSA can backdate/forge valid timestamps; revoked certs not detected | Configure explicit roots; monitor root changes; treat TSA as trust anchor |
| R-12 | Confidentiality and detectability: plaintext compressed events hidden via steganography; scheduler anti-correlation unproven; `verify_write` advisory | Event content may leak if carriers are decoded; stego may be statistically detectable | Do not log secrets; treat confidentiality as out of scope until encryption is designed |
| R-13 | Durability: SQLite WAL `synchronous=NORMAL`; directory fsync best-effort (Windows); power loss may lose latest writes or rename entries | Last events or checkpoint rename may not survive OS/power crash | Accept deployment-specific durability or add stronger sync/backup |
| R-14 | `force_reinit=True` / `allow_destructive_reinit` and explicit `reset_chain=True` bypass/abandon protections | Administrator or caller with access can disable safety checks or start new chain | Restrict administrative APIs; audit resets externally (monitor sees regressions) |
| R-15 | No versioned verification manifest emitted | Future verifier may lack keys, roots, policy, schema or algorithm identifier context | Planned; see Section 11 |
| R-16 | Development fallback master key exists if no key is configured | Public key allows complete forgery | **ADDRESSED**: the public development fallback was removed from V6, V7 and V9; missing `secret_key`/`key_provider`/`shares`/`GHOST_AUDIT_KEY` raises `ValueError` during initialization (`test_v9_interceptor.py::test_missing_key_fails_closed_for_v6_v7_v9`). Residual: callers remain responsible for choosing and protecting a non-public, sufficiently strong master key; key entropy is not enforced by the API |
| R-17 | Stream completeness / prefix deletion | Fixed within the stated boundary: verifiers require the stream to start at genesis (`checkpoint_seq == 1`, `prev_checkpoint_hash is None`); a stream legitimately starting later is accepted only with an explicit, independently stored `trusted_anchor` carrying mandatory `checkpoint_hash`, `checkpoint_seq` and `database_id` and matching the first present record (recorded in `policy.trusted_anchor`). Prefix deletion is therefore rejected even when the remaining head matches a pin. `verify_checkpoint_chain` requires genesis unless `expected_prev_hash` anchors a partial chain; malformed anchors fail closed | **ADDRESSED** for prefix deletion given genesis or a trusted anchor. Residual: tail truncation/completeness after the last verified record still requires an independent advancing pin/monitor (R-01); a caller-chosen trusted_anchor must itself come from an independent trusted source and binds all three identity fields |
| R-18 | ORM / application normalization of carrier fields | GhostAudit does not guarantee ORM resistance: `intercept()` returns a dict and cannot enforce persistence. SQLAlchemy, Django ORM, validators or DB drivers may silently round/coerce floats, convert `Decimal`/`NUMERIC`, rewrite datetime precision/timezones, normalize URLs/text/synonyms, or overwrite carrier columns on full-row saves. Altered bits can fail row MAC and become erasures; events become unrecoverable beyond RS/RAID-6 limits. | **OPEN / deployment responsibility**: persist returned values verbatim (raw SQL/driver path without coercion), exclude carrier columns from ORM conversion/validation/auto-update, and verify actual persisted values via read-back/roundtrip; test with the actual ORM stack. No code-level prevention and no real-ORM test coverage exist |
| R-19 | Carrier row-ID contract bounds | V9 row MACs serialize row IDs as unsigned 32-bit integers and `sys_cache_manifest.id` is `INTEGER PRIMARY KEY`. `TEXT`/`INT`/`BIGINT`/composite primary keys, negative IDs and IDs above `4294967295` are not supported by V9 external carriers. | **ADDRESSED (contract narrowed, not widened)**: `CarrierConfig` documents the contract, `CarrierConfig.validate_row_id`/V9 initialization validate fail-closed (requiring a single-column `INTEGER PRIMARY KEY`), and discovery suggests only `INTEGER PRIMARY KEY` columns with a warning otherwise; manifest schema remains compatible. Deployments with `TEXT`, `INT`/`BIGINT`, composite or out-of-range IDs must migrate or cannot use the V9 external-carrier path |

---

## 11. Verification Profile

### 11.1 Current implemented profile (`GA-CHECKPOINT-V3-EXPORT-V2`)

| Item | Value |
| --- | --- |
| Checkpoint document | `checkpoint_version=3`, `version="3.0"`, canonical JSON: sorted keys, compact separators, UTF-8, `ensure_ascii=False`, `allow_nan=False`. Closed field set; required fields are mandatory and typed, unknown fields rejected, missing field is distinct from JSON null. Strict input parser rejects duplicate object keys and NaN/Infinity. Legacy v2 rejected unless `allow_legacy_v2=True` (metadata unauthenticated, legacy raw-key `witness_mac` derivation only) |
| Content binding | `content_digest = SHA-256(canonical_json(content fields))`; fields include `seq`, `root`, `entry_chain`, `anchor_chain`, `timestamp`, `key_version`, `mac`, `evolve_counter`, `evolve_sha256`, `database_id`, `carrier_schema_version`, `key_id`, `checkpoint_seq`, `prev_checkpoint_hash` for v3 |
| Checkpoint MAC | HMAC-SHA256 over `seq` (uint32 big-endian), `root`, `entry_chain`, `anchor_chain`, `timestamp`, `key_version` with `k_hmac`; hex encoded |
| Metadata MAC | `metadata_mac = HMAC-SHA256(derive_mac_key(k_hmac, "checkpoint-metadata-v3"), canonical_json(metadata fields))`; fields: all content/identity fields (`seq`..`key_id`), `checkpoint_seq`, `prev_checkpoint_hash`, `content_digest`, `witness_mac`. `derive_mac_key` is `HMAC-SHA256(k_hmac, b"ghostaudit-mac-key\x00" + purpose)` |
| Witness MAC | v3: `HMAC-SHA256(derive_mac_key(k_hmac, "witness-v1"), canonical_json(witness))`. Legacy v2 opt-in only: raw-key HMAC over the same canonical JSON (`compute_witness_mac_v2_legacy`); the derivations are intentionally not interchangeable |
| Checkpoint chain hash | `checkpoint_hash = SHA-256(canonical JSON of content fields + prev_checkpoint_hash + witness_mac + metadata_mac + witness.tst_der_sha256)`; public, not keyed. `checkpoint_seq` and `prev_checkpoint_hash` are inside `content_digest` and `metadata_mac` |
| TSA binding scope | The RFC 3161 token imprints `content_digest` only. It does not bind witness block internals (covered by keyed `witness_mac`) or export-envelope fields (covered by keyed `record_mac`). In v3 `content_digest` includes `checkpoint_seq` and `prev_checkpoint_hash` |
| Key identifier | `key_id = hex(SHA-256(b"ghostaudit-checkpoint-key-id\\x00" + k_hmac))[:32]` (128-bit fingerprint; not the key) |
| Key derivation | HKDF-SHA256 (HMAC-SHA256 extract/expand) from `master_key` with info labels `shuffling_v7`, `hmac_v7`, `merkle_anchor_v7`, `magic_v8`; 32-byte subkeys |
| Event payload MAC | HMAC-SHA256 with `k_hmac`, truncated to 16 bytes over stored message bytes; carrier row MACs per channel (`5 × 8` bytes per README/legacy layout) |
| External record | `record_type="ghostaudit.external_checkpoint"`, `schema_version=2`, closed field set: `transaction_id`, `database_id`, `key_id`, `carrier_schema_version`, `checkpoint_schema_version`, `checkpoint_seq`, `prev_checkpoint_hash`, `checkpoint_hash`, `content_digest`, `event_seq`, `exported_at`, `tsa_token`, `tsa_ok`, `checkpoint`, `record_mac`; unknown fields rejected, required fields typed, missing not treated as null; `record_mac = HMAC-SHA256(derive_mac_key(k_hmac, "external-record-v2"), canonical_json(record without record_mac))` covers every present field except itself |
| Chain sidecar | `schema_version=1`; includes `last_seq`, `last_checkpoint_hash`, `last_content_digest`, `last_path`, `last_transaction_id`, optional `pending_exports`; pending intent is transient |
| TSA witness modes | `tsa` (content digest timestamped), `evolve_fallback` (only `.evolve` digest timestamped; weaker), `none` (no external timestamp) |
| TSA profile | RFC 3161, SHA-256 imprint; token signature, chain to configured root, certificate validity at `genTime`, time-stamping EKU; default pinned FreeTSA root; no revocation check |
| Verification policy object | `{"require_pinned_head": bool (default true), "require_tsa": bool (default false), "max_age_seconds": number|null, "require_complete_chain": true, "trusted_anchor": {"checkpoint_hash": str, "checkpoint_seq": int, "database_id": str} | null}` (all three fields mandatory when non-null) |
| Verification identity result | Checkpoint results carry `verification_profile` (`ghostaudit-checkpoint-v3` or `ghostaudit-checkpoint-v2-legacy`) and `legacy_metadata_unauthenticated`; a legacy v2 opt-in result is never presented with the same profile/trust marker as v3. Chain summaries aggregate `legacy_metadata_unauthenticated` so mixed/legacy chains remain visibly marked |
| Completeness | External stream MUST start at genesis (`checkpoint_seq == 1`, `prev_checkpoint_hash is None`) unless a matching `trusted_anchor` (checkpoint_hash + checkpoint_seq + database_id) is supplied; `verify_checkpoint_chain` requires genesis unless `expected_prev_hash` is supplied, and malformed anchors fail closed |
| Freshness timestamp source | TSA `gen_time_iso` when head witness mode is `tsa`; otherwise external record's `exported_at` (covered by keyed `record_mac`, but not TSA-anchored) |
| Required retained artifacts for future verification | External stream, archived `k_hmac` key(s) for every `key_id` in the stream, expected `database_id`, independent pin, TSA trust roots, applied policy profile, schema/algorithm identifiers |

### 11.2 Planned verification manifest (not implemented)

The repository currently embeds parts of the profile in the checkpoint and export
record, but does not emit a standalone versioned manifest. A future manifest
v1 SHOULD be stored with the external stream and include at least:

```json
{
  "manifest_version": 1,
  "profile_id": "GA-CHECKPOINT-V3-EXPORT-V2",
  "created_at": "2026-12-17T00:00:00Z",
  "database_id": "...",
  "checkpoint_format": {"version": 3, "name": "ghostaudit.checkpoint"},
  "export_schema_version": 2,
  "sidecar_schema_version": 1,
  "carrier_schema_versions": [1, 2],
  "algorithms": {
    "canonical_json": "sorted-compact-utf8-strict-rfc8259",
    "digest": "SHA-256",
    "checkpoint_mac": "HMAC-SHA256",
    "metadata_mac": "HMAC-SHA256-domain-separated(checkpoint-metadata-v3)",
    "witness_mac": "HMAC-SHA256-domain-separated(witness-v1)",
    "record_mac": "HMAC-SHA256-domain-separated(external-record-v2)",
    "key_id": "SHA-256-domain-separated-128bit-truncated",
    "event_payload_mac": "HMAC-SHA256-128bit-truncated",
    "key_derivation": "HKDF-SHA256",
    "timestamp": "RFC3161-SHA256"
  },
  "keys": [
    {"key_id": "...", "status": "active|rotated|compromised", "not_before": null, "not_after": null}
  ],
  "tsa": {
    "trusted_root_sha256": ["..."],
    "tsa_urls": ["..."],
    "revocation_policy": "not-checked"
  },
  "policy": {
    "require_pinned_head": true,
    "require_tsa": true,
    "max_age_seconds": 300,
    "pin_store_reference": "external-monitor"
  }
}
```

Until a manifest is implementation-verified, offline verifiers MUST be given the
profile out of band and MUST record the applied `policy` returned by the verifier.

---

## 12. Evidence Matrix

Passing tests demonstrate the properties asserted by those tests; they do not
prove absence of other vulnerabilities.

| Evidence | Tests / suites | Proves | Limits / notes |
| --- | --- | --- | --- |
| E-01 External anchor and rollback | `tests/test_external_anchor_rollback.py` (20 tests) | v3/schema 2 metadata/schema/key id/`record_mac` in export; domain-separated `record_mac` rejection of raw-key MACs; closed record schema, missing/null/unknown/type/`record_mac` rejection; duplicate-key/NaN/Infinity sink rejection (`test_external_sink_rejects_ambiguous_json`); append-only sink bytes; gap/duplicate rejection by sink and verifier; local DB+sidecar rollback detection; progress/staleness and max-age policy exposure; database identity rejection; shared local+sink rollback via independent pin; default no-pin `healthy=False`; outbox atomic commit + idempotent retry; TSA policy fields; torn-tail fail-closed; offline verification with policy parity; key rotation with archived keys and fail-closed missing key; reset refusal with pending exports; multi-job ordered reconciliation; outer metadata cross-check; R-02 keyed metadata tamper rejection; G-08/R-17 genesis and mandatory three-field `trusted_anchor` enforcement (malformed and mismatched anchors rejected) | Does not test a real independent remote monitor, real WORM sink, or key registry collisions; TSA success path depends on network where noted; residual tail-truncation completeness relies on independent pin (R-01) |
| E-02 Checkpoint chain/verification | `tests/test_checkpoint_chain.py` (13 tests) | V3 offline export/verify; chain linkage/gap detection and genesis/`expected_prev_hash`; full predecessor verification and negative matrix for previous/chain boundaries (missing field, wrong type, wrong identity, tampered content, ambiguous JSON file); malformed chain input fail-closed result; tampered content/witness rejection; keyed `metadata_mac` tamper rejection; closed v3 schema/type/key_id validation; strict JSON duplicate/non-finite rejection; domain-separated MAC subkeys; legacy v2 explicit opt-in, distinct `verification_profile`/`legacy_metadata_unauthenticated` markers and v3-to-v2 downgrade rejection; `current_match` separate; V1 compatibility; TSA witness end-to-end | Network TSA test can skip/flake; no archived-key selection in this module's chain verifier (rotation verification is in external anchor path) |
| E-03 Commit protocol | `tests/test_checkpoint_commit.py` | Sidecar commit/chaining; crash before/after publish/sidecar; duplicate pending requires transaction id/head; tampered candidate rejected by full validation not just public hash; TSA witness validation during adoption; no-clobber path semantics; `ChainAdvanced`; cross-process lock and hard-kill release; read-only verification; reset backup/pending refusal; corrupt sidecar/pending hard error; Windows lock region | Process crash assumptions hold only if acknowledged writes persisted; OS/power loss and network filesystems not covered; one TSA test is network-dependent |
| E-04 Interceptor/carrier | `tests/test_v9_interceptor.py` (51 tests), `tests/test_discovery.py` | Carrier config/ID-contract validation (single-column `INTEGER PRIMARY KEY`, IDs `0..4294967295`, rejection of `TEXT`/`INT`/`BIGINT`/negative/>32-bit IDs, discovery warning for unsupported PK types, fail-closed missing master key for V6/V7/V9), intercept no DB write, pending payload drain, log/intercept/recover roundtrip, decoy `audit_log` DELETE/DROP recovery, slot capacity rejection, restart recovery, `force_reinit` refusal to destroy existing events, integer/text channel roundtrip, app-write single-statement invariant; bit-position preservation for deleted and MAC-failing modified carrier rows; R-03 `.evolve` fail-closed root mismatch, explicit verified resync, write-error propagation and read-back verification | Does not prove completeness against skipped logging; stego detectability not tested; missing manifest entries cannot be allocated a position and fail closed via payload HMAC; tests use direct SQLite updates and do not exercise SQLAlchemy/Django ORM persistence or normalization; V9 only supports integer IDs in `0..4294967295` (R-19) |
| E-05 Error correction/parity | `tests/test_parity_recovery.py`, `tests/test_partial_fragment_loss.py`, `tests/test_fragment.py`, `tests/test_rs_decode_run.py`, `tests/test_erasure_sweep.py` | RS/RAID-6 reconstruction and partial fragment/erasure behavior at unit level | No formal proof of adversarial detectability/tolerance; active-analyst end-to-end recovery assertions are not active |
| E-06 Active analyst suite | `tests/test_v9_active_analyst.py` | Exercises attack scenarios without exceptions | **Not evidence for recovery assertions**: recovery/timing anti-correlation assertions are removed; end-to-end recovery from the external carrier is not asserted (see R-10 / E-10) |
| E-07 Rollback script | `tests/test_rollback_v82.py` | Script exercising local DB rollback, shared snapshot, missing `.evolve`, `force_reinit` for V7 | Script style (no pytest-collected `test_` function); shared snapshot is expected undetected locally; not a substitute for E-01 external anchor tests |
| E-08 Key/TSA primitives | `tests/test_key_provider.py`, `tests/test_shamir_secret_sharing.py`, `tests/test_checkpoint_chain.py::test_v2_tsa_witness_end_to_end`, `core/checkpoint_witness.py` inspection | DPAPI/env key provider, Shamir split/reconstruct, RFC 3161 token verification path | TSA token tests may require network; no dedicated revocation test; no HSM/K-of-N enforcement in verifier |
| E-09 Baseline suite result at document date | Combined run of `test_external_anchor_rollback.py` (20), `test_checkpoint_chain.py` (13), `test_checkpoint_commit.py` (23), `test_v9_interceptor.py` (51) and full `tests/` run | 107-test combined subset collected; full `tests/` run on 2026-12-18 for version 1.6: 165 passed, 4 skipped (environment-dependent skips). The prior 1.4 verification run also executed 101 tests one-per-process and in seeded-shuffled/reversed order; the 1.6 change set was verified with the full suite, not re-run under that isolation matrix | Counts are environment/date-specific; see CI for current results; not a security proof |
| E-10 Not covered by tests | — | Independent monitor/pin protocol, full AP-2/AP-4 compromise, policy bypass enforcement, real WORM sink, tail-truncation completeness without a pin, key registry/collision handling, power-loss durability, TSA root/revocation compromise, stego detectability, legal timestamp qualification, real SQLAlchemy/Django ORM normalization or DB-driver type coercion of carrier fields | Must remain open residual risks until implemented and tested |
| E-11 Fixed-limitation regression tests | `test_external_anchor_rollback.py::test_r02_keyed_metadata_authentication_rejects_tampering`, `test_external_anchor_rollback.py::test_g08_stream_completeness_requires_genesis_or_trusted_anchor`, `test_checkpoint_chain.py::test_r02_metadata_mac_detects_unkeyed_metadata_rewrite`, `test_checkpoint_chain.py::test_legacy_v2_checkpoint_requires_explicit_opt_in`, `test_v9_interceptor.py::test_r03_divergent_evolve_root_fails_closed_and_explicit_resync_verifies`, `test_v9_interceptor.py::test_r03_resync_errors_are_not_swallowed_and_success_requires_readback`, `test_v9_interceptor.py::test_supported_row_id_boundaries`, `test_v9_interceptor.py::test_v9_rejects_unsupported_carrier_ids`, `test_v9_interceptor.py::test_v9_accepts_unsigned_32bit_boundary_ids`, `test_v9_interceptor.py::test_missing_key_fails_closed_for_v6_v7_v9`, `test_v9_interceptor.py::test_empty_key_sources_fail_closed`, `test_discovery.py::test_discover_text_pk_not_supported` | Protective controls for review findings: keyed metadata/record authentication, genesis/trusted-anchor completeness, fail-closed `.evolve` root mismatch with verified explicit resync, removal of public development fallback key, and narrowed fail-closed carrier ID contract | Legacy v2 opt-in still lacks metadata authentication; tests only prove the stated paths, not compositional security; ID contract intentionally excludes `TEXT`/composite/>32-bit IDs |

---

## 13. Change Control

1. **Versioning.** This document is versioned independently. Any change to a
   guarantee, trust boundary, attacker assumption, failure semantic or invariant
   requires a version bump and an entry in the table below.
2. **Security review triggers.** A change to any of the following requires
   updating this document and adding/updating evidence before merge:
   - carrier layout, ECC parameters, channel encoding or key derivation;
   - checkpoint format, content fields, MAC coverage, hash chain or witness
     handling;
   - external export record schema, sink adapter, outbox or reconciliation;
   - commit protocol, sidecar schema, lock semantics or reset/recovery paths;
   - TSA trust roots, verification rules or witness modes;
   - verification policy defaults, pinned-head handling or offline verifier;
   - key rotation, key archive, key registry or monitor/pin implementation.
3. **Normative precedence.** If `README.md` or a module docstring claims a
   stronger property than this document, this document is authoritative until
   the code or documentation is corrected.
4. **Review discipline.** Security claims must distinguish **guaranteed**,
   **detected under conditions**, and **not guaranteed**. A planned control may
   be listed only with an explicit `OPEN` / not-implemented status.
5. **Pre-release check.** Before tagging a security-relevant release, run the
   deterministic test suites separately from network-dependent TSA tests, and
   verify that every invariant in Section 8 maps to current evidence.

| Version | Date | Change | Reviewer |
| --- | --- | --- | --- |
| 1.0 | 2026-12-17 | Initial normative threat model consolidating assets, objectives, attacker profiles, trust boundaries, guarantees, failure semantics, invariants, residual risks, verification profile and evidence matrix; flags README contradictions and open monitor/key-registry/manifest items | Architecture review |
| 1.1 | 2026-12-17 | Clarified TSA binding scope (content_digest only, not envelope or `checkpoint_seq`/`prev_checkpoint_hash`), chain-continuity vs completeness (added R-17 prefix-deletion limitation), corrected `.evolve` root-mismatch behaviour after reproduction (no actual resync); added invariant coverage tests for INV-004/005/009/014 and R-02/R-03/G-08 reproduction tests | Architecture review follow-up |
| 1.2 | 2026-12-17 | Implemented fixes for R-02 (checkpoint format v3 `metadata_mac`, export schema 2 `record_mac`, legacy v2 opt-in only), R-17 (genesis requirement or explicit `trusted_anchor`; chain genesis/`expected_prev_hash`), R-03 (`STATE_ROOT_MISMATCH` fail-closed, verified explicit resync via `ExternalStateCounter.write()`); updated guarantees G-04/G-05/G-06/G-08/G-12/G-13/G-14, failure semantics, verification profile `GA-CHECKPOINT-V3-EXPORT-V2`, evidence matrix, residual risks R-02/R-03/R-09/R-10/R-17 | Hardening follow-up |
| 1.3 | 2026-12-17 | Adversarial review hardening of v3/schema 2 authentication: domain-separated MAC subkeys for `metadata_mac`/`witness_mac`/`record_mac`; closed v3 and record schemas with mandatory typed fields, unknown-field rejection and missing≠null; strict JSON loader rejecting duplicate keys and NaN/Infinity; `key_id` must match verification key; legacy v2 legacy `witness_mac` derivation only under opt-in (blocks v3-to-v2 downgrade) with distinct `verification_profile`/`legacy_metadata_unauthenticated` markers; `trusted_anchor` requires all three of hash/seq/database_id; malformed/invalid `previous_checkpoint` (now fully verified), malformed chain input/JSON and ambiguous sink JSON fail closed; negative-matrix and test-isolation passes (99 tests, each isolated and shuffled/reversed) | Adversarial review |
| 1.4 | 2026-12-18 | Fixed V9 external recovery bit-position shift: modified rows now reserve their channel bit index before row lookup, so deleted rows and rows failing their row MAC are erasures at their original RS offsets and do not shift later bits; added deletion/tamper regression tests and reran full suite isolated/shuffled/reversed (101 tests) | Code-review finding verification |
| 1.5 | 2026-12-18 | Removed README overclaim that all five V9 channels are ORM-resistant; expanded deployment assumption 3 to require verbatim persistence, expanded G-18/failure semantics, added open residual risk R-18 and test-coverage gap for real ORM/validator/driver normalization, and clarified that `intercept()` cannot enforce persistence; no code or test changes | Security review follow-up |
| 1.6 | 2026-12-18 | Remediated code-review findings: removed public development fallback master key from V6/V7/V9 (missing key/provider/shares/`GHOST_AUDIT_KEY` now raises `ValueError`; R-16 addressed, INV-018); narrowed V9 carrier ID contract to single-column `INTEGER PRIMARY KEY` with IDs `0..4294967295`, added fail-closed validation in `CarrierConfig`/V9 initialization and discovery warnings for unsupported PK types (`TEXT`/`INT`/`BIGINT`) (R-19, INV-019), preserved manifest schema compatibility; synchronized README/changelog and added regression tests | Code-review finding verification |

---

*This document describes a research/engineering prototype with explicitly bounded
guarantees. It is not a certification, audit attestation, or legal opinion.*
