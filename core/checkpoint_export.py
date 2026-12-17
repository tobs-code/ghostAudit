"""External, append-only checkpoint export and rollback detection.

This module turns the checkpoint export into an explicit trust boundary:

* **Independence** – the caller supplies a sink that lives outside the local
  database/attacker domain (e.g. an append-only mount, WORM store or remote
  log).  The local checkpoint commit protocol is unchanged; after the local
  commit succeeds, a self-contained export record is appended to the sink.
* **Append-only** – :class:`AppendOnlyFileSink` never truncates or overwrites.
  It appends one canonical JSON record per line with ``O_APPEND`` + ``fsync``
  under a cross-process lock and refuses non-monotonic or conflicting chains.
* **Progress monitoring** – :func:`verify_external_anchor` accepts
  ``max_age_seconds`` and reports a stale/missing anchor so an independent
  monitor can alert when exports are suppressed.
* **Verifiability** - every record carries the full v3 checkpoint plus
  top-level metadata: database id, key id, checkpoint sequence, previous
  checkpoint hash, schema versions, content digest, export timestamp and the
  TSA token.  The record metadata is authenticated by a keyed ``record_mac``
  (domain-separated subkey) and cross-checked against the checkpoint before
  the checkpoint itself is verified with the HMAC key and (when present) TSA.
  :func:`verify_external_anchor_offline` verifies an exported stream without a
  running GhostAudit installation and accepts archived HMAC keys selected by
  checkpoint ``key_id`` fingerprints, so old checkpoints stay verifiable
  across master-key rotation.

The external sink is trusted to be append-only and outside the attacker's
control.  GhostAudit can detect local rollback/tampering against that anchor,
but it cannot make a compromised local database trustworthy on its own.

Trust boundaries of the verification policy:
* ``pinned_head`` must be owned and stored by an independent monitor, not in
  the local DB or next to the local sink.  The monitor should only advance a
  pin forward after verifying the chain from the previous pin.
* Verification policy (``require_pinned_head``, ``require_tsa``,
  ``max_age_seconds``) is supplied by the caller.  A library cannot stop
  co-located code from passing weaker arguments; an operator that requires a
  strict policy must expose only a wrapper/monitor process configured with
  that policy.
* The outbox lives in the local checkpoint sidecar.  It guarantees retry
  after process crashes, not completeness against an attacker with full local
  control who can delete the sidecar and DB together.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import time
import uuid
from abc import ABC, abstractmethod
from typing import Any, Mapping, Sequence

from core.checkpoint_chain import (
    canonical_json,
    derive_mac_key,
    key_id_for,
    loads_strict,
    verify_v2_checkpoint,
)
from core.checkpoint_commit import (
    _fsync_dir,
    atomic_write_json,
    read_sidecar,
    state_lock,
)

EXTERNAL_EXPORT_SCHEMA_VERSION = 2
EXTERNAL_RECORD_TYPE = "ghostaudit.external_checkpoint"

_REQUIRED_RECORD_FIELDS = (
    "record_type",
    "schema_version",
    "transaction_id",
    "database_id",
    "key_id",
    "carrier_schema_version",
    "checkpoint_schema_version",
    "checkpoint_seq",
    "prev_checkpoint_hash",
    "checkpoint_hash",
    "content_digest",
    "event_seq",
    "exported_at",
    "tsa_token",
    "tsa_ok",
    "record_mac",
    "checkpoint",
)


class ExternalAnchorError(RuntimeError):
    """Base error for external checkpoint export/read failures."""


class ExternalAnchorCorrupt(ExternalAnchorError):
    """The external anchor contains malformed or inconsistent records."""


class ExternalAnchorAppendRejected(ExternalAnchorError):
    """Appending would break the append-only sequence/chain invariant."""


def _utc_now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(value: str) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        text = value[:-1] + "+00:00" if value.endswith("Z") else value
        parsed = _dt.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        return parsed.timestamp()
    except (ValueError, TypeError):
        return None


def compute_record_mac(record: Mapping[str, Any], k_hmac: bytes) -> str:
    """Keyed MAC over the complete external export record.

    Covers **every** field present in the record, envelope metadata such as
    ``exported_at``, ``transaction_id`` and ``tsa_ok``, and the embedded
    checkpoint including its ``metadata_mac``.  The record schema is closed
    (unknown fields are rejected during verification), so the authenticated
    field set is fixed.  Uses a domain-separated subkey (purpose
    ``external-record-v2``) so it is independent of the checkpoint
    metadata/witness MACs.
    """
    key = derive_mac_key(k_hmac, b"external-record-v2")
    payload = {
        key: value for key, value in record.items() if key != "record_mac"
    }
    return hmac.new(
        key, canonical_json(payload).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def build_export_record(
    checkpoint: Mapping[str, Any],
    database_id: str,
    carrier_schema_version: int | None = None,
    exported_at: str | None = None,
    transaction_id: str | None = None,
    *,
    k_hmac: bytes | None = None,
) -> dict[str, Any]:
    """Build the self-contained, keyed-MAC-authenticated export record."""
    if not k_hmac:
        raise ValueError("k_hmac is required to build an authenticated export record")
    witness = checkpoint.get("witness") or {}
    if carrier_schema_version is None:
        carrier_schema_version = checkpoint.get("carrier_schema_version")
    record = {
        "record_type": EXTERNAL_RECORD_TYPE,
        "schema_version": EXTERNAL_EXPORT_SCHEMA_VERSION,
        "transaction_id": transaction_id or uuid.uuid4().hex,
        "database_id": str(database_id),
        "key_id": checkpoint.get("key_id"),
        "carrier_schema_version": carrier_schema_version,
        "checkpoint_schema_version": checkpoint.get("checkpoint_version"),
        "checkpoint_seq": checkpoint.get("checkpoint_seq"),
        "prev_checkpoint_hash": checkpoint.get("prev_checkpoint_hash"),
        "checkpoint_hash": checkpoint.get("checkpoint_hash"),
        "content_digest": checkpoint.get("content_digest"),
        "event_seq": checkpoint.get("seq"),
        "exported_at": exported_at or _utc_now_iso(),
        "tsa_token": witness.get("ts_der"),
        "tsa_ok": witness.get("tsa_ok"),
        "checkpoint": dict(checkpoint),
    }
    record["record_mac"] = compute_record_mac(record, k_hmac)
    return record


class ExternalCheckpointSink(ABC):
    """Minimal interface for an external append-only checkpoint store."""

    @abstractmethod
    def append(self, record: Mapping[str, Any]) -> None:
        """Append a record; must never overwrite or delete existing records."""

    @abstractmethod
    def read_all(self) -> list[dict[str, Any]]:
        """Return all records in append order."""


class AppendOnlyFileSink(ExternalCheckpointSink):
    """Append-only JSONL sink (one canonical JSON object per line).

    The file is opened with ``O_APPEND`` and every write is ``fsync``-ed.
    Existing bytes are never rewritten.  A cross-process lock (reusing the
    checkpoint lock helper) serializes appends and reads.  The sink enforces
    monotonically increasing checkpoint sequences and matching predecessor
    hashes for a given database id; duplicates/conflicts are rejected loudly.
    """

    def __init__(self, path: str, *, lock_timeout: float = 10.0):
        self.path = os.path.abspath(path)
        self._lock_timeout = lock_timeout

    def _read_unlocked(self) -> list[dict[str, Any]]:
        if not os.path.exists(self.path):
            return []
        records: list[dict[str, Any]] = []
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                for line_no, raw in enumerate(fh, start=1):
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    try:
                        obj = loads_strict(stripped)
                    except (json.JSONDecodeError, ValueError) as exc:
                        raise ExternalAnchorCorrupt(
                            f"external anchor {self.path!r} line {line_no} "
                            f"is not valid JSON or is ambiguous: {exc}"
                        ) from exc
                    if not isinstance(obj, dict):
                        raise ExternalAnchorCorrupt(
                            f"external anchor {self.path!r} line {line_no} "
                            "is not a JSON object"
                        )
                    records.append(obj)
        except OSError as exc:
            raise ExternalAnchorError(
                f"cannot read external anchor {self.path!r}: {exc}"
            ) from exc
        return records

    def read_all(self) -> list[dict[str, Any]]:
        with state_lock(self.path, timeout=self._lock_timeout):
            return self._read_unlocked()

    def append(self, record: Mapping[str, Any]) -> None:
        if not isinstance(record, Mapping):
            raise ExternalAnchorAppendRejected("record must be a mapping")
        missing = [key for key in _REQUIRED_RECORD_FIELDS if key not in record]
        if missing:
            raise ExternalAnchorAppendRejected(
                "external record is missing fields: " + ", ".join(missing)
            )
        if record.get("record_type") != EXTERNAL_RECORD_TYPE:
            raise ExternalAnchorAppendRejected(
                f"unexpected record_type {record.get('record_type')!r}"
            )
        if (
            type(record.get("schema_version")) is not int
            or record.get("schema_version") != EXTERNAL_EXPORT_SCHEMA_VERSION
        ):
            raise ExternalAnchorAppendRejected(
                f"unsupported external schema_version {record.get('schema_version')!r}"
            )
        if not isinstance(record.get("record_mac"), str) or not record.get("record_mac"):
            raise ExternalAnchorAppendRejected(
                "external record requires a non-empty record_mac"
            )

        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)

        txid = record.get("transaction_id")
        if not isinstance(txid, str) or not txid:
            raise ExternalAnchorAppendRejected(
                "external record requires a non-empty transaction_id"
            )

        with state_lock(self.path, timeout=self._lock_timeout):
            existing = self._read_unlocked()

            # Idempotent retry: a worker may crash after appending to the sink
            # but before acknowledging/removing the local outbox job.  If the
            # same transaction_id is already present with identical content,
            # treat the append as a successful no-op.
            for prior in existing:
                if prior.get("transaction_id") == txid:
                    same = (
                        str(prior.get("checkpoint_hash"))
                        == str(record.get("checkpoint_hash"))
                        and str(prior.get("database_id"))
                        == str(record.get("database_id"))
                        and prior.get("checkpoint_seq")
                        == record.get("checkpoint_seq")
                    )
                    if same:
                        return
                    raise ExternalAnchorAppendRejected(
                        f"transaction_id {txid!r} already exists with "
                        "different content"
                    )

            if existing:
                last = existing[-1]
                if str(last.get("database_id")) != str(record.get("database_id")):
                    raise ExternalAnchorAppendRejected(
                        "database_id differs from the existing external anchor"
                    )
                try:
                    last_seq = int(last["checkpoint_seq"])
                    new_seq = int(record["checkpoint_seq"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise ExternalAnchorAppendRejected(
                        "checkpoint_seq is missing or not an integer"
                    ) from exc
                if new_seq != last_seq + 1:
                    raise ExternalAnchorAppendRejected(
                        f"checkpoint_seq must be {last_seq + 1}, got {new_seq}; "
                        "external checkpoints are append-only and gap-free"
                    )
                if str(record.get("prev_checkpoint_hash")) != str(last.get("checkpoint_hash")):
                    raise ExternalAnchorAppendRejected(
                        "prev_checkpoint_hash does not match the external anchor head"
                    )
                if any(
                    str(item.get("checkpoint_hash")) == str(record.get("checkpoint_hash"))
                    for item in existing
                ):
                    raise ExternalAnchorAppendRejected(
                        "checkpoint_hash already exists in the external anchor"
                    )
            elif int(record.get("checkpoint_seq") or 0) < 1:
                raise ExternalAnchorAppendRejected(
                    "first external record must have checkpoint_seq >= 1"
                )

            line = json.dumps(
                dict(record),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ) + "\n"
            data = line.encode("utf-8")
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                # Guard against a file that was externally truncated/modified
                # between the read above and the append.  We never truncate.
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_dir(directory)


def reconcile_pending_exports(
    ga,
    sink: ExternalCheckpointSink,
    *,
    chain_state_path: str | None = None,
) -> dict[str, Any]:
    """Deliver pending export outbox jobs to ``sink``, in commit order.

    The outbox lives in the checkpoint chain sidecar (written atomically with
    the local checkpoint commit).  Delivery is retryable: the sink recognises
    a repeated ``transaction_id`` as an idempotent no-op, and the local job is
    removed only after the sink has acknowledged the append.  A crash between
    append and removal therefore leaves the job pending and is safely retried.
    """
    state_path = ga._resolve_chain_state_path(chain_state_path)
    delivered: list[str] = []
    errors: list[str] = []
    while True:
        with state_lock(state_path):
            sidecar = read_sidecar(state_path)
            pending = list(sidecar.get("pending_exports") or [])
            if not pending:
                break
            record = pending[0]
            try:
                sink.append(record)
            except Exception as exc:
                errors.append(
                    f"delivery of transaction_id "
                    f"{record.get('transaction_id')!r} failed: {exc}"
                )
                break
            remaining = pending[1:]
            updated = dict(sidecar)
            if remaining:
                updated["pending_exports"] = remaining
            else:
                updated.pop("pending_exports", None)
            atomic_write_json(state_path, updated)
            delivered.append(str(record.get("transaction_id")))
    return {
        "delivered": delivered,
        "pending": _pending_export_count(ga, state_path),
        "errors": errors,
    }


def _pending_export_count(ga, state_path: str) -> int:
    try:
        with state_lock(state_path):
            sidecar = read_sidecar(state_path)
        return len(list(sidecar.get("pending_exports") or []))
    except Exception:
        return 0


def export_to_external_anchor(
    ga,
    sink: ExternalCheckpointSink,
    path: str | None = None,
    **export_kwargs: Any,
) -> dict[str, Any]:
    """Export a v3 checkpoint locally and append it to the external sink.

    The export record is persisted in the local checkpoint sidecar's outbox in
    the same atomic commit as the checkpoint itself.  It is then delivered to
    the sink; if delivery fails, the job stays pending and can be retried via
    :func:`reconcile_pending_exports` without creating a new checkpoint.

    Returns the external record.  ``export_kwargs`` are forwarded to
    :meth:`GhostAuditInterceptor.export_checkpoint` (e.g. ``mode="tsa"``).
    """
    transaction_id = uuid.uuid4().hex
    holder: dict[str, Any] = {}

    def _build_outbox_record(checkpoint: Mapping[str, Any]) -> dict[str, Any]:
        record = build_export_record(
            checkpoint,
            database_id=ga.database_id,
            carrier_schema_version=getattr(ga, "_carrier_schema_version", None),
            transaction_id=transaction_id,
            k_hmac=ga._engine.k_hmac,
        )
        holder["record"] = record
        return record

    ga.export_checkpoint(
        path,
        outbox_record_builder=_build_outbox_record,
        **export_kwargs,
    )
    state_path = ga._resolve_chain_state_path(export_kwargs.get("chain_state_path"))
    delivery = reconcile_pending_exports(ga, sink, chain_state_path=state_path)
    if delivery["errors"]:
        raise ExternalAnchorError(
            "checkpoint committed locally and queued for external export, "
            "but delivery is still pending: " + "; ".join(delivery["errors"])
        )
    return holder["record"]


def _record_timestamp(record: Mapping[str, Any]) -> tuple[float | None, str]:
    """Return (unix_timestamp, source).

    Prefer the TSA-signed genTime when the checkpoint carries a TSA witness;
    otherwise fall back to the export timestamp stored in the external record.
    """
    checkpoint = record.get("checkpoint") or {}
    witness = checkpoint.get("witness") or {}
    if witness.get("mode") == "tsa" and witness.get("gen_time_iso"):
        ts = _parse_iso_utc(str(witness["gen_time_iso"]))
        if ts is not None:
            return ts, "tsa_gen_time"
    return _parse_iso_utc(str(record.get("exported_at") or "")), "exported_at"


def _validate_record_shape(record: Mapping[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(record, Mapping):
        return ["external record is not an object"]
    missing = [key for key in _REQUIRED_RECORD_FIELDS if key not in record]
    if missing:
        errors.append("external record missing fields: " + ", ".join(missing))
        return errors
    unknown = sorted(set(record) - set(_REQUIRED_RECORD_FIELDS))
    if unknown:
        errors.append("external record has unknown fields: " + ", ".join(unknown))
    if record.get("record_type") != EXTERNAL_RECORD_TYPE:
        errors.append(f"unexpected record_type {record.get('record_type')!r}")
    if (
        type(record.get("schema_version")) is not int
        or record.get("schema_version") != EXTERNAL_EXPORT_SCHEMA_VERSION
    ):
        errors.append(
            f"unsupported external schema_version {record.get('schema_version')!r}"
        )
    for field in (
        "transaction_id",
        "database_id",
        "key_id",
        "checkpoint_hash",
        "content_digest",
        "exported_at",
        "record_mac",
    ):
        if not isinstance(record.get(field), str) or not record.get(field):
            errors.append(f"{field} is missing, empty or not a string")
    if not (
        record.get("prev_checkpoint_hash") is None
        or (
            isinstance(record.get("prev_checkpoint_hash"), str)
            and bool(record.get("prev_checkpoint_hash"))
        )
    ):
        errors.append("prev_checkpoint_hash must be a non-empty string or null")
    for field in ("checkpoint_seq", "event_seq", "checkpoint_schema_version", "carrier_schema_version"):
        value = record.get(field)
        if type(value) is not int or value < 0:
            errors.append(f"{field} must be a non-negative integer")
    if type(record.get("checkpoint_seq")) is int and record.get("checkpoint_seq") < 1:
        errors.append("checkpoint_seq must be a positive integer")
    if not (
        record.get("tsa_token") is None or isinstance(record.get("tsa_token"), str)
    ):
        errors.append("tsa_token must be a string or null")
    if not (
        record.get("tsa_ok") is None or isinstance(record.get("tsa_ok"), bool)
    ):
        errors.append("tsa_ok must be a boolean or null")
    if not isinstance(record.get("checkpoint"), Mapping):
        errors.append("embedded checkpoint is missing or not an object")
    return errors


def _normalize_keys(keys: Any) -> dict[str, bytes]:
    """Normalize verification key input to ``{key_id: key_bytes}``."""
    if isinstance(keys, (bytes, bytearray)):
        raw = [bytes(keys)]
    elif isinstance(keys, Mapping):
        raw = [bytes(value) for value in keys.values()]
    else:
        try:
            raw = [bytes(value) for value in keys]
        except TypeError as exc:
            raise ValueError("keys must be bytes, a mapping or a sequence of bytes") from exc
    normalized: dict[str, bytes] = {}
    for key in raw:
        if not key:
            continue
        normalized[key_id_for(key)] = key
    if not normalized:
        raise ValueError("at least one non-empty verification key is required")
    return normalized


def _verify_checkpoint_with_keys(
    cp: Mapping[str, Any],
    keys_by_id: Mapping[str, bytes],
    *,
    trusted_roots_pem: Sequence[bytes | str] | None,
    expected_prev_hash: str | None,
    expected_seq: int,
) -> tuple[dict[str, Any], str | None]:
    """Verify a checkpoint, selecting the key via its ``key_id`` fingerprint.

    Legacy checkpoints without ``key_id`` are tried against every supplied
    key.  This keeps old external checkpoints verifiable after a key rotation
    as long as the archived keys are provided to the offline verifier.
    """
    declared = cp.get("key_id") if isinstance(cp, Mapping) else None
    candidates: list[tuple[str | None, bytes]]
    if isinstance(declared, str) and declared:
        if declared in keys_by_id:
            candidates = [(declared, keys_by_id[declared])]
        else:
            candidates = []
    else:
        candidates = list(keys_by_id.items())

    if not candidates:
        return {
            "valid": False,
            "details": (
                f"no archived verification key for key_id {declared!r}"
            ),
            "tsa_ok": None,
        }, None

    last_result: dict[str, Any] = {}
    for key_id, key in candidates:
        verification = verify_v2_checkpoint(
            cp,
            k_hmac=key,
            trusted_roots_pem=trusted_roots_pem,
            expected_prev_hash=expected_prev_hash,
            expected_seq=expected_seq,
        )
        if verification.get("valid"):
            return verification, key_id
        last_result = verification
    return last_result, None


def _normalize_trusted_anchor(
    anchor: Mapping[str, Any] | None,
) -> dict[str, Any] | None:
    """Normalize a trusted stream-start anchor.

    All three identity fields (``checkpoint_hash``, ``checkpoint_seq`` and
    ``database_id``) are mandatory.  A hash-only anchor is rejected: explicit
    sequence and database context catch caller/configuration mistakes and
    ensure the returned ``policy.trusted_anchor`` is complete.
    """
    if anchor is None:
        return None
    if not isinstance(anchor, Mapping):
        raise ValueError(
            "trusted_anchor must be a mapping with checkpoint_hash, "
            "checkpoint_seq and database_id"
        )
    h = anchor.get("checkpoint_hash")
    if not isinstance(h, str) or not h:
        raise ValueError(
            "trusted_anchor requires a non-empty checkpoint_hash"
        )
    seq = anchor.get("checkpoint_seq")
    if type(seq) is not int or seq < 1:
        raise ValueError(
            "trusted_anchor requires a positive integer checkpoint_seq"
        )
    db = anchor.get("database_id")
    if not isinstance(db, str) or not db:
        raise ValueError(
            "trusted_anchor requires a non-empty database_id string"
        )
    return {
        "checkpoint_hash": h.lower(),
        "checkpoint_seq": seq,
        "database_id": db,
    }


def _new_result(
    *,
    require_pinned_head: bool,
    require_tsa: bool,
    max_age_seconds: float | None,
    trusted_anchor: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "valid": False,
        "stream_valid": False,
        "database_id_match": False,
        "pinned_head_match": None,
        "healthy": False,
        "healthy_with_external_timestamp": False,
        "policy": {
            "require_pinned_head": bool(require_pinned_head),
            "require_tsa": bool(require_tsa),
            "max_age_seconds": max_age_seconds,
            "require_complete_chain": True,
            "trusted_anchor": dict(trusted_anchor) if trusted_anchor else None,
        },
        "record_count": 0,
        "database_id": None,
        "local_database_id": None,
        "anchor_head": None,
        "anchor_event_seq": None,
        "local_event_seq": None,
        "current_match": False,
        "rollback_detected": False,
        "anchor_rollback_detected": False,
        "state_mismatch": False,
        "advanced_since_anchor": False,
        "freshness_ok": None,
        "age_seconds": None,
        "timestamp_source": None,
        "tsa_backed": False,
        "errors": [],
    }


def _verify_record_mac(
    record: Mapping[str, Any], keys_by_id: Mapping[str, bytes]
) -> str | None:
    """Return an error string if the record metadata MAC does not verify."""
    declared = record.get("key_id")
    if not isinstance(declared, str) or not declared:
        return "record key_id is missing; cannot select verification key"
    key = keys_by_id.get(declared)
    if key is None:
        return f"no archived verification key for record key_id {declared!r}"
    try:
        expected = compute_record_mac(record, key)
    except (TypeError, ValueError) as exc:
        return f"record metadata MAC cannot be computed: {exc}"
    actual = record.get("record_mac")
    if not isinstance(actual, str) or not hmac.compare_digest(actual, expected):
        return "record metadata MAC verification failed"
    return None


def _verify_stream_records(
    records: Sequence[Mapping[str, Any]],
    keys_by_id: Mapping[str, bytes],
    *,
    trusted_roots_pem: Sequence[bytes | str] | None,
    require_tsa: bool,
    trusted_anchor: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    stream_errors: list[str] = []
    expected_seq: int | None = None
    expected_prev_hash: str | None = None
    expected_db_id: str | None = None
    last_record: Mapping[str, Any] | None = None
    last_cp: Mapping[str, Any] | None = None

    for index, record in enumerate(records):
        prefix = f"record {index + 1}"
        shape_errors = _validate_record_shape(record)
        if shape_errors:
            stream_errors.extend(f"{prefix}: {e}" for e in shape_errors)
            last_record = None
            last_cp = None
            continue

        cp = record["checkpoint"]
        db_id = str(record["database_id"])
        if expected_db_id is None:
            expected_db_id = db_id
        elif db_id != expected_db_id:
            stream_errors.append(
                f"{prefix}: database_id changed from {expected_db_id!r} to {db_id!r}"
            )

        # Metadata must match the embedded signed/committed checkpoint.
        if str(cp.get("database_id") or "") != db_id:
            stream_errors.append(
                f"{prefix}: checkpoint database_id does not match record metadata"
            )
        if cp.get("key_id") != record.get("key_id"):
            stream_errors.append(
                f"{prefix}: key_id does not match checkpoint"
            )
        if cp.get("carrier_schema_version") != record.get("carrier_schema_version"):
            stream_errors.append(
                f"{prefix}: carrier_schema_version does not match checkpoint"
            )
        if cp.get("checkpoint_version") != record.get("checkpoint_schema_version"):
            stream_errors.append(
                f"{prefix}: checkpoint_schema_version does not match checkpoint"
            )
        if cp.get("checkpoint_seq") != record.get("checkpoint_seq"):
            stream_errors.append(
                f"{prefix}: checkpoint_seq does not match checkpoint"
            )
        if cp.get("prev_checkpoint_hash") != record.get("prev_checkpoint_hash"):
            stream_errors.append(
                f"{prefix}: prev_checkpoint_hash does not match checkpoint"
            )
        if cp.get("checkpoint_hash") != record.get("checkpoint_hash"):
            stream_errors.append(
                f"{prefix}: checkpoint_hash does not match checkpoint"
            )
        if cp.get("content_digest") != record.get("content_digest"):
            stream_errors.append(
                f"{prefix}: content_digest does not match checkpoint"
            )
        if cp.get("seq") != record.get("event_seq"):
            stream_errors.append(f"{prefix}: event_seq does not match checkpoint")
        witness = cp.get("witness") or {}
        if witness.get("ts_der") != record.get("tsa_token"):
            stream_errors.append(
                f"{prefix}: tsa_token does not match checkpoint witness"
            )
        if witness.get("tsa_ok") != record.get("tsa_ok"):
            stream_errors.append(
                f"{prefix}: tsa_ok does not match checkpoint witness"
            )

        record_mac_error = _verify_record_mac(record, keys_by_id)
        if record_mac_error:
            stream_errors.append(f"{prefix}: {record_mac_error}")

        try:
            seq = int(record["checkpoint_seq"])
        except (TypeError, ValueError):
            stream_errors.append(f"{prefix}: checkpoint_seq is not an integer")
            last_record = None
            last_cp = None
            continue

        # Completeness: without an explicitly trusted start anchor the stream
        # MUST begin at genesis.  A head pin alone cannot prove that earlier
        # records were not deleted (R-17); a stream starting at seq > 1 is
        # accepted only when the caller supplies the trusted anchor it starts
        # from (all three fields mandatory: checkpoint_hash, checkpoint_seq,
        # database_id).
        if index == 0:
            if trusted_anchor is None:
                if seq != 1 or record.get("prev_checkpoint_hash") is not None:
                    stream_errors.append(
                        f"{prefix}: stream does not start at genesis "
                        f"(checkpoint_seq={seq}, prev_checkpoint_hash="
                        f"{record.get('prev_checkpoint_hash')!r}); prefix "
                        "deletion cannot be excluded without a trusted anchor"
                    )
            else:
                actual_hash = str(record.get("checkpoint_hash") or "").lower()
                if not hmac.compare_digest(
                    actual_hash, str(trusted_anchor["checkpoint_hash"])
                ):
                    stream_errors.append(
                        f"{prefix}: checkpoint_hash does not match trusted anchor"
                    )
                anchor_seq = trusted_anchor["checkpoint_seq"]
                if anchor_seq != seq:
                    stream_errors.append(
                        f"{prefix}: checkpoint_seq {seq} does not match trusted "
                        f"anchor seq {anchor_seq}"
                    )
                anchor_db = trusted_anchor["database_id"]
                if str(anchor_db) != db_id:
                    stream_errors.append(
                        f"{prefix}: database_id {db_id!r} does not match trusted "
                        f"anchor database_id {anchor_db!r}"
                    )

        if expected_seq is not None and seq != expected_seq:
            stream_errors.append(
                f"{prefix}: expected checkpoint_seq {expected_seq}, got {seq}"
            )
        if expected_prev_hash is not None and str(
            record.get("prev_checkpoint_hash")
        ) != expected_prev_hash:
            stream_errors.append(
                f"{prefix}: prev_checkpoint_hash does not link to the previous "
                "external checkpoint"
            )

        # The first record is either genesis (seq 1, prev None) or explicitly
        # anchored by the caller-supplied trusted_anchor hash.  In both cases
        # its own prev_checkpoint_hash is covered by the verified checkpoint.
        verify_prev = (
            record.get("prev_checkpoint_hash")
            if index == 0
            else expected_prev_hash
        )
        verification, _key_id = _verify_checkpoint_with_keys(
            cp,
            keys_by_id,
            trusted_roots_pem=trusted_roots_pem,
            expected_prev_hash=verify_prev,
            expected_seq=seq,
        )
        if not verification.get("valid"):
            stream_errors.append(
                f"{prefix}: checkpoint verification failed: "
                f"{verification.get('details')}"
            )
        if require_tsa and not (
            witness.get("mode") == "tsa" and verification.get("tsa_ok") is True
        ):
            stream_errors.append(
                f"{prefix}: TSA-backed witness is required but missing/invalid"
            )

        expected_seq = seq + 1
        expected_prev_hash = str(record.get("checkpoint_hash"))
        last_record = record
        last_cp = cp

    return {
        "stream_valid": not stream_errors,
        "errors": stream_errors,
        "database_id": expected_db_id,
        "head_record": last_record,
        "head_checkpoint": last_cp,
    }


def _apply_head_metadata(
    result: dict[str, Any],
    head_record: Mapping[str, Any] | None,
    head_cp: Mapping[str, Any] | None,
    expected_db_id: str | None,
) -> None:
    if head_record is None or head_cp is None:
        return
    result["database_id"] = expected_db_id
    result["anchor_head"] = {
        "database_id": expected_db_id,
        "checkpoint_seq": head_cp.get("checkpoint_seq"),
        "checkpoint_hash": head_cp.get("checkpoint_hash"),
        "prev_checkpoint_hash": head_cp.get("prev_checkpoint_hash"),
        "content_digest": head_cp.get("content_digest"),
        "event_seq": head_cp.get("seq"),
        "root": head_cp.get("root"),
        "entry_chain": head_cp.get("entry_chain"),
        "anchor_chain": head_cp.get("anchor_chain"),
        "key_id": head_cp.get("key_id"),
        "exported_at": head_record.get("exported_at"),
        "witness_mode": (head_cp.get("witness") or {}).get("mode"),
    }
    try:
        result["anchor_event_seq"] = int(head_cp.get("seq"))
    except (TypeError, ValueError):
        result["anchor_event_seq"] = None
    head_witness = head_cp.get("witness") or {}
    result["tsa_backed"] = bool(
        head_witness.get("mode") == "tsa"
        and head_witness.get("tsa_ok") is True
        and head_record.get("tsa_token")
    )


def _apply_freshness(
    result: dict[str, Any],
    head_record: Mapping[str, Any],
    max_age_seconds: float | None,
    now: float | None,
) -> None:
    errors = result["errors"]
    ts, source = _record_timestamp(head_record)
    result["timestamp_source"] = source
    if ts is None:
        if max_age_seconds is not None:
            result["freshness_ok"] = False
            errors.append("external anchor has no parseable timestamp")
        return
    current_time = time.time() if now is None else float(now)
    age = current_time - ts
    result["age_seconds"] = age
    if max_age_seconds is not None:
        result["freshness_ok"] = age <= float(max_age_seconds)
        if not result["freshness_ok"]:
            errors.append(
                f"external anchor is stale: age {age:.1f}s exceeds "
                f"max_age_seconds={max_age_seconds}"
            )


def _apply_pinned_head(
    result: dict[str, Any],
    head_cp: Mapping[str, Any],
    expected_db_id: str | None,
    pinned_head: str | Mapping[str, Any] | None,
    require_pinned_head: bool,
) -> None:
    errors = result["errors"]
    pinned_match: bool | None = None
    if pinned_head is not None:
        expected_hash: Any = None
        expected_seq: Any = None
        expected_db: Any = None
        if isinstance(pinned_head, Mapping):
            expected_hash = pinned_head.get("checkpoint_hash")
            expected_seq = pinned_head.get("checkpoint_seq")
            expected_db = pinned_head.get("database_id")
        elif isinstance(pinned_head, str):
            expected_hash = pinned_head
        if not isinstance(expected_hash, str) or not expected_hash:
            pinned_match = False
            errors.append(
                "pinned_head is malformed: expected a checkpoint hash or a "
                "mapping with checkpoint_hash"
            )
        else:
            hash_ok = (
                expected_hash.lower()
                == str(head_cp.get("checkpoint_hash") or "").lower()
            )
            seq_ok = True
            if expected_seq is not None:
                try:
                    seq_ok = int(expected_seq) == int(head_cp.get("checkpoint_seq"))
                except (TypeError, ValueError):
                    seq_ok = False
            db_ok = True
            if expected_db is not None:
                db_ok = str(expected_db) == str(expected_db_id)
            pinned_match = bool(hash_ok and seq_ok and db_ok)
            if not pinned_match:
                # If the pin expects a later sequence than the external head
                # shows, the anchor itself was rolled back (or replaced).
                try:
                    if expected_seq is not None and int(expected_seq) > int(
                        head_cp.get("checkpoint_seq")
                    ):
                        result["anchor_rollback_detected"] = True
                except (TypeError, ValueError):
                    pass
                errors.append(
                    "pinned head mismatch: expected "
                    f"seq={expected_seq!r} hash={str(expected_hash)[:16]}..., "
                    "external anchor head is "
                    f"seq={head_cp.get('checkpoint_seq')!r} "
                    f"hash={str(head_cp.get('checkpoint_hash'))[:16]}..."
                )
    elif require_pinned_head:
        errors.append(
            "pinned head is required by policy but was not supplied; store the "
            "last externally seen head in an independent monitor"
        )
    result["pinned_head_match"] = pinned_match


def _finalize_policy(
    result: dict[str, Any],
    *,
    require_pinned_head: bool,
    require_tsa: bool,
    pinned_head_present: bool,
) -> None:
    pinned_ok = (
        result["pinned_head_match"] is True
        if require_pinned_head or pinned_head_present
        else True
    )
    tsa_policy_ok = result["tsa_backed"] if require_tsa else True
    result["healthy"] = bool(
        result["healthy"]
        and pinned_ok
        and tsa_policy_ok
        and result["freshness_ok"] is not False
    )
    result["healthy_with_external_timestamp"] = bool(
        result["healthy"] and result["tsa_backed"]
    )


def verify_external_anchor_offline(
    sink: ExternalCheckpointSink,
    *,
    keys: Any,
    database_id: str | None = None,
    trusted_roots_pem: Sequence[bytes | str] | None = None,
    max_age_seconds: float | None = None,
    now: float | None = None,
    require_tsa: bool = False,
    pinned_head: str | Mapping[str, Any] | None = None,
    require_pinned_head: bool = True,
    trusted_anchor: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify an external anchor stream without a running GhostAudit instance.

    This is the long-term / third-party verification path: only the exported
    external records (e.g. an append-only JSONL file), the archived HMAC keys
    and optionally the TSA trust roots are required.  No local database, no
    receipt queue and no live interceptor are involved.

    Completeness (R-17): without ``trusted_anchor`` the stream MUST start at
    genesis (``checkpoint_seq == 1`` and ``prev_checkpoint_hash is None``).
    This rejects prefix deletion even when the remaining head matches a pin.
    ``trusted_anchor`` is a mapping with the mandatory fields
    ``checkpoint_hash``, ``checkpoint_seq`` and ``database_id`` (supplied from
    an independent trusted source).  It explicitly authorizes a stream that
    legitimately starts later: the first record MUST match all three values.

    ``keys`` may be a single ``k_hmac`` key, a sequence of archived keys or a
    mapping whose values are keys.  Each checkpoint's ``key_id`` fingerprint
    selects the matching key.  Export records and v3 checkpoints carry keyed
    metadata MACs (``record_mac`` / ``metadata_mac``) using domain-separated
    subkeys, so metadata cannot be altered by a keyless attacker even when
    public hashes are recomputed.

    The returned fields match :func:`verify_external_anchor` minus the local
    comparison: ``current_match`` is ``None`` and local rollback fields stay
    ``False``.  ``database_id`` (when supplied) must match the stream's
    database id.  Freshness and pinned-head policy work identically.
    """
    try:
        normalized_anchor = _normalize_trusted_anchor(trusted_anchor)
    except ValueError as exc:
        result = _new_result(
            require_pinned_head=require_pinned_head,
            require_tsa=require_tsa,
            max_age_seconds=max_age_seconds,
        )
        result["current_match"] = None
        result["errors"].append(str(exc))
        return result

    result = _new_result(
        require_pinned_head=require_pinned_head,
        require_tsa=require_tsa,
        max_age_seconds=max_age_seconds,
        trusted_anchor=normalized_anchor,
    )
    result["current_match"] = None
    errors = result["errors"]

    try:
        keys_by_id = _normalize_keys(keys)
    except ValueError as exc:
        errors.append(str(exc))
        return result

    try:
        records = sink.read_all()
    except ExternalAnchorError as exc:
        errors.append(str(exc))
        return result

    result["record_count"] = len(records)
    if not records:
        errors.append("external anchor is empty (no checkpoint exported)")
        result["freshness_ok"] = False if max_age_seconds is not None else None
        if require_pinned_head:
            result["pinned_head_match"] = False
            errors.append("pinned head is required but the external anchor is empty")
        return result

    stream = _verify_stream_records(
        records,
        keys_by_id,
        trusted_roots_pem=trusted_roots_pem,
        require_tsa=require_tsa,
        trusted_anchor=normalized_anchor,
    )
    result["stream_valid"] = bool(stream["stream_valid"])
    errors.extend(stream["errors"])
    head_record = stream["head_record"]
    head_cp = stream["head_checkpoint"]
    expected_db_id = stream["database_id"]
    if head_cp is None:
        return result

    _apply_head_metadata(result, head_record, head_cp, expected_db_id)

    if database_id is not None:
        result["database_id_match"] = bool(
            expected_db_id is not None and expected_db_id == database_id
        )
        if not result["database_id_match"]:
            errors.append(
                "database_id mismatch: external anchor does not belong to the "
                f"expected database (anchor={expected_db_id!r}, expected={database_id!r})"
            )
    else:
        # No expected identity supplied; the stream is internally bound to
        # one database_id, so the identity check is not applicable.
        result["database_id_match"] = None

    _apply_freshness(result, head_record, max_age_seconds, now)
    _apply_pinned_head(
        result, head_cp, expected_db_id, pinned_head, require_pinned_head
    )

    result["valid"] = bool(
        result["stream_valid"] and result["database_id_match"] is not False
    )
    result["healthy"] = bool(result["valid"])
    _finalize_policy(
        result,
        require_pinned_head=require_pinned_head,
        require_tsa=require_tsa,
        pinned_head_present=pinned_head is not None,
    )
    return result


def verify_external_anchor(
    ga,
    sink: ExternalCheckpointSink,
    *,
    trusted_roots_pem: Sequence[bytes | str] | None = None,
    max_age_seconds: float | None = None,
    now: float | None = None,
    require_tsa: bool = False,
    pinned_head: str | Mapping[str, Any] | None = None,
    require_pinned_head: bool = True,
    trusted_anchor: Mapping[str, Any] | None = None,
    verification_keys: Any = None,
) -> dict[str, Any]:
    """Verify the external anchor stream against the current local database.

    Checks:

    * every record's keyed ``record_mac`` verifies and metadata matches its
      embedded v3 checkpoint (database_id, key_id, carrier schema,
      checkpoint_seq, prev_checkpoint_hash, checkpoint_hash, content_digest,
      event_seq, schema versions, TSA token/status);
    * records form a gap-free chain with matching predecessor hashes and one
      database_id; without ``trusted_anchor`` the stream MUST start at genesis,
      otherwise the trusted start anchor must match the first record (R-17);
    * each checkpoint passes HMAC, metadata MAC, content-hash verification and,
      when a TSA token is present, RFC 3161 signature/chain verification;
    * the latest external head is for this database and still matches the
      current local state.  If the local event sequence is below the anchored
      sequence, a local rollback is reported (``rollback_detected=True``);
    * optionally, the head is not older than ``max_age_seconds`` so a monitor
      can detect suppressed exports;
    * the external head matches ``pinned_head`` - the independently stored
      last-known head from a monitor outside both the local DB and the sink.
      ``pinned_head`` may be a checkpoint hash string or a mapping containing
      ``checkpoint_hash`` and optionally ``checkpoint_seq`` / ``database_id``.
      Because local DB and sink can otherwise be rolled back together to an
      internally consistent older checkpoint, ``require_pinned_head=True``
      (the default) refuses to report ``healthy=True`` without a pin.
    * ``trusted_anchor`` supplies an independently stored start anchor when a
      sink legitimately began exporting at ``checkpoint_seq > 1``; it must
      include ``checkpoint_hash``, ``checkpoint_seq`` and ``database_id``.

    ``verification_keys`` supplies archived HMAC keys (single key, sequence or
    mapping) in addition to the current engine key so checkpoints created
    before a key rotation remain verifiable.

    Result semantics:
      ``valid``        external chain/checkpoint crypto and db identity valid
      ``current_match`` local state equals external head
      ``pinned_head_match`` external head equals independently pinned head
      ``freshness_ok`` head is within ``max_age_seconds`` (if requested)
      ``healthy``      all checks required by the requested policy pass
      ``healthy_with_external_timestamp`` healthy AND trusted TSA witness
      ``policy``       the policy actually applied (pinned/tsa/max_age)

    A local rollback or a shared local+sink rollback is therefore reported
    explicitly instead of being hidden in a generic verification failure.
    """
    local_id = getattr(ga, "database_id", None)

    raw_keys: list[bytes] = [bytes(ga._engine.k_hmac)]
    if verification_keys is not None:
        if isinstance(verification_keys, (bytes, bytearray)):
            raw_keys.append(bytes(verification_keys))
        elif isinstance(verification_keys, Mapping):
            raw_keys.extend(bytes(v) for v in verification_keys.values())
        else:
            raw_keys.extend(bytes(k) for k in verification_keys)

    if local_id is None:
        result = _new_result(
            require_pinned_head=require_pinned_head,
            require_tsa=require_tsa,
            max_age_seconds=max_age_seconds,
        )
        result["local_database_id"] = None
        result["errors"].append("local database_id is unavailable")
        result["pinned_head_match"] = False if require_pinned_head else None
        return result

    result = verify_external_anchor_offline(
        sink,
        keys=raw_keys,
        database_id=local_id,
        trusted_roots_pem=trusted_roots_pem,
        max_age_seconds=max_age_seconds,
        now=now,
        require_tsa=require_tsa,
        pinned_head=pinned_head,
        require_pinned_head=require_pinned_head,
        trusted_anchor=trusted_anchor,
    )
    errors = result["errors"]
    result["local_database_id"] = local_id
    result["current_match"] = False

    anchor_head = result.get("anchor_head")
    if anchor_head is None:
        return result

    # Compare the anchored head with the current local database state.
    local_state = None
    try:
        local_state = ga._current_checkpoint_state()
    except Exception as exc:  # pragma: no cover - defensive
        errors.append(f"cannot read local checkpoint state: {exc}")
    if local_state is None:
        result["state_mismatch"] = True
        errors.append("local checkpoint state is unavailable")
    else:
        result["local_event_seq"] = int(local_state["seq"])
        result["current_match"] = bool(
            int(anchor_head.get("event_seq", -1)) == int(local_state["seq"])
            and str(anchor_head.get("root")) == str(local_state["root"])
            and str(anchor_head.get("entry_chain"))
            == str(local_state["entry_chain"])
            and str(anchor_head.get("anchor_chain"))
            == str(local_state["anchor_chain"])
        )
        anchor_seq = result["anchor_event_seq"]
        local_seq = result["local_event_seq"]
        if anchor_seq is not None and local_seq < anchor_seq:
            result["rollback_detected"] = True
            errors.append(
                f"local rollback detected: anchored event_seq={anchor_seq} "
                f"is ahead of local event_seq={local_seq}"
            )
        elif anchor_seq is not None and local_seq > anchor_seq:
            result["advanced_since_anchor"] = True
        elif not result["current_match"]:
            result["state_mismatch"] = True
            errors.append(
                "local state diverges from the anchored checkpoint at the "
                "same event sequence (tamper/fork)"
            )

    aligned = bool(
        result["valid"]
        and result["current_match"]
        and not result["rollback_detected"]
        and not result["state_mismatch"]
    )
    # Re-derive health with local alignment included; offline result already
    # folded in pin, TSA and freshness policy.
    offline_healthy = result["healthy"]
    result["healthy"] = bool(offline_healthy and aligned)
    result["healthy_with_external_timestamp"] = bool(
        result["healthy"] and result["tsa_backed"]
    )
    return result
