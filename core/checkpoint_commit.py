"""Transactional commit protocol for V3 checkpoints (legacy V2 compatible).

The checkpoint chain has two durable records:

* the checkpoint file (authoritative, caller supplied or default derived),
* the chain-head sidecar (the commit record).

A third, transient record — the pending intent — makes the commit crash-safe:

    intent  ->  checkpoint file (fsync, no-clobber publish)  ->  sidecar commit
             ->  remove intent

The sidecar update is the commit.  If the process dies anywhere before that,
the next recovery either adopts a fully validated successor (crash between file
and sidecar) or discards the intent (crash before the file was published).  It
never guesses when the state is ambiguous.

Guarantees
----------
* Process crash: recovery reconciles intent, checkpoint file and sidecar, given
  that the writes which returned successfully are still in the filesystem.  The
  checkpoint file and the sidecar are fsynced before they are considered
  durable; the directory fsync is best effort (see ``_fsync_dir``).
* OS crash / power loss: depends on filesystem, OS and storage.  A missing
  directory fsync means there is no full guarantee that the rename/directory
  entry survived.  This is deliberately not claimed unconditionally.
* Verification is read-only.  Recovery is a separate, explicit state change
  performed only during an export (under the commit lock) or by an explicit
  administrative call.

Locking
-------
``state_path + ".lock"`` is a stable lock file.  It is never replaced or
unlinked, so all processes lock the same inode/region.  The lock region is one
byte at offset 0 on Windows (``msvcrt.locking``); on POSIX ``fcntl.flock``
locks the open file description (whole file).  Locks are OS locks and are
released when the holder dies, including hard kills.

Network filesystems (NFS/SMB) are not supported for the locking/atomicity
guarantees: advisory-lock and rename semantics vary and are not reliable there.
Use a local filesystem or a single writer with an external coordination
mechanism.  On filesystems without hard links, the no-clobber publish falls
back to a check + ``os.replace`` under the same lock; non-cooperating writers
are out of scope.

Conflicts are never auto-resolved.  Ambiguous state raises
``ChainStateConflict`` / ``ChainStateCorrupt``; the caller/operator decides.
``reset_chain`` is an explicit administrative operation that backs up the old
sidecar and refuses to run while a pending intent exists.
"""

from __future__ import annotations

import errno
import json
import os
import tempfile
import time
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Mapping, Optional

COMMIT_SCHEMA_VERSION = 1

#: Lock region: exactly one byte at offset zero, identical for all processes.
LOCK_OFFSET = 0
LOCK_LENGTH = 1

CandidateValidator = Callable[[Mapping[str, Any]], "tuple[bool, str]"]


class CheckpointCommitError(RuntimeError):
    """Base class for commit-protocol errors."""


class ChainStateCorrupt(CheckpointCommitError):
    """Sidecar/pending/checkpoint file is malformed or of unknown version."""


class ChainStateConflict(CheckpointCommitError):
    """Ambiguous or conflicting chain state; refuses to guess."""


class ChainAdvanced(CheckpointCommitError):
    """The chain head moved during export; retry the export (do not rebind)."""


class CheckpointCandidateInvalid(CheckpointCommitError):
    """A pending checkpoint exists but fails full validation."""


class ChainBusy(CheckpointCommitError):
    """Could not acquire the commit lock within the timeout."""


# ---------------------------------------------------------------------------
# Small filesystem helpers
# ---------------------------------------------------------------------------

def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def _fsync_dir(directory: str) -> bool:
    """Best-effort directory fsync.

    Returns True on success, False when the platform/filesystem does not
    support it (notably directories on Windows).  Callers must not treat
    False as a commit failure; it only limits the power-loss guarantee.
    """
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return False
    try:
        os.fsync(fd)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def _fsync_file(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _remove_quietly(path: str) -> bool:
    try:
        os.remove(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def _read_json_object(path: str, *, description: str) -> Optional[dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ChainStateCorrupt(f"cannot read {description} {path!r}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ChainStateCorrupt(f"{description} {path!r} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ChainStateCorrupt(f"{description} {path!r} must contain a JSON object")
    return data


def atomic_write_json(path: str, obj: Mapping[str, Any], *, fsync: bool = True) -> None:
    """Atomically replace ``path`` with pretty, sorted JSON.

    The temp file is created in the destination directory (same filesystem),
    with a unique name via ``mkstemp``.  Content is fsynced before the rename;
    the directory fsync is best effort.
    """
    target = os.path.abspath(path)
    directory = os.path.dirname(target) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=".ghost_audit_tmp-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dict(obj), fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            if fsync:
                os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, 0o644)
        except OSError:
            pass
        os.replace(tmp_path, target)
        _fsync_dir(directory)
    except BaseException:
        _remove_quietly(tmp_path)
        raise


def atomic_write_bytes(path: str, data: bytes, *, fsync: bool = True) -> None:
    target = os.path.abspath(path)
    directory = os.path.dirname(target) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=".ghost_audit_tmp-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if fsync:
                os.fsync(fh.fileno())
        os.replace(tmp_path, target)
        _fsync_dir(directory)
    except BaseException:
        _remove_quietly(tmp_path)
        raise


def default_pending_path(state_path: str) -> str:
    """Transient intent next to the sidecar (never replaced atomically)."""
    return state_path + ".pending"


def default_checkpoint_path(state_path: str, checkpoint_hash: str) -> str:
    """Deterministic default checkpoint path (content-addressed, no seq reuse)."""
    return f"{state_path}.{str(checkpoint_hash)[:16]}.json"


# ---------------------------------------------------------------------------
# Locking (stable lock file, one fixed byte region)
# ---------------------------------------------------------------------------

@contextmanager
def state_lock(state_path: str, *, timeout: float = 10.0, poll: float = 0.02):
    """Exclusive cross-process lock for ``state_path``.

    The lock file is ``state_path + ".lock"`` and is deliberately never rewritten
    or replaced: replacing it would allow two processes to lock different inodes.
    The locked region is one byte at offset 0 (Windows) / the open file
    description (POSIX ``flock``).
    """
    target = os.path.abspath(state_path)
    lock_path = target + ".lock"
    directory = os.path.dirname(target) or "."
    os.makedirs(directory, exist_ok=True)

    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o644)
    acquired = False
    try:
        # Ensure the locked byte exists.  The lock region itself stays byte 0.
        try:
            if os.fstat(fd).st_size < LOCK_LENGTH:
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, b"\0" * (LOCK_LENGTH - os.fstat(fd).st_size))
        except OSError:
            pass

        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            os.lseek(fd, LOCK_OFFSET, os.SEEK_SET)
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(fd, msvcrt.LK_NBLCK, LOCK_LENGTH)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError as exc:
                if os.name != "nt" and exc.errno not in (errno.EACCES, errno.EAGAIN):
                    raise
                if time.monotonic() >= deadline:
                    raise ChainBusy(
                        f"could not acquire checkpoint lock {lock_path!r} "
                        f"within {timeout:.1f}s"
                    ) from exc
                time.sleep(poll)

        try:
            yield
        finally:
            if acquired:
                try:
                    os.lseek(fd, LOCK_OFFSET, os.SEEK_SET)
                    if os.name == "nt":
                        import msvcrt

                        msvcrt.locking(fd, msvcrt.LK_UNLCK, LOCK_LENGTH)
                    else:
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Sidecar / pending records
# ---------------------------------------------------------------------------

def read_sidecar(state_path: str) -> dict[str, Any]:
    """Read the chain-head sidecar.

    Missing file = empty genesis state.  Existing but malformed/unknown-version
    is a hard error: a corrupt sidecar must never be silently treated as empty.
    """
    state = _read_json_object(state_path, description="chain sidecar")
    if state is None:
        return {}
    version = state.get("schema_version", 0)
    if not isinstance(version, int) or version > COMMIT_SCHEMA_VERSION:
        raise ChainStateCorrupt(
            f"chain sidecar {state_path!r} has unsupported schema_version {version!r}"
        )
    if version == COMMIT_SCHEMA_VERSION:
        if "last_seq" not in state or "last_checkpoint_hash" not in state:
            raise ChainStateCorrupt(
                f"chain sidecar {state_path!r} has schema_version 1 but is "
                "missing last_seq/last_checkpoint_hash"
            )
    return state


def read_pending(pending_path: str) -> Optional[dict[str, Any]]:
    """Read a pending intent.  Missing = None; malformed = hard error."""
    pending = _read_json_object(pending_path, description="pending intent")
    if pending is None:
        return None
    version = pending.get("schema_version")
    if version != COMMIT_SCHEMA_VERSION:
        raise ChainStateCorrupt(
            f"pending intent {pending_path!r} has unsupported/missing "
            f"schema_version {version!r} (expected {COMMIT_SCHEMA_VERSION})"
        )
    required = (
        "transaction_id",
        "checkpoint_seq",
        "checkpoint_hash",
        "prev_checkpoint_hash",
        "content_digest",
        "path",
        "timestamp",
    )
    missing = [key for key in required if key not in pending]
    if missing:
        raise ChainStateCorrupt(
            f"pending intent {pending_path!r} is missing fields: {', '.join(missing)}"
        )
    if not isinstance(pending["transaction_id"], str) or not pending["transaction_id"]:
        raise ChainStateCorrupt(f"pending intent {pending_path!r} has invalid transaction_id")
    try:
        pending["checkpoint_seq"] = int(pending["checkpoint_seq"])
    except (TypeError, ValueError) as exc:
        raise ChainStateCorrupt(
            f"pending intent {pending_path!r} has invalid checkpoint_seq"
        ) from exc
    if not isinstance(pending["path"], str) or not os.path.isabs(pending["path"]):
        raise ChainStateCorrupt(
            f"pending intent {pending_path!r} path must be absolute: {pending['path']!r}"
        )
    return pending


def new_pending_intent(
    *,
    checkpoint_seq: int,
    checkpoint_hash: str,
    prev_checkpoint_hash: Optional[str],
    content_digest: str,
    path: str,
    timestamp: str,
    transaction_id: Optional[str] = None,
) -> dict[str, Any]:
    """Build a pending intent (not written)."""
    return {
        "schema_version": COMMIT_SCHEMA_VERSION,
        "transaction_id": transaction_id or uuid.uuid4().hex,
        "checkpoint_seq": int(checkpoint_seq),
        "checkpoint_hash": str(checkpoint_hash),
        "prev_checkpoint_hash": prev_checkpoint_hash,
        "content_digest": str(content_digest),
        "path": os.path.abspath(path),
        "timestamp": str(timestamp),
        "created_at": _utc_now(),
    }


def _sidecar_state(
    intent: Mapping[str, Any], witness_mode: Optional[str] = None
) -> dict[str, Any]:
    state: dict[str, Any] = {
        "schema_version": COMMIT_SCHEMA_VERSION,
        "last_seq": int(intent["checkpoint_seq"]),
        "last_checkpoint_hash": intent["checkpoint_hash"],
        "last_content_digest": intent["content_digest"],
        "last_timestamp": intent["timestamp"],
        "last_path": intent["path"],
        "last_transaction_id": intent["transaction_id"],
        "updated_at": _utc_now(),
    }
    if witness_mode:
        state["last_witness_mode"] = witness_mode
    return state


def _write_sidecar(state_path: str, state: Mapping[str, Any]) -> None:
    atomic_write_json(state_path, state)


def _publish_checkpoint(path: str, obj: Mapping[str, Any]) -> None:
    """Publish ``obj`` at ``path`` without replacing an existing file.

    Temp file in the target directory, fsynced, then hard-linked (no-clobber)
    or, on filesystems without hard links, checked + replaced under the caller's
    lock.  The checkpoint file is fsynced before it can become visible.
    """
    target = os.path.abspath(path)
    directory = os.path.dirname(target) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(
        prefix=".ghost_audit_tmp-", suffix=".tmp", dir=directory
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dict(obj), fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, 0o644)
        except OSError:
            pass

        try:
            os.link(tmp_path, target)  # fails with FileExistsError if present
        except FileExistsError as exc:
            raise ChainStateConflict(
                f"checkpoint path already exists with different content: {target!r}"
            ) from exc
        except OSError:
            # Filesystem without hard-link support: the caller holds the lock.
            if os.path.exists(target):
                raise ChainStateConflict(
                    f"checkpoint path already exists: {target!r}"
                )
            os.replace(tmp_path, target)
        _fsync_dir(directory)
    finally:
        _remove_quietly(tmp_path)


def _remove_pending(pending_path: str) -> bool:
    """Best-effort intent removal after a successful commit."""
    return _remove_quietly(pending_path)


def _remove_pending_strict(pending_path: str) -> None:
    try:
        os.remove(pending_path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise CheckpointCommitError(
            f"committed but could not remove pending intent {pending_path!r}: {exc}"
        ) from exc


def _load_checkpoint_file(path: str) -> dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise ChainStateConflict(f"committed checkpoint file is missing: {path!r}") from exc
    except OSError as exc:
        raise ChainStateCorrupt(f"cannot read committed checkpoint {path!r}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ChainStateCorrupt(
            f"committed checkpoint {path!r} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise ChainStateCorrupt(f"committed checkpoint {path!r} is not a JSON object")
    return data


def _check_committed_head(
    sidecar: Mapping[str, Any], pending: Mapping[str, Any]
) -> None:
    """Ensure the sidecar head and the pending intent are the same transaction."""
    if int(sidecar.get("last_seq", 0) or 0) != int(pending["checkpoint_seq"]):
        raise ChainStateConflict(
            "pending intent seq does not match sidecar head seq; refusing to remove it"
        )
    if sidecar.get("last_checkpoint_hash") != pending["checkpoint_hash"]:
        raise ChainStateConflict(
            "pending intent hash does not match sidecar head hash; refusing to remove it"
        )
    sidecar_content = sidecar.get("last_content_digest")
    if not sidecar_content or sidecar_content != pending["content_digest"]:
        raise ChainStateConflict(
            "pending intent content digest does not match sidecar head; refusing to remove it"
        )
    sidecar_txn = sidecar.get("last_transaction_id")
    if not sidecar_txn or sidecar_txn != pending["transaction_id"]:
        raise ChainStateConflict(
            "pending intent transaction_id does not match sidecar head; "
            "refusing to remove it (ambiguous commit)"
        )
    head_path = sidecar.get("last_path") or pending["path"]
    head = _load_checkpoint_file(head_path)
    if int(head.get("checkpoint_seq", -1)) != int(pending["checkpoint_seq"]):
        raise ChainStateConflict(
            "committed checkpoint file seq does not match sidecar head"
        )
    if head.get("checkpoint_hash") != pending["checkpoint_hash"]:
        raise ChainStateConflict(
            "committed checkpoint file hash does not match sidecar head"
        )
    if head.get("content_digest") != pending["content_digest"]:
        raise ChainStateConflict(
            "committed checkpoint file content digest does not match sidecar head"
        )


# ---------------------------------------------------------------------------
# Recovery (mutating; call under state_lock)
# ---------------------------------------------------------------------------

def recover_commit_locked(
    state_path: str,
    pending_path: str,
    *,
    validate_candidate: CandidateValidator,
) -> dict[str, Any]:
    """Reconcile pending intent with the sidecar.  Caller must hold the lock.

    Returns a dict with ``outcome`` (``none``/``duplicate_pending``/
    ``adopted``/``discarded_missing_file``), the effective sidecar state and
    the pending intent (if still present).

    Ambiguity always raises; nothing is repaired heuristically.
    """
    sidecar = read_sidecar(state_path)
    pending = read_pending(pending_path)
    if pending is None:
        return {"outcome": "none", "state": sidecar, "pending": None}

    s_seq = int(sidecar.get("last_seq", 0) or 0)
    s_hash = sidecar.get("last_checkpoint_hash")
    j_seq = int(pending["checkpoint_seq"])
    j_hash = pending["checkpoint_hash"]
    j_prev = pending.get("prev_checkpoint_hash")
    j_content = pending["content_digest"]

    # Already committed, but the intent removal did not happen (crash after
    # the sidecar commit).  Only remove it when every identifier matches.
    if s_seq == j_seq and s_hash == j_hash:
        _check_committed_head(sidecar, pending)
        _remove_pending_strict(pending_path)
        return {"outcome": "duplicate_pending", "state": sidecar, "pending": None}

    if s_seq > j_seq:
        raise ChainStateConflict(
            f"pending seq {j_seq} is older than sidecar seq {s_seq}; "
            "refusing to resolve automatically"
        )
    if j_seq > s_seq + 1:
        raise ChainStateConflict(
            f"pending seq {j_seq} skips ahead of sidecar seq {s_seq}; "
            "chain gap is not recoverable automatically"
        )

    # Crash after the checkpoint file was published but before the sidecar
    # commit: the file must fully validate and link to the current head.
    if s_seq == j_seq - 1 and s_hash == j_prev:
        path = pending["path"]
        if not os.path.exists(path):
            # Never committed: the file was never published (or was removed).
            _remove_pending_strict(pending_path)
            return {
                "outcome": "discarded_missing_file",
                "state": sidecar,
                "pending": None,
            }
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except OSError as exc:
            raise ChainStateCorrupt(
                f"pending checkpoint file {path!r} cannot be read: {exc}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise ChainStateCorrupt(
                f"pending checkpoint file {path!r} is not valid JSON: {exc}"
            ) from exc
        if not isinstance(doc, dict):
            raise ChainStateCorrupt(f"pending checkpoint file {path!r} is not a JSON object")

        problems: list[str] = []
        if int(doc.get("checkpoint_seq", -1)) != j_seq:
            problems.append(f"checkpoint_seq {doc.get('checkpoint_seq')!r} != {j_seq}")
        if doc.get("checkpoint_hash") != j_hash:
            problems.append("checkpoint_hash does not match intent")
        if doc.get("prev_checkpoint_hash") != j_prev:
            problems.append("prev_checkpoint_hash does not match intent")
        if doc.get("content_digest") != j_content:
            problems.append("content_digest does not match intent")
        if problems:
            raise CheckpointCandidateInvalid(
                "pending checkpoint does not match its intent: " + "; ".join(problems)
            )

        ok, details = validate_candidate(doc)
        if not ok:
            raise CheckpointCandidateInvalid(
                f"pending checkpoint failed full validation: {details}"
            )

        new_state = _sidecar_state(pending, witness_mode=(doc.get("witness") or {}).get("mode"))
        atomic_write_json(state_path, new_state)
        _remove_pending_strict(pending_path)
        return {"outcome": "adopted", "state": new_state, "pending": None}

    # s_seq == j_seq - 1 but the predecessor hash differs, or any other
    # neighbouring combination: fork/conflict, never guess.
    raise ChainStateConflict(
        f"pending seq {j_seq} (prev {j_prev!r}) does not link to sidecar head "
        f"seq {s_seq} (hash {s_hash!r}); refusing to resolve automatically"
    )


# ---------------------------------------------------------------------------
# Commit (caller must hold the lock)
# ---------------------------------------------------------------------------

def commit_checkpoint_locked(
    state_path: str,
    pending_path: str,
    *,
    checkpoint: Mapping[str, Any],
    path: Optional[str],
    expected_seq: int,
    expected_prev_hash: Optional[str],
    export_outbox_record: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Commit an already-built checkpoint after re-checking the head.

    Order: re-read sidecar -> write intent -> publish checkpoint (no-clobber)
    -> write sidecar -> remove intent (best effort).  Any failure before the
    sidecar write leaves a recoverable pending intent.

    If ``export_outbox_record`` is supplied it is added to the sidecar's
    ``pending_exports`` list in the same atomic sidecar write as the checkpoint
    commit.  This makes "local checkpoint committed" and "external export job
    persisted" one commit point from the outbox's point of view: either both
    are visible after recovery or neither is.
    """
    sidecar = read_sidecar(state_path)
    cur_seq = int(sidecar.get("last_seq", 0) or 0)
    cur_hash = sidecar.get("last_checkpoint_hash")
    if (cur_seq, cur_hash) != (int(expected_seq) - 1, expected_prev_hash):
        raise ChainAdvanced(
            f"chain advanced before commit: expected seq={expected_seq - 1} "
            f"hash={str(expected_prev_hash)[:16]}..., found seq={cur_seq} "
            f"hash={str(cur_hash)[:16]}...; retry the export"
        )

    if read_pending(pending_path) is not None:
        raise ChainStateConflict(
            "a pending intent exists immediately before commit; refusing to write"
        )

    target = os.path.abspath(path) if path else default_checkpoint_path(
        state_path, checkpoint["checkpoint_hash"]
    )

    # Check the destination before creating the intent: a conflicting existing
    # file must not leave a recoverable intent behind.
    existing_identical = False
    if os.path.exists(target):
        try:
            with open(target, "r", encoding="utf-8") as fh:
                existing = json.load(fh)
        except OSError as exc:
            raise ChainStateConflict(
                f"checkpoint path {target!r} exists and cannot be read: {exc}"
            ) from exc
        if not isinstance(existing, dict) or existing != dict(checkpoint):
            raise ChainStateConflict(
                f"checkpoint path {target!r} exists with different content"
            )
        existing_identical = True

    intent = new_pending_intent(
        checkpoint_seq=expected_seq,
        checkpoint_hash=checkpoint["checkpoint_hash"],
        prev_checkpoint_hash=expected_prev_hash,
        content_digest=checkpoint["content_digest"],
        path=target,
        timestamp=checkpoint["timestamp"],
    )
    atomic_write_json(pending_path, intent)

    try:
        if not existing_identical:
            _publish_checkpoint(target, checkpoint)

        new_state = _sidecar_state(
            intent,
            witness_mode=(checkpoint.get("witness") or {}).get("mode"),
        )
        # Preserve chain-level administrative metadata across a reset
        # (reset_at / reset_reason / previous_sidecar_backup) when the commit
        # follows a genesis record.
        for key in ("reset_at", "reset_reason", "previous_sidecar_backup"):
            if key in sidecar:
                new_state[key] = sidecar[key]

        pending_exports = list(sidecar.get("pending_exports") or [])
        if export_outbox_record is not None:
            outbox = dict(export_outbox_record)
            txid = outbox.get("transaction_id")
            if not isinstance(txid, str) or not txid:
                raise ChainStateConflict(
                    "export outbox record requires a non-empty transaction_id"
                )
            if any(
                isinstance(item, Mapping)
                and item.get("transaction_id") == txid
                for item in pending_exports
            ):
                raise ChainStateConflict(
                    f"duplicate pending export transaction_id {txid!r}"
                )
            pending_exports.append(outbox)
        if pending_exports:
            new_state["pending_exports"] = pending_exports

        _write_sidecar(state_path, new_state)
    except BaseException:
        # The intent stays on purpose: recovery can adopt the fully written
        # checkpoint or discard it if the file was never published.
        raise

    _remove_pending(pending_path)  # best effort; duplicate recovery is idempotent
    return {"state": dict(new_state), "path": target, "transaction_id": intent["transaction_id"]}


# ---------------------------------------------------------------------------
# Explicit administrative reset (mutating; call under state_lock or via helper)
# ---------------------------------------------------------------------------

def _backup_file(path: str) -> str:
    target = os.path.abspath(path)
    with open(target, "rb") as fh:
        data = fh.read()
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    backup = (
        f"{target}.bak-{stamp}-{uuid.uuid4().hex[:8]}"
    )
    atomic_write_bytes(backup, data)
    return backup


def reset_chain_locked(
    state_path: str,
    *,
    reason: str = "explicit reset_chain",
    backup: bool = True,
) -> dict[str, Any]:
    """Create a fresh genesis sidecar, backing up the old one.

    Refuses while a pending intent exists.  Existing checkpoint files are not
    deleted or modified; they simply stop being referenced by the new genesis.
    """
    pending_path = default_pending_path(state_path)
    if read_pending(pending_path) is not None:
        raise ChainStateConflict(
            "refusing reset_chain: pending intent exists; resolve it first"
        )

    # A reset must not silently discard queued external-anchor exports: they
    # are the durable bridge between the old chain and the outside world.
    sidecar = read_sidecar(state_path)
    pending_exports = sidecar.get("pending_exports") or []
    if pending_exports:
        raise ChainStateConflict(
            "refusing reset_chain: "
            f"{len(pending_exports)} pending external export(s) exist; "
            "reconcile them first"
        )

    backup_path = None
    if backup and os.path.exists(state_path):
        backup_path = _backup_file(state_path)

    now = _utc_now()
    genesis: dict[str, Any] = {
        "schema_version": COMMIT_SCHEMA_VERSION,
        "last_seq": 0,
        "last_checkpoint_hash": None,
        "last_content_digest": None,
        "last_timestamp": None,
        "last_path": None,
        "last_transaction_id": None,
        "reset_at": now,
        "reset_reason": reason,
        "previous_sidecar_backup": backup_path,
        "updated_at": now,
    }
    atomic_write_json(state_path, genesis)
    return genesis


def reset_chain_state(
    state_path: str,
    *,
    reason: str = "explicit reset_chain",
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Administrative reset with backup.  Acquires the commit lock."""
    with state_lock(state_path, timeout=timeout):
        return reset_chain_locked(state_path, reason=reason)


def recover_chain_state(
    state_path: str,
    *,
    validate_candidate: CandidateValidator,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Explicit, mutating recovery.  Acquires the commit lock.

    This is intentionally separate from verification.  Callers that only want
    to inspect a chain must use ``verify_checkpoint_chain`` instead.
    """
    with state_lock(state_path, timeout=timeout):
        return recover_commit_locked(
            state_path,
            default_pending_path(state_path),
            validate_candidate=validate_candidate,
        )