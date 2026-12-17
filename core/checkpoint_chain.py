"""
Chained, timestamped external checkpoints for GhostAudit V9.

Checkpoint format (version 2)
----------------------------
A v2 checkpoint contains the classic V7 fields (``seq``, ``root``,
``entry_chain``, ``anchor_chain``, ``timestamp``, ``key_version``, ``mac``)
plus:

``checkpoint_version``
    Integer format version (currently 2).

``evolve_counter`` / ``evolve_sha256``
    Key-evolve counter and SHA-256 of the current ``.evolve`` hash chain.
    These bind the checkpoint to the external state file.

``content_digest``
    SHA-256 over the canonical JSON of the content fields (everything except
    the witness and the two chain hashes).  The RFC 3161 timestamp MUST
    imprint this value, so the TSA proves existence of exactly this content.

``checkpoint_seq`` / ``prev_checkpoint_hash``
    Sequence number in the local checkpoint chain and the hash of the
    previous checkpoint.  The first checkpoint has seq 1 and ``None``.

``checkpoint_hash``
    SHA-256 over the content fields, ``prev_checkpoint_hash`` and the SHA-256
    of the attached TST DER.  It is a public (non-keyed) hash so any verifier
    can recompute it and detect insertion/removal/substitution in a sequence.

``witness``
    The external witness: original base64 TST DER (``ts_der``), certificate
    chain PEM, TSA URL, genTime, policy, serial, subjects, the bound digest
    and the verification result.  ``witness.mode`` is one of:

    ``"tsa"``
        The checkpoint content digest was timestamped by a trusted TSA.
        Strongest binding: proves the exact checkpoint content existed at
        ``genTime``.

    ``"evolve_fallback"``
        No TSA was reachable for the content digest, but a previously
        confirmed timestamp for the ``.evolve`` digest exists.  This proves
        the evolve file existed at that time, NOT the checkpoint content;
        ``tsa_scope`` is ``"evolve"`` and the result is weaker.

    ``"none"``
        No witness (offline export).  Structurally valid, but not externally
        backed (``backed`` is false).

Security caveats
----------------
* A TSA timestamp proves only that a digest existed at a point in time.  It
  does not prove that the digest is the *current* database state.  Verifiers
  must compare the checkpoint with the current DB separately; that check is
  reported as ``current_match`` and deliberately NOT part of ``valid`` so
  historical checkpoints remain verifiable forever.
* ``checkpoint_hash`` is a public hash chain, not a MAC.  It detects
  tampering/reordering/removal as long as at least one honest checkpoint in
  the sequence is available.  Field-level forgery still requires the V7
  HMAC key (``mac``).
* The local chain head lives in ``<db>.checkpoint_chain.json`` (derived from
  the evolve path).  It is coordination state, not an external anchor; store
  exported checkpoints (and their hashes) somewhere independent.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import tempfile
import datetime as _dt
from typing import Any, Mapping, Sequence

from core.checkpoint_witness import verify_timestamp_token

CHECKPOINT_VERSION = 2
VERSION_STRING = "2.0"

# Fields covered by content_digest.  Witness and chain hashes are excluded so
# the TST can imprint the digest before the token is attached.
CONTENT_FIELDS: tuple[str, ...] = (
    "ghost_audit_checkpoint",
    "checkpoint_version",
    "version",
    "seq",
    "root",
    "entry_chain",
    "anchor_chain",
    "timestamp",
    "key_version",
    "mac",
    "evolve_counter",
    "evolve_sha256",
)

_REQUIRED_FIELDS: tuple[str, ...] = (
    "ghost_audit_checkpoint",
    "checkpoint_version",
    "seq",
    "root",
    "entry_chain",
    "anchor_chain",
    "timestamp",
    "key_version",
    "mac",
    "evolve_counter",
    "evolve_sha256",
    "content_digest",
    "checkpoint_seq",
    "prev_checkpoint_hash",
    "checkpoint_hash",
    "witness",
    "witness_mac",
)


def canonical_json(obj: Any) -> str:
    """Deterministic JSON (sorted keys, compact separators)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def compute_content_digest(doc: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical content fields of a v2 checkpoint."""
    payload = {key: doc[key] for key in CONTENT_FIELDS if key in doc}
    return _sha256_hex(canonical_json(payload))


def compute_witness_mac(witness: Mapping[str, Any], k_hmac: bytes) -> str:
    """Keyed MAC over the witness block (detects witness stripping/modification)."""
    return hmac.new(
        k_hmac, canonical_json(witness).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def compute_checkpoint_hash(doc: Mapping[str, Any]) -> str:
    """Public hash linking a checkpoint to its predecessor and TST.

    The hash covers the content fields, ``prev_checkpoint_hash``, the witness
    MAC and the SHA-256 of the attached TST DER, so swapping in a different
    valid token for the same content also breaks the chain.
    """
    payload = {key: doc[key] for key in CONTENT_FIELDS if key in doc}
    payload["prev_checkpoint_hash"] = doc.get("prev_checkpoint_hash")
    payload["witness_mac"] = doc.get("witness_mac")
    witness = doc.get("witness") or {}
    payload["witness_tst_der_sha256"] = witness.get("tst_der_sha256")
    return _sha256_hex(canonical_json(payload))


def build_checkpoint_v2(
    base: Mapping[str, Any],
    *,
    evolve_counter: int,
    evolve_sha256: str | None,
    checkpoint_seq: int,
    prev_checkpoint_hash: str | None,
    witness: Mapping[str, Any] | None,
    witness_mac: str | None = None,
) -> dict[str, Any]:
    """Assemble a v2 document from the V7 base checkpoint and a witness.

    ``base`` must already contain the V7 fields (``seq``, ``root``, ... and
    its ``mac``).  The content digest is computed over the content fields and
    the checkpoint hash over content + predecessor + witness MAC/TST hash.
    """
    doc: dict[str, Any] = dict(base)
    doc["checkpoint_version"] = CHECKPOINT_VERSION
    doc["version"] = VERSION_STRING
    doc["evolve_counter"] = int(evolve_counter)
    doc["evolve_sha256"] = evolve_sha256
    doc["witness"] = dict(witness) if witness else empty_witness()
    doc["witness_mac"] = witness_mac
    doc["checkpoint_seq"] = int(checkpoint_seq)
    doc["prev_checkpoint_hash"] = prev_checkpoint_hash
    doc["content_digest"] = compute_content_digest(doc)
    doc["checkpoint_hash"] = compute_checkpoint_hash(doc)
    return doc


def empty_witness() -> dict[str, Any]:
    return {
        "mode": "none",
        "ts_der": None,
        "tst_der_sha256": None,
        "cert_chain_pem": None,
        "tsa_url": None,
        "gen_time_iso": None,
        "policy_id": None,
        "serial_number": None,
        "signer_subject": None,
        "root_subject": None,
        "bound_digest": None,
        "tsa_scope": None,
        "tsa_ok": None,
        "verification": None,
    }


def _no_witness() -> dict[str, Any]:
    return empty_witness()


def _b64_decode(value: str | None) -> bytes | None:
    if not value:
        return None
    import base64

    try:
        return base64.b64decode(value, validate=True)
    except Exception:
        return None


def _v1_mac(doc: Mapping[str, Any], k_hmac: bytes) -> str:
    seq = int(doc["seq"])
    root = str(doc["root"])
    entry_chain = str(doc["entry_chain"])
    anchor_chain = str(doc["anchor_chain"])
    timestamp = str(doc["timestamp"])
    key_version = int(doc["key_version"])
    mac_payload = (
        struct.pack(">I", seq)
        + root.encode("utf-8")
        + bytes.fromhex(entry_chain)
        + bytes.fromhex(anchor_chain)
        + timestamp.encode("utf-8")
        + struct.pack(">I", key_version)
    )
    return hmac.new(k_hmac, mac_payload, hashlib.sha256).hexdigest()


def verify_v2_checkpoint(
    doc: Mapping[str, Any],
    *,
    k_hmac: bytes,
    trusted_roots_pem: Sequence[bytes | str] | None = None,
    expected_prev_hash: str | None = None,
    expected_seq: int | None = None,
    current_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify one v2 checkpoint.

    ``valid`` means: structure, content digest, checkpoint hash, V7 MAC,
    predecessor link and (when a witness is attached) the TSA/TSA-chain
    verification all pass.  A missing witness (``mode="none"``) leaves
    ``tsa_ok=None`` and ``backed=False`` but does not by itself invalidate
    the document.

    ``current_match`` is computed separately from ``current_state`` (dict with
    ``seq``, ``root``, ``entry_chain``, ``anchor_chain``) and intentionally
    not folded into ``valid``: a checkpoint from the past stays valid after
    the database moves on.
    """
    details: list[str] = []
    result: dict[str, Any] = {
        "valid": False,
        "mac_valid": False,
        "content_digest_ok": False,
        "checkpoint_hash_ok": False,
        "chain_link_ok": False,
        "witness_mac_ok": False,
        "tsa_ok": None,
        "tsa_scope": None,
        "backed": False,
        "current_match": None,
        "seq": None,
        "checkpoint_seq": None,
        "content_digest": None,
        "checkpoint_hash": None,
        "gen_time_iso": None,
        "witness_mode": None,
        "details": "",
    }

    if not isinstance(doc, Mapping) or doc.get("ghost_audit_checkpoint") is not True:
        result["details"] = "Not a GhostAudit checkpoint"
        return result
    if doc.get("checkpoint_version") != CHECKPOINT_VERSION:
        result["details"] = (
            f"Unsupported checkpoint_version {doc.get('checkpoint_version')!r}; "
            f"expected {CHECKPOINT_VERSION}"
        )
        return result

    missing = [key for key in _REQUIRED_FIELDS if key not in doc]
    if missing:
        result["details"] = "Missing v2 fields: " + ", ".join(missing)
        return result

    result["seq"] = doc.get("seq")
    result["checkpoint_seq"] = doc.get("checkpoint_seq")
    result["content_digest"] = doc.get("content_digest")
    result["checkpoint_hash"] = doc.get("checkpoint_hash")

    # 1) Content digest and public chain hash.
    try:
        result["content_digest_ok"] = (
            compute_content_digest(doc) == str(doc["content_digest"])
        )
    except Exception:
        result["content_digest_ok"] = False
    try:
        result["checkpoint_hash_ok"] = (
            compute_checkpoint_hash(doc) == str(doc["checkpoint_hash"])
        )
    except Exception:
        result["checkpoint_hash_ok"] = False

    # 2) V7 MAC over the original fields.
    try:
        expected_mac = _v1_mac(doc, k_hmac)
        result["mac_valid"] = hmac.compare_digest(str(doc["mac"]), expected_mac)
    except Exception:
        result["mac_valid"] = False

    # 3) Predecessor / sequence linkage.
    chain_ok: bool | None = True
    if expected_seq is not None and doc.get("checkpoint_seq") != expected_seq:
        chain_ok = False
        details.append(
            f"checkpoint_seq {doc.get('checkpoint_seq')!r} != expected {expected_seq}"
        )
    if expected_prev_hash is not None:
        if not hmac.compare_digest(
            str(doc.get("prev_checkpoint_hash")), str(expected_prev_hash)
        ):
            chain_ok = False
            details.append("prev_checkpoint_hash does not match predecessor")
    elif doc.get("prev_checkpoint_hash") is None:
        if doc.get("checkpoint_seq") != 1:
            chain_ok = False
            details.append(
                f"genesis checkpoint has seq {doc.get('checkpoint_seq')!r}, expected 1"
            )
    else:
        # No predecessor supplied: the document is internally consistent but
        # its position in the chain is not anchored.  Report this separately
        # instead of failing the cryptographic verification.
        chain_ok = None
        details.append(
            "predecessor not supplied; chain position not anchored "
            "(pass previous_checkpoint or use verify_checkpoint_chain())"
        )
    result["chain_link_ok"] = chain_ok

    # 4) Witness / TSA.
    witness = doc.get("witness") or {}
    mode = witness.get("mode")

    # 4b) Keyed MAC over the witness block.  This catches witness
    #     stripping/modification even if an attacker recomputes the public
    #     checkpoint hash (they cannot forge the MAC without the key).
    try:
        expected_witness_mac = compute_witness_mac(witness, k_hmac)
        witness_ok = hmac.compare_digest(
            str(doc.get("witness_mac") or ""), expected_witness_mac
        )
    except Exception:
        witness_ok = False
    result["witness_mac_ok"] = witness_ok
    result["witness_mode"] = mode
    tsa_ok: bool | None = None
    tsa_scope: str | None = None
    if mode == "tsa":
        tsa_scope = "checkpoint"
        ts_der = _b64_decode(witness.get("ts_der"))
        if ts_der is None:
            tsa_ok = False
            details.append("witness.ts_der is missing or not valid base64")
        else:
            ts_hash = _sha256_hex(ts_der)
            if witness.get("tst_der_sha256") != ts_hash:
                tsa_ok = False
                details.append("witness.tst_der_sha256 does not match ts_der")
            elif witness.get("bound_digest") != doc["content_digest"]:
                tsa_ok = False
                details.append("witness is not bound to the checkpoint content digest")
            else:
                verification = verify_timestamp_token(
                    ts_der, str(doc["content_digest"]), trusted_roots_pem
                )
                tsa_ok = bool(verification["valid"])
                result["gen_time_iso"] = verification.get("gen_time_iso")
                if not tsa_ok:
                    details.append(
                        "TSA verification failed: " + str(verification.get("error"))
                    )
    elif mode == "evolve_fallback":
        tsa_scope = "evolve"
        bound = witness.get("bound_digest")
        if bound != doc.get("evolve_sha256"):
            tsa_ok = False
            details.append("evolve fallback witness is not bound to evolve_sha256")
        else:
            ts_der = _b64_decode(witness.get("ts_der"))
            if ts_der is None:
                tsa_ok = False
                details.append("witness.ts_der is missing or not valid base64")
            else:
                verification = verify_timestamp_token(
                    ts_der, str(doc["evolve_sha256"]), trusted_roots_pem
                )
                tsa_ok = bool(verification["valid"])
                result["gen_time_iso"] = verification.get("gen_time_iso")
                if not tsa_ok:
                    details.append(
                        "TSA verification failed: " + str(verification.get("error"))
                    )
    elif mode == "none":
        tsa_ok = None
        tsa_scope = None
        details.append("no TSA witness (offline export; not externally backed)")
    else:
        tsa_ok = False
        details.append(f"unknown witness mode: {mode!r}")

    result["tsa_ok"] = tsa_ok
    result["tsa_scope"] = tsa_scope
    result["backed"] = tsa_ok is True

    # 5) Optional current-state comparison (reported separately).
    if current_state is not None:
        try:
            result["current_match"] = bool(
                int(doc["seq"]) == int(current_state["seq"])
                and str(doc["root"]) == str(current_state["root"])
                and str(doc["entry_chain"]) == str(current_state["entry_chain"])
                and str(doc["anchor_chain"]) == str(current_state["anchor_chain"])
            )
        except Exception:
            result["current_match"] = False
            details.append("current_state comparison failed")

    result["valid"] = bool(
        result["content_digest_ok"]
        and result["checkpoint_hash_ok"]
        and result["mac_valid"]
        and result["chain_link_ok"] is not False
        and result["witness_mac_ok"]
        and tsa_ok is not False
    )
    if not result["valid"]:
        if not details:
            details.append("checkpoint verification failed")
    result["details"] = "; ".join(details) if details else "OK"
    return result


def verify_checkpoint_chain(
    documents: Sequence[Mapping[str, Any] | str],
    *,
    k_hmac: bytes,
    trusted_roots_pem: Sequence[bytes | str] | None = None,
    expected_prev_hash: str | None = None,
    current_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify an ordered (oldest → newest) chain of v2 checkpoints.

    Detects gaps, removals, reordering and substitution through the public
    hash linkage.  ``current_state`` is compared only with the head and is
    reported separately (``current_match``).
    """
    loaded: list[Mapping[str, Any]] = []
    for item in documents:
        if isinstance(item, (str, bytes, os.PathLike)):
            with open(item, "r", encoding="utf-8") as fh:
                loaded.append(json.load(fh))
        else:
            loaded.append(item)

    errors: list[str] = []
    if not loaded:
        return {"valid": False, "checkpoint_count": 0, "errors": ["empty chain"]}

    try:
        loaded.sort(key=lambda doc: int(doc.get("checkpoint_seq", 0)))
    except Exception:
        return {"valid": False, "checkpoint_count": len(loaded), "errors": ["chain is not sortable by checkpoint_seq"]}

    seqs = [int(doc.get("checkpoint_seq", -1)) for doc in loaded]
    if len(set(seqs)) != len(seqs):
        errors.append("duplicate checkpoint_seq values in chain")

    prev_hash: str | None = expected_prev_hash
    prev_seq: int | None = None
    current_match: bool | None = None
    head_hash: str | None = None
    results: list[dict[str, Any]] = []

    for index, doc in enumerate(loaded):
        expected_seq = None if prev_seq is None else prev_seq + 1
        if prev_hash is None and int(doc.get("checkpoint_seq", 0)) != 1:
            errors.append(
                f"checkpoint {index + 1}: chain does not start at genesis "
                f"(seq={doc.get('checkpoint_seq')})"
            )
        result = verify_v2_checkpoint(
            doc,
            k_hmac=k_hmac,
            trusted_roots_pem=trusted_roots_pem,
            expected_prev_hash=prev_hash,
            expected_seq=expected_seq,
            current_state=current_state if index == len(loaded) - 1 else None,
        )
        if not result["valid"]:
            errors.append(f"checkpoint {index + 1} (seq {doc.get('checkpoint_seq')}): {result['details']}")
        current_match = result["current_match"]
        head_hash = doc.get("checkpoint_hash")
        results.append(result)
        prev_hash = doc.get("checkpoint_hash")
        prev_seq = doc.get("checkpoint_seq")

    return {
        "valid": not errors,
        "checkpoint_count": len(loaded),
        "current_match": current_match,
        "head_checkpoint_hash": head_hash,
        "errors": errors,
        "checkpoints": results,
    }


# ---------------------------------------------------------------------------
# Local chain-head sidecar
# ---------------------------------------------------------------------------

def default_chain_state_path(evolve_path: str | None) -> str | None:
    """``<db>.evolve`` → ``<db>.checkpoint_chain.json``."""
    if not evolve_path:
        return None
    root, _ = os.path.splitext(evolve_path)
    return root + ".checkpoint_chain.json"


def read_chain_state(path: str) -> dict[str, Any]:
    """Legacy tolerant reader (not used by the V9.14 commit protocol).

    New code should use :mod:`core.checkpoint_commit` (``read_sidecar`` is
    strict and raises on corruption; recovery belongs to the commit protocol).
    This helper deliberately returns ``{}`` for a missing/corrupt sidecar for
    backwards compatibility and must not be used to decide whether a chain
    exists.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def write_chain_state(path: str, state: Mapping[str, Any]) -> None:
    """Legacy atomic writer (not used by the V9.14 commit protocol).

    Prefer :mod:`core.checkpoint_commit``.atomic_write_json`` / the commit
    functions, which add schema versions, transaction ids and fsync handling.
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".checkpoint_chain.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dict(state), fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def update_chain_state(
    path: str,
    *,
    checkpoint_hash: str,
    checkpoint_seq: int,
    timestamp: str,
) -> dict[str, Any]:
    """Legacy read-modify-write of the chain head; returns the new state.

    Not used by ``GhostAuditInterceptor.export_checkpoint()`` (that path uses
    :mod:`core.checkpoint_commit` and writes schema/tx-id/fsync metadata).
    Kept for backwards compatibility only.
    """
    state = read_chain_state(path)
    new_state = {
        "last_checkpoint_hash": checkpoint_hash,
        "last_seq": int(checkpoint_seq),
        "last_timestamp": timestamp,
        "updated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
    }
    write_chain_state(path, new_state)
    return new_state