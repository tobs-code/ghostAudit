"""
Chained, timestamped external checkpoints for GhostAudit V9.

Checkpoint format (version 3)
----------------------------
A v3 checkpoint contains the classic V7 fields (``seq``, ``root``,
``entry_chain``, ``anchor_chain``, ``timestamp``, ``key_version``, ``mac``)
plus:

``checkpoint_version``
    Integer format version (currently 3; legacy v2 is rejected by default
    because it has no keyed metadata binding).

``evolve_counter`` / ``evolve_sha256``
    Key-evolve counter and SHA-256 of the current ``.evolve`` hash chain.
    These bind the checkpoint to the external state file.

``database_id`` / ``carrier_schema_version`` / ``key_id``
    Security-relevant metadata.  All are covered by the public content digest
    **and** by the keyed ``metadata_mac``.

``content_digest``
    SHA-256 over the canonical JSON of the content fields (including
    ``checkpoint_seq`` and ``prev_checkpoint_hash`` for v3).  The RFC 3161
    timestamp MUST imprint this value, so the TSA proves existence of exactly
    this content and its sequence position.

``checkpoint_seq`` / ``prev_checkpoint_hash``
    Sequence number in the local checkpoint chain and the hash of the
    previous checkpoint.  The first checkpoint has seq 1 and ``None``.

``metadata_mac``
    HMAC-SHA256 with a purpose-derived subkey of ``k_hmac`` over the canonical
    JSON of all authenticated checkpoint metadata (content fields, chain
    position, identity/schema fields and ``witness_mac``).  A public hash alone
    is not sufficient to authenticate metadata against a keyless attacker
    (R-02).  ``witness_mac`` and ``record_mac`` use their own domain-separated
    subkeys (see ``derive_mac_key``), so a MAC from one purpose cannot be
    replayed as another.

``checkpoint_hash``
    SHA-256 over the content fields, ``prev_checkpoint_hash``,
    ``metadata_mac`` and the SHA-256 of the attached TST DER.  It is a
    public (non-keyed) hash so any verifier can recompute it and detect
    insertion/removal/substitution in a sequence; the keyed metadata binding
    is provided by ``metadata_mac``.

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
* ``checkpoint_hash`` is a public hash chain, not a MAC.  Field-level
  forgery of v3 metadata requires the HMAC key because of ``metadata_mac``;
  legacy v2 checkpoints are rejected unless explicitly accepted by a caller
  that understands their unauthenticated metadata limitation.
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

CHECKPOINT_VERSION = 3
VERSION_STRING = "3.0"
LEGACY_CHECKPOINT_VERSION = 2
LEGACY_VERSION_STRING = "2.0"

# Fields covered by content_digest.  Witness and chain hashes are excluded so
# the TST can imprint the digest before the token is attached.
_CONTENT_FIELDS_BASE: tuple[str, ...] = (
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
    # Optional identity/schema binding added for external anchors.  Older
    # checkpoints that lack these keys keep their original content digest
    # because compute_content_digest() only hashes keys present in the doc.
    "database_id",
    "carrier_schema_version",
    # Fingerprint of the HMAC key used for this checkpoint (not the key
    # itself).  Allows verifiers to select the right archived key after a
    # master-key rotation and keeps old external checkpoints verifiable.
    "key_id",
)
# Legacy v2 content digest intentionally excluded chain position fields.
CONTENT_FIELDS_V2: tuple[str, ...] = _CONTENT_FIELDS_BASE
# v3 binds the chain position and all metadata into the content digest too,
# so a TSA token also protects checkpoint_seq and prev_checkpoint_hash.
CONTENT_FIELDS: tuple[str, ...] = _CONTENT_FIELDS_BASE + (
    "checkpoint_seq",
    "prev_checkpoint_hash",
)

# Fields keyed-MACed by metadata_mac.  Everything security-relevant except
# the two derived hashes is included; witness_mac binds the witness block.
METADATA_MAC_FIELDS: tuple[str, ...] = (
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
    "database_id",
    "carrier_schema_version",
    "key_id",
    "content_digest",
    "checkpoint_seq",
    "prev_checkpoint_hash",
    "witness_mac",
)

_REQUIRED_FIELDS_COMMON: tuple[str, ...] = (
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
_REQUIRED_FIELDS_V2: tuple[str, ...] = _REQUIRED_FIELDS_COMMON
# v3 fixes the complete field set.  Every authenticated metadata field is
# mandatory (present with a defined type), unknown top-level fields are
# rejected, and missing fields are never treated as JSON null.
_REQUIRED_FIELDS: tuple[str, ...] = _REQUIRED_FIELDS_COMMON + (
    "ghost_audit_checkpoint",
    "checkpoint_version",
    "version",
    "database_id",
    "carrier_schema_version",
    "key_id",
    "metadata_mac",
)
_ALLOWED_FIELDS_V3: frozenset[str] = frozenset(
    set(_REQUIRED_FIELDS) | set(METADATA_MAC_FIELDS) | {"witness"}
)


def canonical_json(obj: Any) -> str:
    """Deterministic JSON (sorted keys, compact separators, UTF-8).

    ``allow_nan=False`` keeps the encoding strictly RFC 8259 compliant so
    non-finite floats can never create an ambiguous MAC input.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def loads_strict(text: str) -> Any:
    """Parse JSON rejecting duplicate object keys and NaN/Infinity.

    MAC verification operates on parsed values; ambiguous JSON (duplicate
    keys interpreted differently by different parsers, or non-standard
    numeric constants) must never enter the verification path.
    """
    def _no_duplicate_keys(pairs):
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON object key {key!r}")
            obj[key] = value
        return obj

    def _reject_constant(value):
        raise ValueError(f"non-finite JSON number constant {value!r} is not allowed")

    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_constant,
    )


def load_json_file_strict(path: str | os.PathLike[str]) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return loads_strict(fh.read())


def derive_mac_key(k_hmac: bytes, purpose: bytes | str) -> bytes:
    """Derive a purpose-specific subkey from the master ``k_hmac`` key.

    ``metadata_mac``, ``witness_mac`` and the external ``record_mac`` MUST NOT
    use the same raw key directly: each purpose gets an independent HMAC-SHA256
    subkey so a MAC from one protocol cannot be replayed as another.
    """
    if not isinstance(k_hmac, (bytes, bytearray)) or not k_hmac:
        raise ValueError("k_hmac must be non-empty bytes")
    if isinstance(purpose, str):
        purpose = purpose.encode("utf-8")
    if not isinstance(purpose, (bytes, bytearray)) or not purpose:
        raise ValueError("MAC key purpose must be a non-empty label")
    return hmac.new(
        bytes(k_hmac),
        b"ghostaudit-mac-key\x00" + bytes(purpose),
        hashlib.sha256,
    ).digest()


def _validate_v3_schema(doc: Mapping[str, Any]) -> list[str]:
    """Validate the closed v3 field set and unambiguous field types."""
    errors: list[str] = []
    unknown = sorted(set(doc) - _ALLOWED_FIELDS_V3)
    if unknown:
        errors.append("unknown checkpoint fields: " + ", ".join(unknown))
    if doc.get("version") != VERSION_STRING:
        errors.append(
            f"version must be {VERSION_STRING!r}, got {doc.get('version')!r}"
        )
    for field in ("seq", "key_version", "evolve_counter", "carrier_schema_version"):
        value = doc.get(field)
        if type(value) is not int or value < 0:
            errors.append(f"{field} must be a non-negative integer")
    cp_seq = doc.get("checkpoint_seq")
    if type(cp_seq) is not int or cp_seq < 1:
        errors.append("checkpoint_seq must be a positive integer")
    for field in (
        "root",
        "entry_chain",
        "anchor_chain",
        "timestamp",
        "mac",
        "content_digest",
        "checkpoint_hash",
        "witness_mac",
        "metadata_mac",
        "database_id",
        "key_id",
    ):
        value = doc.get(field)
        if not isinstance(value, str) or not value:
            errors.append(f"{field} must be a non-empty string")
    evolve_sha256 = doc.get("evolve_sha256")
    if not (evolve_sha256 is None or isinstance(evolve_sha256, str)):
        errors.append("evolve_sha256 must be a string or null")
    prev_hash = doc.get("prev_checkpoint_hash")
    if not (
        prev_hash is None
        or (isinstance(prev_hash, str) and bool(prev_hash))
    ):
        errors.append("prev_checkpoint_hash must be a non-empty string or null")
    if not isinstance(doc.get("witness"), Mapping):
        errors.append("witness must be an object")
    return errors


def _sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def key_id_for(k_hmac: bytes) -> str:
    """Public fingerprint identifying an HMAC verification key.

    The fingerprint is domain-separated so it cannot be confused with any
    other hash of the key.  It is safe to publish alongside a checkpoint and
    lets offline/rotation-aware verifiers pick the archived key that signed a
    given checkpoint.
    """
    if not isinstance(k_hmac, (bytes, bytearray)) or not k_hmac:
        raise ValueError("k_hmac must be non-empty bytes")
    return _sha256_hex(b"ghostaudit-checkpoint-key-id\x00" + bytes(k_hmac))[:32]


def compute_content_digest(doc: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical content fields of a checkpoint.

    v2 documents keep their legacy field set; v3 binds the chain position too.
    """
    fields = (
        CONTENT_FIELDS_V2
        if doc.get("checkpoint_version") == LEGACY_CHECKPOINT_VERSION
        else CONTENT_FIELDS
    )
    payload = {key: doc[key] for key in fields if key in doc}
    return _sha256_hex(canonical_json(payload))


def compute_witness_mac(witness: Mapping[str, Any], k_hmac: bytes) -> str:
    """Keyed MAC over the witness block (detects witness stripping/modification).

    Uses a domain-separated subkey (purpose ``witness-v1``).  This is the v3
    derivation.
    """
    key = derive_mac_key(k_hmac, b"witness-v1")
    return hmac.new(
        key, canonical_json(witness).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def compute_witness_mac_v2_legacy(witness: Mapping[str, Any], k_hmac: bytes) -> str:
    """Legacy v2 witness MAC derivation (raw key, no domain separation).

    Accepted **only** for legacy v2 checkpoints with ``allow_legacy_v2=True``.
    Keeping the legacy derivation separate from the v3 derivation also blocks
    a keyless downgrade of a v3 document to the legacy verification path: the
    v3 ``witness_mac`` does not verify under the legacy derivation.
    """
    return hmac.new(
        k_hmac, canonical_json(witness).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def compute_metadata_mac(doc: Mapping[str, Any], k_hmac: bytes) -> str:
    """Keyed MAC over all security-relevant checkpoint metadata (v3).

    A public content/chain hash alone cannot authenticate metadata against a
    keyless attacker who can recompute public hashes.  This MAC covers the
    content fields, identity/schema metadata, chain position and the witness
    MAC.  Derived hashes (``content_digest``/``checkpoint_hash``) are
    recomputed and checked separately.  Uses a domain-separated subkey
    (purpose ``checkpoint-metadata-v3``).  Only exactly present keys are
    included, so a missing field is distinct from an explicit JSON null.
    """
    key = derive_mac_key(k_hmac, b"checkpoint-metadata-v3")
    payload = {key: doc[key] for key in METADATA_MAC_FIELDS if key in doc}
    return hmac.new(
        key, canonical_json(payload).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def compute_checkpoint_hash(doc: Mapping[str, Any]) -> str:
    """Public hash linking a checkpoint to its predecessor and TST.

    The hash covers the content fields, ``prev_checkpoint_hash``, the witness
    MAC and the SHA-256 of the attached TST DER, so swapping in a different
    valid token for the same content also breaks the chain.  For v3 the
    keyed ``metadata_mac`` is included as well.
    """
    fields = (
        CONTENT_FIELDS_V2
        if doc.get("checkpoint_version") == LEGACY_CHECKPOINT_VERSION
        else CONTENT_FIELDS
    )
    payload = {key: doc[key] for key in fields if key in doc}
    payload["prev_checkpoint_hash"] = doc.get("prev_checkpoint_hash")
    payload["witness_mac"] = doc.get("witness_mac")
    witness = doc.get("witness") or {}
    payload["witness_tst_der_sha256"] = witness.get("tst_der_sha256")
    if doc.get("checkpoint_version") == CHECKPOINT_VERSION:
        payload["metadata_mac"] = doc.get("metadata_mac")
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
    """Assemble a legacy v2 document (no keyed metadata binding).

    ``witness_mac`` for a v2 document must be computed with
    :func:`compute_witness_mac_v2_legacy`; new checkpoints must use v3.
    """
    doc: dict[str, Any] = dict(base)
    doc["checkpoint_version"] = LEGACY_CHECKPOINT_VERSION
    doc["version"] = LEGACY_VERSION_STRING
    doc["evolve_counter"] = int(evolve_counter)
    doc["evolve_sha256"] = evolve_sha256
    doc["witness"] = dict(witness) if witness else empty_witness()
    doc["witness_mac"] = witness_mac
    doc["checkpoint_seq"] = int(checkpoint_seq)
    doc["prev_checkpoint_hash"] = prev_checkpoint_hash
    doc["content_digest"] = compute_content_digest(doc)
    doc["checkpoint_hash"] = compute_checkpoint_hash(doc)
    return doc


def build_checkpoint_v3(
    base: Mapping[str, Any],
    *,
    evolve_counter: int,
    evolve_sha256: str | None,
    checkpoint_seq: int,
    prev_checkpoint_hash: str | None,
    witness: Mapping[str, Any] | None,
    witness_mac: str | None,
    k_hmac: bytes,
    content_digest: str | None = None,
) -> dict[str, Any]:
    """Assemble a v3 document with keyed metadata authentication.

    Binding order: content_digest (public, TSA-bound; includes chain
    position) -> witness -> witness_mac (keyed) -> metadata_mac (keyed over
    all metadata) -> checkpoint_hash (public chain hash over metadata_mac).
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
    if content_digest is not None and doc["content_digest"] != content_digest:
        raise ValueError(
            "content digest changed while assembling checkpoint "
            "(chain position or metadata modified after TSA request)"
        )
    doc["metadata_mac"] = compute_metadata_mac(doc, k_hmac)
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
    allow_legacy_v2: bool = False,
) -> dict[str, Any]:
    """Verify one v2/v3 checkpoint.

    ``valid`` means: structure, content digest, checkpoint hash, V7 MAC,
    v3 metadata MAC, predecessor link and (when a witness is attached) the
    TSA/TSA-chain verification all pass.  Legacy v2 checkpoints lack a keyed
    metadata MAC and are rejected unless the caller explicitly opts in with
    ``allow_legacy_v2=True``.  A missing witness (``mode="none"``) leaves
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
        "metadata_mac_ok": None,
        "key_id_ok": None,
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
        "verification_profile": None,
        "legacy_metadata_unauthenticated": False,
        "details": "",
    }

    if not isinstance(doc, Mapping) or doc.get("ghost_audit_checkpoint") is not True:
        result["details"] = "Not a GhostAudit checkpoint"
        return result
    version = doc.get("checkpoint_version")
    # Require a real integer version: floats such as 3.0 or 2.0 compare equal
    # in Python but are an ambiguous canonical input.
    if type(version) is int and version == LEGACY_CHECKPOINT_VERSION:
        result["verification_profile"] = "ghostaudit-checkpoint-v2-legacy"
        if not allow_legacy_v2:
            result["details"] = (
                "legacy checkpoint_version 2 is rejected: it has no keyed "
                "metadata binding (R-02); re-export as v3 or explicitly pass "
                "allow_legacy_v2=True"
            )
            return result
        result["legacy_metadata_unauthenticated"] = True
        required_fields = _REQUIRED_FIELDS_V2
    elif type(version) is int and version == CHECKPOINT_VERSION:
        result["verification_profile"] = "ghostaudit-checkpoint-v3"
        required_fields = _REQUIRED_FIELDS
    else:
        result["details"] = (
            f"Unsupported checkpoint_version {version!r}; "
            f"expected {CHECKPOINT_VERSION} (legacy {LEGACY_CHECKPOINT_VERSION} "
            "requires explicit opt-in)"
        )
        return result

    if expected_prev_hash is not None and (
        not isinstance(expected_prev_hash, str) or not expected_prev_hash
    ):
        result["details"] = "expected_prev_hash must be a non-empty string"
        return result

    missing = [key for key in required_fields if key not in doc]
    if missing:
        result["details"] = "Missing checkpoint fields: " + ", ".join(missing)
        return result

    if version == CHECKPOINT_VERSION:
        schema_errors = _validate_v3_schema(doc)
        if schema_errors:
            result["details"] = (
                "Invalid v3 checkpoint schema: " + "; ".join(schema_errors)
            )
            return result

    if not isinstance(doc.get("witness"), Mapping):
        # Legacy v2 has no closed schema; guard before accessing witness fields
        # so malformed input fails closed with a result instead of raising.
        result["details"] = "Invalid checkpoint: witness must be an object"
        return result

    result["seq"] = doc.get("seq")
    result["checkpoint_seq"] = doc.get("checkpoint_seq")
    result["content_digest"] = doc.get("content_digest")
    result["checkpoint_hash"] = doc.get("checkpoint_hash")

    # 1) Content digest, keyed metadata MAC and public chain hash.
    try:
        result["content_digest_ok"] = (
            compute_content_digest(doc) == str(doc["content_digest"])
        )
    except Exception:
        result["content_digest_ok"] = False
    if version == CHECKPOINT_VERSION:
        try:
            expected_metadata_mac = compute_metadata_mac(doc, k_hmac)
            result["metadata_mac_ok"] = hmac.compare_digest(
                str(doc.get("metadata_mac") or ""), expected_metadata_mac
            )
        except Exception:
            result["metadata_mac_ok"] = False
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

    # 2b) The declared key_id must identify the key used for verification.
    key_id_ok = True
    if version == CHECKPOINT_VERSION:
        try:
            key_id_ok = hmac.compare_digest(
                str(doc.get("key_id") or ""), key_id_for(k_hmac)
            )
        except Exception:
            key_id_ok = False
        result["key_id_ok"] = key_id_ok
        if not key_id_ok:
            details.append("key_id does not match verification key")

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
    witness = doc.get("witness")
    mode = witness.get("mode")

    # 4b) Keyed MAC over the witness block.  This catches witness
    #     stripping/modification even if an attacker recomputes the public
    #     checkpoint hash (they cannot forge the MAC without the key).
    #     v3 uses the domain-separated derivation; legacy v2 (opt-in only)
    #     keeps the old raw-key derivation.  The two are deliberately not
    #     interchangeable (prevents v2/v3 downgrade confusion).
    try:
        if version == LEGACY_CHECKPOINT_VERSION:
            expected_witness_mac = compute_witness_mac_v2_legacy(witness, k_hmac)
        else:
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

    metadata_ok = (
        result["metadata_mac_ok"] is True
        if version == CHECKPOINT_VERSION
        else True
    )
    result["valid"] = bool(
        result["content_digest_ok"]
        and metadata_ok
        and key_id_ok
        and result["checkpoint_hash_ok"]
        and result["mac_valid"]
        and result["chain_link_ok"] is not False
        and result["witness_mac_ok"]
        and tsa_ok is not False
    )
    if not metadata_ok and version == CHECKPOINT_VERSION:
        details.append("metadata MAC verification failed")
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
    allow_legacy_v2: bool = False,
) -> dict[str, Any]:
    """Verify an ordered (oldest → newest) chain of v2/v3 checkpoints.

    Without ``expected_prev_hash`` the chain MUST start at genesis (seq 1,
    prev ``None``).  Passing ``expected_prev_hash`` supplies an explicitly
    authenticated starting point: the first document must carry that
    predecessor hash.  Detects gaps, removals, reordering and substitution
    through the hash linkage; chain continuity alone is not a completeness
    proof for a subset (see threat model R-17).  ``current_state`` is
    compared only with the head and is reported separately (``current_match``).
    """
    if expected_prev_hash is not None and (
        not isinstance(expected_prev_hash, str) or not expected_prev_hash
    ):
        return {
            "valid": False,
            "checkpoint_count": 0,
            "errors": ["expected_prev_hash must be a non-empty string"],
        }

    loaded: list[Any] = []
    for index, item in enumerate(documents):
        if isinstance(item, (str, bytes, os.PathLike)):
            try:
                loaded.append(load_json_file_strict(item))
            except (OSError, ValueError, TypeError) as exc:
                return {
                    "valid": False,
                    "checkpoint_count": 0,
                    "errors": [f"cannot load checkpoint {index + 1}: {exc}"],
                }
        else:
            loaded.append(item)

    errors: list[str] = []
    if not loaded:
        return {"valid": False, "checkpoint_count": 0, "errors": ["empty chain"]}

    for index, doc in enumerate(loaded):
        if not isinstance(doc, Mapping):
            return {
                "valid": False,
                "checkpoint_count": len(loaded),
                "errors": [f"checkpoint {index + 1} is not an object"],
            }
        seq = doc.get("checkpoint_seq")
        if type(seq) is not int or seq < 1:
            return {
                "valid": False,
                "checkpoint_count": len(loaded),
                "errors": [
                    f"checkpoint {index + 1}: checkpoint_seq must be a "
                    "positive integer"
                ],
            }

    loaded.sort(key=lambda doc: doc["checkpoint_seq"])
    seqs = [doc["checkpoint_seq"] for doc in loaded]
    if len(set(seqs)) != len(seqs):
        errors.append("duplicate checkpoint_seq values in chain")

    prev_hash: str | None = expected_prev_hash
    prev_seq: int | None = None
    current_match: bool | None = None
    head_hash: str | None = None
    results: list[dict[str, Any]] = []

    for index, doc in enumerate(loaded):
        expected_seq = None if prev_seq is None else prev_seq + 1
        if prev_hash is None and doc.get("checkpoint_seq") != 1:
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
            allow_legacy_v2=allow_legacy_v2,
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
        "legacy_metadata_unauthenticated": any(
            bool(result.get("legacy_metadata_unauthenticated"))
            for result in results
        ),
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