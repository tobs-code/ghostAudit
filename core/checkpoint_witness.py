"""
RFC 3161 Timestamping helpers for GhostAudit external checkpoints.

This module is intentionally self-contained: it turns a raw RFC 3161 Time
Stamp Token (TST) into verifiable metadata (certificate chain, genTime,
policy, serial, TSA URL) and can submit a SHA-256 digest to a TSA.

Security model
--------------
A TSA proves only that *the digest was existent at genTime*.  It does not
prove that the digest corresponds to the current (or any particular) database
state.  The checkpoint must therefore bind the timestamped digest to the
checkpoint data (Merkle root, hash chains, evolve counter, ...) and the
checkpoint chain must be anchored externally.  ``verify_timestamp_token``
checks the cryptographic proof; callers must additionally check the binding.

Trust anchors
-------------
By default only the FreeTSA root is pinned (``FREETSA_ROOT_CERT_PEM``).
Other TSAs (DigiCert, Sectigo, ...) require explicit trusted roots via
``trusted_roots_pem``; a TSA certificate that merely appears in the token is
not trusted by itself.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import datetime as _dt
from typing import Iterable, Sequence

import requests
import rfc3161ng
from pyasn1.type import univ
from pyasn1.codec.der import decoder as der_decoder
from pyasn1.codec.der import encoder as der_encoder

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Trust anchors (FreeTSA public roots, pinned)
# ---------------------------------------------------------------------------

from core.tsa_trust import (  # noqa: E402 - trust anchors are data, not logic
    DEFAULT_TRUSTED_ROOTS_PEM,
    FREETSA_ROOT_CERT_PEM,
    FREETSA_SIGNER_CERT_PEM,
    TSA_LIST,
)

ID_KP_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
ID_ATTRIBUTE_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"




# ---------------------------------------------------------------------------
# DER / PEM helpers
# ---------------------------------------------------------------------------

def der_to_pem(der: bytes) -> str:
    b64 = base64.standard_b64encode(der).decode("ascii")
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n"


def pem_to_der(pem: bytes | str) -> bytes:
    if isinstance(pem, str):
        pem = pem.encode("ascii")
    b64 = b"".join(
        line for line in pem.splitlines()
        if line and not line.startswith(b"-----")
    )
    return base64.standard_b64decode(b64)


def certs_der_to_pem(certs_der: Iterable[bytes]) -> str:
    return "".join(der_to_pem(c) for c in certs_der)


def load_certificates_pem(pem_bundle: bytes | str) -> list[x509.Certificate]:
    if isinstance(pem_bundle, str):
        pem_bundle = pem_bundle.encode("ascii")
    pattern = rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----"
    certs: list[x509.Certificate] = []
    for match in re.finditer(pattern, pem_bundle, re.DOTALL):
        try:
            certs.append(x509.load_pem_x509_certificate(match.group(0)))
        except Exception:
            continue
    return certs


def load_trusted_roots(trusted_roots_pem: Sequence[bytes | str] | None) -> list[x509.Certificate]:
    if not trusted_roots_pem:
        trusted_roots_pem = DEFAULT_TRUSTED_ROOTS_PEM
    roots: list[x509.Certificate] = []
    for item in trusted_roots_pem:
        roots.extend(load_certificates_pem(item))
    if not roots:
        raise ValueError("No trusted TSA roots configured")
    return roots


# ---------------------------------------------------------------------------
# Minimal DER reader (used to extract the original TST bytes from a response)
# ---------------------------------------------------------------------------

def _read_tlv_safe(data: bytes, offset: int = 0) -> tuple[int, bytes, int]:
    """Return (tag, content, total_length) for one DER TLV."""
    if offset >= len(data):
        raise ValueError("Unexpected end of DER data")
    start = offset
    tag = data[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        raise ValueError("High-tag-number form not expected here")
    first = data[offset]
    offset += 1
    if first & 0x80:
        n = first & 0x7F
        if n == 0:
            raise ValueError("Invalid DER length")
        length = int.from_bytes(data[offset:offset + n], "big")
        offset += n
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise ValueError("Truncated DER element")
    return tag, data[offset:end], end - start


def extract_tst_der_from_response(response_der: bytes) -> bytes:
    """
    Extract the exact TimeStampToken DER from a TimeStampResp DER.

    TimeStampResp ::= SEQUENCE { status, [1] TimeStampToken OPTIONAL }
    The [1] element is explicit; its content is the original ContentInfo/TST
    DER.  Returning the original bytes (not a re-encoding) is important: the
    exported ``tst_der`` must be the token the TSA produced.
    """
    tag, content, _ = _read_tlv_safe(response_der, 0)
    if tag != 0x30:
        raise ValueError("TimeStampResp is not a SEQUENCE")
    elements: list[tuple[int, bytes, int, int]] = []
    offset = 0
    while offset < len(content):
        t, c, tlen = _read_tlv_safe(content, offset)
        elements.append((t, c, tlen, offset))
        offset += tlen
    # RFC 3161 says [1] IMPLICIT; some implementations/libraries encode the
    # token as a bare SEQUENCE.  Support both, and never re-encode: return the
    # original bytes so the exported tst_der is exactly what the TSA produced.
    for t, c, _tlen, _off in elements:
        if t == 0xA1:
            return c
    if len(elements) >= 2:
        t, c, tlen, off = elements[-1]
        if t == 0x30:
            try:
                _decode_tst(content[off:off + tlen])
                return content[off:off + tlen]
            except Exception:
                pass
    raise ValueError("TimeStampResp contains no TimeStampToken")


# ---------------------------------------------------------------------------
# TST parsing / certificate extraction
# ---------------------------------------------------------------------------

def _decode_tst(tst_der: bytes):
    tst, substrate = der_decoder.decode(tst_der, asn1Spec=rfc3161ng.TimeStampToken())
    if substrate:
        raise ValueError("Extra data after TimeStampToken")
    return tst


def extract_certs_der(tst_der: bytes) -> list[bytes]:
    """Extract all certificates embedded in a TST, in token order."""
    tst = _decode_tst(tst_der)
    signed_data = tst["content"]
    try:
        cert_stack = signed_data["certificates"]
    except (KeyError, IndexError, TypeError):
        return []
    out: list[bytes] = []
    for item in cert_stack:
        try:
            cert = item["certificate"]
        except (KeyError, TypeError):
            # extendedCertificate [0] is not used by current TSAs
            continue
        out.append(bytes(der_encoder.encode(cert)))
    return out


def _parse_gen_time(value) -> _dt.datetime:
    """Normalize an ASN.1 GeneralizedTime to an aware UTC datetime."""
    if isinstance(value, _dt.datetime):
        gen_time = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        # ASN.1 GeneralizedTime is YYYYMMDDHHMMSS.f[.ffffff]Z (or with offset).
        for fmt in ("%Y%m%d%H%M%S.%f%z", "%Y%m%d%H%M%S%z", "%Y%m%d%H%M%S.%f", "%Y%m%d%H%M%S"):
            try:
                gen_time = _dt.datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"Unrecognized GeneralizedTime: {value!r}")
    if gen_time.tzinfo is None:
        return gen_time.replace(tzinfo=_dt.timezone.utc)
    return gen_time.astimezone(_dt.timezone.utc)


def parse_tst_info(tst_der: bytes) -> dict:
    tst = _decode_tst(tst_der)
    info = tst.tst_info
    imprint = info["messageImprint"]
    gen_time = _parse_gen_time(info["genTime"])
    return {
        "version": int(info["version"]),
        "policy_id": str(info["policy"]),
        "serial_number": int(info["serialNumber"]),
        "gen_time": gen_time,
        "gen_time_iso": gen_time.isoformat().replace("+00:00", "Z"),
        "hash_algorithm": rfc3161ng.api.get_hash_from_oid(imprint["hashAlgorithm"]["algorithm"]),
        "message_imprint_digest": bytes(imprint["hashedMessage"]).hex(),
        "accuracy_millis": _extract_accuracy(info),
    }


def _extract_accuracy(info) -> int | None:
    try:
        accuracy = info["accuracy"]
        if "seconds" in accuracy:
            return int(accuracy["seconds"]) * 1000
        if "millis" in accuracy:
            return int(accuracy["millis"])
        if "micros" in accuracy:
            return int(accuracy["micros"]) // 1000
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# Certificate chain verification
# ---------------------------------------------------------------------------

def _verify_cert_signature(issuer: x509.Certificate, cert: x509.Certificate) -> None:
    public_key = issuer.public_key()
    tbs = cert.tbs_certificate_bytes
    signature = cert.signature
    hash_algo = cert.signature_hash_algorithm
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, tbs, padding.PKCS1v15(), hash_algo)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, tbs, ec.ECDSA(hash_algo))
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        public_key.verify(signature, tbs)
    elif isinstance(public_key, ed448.Ed448PublicKey):
        public_key.verify(signature, tbs)
    else:
        raise ValueError(f"Unsupported public key type: {type(public_key).__name__}")


def _cert_is_ca(cert: x509.Certificate) -> bool:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return bool(bc.ca)
    except x509.ExtensionNotFound:
        return False


def _cert_has_key_usage(cert: x509.Certificate, name: str) -> bool | None:
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return None
    return bool(getattr(ku, name))


def _cert_has_time_stamping_eku(cert: x509.Certificate) -> bool | None:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return None  # no EKU restriction
    return any(
        getattr(oid, "dotted_string", str(oid)) == ID_KP_TIME_STAMPING
        for oid in eku
    )


def _find_issuer(
    current: x509.Certificate,
    pool: list[x509.Certificate],
    gen_time: _dt.datetime,
) -> x509.Certificate | None:
    for candidate in pool:
        if candidate is current:
            continue
        if candidate.subject != current.issuer:
            continue
        # validity at genTime
        if not (candidate.not_valid_before_utc <= gen_time <= candidate.not_valid_after_utc):
            continue
        try:
            # cryptography 50: verifies issuer name + signature in one step.
            current.verify_directly_issued_by(candidate)
            return candidate
        except Exception:
            continue
    return None


def _build_chain(
    signer: x509.Certificate,
    certs: list[x509.Certificate],
    roots: list[x509.Certificate],
    gen_time: _dt.datetime,
) -> tuple[list[x509.Certificate], x509.Certificate | None]:
    """Build signer -> ... -> trusted root. Returns (chain, root) or (chain, None)."""
    pool = list(certs) + list(roots)
    chain = [signer]
    current = signer
    seen = {id(current)}
    for _ in range(16):
        # Is the current certificate itself a trusted root?
        for root in roots:
            if _cert_same_key_and_subject(current, root):
                return chain, root
        issuer = _find_issuer(current, pool, gen_time)
        if issuer is None:
            return chain, None
        # If the issuer is a trusted root, append and stop.
        is_root = any(_cert_same_key_and_subject(issuer, root) for root in roots)
        chain.append(issuer)
        if is_root:
            return chain, issuer
        if not _cert_is_ca(issuer):
            return chain, None
        current = issuer
        if id(current) in seen:
            return chain, None
        seen.add(id(current))
    return chain, None


def _cert_same_key_and_subject(a: x509.Certificate, b: x509.Certificate) -> bool:
    try:
        def _spki(cert: x509.Certificate) -> bytes:
            return cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        return a.subject == b.subject and _spki(a) == _spki(b)
    except Exception:
        return False


def verify_tst_signature(
    tst_der: bytes,
    digest: bytes,
    signer_cert: x509.Certificate,
) -> bool:
    """
    Verify the TST signature and message imprint with the supplied signer cert.

    ``rfc3161ng.check_timestamp`` only implements RSA PKCS#1v15 verification,
    which rejects FreeTSA's ECDSA signer.  This helper handles RSA/ECDSA/EdDSA
    and replicates the SignedData/attribute logic of the library.
    """
    try:
        tst = _decode_tst(tst_der)
        signed_data = tst["content"]
        if signed_data["contentInfo"]["contentType"] != rfc3161ng.id_ct_TSTInfo:
            return False
        content = bytes(
            der_decoder.decode(
                bytes(signed_data["contentInfo"]["content"]),
                asn1Spec=univ.OctetString(),
            )[0]
        )
        signer_infos = signed_data["signerInfos"]
        if not len(signer_infos):
            return False
        signer_info = signer_infos[0]

        if len(signer_info["authenticatedAttributes"]):
            attrs = signer_info["authenticatedAttributes"]
            digest_alg = signer_info["digestAlgorithm"]["algorithm"]
            hash_name = rfc3161ng.api.get_hash_from_oid(digest_alg)
            content_digest = hashlib.new(hash_name, content).digest()
            signed_data_bytes = None
            for attr in attrs:
                if str(attr["type"]) == ID_ATTRIBUTE_MESSAGE_DIGEST:
                    signed_digest = bytes(
                        der_decoder.decode(
                            bytes(attr["values"][0]),
                            asn1Spec=univ.OctetString(),
                        )[0]
                    )
                    if signed_digest != content_digest:
                        return False
                    assembled = univ.SetOf()
                    for i, item in enumerate(attrs):
                        assembled.setComponentByPosition(i, item)
                    signed_data_bytes = der_encoder.encode(assembled)
                    break
            if signed_data_bytes is None:
                return False
        else:
            signed_data_bytes = content

        signature = bytes(signer_info["encryptedDigest"])
        public_key = signer_cert.public_key()
        hash_algo = signer_cert.signature_hash_algorithm
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, signed_data_bytes, padding.PKCS1v15(), hash_algo)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, signed_data_bytes, ec.ECDSA(hash_algo))
        elif isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, signed_data_bytes)
        elif isinstance(public_key, ed448.Ed448PublicKey):
            public_key.verify(signature, signed_data_bytes)
        else:
            return False
        return True
    except Exception:
        return False


def verify_timestamp_token(
    tst_der: bytes,
    digest_hex: str,
    trusted_roots_pem: Sequence[bytes | str] | None = None,
) -> dict:
    """
    Verify a TST against a SHA-256 digest and a set of trusted roots.

    Returns a dict with cryptographic flags and the extracted validation
    information.  ``valid`` is True only if the message imprint matches,
    the TSA signature is valid, the chain reaches a trusted root, and the
    genTime is inside the certificate validity.
    """
    result: dict = {
        "valid": False,
        "digest_ok": False,
        "signature_ok": False,
        "chain_ok": False,
        "time_ok": False,
        "trusted": False,
        "signer_subject": None,
        "issuer_subject": None,
        "root_subject": None,
        "gen_time": None,
        "gen_time_iso": None,
        "policy_id": None,
        "serial_number": None,
        "hash_algorithm": None,
        "message_imprint_digest": None,
        "cert_chain_pem": None,
        "cert_der": [],
        "signer_cert_der": None,
        "root_cert_der": None,
        "trusted_root_pem": None,
        "error": None,
    }

    try:
        digest = bytes.fromhex(digest_hex)
    except Exception as exc:
        result["error"] = f"invalid digest hex: {exc}"
        return result

    try:
        info = parse_tst_info(tst_der)
        certs_der = extract_certs_der(tst_der)
        certs = [x509.load_der_x509_certificate(c) for c in certs_der]
        result["cert_der"] = certs_der
        result["cert_chain_pem"] = certs_der_to_pem(certs_der)
        result["gen_time"] = info["gen_time"]
        result["gen_time_iso"] = info["gen_time_iso"]
        result["policy_id"] = info["policy_id"]
        result["serial_number"] = info["serial_number"]
        result["hash_algorithm"] = info["hash_algorithm"]
        result["message_imprint_digest"] = info["message_imprint_digest"]

        # 1) Message imprint
        result["digest_ok"] = (
            info["hash_algorithm"] == "sha256"
            and info["message_imprint_digest"] == digest.hex()
        )

        # 2) TSA signature (try each embedded cert as the signer)
        signer = None
        signer_der = None
        for cert_der in certs_der:
            try:
                cert = x509.load_der_x509_certificate(cert_der)
                if verify_tst_signature(tst_der, digest, cert):
                    signer = cert
                    signer_der = cert_der
                    break
            except Exception:
                continue
        if signer is not None:
            result["signature_ok"] = True
            result["signer_subject"] = _name_string(signer.subject)
            result["signer_cert_der"] = signer_der

        # 3) Chain to a trusted root
        roots = load_trusted_roots(trusted_roots_pem)
        chain, root = _build_chain(signer, certs, roots, info["gen_time"]) if signer else ([], None)
        if root is not None:
            result["chain_ok"] = True
            result["root_subject"] = _name_string(root.subject)
            result["root_cert_der"] = root.public_bytes(serialization.Encoding.DER)
            # Find the PEM representation of the trusted root.
            for root_pem in (trusted_roots_pem or DEFAULT_TRUSTED_ROOTS_PEM):
                try:
                    root_der = pem_to_der(root_pem)
                except Exception:
                    continue
                if _cert_same_key_and_subject(root, x509.load_der_x509_certificate(root_der)):
                    result["trusted_root_pem"] = root_pem.decode("ascii") if isinstance(root_pem, bytes) else root_pem
                    break

        # 4) Time: genTime inside every certificate in the path.
        time_ok = True
        if signer is not None:
            for cert in [signer] + list(chain[1:]):
                if not (cert.not_valid_before_utc <= info["gen_time"] <= cert.not_valid_after_utc):
                    time_ok = False
                    break
            # The signer must actually be allowed to act as a TSA.
            if _cert_has_time_stamping_eku(signer) is False:
                time_ok = False
        result["time_ok"] = time_ok

        result["trusted"] = bool(result["signature_ok"] and result["chain_ok"] and result["time_ok"])
        result["valid"] = bool(
            result["digest_ok"] and result["signature_ok"] and result["chain_ok"] and result["time_ok"]
        )
        if not result["valid"]:
            missing = []
            for key in ("digest_ok", "signature_ok", "chain_ok", "time_ok"):
                if not result[key]:
                    missing.append(key)
            result["error"] = "verification failed: " + ", ".join(missing)
    except Exception as exc:
        logger.debug("TST verification error: %s", exc, exc_info=True)
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def _name_string(name: x509.Name) -> str:
    parts = []
    for rdn in name.rdns:
        for attr in rdn:
            parts.append(f"{attr.oid._name}={attr.value}")
    return ", ".join(parts)


# ---------------------------------------------------------------------------
# Submitting a digest to a TSA
# ---------------------------------------------------------------------------

def timestamp_digest(
    digest_hex: str,
    tsa_list: Sequence[tuple[str, bytes]] | None = None,
    trusted_roots_pem: Sequence[bytes | str] | None = None,
    timeout: float = 6.0,
) -> dict | None:
    """
    Submit a SHA-256 digest to the first TSA that returns a valid token.

    Returns a receipt dict with the *original* TST DER, certificate chain and
    verification metadata, or ``None`` if no TSA produced a valid token.
    """
    try:
        digest = bytes.fromhex(digest_hex)
    except Exception:
        return None

    tsa_list = list(tsa_list or TSA_LIST)
    last_error = None
    for tsa_url, _tsa_cert_pem in tsa_list:
        try:
            request = rfc3161ng.make_timestamp_request(
                digest=digest,
                hashname="sha256",
                include_tsa_certificate=True,
            )
            request_der = rfc3161ng.encode_timestamp_request(request)
            resp = requests.post(
                tsa_url,
                data=request_der,
                headers={"Content-Type": "application/timestamp-query"},
                timeout=timeout,
            )
            resp.raise_for_status()
            tst_der = extract_tst_der_from_response(resp.content)
            verification = verify_timestamp_token(tst_der, digest_hex, trusted_roots_pem)
            verification["tsa_url"] = tsa_url
            verification["tst_der"] = tst_der
            verification["tst_der_sha256"] = hashlib.sha256(tst_der).hexdigest()
            verification["received_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
            if verification["valid"]:
                return verification
            last_error = verification.get("error") or "invalid TST"
            logger.debug("TSA %s returned an invalid token: %s", tsa_url, last_error)
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            logger.debug("TSA %s failed: %s", tsa_url, last_error, exc_info=True)
    if last_error:
        logger.warning("All TSAs failed: %s", last_error)
    return None