"""Code signing, by the three paths of ARCHITECTURE.md section 3.

A — an embedded Authenticode blob, read by LIEF. Works on every platform.
B — a catalog signature: the file itself carries nothing and the signature
    lives in a .cat file under CatRoot. Windows only.
C — neither, which is a finding.

The distinction this module exists to keep is between C and "we could not
look". Path B cannot run off Windows, so there the absence of an embedded
signature is UNKNOWN. Reporting it as UNSIGNED would fire on most of System32,
which is precisely where a reader would trust the tool least to be wrong.

The same distinction applies to the verdict on a signature that *is* there, and
that is newer than the three paths: `verified` is True, False or None, and None
covers everything LIEF declined to check rather than found wrong. See
`_verdict`.

What none of this establishes is trust. No operating system certificate store is
consulted, on any platform, so a self-signed certificate verifies exactly as
well as one from a commercial authority. The question answered here is whether
the file still matches what somebody signed, not whether anybody should have.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import struct
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import lief

from exeradar.formats import pe
from exeradar.models import Certificate, Signature, SignatureState

_POWERSHELL_TIMEOUT = 60

# Where path B hands PowerShell the file to look at. See `_catalog`.
_TARGET_VARIABLE = "EXERADAR_TARGET"

# UNKNOWN has more than one cause, and a reader is told which. This one is about
# the platform and not about the file; law_checker matches on it to decide which
# note to print, so it is a constant rather than a literal in two places.
NOT_VERIFIABLE_HERE = "catalog signature: not verifiable on this platform"


def catalog_available() -> bool:
    """Whether path B can run at all here."""
    return sys.platform == "win32"


def signed_regions(path: str | Path) -> list[tuple[int, int]]:
    """The byte ranges the signature occupies, as (start, end) file offsets.

    Everything in there belongs to whoever signed the file, not to the program:
    certificate subjects, CRL distribution points, OCSP responders. Reporting
    those as the binary's URLs answers a question nobody asked — on the test
    fixture it was almost every URL found.

    The certificate table is the one PE data directory whose first field is a
    file offset rather than an RVA, which is what makes this cheap to do.
    """
    path = Path(path)
    try:
        binary = pe.parse(path)
    except Exception:  # noqa: BLE001 - nothing to exclude in a file we cannot read
        return []
    if binary is None:
        return []

    size = path.stat().st_size
    regions: list[tuple[int, int]] = []
    for directory in binary.data_directories:
        if "CERTIFICATE" not in str(directory.type).upper():
            continue
        if not directory.size:
            continue
        start = min(directory.rva, size)
        end = min(directory.rva + directory.size, size)
        if start < end:
            regions.append((start, end))
    return regions


def inspect(path: str | Path) -> Signature:
    path = Path(path)

    # Before anything is concluded: a file that cannot be read cannot be
    # reported as unsigned. UNSIGNED means both paths ran and found nothing.
    unreadable = _unreadable(path)
    if unreadable is not None:
        return Signature(state=SignatureState.UNKNOWN, verified=None, detail=unreadable)

    embedded = _embedded(path)
    if embedded is not None:
        return embedded

    # A certificate table the parser could not turn into a signature is not the
    # absence of a signature. Nothing above catches this: _unreadable only
    # objects to a table that runs past the end of the file, so a blob that is
    # entirely inside the file and still unreadable — a damaged copy, a format
    # LIEF declines, a deliberately malformed one — fell through to UNSIGNED and
    # was reported as "no embedded signature and no catalog entry".
    declared = signed_regions(path)
    if declared:
        start, end = declared[0]
        return Signature(
            state=SignatureState.UNKNOWN,
            verified=None,
            detail=(
                f"the file declares a certificate table of {end - start} bytes at offset "
                f"{start}, and it could not be read as a signature: present, unreadable, "
                "which is not the same as absent"
            ),
        )

    if not catalog_available():
        return Signature(
            state=SignatureState.UNKNOWN,
            verified=None,
            detail=NOT_VERIFIABLE_HERE,
        )

    # A catalog signature, or UNKNOWN when Windows could not be asked or gave an
    # answer that settles nothing; None alone is Windows saying "not signed".
    catalog = _catalog(path)
    if catalog is not None:
        return catalog

    return Signature(
        state=SignatureState.UNSIGNED,
        verified=False,
        detail="no embedded signature and no catalog entry",
    )


# ---------------------------------------------------------------------------
# before the three paths: can the file be examined at all
# ---------------------------------------------------------------------------


def _unreadable(path: Path) -> str | None:
    """Why no conclusion can be drawn about this file, or None if one can.

    Two reasons, both about the file and neither about the platform:

    LIEF returns nothing, so there was no chance to look for an embedded
    signature. Reporting UNSIGNED then means "we could not read it, so we say it
    has none", and on Windows the catalog agrees for the same reason — it cannot
    identify the file either.

    Or the file is shorter than its own headers describe. LIEF is lenient enough
    to parse 512 bytes of a 104 KB binary and report no signature, because the
    Authenticode blob sits at the end and the end is missing. A cut-off download
    is the ordinary way this happens, and calling it unsigned accuses whoever
    built it of something the network did.
    """
    try:
        binary = pe.parse(path)
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        return f"not a readable PE: {type(exc).__name__}"
    if binary is None:
        return "not a readable PE: the headers could not be parsed"

    try:
        size = path.stat().st_size
    except OSError:
        return None

    for directory in binary.data_directories:
        if "CERTIFICATE" not in str(directory.type).upper() or not directory.size:
            continue
        # The one directory whose first field is a file offset, which is what
        # makes this comparison meaningful.
        if directory.rva + directory.size > size:
            return (
                "the certificate table starts at "
                f"{directory.rva} and runs {directory.size} bytes, past the end of a "
                f"{size}-byte file, so the signature cannot be read. A cut-off "
                "download is the ordinary cause and a malformed header looks the "
                "same from here; which of the two it is has not been established"
            )
    return None


# ---------------------------------------------------------------------------
# path A — embedded
# ---------------------------------------------------------------------------


# LIEF answers with a bitmask, and `!= OK` was read as "the signature is not
# valid". Thirteen flags share that answer and they do not mean one thing.
#
# These say the file does not match what was signed, or that the structure is
# broken. Nothing else can be concluded from them and nothing less: this is the
# case where somebody changed the file after it was signed.
_INVALID_FLAGS = (
    "INVALID_SIGNER",
    "INCONSISTENT_DIGEST_ALGORITHM",
    "CORRUPTED_CONTENT_INFO",
    "CORRUPTED_AUTH_DATA",
    "BAD_DIGEST",
    "BAD_SIGNATURE",
    "NO_SIGNATURE",
)

# These say the check could not be completed. Reported as "not valid" they
# accuse the publisher of the tool's own limits:
#
#   UNSUPPORTED_ALGORITHM         LIEF does not implement the digest or the key
#   CERT_NOT_FOUND                the blob does not carry the signer's own
#                                 certificate, so there is nothing to check
#                                 against — normal for a file meant to be
#                                 verified against a certificate store
#   MISSING_PKCS9_MESSAGE_DIGEST  the authenticated attributes do not carry the
#                                 PKCS#9 messageDigest LIEF looks for. Older
#                                 Authenticode blobs are assembled differently,
#                                 and Windows accepts them; what LIEF is saying
#                                 is that it cannot do the comparison
#   CERT_EXPIRED / CERT_FUTURE    the certificate's validity window does not
#                                 cover the moment of the check. The digest is
#                                 a separate question and this says nothing
#                                 about it — and a countersignature usually
#                                 answers it, which is why law_checker raises
#                                 `certificate_expired` only without one
_UNDETERMINED_FLAGS = (
    "UNSUPPORTED_ALGORITHM",
    "CERT_NOT_FOUND",
    "MISSING_PKCS9_MESSAGE_DIGEST",
    "CERT_EXPIRED",
    "CERT_FUTURE",
)


def _flag_names(flags) -> tuple[str, ...]:
    """The flags LIEF set, by name, lowest bit first.

    OK is zero, so an empty mask is the good answer and has to be named rather
    than left as an empty tuple that reads like "nothing was checked".
    """
    kinds = lief.PE.Signature.VERIFICATION_FLAGS
    try:
        mask = int(flags)
    except (TypeError, ValueError):  # a LIEF that stops exposing the int
        return (str(flags).rsplit(".", 1)[-1].lower(),)
    if mask == 0:
        return ("ok",)
    names = []
    for name in (*_INVALID_FLAGS, *_UNDETERMINED_FLAGS):
        bit = int(getattr(kinds, name))
        if bit and mask & bit:
            names.append(name.lower())
    if not names:                    # a flag this code has not heard of
        names.append(f"unrecognised:{mask}")
    return tuple(names)


def _verdict(flags) -> tuple[bool | None, tuple[str, ...]]:
    """What LIEF's answer is worth: valid, not valid, or not established.

    The third is the one that was missing. `verify_signature() != OK` treated an
    expired certificate and an algorithm LIEF cannot read as a file whose
    signature does not check out — a `signature_invalid` finding, severity high,
    cited against the CRA — when neither says anything about the bytes.
    """
    names = _flag_names(flags)
    if names == ("ok",):
        return True, names
    if any(name in [f.lower() for f in _INVALID_FLAGS] for name in names):
        return False, names
    return None, names


def _verification(binary, path: Path | None = None) -> int:
    """LIEF's answer about the first signature, assembled from its two parts.

    `verify_signature()` adds BAD_SIGNATURE whenever the signature check did not
    pass, for whatever reason: a certificate it could not find or that had
    expired came back as CERT_NOT_FOUND|BAD_SIGNATURE or BAD_SIGNATURE|CERT_EXPIRED,
    and BAD_SIGNATURE made a file Windows validates `signature_invalid`, severity
    high — Steam's WriteMiniDump.exe and ASMedia's Usb4HR64.sys, whose digests
    are the ones signed (measured with LIEF 1.0.0 on 2026-10-17). So the digest is
    asked alone, and only its BAD_DIGEST kept: HASH_ONLY on a changed file says
    BAD_SIGNATURE as well, while the signature itself checks out. The signature's
    own flags come from `Signature.check()`, which sets BAD_SIGNATURE only when the
    signature does not verify.

    LIEF's BAD_DIGEST is believed only if the digest Windows computes does not
    match either (#102): `_contiguous_digest`, read from `path`, and only then.
    """
    digest = binary.verify_signature(lief.PE.Signature.VERIFICATION_CHECKS.HASH_ONLY)
    bad_digest = int(lief.PE.Signature.VERIFICATION_FLAGS.BAD_DIGEST)
    flags = int(digest) & bad_digest
    if flags and path is not None and _digest_is_windows(binary.signatures[0], path):
        flags = 0
    return flags | int(binary.signatures[0].check())


def _contiguous_digest(data: bytes, algorithm: str) -> bytes:
    """The Authenticode digest of the PE `data` as Windows and osslsigncode compute it.

    Every byte of the file, in order, except the CheckSum, the certificate
    table's own directory entry and the table itself: the bytes between
    two sections are in it. LIEF hands those bytes to the section that follows in
    the section table, and an uninitialised `.bss` there, with no bytes in the
    file, loses them; on one signed binary measured on 2026-12-02 LIEF's digest
    was then not the signed one while this one was, and Windows said Valid.
    """
    header = struct.unpack_from("<I", data, 0x3C)[0]
    optional = header + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    checksum = optional + 64
    entry = optional + (96 if magic == 0x10B else 112) + 4 * 8   # IMAGE_DIRECTORY_ENTRY_SECURITY
    table, size = struct.unpack_from("<II", data, entry)
    digest = hashlib.new(algorithm)
    # Bytes after the table are hashed too: Windows calls such a file not signed,
    # and it is not the one that was
    for start, stop in ((0, checksum), (checksum + 4, entry), (entry + 8, table), (table + size, len(data))):
        digest.update(data[start:stop])
    return digest.digest()


def _digest_is_windows(signed, path: Path) -> bool:
    """Whether the digest `signed` carries is the contiguous digest of the file at `path`."""
    try:
        algorithm = str(signed.content_info.digest_algorithm).rsplit(".", 1)[-1].replace("_", "").lower()
        return _contiguous_digest(path.read_bytes(), algorithm) == bytes(signed.content_info.digest)
    except (OSError, ValueError, struct.error):
        # A file that cannot be read again, a digest hashlib does not know, a
        # header that runs past the end: LIEF's answer stands
        return False


def _embedded(path: Path) -> Signature | None:
    try:
        binary = pe.parse(path)
    except Exception:  # noqa: BLE001 - a file we cannot parse is not signed
        return None
    if binary is None or not binary.signatures:
        return None

    signature = binary.signatures[0]
    chain = _chain(signature, _signer_serial(signature))
    stamp, stamper, problem = _timestamp(path)
    verified, flags = _verdict(_verification(binary, path))

    detail = f"embedded {signature.digest_algorithm}".replace("ALGORITHMS.", "")
    if verified is None:
        detail = f"{detail}; not established: {', '.join(flags)}"
    elif verified is False:
        detail = f"{detail}; does not check out: {', '.join(flags)}"
    if problem:
        detail = f"{detail}; timestamp not counted: {problem}"

    return Signature(
        state=SignatureState.EMBEDDED,
        verified=verified,
        verification=flags,
        signer=chain[0].subject if chain else None,
        chain=chain,
        timestamp=stamp,
        timestamper=stamper,
        detail=detail,
    )


def _signer_serial(signature) -> int | None:
    """The serial of the certificate that signed, from the CMS SignerInfo.

    A PKCS#7 blob can carry more than one leaf — the timestamp authority's
    certificate is one — and then the order of the list says nothing about which
    of them signed. SignerInfo does say: `sid` is the issuer and serial of the
    signing certificate.

    Returns None when the blob cannot be read or identifies its signer by
    subject key identifier instead, which CMS also allows. Nothing is guessed
    from that; the caller falls back to the order.
    """
    try:
        from asn1crypto import cms

        content = cms.ContentInfo.load(bytes(signature.raw_der))
        sid = content["content"]["signer_infos"][0]["sid"]
        if sid.name != "issuer_and_serial_number":
            return None
        return int(sid.chosen["serial_number"].native)
    except Exception:  # noqa: BLE001 - a blob we cannot read names nobody
        return None


def _chain(signature, signer_serial: int | None = None) -> list[Certificate]:
    """Leaf first: the signer is what a report leads with, not the root.

    `signer_serial` is the one the PKCS#7 names. With it, that certificate leads
    however the blob ordered its contents — otherwise a file whose timestamper
    travels in the same blob is reported as signed by the timestamper. Without
    it the order is by is_ca alone, which is what this did before and is still
    right for a blob with a single leaf.

    No certificate is dropped: the timestamper's is part of what the file
    carries, and the report shows the chain as well as the signer.
    """
    certificates = _lief_certificates(signature)
    # LIEF (mbedtls) stops reading at the first certificate it refuses, and an
    # MD2-signed root first in the blob left it nothing: no chain, no signer,
    # on a file Windows validates (#100). asn1crypto reads them all; the
    # longer list wins, in the same form. Only counted first: read in full on
    # every file, they made `inspect` 28% slower where LIEF had read them all.
    if _certificates_listed(signature) > len(certificates):
        every = _asn1_certificates(signature)
        if every is not None and len(every) > len(certificates):
            certificates = every
    # Sorted, not filtered, and stable: leaves keep their relative order and
    # the named signer is lifted to the front of them.
    certificates.sort(key=lambda c: c.is_ca)
    if signer_serial is not None:
        certificates.sort(key=lambda c: int(c.serial or "0", 16) != signer_serial)
    return certificates


def _lief_certificates(signature) -> list[Certificate]:
    return [
        Certificate(
            subject=str(cert.subject),
            issuer=str(cert.issuer),
            valid_from=_cert_date(cert.valid_from),
            valid_to=_cert_date(cert.valid_to),
            serial=cert.serial_number.hex(),
            algorithm=str(cert.signature_algorithm),
            is_ca=bool(cert.is_ca),
        )
        for cert in signature.certificates
    ]


# The short names mbedtls gives the attributes of a distinguished name, which
# are what LIEF's str(certificate.subject) prints: "C=US, O=..., CN=...", and
# the names LIEF adds for the attributes of an EV certificate. A type neither
# knows is "??", as mbedtls writes it.
_MBEDTLS_SHORT_NAMES = {
    "2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C",
    "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.12": "title", "2.5.4.16": "postalAddress", "2.5.4.17": "postalCode",
    "2.5.4.42": "GN", "2.5.4.43": "initials", "2.5.4.44": "generationQualifier",
    "2.5.4.45": "uniqueIdentifier", "2.5.4.46": "dnQualifier", "2.5.4.65": "pseudonym",
    "0.9.2342.19200300.100.1.25": "DC", "1.2.840.113549.1.9.1": "emailAddress",
    "2.5.4.15": "BUSINESS_CATEGORY",
    "1.3.6.1.4.1.311.60.2.1.1": "JURISDICTION_OF_INCORPORATION_L",
    "1.3.6.1.4.1.311.60.2.1.2": "JURISDICTION_OF_INCORPORATION_SP",
    "1.3.6.1.4.1.311.60.2.1.3": "JURISDICTION_OF_INCORPORATION_C",
}


def _mbedtls_name(name) -> str:
    return ", ".join(
        " + ".join(f"{_MBEDTLS_SHORT_NAMES.get(a['type'].dotted, '??')}={_dn_value(a['value'])}" for a in rdn)
        for rdn in name.chosen
    )


def _dn_value(value) -> str:
    """An attribute value as LIEF 1.0 writes it, measured byte by byte on
    2026-12-02: the raw bytes, a control byte (below 0x20) dropped, and
    `,=+<>#;"\\` escaped with a backslash wherever they stand; spaces are kept
    as they are, first and last too. The bytes read as UTF-8; where they are
    not UTF-8, LIEF gives the repr of a bytes object, and here the bad bytes
    are written as `\\xNN` instead."""
    from asn1crypto import core

    raw = value.chosen.contents if isinstance(value, core.Choice) else value.contents
    out = bytearray()
    for byte in raw:
        if byte < 0x20:
            continue
        if byte in b',=+<>#;"\\':
            out += b"\\"
        out.append(byte)
    return out.decode("utf-8", errors="backslashreplace")


def _certificates_listed(signature) -> int:
    """How many certificates the blob lists, 0 when it cannot be read. asn1crypto
    reads only the headers of the set here, not the certificates."""
    try:
        from asn1crypto import cms

        listed = cms.ContentInfo.load(bytes(signature.raw_der))["content"]["certificates"]
        return len(listed) if listed is not None else 0
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return 0


def _asn1_certificates(signature) -> list[Certificate] | None:
    """Every certificate of the blob, in the form `_lief_certificates` gives,
    read by asn1crypto; None when the blob cannot be read."""
    try:
        from asn1crypto import cms

        listed = cms.ContentInfo.load(bytes(signature.raw_der))["content"]["certificates"]
        out = []
        for choice in listed or ():
            if choice.name != "certificate":
                continue
            cert = choice.chosen
            tbs = cert["tbs_certificate"]
            validity = tbs["validity"]
            out.append(Certificate(
                subject=_mbedtls_name(cert.subject),
                issuer=_mbedtls_name(cert.issuer),
                valid_from=f"{validity['not_before'].native:%Y-%m-%d %H:%M:%S}",
                valid_to=f"{validity['not_after'].native:%Y-%m-%d %H:%M:%S}",
                serial=tbs["serial_number"].contents.hex(),
                algorithm=cert["signature_algorithm"]["algorithm"].dotted,
                # LIEF's is_ca is true when there is no basicConstraints at all,
                # which is how a v1 root and many old leaves read (measured on
                # 246 System32 files); the same here, so the lists agree.
                is_ca=cert.basic_constraints_value is None or bool(cert.ca),
            ))
        return out
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        # What asn1crypto raises on a blob or a field it cannot read: a blob
        # that cannot be read lists nothing, and LIEF's list stands.
        return None


def _cert_date(value) -> str | None:
    """LIEF hands back [Y, M, D, h, m, s]; the model promises text.

    The spike printed those lists raw, which is fine on a terminal and useless
    in JSON.
    """
    try:
        year, month, day, hour, minute, second = value
    except (TypeError, ValueError):
        return None
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"


def _timestamp(path: Path) -> tuple[str | None, str | None, str | None]:
    """Decode the RFC3161 token that LIEF hands over but does not open.

    LIEF exposes the countersignature as a structure and stops there: the time
    the file was signed lives in the TSTInfo inside it. Without that time a
    countersignature proves nothing, which matters most for a certificate that
    has since expired — the fixture in this repository is exactly that case.

    signify was the obvious way to do this and was dropped: it depends on
    oscrypto, unmaintained since March 2022, whose libcrypto version detection
    fails against OpenSSL 3.x. That surfaced as LibraryNotFoundError on the
    Linux CI while Windows was fine. asn1crypto is pure Python and already
    understands the structure.

    Returns the reason as a third value rather than swallowing it: a timestamp
    missing because the token was absent and one missing because the decoder
    raised look identical from the outside, and only one is a fact about the
    file.
    """
    try:
        from asn1crypto import cms

        binary = pe.parse(path)
        if binary is None or not binary.signatures:
            return None, None, None

        return timestamp_of(cms.ContentInfo.load(bytes(binary.signatures[0].raw_der)))
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        return None, None, f"{type(exc).__name__}: {exc}"


def timestamp_of(content) -> tuple[str | None, str | None, str | None]:
    """The signing time and its authority, whichever form the file used.

    Authenticode countersigns in two ways and this package looked for one of
    them. Two Canon printer drivers came back with no timestamp on 2026-09-26
    while Windows read `CN=DigiCert Timestamp 2021` out of the same bytes: they
    use the older PKCS#9 form, a whole SignerInfo in an unsigned attribute
    called `counter_signature`, and the RFC3161 token this looked for was
    simply not there. "No timestamp" was returned as a fact about the file when
    it was a form nobody had looked for — and a signature whose time cannot be
    read stops being verifiable the day its certificate expires, so the two
    answers are not close to each other.
    """
    from asn1crypto import tsp

    signer = content["content"]["signer_infos"][0]
    unsigned = {attribute["type"].native: attribute for attribute in signer["unsigned_attrs"]}

    token = unsigned.get("microsoft_time_stamp_token")
    if token is not None:
        signed = token["values"][0]["content"]
        tst_info = signed["encap_content_info"]["content"].contents
        info = tsp.TSTInfo.load(tst_info)
        when = info["gen_time"].native
        if not when:
            return None, _authority(signed), "the token carried no gen_time"
        problem = _token_problem(info, signed, tst_info, signer["signature"].native)
        if problem:
            return None, None, problem
        return _in_utc(when), _authority(signed), None

    counter = unsigned.get("counter_signature")
    if counter is not None:
        return _countersigned(counter["values"][0], content)

    return None, None, None


# ---------------------------------------------------------------------------
# whether a countersignature counts (#92)
# ---------------------------------------------------------------------------
#
# Both forms sit in an unsigned attribute, which no signature covers (RFC 5652
# §5.3): anyone can change one or move it from another file. What binds it is
# inside it. Its digest is the hash of this signature's value (RFC 3161 §2.4.2
# for the token's messageImprint, RFC 5652 §11.4 for a PKCS#9 countersignature),
# and the authority's signature covers that digest and the time (RFC 5652
# §5.4). Until 2026-12 none of that was checked, and LIEF believes the token
# too: a token with its year changed to 2030 read as "timestamp 2030-08-05",
# and one moved onto a driver whose certificate had expired made
# `certificate_expired` disappear. A countersignature that does not verify is
# reported as not counted, with the reason, and its time is not used.


def _token_problem(info, signed, tst_info: bytes, outer_signature: bytes) -> str | None:
    """Why an RFC 3161 token does not vouch for this signature, or None."""
    imprint = info["message_imprint"]
    if imprint["hashed_message"].native != _digest(imprint["hash_algorithm"]["algorithm"].native, outer_signature):
        return "the token is not this signature's: its imprint covers another signature"
    return _signer_problem(
        signed["signer_infos"][0],
        tst_info,
        signed["certificates"],
        "the authority's digest does not cover the token it signed",
    )


def _signer_problem(signer, covered: bytes, certificates, wrong_digest: str) -> str | None:
    """Why `signer` does not vouch for `covered`, or None when it does.

    Their `message_digest` is the hash of `covered`, and the signature is over
    the attributes, DER-encoded with the SET tag rather than the [0] they are
    stored under (RFC 5652 §5.4). Both forms have them: a token's content is not
    id-data, which makes them mandatory (§5.3), and a countersignature's time is
    one of them. Without them nothing ties the signer to `covered`.
    """
    from asn1crypto import core
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

    algorithm = signer["digest_algorithm"]["algorithm"].native
    attributes = signer["signed_attrs"]
    if isinstance(attributes, core.Void) or not len(attributes):
        return "the authority signed no attributes, so nothing ties it to this signature"
    digests = [a["values"][0].native for a in attributes if a["type"].native == "message_digest"]
    if len(digests) != 1 or digests[0] != _digest(algorithm, covered):
        return wrong_digest

    certificate = _certificate_named(signer["sid"], certificates)
    if certificate is None:
        return "the authority's certificate is not in the signature"
    try:
        _verify(
            certificate.public_key.dump(),
            signer["signature"].native,
            signer["signature_algorithm"],
            b"\x31" + attributes.dump()[1:],
            algorithm,
        )
    except InvalidSignature:
        return "the authority's signature does not verify"
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        return f"the authority's signature could not be checked: {exc}"
    return None


def _digest(algorithm: str, data: bytes) -> bytes:
    import hashlib

    return hashlib.new(algorithm, data).digest()


def _verify(public_key: bytes, value: bytes, scheme, data: bytes, algorithm: str) -> None:
    """Raises InvalidSignature unless `value` signs `data` under `public_key`.

    `public_key` is a DER SubjectPublicKeyInfo, `scheme` the SignerInfo's
    signature algorithm, `algorithm` its digest algorithm. The keys timestamp
    authorities sign with: RSA, in PKCS#1 v1.5 or PSS, and ECDSA. Anything else
    raises ValueError, and the timestamp is then not counted rather than taken
    on trust. So does MD5, whose collisions are chosen-prefix: a signature over
    it proves no time even when it holds.

    One RSA form outside the standard is accepted, because Windows takes it and
    old timestamp authorities signed that way: the 20 bytes of the SHA-1 alone,
    without the DigestInfo that names the hash (RFC 8017 §9.2). It is tried only
    after the normal check has failed and only for SHA-1, and the padding and
    every byte of the digest still have to be the ones expected.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import NoDigestInfo

    hashes_by_name: dict[str, hashes.HashAlgorithm] = {
        "sha1": hashes.SHA1(), "sha224": hashes.SHA224(),
        "sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512(),
    }

    def hash_named(name: str) -> hashes.HashAlgorithm:
        if name not in hashes_by_name:
            raise ValueError(f"digest algorithm {name} is not supported")
        return hashes_by_name[name]

    chosen = hash_named(algorithm)
    key = serialization.load_der_public_key(public_key)

    if isinstance(key, rsa.RSAPublicKey):
        if scheme.signature_algo == "rsassa_pss":
            parameters = scheme["parameters"]
            mask = parameters["mask_gen_algorithm"]["parameters"]["algorithm"].native
            pss = padding.PSS(
                mgf=padding.MGF1(hash_named(mask)),
                salt_length=parameters["salt_length"].native,
            )
            key.verify(value, data, pss, hash_named(parameters["hash_algorithm"]["algorithm"].native))
        else:
            try:
                key.verify(value, data, padding.PKCS1v15(), chosen)
            except InvalidSignature:
                if algorithm != "sha1":
                    raise
                signed = key.recover_data_from_signature(value, padding.PKCS1v15(), NoDigestInfo())
                if signed != _digest("sha1", data):
                    raise
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(value, data, ec.ECDSA(chosen))
    else:
        raise ValueError(f"a {type(key).__name__} is not a key a timestamp is signed with")


def _certificate_named(sid, certificates):
    """The certificate a signer identifier points at, out of the ones present.

    The issuer is compared on its DER bytes first, and as a name (RFC 5280
    §7.1, asn1crypto's `==`) only when the bytes differ: the comparison as a
    name prepares every string of both, and was most of the time a timestamp
    took to check (CodSpeed, 2026-12-02: 22.9 to 30.1 ms). A signer almost
    always copies its issuer from its certificate, byte for byte.
    """
    from asn1crypto import x509

    if sid.name == "issuer_and_serial_number":
        serial = sid.chosen["serial_number"].native
        issuer = sid.chosen["issuer"]
        issuer_der = issuer.dump()
    for wrapped in certificates or ():
        certificate = wrapped.chosen
        if not isinstance(certificate, x509.Certificate):
            continue
        if sid.name == "issuer_and_serial_number":
            if certificate.serial_number == serial and (
                certificate.issuer.dump() == issuer_der or certificate.issuer == issuer
            ):
                return certificate
        elif sid.name == "subject_key_identifier" and certificate.key_identifier == sid.chosen.native:
            return certificate
    return None


def _in_utc(when: datetime | None) -> str | None:
    """A signing time as text, converted to UTC rather than labelled as it.

    DER requires `Z`, and BER or a malformed blob does not: `+0200` was printed
    as local time with " UTC" after it, two hours off on the date that decides
    whether an expired certificate is covered. A time with no zone at all says
    so instead of being given one.
    """
    if not when:
        return None
    if when.tzinfo is None:
        return f"{when:%Y-%m-%d %H:%M:%S} (no time zone stated)"
    return f"{when.astimezone(UTC):%Y-%m-%d %H:%M:%S} UTC"


def _countersigned(counter, content) -> tuple[str | None, str | None, str | None]:
    """The PKCS#9 form: a SignerInfo over the outer signature.

    Its time is an ordinary `signing_time` signed attribute. Its certificate is
    not bundled with it — it is named by issuer and serial and has to be found
    among the ones the outer signature already carries, which is why the
    timestamper used to end up in the chain looking like any other certificate.
    """
    times = [
        attribute for attribute in counter["signed_attrs"]
        if attribute["type"].native == "signing_time"
    ]
    when = times[0]["values"][0].native if times else None
    certificates = content["content"]["certificates"]
    named = _certificate_named(counter["sid"], certificates)
    authority = _distinguished_name(named.subject) if named is not None else None
    if not when:
        return None, authority, "the countersignature carried no signing_time"
    problem = _signer_problem(
        counter,
        content["content"]["signer_infos"][0]["signature"].native,
        certificates,
        "the countersignature is not this signature's: its digest covers another signature",
    )
    if problem:
        return None, None, problem
    return _in_utc(when), authority, None


# asn1crypto names an attribute type in words; LIEF, and every certificate viewer,
# by its X.520 short name. The report shows the signer through LIEF and the
# timestamper through asn1crypto, and on 2026-10-09 showed `C=US, O=…, CN=…`
# three lines above `Common Name: …; Organization: …; Country: US` on gpg.exe,
# docker.exe and Code.exe. One spelling, the signer's.
_SHORT_NAMES = {
    "common_name": "CN",
    "organization_name": "O",
    "organizational_unit_name": "OU",
    "country_name": "C",
    "state_or_province_name": "ST",
    "locality_name": "L",
    "email_address": "emailAddress",
    "serial_number": "serialNumber",
    "street_address": "STREET",
    "domain_component": "DC",
    "business_category": "businessCategory",
    "jurisdiction_country_name": "jurisdictionC",
    "jurisdiction_state_or_province_name": "jurisdictionST",
    "jurisdiction_locality_name": "jurisdictionL",
}


def _distinguished_name(name) -> str:
    """An asn1crypto Name as `C=US, O=DigiCert, Inc., CN=DigiCert Timestamp 2021`.

    In the order the certificate stores it, which is the order LIEF prints the
    signer in. A type this table has no short name for keeps asn1crypto's word
    or its dotted identifier, which is still one spelling: `kind=value`.
    """
    parts = []
    for rdn in name.chosen:
        for attribute in rdn:
            kind = attribute["type"].native
            parts.append(f"{_SHORT_NAMES.get(kind, kind)}={attribute['value'].native}")
    return ", ".join(parts)


def _authority(signed) -> str | None:
    """The timestamping authority: the one certificate in the token that is not a CA.

    A token bundles the authority together with the CA that vouches for it, so
    the leaf is the one that actually issued the time.
    """
    for wrapped in signed["certificates"]:
        certificate = wrapped.chosen
        constraints = certificate.basic_constraints_value
        if not (constraints and constraints["ca"].native):
            return _distinguished_name(certificate.subject)
    return None


# ---------------------------------------------------------------------------
# path B — catalog, Windows only
# ---------------------------------------------------------------------------


def _catalog(path: Path) -> Signature | None:
    """Ask Windows, which consults the catalog store as well as the file.

    A subprocess rather than WinVerifyTrust through ctypes: it is the version
    that works today, and the API is the version that stops paying for a
    PowerShell start-up once batch mode makes that cost visible.

    None means one thing: Windows looked and the file is not signed. Every other
    outcome is UNKNOWN, with its reason. Failures used to be None as well, and
    `inspect` reads None as "no catalog entry": started from PowerShell 7, whose
    module path broke the call, exeradar called notepad.exe unsigned.
    """
    try:
        completed = _ask_powershell(path)
    except (OSError, subprocess.SubprocessError) as exc:
        return _could_not_tell(_why_powershell_failed(exc))
    return _catalog_answer(completed.returncode, completed.stdout)


def _why_powershell_failed(exc: OSError | subprocess.SubprocessError) -> str:
    """What to tell the reader when PowerShell gave no answer at all."""
    if isinstance(exc, subprocess.TimeoutExpired):
        return f"Windows PowerShell did not answer within {_POWERSHELL_TIMEOUT} s"
    return f"Windows PowerShell could not be started ({exc})"


def _could_not_tell(reason: str) -> Signature:
    """Path B ran and reached no conclusion — which is not "no catalog entry"."""
    return Signature(
        state=SignatureState.UNKNOWN,
        verified=None,
        detail=f"catalog check could not conclude: {reason}",
    )


def _system_folder() -> str:
    """The folder Windows names as its system folder; OSError when it names none.

    Asked of Windows and not read from SystemRoot or windir, which hold whatever
    the process that started this one put there.
    """
    if sys.platform != "win32":
        raise FileNotFoundError("there is no Windows system folder on this platform")
    buffer = ctypes.create_unicode_buffer(260)   # MAX_PATH
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    # 0 when it fails; the length it needs, and nothing written, when it does not fit
    length = kernel32.GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise OSError(f"Windows did not name its system folder, error {ctypes.get_last_error()}")
    return buffer.value


def _ask_powershell(path: Path) -> subprocess.CompletedProcess[str]:
    """Run the one script path B has, about `path`, and return what it said."""
    # The path travels in an environment variable and is never part of the
    # script. It used to be interpolated as a single-quoted literal with the
    # ASCII quote doubled, and PowerShell closes that literal on U+2018, U+2019,
    # U+201A and U+201B as well: a file named `a’; <command>; ’b.exe`, legal on
    # NTFS, ran <command>. $args is not populated under -Command, which is why it
    # was interpolated at all; $env: is, and what it holds is data whatever it
    # contains, so there is no escaping left to get wrong.
    script = (
        # A certificate Subject carries whichever alphabet the CA uses, and
        # PowerShell writes stdout in the console encoding — cp850 or cp1252
        # depending on the machine. Both ends are pinned to UTF-8 so that the
        # same file gives the same answer on every Windows install.
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
        "$ErrorActionPreference='Stop';"
        f"$s = Get-AuthenticodeSignature -LiteralPath $env:{_TARGET_VARIABLE};"
        # JSON, not fields joined by `|`: a Subject may contain the separator
        # (O=Contoso|Fabrikam), and then part of the signer's name was read as
        # the timestamper. The values are made strings here because Windows
        # PowerShell serialises an enum as its number.
        '[ordered]@{Status="$($s.Status)";Type="$($s.SignatureType)";'
        'Signer="$($s.SignerCertificate.Subject)";'
        'Stamper="$($s.TimeStamperCertificate.Subject)"} | ConvertTo-Json -Compress'
    )
    # PowerShell 7 exports a PSModulePath with its own module directory first.
    # Windows PowerShell inherited it, found PowerShell 7's
    # Microsoft.PowerShell.Security before its own, could not load it and exited
    # 1 — so every catalog-signed file came out unsigned when exeradar was started
    # from pwsh. Without the variable, Windows PowerShell builds its default path.
    env = {name: value for name, value in os.environ.items() if name.upper() != "PSMODULEPATH"}
    env[_TARGET_VARIABLE] = str(path)
    powershell = os.path.join(_system_folder(), "WindowsPowerShell", "v1.0", "powershell.exe")
    return subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=_POWERSHELL_TIMEOUT, env=env,
    )


def _catalog_answer(returncode: int, stdout: str | None) -> Signature | None:
    """What PowerShell's reply says about the file: a catalog signature, None
    when Windows says it is not signed, UNKNOWN for anything else."""
    if returncode != 0:
        return _could_not_tell(f"Windows PowerShell exited {returncode} without an answer")
    # capture_output collects the pipes on reader threads, so a decoding failure
    # there does not reach this frame as an exception: it leaves stdout as None.
    # Dereferencing that raised AttributeError, which the except in `_catalog`
    # does not cover — a crash instead of the honest "I could not tell".
    if not stdout:
        return _could_not_tell("Windows PowerShell gave no answer")

    # An answer that is not JSON is one `_catalog_fields` explains cannot come
    # with exit 0; should it come anyway, it is PowerShell not answering, and the
    # honest reply is "I could not tell" rather than a traceback out of `analyze`.
    try:
        fields = _catalog_fields(stdout)
    except ValueError:
        return _could_not_tell("Windows PowerShell answered something that is not JSON")
    if fields["Status"] == "NotSigned":
        return None
    if fields["Status"] != "Valid" or fields["Type"] != "Catalog":
        return _could_not_tell(f"Windows answered {fields['Status']}/{fields['Type']}, which path B does not resolve")

    return Signature(
        state=SignatureState.CATALOG,
        verified=True,
        signer=fields["Signer"] or None,
        timestamper=fields["Stamper"] or None,
        detail="signed by catalog, not by an embedded blob",
    )


def _catalog_fields(stdout: str) -> dict[str, str]:
    """The four values of an answer the script gave with exit code 0, as text."""
    # Exit 0 is always one JSON object, so it is parsed without a fallback. The
    # script prints one hashtable through ConvertTo-Json and nothing else, and
    # under $ErrorActionPreference='Stop' every failure — no such file, a
    # directory, access denied, a file in use — ends it with exit code 1 before
    # that line, which `_catalog_answer` has already turned away. Measured with
    # the real PowerShell on 2026-10-07 and held by test_catalog_encoding.py; the
    # not-JSON and not-an-object branches that were here could not be reached.
    answer = json.loads(stdout)
    return {key: str(answer.get(key) or "").strip() for key in ("Status", "Type", "Signer", "Stamper")}
