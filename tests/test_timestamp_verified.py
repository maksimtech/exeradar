"""A countersignature counts only if it is this signature's, and its authority signed it (#92).

The time a signature was made sits in an unsigned attribute of its SignerInfo:
an RFC 3161 token (`microsoft_time_stamp_token`) or the older PKCS#9
`counter_signature`. Unsigned means no signature covers it (RFC 5652 §5.3), so
what binds it is inside it: its digest is the hash of the outer signature
(RFC 3161 §2.4.2, RFC 5652 §11.4), and the authority's signature covers that
digest and the time (RFC 5652 §5.4).

`timestamp_of` read the time and checked neither. With the year of the
python.exe fixture's genTime changed to 2030, exeradar said `verified=True`,
"timestamp 2030-08-05", while Windows said the hash was wrong; and since
`law_checker` drops `certificate_expired` when a timestamp is present, a token
moved from another file onto a driver whose certificate had expired made the
finding disappear.

Derived data, all of it: the recorded blobs with a few bytes changed in place,
so every other byte is as recorded. The forms are the two real fixtures,
python.exe (RFC 3161) and the Canon driver's blob (PKCS#9).
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest
from asn1crypto import cms, tsp, x509

from exeradar import signature
from exeradar.formats import pe
from exeradar.law_checker import findings_of
from exeradar.models import ExeResult, Strings

FIXTURES = Path(__file__).parent / "fixtures"
PYTHON = FIXTURES / "python.exe"
CANON = FIXTURES / "canon_countersignature.der"

# python.exe's token says 2026-08-05 11:45:32.939 UTC; its signer expired 2026-08-07.
GEN_TIME = b"20260805114532"
# The Canon countersignature's signing_time, a UTCTime.
SIGNING_TIME = b"220309"


def _python_der() -> bytes:
    # The binary is held while its bytes are copied: raw_der is a view into
    # LIEF's memory, and a temporary binary can be freed before the copy.
    binary = pe.parse(PYTHON)
    return bytes(binary.signatures[0].raw_der)


def _outer_signature(der: bytes) -> bytes:
    return cms.ContentInfo.load(der)["content"]["signer_infos"][0]["signature"].native


def _flipped(der: bytes, value: bytes) -> bytes:
    """`der` with the last byte of `value` changed, wherever `value` sits."""
    assert der.count(value) == 1
    return der.replace(value, value[:-1] + bytes([value[-1] ^ 1]))


def _authority_of_token(der: bytes):
    signer = cms.ContentInfo.load(der)["content"]["signer_infos"][0]
    token = next(a for a in signer["unsigned_attrs"] if a["type"].native == "microsoft_time_stamp_token")
    signed = token["values"][0]["content"]
    return signed["encap_content_info"]["content"].contents, signed["signer_infos"][0]


def _timestamp(der: bytes):
    return signature.timestamp_of(cms.ContentInfo.load(der))


# ── the real ones still count ───────────────────────────────────────────────

def test_the_rfc3161_token_of_python_exe_verifies():
    when, authority, problem = _timestamp(_python_der())

    assert problem is None
    assert when == "2026-08-05 11:45:32 UTC"
    assert authority and "Time Stamping" in authority


def test_the_pkcs9_countersignature_of_the_canon_driver_verifies():
    when, authority, problem = _timestamp(CANON.read_bytes())

    assert problem is None
    assert when is not None and when.startswith("2022-03-09")
    assert authority == "C=US, O=DigiCert, Inc., CN=DigiCert Timestamp 2021"


# ── RFC 3161 ────────────────────────────────────────────────────────────────

def test_a_changed_time_is_not_a_time():
    """The fixture with genTime's year set to 2030: the authority's digest no
    longer covers what it signed."""
    der = _python_der()
    assert der.count(GEN_TIME) == 1

    when, authority, problem = _timestamp(der.replace(GEN_TIME, b"2030" + GEN_TIME[4:]))

    assert when is None and authority is None
    assert problem and "digest" in problem


def test_a_changed_time_with_its_digest_recomputed_fails_on_the_signature():
    """The forger also replaces the authority's message_digest with the hash of
    the new TSTInfo. Every digest then agrees, and only the authority's
    signature, over its signed attributes, can tell."""
    der = _python_der()
    tst_info, authority = _authority_of_token(der)
    algorithm = authority["digest_algorithm"]["algorithm"].native
    old = hashlib.new(algorithm, tst_info).digest()
    new = hashlib.new(algorithm, tst_info.replace(GEN_TIME, b"2030" + GEN_TIME[4:])).digest()
    assert der.count(old) == 1

    forged = der.replace(GEN_TIME, b"2030" + GEN_TIME[4:]).replace(old, new)
    when, _, problem = _timestamp(forged)

    assert when is None
    assert problem and "signature" in problem and "does not verify" in problem


def test_a_token_from_another_signature_is_not_this_ones():
    """A transplant, seen from the token's side: the outer signature differs
    from the one the token's messageImprint covers."""
    der = _python_der()

    when, _, problem = _timestamp(_flipped(der, _outer_signature(der)))

    assert when is None
    assert problem and "not this signature's" in problem


def test_the_token_still_says_when_it_claims_to_be_from():
    """Not counted is not unread: the TSTInfo is decoded as before, and its own
    claim is still what tsp reads. This pins the fixture the tests above edit."""
    tst_info, _ = _authority_of_token(_python_der())
    assert tsp.TSTInfo.load(tst_info)["gen_time"].native.year == 2026


# ── PKCS#9 ──────────────────────────────────────────────────────────────────

def test_a_countersignature_of_another_signature_is_not_this_ones():
    der = CANON.read_bytes()

    when, _, problem = _timestamp(_flipped(der, _outer_signature(der)))

    assert when is None
    assert problem and "not this signature's" in problem


def test_a_changed_signing_time_fails_on_the_signature():
    """signing_time is a signed attribute of the countersignature: changing it
    leaves every digest as it was and breaks the signature."""
    der = CANON.read_bytes()
    assert der.count(SIGNING_TIME) == 1

    when, _, problem = _timestamp(der.replace(SIGNING_TIME, b"230309"))

    assert when is None
    assert problem and "does not verify" in problem


# ── what the report then says ───────────────────────────────────────────────

def test_a_forged_token_brings_the_expired_certificate_back(tmp_path):
    """End to end on a file: the token of python.exe with its year changed. The
    signer expired on 2026-08-07, and without a timestamp that counts, the
    finding is raised as for any expired certificate."""
    data = PYTHON.read_bytes()
    assert data.count(GEN_TIME) == 1
    forged = tmp_path / "forged.exe"
    forged.write_bytes(data.replace(GEN_TIME, b"2030" + GEN_TIME[4:]))

    found = signature.inspect(forged)

    assert found.timestamp is None
    assert found.timestamper is None
    assert "timestamp not counted" in found.detail
    result = ExeResult(path=str(forged), size=len(data), sha256="aa", format="PE",
                       strings=Strings(), signature=found)
    later = datetime(2026, 12, 2, tzinfo=UTC)
    assert "certificate_expired" in findings_of(result, now=later)


def test_the_real_python_exe_is_still_covered(tmp_path):
    """The same check on the file as recorded: its timestamp counts, so the
    expired certificate is not a finding."""
    found = signature.inspect(PYTHON)
    result = ExeResult(path=str(PYTHON), size=1, sha256="aa", format="PE",
                       strings=Strings(), signature=found)

    assert found.timestamp == "2026-08-05 11:45:32 UTC"
    assert "certificate_expired" not in findings_of(result, now=datetime(2026, 12, 2, tzinfo=UTC))


@pytest.mark.parametrize("year", [b"2030", b"2019"])
def test_neither_a_later_nor_an_earlier_forged_year_counts(year):
    der = _python_der()

    when, _, _ = _timestamp(der.replace(GEN_TIME, year + GEN_TIME[4:]))

    assert when is None


# ── what the two fixtures do not reach ──────────────────────────────────────
#
# Both recorded authorities sign with RSA in PKCS#1 v1.5 and name themselves by
# issuer and serial. The other forms are checked on keys made here.

DATA = b"the signed attributes"


def _public(key) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def test_an_ecdsa_authority_is_checked():
    from asn1crypto import algos
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    value = key.sign(DATA, ec.ECDSA(hashes.SHA256()))
    scheme = algos.SignedDigestAlgorithm({"algorithm": "sha256_ecdsa"})

    signature._verify(_public(key), value, scheme, DATA, "sha256")
    with pytest.raises(InvalidSignature):
        signature._verify(_public(key), value, scheme, DATA + b".", "sha256")


def test_an_rsa_pss_authority_is_checked_with_its_own_parameters():
    """PSS carries its hash, mask and salt length in the algorithm's parameters,
    and those are what the signature is checked with."""
    from asn1crypto import algos
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    value = key.sign(DATA, padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384())
    scheme = algos.SignedDigestAlgorithm({
        "algorithm": "rsassa_pss",
        "parameters": {
            "hash_algorithm": {"algorithm": "sha384"},
            "mask_gen_algorithm": {"algorithm": "mgf1", "parameters": {"algorithm": "sha384"}},
            "salt_length": 48,
        },
    })

    signature._verify(_public(key), value, scheme, DATA, "sha384")
    with pytest.raises(InvalidSignature):
        signature._verify(_public(key), value, scheme, DATA + b".", "sha384")


def test_a_key_no_authority_signs_with_is_refused_not_trusted():
    from asn1crypto import algos
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    scheme = algos.SignedDigestAlgorithm({"algorithm": "ed25519"})

    with pytest.raises(ValueError, match="not a key a timestamp is signed with"):
        signature._verify(_public(key), key.sign(DATA), scheme, DATA, "sha256")


def test_a_digest_algorithm_not_known_is_refused_not_trusted():
    with pytest.raises(ValueError, match="sha3_256 is not supported"):
        signature._verify(b"", b"", None, DATA, "sha3_256")


def test_an_md5_signature_is_refused_not_trusted():
    """MD5 collisions are chosen-prefix since 2007 and forged a code-signing
    certificate in 2012 (Flame): a timestamp signed over MD5 proves no time,
    even when the signature holds."""
    from asn1crypto import algos
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    value = key.sign(DATA, padding.PKCS1v15(), hashes.MD5())
    scheme = algos.SignedDigestAlgorithm({"algorithm": "md5_rsa"})

    with pytest.raises(ValueError, match="md5 is not supported"):
        signature._verify(_public(key), value, scheme, DATA, "md5")


# ── the old form: the digest alone, without its DigestInfo ──────────────────
#
# PKCS#1 v1.5 signs a DigestInfo, which names the hash next to the digest
# (RFC 8017 §9.2). Old timestamp authorities signed the 20 bytes of the SHA-1
# alone, and Windows takes it. The blocks are built here byte by byte: a library
# only makes the right ones.


@pytest.fixture(scope="module")
def rsa_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _block(content: bytes, padding: int | None = None, after: bytes = b"") -> bytes:
    """00 01 FF..FF 00 `content` `after`, as long as the key: 256 bytes."""
    padding = 253 - len(content) - len(after) if padding is None else padding
    return b"\x00\x01" + b"\xff" * padding + b"\x00" + content + after


def _signed_block(key, block: bytes) -> bytes:
    assert len(block) == 256
    numbers = key.private_numbers()
    return pow(int.from_bytes(block, "big"), numbers.d, numbers.public_numbers.n).to_bytes(256, "big")


def _check(key, block: bytes, algorithm: str, data: bytes = DATA, scheme: str = "rsassa_pkcs1v15") -> None:
    from asn1crypto import algos

    signed = _signed_block(key, block)
    signature._verify(_public(key), signed, algos.SignedDigestAlgorithm({"algorithm": scheme}), data, algorithm)


SHA1 = hashlib.sha1(DATA).digest()
SHA1_PREFIX = bytes.fromhex("3021300906052b0e03021a05000414")


@pytest.mark.parametrize("scheme", ["rsassa_pkcs1v15", "sha1_rsa"])
def test_a_bare_sha1_digest_is_accepted(rsa_key, scheme):
    _check(rsa_key, _block(SHA1), "sha1", scheme=scheme)


def test_a_sha1_digest_in_its_digestinfo_is_still_accepted(rsa_key):
    """The normal form, built with the same helper: what the refusals below
    refuse is the block, not the way this file makes one."""
    _check(rsa_key, _block(SHA1_PREFIX + SHA1), "sha1")


@pytest.mark.parametrize(
    "block",
    [
        pytest.param(_block(SHA1, after=b"\x00"), id="one byte after the digest"),
        pytest.param(_block(SHA1, padding=8, after=b"\x5a" * 225), id="short padding, the rest after the digest"),
        pytest.param(_block(b"\x5a" * 225 + SHA1, padding=8), id="short padding, the rest before the digest"),
        pytest.param(b"\x00\x01" + b"\xff" * 7 + b"\x00" + b"\x5a" * 226 + SHA1, id="seven bytes of padding"),
        pytest.param(b"\x00\x01" + b"\xff" * 232 + b"\xfe\x00" + SHA1, id="a padding byte that is not FF"),
        pytest.param(b"\x00\x02" + b"\xff" * 233 + b"\x00" + SHA1, id="the block type of encryption"),
        pytest.param(_block(SHA1[:-1]), id="nineteen bytes of the digest"),
        pytest.param(_block(b""), id="no digest"),
        pytest.param(_block(hashlib.sha1(DATA + b".").digest()), id="the digest of other data"),
        pytest.param(_block(hashlib.md5(DATA).digest()), id="a bare MD5"),
        pytest.param(_block(hashlib.sha256(DATA).digest()), id="a bare SHA-256 called SHA-1"),
        pytest.param(_block(SHA1_PREFIX + SHA1, after=b"\x00"), id="one byte after the DigestInfo"),
    ],
)
def test_any_other_block_is_refused(rsa_key, block):
    from cryptography.exceptions import InvalidSignature

    with pytest.raises(InvalidSignature):
        _check(rsa_key, block, "sha1")


@pytest.mark.parametrize("algorithm", ["sha224", "sha256", "sha384", "sha512"])
def test_a_bare_digest_is_accepted_for_sha1_only(rsa_key, algorithm):
    from cryptography.exceptions import InvalidSignature

    with pytest.raises(InvalidSignature):
        _check(rsa_key, _block(hashlib.new(algorithm, DATA).digest()), algorithm)


def test_a_bare_md5_digest_is_refused_as_md5_is(rsa_key):
    with pytest.raises(ValueError, match="md5 is not supported"):
        _check(rsa_key, _block(hashlib.md5(DATA).digest()), "md5")


def test_a_bare_digest_is_not_accepted_where_pss_is_named(rsa_key):
    from asn1crypto import algos
    from cryptography.exceptions import InvalidSignature

    scheme = algos.SignedDigestAlgorithm({
        "algorithm": "rsassa_pss",
        "parameters": {
            "hash_algorithm": {"algorithm": "sha1"},
            "mask_gen_algorithm": {"algorithm": "mgf1", "parameters": {"algorithm": "sha1"}},
            "salt_length": 20,
        },
    })

    with pytest.raises(InvalidSignature):
        signature._verify(_public(rsa_key), _signed_block(rsa_key, _block(SHA1)), scheme, DATA, "sha1")


def _countersigned_with_a_bare_digest(key, over: bytes | None = None):
    """Canon's blob, its countersignature made again by `key` over a bare SHA-1.

    `over` is what is signed instead of the countersignature's own attributes.
    """
    from asn1crypto import keys

    content = cms.ContentInfo.load(CANON.read_bytes())
    signer = content["content"]["signer_infos"][0]
    counter = next(a for a in signer["unsigned_attrs"] if a["type"].native == "counter_signature")["values"][0]
    authority = signature._certificate_named(counter["sid"], content["content"]["certificates"])
    authority["tbs_certificate"]["subject_public_key_info"] = keys.PublicKeyInfo.load(_public(key))
    for attribute in counter["signed_attrs"]:
        if attribute["type"].native == "message_digest":
            attribute["values"] = [hashlib.sha1(signer["signature"].native).digest()]
    counter["digest_algorithm"] = {"algorithm": "sha1"}
    counter["signature_algorithm"] = {"algorithm": "rsassa_pkcs1v15"}
    covered = b"\x31" + counter["signed_attrs"].dump(force=True)[1:]
    digest = hashlib.sha1(covered if over is None else over).digest()
    counter["signature"] = _signed_block(key, _block(digest))
    return content


def test_the_time_of_a_countersignature_over_a_bare_digest_counts(rsa_key):
    when, authority, problem = signature.timestamp_of(_countersigned_with_a_bare_digest(rsa_key))

    assert problem is None
    assert when is not None and when.startswith("2022-03-09")
    assert authority is not None and "DigiCert Timestamp 2021" in authority


def test_a_bare_digest_of_something_else_gives_no_time(rsa_key):
    when, authority, problem = signature.timestamp_of(_countersigned_with_a_bare_digest(rsa_key, over=b"else"))

    assert when is None and authority is None
    assert problem == "the authority's signature does not verify"


@pytest.mark.parametrize(("hash_algorithm", "mask"), [("sha3_256", "sha256"), ("sha256", "md5")])
def test_pss_parameters_not_known_are_refused_not_trusted(hash_algorithm, mask):
    """PSS names its own hash and mask: one not supported is refused the same
    way, not a KeyError that escapes `_signer_problem`."""
    from asn1crypto import algos
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    scheme = algos.SignedDigestAlgorithm({
        "algorithm": "rsassa_pss",
        "parameters": {
            "hash_algorithm": {"algorithm": hash_algorithm},
            "mask_gen_algorithm": {"algorithm": "mgf1", "parameters": {"algorithm": mask}},
            "salt_length": 32,
        },
    })

    with pytest.raises(ValueError, match="is not supported"):
        signature._verify(_public(key), b"\x00" * 256, scheme, DATA, "sha256")


def test_a_signature_that_cannot_be_checked_is_not_counted(monkeypatch):
    def cannot(*_):
        raise ValueError("no such curve")

    monkeypatch.setattr(signature, "_verify", cannot)

    when, _, problem = _timestamp(CANON.read_bytes())

    assert when is None
    assert problem == "the authority's signature could not be checked: no such curve"


def test_an_authority_whose_certificate_is_absent_is_not_counted():
    content = cms.ContentInfo.load(CANON.read_bytes())
    content["content"]["certificates"] = cms.CertificateSet([])

    when, authority, problem = signature.timestamp_of(content)

    assert when is None and authority is None
    assert problem == "the authority's certificate is not in the signature"


def test_an_authority_that_signed_no_attributes_is_not_counted():
    """Without signed attributes there is no digest, so nothing says what the
    authority signed. RFC 5652 §5.3 makes them mandatory for a token."""
    content = cms.ContentInfo.load(_python_der())
    signer = content["content"]["signer_infos"][0]
    token = next(a for a in signer["unsigned_attrs"] if a["type"].native == "microsoft_time_stamp_token")
    token["values"][0]["content"]["signer_infos"][0]["signed_attrs"] = cms.CMSAttributes([])

    when, _, problem = signature.timestamp_of(content)

    assert when is None
    assert problem and "signed no attributes" in problem


def test_an_authority_named_by_its_key_identifier_is_found():
    """CMS lets a signer be named by subject key identifier instead of issuer
    and serial (RFC 5652 §5.3)."""
    content = cms.ContentInfo.load(_python_der())
    signer = content["content"]["signer_infos"][0]
    token = next(a for a in signer["unsigned_attrs"] if a["type"].native == "microsoft_time_stamp_token")
    signed = token["values"][0]["content"]
    certificates = signed["certificates"]
    named = signature._certificate_named(signed["signer_infos"][0]["sid"], certificates)
    assert named is not None and named.key_identifier

    by_key = cms.SignerIdentifier({"subject_key_identifier": named.key_identifier})
    unknown = cms.SignerIdentifier({"subject_key_identifier": b"\x00" * 20})

    assert signature._certificate_named(by_key, certificates).dump() == named.dump()
    assert signature._certificate_named(unknown, certificates) is None


def _token_signer_and_certificates():
    content = cms.ContentInfo.load(_python_der())
    signer = content["content"]["signer_infos"][0]
    token = next(a for a in signer["unsigned_attrs"] if a["type"].native == "microsoft_time_stamp_token")
    signed = token["values"][0]["content"]
    sid = signed["signer_infos"][0]["sid"]
    return sid, signed["certificates"]


def _reencoded(name: x509.Name) -> x509.Name:
    """`name` in the same order, its strings as upper-case UTF8String: other
    bytes, the same name under RFC 5280 §7.1."""
    rdns = []
    for rdn in name.chosen:
        values = []
        for attribute in rdn:
            value = attribute["value"]
            if isinstance(value, x509.DirectoryString):
                value = x509.DirectoryString(name="utf8_string", value=value.native.upper())
            values.append(x509.NameTypeAndValue({"type": attribute["type"].dotted, "value": value}))
        rdns.append(x509.RelativeDistinguishedName(values))
    return x509.Name(name="", value=x509.RDNSequence(rdns))


def test_an_issuer_written_with_other_bytes_still_names_the_authority():
    """The issuer and serial are compared on their DER bytes first, for speed,
    and as names when the bytes differ: a signer may spell its issuer with
    another string type or case (RFC 5280 §7.1), and it is still the same."""
    sid, certificates = _token_signer_and_certificates()
    named = signature._certificate_named(sid, certificates)
    issuer = sid.chosen["issuer"]
    other_bytes = _reencoded(issuer)
    assert other_bytes.dump() != issuer.dump() and other_bytes == issuer

    spelled = cms.SignerIdentifier({"issuer_and_serial_number": {
        "issuer": other_bytes, "serial_number": sid.chosen["serial_number"].native}})

    assert signature._certificate_named(spelled, certificates).dump() == named.dump()


def test_the_right_serial_under_another_issuer_names_nothing():
    sid, certificates = _token_signer_and_certificates()
    named = signature._certificate_named(sid, certificates)
    assert named.subject != sid.chosen["issuer"]

    elsewhere = cms.SignerIdentifier({"issuer_and_serial_number": {
        "issuer": named.subject, "serial_number": sid.chosen["serial_number"].native}})

    assert signature._certificate_named(elsewhere, certificates) is None
