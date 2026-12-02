"""A certificate LIEF cannot read no longer hides the signer and the chain (#100).

LIEF (mbedtls) stops reading a signature's certificates at the first one it
refuses. In a signed Windows binary measured on 2026-12-02 that is the first of
five: a VeriSign root signed with MD2, which mbedtls no longer parses. The chain
came back empty and the signer as None ("declared signer: none stated"), on a
file Windows validates, and `certificate_expired`, which reads the chain, had
nothing to read. asn1crypto reads all five.

The file here is derived: the recorded python.exe with an MD2-signed copy of its
root put first among its certificates. The certificate set is outside what the
signature covers and outside the Authenticode digest, so the file's digest still
matches.
"""

from __future__ import annotations

import struct
from pathlib import Path
from types import SimpleNamespace

import lief
import pytest
from asn1crypto import cms, x509

from exeradar import signature

FIXTURE = Path(__file__).parent / "fixtures" / "python.exe"
MD2_WITH_RSA = "1.2.840.113549.1.1.2"


def with_md2_certificate_first(data: bytes) -> bytes:
    """`data`, a signed PE, with an MD2-signed certificate first in its PKCS#7."""
    def md2_first(listed):
        tbs = listed[0].chosen["tbs_certificate"].copy()
        tbs["serial_number"] = 0x2D2D2D
        tbs["signature"] = {"algorithm": "md2_rsa"}
        md2 = x509.Certificate({
            "tbs_certificate": tbs,
            "signature_algorithm": {"algorithm": "md2_rsa"},
            "signature_value": b"\x00" * 128,
        })
        return [cms.CertificateChoices(name="certificate", value=md2), *list(listed)]
    return with_certificates(data, md2_first)


def with_certificate_named(data: bytes, subject: x509.Name) -> bytes:
    """`data`, a signed PE, with one more certificate in its PKCS#7, for `subject`:
    signed with the algorithm of the others, which LIEF reads."""
    def one_more(listed):
        model = listed[0].chosen
        tbs = model["tbs_certificate"].copy()
        tbs["serial_number"] = 0x2D2D2D
        tbs["subject"] = subject
        named = x509.Certificate({
            "tbs_certificate": tbs,
            "signature_algorithm": model["signature_algorithm"],
            "signature_value": b"\x00" * 128,
        })
        return [*list(listed), cms.CertificateChoices(name="certificate", value=named)]
    return with_certificates(data, one_more)


def with_certificates(data: bytes, rewrite) -> bytes:
    """`data`, a signed PE, with the certificates of its PKCS#7 as `rewrite`
    makes them out of the ones it has."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    directories = pe + 24 + (96 if magic == 0x10B else 112)
    offset, size = struct.unpack_from("<II", data, directories + 4 * 8)   # IMAGE_DIRECTORY_ENTRY_SECURITY
    length, revision, kind = struct.unpack_from("<IHH", data, offset)     # WIN_CERTIFICATE
    info = cms.ContentInfo.load(data[offset + 8:offset + length])
    info["content"]["certificates"] = rewrite(info["content"]["certificates"])
    der = info.dump()   # not force=True: that re-encodes every value, the countersignature's too
    table = struct.pack("<IHH", 8 + len(der), revision, kind) + der
    table += b"\x00" * (-len(table) % 8)
    out = bytearray(data[:offset]) + table + data[offset + size:]
    struct.pack_into("<II", out, directories + 4 * 8, offset, len(table))
    return bytes(out)


@pytest.fixture(scope="module")
def md2_first(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("md2") / "python-md2-first.exe"
    path.write_bytes(with_md2_certificate_first(FIXTURE.read_bytes()))
    return path


def test_lief_reads_none_of_the_certificates(md2_first):
    """The premise: if a LIEF release reads past the MD2 certificate, this fails
    and the fallback has nothing left to do."""
    binary = lief.PE.parse(str(md2_first))
    assert len(list(binary.signatures[0].certificates)) == 0


def test_the_digest_still_matches(md2_first):
    binary = lief.PE.parse(str(md2_first))
    checked = binary.verify_signature(lief.PE.Signature.VERIFICATION_CHECKS.HASH_ONLY)
    assert not int(checked) & int(lief.PE.Signature.VERIFICATION_FLAGS.BAD_DIGEST)


def test_the_signer_is_still_named(md2_first):
    assert signature.inspect(md2_first).signer == signature.inspect(FIXTURE).signer
    assert "Python Software Foundation" in signature.inspect(md2_first).signer


def test_the_chain_holds_every_certificate_the_md2_one_included(md2_first):
    plain = signature.inspect(FIXTURE).chain
    chain = signature.inspect(md2_first).chain
    assert len(chain) == len(plain) + 1
    assert [c for c in chain if c.algorithm == MD2_WITH_RSA] != []
    assert chain[0] == plain[0], "the signer leads, as it does when LIEF reads them all"


def test_read_by_asn1crypto_the_certificates_are_those_lief_gives():
    """Where LIEF reads every certificate, both lists are the same, field by
    field: the fallback writes what LIEF would have written."""
    signed = lief.PE.parse(str(FIXTURE)).signatures[0]
    assert signature._asn1_certificates(signed) == signature._lief_certificates(signed)


# Every way LIEF 1.0 writes a value differently from the bytes it holds,
# measured on 2026-12-02: `,=+<>#;"\` escaped wherever they stand, a control
# byte dropped, spaces first and last kept, UTF-8 read; and the names it gives
# the attributes of an EV certificate. On System32 and a Steam folder, 109
# files differed on `O=DigiCert\, Inc.` or on the EV names before these.
HARD_NAME = x509.Name.build({
    "incorporation_country": "CH",
    "incorporation_state_or_province": "Zürich",
    "incorporation_locality": "Zürich",
    "business_category": "Private Organization",
    "country_name": "CH",
    "organization_name": '#Acme, "Ltd" + <Co>; a=b\\c ',
    "common_name": " lead\x07 #",
}, use_printable=False)


def test_a_name_lief_escapes_reads_the_same(tmp_path):
    path = tmp_path / "python-named.exe"
    path.write_bytes(with_certificate_named(FIXTURE.read_bytes(), HARD_NAME))
    signed = lief.PE.parse(str(path)).signatures[0]
    assert len(list(signed.certificates)) == 5, "LIEF reads the added certificate"
    assert signature._asn1_certificates(signed) == signature._lief_certificates(signed)


def test_where_lief_reads_every_certificate_they_are_not_read_again(monkeypatch):
    """Reading every certificate with asn1crypto made `inspect` 28% slower on
    CodSpeed (2026-12-02), on files where LIEF had read them all. The blob is
    only counted then, and read in full only when it holds more."""
    def read_again(_signature):
        raise AssertionError("asn1crypto read the certificates of a file LIEF read whole")

    monkeypatch.setattr(signature, "_asn1_certificates", read_again)
    assert len(signature.inspect(FIXTURE).chain) == 4


def test_where_lief_reads_fewer_they_are_read_again(md2_first, monkeypatch):
    calls = []
    real = signature._asn1_certificates
    monkeypatch.setattr(signature, "_asn1_certificates", lambda s: calls.append(1) or real(s))
    signature.inspect(md2_first)
    assert calls == [1]


def test_bytes_that_are_no_utf8_are_written_as_escapes():
    """Where LIEF gives the repr of a bytes object, `b'CN=a\\x80b'`."""
    value = x509.DirectoryString.load(b"\x0c\x03a\x80b")
    assert signature._dn_value(value) == "a\\x80b"


def test_a_blob_asn1crypto_cannot_read_lists_nothing():
    assert signature._asn1_certificates(SimpleNamespace(raw_der=b"\x30\x03junk")) is None
