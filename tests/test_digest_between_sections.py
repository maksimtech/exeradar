"""A file with bytes between its sections is checked as Windows checks it.

Authenticode's digest covers the file as Windows and osslsigncode read it: every
byte up to the certificate table except the CheckSum and the table's own
directory entry, the bytes between sections included. LIEF hands the bytes
between two sections to the section that follows in the section table, and when
that one is an uninitialised `.bss` with no bytes in the file, they are lost. On
a signed Windows binary measured on 2026-12-02 (`.data`, `.bss`, `.idata`, with
0xE0 bytes after `.data`) LIEF's digest was not the one signed while the
contiguous one was, and Windows said Valid: exeradar reported `bad_digest`, "the
file does not match what was signed", and `signature_invalid`. LIEF's BAD_DIGEST
is now checked against the contiguous digest before it is believed.

The file here is derived: the recorded python.exe with `.data` 0x100 bytes
shorter, so that its last 0x100 bytes sit between sections, an empty `.bss`
after it in the section table, and the digest it carries replaced by the
contiguous one of the new file (the messageDigest over it too). The signer's
signature no longer covers those attributes: these tests are about the digest.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import lief
import pytest
from asn1crypto import cms

from exeradar import signature

FIXTURE = Path(__file__).parent / "fixtures" / "python.exe"
SHORTER = 0x100


def _layout(data: bytes) -> tuple[int, int, int, int]:
    """Offsets of the PE header, the CheckSum, the certificate directory entry and the section table."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    optional = pe + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    directories = optional + (96 if magic == 0x10B else 112)
    return pe, optional + 64, directories + 4 * 8, optional + struct.unpack_from("<H", data, pe + 20)[0]


def contiguous_sha256(data: bytes) -> bytes:
    _, checksum, entry, _ = _layout(data)
    table = struct.unpack_from("<I", data, entry)[0]
    return hashlib.sha256(data[:checksum] + data[checksum + 4:entry] + data[entry + 8:table]).digest()


def with_bytes_between_sections(data: bytes) -> tuple[bytes, int]:
    """`data` laid out as described above, and the offset where the bytes between sections start."""
    pe, _, entry, sections = _layout(data)
    count = struct.unpack_from("<H", data, pe + 6)[0]
    out = bytearray(data)
    header = next(sections + 40 * i for i in range(count)
                  if out[sections + 40 * i:sections + 40 * i + 8].rstrip(b"\x00") == b".data")
    virtual_address, size, pointer = struct.unpack_from("<III", out, header + 12)
    struct.pack_into("<I", out, header + 16, size - SHORTER)
    bss = b".bss".ljust(8, b"\x00") + struct.pack("<IIIIIIHHI", 0, virtual_address + size - SHORTER,
                                                   0, 0, 0, 0, 0, 0, 0xC0000080)
    end = sections + 40 * count
    assert out[end:end + 40] == bytes(40), "the headers have room for one more section"
    out[header + 40:end + 40] = bss + out[header + 40:end]
    struct.pack_into("<H", out, pe + 6, count + 1)

    old, new = contiguous_sha256(data), contiguous_sha256(bytes(out))
    table = struct.unpack_from("<I", out, entry)[0]
    content = cms.ContentInfo.load(bytes(out[table + 8:]))["content"]["encap_content_info"]["content"].contents
    old_md, new_md = hashlib.sha256(content).digest(), hashlib.sha256(content.replace(old, new)).digest()
    assert out.count(old) == 1 and out.count(old_md) == 1, "each digest is found once, where it belongs"
    return bytes(out.replace(old, new).replace(old_md, new_md)), pointer + size - SHORTER


@pytest.fixture(scope="module")
def between(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("between") / "python-between.exe"
    path.write_bytes(with_bytes_between_sections(FIXTURE.read_bytes())[0])
    return path


def test_the_recorded_file_is_signed_over_its_contiguous_digest():
    signed = lief.PE.parse(str(FIXTURE)).signatures[0]
    assert bytes(signed.content_info.digest) == contiguous_sha256(FIXTURE.read_bytes())


def test_lief_calls_the_digest_bad(between):
    """The premise: if a LIEF release keeps those bytes, this fails and the second
    reading has nothing left to do."""
    checked = lief.PE.parse(str(between)).verify_signature(lief.PE.Signature.VERIFICATION_CHECKS.HASH_ONLY)
    assert int(checked) & int(lief.PE.Signature.VERIFICATION_FLAGS.BAD_DIGEST)


def test_bytes_between_sections_are_not_a_bad_digest(between):
    assert "bad_digest" not in signature.inspect(between).verification


def test_a_byte_changed_between_sections_is_still_a_bad_digest(tmp_path):
    """Those bytes are covered: changing one after signing is what bad_digest is for."""
    data, start = with_bytes_between_sections(FIXTURE.read_bytes())
    changed = bytearray(data)
    changed[start + 7] ^= 0xFF
    path = tmp_path / "python-between-changed.exe"
    path.write_bytes(bytes(changed))
    assert "bad_digest" in signature.inspect(path).verification


def test_bytes_after_the_certificate_table_are_still_a_bad_digest(tmp_path):
    """Windows calls such a file not signed: the second reading hashes them too."""
    data, _ = with_bytes_between_sections(FIXTURE.read_bytes())
    path = tmp_path / "python-between-appended.exe"
    path.write_bytes(data + b"appended")
    assert "bad_digest" in signature.inspect(path).verification


@pytest.mark.parametrize(("algorithm", "path"), [
    ("ALGORITHMS.UNKNOWN", FIXTURE),                     # a digest hashlib does not know
    ("ALGORITHMS.SHA_256", FIXTURE.with_name("gone.exe")),  # a file no longer there
    ("ALGORITHMS.SHA_256", Path(__file__)),              # not a PE: the header runs past the end
], ids=["unknown-digest", "gone", "not-a-pe"])
def test_where_the_second_reading_cannot_be_made_lief_stands(algorithm, path):
    from types import SimpleNamespace

    signed = SimpleNamespace(content_info=SimpleNamespace(digest_algorithm=algorithm, digest=b"\x00" * 32))
    assert signature._digest_is_windows(signed, path) is False


def test_a_file_lief_finds_good_is_not_read_again(monkeypatch):
    def read_again(*_):
        raise AssertionError("the contiguous digest was computed for a file LIEF found good")

    monkeypatch.setattr(signature, "_contiguous_digest", read_again)
    assert signature.inspect(FIXTURE).verified is True
