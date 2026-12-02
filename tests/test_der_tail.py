"""A URL that ends in a version keeps its last 0 (#96).

`_trim` removes the DER tail a certificate leaves after a URL it stores: the
SEQUENCE tag `0` and perhaps one printable length byte. It used to keep the cut
whenever the last segment of what was left had a dot in it, which a version has
too, and 49 distinct URLs in the PE files of System32 lost their final `0`.
Every URL below was found in one of those files.
"""

from __future__ import annotations

import pytest

from exeradar import strings


@pytest.mark.parametrize("url", [
    "https://v20.events.data.microsoft.com/OneCollector/1.0/",
    "https://events-sandbox.data.microsoft.com/onecollector/1.0",
    "http://ns.adobe.com/xap/1.0/",
    "https://graph.microsoft.com/v1.0",
    "http://schemas.openxps.org/oxps/v1.0",
    "http://schemas.microsoft.com/schemas/event/Microsoft.Windows/1.0.0.0",
    "https://gameserverds.xboxlive.com/teredoqosservers/0.0.0.0",
    "https://enterpriseregistration.windows.net/%s/EnrollmentServer/Contract?api-version=1.0",
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509",
    "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLV2.0",
    "https://mixer.com/api/v1/chats/%.0f",
    "https://www.bing.com/bcs/ci/38/en-us.cab:0x00000000",
    "https://example.com/item.php?id=100",
    "http://0.0.0.0",
])
def test_a_url_that_ends_in_a_version_or_a_number_is_kept_whole(url):
    assert strings.classify([url]).urls == [url]


@pytest.mark.parametrize("text, expected", [
    # A file name, then the tag and a length byte.
    ("Vhttp://example.com/a.crl0t", "http://example.com/a.crl"),
    ("http://example.com/pki/ca.p7c0", "http://example.com/pki/ca.p7c"),
    # An OCSP responder is a bare host: the tail follows the domain.
    ("http://ocsp.example.com0", "http://ocsp.example.com"),
    ("http://ocsp.example.com0A", "http://ocsp.example.com"),
    # Microsoft's PCA 2011 CRL point ends in an encoded space; the tail is "0a".
    (
        "http://www.microsoft.com/pkiops/crl/MicWinProPCA2011_2011-10-19.crl%200a",
        "http://www.microsoft.com/pkiops/crl/MicWinProPCA2011_2011-10-19.crl%20",
    ),
])
def test_the_der_tail_after_a_file_name_or_a_host_is_still_removed(text, expected):
    assert strings.classify([text]).urls == [expected]


def test_a_segment_without_a_dot_is_still_left_alone():
    """The guard the first version had: `/v0` is not `/v` plus a DER tag."""
    assert strings.classify(["http://example.com/v0"]).urls == ["http://example.com/v0"]
