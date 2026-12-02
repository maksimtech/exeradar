"""
ExeRadar — EU law provisions for the findings of a static analysis.

Maps what the analysis found to the provisions it concerns, and cites each one
with the SHA-256 of the exact text applied and the date of that wording. The
text is downloaded and compared with the local cache unless `offline` is asked
for; offline, or without network, the cached copy is cited. `exeradar analyze`
asks for offline unless it is given `--online`.

Shared by the Radar tools: only the mapping section is specific to ExeRadar,
and it is the part that needed thinking about. The other four Radars examine
the processing of personal data and cite the GDPR for it. ExeRadar examines an
artefact, where an unsigned binary is not by itself unlawful processing, so the
act that fits is the Cyber Resilience Act — regulation (EU) 2024/2847, which
governs products with digital elements.

Three things about citing it are easy to get wrong, and all three are handled
below rather than left to the reader:

- the requirements are in **Annex I**, not in an article. Article 6 says a
  product may be placed on the market only if it meets "the essential
  cybersecurity requirements set out in Part I of Annex I" and article 13(1)
  puts that duty on the manufacturer. Neither contains a rule about signing
  anything. Citing them alone would be citing a pointer.
- the CRA **applies from 11 December 2027** (article 71(2)). It is in force and
  not yet applicable, which is stated in a note on every report that cites it.
- it binds **manufacturers placing a product on the market** (article 2(1)).
  ExeRadar reads one file; whether that file is part of such a product is not
  something a PE header can answer, so that too is a note and not an assumption.

Two languages meet in this module, along a seam worth keeping straight. The
evidence of a finding describes the binary and is English, like the rest of the
tool and like the JSON it ends up in. The titles, the notes and the citations
are the legal report and are Italian, like the other four Radars.
"""
from __future__ import annotations

import contextlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx

from exeradar import law_fetcher
from exeradar.law_cache import Key, LawCache, merge
from exeradar.law_fetcher import CRA, DLGS_138_2024, GDPR, Act, LawFetchError, Provision
from exeradar.models import ExeResult, Finding, SignatureState

# ─── Mapping: ExeRadar findings → provisions ──────────────────────────────────

_PART_I = "Allegato I, Parte I"
_PART_II = "Allegato I, Parte II"

# Finding → cited provisions, in report order.
#
# Annex I, Part I(2)(f) carries the three signature findings on its own words:
# products shall "proteggono l'integrità ... dei comandi, dei programmi e della
# configurazione da qualsiasi manipolazione o modifica non autorizzata". A code
# signature is the mechanism by which that integrity can be checked at all, so
# its absence, its failure and the expiry of the key that made it are the same
# requirement seen three times. Article 13(1) is cited next to it because it is
# what turns the annex into an obligation.
#
# (2)(j) — "limitare le superfici di attacco, comprese le interfacce esterne" —
# is the only provision the text offers for a hardcoded address, and it is a
# general requirement rather than a rule about addresses. That is why the
# finding carries a note saying so, and why nothing else is cited for it.
FINDING_ARTICLES: dict[str, tuple[tuple[Act, str], ...]] = {
    "unsigned": ((CRA, f"{_PART_I}(2)(f)"), (CRA, "13(1)"),
                 (DLGS_138_2024, "24(2)(d)"), (GDPR, "32(1)")),
    "signature_invalid": ((CRA, f"{_PART_I}(2)(f)"), (CRA, "13(1)"),
                          (DLGS_138_2024, "24(2)(d)"), (GDPR, "32(1)")),
    "certificate_expired": ((CRA, f"{_PART_I}(2)(f)"), (GDPR, "32(1)")),
    "hardcoded_ip": ((CRA, f"{_PART_I}(2)(j)"),),
    "known_vulnerabilities": ((CRA, f"{_PART_I}(2)(a)"), (CRA, f"{_PART_II}(1)"),
                              (CRA, f"{_PART_II}(2)"), (DLGS_138_2024, "24(2)(e)")),
}

FINDING_TITLES = {
    "unsigned": "Unsigned binary",
    "signature_invalid": "Embedded signature not valid",
    "certificate_expired": "Signing certificate expired",
    "hardcoded_ip": "IP address in the binary",
    "known_vulnerabilities": "Dependencies with known vulnerabilities",
}

# Declared, mapped, and produced by nothing yet: ExeRadar does not read
# dependencies. Kept in the map because the provisions were verified along with
# the others and the finding is the next one planned, not a guess.
FUTURE_FINDINGS = frozenset({"known_vulnerabilities"})

# Articles downloaded and cached even when not cited, by act
ALSO_FETCH: dict = {}

CRA_APPLICATION_NOTE = (
    "CRA art. 71(2): regulation (EU) 2024/2847 applies from 11 December 2027 "
    "(art. 14 from 11 September 2026, chapter IV from 11 June 2026); the citations "
    "therefore concern a rule in force but not yet applicable"
)
CRA_SCOPE_NOTE = (
    "CRA art. 2(1): the regulation concerns products with digital elements made "
    "available on the market and binds the manufacturer; ExeRadar examines a single "
    "file and cannot establish which product it is part of"
)
NIS2_SCOPE_NOTE = (
    "D.Lgs. 138/2024 art. 24 binds essential and important entities (art. 3 of the decree): "
    "check that the organisation falls within scope"
)
GDPR_SCOPE_NOTE = (
    "GDPR art. 32 applies to the processing of personal data: ExeRadar cannot "
    "establish from the binary whether the program processes any"
)
UNKNOWN_SIGNATURE_NOTE = (
    "signature not verifiable on this platform: the Windows catalog cannot be "
    "consulted, so the absence of an embedded signature proves nothing and no "
    "provision is cited"
)
HARDCODED_IP_NOTE = (
    "a literal IPv4 address and a version number have the same shape: check each "
    "address before treating it as an endpoint"
)

# Printed instead of the finding when the addresses are there and the means to
# use them is not. "Imports no network function" and "does not use the network"
# are different statements: a packed installer can resolve ws2_32 at run time
# through LoadLibrary, and this says only what the import table shows.
ADDRESSES_WITHOUT_NETWORK_NOTE = (
    "addresses were found but the binary imports no network function, so they are "
    "reported as strings and not as endpoints — driver installers carry their "
    "version number in this shape (23.110.0.5 is a valid address and a real "
    "driver version). A packed binary can still resolve network APIs at run time"
)

# How a program binds, not somewhere it calls. The whole of 0.0.0.0/8 and not
# only 0.0.0.0: RFC 1122 3.2.1.3 and RFC 6890 reserve the block for "this
# network", and no packet is routed to it. Code.exe (VS Code 1.105, measured
# 2026-10-09) keeps `0.0.10.0`, `0.0.100.0`, `0.1.0.0` in a resource table beside
# `0.0.10.4425`, and was accused over them.
_THIS_NETWORK = ipaddress.IPv4Network("0.0.0.0/8")
# Nor is an address no single host answers to. 255.255.255.255 is the limited
# broadcast (RFC 919, RFC 6890), and also INADDR_NONE, what inet_addr returns
# for a string it cannot read: HP's DeviceSetupLauncher.exe (measured
# 2026-11-17) carried it as its one dotted quad and was cited against the CRA
# for it. 224.0.0.0/4 is multicast (RFC 5771): 224.0.0.251 is mDNS and
# 239.255.255.250 SSDP, the discovery of every printer and scanner on a LAN.
_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")

# Addresses named in the evidence of one finding before the rest are counted.
# node.exe carried 191 and the evidence ran to nine lines of console; the full
# list is in the JSON under strings, which is where a tool reads it.
_EVIDENCE_SHOWN = 10


def reaches_the_network(result: ExeResult) -> bool:
    """Whether the import table shows any way of contacting an address.

    Delegated to `pe.categorise`, which is where this judgement already lives —
    the same table that decides what the console prints beside each import. One
    rule in one place: a DLL added there is understood here too.
    """
    from exeradar.formats import pe

    return any(
        "network" in pe.categorise(imported.dll, imported.functions)
        for imported in result.imports
    )

# Certificates and countersignatures are stored as text by the model; these are
# the two shapes signature.py writes.
_CERT_TIME = "%Y-%m-%d %H:%M:%S"

_ANNEX_CITATION = re.compile(r"^(?:Allegato|Annex)\b", re.I)


def _expiry(value: str | None) -> datetime | None:
    """The expiry date as a moment, or None when it cannot be read.

    Unreadable is not expired. A date the parser could not make sense of is a
    gap in what is known about the file, and a finding says the opposite.
    """
    if not value:
        return None
    try:
        return datetime.strptime(value, _CERT_TIME).replace(tzinfo=UTC)
    except ValueError:
        return None


def _not_an_endpoint(address: str) -> bool:
    """Whether a dotted quad names no host a program could be calling: this
    network, the loopback, the limited broadcast or a multicast group.

    The octets are read as strings.py reads them, four decimal numbers:
    ipaddress refuses "2.07.1.23", which strings.py accepts as a quad (a driver
    version), and that refusal would have decided nothing about the address.
    """
    try:
        ip = ipaddress.IPv4Address(bytes(int(octet) for octet in address.split(".")))
    except ValueError:
        return False
    return ip in _THIS_NETWORK or ip.is_loopback or ip.is_multicast or ip == _LIMITED_BROADCAST


def findings_of(result: ExeResult, *, now: datetime | None = None) -> dict[str, list[str]]:
    """
    Findings in an ExeResult, with the evidence for each.

    Everything here turns on the signature state, which is where ExeRadar is
    careful: UNKNOWN produces nothing. On Linux and macOS the Windows catalog
    cannot be consulted, so a file with no embedded signature may be perfectly
    signed and the analysis cannot tell. Citing a provision against it would be
    an accusation drawn from the absence of a capability.
    """
    if result.error:
        return {}
    now = now or datetime.now(UTC)

    found: dict[str, list[str]] = {}
    signature = result.signature

    if signature.state is SignatureState.UNSIGNED:
        found["unsigned"] = [
            signature.detail or "no embedded signature and no catalog entry"
        ]
    elif signature.state is SignatureState.EMBEDDED:
        # `verified is False` and not `not signature.verified`: None means the
        # check could not be completed — an algorithm LIEF does not implement, a
        # certificate the blob does not carry, a validity window that does not
        # cover today — and a finding of this severity, cited against the CRA,
        # is not something to raise over the tool's own limits. It becomes a note
        # instead, in notes_of below.
        if signature.verified is False:
            found["signature_invalid"] = [
                "embedded signature does not check out ("
                f"{', '.join(signature.verification) or 'no reason reported'}"
                f"); declared signer: {signature.signer or 'none stated'}"
            ]
        else:
            leaf = signature.chain[0] if signature.chain else None
            expiry = _expiry(leaf.valid_to) if leaf else None
            # A countersignature answers the question the expiry raises: it
            # says the file was signed while the certificate was still valid,
            # which is why LIEF still verifies this repository's own fixture.
            if leaf and expiry is not None and expiry < now and not signature.timestamp:
                found["certificate_expired"] = [
                    f"{leaf.subject} expired on {leaf.valid_to}, with no countersignature that verifies"
                ]

    # Only for a binary that could contact one. Five of fourteen driver
    # installers measured on 2026-09-24 were reported over their own version
    # number — 10.1.15.6, 2.07.1.23, 23.60.0.1, 2.25.100.3, 23.110.0.5 — and a
    # finding that fires on every driver installer is one the reader learns to
    # skip. The addresses remain in the report as facts; see
    # ADDRESSES_WITHOUT_NETWORK_NOTE for what is said instead.
    addresses = [ip for ip in result.strings.ips if not _not_an_endpoint(ip)]
    if addresses and reaches_the_network(result):
        found["hardcoded_ip"] = addresses

    return found


# How much the evidence proves, which is not how much it costs. ExeRadar sees
# a file and never the system it runs on, so it cannot rank risk. An embedded
# signature that does not verify is the strongest statement available — the
# bytes are not the bytes that were signed — while a dotted quad that may well
# be a version number is the weakest.
SEVERITY = {
    "signature_invalid": "high",
    "unsigned": "medium",
    "certificate_expired": "medium",
    "hardcoded_ip": "low",
    "known_vulnerabilities": "high",
}


def findings_for(result: ExeResult, *, now: datetime | None = None) -> list[Finding]:
    """The same findings as `findings_of`, as the objects the model carries."""
    return [
        Finding(id=name, severity=SEVERITY[name], evidence=_summarised(evidence))
        for name, evidence in findings_of(result, now=now).items()
    ]


def _summarised(evidence: list[str]) -> str:
    """The evidence as one line: every item up to a point, then a count."""
    if len(evidence) <= _EVIDENCE_SHOWN:
        return "; ".join(evidence)
    return "; ".join(evidence[:_EVIDENCE_SHOWN]) + f"; …and {len(evidence) - _EVIDENCE_SHOWN} more"


def notes_of(result: ExeResult, *, now: datetime | None = None) -> list[str]:
    """Remarks that belong in the report without being citations.

    An act is only qualified when something actually cites it: a note about
    whom NIS2 binds, printed under a report that never mentions NIS2, is noise
    that teaches the reader to skip the notes.
    """
    if result.error:
        return []

    notes = []
    signature = result.signature
    if signature.state is SignatureState.UNKNOWN:
        # UNKNOWN has four causes now — a file LIEF cannot parse, one shorter
        # than its own headers describe, a certificate table that could not be
        # read, and a platform without the catalog — and this note stated the
        # last of them whichever had happened. The detail says which.
        from exeradar.signature import NOT_VERIFIABLE_HERE

        if signature.detail and signature.detail != NOT_VERIFIABLE_HERE:
            notes.append(f"signature not established: {signature.detail}; no provision is cited")
        else:
            notes.append(UNKNOWN_SIGNATURE_NOTE)
    elif signature.state is SignatureState.EMBEDDED and signature.verified is None:
        # The signature is there and the check did not reach a conclusion. Saying
        # nothing would leave it looking like a clean verification.
        notes.append(
            "embedded signature present, and the check did not conclude ("
            f"{', '.join(signature.verification) or 'no reason reported'}"
            "): a limit of this check, not a finding about the file"
        )

    found = findings_of(result, now=now)
    acts = {act for finding in found for act, _ in FINDING_ARTICLES[finding]}
    if CRA in acts:
        notes += [CRA_APPLICATION_NOTE, CRA_SCOPE_NOTE]
    if DLGS_138_2024 in acts:
        notes.append(NIS2_SCOPE_NOTE)
    if GDPR in acts:
        notes.append(GDPR_SCOPE_NOTE)
    if "hardcoded_ip" in found:
        notes.append(HARDCODED_IP_NOTE)
    elif any(not _not_an_endpoint(ip) for ip in result.strings.ips):
        # Addresses were seen and deliberately not raised. Saying nothing would
        # be indistinguishable from not having looked.
        notes.append(ADDRESSES_WITHOUT_NETWORK_NOTE)
    return notes


# ─── Citations ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Citation:
    finding: str
    law: str                      # act as cited: "GDPR"
    article: str                  # "32(1)" or "Allegato I, Parte I(2)(f)"
    sha256: str | None         # None when the text could not be obtained
    version_date: str | None   # YYYY-MM-DD the wording was downloaded


# Why an act is not verified when nothing was downloaded by choice. Its own
# failure, and not "unreachable": no source was tried, and naming one would
# report an outage that never happened.
OFFLINE = "offline: the text was not downloaded"


@dataclass(frozen=True)
class ActStatus:
    act: Act
    # "verified": downloaded now from the act's source; "cache": source
    # unreachable, cached copy; "unavailable": no text at all
    source: str
    error: str | None = None
    # Where a verified text came from: "Cellar", "EUR-Lex" (the fallback) or "Normattiva"; None otherwise
    origin: str | None = None
    # When not verified: the source tried last ("Cellar", "EUR-Lex", "Normattiva", "Cellar and
    # EUR-Lex"; None if none was, or it is not known), and why it was not used: "unreachable"
    # (no page), "not_in_text" (a page, without the text cited) or "offline" (nothing tried)
    tried: str | None = None
    failure: str | None = None

    @property
    def reason(self) -> str | None:
        """Why the act was not verified, as a report says it: "Cellar and EUR-Lex unreachable"."""
        if self.source == "verified":
            return None
        if self.failure == "offline":
            return OFFLINE
        tried = self.tried or "the source"
        if self.failure == "not_in_text":
            return f"{tried} answered without the text cited"
        return f"{tried} unreachable"


@dataclass
class LawCheckResult:
    citations: list[Citation]
    acts: list[ActStatus] = field(default_factory=list)
    # What triggered each finding, e.g. {"unsigned": ["no embedded signature"]}
    evidence: dict[str, list[str]] = field(default_factory=dict)
    # "GDPR art. 32" → SHA-256 of its previous text, for cited provisions
    # whose text changed since the last run
    changed: dict[str, str] = field(default_factory=dict)
    # Remarks without a citation, e.g. why no verdict was possible
    notes: list[str] = field(default_factory=list)


def check(
    subject: ExeResult,
    *,
    cache: LawCache | None = None,
    now: datetime | None = None,
    offline: bool = False,
    client: httpx.Client | None = None,
) -> LawCheckResult:
    """Cite the provisions that apply to the findings about `subject`.

    `offline` cites from the local cache without downloading anything, and an
    act that is not cached is cited without a hash rather than with a guess.
    `client` is the HTTP client for the downloads (tests pass one that answers
    from recordings); by default law_fetcher opens its own.

    It used to take `**context` and hand it to `findings_of` and `notes_of`,
    neither of which accepts anything more, so any extra argument ended in a
    TypeError from inside the check instead of at the call.
    """
    now = now or datetime.now(UTC)
    evidence = findings_of(subject, now=now)
    notes = notes_of(subject, now=now)
    cited = [
        (finding, act, ref)
        for finding in evidence
        for act, ref in FINDING_ARTICLES[finding]
    ]
    if not cited:
        return LawCheckResult(citations=[], notes=notes)

    cache = cache or LawCache()

    acts = list(dict.fromkeys(act for _, act, _ in cited))
    # Keyed by (celex, article) — the cache's key, not the fetcher's.
    fresh: dict[Key, Provision] = {}
    # None: not downloaded, offline by choice
    errors: dict[Act, LawFetchError | None] = {}
    origins: dict[Act, str] = {}
    for act in acts:
        refs = list(dict.fromkeys(ref for _, a, ref in cited if a == act))
        # The units cited — "13" is the article behind "13(1)", "Allegato I,
        # Parte I" the annex part behind its points — plus ALSO_FETCH
        articles = tuple(dict.fromkeys(
            [ref.split("(")[0] for ref in refs] + list(ALSO_FETCH.get(act, ()))
        ))
        if offline:
            errors[act] = None
            continue
        try:
            by_article, origin = law_fetcher.fetch_provisions_from(act, articles, now=now, client=client)
            # The unit being there is not enough: each reference cited is
            # checked against the text just parsed. A point the parser missed
            # used to fall back to the cache, old hash and date included, under
            # the "verified" label, or to no hash at all.
            missing = [ref for ref in refs if ref not in by_article]
            if missing:
                raise LawFetchError(
                    f"{act.name}: {', '.join(missing)} not found in the text from {origin}",
                    source=origin, reached=True,
                )
        except LawFetchError as e:
            errors[act] = e
        else:
            origins[act] = origin
            fresh.update({p.key: p for p in by_article.values()})

    # Merged here, not by the save: a cache that cannot be written (read-only,
    # disk full) must not hide a change in the law, nor date an unchanged
    # wording to today.
    provisions, changed = merge(cache.load(), fresh)
    if fresh:
        # Unsaved, the text just downloaded can still be cited
        with contextlib.suppress(OSError):
            cache.update(fresh, checked_at=law_fetcher.utc_stamp(now))

    statuses = []
    for act in acts:
        if act not in errors:
            statuses.append(ActStatus(act, "verified", origin=origins[act]))
        else:
            error = errors[act]
            cached = any((act.celex, ref) in provisions for _, a, ref in cited if a == act)
            source = "cache" if cached else "unavailable"
            if error is None:
                statuses.append(ActStatus(act, source, OFFLINE, failure="offline"))
            else:
                statuses.append(ActStatus(
                    act, source, str(error),
                    tried=error.source, failure="not_in_text" if error.reached else "unreachable",
                ))

    citations = []
    for finding, act, ref in cited:
        provision = provisions.get((act.celex, ref))
        citations.append(Citation(
            finding=finding,
            law=act.name,
            article=ref,
            sha256=provision.sha256 if provision else None,
            version_date=provision.fetched_at[:10] if provision else None,
        ))

    names = {act.celex: act.name for act in acts}
    cited_keys = {(act.celex, ref) for _, act, ref in cited}
    return LawCheckResult(
        citations=citations,
        acts=statuses,
        evidence=evidence,
        changed={
            f"{names[celex]} {article}": sha
            for (celex, article), sha in changed.items()
            if (celex, article) in cited_keys
        },
        notes=notes,
    )


def format_citation(citation: Citation) -> str:
    """One citation as three lines.

    An annex is not an article, and the difference shows: "art. Allegato I,
    Parte I(2)(f)" would be wrong in the one line of the report whose whole job
    is to be exact about where the rule comes from. The reference itself keeps
    the spelling the act uses, because that is what a reader has to look up.
    """
    where = citation.article
    if not _ANNEX_CITATION.match(where):
        where = f"art. {where}"
    return (
        f"Provision applied: {citation.law} {where}\n"
        f"SHA256: {citation.sha256 or 'not available'}\n"
        f"Version of: {citation.version_date or 'not available'}"
    )
