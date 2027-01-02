# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses **CalVer, Apple style**: `YYYY.count[.fix]`, not SemVer.
`YYYY` is the generation, shared by the five Radar; the count belongs to each of
them and moves when its code moves; the third segment is for something urgent on
what has already shipped. The line above said `YYYY.MM.N` until 2026-09-29, which
no version in this file has ever matched — 40 is not a month, and
`tests/test_version_contract.py` has been enforcing the real form all along.

## [Unreleased]

### Security

- **SQLite FTS5 CVE-2026-159452 is accepted: no exeradar command loads the library.** Debian has no fix in
  trixie. The entry names no scanner, so it covers both Docker Scout and Trivy. Review by 2027-03-31.

## [2026.47.1] - 2026-12-29

### Fixed

- **Old SHA-1 countersignatures over the bare digest count again, as in Windows.** Since 2026.47 their time was
  dropped, and a validly signed file whose certificate had since expired was reported as `certificate_expired`.
- **Renovate moves the Scout binary's commit and tag with docker/scout-action, in the same pull
  request.** The github-actions manager updates only the `uses: docker/scout-action@<sha> # vX.Y.Z`
  line; the commit and tag that `.github/scripts/fetch_scout_binary.sh` is called with, one step
  before it in `docker-scout.yml`, stayed at 1.29.0, and `tests/test_scout_binary.py` failed the
  Actions pull request (#125, 2026-12-10, 1.29.0 to 1.30.0). A regex manager in
  `.github/renovate.json` reads the call as the same dependency, from the same GitHub tags, and a
  rule puts it in the "GitHub Actions" group (`tests/test_renovate_config.py`), as in mailradar,
  cookieradar and patchradar (maksimtech/mailradar#231, maksimtech/cookieradar#159,
  maksimtech/patchradar#178).
- **The Docker image installs the versions in `uv.lock`, with their hashes, as in apkradar
  (maksimtech/apkradar#178).** The Dockerfile installed exeradar with `pip install`, which
  resolved the ranges in `pyproject.toml` on the day of the build: the image published for 2026.47
  carried 10 of its 23 dependencies at another version than `uv.lock`, which holds them under the
  14-day rule (measured on 2026-12-08), among them cryptography 51.0.1, a major release the lock
  had not taken, for 50.0.2. The build now runs `uv export --frozen --no-dev --no-emit-project` and
  installs that list with `pip install --require-hashes --only-binary :all:`; exeradar goes in
  after it with `--no-deps`, and `pip check` stops the build if the lock does not satisfy it. uv
  0.13.9 comes from its own image, pinned to its digest, as a bind mount: it is in no layer of the
  image, and Renovate moves it after the same 14 days (`tests/test_docker_contract.py`).

### Security

- **On Windows, exeradar no longer runs a PowerShell found in the current folder.** It starts the one in the system
  folder, by its full path. Update if you use exeradar on Windows: the answer decided if a file was signed.
- **glibc CVE-2026-146838 is accepted: no locale in the image uses CP1255 or CP1258.** The flaw needs one of them
  to be selected; the image has only C, C.utf8 and POSIX. Debian has no fix in trixie. Review by 2027-03-31.
- **The 26 accepted findings due on 2026-12-31 were reviewed: 21 renewed with new proofs, 5 deleted.** LIEF parses
  hostile files with libstdc++, so that library's open flaws were checked one by one (`SECURITY-EXCEPTIONS.toml`).
- **Two SQLite FTS5 alerts of 2026-12-19 are accepted: nothing in the image reaches FTS5.**
  CVE-2026-154739 and CVE-2026-154740 are heap overflows in SQLite's full-text search, and
  Debian has no fix in any suite. Unlike the base-image entries of 2026-12-17, the vulnerable
  library is installed. Measured in the `latest` image on amd64 and arm64, it is loaded only by
  Python's `sqlite3` module, which nothing imports, and by `liblastlog2`. Review by 2027-03-31,
  with the other sqlite entries.
- **Four base-image alerts of 2026-12-17 are accepted: the code they are about is not in the
  image.** CVE-2026-151128 and CVE-2026-151129 are in Perl's Module::Load, which ships in
  `perl-modules-5.40`; the image has only `perl-base`. CVE-2026-91094 is in `dpkg-source`
  (`dpkg-dev`, `libdpkg-perl`), which unpacks source packages; the image has only `dpkg`.
  CVE-2026-119586 is in the SQLite shell (`sqlite3`); the image has only `libsqlite3-0`. Measured
  in the `latest` image, rebuilt from v2026.47 on 2026-12-17, on amd64 and arm64: none of those
  packages is installed and none of the vulnerable files exists. Debian has no fix for any of
  them in trixie. Review by 2027-06-30, and by 2027-02-28 for CVE-2026-91094.
- **shadow CVE-2026-150246 needed no entry.** Docker Scout reported it on 2026-12-17 against
  Debian's `shadow` 1:4.17.4-2+deb13u1; Debian fixed it in 1:4.17.5-0+deb13u1 (DSA-6714-1),
  and the `v2026.47` and `latest` images were rebuilt from scratch the same day by a dispatch of
  the image workflow, and carry it on both architectures.
- **CVE-2026-148636 is accepted: the Perl module it is about is not in the image.** Docker Scout
  reported it on 2026-12-11 against Debian's `perl` 5.40.1-6+deb13u1; the flaw is in
  CPAN::Meta::YAML, which ships in `perl-modules-5.40` and `libcpan-meta-yaml-perl`, and the image
  has only `perl-base`. Measured in the `latest` image on amd64 and arm64 on 2026-12-11: neither
  package is installed and no `CPAN/Meta/YAML.pm` exists. Debian marks it no-dsa for trixie.
  Review by 2027-06-30, with the other perl entries.
- **glibc CVE-2026-84243 and CVE-2026-136270 needed no entry.** Docker Scout reported both on
  2026-12-09 against libc6 2.41-12+deb13u5; Debian fixed them in 2.41-12+deb13u6 (DSA-6693-1), and
  the `v2026.47` and `latest` images were rebuilt from scratch on 2026-12-11 by a dispatch of the
  image workflow, and carry it on both architectures.

- **The two glibc entries are deleted: the published image has Debian's fix.** CVE-2026-19499
  (`strfmon()`) and CVE-2026-5435 (the resolver printing functions) were accepted on 2026-11-21
  against glibc 2.41-12+deb13u4 in the image published for 2026.46, with review on 2026-12-08. The
  image published for 2026.47, built from scratch, carries libc6 2.41-12+deb13u5 on amd64 and
  arm64 (measured with `dpkg` in the pulled image), and Docker Scout reports neither.
- **The nine OpenSSL entries are deleted: the published image has DSA-6682-1.** CVE-2026-95691,
  CVE-2026-95692, CVE-2026-88823 and CVE-2026-107496 (advisory of 2026-11-10), CVE-2026-107493 and
  CVE-2026-124709 (2026-11-17), CVE-2026-84786, CVE-2026-121482 and CVE-2026-107494 (2026-11-24)
  were accepted against openssl 3.5.7-1~deb13u3 and 3.5.9-1~deb13u1, with review on 2026-12-15
  (maksimtech/apkradar#115). The image published for 2026.47 carries libssl3t64, openssl and
  openssl-provider-legacy 3.5.10-1~deb13u1 on amd64 and arm64 (measured with `dpkg` in the pulled
  image). Docker Scout closed its OpenSSL alerts by 2026-12-07T22:58Z and its analyses of the
  published image since then have no finding at all; Trivy closed CVE-2026-124709 and
  CVE-2026-107494 at 2026-12-07T11:58Z. The gate run on the alerts of 2026-12-08 is clean without
  them.
- **The zlib entry is deleted: Debian fixed it in trixie.** CVE-2026-85091 (`gz_write()` after a
  failed `write()`) was accepted as open in every Debian suite, with review on 2026-12-31.
  DSA-6613-1 (2026-11-07) fixed it in trixie at 1:1.3.dfsg+really1.3.1-1+deb13u1, which the image
  published for 2026.47 carries on amd64 and arm64 (measured with `dpkg` in the pulled image); Docker
  Scout closed its alert on 2026-11-09. The gate did not list the entry as unused because Docker
  Scout has no open alert at all, and an empty scanner is not read as a clean one. The perl and
  sqlite entries stay: Debian still lists both as vulnerable in trixie (no-dsa), and Trivy still
  reports sqlite and CVE-2026-9538 in perl.

## [2026.47] - 2026-12-07

### Changed

- **The Pythons exeradar promises follow Python's own release cycle, read as data, as in apkradar
  (maksimtech/apkradar#129).** The stable matrix, the `-dev` row, the classifiers and `requires-python` were typed
  by hand and checked only against each other.
  - **The data:** `tools/python_release_cycle.json` is a copy of Python's `release-cycle.json`,
    read on 2026-11-26. `python tools/python_cycle.py --refresh` renews it.
  - **The check against the real date** (`tests/test_python_cycle.py`): an event is due 14 days
    after it happens, moved out of a Patch Tuesday week. After that, the matrix, the classifiers,
    `requires-python` and the `-dev` row must follow it.
  - **The next two events:** 3.11's end of life (due 2027-10-18) and 3.16 final (due 2027-10-20).
  - **The image:** the Python it runs must still be supported.
- **The CHANGELOG no longer reports a review that has not happened.** The Security entries gave
  the date an accepted finding is looked at again in the past tense, as if the review were done;
  it is the deadline, the same date as `review_by` in `SECURITY-EXCEPTIONS.toml`. 6 phrases (2 of them in released sections, which are corrected too: a CHANGELOG is read long after its release)
  now read "Review by DATE", or "due for review by DATE". `tests/test_changelog_dates.py` holds it:
  no review dated after today in `[Unreleased]` or after its release in a released section, and
  every "review by" in `[Unreleased]` equal to the `review_by` of the CVE it names. Wrapped
  phrases are found too, and `today` is a parameter (#62, maksimtech/apkradar#130).
- **Renovate's weekly batch can arrive at any hour of Thursday, not only before 6am.**
  On 2026-11-26 the window opened no pull request here: the Mend-hosted app runs a repository that
  has not merged a Renovate pull request yet once a day, at an hour it picks, and that run fell
  outside it. apkradar, which has, is run every four hours and got its batch at 00:27.
  A whole day holds a daily run whatever its hour, and the batch still lands the day before the
  Friday release. Written in cron (`* * * * 4`), which Renovate recommends over the words it used
  to parse (`tests/test_renovate_config.py`).
- **Renovate asks for the dependency updates, as in apkradar and releaseradar.** Until now exeradar
  had none: no `.github/dependabot.yml`, only Dependabot's security updates. `.github/renovate.json`
  is apkradar's:
  - one batch every Thursday, at any hour, and releases taken only once they are 14 days old;
  - a known vulnerability is updated at once, any day;
  - minor, patch and digest updates merge on their own once the required checks pass, and a
    major waits for a person;
  - the Actions arrive as one pull request, kept pinned to a commit with its full version;
  - the lower bounds in `pyproject.toml` are raised by hand, and the Python of the image and
    of the matrix is not Renovate's to move.

  The 14-day rule is also in uv (`[tool.uv] exclude-newer = "14 days"`), because Renovate's wait
  does not reach the `uv lock --upgrade-package` it runs (apkradar#81). The lock written under it
  changes no version: every locked release was already older. The required **Renovate gate** job
  (`tools/renovate_gate.py`) fails a Renovate pull request whose own statuses
  (`renovate/artifacts`, `renovate/stability-days`) are not green, since GitHub's auto-merge waits
  only for required checks. Tests: `tests/test_renovate_config.py`, `tests/test_renovate_gate.py`,
  `tests/test_dependency_age.py`. Alignment to apkradar, step 4 (#49).

- **Every action is pinned to a commit, with its full version.** 44 uses in 14 workflows named moving
  refs (`@v4`, `@v5`, `@v7`, `@v8`, and `@release/v1` in the job that holds the PyPI token). The
  owners of those refs could change what these jobs run without a pull request here. Each is now
  pinned to the commit its ref pointed at on 2026-11-24, with the release beside it: checkout v7.0.1,
  setup-python v7.1.0, build-push v7.4.0, login v4.8.0, setup-buildx v4.4.1, setup-qemu v4.4.0,
  upload-artifact v4.6.2, gh-action-pypi-publish v1.14.3. Three were younger than the 14 days a
  dependency waits here and go to their newest release at least 14 days old, the ones apkradar pins:
  codeql-action v4.39.3 (its `@v4` moved to v4.39.5 that day), CodSpeed v5.6.3 (`@v5` was v5.8.0)
  and sonarqube-scan-action v8.4.1 (`@v8` was v8.5.1). Each commit was checked against its tag.
  `tests/test_actions_pinned.py`, mailradar's, keeps it so.

- **Every job runs on ubuntu-26.04, CodSpeed's too.** The benchmarks stayed on ubuntu-24.04 when the
  other jobs moved on 2026-10-02, because CodSpeed's action failed on 26.04 with "Unsupported system".
  CodSpeed's runner and action v5.5.0 (2026-10-14) support it. `tests/test_runners.py`, as in
  apkradar, now fails if any job runs on another image or on `ubuntu-latest`, whose image changes on
  GitHub's schedule. The comment over the `3.16-dev` row now gives 3.16.0's date as PEP 826 does,
  2027-10-05; it said 2027-10-06, the date in Python's `release-cycle.json`.

- **Python 3.15 is supported, and 3.16 is the row allowed to fail.** 3.15.0 went final on 2026-10-09;
  it moves from the experimental `3.15-dev` row to the stable matrix and to the classifiers, and
  `3.16-dev` takes its place as the one row with `continue-on-error`, as in apkradar. The matrix jobs
  now report as `Tests (Python 3.11)` … `Tests (Python 3.16-dev)` rather than `test (3.11)`, the
  name every other Radar uses, so main's ruleset can require each stable row by it
  (`tests/test_codecov_contract.py`). On 3.15 every dependency installs from a published wheel;
  nothing is built from source but ExeRadar itself. `3.16-dev` is green today, unlike in the Radars
  that depend on cffi: pyyaml, libcst, librt, setproctitle and pydantic-core have no 3.16 wheel yet
  but build from source, and the suite passes.
- **Every job has a time limit, so a hung job no longer holds a pull request for six hours.** No job
  but mutmut set `timeout-minutes`, and GitHub's default is 360 minutes; on a required check the pull
  request waited that long. Each limit is about three times the job's longest run in its last 40 (ten
  minutes at least): 25 for the benchmarks, 20 for the licence check, 15 for the published image, 10
  for the rest. Two jobs wait on purpose and get more than their runs suggest, so they still say what
  they were waiting for: Security Posture 35, past the 20 minutes it waits for the scanners, and
  publishing 20, past the 5 minutes it retries installing the new version from PyPI; the test reads
  both waits from the workflows (`tests/test_job_timeouts.py`, maksimtech/apkradar#113).

- **Docker Scout no longer fails on GitHub's anonymous rate limit, and runs a version this repository
  chose.** docker/scout-action downloads its ~190 MB binary from api.github.com without authentication,
  on the 60-an-hour budget of the runner's address, which GitHub-hosted runners share; when others have
  spent it the scan fails with "Unexpected HTTP response: 403" before looking at the image, and Security
  Posture after it is skipped. `.github/scripts/fetch_scout_binary.sh` now fetches the binary with the
  job's token first and puts it where the action uses a binary already in place, after checking that
  the release tag is the pinned commit and that the file has the SHA-256 GitHub publishes. The action
  itself was `docker/scout-action@v1`, a tag its owner moves: v1.30.0 since 2026-11-20. It is now
  pinned to the commit of v1.29.0, as in apkradar, mailradar and cookieradar
  (`tests/test_scout_binary.py`). Sources:
  [docker/scout-action#116](https://github.com/docker/scout-action/issues/116).

- **Coverage is uploaded with OIDC, and no other repository's report lands in this project.** The
  upload authenticated with a `CODECOV_TOKEN` secret, and Codecov files an upload under the project
  its token belongs to. This repository's token was right, but the same token sat in the secrets of
  mailradar, cookieradar and patchradar, so their coverage reports came into this repository's
  Codecov project for at least a month. The upload now uses OIDC (`use_oidc: true`, `id-token: write`
  on the test job): GitHub tells Codecov which repository the job runs in, and there is no secret left
  to copy. The test that required the token now requires OIDC and forbids the secret
  (`tests/test_codecov_contract.py`). The action, on the moving `@v7`, is pinned to the commit of
  v7.1.1. Same as maksimtech/mailradar#135, maksimtech/cookieradar#104, maksimtech/patchradar#113.

### Fixed

- **An annex table with more than one row keeps every row (#108).** Only the first row of a point's
  table was read: a table holding 1) and 2) gave "1) uno", and "due" was in neither the text nor its
  hash. Every row is read now: one with a label is a point, one without continues the point before
  it, and a point's lettered points are the tables in its own cells. Latent: the CRA excerpt lays
  out one point per table.
- **A nested Normattiva point no longer overwrites the point that holds it (#106).** Every
  `pointedList-rest-akn` at any depth in a paragraph was read as one of its points, so a list
  inside point `a)` whose first item is also `a)` was written over it: the cited `(1)(a)` would
  have carried the sub-point alone. Only the outermost lists are the paragraph's points now; a
  nested one stays in the text of its point. Latent: no recorded Normattiva page has nested lists.
- **A sub-point nested in an annex letter no longer takes that letter's place (#104).** Every table
  at any depth under a numbered point was read as one of its lettered points, so a roman `(i)`
  inside `j)` was written over the letter `i)`: `Allegato I, Parte I(2)(i)` would have carried the
  text of the sub-point. Only the tables directly in a numbered point are its letters now; one
  inside a letter stays in that letter's text. Latent: the CRA points exeradar cites were right.
- **Bytes between sections no longer make a valid signature `signature_invalid` (#102).**
  - **What LIEF does:** it hands the bytes between two sections to the section that follows in the
    section table, and an uninitialised `.bss` there, with no bytes in the file, loses them.
  - **What happened:** on a signed Windows binary measured on 2026-12-02, LIEF's digest was not
    the signed one, while the digest Windows and osslsigncode compute was, and Windows said Valid.
    exeradar reported `bad_digest`, "the file does not match what was signed", and
    `signature_invalid`, severity high.
  - **The fix:** when LIEF reports `BAD_DIGEST`, the contiguous digest is computed. It covers every
    byte but the CheckSum, the certificate directory entry and the table, so data after the table
    counts too. LIEF's answer is believed only if that digest does not match either.
  - **What did not change:** every other answer, including those for the ten altered variants of
    the bug hunt. A file LIEF finds good is not read again.
- **A law page whose charset is no text encoding is a fetch error (#98).** httpx keeps any
  charset `codecs.lookup` knows, and `base64`, `hex`, `rot13` and `zlib` are codecs but no text
  encodings: decoding the body with one raised `LookupError`, which nothing caught. A 200 with
  `Content-Type: text/html; charset=base64` skipped the EUR-Lex fallback and the cache, and no
  provision was cited. It is now a `LawFetchError` that names the charset, and the fallback and the
  cache apply as for any other fetch error.
- **Delay-loaded imports are read, so a binary that delay-loads WS2_32 reaches the network (#81).**
  A PE has two import tables: the ordinary one, and the delay-load one (data directory 13) that MSVC's
  `/DELAYLOAD` fills. The binary calls those functions all the same, from their first use. Only the
  first table was read. On 944 PE files of a Windows 11 System32, measured on 2026-11-27, that left
  54 without the network they reach (Taskmgr.exe delay-loads IPHLPAPI, MDEServer.exe WS2_32), 56
  without their cryptography, and the hard-coded-address finding without its premise. Both tables are
  read now; `Import.delayed` says which one a DLL came from, and the report marks it "delay-loaded".
- **A certificate LIEF cannot read no longer hides the signer and the chain (#100).** LIEF
  (mbedtls) stops reading a signature's certificates at the first one it refuses. In a signed
  binary from a widely installed application, measured on 2026-12-02, that was the first of five:
  a root signed with MD2, which mbedtls no longer parses. The chain came back empty and the signer
  as "none stated", on a file Windows validates, and `certificate_expired` had nothing to read.
  The certificates are now also read with asn1crypto, and when it finds more than LIEF its list
  is used, written as LIEF writes it: mbedtls's short names and the ones LIEF adds for EV
  certificates, `,=+<>#;"\` escaped, a control byte dropped. Of 1,471 signed files of a Windows
  installation and a game library, LIEF reads every certificate of 1,469, and there the two
  lists are the same, field by field; of the other two, that binary and a driver, it read none.
- **A signed PE is no longer reported with an overlay made of its own signature (#83).** The overlay
  was every byte past the last section, and the PE/COFF specification puts the certificate table
  there: all 231 signed System32 files measured on 2026-11-27 had nothing else past their sections,
  and each was reported with an overlay ("overlay 19,808 bytes past the last section"). A signature
  that was read no longer counts; what is appended after it still does, and a certificate table in
  which no signature was read stays unexplained, as it is for the strings. The strings still skip
  everything past the last section.
- **A URL that ends in a version keeps its last 0 (#96).** A certificate stores a URL followed by
  the DER tag `0` and perhaps a length byte, and the strings remove that tail when what is left
  ends in a dot and some text. A version satisfies that too: `…/OneCollector/1.0/` was reported as
  `…/OneCollector/1`, `https://graph.microsoft.com/v1.0` as `…/v1`, `…#X509` after `-1.0` as
  `…#X5`. On the 4,477 PE files of System32, 49 distinct URLs came out as addresses that do not
  exist. The tail is now removed only after a file name or a host: a dot, a letter, then letters
  or digits (`.crl`, `.p7c`, `.com`), with percent-encoded characters allowed after them, as in
  Microsoft's `….crl%20`. Every DER tail in those files is still removed.
- **`OpenProcessToken` no longer makes a binary "process" (#84).** The `openprocess` prefix, meant
  for `OpenProcess`, which opens another process, also took `OpenProcessToken`. That call opens a
  process's access token, nearly always the binary's own, to read or adjust its privileges, and
  touches no other process. On 944 System32 files measured on 2026-11-27, 96 of the 372 marked
  "process" were marked for that alone; now 276 are. It is excluded the way `Register*` is from
  `reg`, and `OpenProcess` stays "process".
- **Normattiva's footnote references and omissis are not hashed as law text, and the law's own
  brackets are kept (#94).** Normattiva shows amended text as `((…))` in an `ins-akn` element,
  and uses the same element for `((57))`, a reference to a footnote, and `((...))`, where words
  were repealed. Every `((` and `))` was replaced by a space, and a `))` closing a nested reference
  ("lettera b))") went with them.
  Latent here: art. 24 of D.Lgs. 138/2024, the one article cited from Normattiva, has no
  markers on its page; in apkradar and cookieradar CdC 49 and 21 were hashed with " 57".
  The markers are now dropped and only Normattiva's brackets removed, on the page's tree. Each
  cached entry records the version of the normalisation (`normalisation`, 2), and an entry from
  before whose hash moved is replaced without "the text … changed since the last audit": the
  code moved it, not the law. Same change as maksimtech/apkradar#161.
- **The release image is built from scratch, so Debian's patches reach it.** `docker.yml` read the
  layer cache of earlier builds (`cache-from: type=gha`) for the image it pushes, and a cached
  `apt-get upgrade` layer keeps Debian's fixes out: mailradar's workflow did the same, and its
  release image of 2026-12-07 shipped openssl 3.5.9-1~deb13u1 three days after DSA-6682-1 had
  published 3.5.10-1~deb13u1. The push is now built with `no-cache: true`, no `cache-from` and a
  fresh pull of the base image, and `tests/test_docker_contract.py` fails if it is not. Same change
  as maksimtech/mailradar#218.

### Security

- **A countersignature counts only if it is this signature's and its authority signed it (#92).**
  The time a file was signed sits in an unsigned attribute, which no signature covers, and it was read
  without checking anything. With the year of `tests/fixtures/python.exe`'s token changed to 2030,
  exeradar said "timestamp 2030-08-05"; and since `certificate_expired` is dropped when there is a
  timestamp, a token moved onto a driver whose certificate had expired made the finding disappear.
  A timestamp now counts only when its digest covers this signature (the RFC 3161 `messageImprint`,
  or a PKCS#9 countersignature's `message_digest`), the authority's `message_digest` covers what it
  signed, and the authority's signature over its signed attributes verifies with its certificate.
  Otherwise no timestamp is reported, the detail says "timestamp not counted" and why, and an expired
  certificate is a finding again ("with no countersignature that verifies"). An authority that
  signed over MD5 is not counted either: MD5 collisions are chosen-prefix, so such a signature
  proves no time even when it verifies. Checking a signature needs a cryptographic library:
  `cryptography` is added, at 50.0.2 under the 14-day rule.
- **One private reporting channel on GitHub, the same in every Radar (#90, maksimtech/apkradar#153).** GitHub's private vulnerability reporting is open on this repository since 2026-11-28, next to
  <security@maksimtech.com> with its GPG key, and `SECURITY.md` links it
  (`https://github.com/maksimtech/exeradar/security/advisories/new`).
  Reports are acknowledged within 7 days, and a vulnerability is disclosed in coordination with the
  reporter, who is credited in the advisory and the CHANGELOG if they wish.
  `tests/test_security_policy.py`, the same in all six, holds the two channels, that line, and a
  report link that names this repository and no other.
- **A version from a tag or the dispatch form is checked to be a release tag before it is written
  (#88, maksimtech/apkradar#151).** `docker.yml` wrote the dispatch input, `v` added, straight to
  the step outputs: a newline in it would have added outputs and image tags of its own. It now
  refuses anything that is not a release tag before writing it, and prints a refused value with
  `%q`. `publish.yml` already read the version from the package. `tests/test_workflow_inputs.py`,
  the same in all six Radars, holds it, and the two forms that became code elsewhere (`${{ }}` in a
  script, a shell variable in a `python -c` string), which never appeared here.
- **The job PyPI trusts installs and runs nothing, as in releaseradar.** `publish.yml`'s
  `build-and-publish` held `id-token: write` while it installed the newest `build` and `hatchling` of
  that minute, built in an isolated environment that fetched an unpinned hatchling again, and after
  the upload installed the release with all its runtime dependencies from PyPI. A package
  compromised like `agent-framework` on 2026-11-18, whose `.pth` file mints OIDC tokens at every
  Python start-up, could have published a release under this project's name from there
  (maksimtech/apkradar#135, #65). After `test`, unchanged, the workflow now has three jobs:
  - `build`, without the token: checks the tag against the version, installs the build tools with
    `pip install --require-hashes` from `.github/requirements-build.txt` (compiled with
    `uv pip compile --universal` under the 14-day rule, kept by Renovate's pip-compile manager),
    builds with `--no-isolation`, and uploads `dist/`;
  - `publish`, the only job with `id-token: write`: downloads `dist/` and uploads it with
    `pypa/gh-action-pypi-publish`, with no checkout, no Python and no command of its own;
  - `verify`, without the token: the install check, unchanged.

  `publish` and `verify` run on a `v*` tag only. A dispatch from a branch used to fail at the tag
  check; it now tests and builds, as a dry run, and publishes nothing. `tests/test_publish_contract.py`
  holds the layout, and the header of the requirements file to what Renovate can read.
- **The OpenSSL entries for CVE-2026-84786 (DANE) and CVE-2026-121482 (CRL distribution points) now
  state OpenSSL's advisory of 2026-11-24.** They said there was no advisory yet. `secadv/20261124.txt`
  rates both Low and names 3.5.10 as the fix, released on 2026-12-01 and shipped by Debian in
  DSA-6682-1 on 2026-12-04 (see the entry on DSA-6682-1 below). The CVE-2026-107494 entry already
  said so (#66).
- **CVE-2026-107494 (OpenSSL, QUIC) is accepted until Debian ships a fix.** Trivy reports it since
  2026-11-23 against openssl 3.5.9-1~deb13u1 in the image. The fix for CVE-2026-84784 (OpenSSL
  advisory of 2026-09-29, rated Low) was incomplete, and a malicious QUIC peer can still exhaust the
  QUIC stack's memory with retransmitted NEW_CONNECTION_ID frames. OpenSSL's advisory of 2026-11-24
  rates it Low and names 3.5.10 as the fix. It is not reachable here, as checked in the image built from
  main on 2026-11-24: the image's libssl is loaded only by Python's `_ssl`, apt and the `openssl`
  binary; Python's ssl exposes no QUIC; there is no curl and no QUIC or HTTP/3 library, and httpx has
  no HTTP/3. The entry has no `source`, since Docker Scout reads the same package. Review by
  2026-12-15, with the other OpenSSL entries (maksimtech/apkradar#134).
- **CVE-2026-121482 (OpenSSL, CRL distribution points) is accepted until Debian ships a fix.** Docker
  Scout reported it on 2026-11-22: a certificate with very many CRL distribution points, verified with
  CRL checking enabled, costs CPU time quadratic in their number (openssl/openssl#33546, fixed in
  3.5.10). It is not reachable here: Authenticode, distribution points included,
  is read by LIEF with its own crypto, and the TLS of httpx enables no CRL checking. Review by
  2026-12-15 with the other OpenSSL entries (maksimtech/apkradar#124).

- **CVE-2026-124709 (OpenSSL, QUIC) stays accepted now that Trivy reports it too.** Debian moved trixie
  to openssl 3.5.9-1~deb13u1, which a fresh build installs, and on 2026-11-21 Trivy reported the issue
  against it; the entry was written for Docker Scout alone and Security Posture failed. 3.5.9 does not
  fix it (it is fixed in 3.5.10), and it is still not reachable:
  Python's ssl exposes no QUIC. The entry now holds for any scanner. Review by 2026-12-15 with the
  other OpenSSL entries.

- **CVE-2026-84786 (OpenSSL, DANE) is accepted until Debian ships a fix.** Docker Scout started
  reporting it on main on 2026-11-21, and Security Posture failed. A DANE-enabled TLS client may
  dereference a NULL pointer on unusual certificate and TLSA records; the fix is
  openssl/openssl#33634, in 3.5.10. It is not reachable here:
  Python's ssl exposes no DANE, exeradar reads no TLSA record, and LIEF reads Authenticode with its own
  crypto. Review by 2026-12-15 with the other OpenSSL entries (maksimtech/apkradar#116).

- **Two glibc issues Debian has already fixed are accepted for Docker Scout until this release is
  published.** On 2026-11-21 Docker Scout reported CVE-2026-19499 (`strfmon()`) and CVE-2026-5435 (the
  deprecated resolver printing functions) as high against glibc 2.41-12+deb13u4 in the image published
  for 2026.46. Debian fixed both for trixie in 2.41-12+deb13u5, which the image built from this source
  has (`apt-get upgrade`), and Trivy, which reads that image, does not report them. Neither is reached:
  nothing formats money, and the law texts are fetched through `getaddrinfo()`, which prints no record.
  The entries are due for review by 2026-12-08 and are deleted once the new image is out
  (maksimtech/apkradar#121).

- **The OpenSSL entries record Debian's fix (DSA-6682-1).** OpenSSL released 3.5.10 on 2026-12-01,
  and Debian shipped it to trixie-security on 2026-12-04 (3.5.10-1~deb13u1), fixing every OpenSSL
  issue accepted here. The nine entries still said Debian had no fixed package, and that the entry
  would fail the build as unused once it arrived; an entry whose alert is closed is listed as not
  reported any more, which does not fail. They now state the fix, that the image published for
  2026.46 (built on 2026-11-18) predates it, and that they hold only until the scanners have read
  this release's image, built from scratch; they are deleted once that holds. Review by
  2026-12-15, unchanged.

## [2026.46] - 2026-11-18

### Added

- **A release checks that what it put on PyPI installs and runs.** Nothing did: the image builds from
  the tag's source and never asks the index. *Publish to PyPI* now installs the new version into a
  fresh venv after the upload and runs `exeradar --version`, through
  `.github/scripts/install_from_pypi.sh`, which asks again (ten attempts, 30 s apart) until the
  index has caught up. A single install right after an upload went red on apkradar 2026.48 and on
  releaseradar v2026.2 and v2026.4, each time on a release that was fine. The same script and test
  as the other five Radar.

### Changed

- **Two OpenSSL issues of 2026-11-17 are accepted until Debian ships 3.5.10.** On 2026-11-18 Docker
  Scout reported CVE-2026-107493 and CVE-2026-124709 as high against the same openssl, and Security
  Posture failed again. OpenSSL rates both Low and fixes them in 3.5.10; Debian lists trixie and sid
  as vulnerable, with no fix. Neither is reachable here: one needs an application passing its own
  stack to `PEM_X509_INFO_read_bio_ex()`, which OpenSSL and Python's ssl never do, the other a QUIC
  server. The advisory's third issue, CVE-2026-35190, is not reported by any scanner yet and has no
  entry, since an unused one fails the gate. Review by 2026-12-15 with the four of 2026-11-10 below.

- **Four OpenSSL issues of 2026-11-10 are accepted until Debian ships 3.5.10.** At the first scan of
  main on 2026-11-17 Docker Scout reported CVE-2026-95691, CVE-2026-95692, CVE-2026-88823 and
  CVE-2026-107496 as high against the base image's openssl 3.5.7-1~deb13u3, and Security Posture
  failed. OpenSSL rates all four Low and fixes them in 3.5.10; Debian has no trixie package with the
  fix yet. None is reachable here: they need the OpenSSL QUIC client, AES-GCM-SIV through EVP, or
  `CMS_encrypt()`; Python's ssl exposes none of them, and Authenticode is read by LIEF with its own
  crypto. The entries are due for review by 2026-12-15; the rebuild that brings the DSA will make them
  fail the gate as unused.

- **The sqlite3 findings say what Debian decided, and Trivy's two new ones are recorded.** On
  2026-11-09 Trivy began reporting CVE-2026-119374 and CVE-2026-119379, which only Docker Scout had
  reported, and Security Posture failed on main. Both now have a Trivy entry beside the Scout one.
  The sqlite3 entries also said there was no fixed version anywhere and that they waited for Debian:
  Debian has since fixed the three CVEs in sid (3.54.1-1) and marked them no-dsa for trixie, so no
  trixie update will come. They stay accepted on the ground they already gave, that no code of the
  project reaches the flawed parts of SQLite, until 2026-12-31, when the question becomes a base
  image with a fixed sqlite3.

- **Trivy scans the image a pull request builds; Snyk is gone.** As in maksimtech/apkradar#54: of what
  `snyk.yml` ran, only the container scan worked. Snyk Open Source stopped on `SNYK-OS-PYTHON-0013`
  ("Missing required packages") here too, so its check on new dependency issues let everything through;
  Snyk Code repeated CodeQL, Bandit and SonarCloud; and the free plan's monthly test quota, shared by the
  Radar, was spent. `trivy.yml` now builds the image and scans it before merge, with no token and no
  quota. The Snyk-sourced entries left `SECURITY-EXCEPTIONS.toml`, their reasons moving into the entries
  of the scanners that still report the same CVEs; `tests/test_trivy_workflow.py` holds the image scan,
  and `tests/test_workflow_set.py` keeps `snyk.yml` retired.
  Its first run reported nine CVEs in the base image's Debian packages (util-linux ×4, ncurses, systemd, perl, sqlite3, acl), all
  without a fix in trixie and none in code this tool runs; with the three sqlite3 CVEs Docker Scout raised
  on `main` on 2026-11-02, which had turned Security Posture red, they are recorded in
  `SECURITY-EXCEPTIONS.toml` to wait for Debian, as the maintainer decided that day for every Radar.

- **The author address published on PyPI is the project alias, github@maksimtech.com.** It was a
  personal mailbox, which PyPI shows to anyone and bulk senders harvest: on 2026-10-31 a cold "patch
  offer" from a mass-mailing account reached it. Releases already published keep the old address;
  the next one carries the alias. `tests/test_package_metadata.py` keeps it that way.

- **The acl exception is reviewed, and runs to 2027-01-31.** CVE-2026-54369 was due on 2026-11-30,
  after which Security Posture would have failed on its own. Read again on 2026-11-17: still no-dsa
  for trixie (Debian bug 1141110), acl 2.4.0 only in forky and sid, nothing in
  trixie-proposed-updates, and the last point release still 13.7 of 2026-09-12. The new date falls
  after the 13.8 point release that is due.

- **`docs/nis2-compliance.md` is revision 2.** Its header still read revision 1 of 2026-10-11, for
  releases after 2026.43, although section 5 had changed three times since: the branch rules
  (2026-10-13), Docker Scout on every published image (2026-10-24), Trivy on the pull request's image
  and Snyk retired (2026-11-02). The header now names revision 2, applies to releases after 2026.45 and
  lists those changes; the Docker tag example is `v2026.45`.

### Fixed

- **`hardcoded_ip` is not raised over the broadcast address or a multicast group.** HP's
  `DeviceSetupLauncher.exe` (HP Scan) imports WS2_32 and carries one dotted quad, `255.255.255.255`:
  the limited broadcast, which is also `INADDR_NONE`. It was raised as a hardcoded address and cited
  against CRA Annex I, Part I(2)(j). Only `0.` and `127.` prefixes were left out, by string. The
  addresses are now read with `ipaddress`, as the four decimal octets `strings.py` accepts, and
  0.0.0.0/8, 127.0.0.0/8, 255.255.255.255 and 224.0.0.0/4 (mDNS's 224.0.0.251, SSDP's
  239.255.255.250) are left out of the evidence and of the note about a withheld finding alike; they
  are still listed among the strings. `tests/test_law_checker.py`.

- **"Verified" is decided per cited reference, and the report says where each verified text came
  from.** An act was verified when its download succeeded and the article or annex part was found.
  A point the parser missed — `Allegato I, Parte I(2)(f)` in a part that parsed — fell back to the
  cache, old SHA-256 and date included, under the verified label, or to "SHA256: not available" with
  an empty cache; and the report added no remark for a verified act, so a citation checked today
  read the same as one from the cache. Each reference cited is now looked up in the text just
  parsed, and a missing one makes the act a fetch failure ("Cellar answered without the text
  cited"); a verified act gets a note, "verified against Cellar (CELEX 32024R2847)". Ported from
  mailradar #103; `tests/test_law_replayed.py`.

- **A text not verified says which source was tried, and why.** "Article 24 not found in the EUR-Lex
  page" was said of Normattiva's page and of Cellar's, and a missing annex part named no source at
  all. `LawFetchError` now carries `source` and `reached`, and `ActStatus` carries `tried`, `failure`
  and `reason`, so the report says "Cellar answered without the text cited" or "Cellar and EUR-Lex
  unreachable" before the error itself; it printed the error alone. Offline is a failure of its own,
  `"offline"`, whose reason names no source: nothing was tried, and "unreachable" would report an
  outage that never happened. Ported from mailradar #103; `tests/test_law_replayed.py`.

- **A law text download is bounded in size and time.** Nothing bounded a response: the body was read
  whole into memory whatever its size, and the 30 s timeout applies to each read, so a server sending
  a byte every few seconds held `analyze --online` for as long as it liked. The body is now streamed
  and refused past 32 MiB (the GDPR from Cellar is 0.8 MB), and a fetch, redirects included, ends
  after 120 s; either is a fetch failure, so the fallback and the cache apply. Ported from mailradar
  #103; `tests/test_law_fetcher.py`.

- **Redirects stay on the source's host.** They were followed to any host and port: a 303 from
  Cellar to another host had its page downloaded, hashed, cached and cited as "verified", origin
  Cellar. A redirect is now followed only to `publications.europa.eu`, `eur-lex.europa.eu` or
  `www.normattiva.it`, the one of the source asked, on the default port; the `http://` hop Cellar
  makes is still taken over HTTPS. The hosts `docs/nis2-compliance.md` lists are now the only ones
  `analyze --online` can reach. Ported from mailradar #103; `tests/test_law_fetcher.py` and
  `tests/test_law_replayed.py`.

- **A redirect httpx cannot follow is a fetch failure.** Only `httpx.HTTPError` was one: a 303 to
  `http://xn--/DOC_1` raises `idna.core.IDNAError`, a `ValueError`, which skipped the EUR-Lex
  fallback and the cache and ended the law check. `httpx.InvalidURL` and `ValueError` are now fetch
  failures too. Ported from mailradar #103; `tests/test_law_replayed.py`, on Cellar's recorded 303.

- **A cache that cannot be written no longer hides a change in the law.** The comparison with the
  cached text was made by the save: with `law_cache.json` read-only (or the disk full), a provision
  whose wording had changed was cited with no warning, and an unchanged one was dated to the day of
  the run instead of its first download. `law_cache.merge` now makes the comparison before the save,
  and its answer stands whether the save succeeds or not. Ported from mailradar #103;
  `tests/test_law_checker.py`.

- **A bare "Allegato I" no longer mixes Part I and Part II.** Both parts of the CRA's Annex I are
  numbered from (1), and a unit with no part gave each point the annex's name alone: "Allegato I(1)"
  was Part II(1) written over Part I(1), and "Allegato I(2)" was Part II(2) beside "Allegato I(2)(a)"
  from Part I. Nothing cites a bare annex, so no report was wrong; the points now keep their part,
  "Allegato I, Parte I(1)". `tests/test_law_fetcher.py`.

- **Paragraphs inserted by Italian amendments can be cited.** Normattiva numbers them "3-bis",
  "4-ter", "5-quinquies"; the parser read only digits, so such a paragraph had no reference of its
  own and its points none either, and one numbered inside the update marks, "((3-bis. ", was not
  recognised at all. `24(3-bis)` and `24(3-bis)(a)` now exist beside `24(3)`. Ported from mailradar
  #103; `tests/test_law_italian_sources.py`, on the recorded art. 24 page renumbered.

- **A deeply nested `law_cache.json` no longer drops every citation.** `json.loads` raises
  `RecursionError` on it, which is neither `OSError` nor `ValueError`, so it escaped
  `LawCache.load`, ended the law check, and `analyze` printed "provisions not cited: maximum recursion
  depth exceeded" with no provision at all. The file is now read as an empty cache, and the provisions
  are cited without a hash. Ported from mailradar #103; `tests/test_law_cache.py`.

- **Security Posture gives no verdict on a Docker Scout scan that failed.** Its `workflow_run` trigger
  had no condition on the scan's outcome. On 2026-11-16 Docker Scout failed on main before scanning, on
  a 403 while downloading its own binary (run 43925337119), and the gate ran on it anyway and went green
  on the previous scan's alerts. The job now runs after a scan only when the scan succeeded, the
  condition `docker-scout.yml` already puts on the image build; the failed scan stays red, and the gate
  runs again when the scan is rerun or on the next push or schedule. `tests/test_scan_after_publish.py`
  holds it.

- **CHANGELOG.md: one `### Added` in 2026.41, and 2026.45 dated the day it shipped.** The 2026.41
  section carried `### Added` three times, entries written in three sittings; they are now one list,
  in the order they had. 2026.45 read 2026-10-23, while its tag, its GitHub release and its PyPI upload
  are all of 2026-10-24. `tests/test_changelog.py` fails on a heading repeated within a section and
  on a version with two sections.

- **Security Posture reads every page of alerts.** The code scanning API returns at most a hundred
  alerts per call, and the gate read one page of each list. Found in cookieradar on 2026-11-13
  (cookieradar #70): a pull request with 123 open alerts and main with 142, three exceptions whose
  findings sat past the hundredth read as matching nothing, and the gate failed on a product whose every
  alert was explained; read the other way, an unexplained alert past the hundredth would not have been
  seen at all. This repository had 48 open on main on 2026-11-15, so its gate had not met the limit yet.
  Each of the four reads now goes through `gh api --paginate --slurp` and joins the pages; a failed read
  still fails, so an unreadable list is not taken for an empty one.
  `tests/test_security_posture_workflow.py` runs the step's own function against a stand-in `gh` that
  answers in two pages.

- **Docker Scout scans the image as soon as it is published, and Security Posture reads that scan.**
  The scan reads `latest` from Docker Hub but ran only on a push to main, weekly or by hand: after the
  certifi release the gate stayed red on the replaced image until both were dispatched by hand.
  `docker-scout.yml` now follows the image workflow (`workflow_run`, successful runs only) and
  `security-posture.yml` follows the scan. `docs/nis2-compliance.md` now says so, and `tests/test_scan_after_publish.py`
  holds them together.

## [2026.45] - 2026-10-24

### Security

- **certifi 2026.10.19** in `uv.lock`, from 2026.7.22. The older bundle trusts emSign root CAs whose
  intermediate CA keys were compromised (GHSA-6q48-6c7w-9gw2, critical, published 2026-10-20);
  2026.10.19 is the release the advisory names as fixed. The Security Posture gate stopped every pull
  request on it.

### Fixed

- **An unsigned binary, an invalid signature and known vulnerabilities now cite art. 24(2)(d) and
  24(2)(e) of d.lgs. 138/2024, not art. 21(2)(d) and (e) of the NIS2 directive.** The directive binds
  the Member States; in Italy the duty of essential and important entities to take security measures is
  art. 24 of the decree that transposes it, with the same letters: (d) supply chain security, (e)
  security in acquisition, development and maintenance, vulnerability handling included. The text is
  downloaded from Normattiva; the scope note points to art. 3 of the decree and comes with it.
  ARCHITECTURE.md's mapping table says the same.
- **The law check records the source a verified text came from** (Cellar, the EUR-Lex fallback or
  Normattiva), as the other Radar tools now print it; `law_checker.check` takes an optional HTTP
  client, so the path is tested on recorded answers.

## [2026.44] - 2026-10-17

### Added

- **`docs/nis2-compliance.md`: the answers to the seven questions a customer subject to NIS2
  asks a software supplier, with only what the repository can back.** Written in Italian, for
  customers under d.lgs. 138/2024. Where the answer is "no" it says no: there is no penetration
  test, no second reviewer, no pull request rule on `main` and no access control, because a
  CLI has no users. It says what leaves the machine: nothing about the analysed file, ever;
  the organisation searched to api.first.org with `psirt`; the cited acts to EUR-Lex and
  Normattiva with `analyze --online`; and, on Windows, whatever the operating system fetches
  from the CA while `Get-AuthenticodeSignature` checks a signature.
  `tests/test_nis2_evidence.py` compares the host list with the hosts named in the modules
  that can reach the network, and holds the offline default, the image user, the cache path,
  the release files and the scanners to what the document says. It refuses "NIS2-ready",
  "no data sent to third parties" and similar claims in the document, in `SECURITY.md` and in
  the README.
- **Every release carries SBOMs and dated scans** (`.github/workflows/sbom.yml`): CycloneDX 1.5
  of the image, Debian packages included (Syft), and of the Python environment
  (cyclonedx-py), plus Trivy reports of the image and of the repository at the tag, and a
  note saying which commit and image digest they describe and that a CVE scan is not a
  penetration test. It runs after the image of the tag has been pushed, and on demand for a
  release that is already out.
- **`SECURITY.md`**, which ExeRadar did not have: how vulnerabilities are found, how fast they
  are answered, how customers are told and how to roll back. A fix ships with the next
  release; for CVSS 9.0 or more, customers who gave a security contact hear within 48 hours.
- **`uv.lock`**, written with uv 0.12.18, and a Quality step that fails when it falls behind
  `pyproject.toml`.

### Fixed

- **A certificate LIEF could not find or that had expired made a valid file `signature_invalid`.**
  LIEF's `verify_signature()` adds BAD_SIGNATURE whenever the signature check does not pass, for
  any reason, and BAD_SIGNATURE is read as "not valid": Steam's WriteMiniDump.exe
  (CERT_NOT_FOUND|BAD_SIGNATURE, its one certificate unparsed by LIEF 1.0.0) and ASMedia's
  Usb4HR64.sys (BAD_SIGNATURE|CERT_EXPIRED, not timestamped) got the high finding and its
  citations, although Windows and signtool validate both and their digests are the ones signed.
  The verdict is now assembled from its parts: the digest alone (HASH_ONLY, keeping BAD_DIGEST) and
  the signature's own flags (`Signature.check()`). Both files are now "not checked to a conclusion",
  exit 2; a changed byte is still `bad_digest`, and only it is reported as "the file does not match
  what was signed" — another failure now reads "the signature does not verify". Found among 1,500
  PE files compared with `Get-AuthenticodeSignature` on 2026-10-17.
- **Started from PowerShell 7, every catalog-signed file was reported unsigned.** `exeradar verify
  C:\Windows\System32\notepad.exe` answered `unsigned`, exit 1, and `analyze` cited CRA Annex I,
  CRA art. 13(1), NIS2 art. 21(2)(d) and GDPR art. 32(1) against it, from pwsh 7.6.7. The same
  command from Git Bash said `catalog`. The Windows PowerShell that path B starts inherited pwsh's
  PSModulePath, found PowerShell 7's `Microsoft.PowerShell.Security` first, could not load it and
  exited 1, and that failure was read as "no catalog entry". The variable is no longer passed on.
  Underneath it was a wider rule broken: any failure of path B — PowerShell missing, timing out,
  exiting non-zero, answering nothing, or answering anything but `NotSigned` or a valid catalog
  signature — became UNSIGNED. It is now UNKNOWN with the reason (`catalog check could not
  conclude: …`), which cites nothing and makes `verify` exit 2; only Windows saying `NotSigned`
  leads to `unsigned`. From pwsh the suite went from 29 failures to the 16 environmental ones.
- **On a pull request, Security Posture called live exceptions unused.** CodeQL reports only what
  the change introduces on a pull request ref, so when it reported anything, an exception for a
  finding still open on main in an untouched file matched nothing and failed the gate
  (cookieradar #37, 2026-10-12). main's open alerts now count as history the record may match,
  like the closed ones; blocking is still decided on the pull request's own alerts. Simulated on
  #37's real alerts: the false "unused" goes, the real new alert stays.
- **Security Posture judged every pull request by main's alerts.** It listed the alerts without
  a `ref`, so GitHub answered for main, and its wait compared the scanners' runs with the merge
  commit, which none of them carries: on mailradar #39 it waited two seconds. It now waits for
  the runs of the branch head, Bandit included, and reads the open alerts of `refs/pull/N/merge`;
  the closed ones come from that ref and from main, so an exception main holds as settled is not
  called unused on a ref with no history. Checked against a recent pull request of each Radar
  with the real tool: the same verdict as main in all six.
- **The texts of the law arrived in clear.** Cellar answers its https:// URL with a 303 to an
  http:// one (recorded on 2026-10-11 for the GDPR), and `fetch_html` followed it, so the act
  travelled without TLS and the SHA-256 printed beside a citation described bytes nothing had
  protected. Redirects are now followed by hand and a hop to http:// is taken over https://,
  which serves the same document byte for byte; if that fails, the fallback to EUR-Lex applies.
  Checked live: the GDPR came back whole over two HTTPS requests. The test replays Cellar's
  recorded 303.
- **The release evidence describes what ships, and says when a scan saw nothing.** The
  source SBOM listed the build venv's own pip, which the image removes, and, the version
  being dynamic, named the package without a version: both are fixed, and a tag that
  disagrees with the installed version is refused. An empty `trivy-fs` report, as at a tag
  with no lockfile, is now called what it is in the note and in the document. CodSpeed is
  listed among the checks of question 5.
- **The Saturday mutation run would have died on the NIS2 tests.** mutmut copies only the
  paths in `also_copy` into `mutants/`, and `tests/test_nis2_evidence.py` reads `docs/`, which
  was not among them. Listed now, with a test that checks every file those tests read.
- **The licence gate had never refused anything.** `pip-licenses --fail-on="GPL;AGPL;LGPL"`
  compares whole licence strings, and no package declares just "GPL": they declare "GNU
  Lesser General Public License v2 or later (LGPLv2+)" and the like. Measured on 2026-10-11
  with chardet 5.2.0 installed: exit 0 without `--partial-match`, exit 1 with it. The flag is
  there now; ExeRadar's own dependencies pass it.

### Changed

- **`SECURITY-EXCEPTIONS.toml`: the settled entries that stay now say why.** Docker Scout and Snyk
  stopped reporting the gcc-14 advisories (CVE-2026-102010 and CVE-2026-95619, and their Snyk ids)
  on 2026-10-07 and 2026-10-08, so the gate lists them as settled. `patchradar debian` on 2026-10-15
  still reports gcc-14 no-dsa in trixie at 14.2.0-19, with the fix only in sid, so the package is
  still unfixed and only the reporting changed. The entries are kept, and each now records when the
  scanner fell silent and what Debian said, as this file's CVE-2026-82560 entry already did.
  Deleting a flaw that is demonstrably present because a scanner fell silent is the one direction
  the file must not drift in.

- **The NIS2 document describes the branch rules as they are since 2026-10-12.** The ruleset on
  main lost the owner's bypass and requires a pull request for every change, the version bump
  included; the document said the maintainer could bypass the rules and that no rule required a pull request. A test holds the new
  wording and refuses the old.
- **`release.sh` falls back to a rebase merge** when the ruleset refuses a squash, as apkradar's
  does, and says to enable auto-merge when it cannot be turned on.
- **`release.sh` goes through a pull request.** main now takes pull requests only, the owner
  included, after a cloud session pushed straight to it with the owner's account. The script
  commits the bump on `release/vX` and pushes that branch only; with `gh` and a GitHub origin it
  opens the pull request with auto-merge, waits for the merge and tags the merge commit.
  `./release.sh --tag X` is that last step alone. The guarantees stay: nothing is committed when
  the suite fails, and the tag is made before anything is pushed. Ported from mailradar.

## [2026.43] - 2026-10-10

### Fixed

- **The file's own version is not an address.** `C:\Dev-Cpp\devcpp.exe` (Dev-C++
  4.9.9.2, Delphi, UPX-packed, unsigned, measured 2026-10-09) was reported with
  `hardcoded_ip: 4.9.9.2` and cited against the CRA. `4.9.9.2` is what its
  VERSIONINFO resource declares, twice: as the fixed numbers of VS_FIXEDFILEINFO and
  as the StringFileInfo value under `FileVersion` — and that value is the very string
  the strings pass reads, standing a few padding bytes away from the key that names
  it, so the `Version=` corroboration never saw the pair. The PE parser now reads the
  resource into the result (`version`, printed as `version 4.9.9.2, product 5` and
  carried in the JSON), and a dotted quad equal to anything it declares is the
  version, not an address: no finding, no citation. Only what the resource says —
  ICU's `78.2.0.0` in node.exe is a third party's version the file never names as
  one, and it is still reported.

- **An object identifier is not an IP address.** Run on 2026-10-09 against the
  binaries on a Windows 11 workstation, `gpg.exe` 2.5.24 was reported with four
  hardcoded addresses — `1.3.101.110` to `1.3.101.113`, RFC 8410's X25519, X448,
  Ed25519 and Ed448 — and `node.exe` with 189, the whole of OpenSSL's X.520 and X.509
  object table (`2.5.4.3` is commonName). Both raised `hardcoded_ip` and cited the CRA.
  A dotted quad under one of the arcs the registries assign at four components
  (`1.3.6.1`, `1.3.14.3`, `1.3.36`, `1.3.101`, `1.3.132.0`, `2.5`, `2.23`) is now
  read as an identifier when the same file carries an identifier no address can be —
  five arcs, or an arc past 255. Corroboration inside the file, as for versions: the
  arcs are also allocated address blocks, so the arc alone decides nothing, and
  Cloudflare's `1.1.1.1` beside Chromium's OpenSSL table is still reported.

- **An address in 0.0.0.0/8 is not an endpoint.** `0.0.0.0` was already how a
  program binds rather than somewhere it calls; the rest of the block was not, and
  Code.exe (VS Code 1.105, Microsoft) was reported with `0.0.10.0`, `0.0.100.0`,
  `0.1.0.0` as hardcoded addresses out of a resource table. RFC 1122 reserves the
  whole block for "this network" and nothing is routed to it, so it is treated as
  the loopback is: reported as a string, raised as nothing.

- **The evidence of a finding is a line, not a wall.** `hardcoded_ip` on `node.exe`
  listed 191 addresses in one evidence string — nine lines of console, nine of
  ticket. The first ten are named and the rest are counted (`…and 181 more`); the
  whole list stays in the JSON under `strings.ips`, where a tool reads it.

- **A function imported by ordinal is counted.** It has no name, and was dropped:
  `powershell.exe` was shown importing `0` functions from `ATL.DLL`, and `Code.exe`
  29 from `WS2_32.dll` when it asks for 54, 25 of them by number. An ordinal is now a
  function named `#7`, the way dumpbin writes one; the category rules read nothing
  from it, since a number carries no verb.

- **A section name longer than eight bytes is read from the string table.**
  `docker.exe` (Go) showed eight sections called `/4`, `/19`, `/32` … `/112`, five of
  them at entropy 8.00 and coloured as packed. `/N` is the PE/COFF convention for a
  name kept in the COFF string table at offset N; resolved, they are `.zdebug_info`,
  `.zdebug_line` and their siblings — compressed DWARF, which is what 8.00 means
  once the name can be read. A `/N` with no table behind it is kept as written.

- **Section entropy is read from LIEF, not recomputed byte by byte.** `Code.exe`
  (VS Code, 238 MB) took 24 s to analyse; six of them were `Counter()` walking the
  186 MB of its `.text` for a number LIEF had computed in 70 ms. The parser reads
  LIEF's figure and puts its sign right (`-0.0` for a section of one repeated byte
  is what the old wiring existed to avoid); `entropy()` stays as the reference the
  tests hold it to. 14 s on the same file.

- **A scheme is a URL only when a host follows it.** Go writes its string literals
  back to back, so `go.exe` and `docker.exe` reported `https://,`, `https://H` and
  `http://);` as URLs, and Node's templates `http://${input}` and `http://%s:80` came
  out of `node.exe` and `Code.exe` the same way — 139 of Code.exe's 1,508. Two labels
  or an address make a host; one label does with a path or a port after it
  (`http://wpad/wpad.dat`, `http://localhost:8000`) and does not without
  (`http://An`). The punctuation of the sentence a URL was quoted in is no longer
  part of it: `https://www.python.org/psf/license/)` out of `python314.dll` loses
  its bracket, `Go_(programming_language)` keeps the one it opened, and
  `https://proxy.golang.org.` keeps its root dot.

- **An identifier that ends in a delegated word is not a host.** `powershell.exe`
  reported eleven hosts and all were .NET namespaces (`System.Net.Ping`,
  `System.IO`); `docker.exe` 103, of which 89 were Go symbols (`bytes.Compare`,
  `errors.As`) or debris (`0y.nf`, `LG.HK`); `python314.dll` had `StreamReader.read`.
  A label written in both cases is an identifier — DNS is case-insensitive and
  nobody writes a hostname in CamelCase — and a host needs one label of three
  characters, where it needed two (`t.co` joins `x.co` as the cost). `.cat` is a
  Windows catalog before it is Catalonia: `WIREGUARD.CAT` is a file.

- **A path names a directory somewhere along it.** `/1/4`, `/./u`, `/o/O`, `/-/S/k/`,
  `/s/s/s/s/s/s` were reported as paths — four printable bytes with slashes in them,
  which is what the minimum string length lets through: eleven of `docker.exe`'s
  2,218, sixteen of `node.exe`'s 250, thirty-two of `Code.exe`'s 87. A Unix path now
  needs one segment of three characters, anywhere — `/go/src/github.com/docker/cli/…`,
  Docker's GOPATH, opens with two and stays, as do the other 2,207 source paths of
  docker.exe, every one of them real.

- **The import column is as wide as the longest name shown.** It was 34 characters,
  and `api-ms-win-core-libraryloader-l1-2-0.dll` is 40: on `notepad.exe`, `cmd.exe` and
  `git.exe` one count sat six places to the right of the others.

- **The timestamp authority is spelled as the signer is.** The signer comes from LIEF
  as `C=US, O=…, CN=…` and the authority came from asn1crypto as `Common Name: …;
  Organization: …; Country: US`: two spellings of a distinguished name three lines
  apart in the same report (`gpg.exe`, `docker.exe`, `Code.exe`). One spelling now, in
  the order the certificate stores it.

- **`psirt` names a candidate by what the directory searches.** `exeradar psirt
  Microsoft` answered "no exact match; the directory returned Microsoft Corporation.
  Choose by name", and `psirt "Microsoft Corporation"` then found no member at all:
  FIRST's directory searches team names, not host organisations. A candidate is now
  `Microsoft Security PSIRT (Microsoft Corporation)`, the reason says to ask again
  with the team's name, and an empty answer says what was searched. Both bodies are
  recorded as the API answered on 2026-10-09.

### Changed

- **The suite also runs on Python 3.15-dev**, as an experimental matrix row that may
  fail without failing the check. 3.15.0 final ships on 2026-10-09 (PEP 790); the row
  is there to learn before the classifier moves, and it becomes a stable row when it
  does. The stable rows must now equal the `Programming Language :: Python :: 3.x`
  classifiers in `pyproject.toml`, and `tests/test_codecov_contract.py` enforces both.

## [2026.42] - 2026-10-08

### Security

- **A filename can no longer run PowerShell.** The catalog check (path B, Windows only)
  put the path into the script as a single-quoted literal and doubled the ASCII quote,
  and PowerShell closes that literal on U+2018, U+2019, U+201A and U+201B as well: a
  file named `a’; <command>; ’b.exe`, legal on NTFS, ran `<command>` with the user's
  rights when `analyze`, `batch` or `verify` reached it — one name in a downloaded folder
  was enough for `batch`. The path now travels in the `EXERADAR_TARGET` environment
  variable and is never part of the script, so there is no escaping left to get wrong.
  Checked against PowerShell's own parser, and on Windows by running it: a name that
  carries `ni pwned` is analysed as the catalog-signed file it is, and no `pwned` appears.

- **Strings out of the binary are printed, not obeyed.** The console report passed
  them to Rich as markup: `http://evil.example/[/x]` in a PE ended `analyze` with a
  `MarkupError`, and a well-formed tag such as `[link=…]` was followed. Every value that
  comes out of the file — its name, strings, section and DLL names, the signer, errors —
  is escaped, in `analyze` and in the `batch` table.

- **The Markdown report cannot carry HTML from the binary.** A path such as
  ``C:\y\`<img src=x onerror=alert(1)>` `` closed its code span and reached the ticket it
  was pasted into as raw HTML; a section named `a|b` added a column to the table. Code
  spans now use a fence longer than any run of backticks inside them, pipes are escaped
  in table cells, and free text — the file name, the signature sentence, library
  evidence, notes — has `& < > [ ]` written as entities, which cannot turn back into
  markup whatever precedes them.

- **A forged certificate table no longer hides the file's strings.** The range the
  header declares for the certificate table was left out of string extraction even when
  LIEF found no signature in it and even when it covered the sections: pointed at
  0x400..EOF, it removed every URL, address and path from the report, and the
  `hardcoded_ip` finding with them. It is skipped now only when a signature was read
  there, and only past the last section.

### Fixed

- **A file whose path is not ASCII is analysed on Windows.** LIEF opens a path through
  the narrow API there, so `caffè.exe`, or anything under `C:\Users\José`, came back as
  "not a PE file", `verify` answered 2 for a validly signed file, and `batch` dropped it.
  Python reads the bytes and LIEF parses them (`pe.parse`), on every platform.

- **A countersignature time with an offset is converted to UTC.** `+0200` was printed as
  local time with " UTC" after it, two hours off on the date that decides whether an
  expired certificate is covered. A time with no zone at all says so instead of being
  given one.

- **A catalog signer whose Subject contains `|` keeps its name.** PowerShell's answer was
  four fields joined by `|`, so `O=Contoso|Fabrikam` lost half of itself to the
  timestamper. The script now answers in JSON.

- **`--output` into a directory that is not there is refused before the scan**, with exit
  code 2, instead of a `FileNotFoundError` traceback after it; a write that fails anyway
  (permissions, a full disk) is reported the same way.

- **`batch` does not follow NTFS junctions.** `Path.rglob` skips symlinks and follows
  junctions, and one pointing back at its parent — `mklink /J`, no privilege needed —
  listed the same PE 64 times. `batch -o` with nothing to report now says that no file
  was written, instead of saying nothing.

- **`tlp.subject` compares the first word, not a prefix:** "TLP:REDACTED minutes" was
  taken as already marked TLP:RED, and "TLP:AMBER+STRICT" as TLP:AMBER.

- **`first_teams.resolve` does not choose between two exact matches.** An organisation
  can have more than one member team — a product PSIRT and a corporate CERT, with
  different addresses and keys — and the first in the response was returned. Both are
  now candidates, and `psirt` exits 2.

- **PyPI is published from a tag only, and after the suite.** `publish.yml` compared tag
  and version for tags alone, so a dispatch from a branch published that branch; and it
  waited for no test. A `test` job, without the publishing token, now comes first.

- **The README examples say what the tool prints**: "2 matching their signature" and
  the signature sentences of `verify`, which had changed since they were written.

- **`.gitattributes` keeps shell scripts LF.** With `core.autocrlf=true` a Windows
  checkout turned `release.sh` into CRLF and bash stopped at `set -euo pipefail`.

- **Five tests no longer assert the author's installed DLL versions** (OpenSSL 3.5.8,
  curl 8.13.0, pcre2 10.48): they failed on any machine that had updated Git for
  Windows or Windows. The expected version is read from the library's own statement in
  the same bytes; which library, and nothing else, is still asserted exactly.

- **A dispatched rebuild now stands on the tag it was given.** `docker.yml` can be run by
  hand with the tag of an already published release to rebuild it, and it checked out the
  default branch — while the image is built from that checkout.

  The consequence was milder than it sounds, which is why it survived: the smoke test
  compares the version inside the image against the tag and runs on a `push: false`
  build, before the login and before anything is pushed, so a rebuild of `v2026.40` from
  a `main` holding 2026.41 failed rather than publishing the wrong code. What it meant is
  that rebuilding an older release could not work at all, and failed with a version
  mismatch that reads like a packaging problem rather than like a checkout standing in
  the wrong place. patchradar had the same omission on 2026-10-04 with no comparison
  behind it, where it would have tagged `main`'s code with an old release's number.

- **The image is built on every push and pull request, not only when asked.**
  `docker-build-check.yml` was reachable by hand alone, so the only thing that built this
  image automatically was `docker.yml` — on a tag, pushing as it went. The first attempt
  at a build was the one that published it. Nothing stopped it from running on every
  change: this image is built from the checkout with no version to resolve, unlike
  apkradar's and mailradar's, whose build check has to be handed a published version
  because their Dockerfiles install from the index.

- **Three comments that said "the other four Radar install from PyPI".** patchradar
  stopped on 2026-10-04 and builds from the tag's source, as this one always has. Three
  of four now, and the difference matters, because those comments are what somebody will
  read when deciding what to do about the remaining ones.

  Four mutations hold the two new cases. One of them did not fail at first: the case read
  a fixed 400-character window after `actions/checkout`, which reaches into the step that
  extracts the version and names `inputs.version` for its own reasons — so a checkout
  that ignored the input looked like one that used it. The window now ends where the step
  ends.

### Added

- **Findings in the `analyze` report.** ARCHITECTURE.md section 7 separates facts from
  findings, and the console and Markdown reports showed only the facts: a
  `signature_invalid` of severity high reached the JSON and the count in `batch` and
  nobody reading `analyze`. Both now end with the findings, title and severity first.

- **"Provisions applied", as README and ARCHITECTURE.md section 5 describe.**
  `law_checker.check` was called by nothing, so no report carried a citation or the notes
  that qualify them (the CRA applies from 11 December 2027; it binds a manufacturer).
  `analyze` now cites, in the console and in Markdown. The JSON is unchanged: it
  carries the findings, not the citations.

- **`analyze --online`, and offline by default.** `analyze` cites from the local cache
  in `~/.exeradar` and downloads nothing; `--online` downloads the texts the findings
  need and refreshes the cache. A provision the cache does not hold is cited without a
  hash, and the run says so and suggests `--online`, instead of failing. A clean file
  touches no network either way.

- **The files the build is told to include are checked to be there.** apkradar lost its
  `LICENSE` out of the working tree on 2026-10-04 and the loss reached `main`: pyproject
  names the file, so `python -m build` failed with `License file does not exist: LICENSE`,
  and the PyPI publish and the image went down with it. cookieradar lost its own a few
  hours later, during a run of the suite. Neither suite noticed, because neither looked.

  What removes them is still not known, and these cases do not explain it. They stop it
  reaching a commit, which is the part that can be fixed without knowing.

  The expectation is read out of the declarations rather than written down as `LICENSE`,
  because the five Radar do not declare it the same way: patchradar states its licence as
  text and only its Dockerfile names the file, the other four name it in pyproject, and of
  those apkradar and mailradar do not copy it into the image. So two cases — every file
  pyproject names, and every path the Dockerfile copies — and between them each repository
  is covered, three of them twice.

  Checked by moving the file aside in all five: it fails where it should and passes where
  the declaration genuinely does not name it, and pointing pyproject at a file that is not
  there fails too.

- **A release script, which this repository never had.** The other four Radar release
  through `release.sh` or `scripts/bump_version.py`; here `__version__` was edited by
  hand, committed, tagged and pushed. That is why the suite gate the other four were
  given had nowhere to live: there was nothing to put it in. Ported from cookieradar,
  where the script and its cases were written, with the version file and the product
  name changed and nothing else.

  What it refuses: a version that is not `YYYY.count[.fix]`, a middle segment that
  reads as a month, the version already in `__init__.py`, a branch other than `main`,
  a dirty tree, a local `main` out of step with the remote, and a tag that exists
  either side. Then it bumps, **runs the suite with the new version in place**, and
  commits only if it passes — `publish.yml` already checks that the tag matches
  `v$VERSION`, so the two halves agree.

  23 cases hold it, and five mutations were checked against them: the gate removed,
  the version check disabled, a dirty tree allowed, an existing tag no longer
  stopping anything, and the push no longer atomic. All five fail.

### Changed

- **`law_checker.check` takes `offline` instead of `**context`.** The extra keywords were
  passed to `findings_of` and `notes_of`, which accept none, so any of them ended in a
  `TypeError` from inside the check.

- **The catalog check has no branch left for an answer that is not JSON.** Exit 0 from
  the script is always one JSON object — `[ordered]@{…} | ConvertTo-Json -Compress` under
  `$ErrorActionPreference='Stop'` — and every failure (no such file, a directory, access
  denied, a file in use) is a non-zero exit with nothing on stdout, which was already
  turned away. Measured with the real PowerShell on 2026-10-07, on catalog-signed,
  embedded-signed, unsigned, empty and text files, and held by `test_catalog_encoding.py`.
  Should it happen anyway, a `ValueError` from `json.loads` joins the `OSError` and
  `SubprocessError` path: "I could not tell", never a traceback out of `analyze` or
  `verify`.

- **The tests behind the fixes above ask real inputs, not mocks.** PowerShell is the real
  one on Windows; elsewhere it is its real replies, recorded in
  `tests/fixtures/powershell_catalog_replies.json`, which a Windows case asks again and
  compares, so a recording that stops being true fails rather than lingers. "No network
  without `--online`" is a listener on 127.0.0.1 named as the proxy for every scheme, and
  it hears `--online` reach europa.eu — which is what makes an empty list evidence. The
  two exact matches in FIRST's directory are its real answer to `?q=EY`, "EY" and
  "EY CSIRT", in `tests/fixtures/first_teams_ey.json`. Against `main` before the fixes,
  each converted test fails on the defect it protects.

## [2026.41] - 2026-10-03

### Added

- **Library versions, read out of the strings: a new `libraries.py` and a
  `libraries` field on every report.** A statically linked zlib is invisible to
  every dependency scanner that reads a manifest, because there is no manifest —
  the code is inside the executable and the only place it says so is a string.
  System32's `curl.exe` is the case in one line: it reports `curl 8.13.0` and
  `zlib 1.3.1`, and nothing else in that file mentions zlib at all.

  Four claims, and they are deliberately not the same claim:

  | source | what it means |
  |---|---|
  | `banner` | the library states its own version and the code is here — `OpenSSL 3.5.8 25 Aug 2026`, `libcurl/8.22.0`, `expat_2.8.5` |
  | `build path` | the source directory it was compiled in, left behind by an assert's `__FILE__` — `../openssl-3.5.8/crypto/asn1/a_int.c` |
  | `assembly reference` | a version this file asks another file for at run time, not one it carries |
  | `import` | used, and the version is in that DLL and not in this file — so the row names the DLL |

  Every rule came out of running a loose version against a corpus of DLLs that are
  each one known library — the Git for Windows ucrt64 tree plus
  `C:\Windows\System32\curl.exe`, fifteen libraries, measured 2026-10-02 — so that
  each answer could be checked against something true rather than against a
  plausible shape.

  **What it refuses matters more than what it finds.** Four of those fifteen carry
  their version as a bare number with no name beside it: pcre2 as
  `10.48 2026-08-31`, zstd as `1.5.7`, idn2 as `2.3.8`, and the committed
  `python.exe` as `3.14.7`. None is reported. That shape is also an OID
  (`1.2.840.113549.1.1.1`) and four bytes of debris (`8.9.:.`), both out of the
  same corpus, and being right about pcre2 by accident is not worth being wrong
  about those. Nor is a protocol version a library version: `http/1.1`,
  `RTSP/1.0`, `TLS 1.2 (1.1, 1.0) ciphers to use` and `TLSv1.3` are fourteen of
  the sixteen name-then-number strings in `curl.exe`, and libssh2's handshake
  banner `SSH-2.0-libssh2_1.11.1` holds both numbers at once with only the second
  belonging to the library.

  Because silence is the common answer, `libraries.CAVEAT` is printed next to the
  list whether or not there are rows: *a library missing from this list is not
  absent*. An empty list is the answer most often misread.

  Two decisions were wrong first and are recorded in the code as such. One row per
  library hid the file that matters — Git's `curl.exe` states `curl 8.22.0` in its
  own banner and imports `libcurl-4.dll`, which is where the code is and what
  somebody patching curl would have to replace — so a library stated here *and*
  imported now gets a row for each. And a comment claimed the banner's anchoring
  was the rule doing the work; a mutation showed it changes no answer anywhere in
  the corpus, so the comment now says what is true and the rule is kept for the
  reason it actually has.

  JSON keeps `"version": null` rather than dropping the key, which is the opposite
  of what `tlp` does and deliberately: an absent `tlp` means nobody chose a label,
  while a null version means the file was asked and did not say.

  The scanner now extracts the strings once and gives both passes the same list —
  the library pass needs the raw runs, since a release directory is a path and
  `OpenSSL 3.5.8 25 Aug 2026` is in none of the four buckets. A second call would
  have read a 25 MB DLL twice, which `test_the_file_is_read_for_strings_exactly_once`
  now prevents.

  54 tests, of which eight run against the corpus itself. `ARCHITECTURE.md` gains
  section 8 for the module, and its layout list is brought back in line — four
  modules added in earlier commits were missing from it and one that does not exist
  was in it.

- **FIRST's member directory, as a source.** CVE names a flaw and NVD scores it;
  FIRST is the body that says who answers for it. `exeradar/first_teams.py` reads
  `api.first.org/data/v1/teams` — public, no credentials, `"access": "public"` in
  every response — and returns each team with its verified address and the PGP key
  to encrypt to. Until now that lookup happened by hand, in a browser, once per
  disclosure.

  Two rules shape it, and neither is about HTTP.

  **It never chooses between two organisations.** A search for "hewlett" returns
  Hewlett Packard Enterprise — split off in 2015 — *before* HP Inc., whose name is
  on a 250 G6. Both are full members, with different addresses and different keys:

  | | | |
  |---|---|---|
  | HP Inc. PSRT | `hp-security-alert@hp.com` | `0xF46ECE7D08F8DDD9` |
  | HPE PSRT | `security-alert@hpe.com` | a different key |

  Taking the first row would send an embargoed finding to the wrong company, so
  `search` returns every candidate and `resolve` answers only on an exact name,
  handing the candidates back otherwise. Measured by mutation: a resolver that
  takes `candidates[0]` fails two of the tests.

  **An empty answer is never an answer about the vendor.** FIRST lists its members;
  most PSIRTs are not in it. "No member team" comes back as a reason that says so
  and points at security.txt instead; a timeout raises. The same split
  `collectors/` keeps between "nothing found" and "could not ask".

  A fingerprint is normalised to forty uppercase hex characters or dropped — the
  directory prints some of them in spaced groups, and a malformed fingerprint
  offered as one is worse than none, because it is what a key gets checked
  against. A row with no address is dropped: it answers nothing.

  Eighteen tests. Seventeen run on trimmed copies of the live payloads; the
  eighteenth asks the real directory, and only when `EXERADAR_LIVE=1` — a copy
  cannot notice a renamed field, and `pgp-fingerprint` disappearing would leave
  every other test green while the letters went out without a key.

  **`exeradar psirt <organisation>`** is the caller. Like `verify` it is meant to
  be used from a script, so the exit code carries the answer: **0** one team
  matched exactly, **1** FIRST lists no member team by that name, **2** the
  directory was unreachable or nothing it returned matches exactly. 1 and 2 are
  different answers — the first sends a reader to the vendor's security.txt, the
  second says nobody got an answer — and 2 also covers the case this command
  exists for, where printing what came back would hand a script the wrong
  company's address.

  `--key` prints the public key block and nothing else, for
  `exeradar psirt "HP Inc." --key | gpg --import`. With a fingerprint on record
  and no key block it exits 1 and prints the fingerprint, so the key can be
  fetched elsewhere and checked against it.

  Ten more tests. Two of them passed before the command existed — Typer exits 2
  on an unknown command, so an exit code alone proves nothing — and were tightened
  until they could only pass against the real thing.

- **A CI gate that refuses.** Every other security workflow reports: `snyk.yml`
  carries `continue-on-error`, CodeQL and Docker Scout upload SARIF, and
  SonarCloud decides its quality gate after the job has already succeeded. On
  2026-09-29 all of them were green while nine high-severity alerts were open.
  `security-posture.yml` reads what they published and fails when a blocking
  finding has nobody's name against it; `SECURITY-EXCEPTIONS.toml` records the
  accepted ones with a reason and a review date. `sonarcloud.yml` now waits for
  its own quality gate, without which a red gate is a green job.

- **`tests/docker/inspect.sh` prints what the image contains** instead of leaving
  it to be remembered. It settles the two claims the exceptions record rests on:
  that the build tooling is gone, and that only `perl-base` is installed —
  Essential, which dpkg itself depends on, so CVE-2026-82560 is ours to record and
  not ours to close. `perl`, `perl-modules` and the two `perlapi` entries come
  back from dpkg-query with no version at all: virtual packages perl-base
  provides, not installs. That measurement had been borrowed from patchradar's
  image and is now taken in this one.

### Removed

- **Four settled entries out of `SECURITY-EXCEPTIONS.toml`, and the fifth kept on
  purpose.** The gate has been reporting five exceptions whose finding nobody
  reports any more, and the difference between them is the whole decision.

  `CVE-2025-47273`, `CVE-2026-57585`, `GHSA-6v7p-g79w-8964` and `CVE-2026-84782`
  were all closed by GitHub at **2026-09-30T19:26:53Z** — one timestamp, which is
  the republish — and Docker Scout has run six times since without mentioning any
  of them. The absence is explained in both cases: the first three were copies
  vendored under `pip/_vendor/`, which the Dockerfile removes along with the rest
  of the build tooling, and the fourth was openssl, which
  `patchradar debian CVE-2026-84782` reports resolved in trixie at
  `3.5.7-1~deb13u3` and which `apt-get upgrade` picked up at the rebuild. Each was
  written as "closes when the next image is published"; it was published, so they
  are gone. Their return would mean a fix regressed, which is worth a build
  failing over.

  `CVE-2026-82560` stays, and **not** because its silence is shorter — it is
  longer. That alert closed at 2026-09-29T15:08:22Z, a different and earlier
  moment, with nothing done to the image in between, and the absence has held
  across eleven Scout runs over three days against the other four's six. The
  deciding fact is elsewhere: `patchradar debian CVE-2026-82560` on 2026-10-02
  still reports `perl` no-dsa in trixie at `5.40.1-6+deb13u1`, no fix in any
  suite, Debian bug 1148455. perl-base is still installed and still unfixed; only
  the reporting changed, and Scout has already changed its mind about this exact
  id once — which is why the gate reads closed alerts at all. Deleting a flaw that
  is demonstrably present because a scanner fell silent is the one direction this
  file must not drift in, so the entry now says so in writing.

  `tests/docker/inspect.sh` keeps its pip/setuptools probe and gains the reason:
  with those three entries gone, that probe is the only thing that would notice
  the removal regressing.

  Fourteen entries down to ten. The gate still passes, which was checked by
  running it locally against this repository's live alerts and not by inference.

### Changed

- **The CI runners are pinned to `ubuntu-26.04`, and the benchmarks job is pinned
  to `ubuntu-24.04` because CodSpeed cannot run on 26.04.** `ubuntu-latest` was
  Ubuntu 24.04 — read off a live run on 2026-10-02, image `ubuntu24/20260927.320` —
  and GitHub moves that label on its own schedule, so the choice was between finding
  out what breaks on a branch or finding out later on `main` at a moment nobody
  picked.

  Something did break, which is the whole value of having asked: `CodSpeedHQ/action`
  v5 fails on 26.04 with `##[error]Unsupported system`. `mode: simulation` was
  already set and the action was pinned, so it is the image and nothing else. Every
  one of the five Radar runs CodSpeed, so every one of them would have broken the
  same way the day the label moved by itself.

  That job is pinned to **24.04 rather than left on `ubuntu-latest`**: left there it
  keeps working right up to the day the label moves and then fails on `main`. 24.04
  is supported until April 2029, and a comment beside it says to try 26.04 again now
  and then, because nothing here will notice when CodSpeed adds support.

  The risk surface was measured before anything changed — no `apt-get` and no `sudo`
  in any workflow, Python from `actions/setup-python` at explicit versions, no
  `container:` or `services:` jobs — and the Docker path was checked on its own by
  dispatching `docker-build-check.yml` against the branch, which succeeded on image
  `ubuntu26/20260927.149`.

  What pinning costs: nothing bumps it for you. Dependabot updates action versions,
  not `runs-on`.

- **ruff now lints `tools/` as well, because it never did.** Every one of the five
  Radar lints its package and its tests and stops there, which left
  `tools/security_exceptions.py` outside the check — the script that refuses a build
  over an unexplained alert had never been seen by the linter that gates the build.
  Found on 2026-10-02 by running ruff over the whole tree by hand while working on
  something else, which is not a way of finding things that scales.

- **`README.md`'s `analyze` transcript is regenerated from the tool.** It was a
  claim about what gets printed, and three things had drifted out of it: the
  overlay line, the signature sentence — which stopped saying "valid" when it
  stopped being able to mean it — and now the Libraries block. `python.exe` turns
  out to be the best example of the new refusal, so the three things in that output
  that are the tool declining to overclaim are now four.

- **A report can carry its own distribution terms: `--tlp` on `analyze` and
  `batch`.** This is the case FIRST's Traffic Light Protocol exists for — a finding
  sent to a vendor's PSIRT before it is public, where whether the recipient may
  forward it is the whole question. exeradar is the Radar whose reports go to a
  PSIRT, and since `exeradar psirt` now finds the address and the key, the document
  needed a way to say its own terms.

  Where the label goes differs by format, and that is the one new decision here:

  | format | where | why |
  |---|---|---|
  | Markdown | a quoted block above the heading | it is read by a person, and that is where they meet it |
  | JSON | a `tlp` field, first | it is read by a tool; a banner in a string would have to be parsed back out, and a consumer that cannot see a marking cannot respect it |

  A batch report is marked **once** in Markdown — one document, and repeating the
  block between headings teaches the eye to skip it — and on **every object** in
  JSON, because a consumer can read a single row out of the array and must still see
  the terms it came under. `test_both_formats_carry_the_same_label` holds the two
  forms to the same answer for all five labels.

  Written for real while this was added:

  ```
  > Distribution: TLP:AMBER+STRICT (TLP 2.0 — https://www.first.org/tlp/)
  > May be shared with members of the recipient's organisation only, and no further.

  # python.exe
  ```

  An unmarked report stays unmarked: no block, and **no `tlp` key at all** — not
  `null`, and not `TLP:CLEAR`. Silence from whoever ran the scan is not permission
  to redistribute. A label the standard does not define stops the command before
  the file is opened, and `TLP:WHITE` is refused by name with its replacement:
  *TLP:WHITE belongs to TLP 1.0 and was renamed in TLP 2.0: use TLP:CLEAR instead*.

  The console output is deliberately not marked. A terminal is not a document that
  travels, and a label printed where it cannot be respected teaches a reader to
  ignore it where it can.

  `exeradar/tlp.py` arrives by copy from apkradar, the way `law_fetcher` and
  `first_teams` do, with its own thirty-four tests; seventeen more cover the report
  and the commands.

- **The gate reads FIRST's forecast on the CVEs it already holds.** EPSS is indexed
  by CVE, and `SECURITY-EXCEPTIONS.toml` is the one surface in this repository that
  holds CVE ids: Docker Scout names its alerts by CVE, so every accepted finding
  already has an id, a written reason and a review date. The forecast is what those
  records lacked — "no fix in any suite" accepted until December is comfortable at
  an EPSS of 0.1% and is something else at 40%.

  The forecast changes no verdict. The gate fails on a blocking alert with no entry
  and on an entry past its date, and on nothing else: `exit_code` takes the
  forecasts and ignores them, so the signature says they were available and did not
  decide anything. Only ids that *are* CVE ids are looked up —
  `SNYK-DEBIAN13-GCC14-20386241` is CVE-2026-95619 and says so in its description,
  and reading prose is guessing. A CVE FIRST does not score prints "not scored by
  FIRST" rather than 0.0%, which is a real reading at the floor of the scale; FIRST
  unreachable prints nothing and the report is the one this script produced before.

  The accepted findings are listed on a **passing** run, worst first, because that
  is where somebody decides whether to renew a review date and nothing else prompts
  it.

  Ported from patchradar with its nineteen tests; `tools/security_exceptions.py` is
  shared by copy across the five, and all four copies were byte-identical before
  this.

The signature entries below *do* change the package, so the next release carries
a version. The Docker entry further down does not and never did: that image is
republished by dispatching `docker.yml` with the current version, and a tag for
it would have claimed a package change that had not happened.

### Fixed

- **Mutation testing runs again: `also_copy` in `[tool.mutmut]`.** The Saturday
  run died in all five Radar on 2026-10-03, before a single mutant was tried, and
  the cause was the same one each time with a different victim — here, `tests/test_exceptions_epss.py` could not import `security_exceptions` from `tools/`.

  mutmut copies `source_paths` into `mutants/` and runs the suite from there,
  adding only `tests/`, `test/`, `setup.cfg`, `pyproject.toml` and `uv.lock` of its
  own accord. So every test that imports from `tools/` or `scripts/`, or reads a
  file at the repository root, found nothing — and since the stats phase runs the
  suite rather than merely collecting it, one such test killed the whole run.

  The list was verified rather than guessed. mutmut 3.8 refuses to run on Windows,
  so the `mutants/` tree was rebuilt by hand from mutmut's own copy rules —
  `configuration.py:184` and `utils/file_utils.py:66` — and the suite run inside it
  until it passed: **725 passed, 4 skipped**.

  This is *not* the previous day's move to `ubuntu-26.04`: the failures are
  Python-level, inside a copied tree, and patchradar's instance dates from
  2026-09-26. The weekly cron is only what surfaced them all at once — the first
  firing since the tests that trip it were written.

- **The image Snyk scans has a fixed tag, so code scanning keeps one
  configuration for it.** It was built as `snyk-scan:${GITHUB_SHA}`, and Snyk
  Container writes its own automation id into the SARIF from the image reference it
  scanned — overriding the `category:` given to `upload-sarif`. So every commit
  minted a new code-scanning configuration that nothing could ever find again, and a
  pull request was told *"configurations present on refs/heads/main were not
  found"* and could no longer be shown which alerts it had introduced.

  Measured on 2026-10-02 in apkradar, which had reached **32** of them and whose
  pull request #16 could not be diffed. This repository shows one, because its image
  does not carry the extra target Snyk names the image in. The tag is the same in
  all five, so the fix is too: the defect is there whether or not it has surfaced.

- **Two advisories of 2026-09-30 are recorded.** `CVE-2026-84782` (OpenSSL, DTLS
  retransmission, already fixed in Debian at 3.5.7-1~deb13u3 and waiting only on a
  rebuild) and `SNYK-DEBIAN13-GCC14-20335537` / CVE-2026-102010 (open in trixie
  with no fix in any suite, and `libstdc++6` is what LIEF is built on). The other
  four Radar had these entries before their tags went out; exeradar was not
  released that day, so its gate refused the next push to main instead — which is
  the gate doing its job rather than a new defect.

- **"Not valid" no longer means "we could not check".** `verify_signature()`
  returns a bitmask of thirteen flags and this package read it as `== OK`;
  everything else became `verified=False`, which `law_checker` turns into
  `signature_invalid` — "Embedded signature not valid", severity high, cited
  against CRA Annex I Part I(2)(f) and art. 13(1), NIS2 art. 21(2)(d) and GDPR
  art. 32(1). Five of the flags say nothing of the kind:

  | flag | what it actually says |
  |---|---|
  | `UNSUPPORTED_ALGORITHM` | LIEF does not implement the algorithm |
  | `CERT_NOT_FOUND` | the blob does not carry the signer's certificate, so there is nothing to compare against |
  | `MISSING_PKCS9_MESSAGE_DIGEST` | the authenticated attributes are not laid out the way LIEF looks for. Older Authenticode blobs are not, and Windows accepts them |
  | `CERT_EXPIRED`, `CERT_FUTURE` | the certificate's dates do not cover the moment of the check, which says nothing about the digest — and an expired certificate already has its own finding, with its own provisions |

  `verified` is now three-valued and `None` means the check did not reach a
  conclusion; the flags travel with it, so a report names the reason instead of
  printing a verdict with nothing behind it. A file in that state produces a note
  saying it is a limit of the check rather than a finding about the file, and
  `exeradar verify` exits 2 — "could not be established" — where it used to exit
  1, the code a script reads as "this signature is bad".

- **A signature that is present and unreadable is no longer reported as absent.**
  A certificate table that lies inside the file and cannot be parsed — a damaged
  copy, a format LIEF declines, a deliberately malformed blob — fell through to
  `UNSIGNED`: "no embedded signature and no catalog entry", about a file carrying
  14 KB of one. On Windows the catalog was consulted first and also said no, which
  made the wrong answer look corroborated. It is `UNKNOWN` now, with the size and
  the offset of what is there.

- **The notes no longer state a cause for `UNKNOWN` that may not be the one.**
  Every unknown signature printed "the Windows catalog cannot be consulted on this
  platform", including on Windows, where it had been consulted, and for a file
  that simply would not parse. `UNKNOWN` has four causes and the note now carries
  the one that applied.

- **"Truncated" is no longer asserted as the cause.** A certificate table pointing
  past the end of the file is a measurement; a cut-off download is an explanation,
  and a malformed or forged header produces the same measurement. The detail gives
  the numbers, offers the ordinary cause, and says which of the two it is has not
  been established.

- **The report claims no trust.** "signed and verified" and "valid" were doing the
  work of "from a publisher this machine trusts", and no certificate store is
  consulted anywhere in this tool: a self-signed certificate verified exactly as
  well as a commercial one. What is measured is that the file still matches what
  somebody signed, and that is what the sentence now says.

  Twenty-three tests, including one that walks every flag LIEF exposes and fails
  if a future version adds one nobody has classified — an unsorted flag would land
  in "could not tell" and quietly stop being reported.

- **The runtime image no longer carries the build tooling.** Docker Scout reported
  CVE-2025-47273, CVE-2026-57585 and GHSA-6v7p-g79w-8964 against
  `pip/_vendor/bom.cdx.json` — copies vendored *inside* pip and setuptools, at a
  path no dependency of this project can influence. Pinning cannot reach them: an
  explicit install of a patched msgpack adds a second copy beside the first and
  leaves the one the scanner reads exactly where it was. patchradar spent a month
  with pins in place and the same three findings open before that became clear.

  A runtime image needs none of the three: the entrypoint is `exeradar`, and
  neither lief, asn1crypto, typer, rich nor httpx imports `pkg_resources` —
  checked rather than assumed. Verified by building the image in
  `docker-build-check.yml`, which publishes nothing: pip, setuptools and wheel all
  absent, no `pip/_vendor/bom.cdx.json` anywhere, 87 packages, and the smoke test
  and CLI still passing — which is the part a removal like this could have broken.

  The three alerts close when the next image reaches Docker Hub, because that is
  what Scout reads, not the image CI builds.

- **The SonarCloud workflow ran the benchmarks and died on them.** It had been
  failing since at least 2026-09-26, and not on the quality gate: `pytest tests/`
  includes `tests/benchmarks`, whose nineteen tests need the `benchmark` fixture
  that only `codspeed.yml` installs. All nineteen errored and the workflow ended
  before the scan, with 571 tests passing in the same run. Benchmarks are excluded
  here now, as in three of the other four Radar — a timing measured under coverage
  instrumentation means nothing anyway.

## [2026.40.1] - 2026-09-26

### Fixed

- **Strings are read from the image, not from what is glued behind it.** A
  457 MB HP webpack reported 747 hostnames and 350 paths and not one was real:
  `00c.Bvv`, `/-/9`, `/./G`. The cause was in the section table exeradar
  already prints — the sections sum to 684 KB, so 99.85% of the file is
  overlay, the bytes past the last section that the loader never maps and that
  in a self-extracting installer are the compressed payload. Printable runs
  pulled out of compressed data will always manufacture `xx.yy` pairs that
  happen to end in a delegated suffix.

  The overlay now joins the certificate table as a range the strings pass does
  not read. Measured on four binaries: the webpack drops to 0 hosts and 1 path,
  and two Kyocera installers and the test fixture do not move at all — their
  overlays are the signature and nothing else. The one path left on the webpack
  is the build path of its 7-Zip SFX stub, which was always there under the
  noise. The scan also went from 135 seconds to 9.

  How much was skipped is on the result and in the report. Leaving most of a
  file unread is defensible; doing it without saying so is not.

### Added

- **`exeradar --version`**, which the other four Radar had and this one did
  not, so the version had to be read out of `pip list`. It comes from
  `exeradar.__version__` rather than a literal.

## [2026.40] - 2026-09-26
### Changed

- **Baseline: the five Radar restart from a common number.** They had drifted to
  .32, .12, .11, .6 and .3 of the same generation, which left the shared part of
  the version meaning nothing at all. The highest count in the suite was taken,
  rounded up for headroom, and every Radar starts again from 2026.40 — a jump
  for most of them, and a number that means the same thing in all five.

  From here the count belongs to each Radar again, and something urgent gets a
  third segment on top: 2026.40.1 before 2026.41, the way a suite has always
  done it. 2026 is a settling year; from 2027 the count moves when the code
  moves.


### Fixed

- **Four findings that named the wrong thing.** A version number is not an
  endpoint: five of fourteen Lenovo driver installers were reported with
  `hardcoded_ip`, and all five addresses were the version of the driver inside —
  `10.1.15.6`, `2.07.1.23`, `23.60.0.1`, `2.25.100.3`, `23.110.0.5`. Three are
  formally valid public addresses, so no octet rule separates them from the real
  thing; what does is that none of those files imports a single network function.
  The finding now requires that capability. The addresses stay in the report as
  facts, with a note saying why nothing was raised — "imports no network
  function" is an observation and not a conclusion, since a packed binary can
  resolve `ws2_32` at run time.

- **The signer is named by the PKCS#7, not by the position of a certificate in
  the list.**

- **A path pattern that stops backtracking.** `_WINDOWS_PATH` was written so that
  two segments could each swallow a separator, which makes every separator in the
  string a candidate for the middle one and rescans the tail for each: measured
  through `classify()`, 26 ms at n=1,000 and 2.9 s at n=8,000 — quadruple the
  input, multiply the time by nineteen. A segment can no longer contain a
  separator, so every character has exactly one place it can go. The same twelve
  paths and non-paths are recognised.

- **Five type errors that only appear with the dependencies installed.** Among
  them, lief types a section or import name as `str | bytes` and returns `bytes`
  for a name whose bytes are not valid UTF-8 — which would have reached both the
  console report and the JSON output as `b'.text'`, quoted prefix and all.

- **A dotted quad the file itself calls a version is no longer reported as an
  IP address.** Four Kyocera installers listed `1.1.2.0`, `1.1.8.0`, `1.1.3.0`
  and `2.1.7.0` among their addresses. Each appears twice in its binary: once
  alone in the .NET metadata, where strings are length-prefixed, and once
  inside `Katana, Version=1.1.8.0, Culture=neutral`. The second occurrence is
  the file saying what the first one is, and `classify` sees both.

  Corroboration inside one file, not a rule about shape: a quad nothing
  explains is still reported, because nothing established what it is. Three of
  the seven survive for that reason and are named in the tests.

- **A hostname's last label has to be a top-level domain that IANA actually
  delegates.** Without that rule every dotted identifier in a binary was a
  host: `Mono.Cecil` and `IniParser.Model` are .NET namespaces,
  `Newtonsoft.Json.dllPK` is a ZIP member name with the archive's own signature
  stuck to it, and the compressed payload of one 436 MiB installer produced
  2,449 two-label strings of which not one was real. That installer now reports
  747 — 1,702 fewer — and every namespace and archive case is gone.

  The residue is named rather than hidden: `.services`, `.tools`, `.management`
  and `.net` are real delegations, so a namespace ending in one still reads as
  a host, and `Microsoft.NET` is the honest worst case.

- **The signing time is read from both countersignature forms.** Two Canon
  printer drivers reported no timestamp while Windows read
  `CN=DigiCert Timestamp 2021` from the same bytes. Authenticode countersigns
  either with an RFC3161 token or with the older PKCS#9 `counter_signature`,
  a whole SignerInfo whose time is its own `signing_time` and whose certificate
  is named by issuer and serial rather than bundled. Only the first was read,
  and the second came back as "no timestamp" — stated as a fact about the file
  rather than as a form nobody had looked for. A signature whose time cannot be
  read stops being verifiable the day its certificate expires.

### Added

- **The Docker image is published.** Built from the tag rather than from PyPI, so
  there is no propagation to wait for, and the smoke test is given the tag as
  `EXPECTED_VERSION`: built from the checkout, the image's version comes from
  `exeradar/__init__.py` while its Docker tag comes from git, and nothing else
  makes those two agree.

- Benchmarks for the calls a scan spends its time in, watched by CodSpeed.

## [2026.09.3] - 2026-09-24

### Fixed
- **Catalog-signed files with a non-cp1252 signer no longer crash the scan.**
  The catalog path — path B of ARCHITECTURE.md section 3, and the only code here
  that runs on Windows and nowhere else — asked PowerShell for a certificate
  Subject and decoded the answer with the locale encoding. A Subject carries
  whichever alphabet the signing CA uses, and one outside cp1252 could not be
  decoded. Because `capture_output` collects the pipes on reader threads, that
  failure never arrived as an exception: it left `stdout` as `None`, and reading
  it raised `AttributeError`, which the surrounding `except (OSError,
  SubprocessError)` does not catch. Both ends are now pinned to UTF-8, and an
  undecodable answer reports `UNKNOWN` — "I could not tell" — rather than
  raising. Ten tests cover it; Linux CI can reach none of them, because
  `catalog_available()` is false there.
- **`EXERADAR_HOME` is no longer taken literally.** `~/cache` made a directory
  actually named `~`, which is what anyone writing that in a Dockerfile `ENV`
  got. A relative value resolved against the working directory, so the cache
  landed somewhere different depending on where the command ran from and quietly
  stopped being one cache. And `"   "` is truthy, so whitespace became a
  directory name. A tilde is expanded, a blank value means unset, and a relative
  value is read against `$HOME` — the variable is called `*_HOME`, and it has to
  mean the same thing wherever the command is run.
- **`f"{signature.state}"` renders `embedded`, not `SignatureState.EMBEDDED`.**
  `SignatureState` is a `StrEnum` rather than a `(str, Enum)` mixin. Every
  caller already wrote `.value`, so no output changes; the two spellings now
  agree instead of relying on everyone remembering which to use.

### Changed
- ruff, mypy, hypothesis and mutmut are development dependencies, with a
  `Quality` workflow running ruff and mypy on every push and pull request, and a
  weekly, non-blocking mutation run. mypy is permissive rather than strict: the
  permissive pass found 42 real defects across the family, all fixed.
- The suite gains fourteen properties checked against generated input, including
  one that pins `entropy()` returning positive zero — `0.0 == -0.0`, so an
  equality assertion cannot tell the two apart and the `-0.00` in the report
  could have come back. Another pins that `normalize_text` is idempotent: its
  output is hashed, and that hash is what says "the law changed", so a
  normalisation that drifted would report a change nobody made.
- A contract test refuses any code in this repository that lets the locale
  choose a text encoding.
- **Every string the tool writes itself is now in English**, which the
  CHANGELOGs already were. The report's section is `Provisions applied` rather
  than `Norme applicate`, and finding titles, scope notes, evidence lines and
  the release script's messages follow. What the tool *quotes* is unchanged: a
  provision's text is fetched from the official Italian version of each act and
  hashed, so translating it would change every SHA-256 in every cache and report
  "the law changed" for every citation on the next run, for nothing.

## [2026.09.2] - 2026-09-22

Three bugs, all found by pointing ExeRadar at a real third-party binary —
BIOSdump2license.exe, a BIOS-dump tool — rather than at the test fixture.

### Fixed
- **`Register*` functions no longer claim the registry category.**
  `RegisterClassW` registers a window class, which every program with a GUI
  does, so every GUI program was reported as touching the registry — through
  USER32, which exports no registry function at all. The rule is now "starts
  with `Reg` but not with `Register`": kernel32 exports 41 real registry
  functions and advapi32 82, and none of them begins with `Register`. Leaving
  the system DLLs out of the category would have hidden those 41, so a test
  guards that `RegOpenKeyExW` and friends are still recognised through
  KERNEL32.
- **Section entropy no longer prints as `-0.00`.** The textbook
  −Σ p·log₂(p) negates its sum, and for a section of one repeated byte that
  sum is 0.0, so it returned −0.0. It is now written Σ p·log₂(1/p), which
  cannot produce a negative zero.
- **…and the report now actually uses that function.** Sections were measured
  with LIEF's own `section.entropy`, which has the same flaw, so fixing
  ExeRadar's function changed nothing a user saw; only rerunning the tool on
  the binary showed it. The values agree with LIEF's to within 1.2 × 10⁻¹⁴.
- **URLs stored back to back are reported separately.** A font's name table
  keeps its strings with no separator, and three URLs came out as one. A URL
  now ends where another scheme begins; each part is still trimmed of the
  DER debris certificates leave around theirs.

### Notes
- Two existing tests could not have caught the entropy bug: both compared
  values (`== approx(0.0)`, `0.0 <= entropy`), and −0.0 equals 0.0. The new
  test checks the sign.
- A URL followed directly by ordinary text keeps that text
  (`…/licenseNK57`): with no separator in the data there is nothing honest to
  cut on.
- 255 tests pass, 28 more than 2026.09.1.

## [2026.09.1] - 2026-09-21

First release. Static analysis of PE binaries: headers, imports, strings, code
signing, and the legal provisions the findings concern.

### Added
- `analyze FILE`: one binary in full — PE headers, sections with entropy, the
  import table and its categories, classified strings, and the signature.
  `--output` picks its format from the extension, `.json` or `.md`, and refuses
  an extension it does not know rather than guessing. The name is checked
  before the scan starts, so a rejected filename never costs the work.
- `batch DIR`: walks a directory recursively and analyses every PE in it,
  chosen by magic bytes rather than by extension, sorted by path so two runs
  produce comparable reports. Prints a row per file — name, short hash,
  signature state, number of findings — and `--output` writes the whole run as
  a JSON array or one Markdown section per file.
- `verify FILE`: reads the signature and nothing else, with no hashing, no
  imports and no strings, so it stays fast on a large binary. Meant as a gate
  in a script, and its exit code carries the answer: `0` signed and verified,
  `1` unsigned or signed with a signature that does not verify, `2` could not
  be determined — unreadable, not a PE, or no way to check on this platform.
- Signature checking by three paths, which is the design this tool exists
  around. A spike against Windows' own `notepad.exe` found LIEF reporting zero
  embedded signatures for a file Windows reports as validly signed: the
  signature is in a catalog under `CatRoot`, which no PE parser can see. So an
  embedded Authenticode blob is read and verified (path A), a catalog entry is
  confirmed through Windows (path B), and only when both have run and found
  nothing is a file called `unsigned` (path C).
- `SignatureState.UNKNOWN`, distinct from `UNSIGNED`. On Linux and macOS the
  catalog cannot be consulted, so the absence of an embedded signature proves
  nothing and is never reported as unsigned. Calling a catalog-signed Microsoft
  binary unsigned would be the worst false positive this tool could ship.
- RFC3161 countersignature decoding, so an expired signing certificate is not
  mistaken for a bad signature when the file was signed while the certificate
  was valid.
- String extraction in ASCII and UTF-16LE, classified into URLs, IP addresses,
  hostnames and paths, with the certificate table excluded: everything in there
  belongs to whoever signed the file, not to the program. On the repository's
  own fixture that took the URLs found from 11 to 1, removing ten Microsoft CRL
  and OCSP endpoints.
- Import categorisation into network, filesystem, registry, process and crypto,
  decided from the imported functions and not from the library alone —
  `ADVAPI32.dll` covers three of the five, and `KERNEL32.dll` claims none by
  itself.
- Section entropy, which marks a packed or encrypted section above roughly 7.0.
- `law_checker`: findings mapped to the provisions they concern, each cited
  with the SHA-256 of the exact wording applied and the date of that wording.
  The acts are downloaded on every run and cached in `~/.exeradar/law_cache.json`
  (`EXERADAR_HOME` moves the folder).
  - Unsigned, invalid signature, expired certificate → **Cyber Resilience Act**,
    regulation (EU) 2024/2847, Annex I, Part I(2)(f), which requires products
    to protect the integrity of programs against unauthorised modification, and
    art. 13(1), which puts that duty on the manufacturer. Also NIS2 art.
    21(2)(d) and GDPR art. 32(1).
  - A hardcoded IPv4 address → CRA Annex I, Part I(2)(j), attack surfaces and
    external interfaces, cited alone and with a note that it is a general
    requirement rather than a rule about addresses.
  - Every CRA citation carries two notes: the regulation applies from
    11 December 2027 (art. 71(2)), so it is in force and not yet applicable;
    and it binds a manufacturer placing a product on the market (art. 2(1)),
    which a PE header cannot establish about a single file.
  - Nothing is cited that the acts do not contain: a test reads them and fails
    on any reference they lack.
- `publish.yml`: tagged releases are built with hatchling and published to PyPI
  through trusted publishing, with no API token in the repository.

### Not implemented
- ELF and Mach-O are recognised by their magic number and declined by name, so
  a Linux binary is answered with "ELF is not supported yet" and not mistaken
  for an unknown format.
- `known_vulnerabilities` is mapped to its provisions — CRA Annex I, Part
  I(2)(a) and Part II(1) and (2), NIS2 art. 21(2)(e) — and produced by nothing:
  ExeRadar does not read dependencies yet.
- No Docker image. `docker-build-check.yml` builds one from the repository to
  keep the Dockerfile honest, and nothing is published.

### Deliberately not reported
- No finding for a URL served over `http://`. The obvious candidate was CRA
  Annex I, Part I(2)(e), confidentiality in transit. The only URL in this
  repository's own fixture is `http://schemas.microsoft.com/SMI/2016/WindowsSettings`,
  an XML namespace out of the PE manifest and not an endpoint the program
  contacts: a finding that fires on every Windows binary with a manifest is not
  a finding.
- Loopback and `0.0.0.0` are not reported as hardcoded addresses: they are how
  a program binds, not somewhere it calls.

### Notes
- EU acts are fetched from the Publications Office's Cellar service,
  `publications.europa.eu/resource/celex/`, with the eur-lex.europa.eu page as
  a fallback. That page now answers automated requests with HTTP 202 and an AWS
  WAF challenge. The two renderings hash identically on the provisions cited.
- `asn1crypto` decodes the RFC3161 token, in place of `signify`. signify was
  the obvious choice and depends on `oscrypto`, unmaintained since March 2022
  and broken against OpenSSL 3.x, which failed on the Linux runners with
  `LibraryNotFoundError`.
- Requires Python 3.11 or later; tested on 3.11, 3.12, 3.13 and 3.14.

[Unreleased]: https://github.com/maksimtech/exeradar/compare/v2026.47.1...HEAD
[2026.47.1]: https://github.com/maksimtech/exeradar/compare/v2026.47...v2026.47.1
[2026.47]: https://github.com/maksimtech/exeradar/compare/v2026.46...v2026.47
[2026.46]: https://github.com/maksimtech/exeradar/compare/v2026.45...v2026.46
[2026.45]: https://github.com/maksimtech/exeradar/compare/v2026.44...v2026.45
[2026.44]: https://github.com/maksimtech/exeradar/compare/v2026.43...v2026.44
[2026.43]: https://github.com/maksimtech/exeradar/compare/v2026.42...v2026.43
[2026.42]: https://github.com/maksimtech/exeradar/releases/tag/v2026.42
[2026.41]: https://github.com/maksimtech/exeradar/releases/tag/v2026.41
[2026.40.1]: https://github.com/maksimtech/exeradar/releases/tag/v2026.40.1
[2026.40]: https://github.com/maksimtech/exeradar/releases/tag/v2026.40
[2026.09.3]: https://github.com/maksimtech/exeradar/releases/tag/v2026.09.3
[2026.09.2]: https://github.com/maksimtech/exeradar/releases/tag/v2026.09.2
[2026.09.1]: https://github.com/maksimtech/exeradar/releases/tag/v2026.09.1
