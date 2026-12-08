"""What publishing the image is allowed to do, and in what order.

docker.yml pushes maksimtech/exeradar:latest to Docker Hub. Everything about
that is one-way — a bad :latest is what everyone pulling the image gets — so the
parts that are easy to get quietly wrong are pinned here rather than discovered
by whoever pulls it.

These are static checks on the workflow text: they need no Docker daemon, which
is the point, because the machine this was written on does not have one.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
PUBLISH = WORKFLOWS / "docker.yml"
BUILD_CHECK = WORKFLOWS / "docker-build-check.yml"
DOCKERFILE = ROOT / "Dockerfile"
SMOKE = ROOT / "tests" / "docker" / "smoke.py"

IMAGE = "maksimtech/exeradar"


def published() -> str:
    return PUBLISH.read_text(encoding="utf-8")


def test_the_image_is_published_under_both_tags():
    """`:latest` alone leaves no way to pull a known version; a version alone
    leaves `docker pull maksimtech/exeradar` broken."""
    workflow = published()

    assert f"{IMAGE}:latest" in workflow
    assert f"{IMAGE}:${{{{ steps.version.outputs.VERSION }}}}" in workflow


def test_every_published_image_is_built_without_cache():
    """The Dockerfile runs `apt-get upgrade`, and a cached copy of that layer keeps
    Debian's patches out of the image. The push read the layer cache of earlier
    builds (`cache-from: type=gha`). mailradar's workflow did the same, and its
    release image of 2026-12-07 shipped openssl 3.5.9-1~deb13u1 three days after
    DSA-6682-1 had published 3.5.10-1~deb13u1 (maksimtech/mailradar#218).
    """
    doc = yaml.safe_load(published())
    steps = [step for job in doc["jobs"].values() for step in job.get("steps", [])]
    pushes = [
        step for step in steps
        if str(step.get("uses", "")).startswith("docker/build-push-action@")
        and step.get("with", {}).get("push") is True
    ]
    assert pushes, "no step pushes an image"
    for step in pushes:
        with_ = step["with"]
        assert with_.get("no-cache") is True, step.get("name")
        assert "cache-from" not in with_, step.get("name")
        assert with_.get("pull") is True, step.get("name")


def test_the_smoke_test_runs_before_anything_is_pushed():
    """Otherwise the verification is an epitaph. The image is built twice on
    purpose — once loaded locally to be run, once pushed — and the run has to
    come first."""
    workflow = published()

    smoke_at = workflow.index("tests/docker/smoke.py")
    push_at = workflow.index("push: true")

    assert smoke_at < push_at, "the image is pushed before the smoke test runs"


def test_the_base_image_is_pulled_with_credentials():
    """Every build pulls python:*-slim from Docker Hub, and an anonymous pull
    from a GitHub runner shares one rate limit with every other anonymous pull
    from that address: on 2026-10-09 a day of builds across the five Radar ended
    in `429 Too Many Requests` on the base image. The login has to come before
    the first build, not only before the push, or the smoke-test build is the
    one that fails and the release stops there."""
    workflow = published()

    login_at = workflow.index("docker/login-action")
    first_build_at = workflow.index("docker/build-push-action")

    assert login_at < first_build_at, "the first build pulls the base image anonymously"


def test_the_published_image_is_built_from_the_tag_not_from_pypi():
    """apkradar, cookieradar and mailradar install themselves from PyPI inside the
    image, so their docker.yml has to poll until the release propagates —
    patchradar's 2026.9.4 failed on a fixed `sleep 60` that raced with its own
    publish, and polling only narrowed it. patchradar stopped asking the index on
    2026-10-04 and now builds from the tag, as this one always has; the other three
    have not moved yet.

    This Dockerfile installs the checkout, so there is no propagation to wait for and
    no version to agree on with PyPI. If that ever changes, this test fails and the
    wait has to come back with it.

    Where the checkout stands is a separate question, and the answer used to be "the
    default branch" — see the rebuild case further down.
    """
    assert re.search(r"pip install [^&;\n]*\s/app/src(\s|$)", DOCKERFILE.read_text(encoding="utf-8"))
    assert "wait_for_pypi" not in published()
    # Nothing to parameterise: the three that still install from the index pass a
    # source and a version in, and a build-arg here would mean the image had learned
    # to install itself from somewhere the tag does not control. patchradar keeps one
    # — it has both branches and names the local one — which is a different shape, not
    # a reason to grow one here.
    assert "build-args" not in published()


def test_the_tag_and_the_code_have_to_agree():
    """Built from the checkout, the image's version comes from
    exeradar/__init__.py while its Docker tag comes from the git tag. Nothing
    makes those two match, so v2026.9.9 could ship 2026.9.8's code under it and
    only a pull would tell. The smoke test is given the tag and compares."""
    workflow = published()

    assert "EXPECTED_VERSION" in workflow
    assert "EXPECTED_VERSION" in SMOKE.read_text(encoding="utf-8")


def test_the_build_check_still_pushes_nothing():
    """It is the only way to try a Dockerfile change without publishing one,
    and it stops being that the moment it grows a push."""
    workflow = BUILD_CHECK.read_text(encoding="utf-8")

    assert "push: false" in workflow
    assert "docker/login-action" not in workflow, (
        "a build check has no business holding Docker Hub credentials"
    )


def test_a_rebuild_stands_on_the_tag_it_was_asked_for():
    """Dispatched with an old tag, this workflow has to check that tag out.

    It did not, and the consequence was milder than it looks, which is why it
    survived: the image is built from the checkout, so a rebuild of v2026.40 run
    from the default branch builds whatever main holds — and then the smoke test
    compares the installed version against the tag and refuses, before the login
    and before any push. So nothing was ever mis-published.

    What it means is that rebuilding an older release could not work at all. The
    input exists, the workflow accepts it, and the job fails on a version mismatch
    that reads like a packaging problem rather than like a checkout standing in the
    wrong place. patchradar had the same shape with no comparison behind it, where
    the same omission would have tagged main's code with an old release's number.
    """
    workflow = published()
    checkout = workflow.index("actions/checkout")
    # To the end of this step, not a fixed window: the step after it extracts the
    # version and names `inputs.version` for its own reasons, so a window wide enough
    # to reach it reports a checkout that looks at the input when it does not. Which
    # is what a 400-character window did here, and what mutating the ref to
    # `${{ github.ref }}` showed.
    end = workflow.find("\n      - name:", checkout)
    step = workflow[checkout:end if end != -1 else len(workflow)]

    assert "ref:" in step, "the checkout does not say which ref to stand on"
    assert "inputs.version" in step, (
        "a dispatched rebuild has to stand on the version it was given"
    )


def test_the_build_check_runs_on_its_own():
    """Otherwise the only thing that builds this image is the workflow that
    publishes it, and the first attempt at a build is the one that releases.

    This image is built from the checkout with no arguments to resolve, so there is
    nothing stopping it from being built on every change — unlike apkradar and
    mailradar, whose build check needs a published version handed to it because
    their Dockerfiles install from the index.
    """
    workflow = BUILD_CHECK.read_text(encoding="utf-8")
    triggers = workflow[workflow.index("\non:"):workflow.index("permissions:")]

    assert "pull_request" in triggers, "a change that breaks the image should say so in its PR"
    assert "push" in triggers, "and on main, because that is what the next release builds"


# --- The image installs uv.lock ----------------------------------------------
# uv is in the build for one command, `uv export`, and comes from its own image,
# pinned to a release and its digest; Renovate moves both, after the 14 days.
UV_MOUNT = re.compile(
    r"--mount=from=ghcr\.io/astral-sh/uv:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64},source=/uv,target=(\S+)"
)


def _dockerfile_runs() -> list[str]:
    """Every RUN of the Dockerfile as one string, continuation lines joined."""
    joined: list[str] = []
    current: list[str] | None = None
    for raw in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if current is None:
            if not line.startswith("RUN "):
                continue
            current = [line[len("RUN "):].rstrip("\\").strip()]
        else:
            current.append(line.rstrip("\\").strip())
        if not line.endswith("\\"):
            joined.append(" ".join(current))
            current = None
    return joined


def _install_run() -> str:
    """The RUN that installs exeradar and what it depends on."""
    (run,) = [run for run in _dockerfile_runs() if "pip install" in run and "/app/" in run]
    return run


def test_the_dependencies_are_the_lock_s_with_their_hashes():
    """The image took whatever the ranges in pyproject.toml allowed on the day it was
    built, not what uv.lock holds under the 14-day rule.
    The image published for 2026.47, measured on 2026-12-08, had 10 of its 23
    dependencies at another version than uv.lock, among them cryptography 51.0.1, a
    major release the lock has not taken, for 50.0.2.
    Now the dependencies are uv.lock's, exported at build time with their hashes, and
    pip refuses anything else; exeradar itself goes in without its dependencies, and
    `pip check` says the two agree. The same change as maksimtech/apkradar#178."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    copies = [line for line in text.splitlines() if line.startswith("COPY ") and "/app/" in line]
    assert any("uv.lock" in line.split() for line in copies), copies

    run = _install_run()
    export = re.search(r"uv export ([^&]*)", run)
    assert export, "nothing exports uv.lock"
    for flag in ("--frozen", "--no-dev", "--no-emit-project"):
        assert flag in export.group(1), flag
    requirements = re.search(r"-o (\S+)", export.group(1))
    assert requirements, "the export goes to no file"

    installs = re.findall(r"pip install ([^;&|]*)", run)
    from_lock = [i for i in installs if f"-r {requirements.group(1)}" in i]
    assert len(from_lock) == 1, installs
    assert "--require-hashes" in from_lock[0] and "--only-binary :all:" in from_lock[0]
    assert run.index(from_lock[0]) > export.start(), "installed before it is exported"
    for install in installs:
        if install is not from_lock[0]:
            assert "--no-deps" in install, f"pip resolves exeradar's dependencies again: {install}"
    assert re.search(r"\bpip check\b", run), "nothing checks that the lock satisfies exeradar"


def test_uv_comes_pinned_and_does_not_stay():
    """A bind mount from uv's image, pinned to a release and its digest: the binary
    runs during that one RUN and is not in any layer. A `COPY --from` or a
    `pip install uv` would leave it in the image for the scanners and for nobody."""
    run = _install_run()
    assert UV_MOUNT.search(run), "uv is not mounted from a pinned image"
    assert run.startswith("--mount="), "the mount belongs to the RUN that exports"
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert not re.search(r"COPY\s+--from=\S*uv", text)
    assert not re.search(r"pip install[^\n]*\buv\b", text)
