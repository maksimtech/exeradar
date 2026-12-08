FROM python:3.14-slim-trixie

LABEL maintainer="maksimtech <github@maksimtech.com>"
LABEL org.opencontainers.image.title="ExeRadar"
LABEL org.opencontainers.image.description="Static analysis of Windows, macOS and Linux executables"
LABEL org.opencontainers.image.source="https://github.com/maksimtech/exeradar"
LABEL org.opencontainers.image.licenses="MIT"

RUN apt-get update && apt-get upgrade -y && apt-get clean && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1     PYTHONUNBUFFERED=1

WORKDIR /app

# Built from the checkout, not from PyPI: nothing is published yet, and a
# build-only check has to work before the first release.
#
# Install exeradar, then take the build tooling back out. A runtime image needs
# neither pip, setuptools nor wheel: the entrypoint is `exeradar`, and none of
# lief, asn1crypto, typer, rich or httpx imports pkg_resources. While the tooling
# is installed, the copies it *vendors* are what a scanner reports, and a pin
# cannot reach those — on 2026-09-29 Docker Scout reported CVE-2025-47273
# (setuptools), CVE-2026-57585 and GHSA-6v7p-g79w-8964 (msgpack) against
# `pip/_vendor/bom.cdx.json`, a path no dependency of this project can influence.
# Installing a patched msgpack alongside would add a second copy and leave the
# vulnerable one exactly where the scanner reads it; removing the tooling removes
# it. Learned in patchradar, where the same three findings closed this way.
#
# `pip uninstall` is the last pip call in this file, because it removes pip. A
# package that is not installed is a warning and not an error, so the build does
# not depend on which of the three the base image happens to ship.
#
# The dependencies are uv.lock's: `uv export` writes them with their hashes, pip
# installs that list with `--require-hashes`, and exeradar goes in after them with
# `--no-deps`. The ranges in pyproject.toml used to be resolved here on the day of
# the build, and the image of 2026.47 carried 10 of its 24 dependencies at another
# version than the lock's, which holds them under the 14-day rule: cryptography 51
# among them, a major release the lock has not taken. `pip check` stops the build
# if the lock does not satisfy exeradar. `--only-binary :all:` on the lock's list,
# so no dependency is compiled while building, under QEMU for arm64.
#
# uv comes from its own image, pinned to a release and its digest, as a bind
# mount: it runs for the export and is in no layer of this image.
COPY pyproject.toml uv.lock README.md LICENSE /app/src/
COPY exeradar/ /app/src/exeradar/
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d,source=/uv,target=/usr/local/bin/uv \
    uv export --frozen --no-dev --no-emit-project --no-header --format requirements.txt --project /app/src -o /app/src/requirements.txt && \
    pip install --no-cache-dir --root-user-action=ignore --only-binary :all: --require-hashes -r /app/src/requirements.txt && \
    pip install --no-cache-dir --root-user-action=ignore --no-deps /app/src && \
    pip check && \
    rm -rf /app/src && \
    pip uninstall --yes --root-user-action=ignore pip setuptools wheel

RUN useradd -m -u 1000 exeradar
USER exeradar
WORKDIR /home/exeradar

ENTRYPOINT ["exeradar"]
CMD ["--help"]
