# syntax=docker/dockerfile:1

ARG PYTHON_IMAGE=python:3.13-slim-trixie

# --------------------------------------------------------------------------
# Trivy aus dem offiziellen GitHub-Release, Version und Prüfsumme fest gepinnt.
# Hintergrund: Im März 2026 wurden manipulierte Trivy-Releases verteilt
# (CVE-2026-33634). Ein Update daher bewusst durchführen: Version + SHA256 aus
# https://github.com/aquasecurity/trivy/releases (…_checksums.txt) übernehmen.
# --------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS trivy
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
ARG TARGETARCH
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
      amd64) asset=Linux-64bit; sum="$TRIVY_SHA256_AMD64" ;; \
      arm64) asset=Linux-ARM64; sum="$TRIVY_SHA256_ARM64" ;; \
      *) echo "Nicht unterstützte Architektur: $arch (nur amd64/arm64)" >&2; exit 1 ;; \
    esac; \
    python3 -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${asset}.tar.gz" \
      /tmp/trivy.tgz; \
    echo "${sum}  /tmp/trivy.tgz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy; \
    /usr/local/bin/trivy --version

# --------------------------------------------------------------------------
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore \
    DATA_DIR=/data \
    HOME=/tmp

# clamd + freshclam aus Debian (ClamAV-LTS-Linie mit Debian-Sicherheitsupdates).
# "upgrade" holt Sicherheitsupdates, die nach dem Bau des Python-Basis-Images erschienen sind.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y; \
    apt-get install -y --no-install-recommends clamav-daemon clamav-freshclam ca-certificates tzdata; \
    rm -rf /var/lib/apt/lists/* /var/lib/clamav/*; \
    clamd --version

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

COPY requirements.txt /app/requirements.txt
# pip wird zur Laufzeit nicht gebraucht; seine mitgelieferten Bibliotheken (urllib3, msgpack, ...)
# würden sonst eigene CVE-Funde erzeugen
RUN pip install -r /app/requirements.txt && pip uninstall -y pip

RUN useradd --uid 10001 --user-group --home-dir /data --no-create-home \
      --shell /usr/sbin/nologin dockangel \
    && mkdir -p /data \
    && chown dockangel:dockangel /data

COPY dockangel /app/dockangel
WORKDIR /app
USER dockangel
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=60s --timeout=10s --start-period=60s --retries=3 \
  CMD ["python", "-m", "dockangel", "health"]

ENTRYPOINT ["python", "-m", "dockangel"]
CMD ["run"]
