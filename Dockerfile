# sbom-audit container: the CLI plus git, syft, osv-scanner and gitleaks at the pinned versions.
#
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work ghcr.io/wuesteon/sbom-audit:1.5.1 run --no-fetch
#
# Mount layout: /work is the folder that holds your repositories (portfolio mode) or one repository
# (single-repo mode); the evidence is written to /work/security/ as on the host. Mount nothing else.
# Tokens (GH_TOKEN, SBOM_AUDIT_SECRETS_KEY) are passed with `-e NAME` at run time, never baked in.
#
# Tool pins: the same versions as plugin/templates/github-actions/sbom-audit.yml (CONTRIBUTING.md, tool pins:
# bump >= 14 days after a release). Each download is checked against its release's checksum file.
# Base image: python 3.12.16-slim-bookworm, pinned by digest (multi-arch index: linux/amd64 and linux/arm64).
ARG PYTHON_IMAGE=python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# ---------------------------------------------------------------------------- tools (checksum-verified)
FROM ${PYTHON_IMAGE} AS tools
ARG TARGETARCH
ARG SYFT_VERSION="1.56.0"
ARG OSV_SCANNER_VERSION="2.7.0"
ARG GITLEAKS_VERSION="8.30.1"
SHELL ["/bin/sh", "-eu", "-c"]
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN case "${TARGETARCH:-amd64}" in \
      amd64) arch=amd64; gl_arch=x64 ;; \
      arm64) arch=arm64; gl_arch=arm64 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && base="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}" \
 && curl -sSfLO "$base/syft_${SYFT_VERSION}_linux_${arch}.tar.gz" \
 && curl -sSfLO "$base/syft_${SYFT_VERSION}_checksums.txt" \
 && sha256sum -c --ignore-missing "syft_${SYFT_VERSION}_checksums.txt" \
 && tar -xz -C /usr/local/bin -f "syft_${SYFT_VERSION}_linux_${arch}.tar.gz" syft \
 && base="https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}" \
 && curl -sSfLO "$base/osv-scanner_linux_${arch}" \
 && curl -sSfLO "$base/osv-scanner_SHA256SUMS" \
 && sha256sum -c --ignore-missing osv-scanner_SHA256SUMS \
 && install -m 0755 "osv-scanner_linux_${arch}" /usr/local/bin/osv-scanner \
 && base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}" \
 && curl -sSfLO "$base/gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz" \
 && curl -sSfLO "$base/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
 && sha256sum -c --ignore-missing "gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
 && tar -xz -C /usr/local/bin -f "gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz" gitleaks \
 && chmod 0755 /usr/local/bin/syft /usr/local/bin/gitleaks

# ---------------------------------------------------------------------------- wheel (build time only)
FROM ${PYTHON_IMAGE} AS wheel
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY plugin ./plugin
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /dist .

# ---------------------------------------------------------------------------- runtime
FROM ${PYTHON_IMAGE}
ARG SBOM_AUDIT_VERSION="dev"
LABEL org.opencontainers.image.title="sbom-audit" \
      org.opencontainers.image.description="Portfolio SBOMs, vulnerability audit, secrets scan, OpenVEX decisions and EU CRA evidence" \
      org.opencontainers.image.source="https://github.com/Wuesteon/sbom-audit" \
      org.opencontainers.image.url="https://github.com/Wuesteon/sbom-audit" \
      org.opencontainers.image.documentation="https://github.com/Wuesteon/sbom-audit/blob/main/docs/without-claude-code.md" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${SBOM_AUDIT_VERSION}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 # the mounted folder belongs to the host user, not to the container user: let git read it
 && git config --system --add safe.directory '*' \
 && useradd --create-home --home-dir /home/sbom-audit --uid 10001 --shell /usr/sbin/nologin sbom-audit \
 # `--user "$(id -u):$(id -g)"` runs as a uid without a passwd entry: give it a writable HOME
 && chmod 1777 /home/sbom-audit
COPY --from=tools /usr/local/bin/syft /usr/local/bin/osv-scanner /usr/local/bin/gitleaks /usr/local/bin/
COPY --from=wheel /dist/ /tmp/dist/
RUN pip install --no-cache-dir --no-deps /tmp/dist/*.whl && rm -rf /tmp/dist
ENV HOME=/home/sbom-audit \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001
WORKDIR /work
ENTRYPOINT ["sbom-audit"]
CMD ["--help"]
