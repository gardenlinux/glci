FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4 AS builder
ARG TARGETARCH

WORKDIR /glci
COPY go.mod go.mod
COPY go.sum go.sum
COPY cmd/ cmd/
COPY internal/ internal/
ARG version=dev
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -a -trimpath -buildvcs=false -o glci \
    -ldflags "-s -w -X main.version=${version}" github.com/gardenlinux/glci/cmd

FROM docker.io/library/debian:forky-20261123-slim
WORKDIR /
RUN export DEBIAN_FRONTEND=noninteractive && \
    apt-get update && \
    apt-get --no-install-suggests --no-install-recommends -o Dpkg::Options::="--force-confnew" --allow-downgrades --allow-remove-essential \
    --allow-change-held-packages -fuy install \
    \
    ca-certificates \
    curl \
    jq \
    \
    && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

ARG TARGETARCH
ARG COSIGN_VERSION=v2.4.1
ARG COSIGN_SHA256_AMD64=8b24b946dd5809c6bd93de08033bcf6bc0ed7d336b7785787c080f574b89249b
ARG COSIGN_SHA256_ARM64=3b2e2e3854d0356c45fe6607047526ccd04742d20bd44afb5be91fa2a6e7cb4a
RUN case "${TARGETARCH}" in \
      amd64) cosign_sha256="${COSIGN_SHA256_AMD64}" ;; \
      arm64) cosign_sha256="${COSIGN_SHA256_ARM64}" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac && \
    curl -fsSL -o /usr/local/bin/cosign \
      "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-${TARGETARCH}" && \
    echo "${cosign_sha256}  /usr/local/bin/cosign" | sha256sum -c - && \
    chmod 0755 /usr/local/bin/cosign

ENTRYPOINT ["/glci"]
COPY --from=builder /glci/glci .

USER 65532:65532
