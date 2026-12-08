# reddog container image, built by .github/workflows/release.yml from the
# release's static musl binaries (no compilation here).
#   docker run --rm -u "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/dek1billiontoken/reddog scan -m code -p /src
# Built-in scanners only: third-party engines (Semgrep, Trivy, ...) are not in
# the image, so pass --no-external or mount a Docker socket deliberately.
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
ARG TARGETARCH
# git-history runs git with GIT_CONFIG_NOSYSTEM=1, so the ownership exception
# for mounted checkouts lives in $HOME/.gitconfig, readable by any UID (the
# container usually runs as the host user via `-u`).
ENV HOME=/home/reddog
RUN apk add --no-cache git ca-certificates openssh-client \
 && adduser -D -u 10001 reddog \
 && git config --file /home/reddog/.gitconfig --add safe.directory '*' \
 && chmod 0755 /home/reddog && chmod 0644 /home/reddog/.gitconfig
COPY dist/reddog-${TARGETARCH} /usr/local/bin/reddog
USER reddog
WORKDIR /src
ENTRYPOINT ["reddog"]
