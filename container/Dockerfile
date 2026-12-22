# aw-app-filesystem: control API + rclone FUSE mounter.
# Published by .github/workflows/build.yml as ghcr.io/tekflox/aw-app-filesystem.
# Runs as root on purpose: --allow-other and the FUSE mount itself need it. The
# host grants /dev/fuse + SYS_ADMIN only to this signed app (host power `fuse`).
FROM python:3.12-slim

ARG TARGETARCH
ARG PIN_RCLONE_TAG=v1.76.1
ARG PIN_SHA_AMD64=76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31
ARG PIN_SHA_ARM64=3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698

RUN apt-get update && apt-get install -y --no-install-recommends \
        fuse3 openssh-client ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/* \
    && echo "user_allow_other" >> /etc/fuse.conf

# The ARG names deliberately avoid the RCLONE_ prefix: rclone reads every RCLONE_* env var
# as a flag, so RCLONE_VERSION=v1.x made `rclone version` fail at build time.
# rclone is pinned AND checksum-verified: it is the one engine behind all four
# protocols, so an upgrade needs a per-protocol regression pass (see docs).
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) sha="$PIN_SHA_AMD64" ;; \
      arm64) sha="$PIN_SHA_ARM64" ;; \
      *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/rclone.zip "https://downloads.rclone.org/${PIN_RCLONE_TAG}/rclone-${PIN_RCLONE_TAG}-linux-${TARGETARCH:-amd64}.zip"; \
    echo "${sha}  /tmp/rclone.zip" | sha256sum -c -; \
    unzip -j /tmp/rclone.zip '*/rclone' -d /usr/local/bin; \
    chmod 0755 /usr/local/bin/rclone; rm /tmp/rclone.zip; rclone version

COPY container/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY filesystem_app /app/filesystem_app

WORKDIR /app
ENV PYTHONUNBUFFERED=1 FS_DATA_DIR=/data FS_MOUNT_ROOT=/mnt/remote-mounts
EXPOSE 8090
CMD ["python", "-m", "filesystem_app"]
