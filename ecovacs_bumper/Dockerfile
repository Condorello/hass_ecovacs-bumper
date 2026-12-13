# Ecovacs Bumper add-on, based on the actively maintained DeebotUniverse fork:
# https://github.com/DeebotUniverse/bumper
#
# The Home Assistant Supervisor no longer passes BUILD_FROM, so the base image is set here.
# Upstream requires Python >= 3.13 and builds on python:<version>-alpine.
ARG PY_VERSION=3.14-alpine3.22

# ------------------------------------------------------------------------------
FROM python:${PY_VERSION} AS builder

RUN apk add --no-cache git gcc musl-dev linux-headers \
 && pip install --no-cache-dir uv

# Pinned upstream commit (main, after v0.4.1). To update Bumper, change this value.
ARG BUMPER_REF=9d24c3f71f303ac679c87f7addbafd3bb33e022b

WORKDIR /bumper
RUN git init -q . \
 && git remote add origin https://github.com/DeebotUniverse/bumper.git \
 && git fetch -q --depth 1 origin "${BUMPER_REF}" \
 && git checkout -q FETCH_HEAD \
 && uv sync --no-dev --no-editable --no-cache

# ------------------------------------------------------------------------------
FROM python:${PY_VERSION}

# bash + jq: read the add-on options in run.sh. openssl: certificate expiry check in run.sh.
RUN apk add --no-cache bash jq openssl

COPY --from=builder /bumper/.venv /bumper/.venv
COPY rootfs/ /
RUN chmod a+x /run.sh

WORKDIR /bumper
CMD ["/run.sh"]
