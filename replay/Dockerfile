# visi-replay: rerun VISI's detection tests, or run the rules over your own Sysmon (Linux or Windows) logs.
#
#   docker run --rm ghcr.io/visiutrgv/visi-replay test
#   docker run --rm -v "$PWD:/logs:ro" ghcr.io/visiutrgv/visi-replay scan /logs/sysmon.log
#
# Build from the repository root:  docker build -f replay/Dockerfile --build-arg VISI_COMMIT=$(git rev-parse HEAD) -t visi-replay .
# Every main commit is pushed as :latest, :sha-<7 chars> and :sha-<full commit>; pin a result with
# ghcr.io/visiutrgv/visi-replay@sha256:<digest> (the digest is in each run's summary and in the site's evidence).
# ZIRCOLITE_SHA must match the one in .github/workflows/detections.yml.

ARG PYTHON_IMAGE=python:3.12-slim

FROM ${PYTHON_IMAGE} AS zircolite
ARG ZIRCOLITE_SHA=b5e15df09eb0e1eb9d812b36a11a8ecef97817e3
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN git clone -q https://github.com/wagga40/Zircolite.git /opt/zircolite \
 && git -C /opt/zircolite checkout -q "$ZIRCOLITE_SHA" \
 && test "$(git -C /opt/zircolite rev-parse HEAD)" = "$ZIRCOLITE_SHA" \
 && rm -rf /opt/zircolite/.git
RUN python -m venv /opt/zv \
 && /opt/zv/bin/pip install --no-cache-dir -q /opt/zircolite pyyaml

FROM ${PYTHON_IMAGE}
ARG ZIRCOLITE_SHA=b5e15df09eb0e1eb9d812b36a11a8ecef97817e3
# The visi-detections commit the rules and data come from (CI passes github.sha); it goes into every
# evidence file the image writes, as source.detections_commit.
ARG VISI_COMMIT=unknown
LABEL org.opencontainers.image.source="https://github.com/visiutrgv/visi-detections" \
      org.opencontainers.image.revision="${VISI_COMMIT}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="visi-replay" \
      org.opencontainers.image.description="Rerun VISI's detection tests, or run the rules over your own Sysmon (Linux or Windows) logs."

RUN useradd --create-home --uid 10001 visi
COPY --from=zircolite /opt/zv /opt/zv
COPY --from=zircolite --chown=visi:visi /opt/zircolite /opt/zircolite

WORKDIR /app
COPY LICENSE ./
COPY sigma/ sigma/
COPY datasets/ datasets/
COPY baseline/manifest.yml baseline/README.md baseline/
COPY tools/ tools/
RUN mkdir -p /home/visi/.cache/visi-baseline \
 && chown -R visi:visi /home/visi/.cache \
 && printf '#!/bin/sh\nexec /opt/zv/bin/python /app/tools/visi_replay.py "$@"\n' > /usr/local/bin/visi-replay \
 && chmod 755 /usr/local/bin/visi-replay

ENV PATH="/opt/zv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VISI_ZIRCOLITE=/opt/zircolite/zircolite.py \
    VISI_BASELINE_CACHE=/home/visi/.cache/visi-baseline \
    ZIRCOLITE_SHA=${ZIRCOLITE_SHA} \
    VISI_COMMIT=${VISI_COMMIT}

USER visi
# Zircolite runs in a temporary folder; the baseline downloads go to VISI_BASELINE_CACHE (mount a volume
# there to keep them between runs).
ENTRYPOINT ["visi-replay"]
CMD ["test"]
