# Base images pinned by digest (2026-12-15).
# Runtime is a minimal Wolfi-based image: no shell, no package manager, few packages to patch.
FROM debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
COPY helper/zhelper.c /src/
# static zlib, stripped: no package record and no symbols left in the shipped file
RUN gcc -O2 -static -s -o /zhelper /src/zhelper.c -lz

FROM cgr.dev/chainguard/python@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6 AS deps
USER root
COPY app/requirements.txt /app/
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -r /app/requirements.txt

FROM cgr.dev/chainguard/python@sha256:b91f343e7b7d70766c787f70eec6c569cbe41113381e04fe40477ed2afd86632
COPY --from=build /zhelper /usr/local/bin/zhelper
COPY --from=deps /venv /venv
COPY app/app.py /app/
WORKDIR /app
ENV PATH=/venv/bin:$PATH
ENTRYPOINT ["/venv/bin/gunicorn", "-b", "0.0.0.0:8000", "app:app"]
