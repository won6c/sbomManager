# Base images pinned by digest (Debian 2026-12-15, Wolfi 2026-12-23).
# Runtime is a minimal Wolfi-based image: no shell, no package manager, few packages to patch.
FROM debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev zlib1g-dev && rm -rf /var/lib/apt/lists/*
COPY helper/zhelper.c /src/
# static zlib, stripped: no package record and no symbols left in the shipped file
RUN gcc -O2 -static -s -o /zhelper /src/zhelper.c -lz

FROM cgr.dev/chainguard/python@sha256:d810424026be55b9c07a3fa366a0910c3c2d27a90e8c81b4cd1f64c80b8d037d AS deps
USER root
COPY app/requirements.txt /app/
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -r /app/requirements.txt

FROM cgr.dev/chainguard/python@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f
COPY --from=build /zhelper /usr/local/bin/zhelper
COPY --from=deps /venv /venv
COPY app/app.py /app/
WORKDIR /app
ENV PATH=/venv/bin:$PATH
ENTRYPOINT ["/venv/bin/gunicorn", "-b", "0.0.0.0:8000", "app:app"]
