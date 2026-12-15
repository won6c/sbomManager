# Demo target for the pipeline

A small service whose shipped image differs from what its source declares, on purpose:

- `app/` — a Flask service; `requirements.txt` is what the source SBOM sees.
- `helper/` — a C program that compresses its input, **statically linked against zlib** from Debian's
  `zlib1g-dev`. Nothing in the source tree declares zlib, and the runtime image has no package record for it.

The drift it produces is built in, so this demo shows the pipeline working; it is not a measurement.
Measured numbers come only from `evaluations/` (external Debian archives, paired builds with labels written before the build).
