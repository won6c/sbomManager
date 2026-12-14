# Reproducible measurement corpus: statically linked ELF x86_64 binaries that
# embed known zlib versions, built with known toolchains. Nothing from the host
# machine goes into the corpus.
FROM alpine:3.20
RUN apk add --no-cache gcc clang musl-dev make binutils curl python3 \
        busybox-static libdeflate-dev libdeflate-static xz-dev xz-static bzip2-dev bzip2-static
WORKDIR /src
# Tarballs come from fetch.sh (zlib.net/fossils) and are re-verified here.
COPY SHA256SUMS ./
COPY dl/ ./
RUN sha256sum -c SHA256SUMS && for f in zlib-*.tar.gz; do tar xzf $f; done
COPY apps ./apps
COPY build.sh scrub.py ./
CMD ["sh", "/src/build.sh", "/out"]
