# Reproducible measurement corpus: statically linked ELF x86_64 binaries that
# embed known library versions, built with known toolchains. Nothing from the
# host machine goes into the corpus.
FROM alpine:3.20
RUN apk add --no-cache gcc g++ clang musl-dev make cmake autoconf automake libtool pkgconf perl \
        linux-headers binutils curl python3 \
        busybox-static libdeflate-dev libdeflate-static xz-dev xz-static bzip2-dev bzip2-static \
        openssl-dev openssl-libs-static \
        libgcrypt-dev libgcrypt-static nettle-dev nettle-static libsodium-dev libsodium-static wolfssl-dev zlib-dev
WORKDIR /src
# Tarballs come from fetch.sh and are re-verified here against each library's sums
# (a library whose tarballs are not downloaded yet is skipped, not failed).
COPY dl/ ./dl/
COPY libs ./libs
RUN cat libs/*/SHA256SUMS | while read h f; do [ ! -f "dl/$f" ] || echo "$h  $f"; done > /tmp/sums && \
    (cd dl && sha256sum -c /tmp/sums) && \
    for f in dl/*.tar.*; do tar xf "$f"; done
COPY apps ./apps
COPY build.sh scrub.py ./
COPY rootfs ./rootfs
CMD ["sh", "/src/build.sh", "/out"]
