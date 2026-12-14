# Reproducible measurement corpus: statically linked ELF x86_64 binaries that
# embed known zlib and Mbed TLS versions, built with known toolchains. Nothing from the host
# machine goes into the corpus.
FROM alpine:3.20
RUN apk add --no-cache gcc clang musl-dev make binutils curl python3 \
        busybox-static libdeflate-dev libdeflate-static xz-dev xz-static bzip2-dev bzip2-static \
        openssl-dev openssl-libs-static \
        libgcrypt-dev libgcrypt-static nettle-dev nettle-static libsodium-dev libsodium-static wolfssl-dev zlib-dev
WORKDIR /src
# Tarballs come from fetch.sh (zlib.net/fossils) and are re-verified here.
COPY SHA256SUMS ./
COPY dl/ ./
RUN sha256sum -c SHA256SUMS && for f in zlib-*.tar.gz mbedtls-*.tar.*; do tar xf $f; done
COPY apps ./apps
COPY build.sh scrub.py ./
COPY rootfs ./rootfs
CMD ["sh", "/src/build.sh", "/out"]
