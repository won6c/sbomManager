# Build-record demo: a static C helper linked against Debian 12's libz.a.
# Build with the wrapper as a named context (the pipeline passes it from the trusted checkout):
#   docker build --build-context buildinfo-wrap=scripts -t static-c examples/static-c
#   docker build --build-context buildinfo-wrap=scripts --target buildinfo --output type=local,dest=out/buildinfo examples/static-c
# The record is self-reported (written inside this build): review-only, it never changes the gate.
FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS build
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261215T000000Z bookworm main' > /etc/apt/sources.list \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261215T000000Z bookworm-security main' >> /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends gcc libc6-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*
COPY --from=buildinfo-wrap --chmod=755 buildinfo_wrap.sh /usr/local/bin/
COPY helper.c /src/
# link and strip in one command, so the recorded output hash is the shipped file's
RUN buildinfo_wrap.sh /buildinfo -- gcc -O2 -static -s /src/helper.c -o /helper -lz

FROM scratch AS buildinfo
COPY --from=build /buildinfo /

FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /helper /usr/local/bin/helper
ENTRYPOINT ["/usr/local/bin/helper"]
