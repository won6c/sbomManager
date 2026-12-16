# M1 (PREREG_v15.md): every case is a separate link; bundles exported by the "buildinfo" stage.
FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS build
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261215T000000Z bookworm main' > /etc/apt/sources.list \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261215T000000Z bookworm-security main' >> /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends gcc libc6-dev zlib1g-dev binutils
COPY --from=buildinfo-wrap --chmod=755 buildinfo_wrap.sh /usr/local/bin/
COPY src/ /src/
COPY --chmod=755 build.sh /usr/local/bin/m1_build.sh
RUN DISTRO=debian12 m1_build.sh

# not-debian12: Ubuntu 23.04 (end of life; packages from old-releases), GNU ld 2.40
FROM ubuntu@sha256:5a828e28de105c3d7821c4442f0f5d1c52dc16acf4999d5f31a3bc0f03f06edd AS build-other
RUN sed -i 's|http://archive.ubuntu.com|http://old-releases.ubuntu.com|g; s|http://security.ubuntu.com|http://old-releases.ubuntu.com|g' /etc/apt/sources.list \
 && apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev zlib1g-dev binutils
COPY --from=buildinfo-wrap --chmod=755 buildinfo_wrap.sh /usr/local/bin/
COPY src/ /src/
COPY --chmod=755 build.sh /usr/local/bin/m1_build.sh
RUN DISTRO=other m1_build.sh

FROM scratch AS buildinfo
COPY --from=build /bi/ /
COPY --from=build-other /bi/ /

FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /out/ /usr/local/bin/
COPY --from=build-other /out/not-debian12 /usr/local/bin/not-debian12
