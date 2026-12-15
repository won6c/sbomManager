FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS build
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261215T000000Z bookworm main' > /etc/apt/sources.list \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261215T000000Z bookworm-security main' >> /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends gcc libc6-dev libmbedtls-dev \
 && dpkg-query -W -f '${Package} ${Version}\n' gcc libc6-dev libmbedtls-dev
COPY helper.c .
RUN gcc -O2 -static -s helper.c -o /helper -lmbedcrypto
FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
COPY --from=build /helper /usr/local/bin/helper
ENTRYPOINT ["/usr/local/bin/helper"]
