# Real GNU ld 2.40 maps for the buildinfo tests (Debian 12, snapshot-pinned). Built once; the bundles are committed.
FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS build
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20261215T000000Z bookworm main' > /etc/apt/sources.list \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261215T000000Z bookworm-security main' >> /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update && apt-get install -y --no-install-recommends gcc libc6-dev zlib1g-dev binutils \
 && dpkg-query -W -f '${Package} ${Version}\n' gcc libc6-dev zlib1g-dev binutils
COPY --chmod=755 buildinfo_wrap.sh /usr/local/bin/
COPY *.c /src/
WORKDIR /src
RUN mkdir -p /out /bi/normal /bi/unused /bi/gc /bi/lto /bi/copied /bi/own /bi/two \
 && W=buildinfo_wrap.sh && BZ="-Wl,-Bstatic -lz -Wl,-Bdynamic" \
 && $W /bi/normal -- gcc -O2 helper.c -o /out/normal $BZ \
 && $W /bi/unused -- gcc -O2 unused.c -o /out/unused $BZ \
 && $W /bi/gc     -- gcc -O2 -ffunction-sections gc.c -o /out/gc -Wl,--gc-sections $BZ \
 && $W /bi/lto    -- gcc -O2 -flto helper.c -o /out/lto $BZ \
 && mkdir -p /tmp/zcopy && cp /usr/lib/x86_64-linux-gnu/libz.a /tmp/zcopy/ \
 && $W /bi/copied -- gcc -O2 helper.c -o /out/copied -L/tmp/zcopy $BZ \
 && gcc -O2 -c foo.c -o /tmp/foo.o && ar rcs /tmp/libfoo.a /tmp/foo.o \
 && $W /bi/own    -- gcc -O2 usefoo.c -o /out/own /tmp/libfoo.a \
 && $W /bi/two    -- gcc -O2 helper.c -o /out/two_a $BZ \
 && $W /bi/two    -- gcc -O2 unused.c -o /out/two_b $BZ \
 && mkdir -p /bi/thin /bi/dup /bi/space /tmp/d1 /tmp/d2 \
 && ar rcsT /tmp/libthin.a /tmp/foo.o \
 && $W /bi/thin   -- gcc -O2 usefoo.c -o /out/thin /tmp/libthin.a \
 && gcc -O2 -c foo.c -o /tmp/d1/foo.o && gcc -O2 -c foo2.c -o /tmp/d2/foo.o && ar q /tmp/libdup.a /tmp/d1/foo.o /tmp/d2/foo.o \
 && $W /bi/dup    -- gcc -O2 usefoo.c -o /out/dup /tmp/libdup.a \
 && $W /bi/space  -- gcc -O2 helper.c -o "/out/with space" $BZ \
 && mkdir -p /bi/rel /bi/mixed /bi/spacearch "/tmp/sp ace" \
 && cp /tmp/libfoo.a ./libfoorel.a \
 && $W /bi/rel    -- gcc -O2 usefoo.c -o /out/rel ./libfoorel.a \
 && $W /bi/mixed  -- gcc -O2 mixed.c -o /out/mixed /tmp/libdup.a $BZ \
 && cp /tmp/libfoo.a "/tmp/sp ace/libfoo.a" \
 && $W /bi/spacearch -- gcc -O2 usefoo.c -o /out/spacearch "/tmp/sp ace/libfoo.a" \
 && cp /out/normal /out/normal_stripped && strip /out/normal_stripped
FROM scratch AS export
COPY --from=build /bi /bi
COPY --from=build /out /out
