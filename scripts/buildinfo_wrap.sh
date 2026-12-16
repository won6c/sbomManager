#!/bin/sh
# Record what the linker actually put into one output, for src/devsecops/buildinfo.py.
#
#   buildinfo_wrap.sh OUTDIR -- gcc ... -o OUTPUT ...
#
# Runs the compiler driver with the map requested, then writes one bundle per output:
#   OUTDIR/<id>/link.map      GNU ld map
#   OUTDIR/<id>/argv0         the command, NUL-separated
#   OUTDIR/<id>/ld            linker path, then the first line of its --version
#   OUTDIR/<id>/os-release    copy of /etc/os-release (observed, proves nothing about the archives)
#   OUTDIR/<id>/output        "<sha256>\t<path>" of the output right after linking
#   OUTDIR/<id>/dpkg_db_root  the dpkg database the owner lookups used
#   OUTDIR/<id>/facts.tsv     per archive named in the map: format, hashes, member count and a
#                             duplicate member name, dpkg -S lines, dpkg-query, md5sums line
#
# This is a convenience for honest builds, not a trust boundary: whoever controls the
# Dockerfile can skip or edit it. buildinfo.py therefore treats every record as
# self-reported and review-only. Only GCC-style drivers with GNU ld are supported.
# Paths with whitespace or commas are not recorded (they would corrupt the TSV fields or the
# linker arguments): the build still runs, the record is simply absent.
set -eu
# (no "[ x ] && cmd" as the last command of a loop body: under set -e its false status ends the script)
[ "$#" -ge 3 ] && [ "$2" = "--" ] || { echo "usage: $0 OUTDIR -- cc ... -o OUT ..." >&2; exit 2; }
outdir=$1; shift 2

out=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out=$a; fi
  case $a in -o?*) out=${a#-o} ;; esac
  prev=$a
done
bad() { case $1 in *[[:space:],]*) return 0 ;; *) return 1 ;; esac; }
if [ -z "$out" ] || bad "$out" || bad "$outdir"; then
  echo "buildinfo_wrap: no -o OUTPUT, or a path with whitespace/comma; building without a record" >&2
  exec "$@"
fi

id="$(basename "$out")-$(date +%s%N)-$$"
d="$outdir/$id"
mkdir -p "$d"
"$@" -Xlinker -Map -Xlinker "$d/link.map"

for a in "$@"; do printf '%s\0' "$a"; done > "$d/argv0"
ld=$("$1" -print-prog-name=ld 2>/dev/null || echo ld)
ldpath=$(command -v "$ld" 2>/dev/null || echo "$ld")
printf '%s\n%s\n' "$(readlink -f "$ldpath" 2>/dev/null || echo "$ldpath")" "$("$ldpath" --version 2>/dev/null | head -n 1)" > "$d/ld"
pwd > "$d/cwd"
cp /etc/os-release "$d/os-release" 2>/dev/null || : > "$d/os-release"
printf '%s\t%s\n' "$(sha256sum < "$out" | cut -d' ' -f1)" "$out" > "$d/output"
echo "/var/lib/dpkg" > "$d/dpkg_db_root"

: > "$d/facts.tsv"
# archives as the map spells them (absolute or relative to this directory, where the linker ran):
# "X.a(member)" lines and "LOAD X.a" lines. One that cannot be read is listed as unresolved, which
# buildinfo.py turns into parse-ambiguous instead of a record that silently lacks a static input.
{ sed -n 's/^\([^ (][^ (]*\.a\)(.*/\1/p' "$d/link.map"; sed -n 's/^LOAD \(.*\.a\)$/\1/p' "$d/link.map"; } | sort -u | while IFS= read -r p; do
  if [ ! -f "$p" ]; then printf 'unresolved\t%s\n' "$p" >> "$d/facts.tsv"; continue; fi
  r=$(readlink -f "$p")
  if bad "$r"; then printf 'skipped\t%s\n' "$p" >> "$d/facts.tsv"; continue; fi
  magic=$(head -c 7 "$r")
  case $magic in '!<arch>') fmt=regular ;; '!<thin>') fmt=thin ;; *) fmt=unknown ;; esac
  printf 'archive\t%s\t%s\t%s\t%s\t%s\n' "$p" "$r" "$(sha256sum < "$r" | cut -d' ' -f1)" \
    "$(md5sum < "$r" | cut -d' ' -f1)" "$fmt" >> "$d/facts.tsv"
  if command -v ar >/dev/null 2>&1; then
    n=$(ar t "$r" 2>/dev/null | wc -l)
    dup=$(ar t "$r" 2>/dev/null | sort | uniq -d | head -n 1)
    printf 'members\t%s\t%s\t%s\n' "$r" "$n" "$dup" >> "$d/facts.tsv"
  fi
  if ! command -v dpkg >/dev/null 2>&1; then continue; fi
  s=$(dpkg -S "$r" 2>/dev/null || true)
  printf '%s\n' "$s" | while IFS= read -r line; do
    if [ -n "$line" ]; then printf 'dpkgS\t%s\t%s\n' "$r" "$line" >> "$d/facts.tsv"; fi
  done
  owners=$(printf '%s\n' "$s" | grep -v '^diversion by ' | sed -n 's/: \/.*$//p' | head -n 1)
  case $owners in ''|*", "*) continue ;; esac
  q=$(dpkg-query -W -f='${binary:Package}\t${Version}\t${source:Package}\t${source:Version}' "$owners" 2>/dev/null || true)
  if [ -n "$q" ]; then printf 'query\t%s\t%s\n' "$r" "$q" >> "$d/facts.tsv"; fi
  for f in "/var/lib/dpkg/info/$owners.md5sums" "/var/lib/dpkg/info/${owners%%:*}.md5sums"; do
    if [ ! -f "$f" ]; then continue; fi
    m=$(grep "  ${r#/}\$" "$f" | cut -d' ' -f1 | head -n 1)
    if [ -n "$m" ]; then printf 'md5sums\t%s\t%s\n' "$r" "$m" >> "$d/facts.tsv"; break; fi
  done
done
echo "buildinfo_wrap: recorded $out -> $d" >&2
