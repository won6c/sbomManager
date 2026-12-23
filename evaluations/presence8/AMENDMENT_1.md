# Amendment 1 (2026-12-23, before the run)

5 of the 600 test files (gnucobol, ejabberd in A; perl-text-markdown-hoedown, php84-pecl-zstd, py3-skia-pathops in B) had been
downloaded during presence7, which drew origins in groups of 8 and so fetched a few past its 320th. They were never in
presence7's manifests, never scored and not looked at. `status.jsonl` already listed them, so `sample` did not fetch them again and
`freeze` stopped on the missing files. The same files (sha256 checked) were linked from presence7's directory. They stay in the
test, because the pre-registered rule picks them. No code or rule changed.
