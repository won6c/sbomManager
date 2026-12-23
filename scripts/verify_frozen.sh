#!/usr/bin/env bash
# Run each pre-registered round's freeze check from the git tag where it holds.
# The main tree may change after a round (refactoring); the frozen record is the tag.
#   scripts/verify_frozen.sh [presence2|presence3|presence4|presence5|presence6|presence7|presence8 ...]
# Work dirs: $PRESENCE{2,3,4}_WORK (default ~/work/presenceN_work); fingerprint DB: $PRESENCE_DB.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PYTHON:-python3}
DB=${PRESENCE_DB:-$HOME/work/corpus_out/db_presence.gz}
rounds=("$@"); [ ${#rounds[@]} -eq 0 ] && rounds=(presence2 presence3 presence4 presence5 presence6 presence7 presence8)
fail=0
for r in "${rounds[@]}"; do
  pre=()
  case $r in
    presence2) script=evaluations/presence2/run_frozen.py; extra=(--db "$DB") ;;
    presence3) script=evaluations/presence3/run3.py; extra=(--db "$DB") ;;
    presence4) script=evaluations/presence4/run4.py; extra=() ;;
    presence5|presence6) script=evaluations/openworld_round.py; pre=("evaluations/$r/round.json"); extra=() ;;
    presence7) script=evaluations/presence7/alpine.py; extra=() ;;
    presence8) script=evaluations/presence8/round8.py; extra=() ;;
    *) echo "unknown round $r"; exit 2 ;;
  esac
  var="${r^^}_WORK"; work=${!var:-$HOME/work/${r}_work}
  tmp=$(mktemp -d)
  git -C "$ROOT" worktree add --detach -q "$tmp/tree" "$r-frozen"
  if (cd "$tmp/tree" && "$PY" "$script" "${pre[@]}" check --work "$work" --keyring "$work/debian-archive-keyring.gpg" "${extra[@]}"); then
    echo "$r: freeze check passed at tag $r-frozen ($(git -C "$ROOT" rev-parse --short "$r-frozen^{commit}"))"
  else
    echo "$r: FREEZE CHECK FAILED"; fail=1
  fi
  git -C "$ROOT" worktree remove --force "$tmp/tree"; rm -rf "$tmp"
done
exit $fail
