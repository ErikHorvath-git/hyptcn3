#!/bin/bash
# The evidence of the G1 record (the lead's skeleton dokazy/G1/kostra/KOSTRA.md, section 4), made by this script's copy
# in data/results/suchy_beh_<UTC>/ of the main repository, on its committed HEAD (the three m of the 20 null runs written
# by tcn.hodnoty zapis G1), with both lab VMs shut down (Q86) and nothing else running. Every log starts with its
# provenance (commit, date, host, git status --porcelain, the command; S2 of the first G0 verification) and ends with
# its exit code; every JSON the dry run's commands write carries check E's header. The runs themselves ran from the
# worktree /home/eh/hyptcn3-c4 and wrote their --out into dokazy/G1/behy (outside git): the 20 null runs (seed 0 by the
# full path with --chyby, seeds 1 to 19 by the shortened path), the shortened run of seed 0 for C4b's match test, and
# the 3 structured runs (seed 0 with --chyby). Steps:
# - selfcheck --stage G1 in both plan modes;
# - hranice over the 20 null runs (as the write of m used it), zhoda of seed 0 by both paths, tabulka over the 23 runs;
# - copies of every run's zaznam.json, final.json and suchy_beh.log under behy/<run>/;
# - the whole suite and check_claims.sh, each keeping its temporary files in /tmp with pytest's
#   tmp_path_retention_policy=failed (row 15), the script starting only with 6 GB free in /tmp;
# - MANIFEST.log: the sha256 of every file of the evidence and of every file the runs left in dokazy/G1/behy, and the
#   tree hash of the full run's archive (its file list with each sha256 in dokazy/G1/behy/nulovy_0_plna.archive.sha256,
#   outside git: 62 GB, the lead's Q72).
set -u
cd /home/eh/projects/hyptcn3 || exit 2
FREE=$(df --output=avail -B1 /tmp | tail -n 1)
[ "$FREE" -ge 6000000000 ] || { echo "only $FREE bytes free in /tmp, 6 GB needed"; exit 2; }
[ "$(pgrep -c qemu)" = 0 ] || { echo "a qemu process runs; the evidence of G1 runs with both lab VMs shut down"; exit 2; }
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
D=data/results/suchy_beh_$STAMP
mkdir -p $D
cp "$0" $D/g1_dokazy.sh
HEAD=$(git rev-parse HEAD)
PY=.venv/bin/python
B=/home/eh/hyptcn3-logs/v5/dokazy/G1/behy
NULL=($B/nulovy_0_plna $(for s in $(seq 1 19); do echo $B/nulovy_${s}_skratena; done))
STRUCT=($B/strukturovany_0_skratena $B/strukturovany_1_skratena $B/strukturovany_2_skratena)
ARCHIVE=/home/eh/hyptcn3-c4-praca/nulovy_0_plna/kampan/archive
hlavicka() {
  echo "# commit $HEAD"; echo "# date $(date -u +%FT%TZ)"; echo "# host $(hostname)"
  echo "# git status --porcelain (only this evidence directory, when clean):"
  git status --porcelain | sed 's/^/#   /'
  echo "# command $*"
}
beh() {  # $1 log name, then the command; the log gets the header, the whole output and the exit code
  local log=$1; shift
  { hlavicka "$@"; "$@" 2>&1; echo "exit $?"; } > $D/$log
}
clean_tmp() { for d in /tmp/pytest-of-eh/pytest-*; do [ -d "$d" ] && [ ! -L "$d" ] && rm -rf "$d"; done; }
for m in campaign rehearsal; do
  beh selfcheck_$m.log nice -n 19 $PY -B scripts/collection.py --protocol config/collection-v5.json selfcheck --mode $m --stage G1
done
beh hranice.log nice -n 19 $PY -B -m tcn.suchy_beh hranice --behy "${NULL[@]}" --out $D/hranice
beh zhoda.log nice -n 19 $PY -B -m tcn.suchy_beh zhoda --plna $B/nulovy_0_plna --skratena $B/nulovy_0_skratena
beh tabulka.log nice -n 19 $PY -B -m tcn.suchy_beh tabulka --behy "${NULL[@]}" "${STRUCT[@]}" \
  --hranice $D/hranice/hranice_m.json --out $D/tabulka
for run in "${NULL[@]}" $B/nulovy_0_skratena "${STRUCT[@]}"; do
  mkdir -p $D/behy/$(basename $run)
  cp -p $run/zaznam.json $run/final.json $run/suchy_beh.log $D/behy/$(basename $run)/
done
beh pytest.log nice -n 19 $PY -m pytest -q -p no:cacheprovider -o tmp_path_retention_policy=failed
clean_tmp
beh check_claims.log env "PYTEST_ADDOPTS=-o tmp_path_retention_policy=failed" nice -n 19 bash scripts/check_claims.sh
clean_tmp
(cd $ARCHIVE && find . -type f -print0 | sort -z | xargs -0 sha256sum) > $B/nulovy_0_plna.archive.sha256
{
  hlavicka "sha256sum of the evidence, of the runs' files in $B and the tree hash of $ARCHIVE"
  (cd $D && find . -type f ! -name MANIFEST.log -print0 | sort -z | xargs -0 sha256sum)
  echo "# the runs' files outside git, $B:"
  (cd $B && find nulovy_* strukturovany_* -maxdepth 1 -type f ! -name '*.archive.sha256' -print0 | sort -z | xargs -0 sha256sum)
  echo "# the full run's archive ($ARCHIVE): $(wc -l < $B/nulovy_0_plna.archive.sha256) files, the sha256 of their"
  echo "# sorted list with each file's sha256 ($B/nulovy_0_plna.archive.sha256):"
  sha256sum $B/nulovy_0_plna.archive.sha256
  echo "exit 0"
} > $D/MANIFEST.log
echo "# $(date -u +%FT%TZ) evidence in $D"; ls -la $D; grep -h "^exit" $D/*.log | sort | uniq -c
