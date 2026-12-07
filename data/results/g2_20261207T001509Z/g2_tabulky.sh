#!/bin/bash
# Stage G2, the tables of the G2 record (the lead's answer to Q125 point 1: every criterion read by a table of
# scripts/campaign_report.py over the counted G2 sessions of every generation of the code; where B25 changes the
# measured thing, invalid rows, coverage, cycle times and warnings, over the six sessions of B25 only, Q116). Read only:
# every mode reads saved session metadata, audit records and the G2 records, never a RAM image, never an archived
# member, and writes only into OUT (outside the repository, so the main tree stays clean; the G2 record copies OUT).
# Each command's log starts with the S2 header (commit, date, host, git status --porcelain, the command) and ends with
# its exit code; exit 1 of a mode is its stated "minimums not met" of the shortened G2 and does not stop the script,
# exit 2 (usage or data error) does.
# Two modes refuse sessions of another state of the repository, as they should, so they run in clones at the sessions'
# commits (made fresh here, no remote, under /home/eh/hyptcn3-pytest/g2tab):
# - envelope (P1) checks the generator scripts/host_traffic.py of the session: the seven oldest sessions (e01 to e07,
#   commits ef3ba90 and b95e4ed, generator 71c8538c, protocol 7c3b0b53) run from b95e4ed, the rest from HEAD;
# - restarts checks lab/periods.json of the session (B25 added the load ramp): the 13 sessions before B25 run from
#   b81deb3 (periods b0d7b8a2), the six of B25 from HEAD.
# majflt takes the error-free runs only (accepted, or rejected for unlisted collector warnings alone, Q60) and one
# protocol per call: e05-1, e07-1 and e06-1 under 7c3b0b53 (git show 9553936:config/collection-v5.json), e09-3, e13-2,
# e08-2 and e12-2 under the protocol of HEAD. timing is not run: it takes only records of timing sessions (kind cas),
# and the shortened G2 ran none; worst_case_timing reads the six overviews of B25 (dokazy/G2/prehlad_*.json).
# argv: none. Runs from /home/eh/projects/hyptcn3.
set -u
cd /home/eh/projects/hyptcn3 || exit 2
G=/home/eh/hyptcn3-logs/v5/dokazy/G2
DG=/home/eh/projects/hyptcn3/data/diagnostics/G2
PY=/home/eh/projects/hyptcn3/.venv/bin/python
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=$G/zaznam_g2/tabulky_$STAMP
K=/home/eh/hyptcn3-pytest/g2tab/$STAMP
mkdir -p $OUT $K || exit 2
cp "$0" $OUT/
OLD7="$DG/a/g2-a-e01-1 $DG/a/g2-a-e03-1 $DG/a/g2-a-e05-1 $DG/a/g2-a-e07-1 $DG/b/g2-b-e02-1 $DG/b/g2-b-e04-1 $DG/b/g2-b-e06-1"
B81="$DG/a/g2-a-e09-2 $DG/a/g2-a-e11-1 $DG/a/g2-a-e13-1 $DG/b/g2-b-e08-1 $DG/b/g2-b-e10-1 $DG/b/g2-b-e12-1"
B25="$DG/a/g2-a-e09-3 $DG/a/g2-a-e11-2 $DG/a/g2-a-e13-2 $DG/b/g2-b-e08-2 $DG/b/g2-b-e10-2 $DG/b/g2-b-e12-2"
NEW12="$B81 $B25"
ALL="$OLD7 $NEW12"
a() { for d in "$@"; do ls $d/audit_*.json; done; }
P=config/collection-v5.json
P7=$OUT/collection-v5_7c3b0b53.json
git show 9553936:config/collection-v5.json > $P7
[ "$(sha256sum < $P7 | cut -c1-8)" = 7c3b0b53 ] || { echo "# the old protocol is not 7c3b0b53"; exit 2; }
header() {
  echo "# commit $(git rev-parse HEAD)"; echo "# date $(date -u +%FT%TZ)"; echo "# host $(hostname)"
  echo "# directory $(pwd)"; echo "# git status --porcelain:"; git status --porcelain | sed 's/^/#   /'
  echo "# command $*"
}
step() {  # step NAME DIR COMMAND...: one command run in DIR, with its S2 header and exit code, into $OUT/NAME.log
  local name=$1 dir=$2; shift 2
  ( cd $dir && { header "$@"; nice -n 19 "$@" 2>&1; echo "exit $?"; } ) > $OUT/$name.log
  local rc; rc=$(tail -1 $OUT/$name.log | cut -d' ' -f2)
  echo "# $(date -u +%FT%TZ) $name exit $rc"
  [ "$rc" = 0 ] || [ "$rc" = 1 ] || exit 1
}
clone() {  # clone COMMIT: a fresh clone at COMMIT without a remote, its path on stdout
  nice -n 19 git clone -q /home/eh/projects/hyptcn3 $K/$1 && git -C $K/$1 checkout -q --detach $1 \
    && git -C $K/$1 remote remove origin && echo $K/$1
}
H=/home/eh/projects/hyptcn3
C95=$(clone b95e4ed) || exit 2
C81=$(clone b81deb3) || exit 2
R="$PY -B scripts/campaign_report.py"
step guest $H $R guest $ALL --g2-dir $G --out $OUT/guest.json
step events $H $R events $ALL --protocol $P --g2-dir $G --out $OUT/events.json
step restarts_b25 $H $R restarts $B25 --protocol $P --g2-dir $G --out $OUT/restarts_b25.json
step restarts_pred_b25 $C81 $R restarts $OLD7 $B81 --protocol config/collection-v5.json --g2-dir $G \
  --out $OUT/restarts_pred_b25.json
step marked $H $R marked $(a $B25) --protocol $P --g2-dir $G --out $OUT/marked.json
step load $H $R load $ALL --g2-dir $G --final-protocol $P --out $OUT/load.json
step realism $H $R realism $ALL --g2-dir $G --out $OUT/realism.json
step envelope $H $R envelope $NEW12 --protocol $P --out $OUT/envelope.json
step envelope_7c3b0b53 $C95 $R envelope $OLD7 --protocol config/collection-v5.json --out $OUT/envelope_7c3b0b53.json
step majflt $H $R majflt $(a $DG/a/g2-a-e09-3 $DG/a/g2-a-e13-2 $DG/b/g2-b-e08-2 $DG/b/g2-b-e12-2) --protocol $P \
  --out $OUT/majflt.json
step majflt_7c3b0b53 $H $R majflt $(a $DG/a/g2-a-e05-1 $DG/a/g2-a-e07-1 $DG/b/g2-b-e06-1) --protocol $P7 \
  --out $OUT/majflt_7c3b0b53.json
for s in g2-a-w01-4 g2-b-w02-3; do
  W=$G/parita/$s
  step parity_$s $H $R parity $W/watch $W/replay --out $OUT/parity_$s.json
  step parity_dobeh_$s $H $R parity $W/dobeh $W/replay --out $OUT/parity_dobeh_$s.json
done
for f in prehlad_20261205T181938Z prehlad_20261205T201823Z prehlad_20261205T223839Z prehlad_20261206T004047Z \
         prehlad_20261206T021350Z prehlad_20261206T033044Z varovania_20261206T133300Z; do
  cp $G/$f.json $OUT/
done
(cd $OUT && sha256sum $(ls | grep -v '^MANIFEST') > MANIFEST.sha256)
echo "# $(date -u +%FT%TZ) done: $OUT (clones under $K)"
