#!/bin/bash
# Stage G2 after package F, the tables of the new G2 record (the shortened G2 "as B25", the lead's answer to Q142;
# dennik/F.md 2026-12-09, Rozsah tabuliek nového G2): every criterion read by a table of scripts/campaign_report.py over
# the sessions of the G2 pilot of package F only (the old G2 data were wiped, B1, Q145), all on the measured code
# 53e2384f and the protocol of HEAD, so no clone is needed (dokazy/G2/g2_tabulky.sh needed two for older code). Read
# only: every mode reads saved session metadata, audit records and the G2 records, never a RAM image, and writes only
# into OUT (outside the repository, so the main tree stays clean; the G2 record copies OUT).
# Sessions: the 12 counted deck sessions of the pilot (every attempt, as the old record read all 19 counted ones;
# the rejected attempts were rejected for writer warnings alone, so majflt takes them as error-free runs, Q60) and
# the parity sessions given as arguments. Each command's log starts with the S2 header (commit, date, host, git status
# --porcelain, the command) and ends with its exit code; exit 1 of a mode is its stated "minimums not met" of the
# shortened G2 and does not stop the script, exit 2 (usage or data error) does. Then g2_prehlad.py over the archives
# (cycle times, CPU, archive size, audit, requests; Q89, Q95, Q97).
# argv: the parity session ids (e.g. g2-a-w01-5 g2-b-w02-4). Runs from /home/eh/projects/hyptcn3.
set -u
cd /home/eh/projects/hyptcn3 || exit 2
[ $# -ge 1 ] || { echo "usage: g2_tabulky_f.sh PARITY_SESSION..."; exit 2; }
G=/home/eh/hyptcn3-logs/v5/dokazy/G2
F=/home/eh/hyptcn3-logs/v5/dokazy/F
DG=/home/eh/projects/hyptcn3/data/diagnostics/G2
ARCH=/mnt/archiv/g2/session
PY=/home/eh/projects/hyptcn3/.venv/bin/python
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT=$F/zaznam_g2/tabulky_$STAMP
mkdir -p $OUT || exit 2
cp "$0" $OUT/
DECK="a/g2-a-e09-4 a/g2-a-e09-5 a/g2-a-e11-3 a/g2-a-e11-4 a/g2-a-e13-3 a/g2-a-e17-1
      b/g2-b-e08-3 b/g2-b-e08-4 b/g2-b-e10-3 b/g2-b-e10-4 b/g2-b-e12-3 b/g2-b-e16-1"
ALL=$(for s in $DECK; do echo $DG/$s; done)
for d in $ALL; do [ -d $d ] || { echo "# missing $d"; exit 2; }; done
a() { for d in "$@"; do ls $d/audit_*.json | tail -1; done; }
P=config/collection-v5.json
header() {
  echo "# commit $(git rev-parse HEAD)"; echo "# date $(date -u +%FT%TZ)"; echo "# host $(hostname)"
  echo "# directory $(pwd)"; echo "# git status --porcelain:"; git status --porcelain | sed 's/^/#   /'
  echo "# command $*"
}
step() {  # step NAME COMMAND...: one command with its S2 header and exit code into $OUT/NAME.log
  local name=$1; shift
  { header "$@"; nice -n 19 "$@" 2>&1; echo "exit $?"; } > $OUT/$name.log
  local rc; rc=$(tail -1 $OUT/$name.log | cut -d' ' -f2)
  echo "# $(date -u +%FT%TZ) $name exit $rc"
  [ "$rc" = 0 ] || [ "$rc" = 1 ] || exit 1
}
R="$PY -B scripts/campaign_report.py"
step guest $R guest $ALL --g2-dir $G --out $OUT/guest.json
step events $R events $ALL --protocol $P --g2-dir $G --out $OUT/events.json
step restarts $R restarts $ALL --protocol $P --g2-dir $G --out $OUT/restarts.json
step marked $R marked $(a $ALL) --protocol $P --g2-dir $G --out $OUT/marked.json
step load $R load $ALL --g2-dir $G --final-protocol $P --out $OUT/load.json
step realism $R realism $ALL --g2-dir $G --out $OUT/realism.json
step envelope $R envelope $ALL --protocol $P --out $OUT/envelope.json
# majflt is not run: it derives audit.collector_majflt_max (determined at G2), which the protocol holds since the
# write of 2026-12-06 (0), and it refuses a protocol where the value is set (exit 2, first run of 2026-12-10T23:37Z);
# every audit of the pilot ran under that bound, so the reasons of the audit records show it instead.
for s in "$@"; do
  W=$G/parita/$s
  [ -d $W ] || { echo "# missing $W"; exit 2; }
  step parity_$s $R parity $W/watch $W/replay --out $OUT/parity_$s.json
  if [ -d $W/dobeh ]; then  # the catch-up runs only when the hook ended watch (CATCHUP_RULE)
    step parity_dobeh_$s $R parity $W/dobeh $W/replay --out $OUT/parity_dobeh_$s.json
  else
    echo "# $(date -u +%FT%TZ) parity_dobeh_$s: no catch-up directory" | tee $OUT/parity_dobeh_$s.log
  fi
done
PAR=$(for s in "$@"; do v=$(echo $s | cut -d- -f2); echo $ARCH/$v/$s; done)
step prehlad python3 -I $G/g2_prehlad.py $OUT/prehlad.json $(for s in $DECK; do echo $ARCH/$s; done) $PAR
(cd $OUT && sha256sum $(ls | grep -v '^MANIFEST') > MANIFEST.sha256)
echo "# $(date -u +%FT%TZ) done: $OUT"
