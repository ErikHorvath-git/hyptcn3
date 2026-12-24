#!/bin/bash
# Protocol v6 (phase G, design NAVRH_PROTOKOL_V6_PREVADZKA section 3): the operational background of a lab guest.
# Run once as root inside hyptcn-v6-a or hyptcn-v6-b (scripts/sum_v6.py provision copies it in through the guest
# agent), never in the v5 guests hyptcn-lab-a/b. lab/v6/ is no top-level file of lab/, so labctl deploy does not put
# it into a guest and scripts/collection.py guest_mismatch does not compare it.
#
#   provision_v6.sh <ssh public key line> <hostname>
#
# Layer V1: the default timers of Debian 12 back on (apt-daily, apt-daily-upgrade with unattended-upgrades for
# security only and no automatic reboot, logrotate, man-db, fstrim, e2scrub_all, dpkg-db-backup,
# systemd-tmpfiles-clean), the kernel held by apt-mark hold (the kernel profile stays valid, K/03_1:11), the
# monitoring agent prometheus-node-exporter of Debian, logrotate hourly with nginx rotated daily or above 50 MB.
# Hooks of layers V2 and V3: sshd with key login for root (V2 ssh_diag), release directories with a systemd drop-in
# per deployable service (V2 deploy), MemoryMax on hyptcn-lab@worker (V3 oom_worker), a log directory for log_spam.
# The lab's own files (lab/*, /opt/hyptcn-lab, the three installed copies) stay exactly as deployed.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "provision_v6: run as root" >&2; exit 2; }
key=${1:?provision_v6: the ssh public key line is required}
host=${2:?provision_v6: the hostname (hyptcn-v6-a or hyptcn-v6-b) is required}
export DEBIAN_FRONTEND=noninteractive
MARK=/etc/hyptcn-v6.json
RELEASES=/srv/hyptcn-releases
DEPLOYABLE="catalog docs"   # The services V2 deploy alternates over (scripts/sum_v6.py DEPLOYABLE).
WORKER_MEMORY_MAX=${WORKER_MEMORY_MAX:-256M}

echo "== kernel held"
# dpkg-query exits 1 when a pattern matches no package (no headers installed); the list is what counts.
held=$( { dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'linux-image-*' 'linux-headers-*' 2>/dev/null || true; } \
       | awk '$1 ~ /^.i/ {print $2}')
[ -n "$held" ] && apt-mark hold $held

echo "== packages"
apt-get update -q
apt-get install -y -q --no-install-recommends unattended-upgrades apt-listchanges prometheus-node-exporter \
    openssh-server
# The kernel must not move: no package of the held set may be upgradable to another version afterwards.
apt-mark showhold

echo "== unattended-upgrades: security only, no reboot"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
cat > /etc/apt/apt.conf.d/52hyptcn-v6-unattended <<'EOF'
// Protocol v6 (design section 3, V1): security updates only, never an automatic reboot; the kernel is held.
// #clear empties the list of 50unattended-upgrades first: without it the pattern below is appended to Debian's
// default origins (bookworm itself too), and the first run of D0 2026-12-24 upgraded ~150 packages of the point
// releases (dennik/G.md).
#clear Unattended-Upgrade::Origins-Pattern;
Unattended-Upgrade::Origins-Pattern { "origin=Debian,codename=${distro_codename}-security,label=Debian-Security"; };
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "false";
EOF

echo "== the current point release once, before the guest is frozen (the kernel stays held)"
# A maintained server is up to date; afterwards unattended-upgrades brings the security deltas only.
apt-get upgrade -y -q -o Dpkg::Options::=--force-confold
# grep -m1 closes the pipe early: the dry run's SIGPIPE must not end the script under pipefail.
{ unattended-upgrade --dry-run -v 2>&1 || true; } | grep -m1 'Allowed origins' || true

echo "== timers of Debian 12 back on"
systemctl unmask systemd-tmpfiles-clean.timer
for timer in apt-daily.timer apt-daily-upgrade.timer man-db.timer fstrim.timer e2scrub_all.timer \
             logrotate.timer dpkg-db-backup.timer systemd-tmpfiles-clean.timer; do
    systemctl enable --now "$timer"
done

echo "== logrotate hourly, nginx daily or above 50 MB"
mkdir -p /etc/systemd/system/logrotate.timer.d
cat > /etc/systemd/system/logrotate.timer.d/hyptcn-v6.conf <<'EOF'
[Timer]
OnCalendar=
OnCalendar=hourly
EOF
if [ -f /etc/logrotate.d/nginx ] && ! grep -q 'maxsize 50M' /etc/logrotate.d/nginx; then
    sed -i 's/^\(\s*\)daily$/\1daily\n\1maxsize 50M/' /etc/logrotate.d/nginx
fi
mkdir -p /var/log/hyptcn-v6
cat > /etc/logrotate.d/hyptcn-v6 <<'EOF'
/var/log/hyptcn-v6/*.log {
    hourly
    maxsize 50M
    rotate 4
    compress
    missingok
    notifempty
    copytruncate
}
EOF

echo "== sshd: key login for root"
install -d -m 700 /root/.ssh
grep -qxF "$key" /root/.ssh/authorized_keys 2>/dev/null || echo "$key" >> /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
cat > /etc/ssh/sshd_config.d/hyptcn-v6.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
systemctl enable --now ssh
systemctl reload ssh

echo "== releases of the deployable services"
for service in $DEPLOYABLE; do
    release="$RELEASES/$service/0"
    if [ ! -d "$release" ]; then
        install -d "$release"
        cp -a /opt/hyptcn-lab/. "$release/"
        echo "# hyptcn3 v6 release 0 of $service (build A)" > "$release/RELEASE"
    fi
    [ -L "$RELEASES/$service/current" ] || ln -sfn 0 "$RELEASES/$service/current"
    mkdir -p "/etc/systemd/system/hyptcn-lab@$service.service.d"
    cat > "/etc/systemd/system/hyptcn-lab@$service.service.d/hyptcn-v6-release.conf" <<EOF
[Service]
# Protocol v6 (V2 deploy): the service runs its current release; scripts/sum_v6.py switches the symlink.
WorkingDirectory=$RELEASES/$service/current
ExecStart=
ExecStart=/usr/bin/python3 -u $RELEASES/$service/current/services.py %i
EOF
done

echo "== worker MemoryMax (V3 oom_worker)"
mkdir -p /etc/systemd/system/hyptcn-lab@worker.service.d
cat > /etc/systemd/system/hyptcn-lab@worker.service.d/hyptcn-v6-memory.conf <<EOF
[Service]
# Protocol v6 (V3 oom_worker): a leak in the unit ends in an OOM kill; Restart=on-failure starts it again.
MemoryMax=$WORKER_MEMORY_MAX
OOMPolicy=stop
EOF

systemctl daemon-reload
systemctl restart hyptcn-lab@catalog hyptcn-lab@docs hyptcn-lab@worker

echo "== identity of the v6 guest (a copy of a v5 image must not share its machine-id and hostname)"
if [ "$(hostname)" != "$host" ]; then
    rm -f /etc/machine-id /var/lib/dbus/machine-id
    systemd-machine-id-setup
    hostnamectl set-hostname "$host"
    sed -i "s/\bhyptcn-lab-[ab]\b/$host/g" /etc/hosts
fi

python3 - "$MARK" "$WORKER_MEMORY_MAX" "$DEPLOYABLE" <<'EOF'
import json, subprocess, sys, time
held = subprocess.run(["apt-mark", "showhold"], capture_output=True, text=True).stdout.split()
timers = subprocess.run(["systemctl", "list-units", "--type=timer", "--state=active", "--no-legend", "--plain"],
                        capture_output=True, text=True).stdout.split("\n")
json.dump({"schema": "hyptcn3/v6-guest/1", "provisioned_unix": time.time(), "held": held,
           "hostname": open("/etc/hostname").read().strip(), "machine_id": open("/etc/machine-id").read().strip(),
           "timers": sorted(line.split()[0] for line in timers if line.strip()),
           "packages": dict(line.split(" ", 1) for line in subprocess.run(
               ["dpkg-query", "-W", "-f", "${Package} ${Version}\n", "nginx", "postgresql-15", "python3.11", "libc6",
                "systemd", "linux-image-cloud-amd64"], capture_output=True, text=True).stdout.splitlines()),
           "worker_memory_max": sys.argv[2], "deployable": sys.argv[3].split()}, open(sys.argv[1], "w"), indent=1)
EOF
cat "$MARK"
echo "provision_v6: done; reboot the guest (labctl stop and start) so that journald takes the new machine-id"
