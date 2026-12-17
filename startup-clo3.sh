#!/usr/bin/env bash
set -Eeuo pipefail

BASE=/home/ubuntu/Audit
WAZUH="$BASE/wazuh-docker/single-node"
SHUFFLE="$BASE/Shuffle"
MANAGER=single-node-wazuh.manager-1
LOG="$BASE/startup-clo3.log"
mkdir -p "$BASE"
exec > >(tee -a "$LOG") 2>&1
log() { printf '[%s] %s\n' "$(date -Is)" "$*"; }
fail() { log "ERROR: $*"; exit 1; }
trap 'log "ERROR pada baris $LINENO (status $?)"' ERR
exec 9>"$BASE/.startup-clo3.lock"
flock -n 9 || fail 'Startup lain sedang berjalan.'

wait_for() {
    local label=$1 max=$2
    shift 2
    local n
    for ((n=0; n<max; n++)); do
        if "$@" >/dev/null 2>&1; then
            log "OK: $label"
            return 0
        fi
        sleep 5
    done
    fail "Timeout: $label. Periksa log; tidak ada data yang dihapus."
}

log '===== STARTUP CLO 3 ====='
wait_for 'Docker daemon' 24 docker info
[[ -d "$WAZUH" && -d "$SHUFFLE" ]] || fail 'Direktori compose tidak ditemukan.'
for ep in endpoint-01 endpoint-02; do
    docker inspect "$ep" >/dev/null 2>&1 || fail "Container $ep tidak ditemukan."
done

# Tenzir tidak digunakan pada lab ini dan sebelumnya bentrok dengan port Wazuh 1514.
if docker inspect tenzir-node >/dev/null 2>&1; then
    docker update --restart=no tenzir-node >/dev/null
    if [[ $(docker inspect -f '{{.State.Running}}' tenzir-node) == true ]]; then
        docker stop tenzir-node >/dev/null
    fi
    log 'Tenzir tidak dijalankan.'
fi

log 'Menyalakan Wazuh single-node...'
(cd "$WAZUH" && docker compose up -d --no-recreate --pull never)
manager_ready() {
    local status
    status=$(docker exec "$MANAGER" /var/ossec/bin/wazuh-control status 2>/dev/null || true)
    grep -q 'wazuh-analysisd is running' <<<"$status" &&
    grep -q 'wazuh-integratord is running' <<<"$status"
}
wait_for 'Wazuh manager dan integratord' 60 manager_ready

# Pulihkan penyesuaian integrasi 5710 hanya jika filter lama muncul kembali.
# Jangan mengganti seluruh script vendor atau mengubah rule deteksi.
docker exec -u root "$MANAGER" bash -s <<'INNER'
set -e
p=/var/ossec/integrations/shuffle.py
[ -f "$p" ] || { echo 'shuffle.py tidak ditemukan'; exit 1; }
if grep -Eq "^[[:space:]]*'5710',[[:space:]]*$" "$p"; then
    cp -p "$p" "$p.startup-$(date +%s).bak"
    sed -i "/^[[:space:]]*'5710',[[:space:]]*$/d" "$p"
    echo 'Filter 5710 dihapus kembali (backup dibuat).'
fi
[ -s /var/ossec/etc/rules/portscan_rules.xml ] || { echo 'Custom rule portscan hilang'; exit 1; }
INNER

log 'Memeriksa Docker Swarm...'
[[ $(docker info --format '{{.Swarm.LocalNodeState}}') == active ]] || fail 'Swarm tidak aktif. Periksa docker info; jangan init ulang sembarangan.'
log 'Menyalakan Shuffle (tanpa Tenzir)...'
(
    cd "$SHUFFLE"
    services=$(docker compose config --services)
    mapfile -t selected < <(printf '%s\n' "$services" | grep -vi tenzir)
    ((${#selected[@]} > 0)) || exit 1
    docker compose up -d --no-recreate --pull never "${selected[@]}"
)
# Memastikan service worker lama tidak hilang; Orborus mengelola deployment worker.
http_ready() { curl --silent --show-error --max-time 5 --output /dev/null "$1"; }
wait_for 'Shuffle backend HTTP merespons' 60 http_ready http://127.0.0.1:5001/
wait_for 'Shuffle frontend HTTP merespons' 60 http_ready http://127.0.0.1:3001/
wait_for 'Wazuh Dashboard HTTPS merespons' 60 curl -ksS --max-time 5 -o /dev/null https://127.0.0.1:8443/

log 'Menyalakan kedua endpoint...'
for ep in endpoint-01 endpoint-02; do
    if [[ $(docker inspect -f '{{.State.Running}}' "$ep") != true ]]; then
        docker start "$ep" >/dev/null
    fi
    status=$(docker exec "$ep" /var/ossec/bin/wazuh-control status 2>/dev/null || true)
    if ! grep -q 'wazuh-agentd is running' <<<"$status"; then
        docker exec -u root "$ep" /var/ossec/bin/wazuh-control start
    fi
    log "OK: $ep"
done

# Periksa IP karena detector yang ada menggunakan IP sumber/tujuan tetap.
check_ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' "$1" | grep -Fxq "$2"; }
check_ip endpoint-01 172.19.0.2 || fail 'IP endpoint-01 berubah; sesuaikan detector dan workflow dahulu.'
check_ip endpoint-02 172.19.0.3 || fail 'IP endpoint-02 berubah; sesuaikan detector dan workflow dahulu.'

log 'Menyalakan logging SSH/sudo...'
docker exec -u root endpoint-01 test -s /etc/rsyslog-lab.conf || fail 'rsyslog-lab.conf tidak ditemukan.'
if ! docker exec endpoint-01 pgrep -x rsyslogd >/dev/null; then
    docker exec -u root endpoint-01 rsyslogd -f /etc/rsyslog-lab.conf -i /run/rsyslog-lab.pid
fi
wait_for 'rsyslog' 6 docker exec endpoint-01 pgrep -x rsyslogd
[[ -s "$BASE/ssh-log-forwarder.sh" ]] || fail 'ssh-log-forwarder.sh tidak ditemukan.'
# Tutup fd lock pada proses latar belakang agar lock tidak diwariskan.
if ! pgrep -f '[s]sh-log-forwarder.sh' >/dev/null; then
    nohup bash "$BASE/ssh-log-forwarder.sh" </dev/null >>"$BASE/ssh-log-forwarder.log" 2>&1 9>&- &
fi
wait_for 'SSH Log Forwarder' 6 pgrep -f '[s]sh-log-forwarder.sh'
count=$(pgrep -fc '[s]sh-log-forwarder.sh' || true)
if ((count > 2)); then
    log 'PERINGATAN: kemungkinan forwarder ganda; periksa pgrep -af ssh-log-forwarder.sh.'
fi

log 'Menyalakan Port Scan Detector...'
docker exec endpoint-01 test -s /opt/siem-lab/portscan-detector.py || fail 'Script detector hilang.'
docker exec endpoint-01 test -s /var/ossec/active-response/bin/quarantine-malware.py || fail 'Script karantina hilang.'
cap=0; det=0
if docker exec endpoint-01 pgrep -x tcpdump >/dev/null; then cap=1; fi
if docker exec endpoint-01 pgrep -f '^python3 -u /opt/siem-lab/portscan-detector.py$' >/dev/null; then det=1; fi
if ((cap == 0 && det == 0)); then
    docker exec -d -u root endpoint-01 bash -c '
        tcpdump -i eth0 -nn -l "src host 172.19.0.3 and dst host 172.19.0.2 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn" \
          2>/var/log/portscan-capture.log |
        python3 -u /opt/siem-lab/portscan-detector.py \
          >/var/log/portscan-detector.log 2>&1
    '
elif ((cap != det)); then
    fail 'Hanya satu proses tcpdump/detector aktif. Periksa proses dan log dahulu agar tidak terjadi duplikasi.'
fi
wait_for 'tcpdump' 6 docker exec endpoint-01 pgrep -x tcpdump
wait_for 'Python Port Scan Detector' 6 docker exec endpoint-01 pgrep -f '^python3 -u /opt/siem-lab/portscan-detector.py$'

agents_ready() {
    local a
    a=$(docker exec "$MANAGER" /var/ossec/bin/agent_control -l) || return 1
    grep -Eq 'ID: 001,.*Active' <<<"$a" && grep -Eq 'ID: 002,.*Active' <<<"$a"
}
wait_for 'Kedua Wazuh Agent Active' 36 agents_ready

log '===== STATUS AKHIR ====='
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
docker service ls
docker exec "$MANAGER" /var/ossec/bin/agent_control -l
log 'Startup selesai. Status HTTP hanya pemeriksaan koneksi; cek workflow/Orborus sebelum demo.'
log 'Wazuh: https://192.168.1.100:8443'
log 'Shuffle: http://192.168.1.100:3001'
