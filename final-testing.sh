
#!/bin/bash

OUT="$HOME/Audit/Final-Testing"
mkdir -p "$OUT"

echo "===== FINAL TESTING CLO 3 ====="
echo "1. File Integrity Monitoring"
echo "2. SSH Brute Force"
echo "3. Malware Detection"
echo "4. Unauthorized Login"
echo "5. Privilege Escalation"
echo "6. Port Scanning"

read -rp "Pilih skenario [1-6]: " pilihan

case "$pilihan" in
    1) PREFIX=FIM; RULE=550; DELAY=15 ;;
    2) PREFIX=SSH; RULE=5712; DELAY=135 ;;
    3) PREFIX=MAL; RULE=52502; DELAY=120 ;;
    4) PREFIX=UNAUTH; RULE=5710; DELAY=135 ;;
    5) PREFIX=PRIV; RULE=5405; DELAY=15 ;;
    6) PREFIX=PORT; RULE=100050; DELAY=35 ;;
    *) echo "Pilihan tidak valid"; exit 1 ;;
esac

FILE="$OUT/${PREFIX}-$(date -u +%Y%m%d-%H%M%S).csv"

echo "Test_ID,Rule_ID,T0_epoch,Td_epoch,Alert_ID,Detection,Response,Telegram,Tr_epoch" > "$FILE"

find_alert() {
    docker exec single-node-wazuh.manager-1 \
        tail -n 2000 /var/ossec/logs/alerts/alerts.json |
    python3 -c '
import sys,json
from datetime import datetime
rule=sys.argv[1]
start=float(sys.argv[2])
for line in sys.stdin:
    try:
        a=json.loads(line)
        td=datetime.fromisoformat(a["timestamp"]).timestamp()
        if (a["rule"]["id"]==rule
            and a["agent"]["id"]=="002"
            and td>=start):
            print(td,a["id"])
            break
    except (ValueError,KeyError):
        pass
' "$RULE" "$T0"
}

for i in $(seq 1 10); do

    TEST=$(printf "%s-%02d" "$PREFIX" "$i")

    echo
    echo "================================"
    echo " FINAL TEST: $TEST"
    echo "================================"

    # Restore EICAR sebelum pengujian malware
    if [ "$pilihan" = "3" ]; then
        docker exec endpoint-01 bash -c '
        S=/opt/siem-lab/downloads/eicar.com
        Q=/opt/siem-lab/quarantine/eicar.com
        if [ ! -f "$S" ] && [ -f "$Q" ]; then
            mv -n "$Q" "$S"
        fi
        test -f "$S" && test ! -e "$Q"
        ' || {
            echo "Kondisi file EICAR tidak sesuai."
            exit 1
        }
    fi

    T0=$(date -u +%s.%3N)
    echo "T0: $T0"
    date -u +%FT%T.%3NZ

    case "$pilihan" in

    1)
        docker exec endpoint-01 bash -c \
        "echo '$TEST $T0' >> /opt/siem-lab/critical/app.conf"
        ;;

    2)
        docker exec -u root endpoint-01 bash -c '
        grep -E "sshd: (Invalid user|Failed password for invalid user).*172\.19\.0\.3" \
        /var/log/auth.log |
        tail -n 8 |
        sed -e "s/^.*sshd: //" -e "s/#015$//" |
        while IFS= read -r line; do
            logger -p authpriv.notice -t sshd -- "$line"
            echo "REPLAY: $line"
            sleep 1
        done
        '
        ;;

    3)
        docker exec endpoint-01 bash -c '
        clamscan --infected --no-summary \
        /opt/siem-lab/downloads/eicar.com |
        while IFS= read -r line; do
            echo "$line"
            if [[ "$line" == *" FOUND" ]]; then
                printf "%s %s clamd[%s]: %s\n" \
                "$(date "+%b %e %T")" \
                "$(hostname)" "$$" "$line" \
                >> /var/log/clamav/scan.log
            fi
        done
        '
        ;;

    4)
        docker exec -it endpoint-02 ssh \
        -o ConnectTimeout=10 \
        -o NumberOfPasswordPrompts=1 \
        unauthorized_user@172.19.0.2
        ;;

    5)
        docker exec -it -u labuser endpoint-01 sudo whoami
        ;;

    6)
        docker exec endpoint-02 \
        nmap -sT -p 20-50 172.19.0.2
        ;;

    esac

    echo "Memeriksa alert Wazuh..."

    MATCH=""
    for attempt in $(seq 1 20); do
        MATCH=$(find_alert)
        [ -n "$MATCH" ] && break
        sleep 3
    done

    TD=""
    ALERT_ID=""

    if [ -n "$MATCH" ]; then
        read -r TD ALERT_ID <<< "$MATCH"
        DETECTION="Ya"
        echo "Detection: SUCCESS"
        echo "Td: $TD"
        echo "Alert ID: $ALERT_ID"
    else
        DETECTION="Tidak"
        echo "Alert belum ditemukan."
    fi

    echo
    echo "Periksa Shuffle, Telegram, dan bukti respons."

    read -rp "Respons berhasil? [Ya/Tidak/NA]: " RESPONSE
    read -rp "Telegram masuk? [Ya/Tidak/NA]: " TELEGRAM
    read -rp "Tr epoch (Enter jika belum tersedia): " TR

    echo "$TEST,$RULE,$T0,$TD,$ALERT_ID,$DETECTION,$RESPONSE,$TELEGRAM,$TR" >> "$FILE"

    echo "Hasil disimpan ke: $FILE"

    if [ "$i" -lt 10 ]; then
        read -rp "Lanjut percobaan berikutnya? [y/n]: " lanjut
        [ "$lanjut" != "y" ] && break

        echo "Cooldown: $DELAY detik"
        sleep "$DELAY"
    fi

done

echo
echo "===== TESTING SELESAI ====="
cat "$FILE"
