#!/usr/bin/python3

import sys
import re
import json
import time
from datetime import datetime, timezone

THRESHOLD = 10
TIMEFRAME = 10
COOLDOWN = 30

LOG_FILE = "/var/log/portscan.log"

connections = {}
last_alert = {}

pattern = re.compile(
    r"IP (\d+\.\d+\.\d+\.\d+)\.(\d+)"
    r" > (\d+\.\d+\.\d+\.\d+)\.(\d+):"
)

print("Port Scan Detector started", flush=True)

for line in sys.stdin:
    match = pattern.search(line)

    if not match:
        continue

    if "Flags [S]" not in line:
        continue

    src_ip, src_port, dst_ip, dst_port = match.groups()

    # Limit monitoring to the Docker lab.
    if src_ip != "172.19.0.3" or dst_ip != "172.19.0.2":
        continue

    dst_port = int(dst_port)
    now = time.monotonic()

    key = (src_ip, dst_ip)

    if key not in connections:
        connections[key] = {}

    ports = connections[key]

    ports[dst_port] = now

    for port in list(ports):
        if now - ports[port] > TIMEFRAME:
            del ports[port]

    if len(ports) >= THRESHOLD:

        previous = last_alert.get(key, 0)

        if key in last_alert and now - previous < COOLDOWN:
            continue

        event = {
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "integration": "lab_portscan",
            "event_type": "port_scan",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": "TCP",
            "unique_ports": len(ports),
            "destination_ports": ",".join(
                map(str, sorted(ports))
            ),
            "timeframe_seconds": TIMEFRAME,
            "threshold": THRESHOLD,
            "mitre_id": "T1046",
            "severity": "HIGH",
            "description": "Possible TCP port scan detected"
        }

        with open(LOG_FILE, "a") as logfile:
            logfile.write(json.dumps(event) + "\n")

        print(json.dumps(event), flush=True)

        last_alert[key] = now
