cd ~/Audit

cat > README.md <<'EOF'
# Project CLO 3 — Wazuh SIEM & Shuffle SOAR

Implementasi integrasi Security Information and Event Management (SIEM)
dengan Security Orchestration, Automation, and Response (SOAR)
untuk melakukan deteksi ancaman, otomasi penanganan insiden,
dan pengiriman notifikasi keamanan.

## Objectives

- Mengintegrasikan Wazuh dengan Shuffle melalui webhook.
- Mengembangkan SOAR playbook berdasarkan rule ID Wazuh.
- Mengimplementasikan automated response terhadap ancaman.
- Mengirimkan notifikasi insiden melalui Telegram Bot API.
- Melakukan pengujian terhadap enam skenario keamanan.

## System Architecture

```mermaid
flowchart TD
    A[Endpoint 01] --> C[Wazuh Manager]
    B[Endpoint 02] --> C
    C --> D[Wazuh Indexer]
    D --> E[Wazuh Dashboard]
    C -->|Alert JSON via Webhook| F[Shuffle SOAR]
    F --> G[Rule ID Mapping]
    G --> H[Incident Analysis]
    H --> I[Response Workflow]
    I --> J[Telegram Notification]
    C --> K[Wazuh Active Response]
    K --> A
```

## Technology Stack

| Technology | Function |
|---|---|
| Ubuntu | Host dan endpoint environment |
| Docker | Container management |
| Docker Compose | Deployment layanan |
| Docker Swarm | Shuffle workflow execution |
| Wazuh | SIEM dan threat detection |
| Shuffle | SOAR dan workflow automation |
| Python | Custom detection dan active response |
| Bash | Startup, logging, dan final testing |
| ClamAV | Malware detection |
| Tcpdump | Network traffic monitoring |
| Telegram Bot API | Security notification |

## Detection Scenarios

| No | Detection | Wazuh Rule ID |
|---|---|---|
| 1 | File Integrity Monitoring | 550 |
| 2 | SSH Brute Force | 5712 |
| 3 | Malware Detection | 52502 |
| 4 | Unauthorized SSH Login | 5710 |
| 5 | Privilege Escalation Attempt | 5405 |
| 6 | Port Scanning | 100050 |

Rule 100050 merupakan custom rule yang dikembangkan
untuk mendeteksi aktivitas port scanning.

## Repository Structure

| File | Description |
|---|---|
| startup-clo3.sh | Startup automation untuk environment CLO 3 |
| clo3-startup.service | Systemd service untuk startup otomatis |
| final-testing.sh | Pengujian enam skenario keamanan |
| portscan-detector.py | Custom port scanning detector |
| portscan_rules.xml | Custom Wazuh port scanning rule |
| quarantine-malware.py | Malware quarantine active response |
| ssh-log-forwarder.sh | Forwarding log SSH menuju Wazuh Agent |

## Wazuh and SOAR Integration

Wazuh menganalisis log keamanan dari endpoint menggunakan
default rules dan custom rules.

Alert yang memenuhi konfigurasi integrasi diteruskan
dalam format JSON menuju webhook Shuffle.

Shuffle memproses alert berdasarkan rule ID untuk
menentukan playbook yang sesuai.

## SOAR Playbook

Alur umum workflow:

1. Menerima alert melalui webhook.
2. Melakukan mapping berdasarkan rule ID.
3. Menganalisis informasi alert.
4. Membuat informasi insiden.
5. Menjalankan tindakan sesuai konfigurasi playbook.
6. Mengirimkan notifikasi melalui Telegram.
7. Memeriksa hasil eksekusi workflow.

## Automated Response

### Malware Quarantine

Script quarantine-malware.py digunakan untuk menangani
deteksi malware pada lingkungan pengujian.

Script melakukan validasi alert, pemeriksaan ulang
menggunakan ClamAV, perhitungan SHA-256, pemindahan
file ke direktori karantina, dan pencatatan hasil respons.

### Port Scanning Detection

Script portscan-detector.py memproses hasil monitoring
traffic TCP menggunakan tcpdump.

Aktivitas yang memenuhi threshold deteksi menghasilkan
log JSON untuk diproses oleh custom rule Wazuh 100050.

### SSH Monitoring

Script ssh-log-forwarder.sh meneruskan log autentikasi
SSH agar dapat dianalisis oleh Wazuh Agent.

## Starting the Project

Project menggunakan environment Wazuh, Shuffle,
dan dua container endpoint yang telah dikonfigurasi.

Jalankan startup script:

```bash
cd ~/Audit
bash startup-clo3.sh
```

Untuk mengaktifkan startup otomatis pada VM
yang telah memiliki environment project:

```bash
sudo cp clo3-startup.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable clo3-startup.service
sudo systemctl start clo3-startup.service
```

Periksa status:

```bash
sudo systemctl status clo3-startup.service --no-pager
docker ps
docker service ls
```

## Final Testing

Jalankan pengujian menggunakan:

```bash
cd ~/Audit
bash final-testing.sh
```

Pengujian mencakup deteksi alert Wazuh,
penerimaan alert pada Shuffle, eksekusi workflow,
notifikasi Telegram, dan verifikasi respons.

Seluruh pengujian dilakukan dalam lingkungan
laboratorium yang terisolasi dan berizin.

## Security Considerations

Kredensial, token API, private key, sertifikat,
dan URL webhook sensitif tidak disertakan
dalam repository publik.

Konfigurasi deployment lengkap dan kredensial
harus disiapkan secara terpisah pada environment lokal.

## References

- [Wazuh Documentation](https://documentation.wazuh.com/)
- [Wazuh Docker](https://github.com/wazuh/wazuh-docker)
- [Shuffle SOAR](https://github.com/Shuffle/Shuffle)
- [Docker Documentation](https://docs.docker.com/)
- [Telegram Bot API](https://core.telegram.org/bots/api)

## Project Information

Academic Project — CLO 3

Focus: SIEM Integration, SOAR Playbook Development,
and Automated Security Response.
EOF
