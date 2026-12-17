FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    wget \
    curl \
    nano \
    jq \
    ca-certificates \
    openssh-server \
    rsyslog \
    iptables \
    iproute2 \
    iputils-ping \
    procps \
    clamav \
    && rm -rf /var/lib/apt/lists/*

RUN wget -O /tmp/wazuh-agent.deb \
    https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.5-1_amd64.deb

RUN mkdir -p /run/sshd \
    /opt/siem-lab/critical \
    /opt/siem-lab/downloads \
    /opt/siem-lab/quarantine

RUN echo "Application Configuration V1" \
    > /opt/siem-lab/critical/app.conf

RUN chmod 700 /opt/siem-lab/quarantine

COPY entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh

EXPOSE 22

ENTRYPOINT ["/entrypoint.sh"]
