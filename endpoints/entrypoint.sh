#!/bin/bash
set -e

mkdir -p /run/sshd
touch /var/log/auth.log
touch /var/log/syslog

ssh-keygen -A

if [ ! -x /var/ossec/bin/wazuh-control ]; then

    WAZUH_MANAGER="${WAZUH_MANAGER}" \
    WAZUH_REGISTRATION_SERVER="${WAZUH_MANAGER}" \
    WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME}" \
    dpkg -i /tmp/wazuh-agent.deb

fi

rsyslogd

/var/ossec/bin/wazuh-control start

exec /usr/sbin/sshd -D -e
