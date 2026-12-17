#!/bin/bash

docker logs --tail 0 --follow endpoint-01 2>&1 |
while IFS= read -r line; do
    case "$line" in
        "Invalid user "*|"Failed password "*|"Accepted password "*|"Accepted publickey "*|"Connection closed by "*)
            docker exec endpoint-01 logger \
                -p authpriv.notice \
                -t sshd -- "$line"
            ;;
    esac
done
