#!/bin/bash
set -e
IFS= read -r MANGO_AGENT_API_KEY
export MANGO_AGENT_API_KEY
export PYTHONPATH=/home/vboxuser/mango-agent
export PYTHONDONTWRITEBYTECODE=1
for _ in $(seq 1 60); do
  python3 -c "import socket; socket.create_connection(('127.0.0.1',7897),1)" \
    2>/dev/null && break
  sleep 0.5
done
echo "proxy_wait_done=$(date -u +%FT%TZ)"
cd /home/vboxuser/mango-agent
echo 'jzy137137' | sudo -S -p '' -E \
  python3 -u /tmp/asus_fresh_pipeline_test.py
