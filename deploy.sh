#!/bin/bash
# Deploy the working tree to the VPS: copy the code to /opt/ymmy, rebuild the
# image and restart both containers. The server's .env and storage/ are untouched.
#
#   DEPLOY_SSH="-i ~/.ssh/key user@host" ./deploy.sh
set -euo pipefail
cd "$(dirname "$0")"

: "${DEPLOY_SSH:?set DEPLOY_SSH to the ssh arguments for the server, e.g. -i ~/.ssh/key user@host}"

tar -cz \
    --exclude=.git --exclude=.venv --exclude=.env --exclude='*.db' --exclude='*.db-*' \
    --exclude=.tailwind --exclude=__pycache__ --exclude=.pytest_cache \
    --exclude=static/css/tailwind.css --exclude=audio --exclude=storage \
    . | ssh $DEPLOY_SSH 'set -e
        sudo tar -xz -C /opt/ymmy --no-same-owner
        cd /opt/ymmy
        sudo docker compose up -d --build 2>&1 | tail -3
        sudo docker image prune -f >/dev/null'

echo "✅ Deployed"
