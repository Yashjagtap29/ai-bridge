#!/bin/sh
# A fresh Fly.io volume mounted at /data is root-owned, but the app runs as
# the unprivileged `node` user and must create its SQLite file there.
# Fix ownership on boot, then drop privileges before starting the app.
set -e
mkdir -p /data
chown node:node /data
exec su-exec node node app.mjs
