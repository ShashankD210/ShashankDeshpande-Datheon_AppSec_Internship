#!/bin/sh
set -e
SRC=${1:-/home/claude/bola-guard-nextjs}
rm -rf /tmp/vh/work && mkdir -p /tmp/vh/work
(cd "$SRC" && tar --exclude=.git --exclude=node_modules -cf - .) | (cd /tmp/vh/work && tar xf -)
mkdir -p /tmp/vh/work/node_modules/@prisma
for p in vitest next next-auth server-only; do cp -R /tmp/vh/stubs/$p /tmp/vh/work/node_modules/$p; done
cp -R /tmp/vh/stubs/@prisma/client /tmp/vh/work/node_modules/@prisma/client
ln -s /opt/npm-tools/node_modules/zod /tmp/vh/work/node_modules/zod
