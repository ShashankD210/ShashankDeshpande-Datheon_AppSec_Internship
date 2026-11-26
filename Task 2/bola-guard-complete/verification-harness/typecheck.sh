#!/bin/sh
cd /tmp/vh/work && node /opt/npm-tools/node_modules/typescript/bin/tsc -p /tmp/vh/typecheck/tsconfig.verify.json 2>&1 | head -${1:-60}
