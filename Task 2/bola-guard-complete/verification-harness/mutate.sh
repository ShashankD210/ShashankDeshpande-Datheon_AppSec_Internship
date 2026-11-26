#!/bin/bash
# usage: mutate.sh "<label>" <file> '<sed expr>'
SRC=/home/claude/bola-guard-nextjs
/tmp/vh/setup.sh >/dev/null
sed -i "$3" "/tmp/vh/work/$2"
if cmp -s "/tmp/vh/work/$2" "$SRC/$2"; then echo "!! MUTATION DID NOT APPLY: $1"; exit 2; fi
echo "MUTANT: $1"
cd /tmp/vh/work; red=0; detail=""
for f in $(find . -name '*.test.ts' -not -path './node_modules/*' -not -path './tests/integration/*' | sort); do
  out=$(node --no-warnings /tmp/vh/run.mjs "/tmp/vh/work/${f#./}" 2>&1); rc=$?
  if [ $rc -ne 0 ]; then red=$((red+1)); detail="$detail    $(echo "$out" | grep -c '  FAIL') failing in ${f#./}\n"; fi
done
if [ $red -gt 0 ]; then echo "  KILLED by $red file(s):"; printf "$detail"; else echo "  !! SURVIVED (no test failed)"; fi
