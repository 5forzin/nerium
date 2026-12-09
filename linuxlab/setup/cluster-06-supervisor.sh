#!/bin/bash
set -u
echo "start $(date -Is)"
bash /artifacts/build-supervisor-kernel.sh > /artifacts/supervisor-run.log 2>&1
rc=$?
echo "build-supervisor-kernel.sh exit=$rc"
tail -5 /artifacts/supervisor-run.log | cut -c1-160
cat /artifacts/kernel-build.status /artifacts/kernel-patch-proposal.json /artifacts/kernel-export-comparison.json 2>/dev/null | cut -c1-300
sha256sum /artifacts/kernel-baseline /artifacts/kernel-platform 2>/dev/null
echo "end $(date -Is)"
exit $rc
