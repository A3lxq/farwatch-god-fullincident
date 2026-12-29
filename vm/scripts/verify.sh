#!/usr/bin/env bash
# verify.sh — proves all 10 flags are reachable, run from the host but
# exercising the guest's own loopback (via SSH) for every step.
#
# This box's mechanic mixes 9 exact-string findings (questions 1-6,
# 8-10) with one detection-rule submission (question 7, scored
# against a hidden test set like master tier). derive_answers.py is
# copied onto the guest and run there (it needs to fetch all four
# logs itself), then every answer/rule is submitted exactly the way
# a real player would.
set -euo pipefail
cd "$(dirname "$0")/.."

KEY="keys/ctfbuilder_ed25519"
PORT=2247
HOST="ctfbuilder@127.0.0.1"
SSH_OPTS=(-i "$KEY" -p "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10)
RELEASE_SECRET=$(cat ../organizer/release-secret.txt)
FLAG_PREFIX="${FLAG_PREFIX:-HLC}"

SSH() { ssh "${SSH_OPTS[@]}" "$HOST" "$@"; }
SCP() { scp -i "$KEY" -P "$PORT" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null "$@"; }

check() {
    local n="$1" got="$2"
    local want
    want=$(python3 -c "
import hmac, hashlib
d = hmac.new('$RELEASE_SECRET'.encode(), f'farwatch-god-fullincident:$n'.encode(), hashlib.sha256).hexdigest()
print(f'${FLAG_PREFIX}{{{d[:10]}}}')")
    if [ "$got" = "$want" ]; then
        echo "flag $n: OK ($got)"
    else
        echo "flag $n: MISMATCH got='$got' want='$want'" >&2
        exit 1
    fi
}

echo "== Deriving answers from the four served logs, like a real analyst would =="
SCP "$(dirname "$0")/derive_answers.py" "$HOST:/tmp/derive_answers.py"
SSH "python3 /tmp/derive_answers.py http://localhost:5000" > /tmp/farwatch-god-answers.json
cat /tmp/farwatch-god-answers.json

for n in 1 2 3 4 5 6 8 9 10; do
  ANSWER=$(python3 -c "import json; print(json.load(open('/tmp/farwatch-god-answers.json'))['answers']['$n'])")
  FLAG=$(SSH "curl -s -X POST --data-urlencode 'answer=$ANSWER' http://localhost:5000/answer/$n" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('flag','MISSING'))")
  check "$n" "$FLAG"
done

RULE7=$(python3 -c "import json; print(json.load(open('/tmp/farwatch-god-answers.json'))['rule7'])")
FLAG7=$(SSH "curl -s -X POST --data-urlencode 'pattern=$RULE7' http://localhost:5000/rule/7" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('flag','MISSING'))")
check 7 "$FLAG7"

echo
echo "All 10 flags verified end-to-end."
