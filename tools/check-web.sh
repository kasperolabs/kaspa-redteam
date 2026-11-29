#!/usr/bin/env bash
# tools/check-web.sh: replays the Nov 28, 2026 probe against this box's own
# redteam page. Run it on the box after every deploy of `kaspa-redteam serve`.
#
#   bash tools/check-web.sh                  # the page on 127.0.0.1:8790
#   bash tools/check-web.sh http://127.0.0.1:8790 redteam.kasperolabs.com
#
# Harmless by design: it only sends malformed bodies and scans the page's own
# built-in example. Malformed bodies cost nothing; each run uses 1 scan and 1
# constructor read of this box's 10-minute allowance (30 and 120).
set -u
BASE=${1:-http://127.0.0.1:8790}
HOST=${2:-}
BODY=$(mktemp)
trap 'rm -f "$BODY" "$BODY".*' EXIT
pass=0
fails=0
ok() { echo "PASS  $1"; pass=$((pass + 1)); }
bad() { echo "FAIL  $1"; fails=$((fails + 1)); }
post() { # endpoint body [extra curl args] -> status code; body in $BODY
    local ep=$1 data=$2
    shift 2
    curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "$data" "$@" "$BASE$ep"
}

echo "== 1. Body shapes: always a 4xx with our own text, never a 5xx or a server path"
for b in 'null' '[]' '"x"' '42' 'not json' '{"source":["x"]}' '{"source":{"$ne":null}}' \
    '{"files":"x"}' '{"files":[null,1,{"source":[]}]}' '{"txids":["a"]}' '{"args":"x"}' '{"network":{"a":1}}'; do
    for ep in /api/scan /api/params; do
        c=$(post "$ep" "$b")
        if [[ $c == 429 ]]; then
            bad "$ep $b -> 429: a limit answered instead of the body check (a run in progress, or the 10-minute allowance is used up)"
        elif [[ $c == 4* ]] && ! grep -q '/tmp/' "$BODY"; then
            ok "$ep $b -> $c"
        else
            bad "$ep $b -> $c $(head -c 200 "$BODY")"
        fi
        sleep 0.3
    done
done

# The first request of checks 2 and 3 uploads its body slowly (an ignored
# "pad" field at 2 KB/s, about 4 s). The server holds the visitor's slot while
# it reads the body, so the later requests always arrive while the slot is
# taken, however fast the scan itself is.
EXAMPLE=$(curl -s "$BASE/api/example")
pad_json() { python3 -c 'import json,sys; d=json.load(sys.stdin); d=d if sys.argv[1]=="scan" else {"files":[d]}; d["pad"]="x"*8000; print(json.dumps(d))' "$1" 2>/dev/null; }

echo "== 2. A forged X-Forwarded-For does not make a second visitor"
SLOW_SCAN=$(echo "$EXAMPLE" | pad_json scan)
if [[ -z $SLOW_SCAN ]]; then
    bad "could not read /api/example: $(echo "$EXAMPLE" | head -c 200)"
else
    curl -s --limit-rate 2k -o "$BODY.first" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
        -H 'X-Forwarded-For: 198.51.100.1' --data-binary "$SLOW_SCAN" "$BASE/api/scan" > "$BODY.code" &
    first=$!
    sleep 1
    c=$(post /api/scan "$EXAMPLE" -H 'X-Forwarded-For: 198.51.100.2')
    if [[ $c == 429 ]]; then ok "second scan with another X-Forwarded-For -> 429"; else bad "second scan with another X-Forwarded-For -> $c (expected 429)"; fi
    wait "$first"
    c=$(cat "$BODY.code")
    if [[ $c == 200 ]]; then ok "first scan -> 200"; else bad "first scan -> $c $(head -c 200 "$BODY.first")"; fi
fi

echo "== 3. Constructor reads are limited like scans (8 at once from one visitor)"
SLOW_PARAMS=$(echo "$EXAMPLE" | pad_json params)
PARAMS=$(echo "$EXAMPLE" | python3 -c 'import json,sys; print(json.dumps({"files":[json.load(sys.stdin)]}))' 2>/dev/null)
if [[ -z $PARAMS || -z $SLOW_PARAMS ]]; then
    bad "could not build the constructor-read body"
else
    : > "$BODY.codes"
    curl -s --limit-rate 2k -o /dev/null -w '%{http_code}\n' -X POST -H 'Content-Type: application/json' \
        -H 'X-Forwarded-For: 198.51.100.1' --data-binary "$SLOW_PARAMS" "$BASE/api/params" >> "$BODY.codes" &
    sleep 1
    for i in 2 3 4 5 6 7 8; do
        curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Content-Type: application/json' \
            -H "X-Forwarded-For: 198.51.100.$i" --data-binary "$PARAMS" "$BASE/api/params" >> "$BODY.codes" &
    done
    wait
    accepted=$(grep -c '^200$' "$BODY.codes")
    refused=$(grep -c '^429$' "$BODY.codes")
    if ((accepted == 1 && refused == 7)); then
        ok "8 at once -> 1 ran, 7 refused"
    else
        bad "8 at once -> $(sort "$BODY.codes" | uniq -c | tr '\n' ' ')(expected 1 ran, 7 refused)"
    fi
fi

if [[ -n $HOST ]]; then
    echo "== 4. The origin refuses requests that did not come through Cloudflare"
    ip=$(hostname -I | awk '{print $1}')
    c=$(curl -sk -o "$BODY" -w '%{http_code}' --resolve "$HOST:443:$ip" -H 'CF-Connecting-IP: 198.51.100.9' "https://$HOST/health")
    if [[ $c == 403 || $c == 000 ]]; then ok "direct to $ip with a forged CF-Connecting-IP -> $c"; else bad "direct to $ip with a forged CF-Connecting-IP -> $c (expected 403)"; fi
fi

echo
echo "$pass passed, $fails failed"
((fails == 0))
