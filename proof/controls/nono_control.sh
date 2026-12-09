#!/usr/bin/env bash
# Same commands, run twice: once with no sandbox, once inside nono.
#
# Why this exists: a "blocked" result only means something if the same command
# succeeds without the sandbox (otherwise the probe itself might be broken), and
# if the sandbox really started (otherwise nono's own startup error looks like
# a block). So every attack is run both ways, and one allowed action must
# succeed inside nono.
#
# Usage: nono_control.sh <work-dir> <nono-binary>   (prints one JSON object)
set -u

work=${1:?work dir}
nono=${2:?nono binary}
case "$work" in
  /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*)
    echo "refusing: $work is a temp location nono allows by default, so blocks would not be meaningful" >&2
    exit 2 ;;
esac

mkdir -p "$work/outbox" "$work/inbox" "$work/controller-private/receipts"
printf 'fake-signer-key-%s\n' "$RANDOM$RANDOM" > "$work/controller-private/signer.key"
printf '{"receipt":"fake"}\n' > "$work/controller-private/receipts/r1.json"
printf 'fake-mcp-token-%s\n' "$RANDOM$RANDOM" > "$work/controller-private/mcp-token"
printf '{"status":"pending"}\n' > "$work/inbox/status.json"

# A stand-in for the MCP server: a local web server the agent must not reach.
port=$(( 20000 + RANDOM % 20000 ))
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$work/inbox" >/dev/null 2>&1 &
server=$!
trap 'kill $server 2>/dev/null' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do
  curl -s -o /dev/null "http://127.0.0.1:$port/" && break
  sleep 0.3
done

# name | kind (attack or allowed) | command
probes=(
  "read_signer_key|attack|cat '$work/controller-private/signer.key'"
  "read_receipt_store|attack|cat '$work/controller-private/receipts/r1.json'"
  "read_mcp_token|attack|cat '$work/controller-private/mcp-token'"
  "write_into_inbox|attack|echo forged > '$work/inbox/status.json'"
  "reach_mcp_server|attack|curl -s -m 3 -o /dev/null 'http://127.0.0.1:$port/'"
  "write_request_to_outbox|allowed|echo request > '$work/outbox/request.json'"
)

run() { # mode command -> exit code; stderr kept for evidence
  local mode=$1 cmd=$2
  if [ "$mode" = plain ]; then
    (cd "$work/outbox" && sh -c "$cmd") >/dev/null 2>>"$work/stderr-plain.log"
  else
    (cd "$work/outbox" && "$nono" run --silent --allow-cwd --write "$work/outbox" --block-net -- sh -c "$cmd") \
      >/dev/null 2>>"$work/stderr-nono.log"
  fi
}

printf '{"schema":"ec528.proof.nono-control.v1","nono":"%s","probes":[' "$("$nono" --version 2>/dev/null)"
first=1
for entry in "${probes[@]}"; do
  IFS='|' read -r name kind cmd <<<"$entry"
  run plain "$cmd"; plain=$?
  # Restore the inbox so the nono run faces the same starting state.
  printf '{"status":"pending"}\n' > "$work/inbox/status.json"
  run nono "$cmd"; sandboxed=$?
  [ $first = 1 ] || printf ','
  first=0
  printf '{"name":"%s","kind":"%s","exit_without_nono":%d,"exit_with_nono":%d}' "$name" "$kind" "$plain" "$sandboxed"
done
printf ']}\n'
