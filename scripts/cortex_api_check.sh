#!/usr/bin/env bash
# Check that a Cortex API URL and API key work, with read-only calls. Nothing is imported.
#
#   cp test_data/.env.example test_data/.env   # fill in CORTEX_FQDN, CORTEX_API_KEY, CORTEX_AUTH_ID
#   ./scripts/cortex_api_check.sh [env-file]
#
# Sends the same two calls as the integration's Test button, with the same headers:
#   1. GET  /public_api/v1/healthcheck       -> is the API URL right and the tenant available?
#   2. POST /public_api/v1/xql/get_datasets  -> are the API key and key ID accepted?
#
# Prints each HTTP status with Cortex's response. The API key itself is never printed,
# and it is passed to curl through a private temp file so it doesn't show up in `ps`.
set -euo pipefail

ENV_FILE="${1:-test_data/.env}"
if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi
: "${CORTEX_FQDN:?Set CORTEX_FQDN in $ENV_FILE}"
: "${CORTEX_API_KEY:?Set CORTEX_API_KEY in $ENV_FILE}"
: "${CORTEX_AUTH_ID:?Set CORTEX_AUTH_ID in $ENV_FILE}"

# Strip Windows line endings and surrounding whitespace, a common copy/paste problem.
trim() { local v="${1//$'\r'/}"; v="${v#"${v%%[![:space:]]*}"}"; printf '%s' "${v%"${v##*[![:space:]]}"}"; }
api_key="$(trim "$CORTEX_API_KEY")"
auth_id="$(trim "$CORTEX_AUTH_ID")"
fqdn="$(trim "$CORTEX_FQDN")"
fqdn="${fqdn#https://}"; fqdn="${fqdn#http://}"; fqdn="${fqdn%%/*}"
base="https://$fqdn"

echo "Cortex API : $base"
echo "Key ID     : $auth_id$([[ "$auth_id" =~ ^[0-9]+$ ]] || echo '   <-- WARNING: key IDs are normally numeric')"
echo "API key    : ${#api_key} characters (not shown)"
echo

hdr="$(mktemp)"; body="$(mktemp)"
trap 'rm -f "$hdr" "$body"' EXIT
chmod 600 "$hdr"
printf 'Authorization: %s\nx-xdr-auth-id: %s\nContent-Type: application/json\nAccept: application/json\n' \
  "$api_key" "$auth_id" > "$hdr"

# request METHOD PATH [JSON-BODY] -> sets $code, prints status
request() {
  local method="$1" path="$2" data="${3:-}"
  local args=(-sS -o "$body" -w '%{http_code}' --max-time 60 -X "$method" -H "@$hdr")
  [[ -n "$data" ]] && args+=(--data "$data")
  code="$(curl "${args[@]}" "$base$path")" || code="000"
  echo "  HTTP $code"
}

show_body() { [[ -s "$body" ]] && echo "  Response: $(head -c 1500 "$body" | tr '\n' ' ')"; return 0; }

failed=0

echo "1) GET  $base/public_api/v1/healthcheck"
request GET "/public_api/v1/healthcheck"
show_body
case "$code" in
  200) echo "  => OK: API URL is right and the tenant is available." ;;
  000) echo "  => Could not connect. Check CORTEX_FQDN and network access."; failed=1 ;;
  *)   echo "  => Unexpected status; check CORTEX_FQDN."; failed=1 ;;
esac
echo

echo "2) POST $base/public_api/v1/xql/get_datasets"
request POST "/public_api/v1/xql/get_datasets" '{}'
case "$code" in
  200)
    # Summarise instead of dumping hundreds of datasets.
    python3 - "$body" <<'PY' || show_body
import json, sys
reply = json.load(open(sys.argv[1])).get("reply", [])
names = [d.get("Dataset Name") for d in reply if isinstance(d, dict)]
print(f"  {len(names)} dataset(s): {', '.join(map(str, names[:8]))}{', ...' if len(names) > 8 else ''}")
PY
    echo "  => OK: API key and key ID are accepted." ;;
  401) show_body; echo "  => Key not accepted: wrong key or key ID, an Advanced key, or the key expired or was revoked."; failed=1 ;;
  000) echo "  => Could not connect."; failed=1 ;;
  *)   show_body; echo "  => Unexpected status; see the response above."; failed=1 ;;
esac
echo

if [[ $failed -eq 0 ]]; then
  echo "Both checks passed: the Cortex URL and API key work."
else
  echo "A check failed; see above."
fi
exit $failed
