#!/usr/bin/env bash
# Add, change or remove a client's SAP S/4HANA Cloud on the BTP deployment of the S4 MCP.
#   scripts/btp_set_client.sh               add or change a client with the cf CLI (Enter keeps a current value)
#   scripts/btp_set_client.sh --remove X    remove client X (cf CLI)
#   scripts/btp_set_client.sh --print X     list the app variables to type into the BTP cockpit for client X
#                                           (no cf CLI needed; prints names only, never a value)
# The password is typed at a hidden prompt: never into a chat, a file or your shell history.
set -euo pipefail
APP="${S4_MCP_APP:-syntax-s4-mcp}"
FIELDS="BASE_URL USER PASSWORD ALLOWED_USERS ACCESS_FILE ALLOWED_COMPANY_CODES"

upper() { printf '%s' "$1" | tr '[:lower:]-' '[:upper:]_'; }
check_name() { [[ "$1" =~ ^[A-Z0-9][A-Z0-9_]{1,39}$ ]] || { echo "Name: letters, digits and _ only, as in CALM (e.g. lutron, bauer_afs)."; exit 1; }; }

if [ "${1:-}" = "--print" ]; then
  NAME=$(upper "${2:-}"); check_name "$NAME"
  cat <<TXT
In the BTP cockpit: your space > Applications > $APP > User-Provided Variables > Add Variable.
Type each value there yourself, then restart the app.

  S4HC_TENANT_${NAME}_BASE_URL       the client's API host: https://<tenant>-api.s4hana.cloud.sap
  S4HC_TENANT_${NAME}_USER           the communication user of its arrangement(s)
  S4HC_TENANT_${NAME}_PASSWORD       that user's password
  S4HC_TENANT_${NAME}_ALLOWED_USERS  optional: emails and/or @domains, comma separated
                                     (people in the S4 access file on a "$(printf '%s' "$NAME" | tr '[:upper:]' '[:lower:]')" row get in too)
  S4HC_TENANT_${NAME}_ALLOWED_COMPANY_CODES  optional: limit it to these company codes, comma separated
TXT
  exit 0
fi

command -v cf >/dev/null || { echo "No cf CLI here. Run: scripts/btp_set_client.sh --print <client> and type the values in the BTP cockpit."; exit 1; }

if [ "${1:-}" = "--remove" ]; then
  NAME=$(upper "${2:-}"); check_name "$NAME"
  for f in $FIELDS; do cf unset-env "$APP" "S4HC_TENANT_${NAME}_$f" >/dev/null; done
  cf restart "$APP" --strategy rolling >/dev/null
  echo "Removed ${NAME}. Nobody can open its S/4HANA through the connector any more."
  exit 0
fi

echo "Leave a value empty to keep what is set now (a new client needs the first three, and a list or an S4 access file row)."
read -rp "Client short name, as in CALM (e.g. lutron): " name
NAME=$(upper "$name"); check_name "$NAME"
read -rp "API host (https://<tenant>-api.s4hana.cloud.sap): " url
read -rp "Communication user: " user
read -rsp "Its password (typing is hidden): " password; echo
read -rp "Who may use it (emails and/or @domains, comma separated; Enter for none when the S4 access file lists them): " users
read -rp "Limit to company codes (comma separated; Enter for no limit): " codes || codes=""

[ -z "$url" ] || [[ "$url" =~ ^https://[a-z0-9][a-z0-9.-]*-api\.s4hana\.cloud\.sap$ ]] || { echo "API host: the -api address, e.g. https://my123456-api.s4hana.cloud.sap"; exit 1; }
[ -z "$user" ] || [[ "$user" =~ ^[A-Za-z0-9_.@-]{1,64}$ ]] || { echo "Communication user: letters, digits and _ . @ - only."; exit 1; }
[ -z "$codes" ] || [[ "$codes" =~ ^[A-Za-z0-9]+([[:space:]]*,[[:space:]]*[A-Za-z0-9]+)*$ ]] || { echo "Company codes: e.g. 1710, 1720"; exit 1; }

changed=0
set_var() {
  if [ -n "$2" ]; then
    cf set-env "$APP" "S4HC_TENANT_${NAME}_$1" "$2" >/dev/null
    echo "  set S4HC_TENANT_${NAME}_$1"
    changed=1
  fi
}
set_var BASE_URL "$url"
set_var USER "$user"
set_var PASSWORD "$password"
set_var ALLOWED_USERS "$users"
set_var ALLOWED_COMPANY_CODES "$codes"
unset password
[ "$changed" = 1 ] || { echo "Nothing to change."; exit 0; }
cf restart "$APP" --strategy rolling >/dev/null
echo "Done: ${NAME} is live. In Claude, ask: check SAP S/4HANA Cloud tenant $(printf '%s' "$NAME" | tr '[:upper:]' '[:lower:]')"
