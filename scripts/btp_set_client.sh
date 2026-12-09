#!/usr/bin/env bash
# Add, change or remove a client's SAP S/4HANA Cloud on the BTP deployment of the S4 MCP.
#   scripts/btp_set_client.sh               add or change a client with the cf CLI (Enter keeps a current value)
#   scripts/btp_set_client.sh --remove X    remove client X (cf CLI)
#   scripts/btp_set_client.sh --print X     list the app variables to type into the BTP cockpit for client X
#                                           (no cf CLI needed; prints names only, never a value)
# The password is typed at a hidden prompt: never into a chat, a file or your shell history.
set -euo pipefail
APP="${S4_MCP_APP:-syntax-s4-mcp}"
FIELDS="BASE_URL USER PASSWORD ALLOWED_USERS ACCESS_FILE ALLOWED_COMPANY_CODES ALLOWED_COST_CENTERS LEDGER LANGUAGE CONTROLLING_AREA SIGNIN_CLIENT_ID SIGNIN_SCOPES SIGNIN_AUTHORIZE_URL SIGNIN_TOKEN_URL DESTINATION USER_DESTINATION ABAP_WRITES ABAP_SHARED_READS PERSONAL_LOGIN ABAP_DATA_PREVIEW"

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
  S4HC_TENANT_${NAME}_SIGNIN_CLIENT_ID  optional: each person signs in to its SAP with their own account,
                                     through this OAuth 2.0 public client of its S/4HANA (docs/BTP_DEPLOY.md)

  A private cloud (RISE) or on-premise client, through its Cloud Connector, instead of the first three:
  S4HC_TENANT_${NAME}_DESTINATION       a BTP destination with one SAP user for everyone on its list, or
  S4HC_TENANT_${NAME}_USER_DESTINATION  a BTP destination that signs each person in as themselves
                                     (PrincipalPropagation); set only one of them (docs/BTP_DEPLOY.md)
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

echo "Leave a value empty to keep what is set now; type - to clear an optional one."
echo "A new client needs the first three, and a list or rows in the S4 access file."
read -rp "Client short name, as in CALM (e.g. lutron): " name
NAME=$(upper "$name"); check_name "$NAME"
read -rp "API host (https://<tenant>-api.s4hana.cloud.sap): " url
read -rp "Communication user: " user
read -rsp "Its password (typing is hidden): " password; echo
read -rp "Who may use it (emails and/or @domains, comma separated): " users
read -rp "Limit to company codes (comma separated): " codes
read -rp "A file of its own in the access site instead of the shared one (e.g. lutron/S4 Access.xlsx): " file || file=""
read -rp "People sign in to its SAP themselves: its OAuth 2.0 public client (Enter: no): " signin || signin=""
read -rp "Private cloud / on-premise: BTP destination with one SAP user (Enter: none): " dest || dest=""
read -rp "Private cloud / on-premise: BTP destination for each person's own user (Enter: none): " udest || udest=""

[ -z "$url" ] || [[ "$url" =~ ^https://[a-z0-9][a-z0-9.-]*-api\.s4hana\.(cloud\.sap|ondemand\.com)$ ]] || { echo "API host: the -api address, e.g. https://my123456-api.s4hana.cloud.sap"; exit 1; }
[ -z "$user" ] || [[ "$user" =~ ^[A-Za-z0-9_.@-]{1,64}$ ]] || { echo "Communication user: letters, digits and _ . @ - only."; exit 1; }
[ -z "$users" ] || [ "$users" = "-" ] || [[ "$users" =~ ^[A-Za-z0-9@._+,[:space:]-]+$ ]] || { echo "Who may use it: emails and/or @domains, comma separated."; exit 1; }
[ -z "$codes" ] || [ "$codes" = "-" ] || [[ "$codes" =~ ^[A-Za-z0-9]+([[:space:]]*,[[:space:]]*[A-Za-z0-9]+)*$ ]] || { echo "Company codes: e.g. 1710, 1720"; exit 1; }
[ -z "$file" ] || [ "$file" = "-" ] || { [[ "$file" =~ ^[A-Za-z0-9][A-Za-z0-9\ ._/-]*\.xlsx$ ]] && [[ "$file" != *..* ]]; } || { echo "Access file: its path in the access site, e.g. lutron/S4 Access.xlsx"; exit 1; }
if [ -n "$dest" ] && [ "$dest" != "-" ] && [ -n "$udest" ] && [ "$udest" != "-" ]; then
  echo "Destination: give one of them, the shared-user one or the per-person one, not both."; exit 1
fi
for d in "$dest" "$udest"; do
  [ -z "$d" ] || [ "$d" = "-" ] || [[ "$d" =~ ^[A-Za-z0-9_-]{1,200}$ ]] || { echo "Destination: its name in the BTP subaccount (letters, digits, _ and -)."; exit 1; }
done
[ -z "$signin" ] || [ "$signin" = "-" ] || [[ "$signin" =~ ^[A-Za-z0-9_.@-]{1,128}$ ]] || { echo "Sign-in client: its name in the client's S/4HANA, e.g. S4_MCP_CONNECTOR"; exit 1; }

changed=0
set_var() {
  if [ "$2" = "-" ]; then
    cf unset-env "$APP" "S4HC_TENANT_${NAME}_$1" >/dev/null
    echo "  cleared S4HC_TENANT_${NAME}_$1"
    changed=1
  elif [ -n "$2" ]; then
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
set_var ACCESS_FILE "$file"
set_var SIGNIN_CLIENT_ID "$signin"
set_var DESTINATION "$dest"
set_var USER_DESTINATION "$udest"
unset password
[ "$changed" = 1 ] || { echo "Nothing to change."; exit 0; }
cf restart "$APP" --strategy rolling >/dev/null
echo "Done: ${NAME} is live. In Claude, ask: check SAP S/4HANA Cloud tenant $(printf '%s' "$NAME" | tr '[:upper:]' '[:lower:]')"
