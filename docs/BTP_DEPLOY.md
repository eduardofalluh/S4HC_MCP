# Deploying the SAP S/4HANA Cloud MCP on SAP BTP (for the Claude connector)

What you get, the same as the SAP Cloud ALM connector:
- **One public HTTPS address** for the Claude connector.
- **Sign-in through the connector's own XSUAA instance**, with people's normal login for the subaccount.
- **Who can use the connector:** the BTP role collection "S4 MCP Claude" (or a whole @domain, step 6).
- **Which client's S/4HANA each person may open:** a list per client, or the S4 access file their PM keeps.
- **An audit line for every tool call:** who, which client, which tool, the outcome. Never the content.

The MCP is read-only (GET only): it never changes anything in a client's S/4HANA. Each client's system is
opened with that client's communication user, or, for a client set up for it, with each person's own SAP
account wherever S/4HANA allows that ("Each person signs in to a client's SAP", below).

## Before you start

- **Space Developer** in a Cloud Foundry space of the subaccount (the CALM connector's: PS-Dev CodeGenie Suite, us10).
- **Entitlements on the subaccount:**
  - **Cloud Foundry Runtime:** 512 MB more.
  - **Authorization and Trust Management Service (xsuaa):** plan `application`.
- **This repository on your Mac** with `git` and `bash`, to build the zip. You don't need the cf CLI.
- **Someone who can assign role collections** in the subaccount (a subaccount administrator), for step 6.

## First deployment (BTP cockpit)

1. **Build the zip** from the repository root, on `main` as committed:

   ```bash
   scripts/build_btp_zip.sh
   ```

   It writes `dist/s4-mcp-btp.zip`. It holds only `server.py`, `src/`, `requirements.txt`, `runtime.txt`,
   `Procfile` and `manifest.yml`, from git: never `.env`, `venv` or notes.

2. **Create the connector's sign-in service.** It holds one scope, Claude's return address and nothing secret.
   - Subaccount → Services → Service Marketplace → **Authorization and Trust Management Service** → Create.
   - Plan **application**, runtime **Cloud Foundry**, your space.
   - Instance name **`s4-mcp-claude-auth`**, exactly: the app looks for this name.
   - Parameters: JSON, the content of `deploy/btp/xs-security-claude.json`. Create.

3. **Deploy the app.** Space → Applications → **Deploy Application**.
   - File location: `dist/s4-mcp-btp.zip`.
   - Tick **Use Manifest** and choose `manifest.yml` from the repository (the same as in the zip).
   - Deploy. The manifest names the app `syntax-s4-mcp`, binds `s4-mcp-claude-auth` and sets
     `S4HC_SIGNIN_INSTANCE`, `S4HC_ACCESS_FILE` = `S4 Access.xlsx` and `LOG_LEVEL`.
   - Its address is on the app's Overview page under **Application Routes**. Below, `<route>` is that
     host, e.g. `syntax-s4-mcp.cfapps.us10-001.hana.ondemand.com`.

4. **Check it in a browser:**
   - `https://<route>/.well-known/oauth-protected-resource/mcp` shows `resource` = `https://<route>/mcp`,
     `authorization_servers` = the XSUAA instance and `scopes_supported` = its `.Claude` scope and `openid`.
   - `https://<route>/mcp` answers 401.

   If the app didn't start, its **Logs** page says why. It refuses to start when `s4-mcp-claude-auth`
   isn't bound, or is bound twice ("Not starting: …").

5. **Add the clients.** Application `syntax-s4-mcp` → **User-Provided Variables** → Add Variable, for each
   client, then **Restart** the app. `scripts/btp_set_client.sh --print lutron` lists a client's variable names.

   | Variable | Value |
   |---|---|
   | `S4HC_TENANT_<NAME>_BASE_URL` | the client's API host, `https://<tenant>-api.s4hana.cloud.sap` (the `-api` one) |
   | `S4HC_TENANT_<NAME>_USER` | the communication user of its arrangement(s) |
   | `S4HC_TENANT_<NAME>_PASSWORD` | that user's password |
   | `S4HC_TENANT_<NAME>_ALLOWED_USERS` | optional: emails and / or @domains, comma separated |
   | `S4HC_TENANT_<NAME>_ALLOWED_COMPANY_CODES` | optional: only these company codes |

   - `<NAME>` is the client's short name as in CALM, in capitals: `LUTRON`, `BAUER_AFS`, `NEW_FOUND_GOLD`
     (people then say `lutron`, "Bauer AFS"…).
   - A client serves nobody until it has an `ALLOWED_USERS` list or rows in the S4 access file (step 8).
   - The client side (a communication user on `SAP_COM_0087` and the other arrangements) is in
     `docs/CONNECTION_INPUTS.md`, "Tenant-side prerequisites".
   - Anyone with Space Developer in this space can read these variables: keep that role to the admins.
   - With the cf CLI, `scripts/btp_set_client.sh` does this, with the password typed at a hidden prompt.

6. **Let people use the connector.** Security → Role Collections → **S4 MCP Claude** → Edit → Users → add
   them, with the identity provider they log in with (business users).

   To let the whole company in without adding anyone: set the app variable `S4HC_CONNECTOR_USERS` =
   `@syntax.com` and restart. Anyone signing in with such an email through the company login then gets in
   without the role. SAP's public login (the Default identity provider) never does, since anyone can
   register an account there. Any other identity provider the subaccount trusts counts as a company login,
   so keep that list to the company's own. Which clients each person may open is still steps 5 and 8.

7. **The connector's client ID and secret, for the Claude organization admin.** Do this with them on a screen
   share, so the secret goes straight into the connector dialog and nowhere else.
   - Service instance `s4-mcp-claude-auth` → **Service Keys** → Create.
   - Name `claude-connector`, parameters JSON: `{"credential-type": "binding-secret"}`. Create, then View:
     `clientid` and `clientsecret`.

8. **The S4 access file** (recommended, so PMs keep the lists). Same SharePoint site and same Graph app as
   the CALM connector: the app already has read on that site, so nothing new is granted.
   - In that site's Documents library, add **`S4 Access.xlsx`**: columns **Client**, **Email**, and
     optionally **Until** (empty = no end date, a past date = no access). Share it with the PMs (Can edit).
   - A row counts only for the client it names, as on the server: `lutron`, or "Bauer AFS" for `bauer_afs`.
   - App variables, then restart (the same values as CALM's `CALM_GRAPH_*` and `CALM_ACCESS_SITE`):
     `S4HC_GRAPH_TENANT_ID`, `S4HC_GRAPH_CLIENT_ID`, `S4HC_GRAPH_CLIENT_SECRET`, and `S4HC_ACCESS_SITE` = the
     site's address, e.g. `https://<company>.sharepoint.com/sites/SAPCloudALMAccess`.
   - Changes to the file apply within 5 minutes. When it can't be read, nobody gets in by it, people are
     told so, it's tried again after a minute, and the log says why (never anyone's name).
   - The shared file needs the Client column: without it, it lets nobody in (it would otherwise open every
     client to everyone in it).
   - One file per client instead: `S4HC_TENANT_<NAME>_ACCESS_FILE` = `lutron/S4 Access.xlsx` (no Client
     column needed); it wins over `S4HC_ACCESS_FILE` for that client.

9. **The Claude organization admin adds the connector:** claude.ai → Organization settings → Connectors → Add → Custom → Web.
   - Name: SAP S/4HANA Cloud. URL: `https://<route>/mcp`, with `/mcp` at the end.
   - Authentication: sign in now (each user signs in through the server's OAuth flow).
   - **OAuth client: your own client ID and secret**, from step 7, not "Claude's published identity" (CIMD).
     The connector's sign-in (XSUAA) has no client registration and doesn't read CIMD, so that choice
     fails with `registration_endpoint_missing` / `cimd_status: not_advertised`.
   - No request headers: the client ID and secret are never sent as headers (`x-client-id`, …).
   - These sign-in settings can't be edited later. To change them, remove the connector and add it again.

10. **Test alone first.** Connect, sign in, then ask Claude:
    - "run s4hc_health": it lists the clients you may use (`tenants`).
    - "run s4hc_health for tenant lutron with live=true": it reads one row from each service of that client.

## Each person signs in to a client's SAP (optional, per client)

Then the client's S/4HANA sees each person, not the communication user, for what S/4HANA allows: journal
entry items (actuals, company codes), G/L accounts and G/L line items (`SAP_COM_0241`). Cost and profit center
names and plan data are still read with the client's communication user (`SAP_COM_0087` has no OAuth).

1. **The client's SAP administrator** (apps Communication Systems, Communication Arrangements), as done on
   Gamma (`docs/AUTHENTICATION.md`, `user_token` setup), with these differences:
   - a communication system of its own, e.g. `Z_S4_MCP_CONNECTOR`, whose OAuth 2.0 client settings have the
     redirect `https://<route>/signin/callback`;
   - an inbound user with authentication OAuth 2.0, a public client (authorization code + PKCE, no secret),
     e.g. `S4_MCP_CONNECTOR`;
   - an arrangement on `SAP_COM_0241` with that system and user.
   Each person needs their own S/4HANA user with the business roles the APIs check.
2. **The connector's sign-in instance** knows the return address: instance `s4-mcp-claude-auth` → Update →
   parameters: the content of `deploy/btp/xs-security-claude.json`. It lists
   `https://syntax-s4-mcp.cfapps.us10-001.hana.ondemand.com/signin/callback`: if `<route>` is another host,
   change that line first. Once per connector, not per client.
3. **App variable** `S4HC_TENANT_<NAME>_SIGNIN_CLIENT_ID` = the inbound user's name, then Restart. The
   communication user's variables stay: they read the names and plan data.
   Optional: `S4HC_TENANT_<NAME>_SIGNIN_SCOPES` (default the three services' `<SERVICE>_0001`),
   `S4HC_TENANT_<NAME>_SIGNIN_AUTHORIZE_URL` and `S4HC_TENANT_<NAME>_SIGNIN_TOKEN_URL` (default from the API host).
4. **What a person sees:** the first time they use that client, Claude shows a sign-in link. It opens the
   connector's sign-in (usually no prompt), then the client's SAP login; then "Signed in", and they ask
   Claude again. A link works 10 minutes, once, and only for the person it was made for.
5. **Keep one instance** (the manifest has `instances: 1`): sign-ins are kept in the app's memory, so a
   restart or a new deployment means people sign in again, and a second instance wouldn't know them.

## A private cloud (RISE) or on-premise client

Such a client is reached through a BTP destination, normally OnPremise through the client's Cloud Connector,
instead of a public cloud `-api` host and password. The same six OData services are used; on private cloud all
of them can run as each person.

1. **Once for the connector:** in space `mcp`, create a `destination` (plan lite) and a `connectivity` (plan lite)
   instance and bind both to `syntax-s4-mcp` (Instances → Create, then the app's Service Bindings). You need
   Destination Administrator and Cloud Connector Administrator on the subaccount.
2. **The client's Basis team:**
   - installs a Cloud Connector and connects it to this subaccount with its own Location ID, exposing the
     system's `/sap/opu/odata/sap/` (ideally only the six service paths below);
   - activates the services in `/IWFND/MAINT_SERVICE` (system alias LOCAL): `API_JOURNALENTRYITEMBASIC_SRV`,
     `API_COSTCENTER_SRV`, `API_PROFITCENTER_SRV`, `API_GLACCOUNTINCHARTOFACCOUNTS_SRV`, `API_GLACCOUNTLINEITEM`,
     `API_FINPLANNINGENTRYITEM_SRV`;
   - for one shared user: a technical user with a role holding `S_SERVICE` for them and the finance display
     authorizations;
   - for each person as themselves (principal propagation): named users with that role whose e-mail matches
     their Syntax login, the Cloud Connector's CA trusted in STRUST, `login/certificate_mapping_rulebased = 1`
     and a CERTRULE rule mapping the certificate to the user, and the Cloud Connector's principal propagation
     set up for the subaccount.
3. **A BTP destination** (Connectivity → Destinations): URL `http://<virtual host>:<port>` (http, the Cloud
   Connector encrypts the tunnel), Proxy Type `OnPremise`, Location ID if any, property `sap-client` if needed, and
   - shared user: Authentication `BasicAuthentication` with the technical user, or
   - each person: Authentication `PrincipalPropagation`.
4. **App variables, then Restart** (no BASE_URL, USER or PASSWORD for this client; the destination holds them):

   | Variable | Value |
   |---|---|
   | `S4HC_TENANT_<NAME>_DESTINATION` | the shared-user destination's name, or |
   | `S4HC_TENANT_<NAME>_USER_DESTINATION` | the principal propagation destination's name (set only one) |
   | `S4HC_TENANT_<NAME>_ALLOWED_USERS` | as for any client (or the S4 access file) |

5. **Test:** "run s4hc_health for tenant <name> with live=true". A failing service says whether the SAP user lacks
   the authorization or the service isn't active / exposed.

With a shared user, SAP can't tell people apart: the list (or access file) and `ALLOWED_COMPANY_CODES` are then
the only separation. With `USER_DESTINATION` nothing ever falls back to a shared user.

## ABAP development tools (a second connector)

The same code can serve ABAP Development Tools (ADT) instead of, or next to, the finance tools: set
`S4HC_TOOLSETS` = `abap` (or `finance,abap`; default `finance`). Phase 1 is read-only: `abap_search_objects`,
`abap_get_source` (classes and their includes, interfaces, programs, includes, function groups and modules, CDS
views, behavior and service definitions, metadata extensions, access controls, tables, structures) and
`abap_get_package`. Analysis, which changes nothing: `abap_where_used`, `abap_syntax_check` (saved source or new
source before saving), `abap_run_atc`, `abap_run_unit_tests`, `abap_inactive_objects`, `abap_system_info`,
`abap_get_metadata` (domains, data elements, message classes, text elements, service bindings, enhancement
implementations), `abap_list_transports`, `abap_get_transport`, `abap_object_dependencies` (a CDS view's
data sources and associations, or another object's related objects), `abap_transaction` (its program from TSTC
only where data preview is on) and `abap_type_info`.

- **Run it as its own app and connector**, e.g. `syntax-abap-mcp` with its own XSUAA instance and role collection,
  so people who only need finance data don't get the ABAP tools (and later, write access). Same steps as above with
  another app name, instance name and route; add `S4HC_TOOLSETS: abap` to that app's manifest `env`.
- **Each developer as their own SAP user, always.** On the connector the ABAP tools only open a client set up with
  `S4HC_TENANT_<NAME>_USER_DESTINATION` (principal propagation, see "A private cloud (RISE) or on-premise client");
  a communication user or a shared destination is refused. The client's Cloud Connector must also expose
  `/sap/bc/adt`, and each developer needs ADT authorizations (`S_DEVELOP` display, `S_ADT_RES`, `S_RFC` for ADT).
- **Each person's own SAP user over a shared destination (recommended where there's no principal propagation).**
  Where the client only has a destination with one technical user (e.g. `SAP_BACKEND` as `ZCODEGENIE`), set
  `S4HC_TENANT_<NAME>_DESTINATION` to it and `S4HC_TENANT_<NAME>_PERSONAL_LOGIN=true`. The destination is then
  only the route (host, Cloud Connector, sap-client); its user is never sent. The first call gives each person a
  link: after the connector checks it's them, they type their own SAP user and password on that page (never in
  chat). One test logon; 5 tries per 15 minutes, because wrong passwords lock SAP users. Logins are kept
  encrypted in the app's memory, per person, until 12 hours unused, a 401 from SAP, or a restart. Reads and changes
  then run as that person (changes still need `S4HC_ABAP_WRITES` and the client's `ABAP_WRITES`), and SAP's own
  authorizations decide. Works for developers and functional consultants alike.
- **Reads through a shared destination (CodeGenie's pattern), opt-in.** Where the client only has a destination
  with one technical user (e.g. `SAP_BACKEND` as `ZCODEGENIE`), set `S4HC_TENANT_<NAME>_DESTINATION` to it and
  `S4HC_TENANT_<NAME>_ABAP_SHARED_READS=true`: search, read source and packages then work for everyone allowed on
  the client. SAP sees the shared user; the app's audit line names each person. Changes never go through it.
- **Public cloud** (S/4HANA Cloud Public Edition) is not supported yet: ADT there accepts only a developer's own
  login on the development tenant, and a hosted route for it is unproven.
- **Changing code (phase 2), off by default.** Two tools change a client's system: `abap_update_source` (lock,
  save the source, unlock, then activate) and `abap_activate`. They exist only when the app sets
  `S4HC_ABAP_WRITES=true`, and they open only a client that has both `USER_DESTINATION` and
  `S4HC_TENANT_<NAME>_ABAP_WRITES=true`, on any deployment, not only the connector (a communication user, a shared
  destination or header credentials never write). Set it on development systems only, never on QAS or production. SAP
  still decides: the developer needs `S_DEVELOP` change authorization, and a transportable object goes on the
  transport its lock names (a different `transport` argument is refused, nothing saved).
  The audit line names the object and transport, never the source. With the same gates: `abap_create_object`
  (programs, includes, classes, interfaces, function groups and modules, CDS views, access controls, metadata
  extensions, behavior and service definitions, tables, structures, message classes, packages; optional first
  source), `abap_edit_source` (replace exact text), `abap_create_transport` and `abap_release_transport` (marked
  destructive: Claude asks first). Also `abap_save_domain` and `abap_save_data_element` (create, or replace type,
  length, fixed values, labels), `abap_save_message_class` (all its messages), `abap_save_text_elements`
  (symbols, selection texts, list heading), `abap_create_service_binding` and `abap_publish_service_binding`
  (publish or unpublish), `abap_change_package` and `abap_create_badi_implementation`. Their request formats follow
  Eclipse ADT; each is checked live on TDD before anyone relies on it. Nothing is ever deleted.
- **Business data (SQL and table preview), off by default.** `abap_execute_sql` (one ABAP SQL SELECT, up to 5000
  rows) and `abap_table_contents` answer only for a client with `S4HC_TENANT_<NAME>_ABAP_DATA_PREVIEW=true`, as the
  person (SAP's table authorizations apply). Neither SQL nor rows are logged; the audit line names the table.
- **ABAP Unit** runs the tests' code, so `abap_run_unit_tests` needs the same switches as changes.
- Not verified live yet.

## Day to day

| Task | How |
|---|---|
| Add a client, change its user or password, or who may use it | Its `S4HC_TENANT_<NAME>_*` variables (step 5), then Restart |
| Let a client's PM manage who may use it | Rows in `S4 Access.xlsx` (step 8): nothing to restart |
| Remove a client | Delete its `S4HC_TENANT_<NAME>_*` variables, then Restart |
| Let someone use the connector at all | Add them to the role collection S4 MCP Claude, or their @domain to `S4HC_CONNECTOR_USERS` |
| See who used which client | The app's Logs, lines starting `AUDIT user=` |
| Deploy a new version | `git pull`, `scripts/build_btp_zip.sh`, then Deploy Application again with the same zip and manifest. When tool descriptions changed, people reconnect the connector. |
| Cut everyone off | Delete the service key from step 7. Sign-ins already issued keep working until they expire. |
| Cut one person off | Remove them from the role collection, the client lists and the access file. Their current sign-in lasts until it expires. |

## Good to know

- **Nothing is written to a client's S/4HANA**, so there is nothing to stamp with the person's name: the
  audit line records who read what.
- **Per-person sign-in to a client's SAP** works only on communication scenarios that allow OAuth 2.0:
  `SAP_COM_0087` (cost centers, plan) doesn't, `SAP_COM_0241` does but lacks the cost center and profit center
  names and plan data (`docs/AUTHENTICATION.md`), so those stay with the communication user. Proven on Gamma
  on 2026-11-05 with the `user_token` mode; through this connector, not yet tested live.
- **Only claude.ai's return address is registered,** so Claude Code in a terminal can't sign in to this connector.
- **GenAI Studio's connection** is a separate deployment and is unaffected: there `tenant` is refused.
- **One instance** is enough. The server keeps no MCP session (stateless HTTP), but per-person sign-ins to a
  client's SAP are kept in memory, so with those keep exactly one.
- **What wasn't tested yet:** a real sign-in with this subaccount's XSUAA, the first cockpit deployment, and a
  real client's S/4HANA through the connector. The tests cover the code with generated keys, a fake
  Microsoft Graph, a fake S/4HANA and a stand-in `cf`.
