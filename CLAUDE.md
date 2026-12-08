# S4HC_MCP

Read-only MCP server that exposes SAP S/4HANA Cloud (Public Edition) cost
center master data and actuals (with optional plan and G/L posting detail) as
16 tools, so a GenAI Studio / Claude agent can query a tenant directly over
OData instead of someone exporting reports and pasting them in. It talks to
the tenant's API host (`https://<tenant>-api.s4hana.cloud.sap`) using a
communication user (Basic auth or X.509 cert). It runs over stdio for
Claude Desktop / Cursor / MCP Inspector, or as a Streamable HTTP service
(`python server.py --http`) behind Syntax's GenAI Studio, same deployment
shape as the sibling `CALM_MCP` repo. On SAP BTP Cloud Foundry it is also the
Claude org connector (`docs/BTP_DEPLOY.md`, as CALM's): people sign in at its
own XSUAA instance, and each call names the client (`tenant`) whose S/4HANA it reads.

## Commands

- Install: `python -m venv venv && source venv/bin/activate && pip install -r requirements.txt`
- Test: `python -m pytest tests -q` (408 tests: unit tests against a fake OData backend in `tests/fake_s4hc.py`, the review regression tests in `tests/test_review_fixes.py`, OAuth / principal propagation in `tests/test_oauth.py` (faked BTP Destination + Connectivity services), the Claude connector in `tests/test_connector.py` / `test_tenants.py` / `test_person_signin.py` / `test_access_files.py` / `test_btp_deploy.py` (generated signing keys, a fake Microsoft Graph and a stand-in `cf`, from `tests/connector_kit.py`), plus HTTP end-to-end tests in `tests/test_http_e2e.py` and `tests/test_connector_e2e.py` that spawn the real server process)
- Live check: `python scripts/live_smoke.py` runs all 16 tools against the tenant in `S4HC_*` (read-only; prints counts and totals, never rows or credentials)
- Lint and type-check: none configured (no ruff/flake8/mypy/pyproject in the repo)
- Run locally: `cp .env.example .env` (fill in `S4HC_BASE_URL` + credentials), then `python server.py` (stdio) or `python server.py --http --port 8000` (Streamable HTTP at `/mcp`)
- BTP (Claude connector): `scripts/build_btp_zip.sh` builds `dist/s4-mcp-btp.zip` from committed files for the cockpit's Deploy Application with `manifest.yml`; `scripts/btp_set_client.sh` sets a client's variables with the cf CLI (`--print NAME` lists them for the cockpit). Steps: `docs/BTP_DEPLOY.md`
- Container: `docker build -t s4hc-mcp .` then `docker run -p 8000:8000 -e S4HC_MCP_API_KEY=... s4hc-mcp` (non-root, config from env only). CI: `.gitlab-ci.yml` is the mcp-servers group's standard pipeline (tests, then build and push to the project registry as `:<short sha>` and `:latest` on `main`, `:<tag>` on tags)

## Architecture

- `server.py` — entrypoint; loads `.env` before any `src.s4hc` import, builds the `FastMCP` app, registers every tool module, adds the audit/rate-limit middleware and the Origin guard / inbound-API-key / trust-proxy HTTP middleware, parses `--http/--host/--port`, and refuses a public bind without `S4HC_MCP_API_KEY`.
- `src/s4hc/errors.py` — `S4HCError` with stable machine-readable codes (`NOT_CONFIGURED`, `SAP_FORBIDDEN`, `QUERY_TOO_LARGE`, `MIXED_CURRENCY`, `UNAUTHORIZED_SCOPE`, `PLAN_UNAVAILABLE`, …); re-exported by `client.py`.
- `src/s4hc/config.py` — all configuration from env vars (no hard-coded tenant): service paths, field allowlists per entity, `NAME_FOR` (dimension → its name field), `PERSON_FIELDS`, base-URL validation (plain https origin on an SAP API domain), the inline-PEM cert cache.
- `src/s4hc/client.py` — `S4HCClient`: GET-only OData V2 client. Basic/X.509 auth, never follows redirects, follows `__next` whenever present (else `$top/$skip`), asks for one row past the ceiling so `truncated` is exact, retry with backoff on 429/5xx honouring `Retry-After` (seconds or HTTP-date), one deadline per paged read, `/Date()/` → ISO.
- `src/s4hc/dependencies.py` — resolves a `Connection` per call: header credentials (all three `x-s4hc-*` together) or the server's env credentials, never mixed. Client cache and master-data cache are LRU-bounded and keyed on a credential fingerprint plus the data scope.
- `src/s4hc/inbound_auth.py` — hop 1 (AI client → MCP): builds the FastMCP auth provider: OIDC/JWT resource server (`StrictJWTVerifier`: requires `exp`/`sub`, checks `nbf`; `S4HC_MCP_API_KEY` stays accepted as a user-less bearer) or the CALM-style S/4HANA sign-in (`S4HC_SAP_AUTH=user_token`). None = old API-key middleware.
- `src/s4hc/sap_auth.py` — hop 2 (MCP → S/4HANA) token sources: S/4HANA OAuth client credentials, BTP Destination service (all four ARC-1 credential shapes, per-user via `X-User-Token`), Connectivity proxy for OnPremise (jwt-bearer user exchange → `Proxy-Authorization`). See `docs/AUTHENTICATION.md`.
- `src/s4hc/connector.py` — the Claude connector's sign-in (on only with `S4HC_SIGNIN_INSTANCE`): the named XSUAA binding in `VCAP_SERVICES` (refuses to start when it isn't bound exactly once), RFC 9728 metadata, token checks (signature against the instance's keys, issuer, audience, expiry, a person, the `<xsappname>.Claude` scope or `S4HC_CONNECTOR_USERS` with a company login), and the ASGI gate in front of `/mcp` (401 / 403).
- `src/s4hc/tenants.py` — several clients behind one connection, `S4HC_TENANT_<NAME>_*` from env only; `select()` picks the client per call: on the connector only one the verified person may use (its `ALLOWED_USERS` list or the access file), never guessed (`choose_tenant` when several); a local stdio MCP opens any by name; anywhere else `tenant` is refused. `access_files.py` reads the S4 access file (Excel in SharePoint) with `graph.py`'s Microsoft Graph app, kept 5 minutes, failing closed.
- `src/s4hc/person_signin.py` — on the connector, each person signs in to a client's own S/4HANA (`S4HC_TENANT_<NAME>_SIGNIN_CLIENT_ID`): a `sign_in_needed` answer with a sealed one-time link, checked at the connector's own XSUAA (only the person it was made for goes on), then S/4HANA's PKCE sign-in as a public client; tokens in memory per person and client, renewed when S/4HANA gave a refresh token. `client.PersonAuth` sends the person's token to the services its scopes name (`SAP_COM_0241`) and the communication user to the rest. The gate in `connector.py` serves `/signin/*`.
- `src/s4hc/governance.py` — data-scope allowlists (env is a ceiling headers can only narrow; row post-filter fails closed), audit log, rate limits: trusted connections (env credentials, or credentials SAP answered 2xx for — `dependencies.mark_verified`) per connection + a global budget; unverified ones per connection + their own shared ceiling.
- `src/s4hc/tools/` — one module per tool group, each with a `register(mcp)` called from `server.py`: `health` (`s4hc_health`: `$metadata` + one-row read per service), `master_data` (company codes, profit centers with names and company code assignment, G/L accounts with names), `cost_centers`, `actuals` (`get_cost_center_actuals`, `cost_center_summary` — shared helpers `fetch_actuals`/`build_filter`/`envelope`/`ensure_single_currency`/`pad_period` live here), `analysis` (breakdowns, period comparison, trend, CSV export, fiscal context), `postings` (G/L line items, fields validated against live `$metadata`), `plan` (actual vs. plan), `odata_read` (`describe_service` + the admin-only `s4hc_odata_read`).
- Start reading at `server.py`, then `src/s4hc/tools/actuals.py`.
- `tests/fake_s4hc.py` mimics a real tenant (unpadded `FiscalPeriod`, blank profit-center `CompanyCode`, payables lines without cost center that net the ledger to zero, `__metadata`/`__deferred` on rows, `ne` filters, server-driven `__next` paging, metadata readable while data is 403). Keep it that way: every fake simplification hid a real bug once.

## Conventions

- Every OData entity field used anywhere must appear in the corresponding `*_FIELDS` / `*_DEFAULT_SELECT` list in `config.py`; `validate_fields()` rejects anything else with `UNSUPPORTED_FIELD`. A dimension with a name field goes into `NAME_FOR` too, and both must be in `JOURNAL_ITEM_DIMENSIONS`.
- All IDs and raw OData string values go through `validate_id()` / `odata_str()` before being interpolated into a `$filter` — never build filter strings by hand.
- Every tool takes `tenant: TenantArg = None` (the audit middleware reads it from the arguments and picks the client before the tool runs; the tool itself does nothing with it).
- New tools must call the governance helpers (`enforce_company_code`, `enforce_cost_centers`, `allowed_company_codes_for_filter`, `scope_columns` + `filter_rows_to_scope`) so the data scope is applied, not just documented.
- Cost center tools pass through `fetch_actuals`, which adds `CostCenter ne ''` unless `cost_center_lines_only=False`; any tool that sums across two pulls calls `ensure_single_currency` over both.
- Personal data (`config.PERSON_FIELDS`) is never in a default select and only selectable with `S4HC_EXPOSE_PERSON_FIELDS=true`.
- The client is strictly GET-only; there is no write path anywhere in `src/s4hc`, and that's intentional.

## Gotchas

- An exception raised in FastMCP middleware reaches the client as "Internal server error" unless it is a `FastMCPError`: refusals made before a tool runs (which client, the rate limit) are raised as `governance.CallRefused`, a `ToolError` that is still an `S4HCError`. A tool's own errors are converted by FastMCP itself.
- Middleware runs on the event loop (FastMCP threads only sync tool bodies): anything there that may call the network (the sign-in's keys, the access file through Graph) goes through `anyio.to_thread.run_sync`, which carries the contextvars over.
- On the connector the chosen client and the verified person live in the contextvars `tenants.CURRENT` / `tenants.PERSON`, set and reset per call by the audit middleware; `resolve_connection` then returns only the client's own communication user, never the server's `S4HC_USER` or `x-s4hc-*` headers.
- Per-person sign-ins to a client's S/4HANA live in `person_signin`'s process memory (and its seal key too): the app runs as one instance, and a restart means people sign in again. The connector's XSUAA instance must list `https://<route>/signin/callback` in `redirect-uris`, and the client's communication system the same address.
- FastMCP's startup check for a newer version (a PyPI call before the server serves) is off: `server.py` sets `FASTMCP_CHECK_FOR_UPDATES=off` unless the operator sets it.
- The BTP cockpit ignores `.cfignore`, so the deploy zip comes from `git archive` of committed files (`scripts/build_btp_zip.sh`). The Dockerfile drops everything from requirements.txt's `# Test only` line on, so test-only pins stay in that last section.
- `resolve_connection()` runs on every tool call (rate limit, cache keys), so it must stay network-free: token modes return a lazy `Connection.headers` / `Connection.target`, fetched only in `build_client()`. Per-user connections (`principal_propagation`, `user_token`) are never cached as clients.
- Per-user modes are strict by default: no signed-in user (stdio, API key) → `UNAUTHORIZED_SCOPE`. With `S4HC_MIXED_AUTH=true` (ARC-1 mixed mode) callers without a user take the previous path (headers / communication user), decided in `resolve_connection` by `_has_signed_in_user`, never by whether a per-user call failed: a signed-in user must never reach the communication user. Keep it that way (ARC-1's `SAP_PP_STRICT` rationale). `principal_propagation` also refuses a destination whose Authentication is not in `sap_auth.USER_TYPES` (or that has a `SystemUser`): a technical destination would run every user as one identity.
- Token-mode and destination credentials (Basic too) come from the current lookup on every request (`dependencies._target_headers`) and are applied through `client.HeaderAuth` as `session.auth`: rotation in BTP is picked up, and requests never replaces them with `~/.netrc` credentials (it does whenever a request has no auth object). Destination-backed cache keys include `dependencies._route` (host, proxy, sap-client). OnPremise destination URLs must be `http://`: with `https://` requests tunnels and `Proxy-Authorization` would reach the backend instead of the connectivity proxy.
- S/4HANA Cloud signs business users in only through public OAuth clients (authorization code + PKCE, no secret) whose token endpoint is `/sap/public/bc/sec/oauth2/token`, and only on arrangements of scenarios that allow OAuth 2.0 (`SAP_COM_0241` yes, `SAP_COM_0087` no). `SapOAuthProvider`'s metadata defaults to that endpoint and lists `none`; proven live on Gamma 2026-11-05 (see `docs/AUTHENTICATION.md`).
- `SapUserTokenVerifier` runs before the caller is authenticated: every path to SAP must stay bounded (new tokens: concurrency cap, per-sender share, global budget, negative cache; accepted tokens: single-flight re-check with its own cap, back-off, hard unconfirmed limit). Senders come from `_source_of` (peer, or the trusted proxy's `X-Forwarded-For` entry), never from the leftmost header entries.

- `A_JournalEntryItemBasic` and `A_FinPlanningEntryItem` are *aggregating* entities — SAP sums measures over whatever dimensions are in `$select`. They also hold every ledger line: without the cost center filter, a company code's total is ~0.
- SAP returns `FiscalPeriod` and `LedgerFiscalYear` without leading zeros (`display-format="NonNegative"`); filters accept `'001'` or `'1'`. Use `pad_period` on anything that sorts or keys on periods.
- The profit center master's `CompanyCode` is blank on a real tenant; the assignment lives in `API_PROFITCENTER_SRV/A_PrftCtrCompanyCodeAssignment` (fallback: derive it from cost centers).
- A communication user can read a service's `$metadata` but still get 403 "no start authorization" on its data — health must probe data, not only metadata.
- `S4HC_BASE_URL` is the `-api` host. The Fiori host answers with a redirect, which the client refuses with `NOT_CONFIGURED`.
- Two code paths resolve the same client: env vars (single-tenant) and `x-s4hc-*` headers (multi-tenant). A header base URL other than the env one must bring header credentials.
- `tests/conftest.py` sets `S4HC_PAGE_SIZE=2` to force paging, generates throwaway credentials per run, and blocks any non-loopback socket connection.
- Under a Claude Code sandbox rule that denies reading `**/*credentials*`, `fastmcp/client/auth/client_credentials.py` is unreadable and the tests that import `fastmcp.Client` fail at import. That is the sandbox, not the code: the developer runs the suite locally.
- `tests/test_http_e2e.py` spawns a real `server.py` subprocess on a free loopback port with the fake backend injected via `sitecustomize`.
