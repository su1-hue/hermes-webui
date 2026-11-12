# Hermes — Authentik SSO + Per-User Isolation

Date: 2026-10-31
Scope: Hermes WebUI at `https://12363.vr2.in` (repo `/home/realmont/services/hermes-webui`,
agent `/home/realmont/services/hermes-agent`, upstream `NousResearch/hermes-webui` v0.52.544).

---

## 1. Data inventory (what exists and where it is stored)

### 1.1 Process / runtime

| Item | Value |
|---|---|
| Entry | `bootstrap.py` → `server.py` (Python 3 stdlib `http.server`, no framework) |
| Listen | `0.0.0.0:12363` (Cloudflare tunnel `gx10-01` → `12363.vr2.in`) |
| Service mgmt | `agentia.sh start|stop|status 12363` (registry: `_git_Agentia-OS/agentia.json`, entry `hermes`); auto-boot via user unit `hermes-webui.service` |
| Log | `/tmp/hermes-webui.log` |
| AI provider | local vLLM `agentia-max` at `http://127.0.0.1:45674/v1` (from `~/.hermes/config.yaml`) |
| Gateway | `hermes-gateway.service` on `127.0.0.1:8642` (API key in `~/.hermes/.env`). Chat bridge **off** (`gateway.bridge.enabled: false`) → all chat runs **in-process** per request |

### 1.2 Storage layout (all under `~/.hermes`)

| Data | Location | Profile-scoped? |
|---|---|---|
| Agent home (default user) | `~/.hermes/` | **this is the "default" profile** |
| Named profiles | `~/.hermes/profiles/<name>/` (name must match `^[a-z0-9][a-z0-9_-]{0,63}$`) | yes — one dir per profile |
| Chat sessions + messages | `<profile>/state/` (per-profile state DB, `api/models.py::_active_state_db_path`) | yes |
| Tasks | `<profile>/state/` (same state DB) | yes |
| Memory | `<profile>/memories/` (+ `memory/` files) | yes |
| Workspace (files, uploads, agent file tools) | `<profile>/workspace/` (agent CWD for file/shell tools) | yes |
| Cron / scheduled jobs | `<profile>/cron/` (state DB + `api/crons`) | yes |
| Skills | `<profile>/skills/` | yes |
| Agent config (model, providers) | `<profile>/config.yaml` (fallback `~/.hermes/config.yaml`) | yes |
| CLI sessions (tmux) | `<profile>/cli-sessions/` (tracked via `profile` column in state DB) | yes |
| Kanban board | `<profile>/kanban.db` via `api/kanban_bridge.py` | yes |
| WebUI UI settings | `~/.hermes/webui/settings.json` — **global** (shared UI prefs: theme, language, provider forms). No per-user secrets; accepted as shared, documented |
| WebUI auth sessions | `~/.hermes/webui/.sessions.json` (0600, signed HMAC cookie) | global by design (auth layer) |
| WebUI session sidecars | `~/.hermes/webui/sessions/` | global |

Per-request profile resolution (`api/profiles.py`):
`get_active_profile_name()` → thread-local set by `server.py` from the **signed**
`hermes_profile` cookie (`api/helpers.py::get_profile_cookie`, verified against the
session token when auth is enabled) → else `"default"`.
`get_active_hermes_home()` maps the active profile to its home dir;
`_resolve_profile_home_for_name()` clamps names to the profile-ID regex so cookie
values cannot traverse paths.

### 1.3 API surface

- Single dispatcher: `api/routes.py` `handle_get/handle_post/handle_put/handle_patch/handle_delete`
  (≈35k lines; `if parsed.path == ...` chains).
- Central auth gate: `server.py::do_GET/_handle_write` → `api/auth.py::check_auth_or_close`
  → `check_auth`. Public without auth: `PUBLIC_PATHS` (health, login, `/api/auth/*`,
  `/api/auth/oidc/*`), `/share/*`, `/static/*`, `/session/static/*`.
- Streaming: SSE (`/api/chat/stream`, `/api/sse/...`) and terminal streams are long-lived
  GETs → pass through the same `check_auth` gate. No raw WebSocket upgrades in the WebUI.
- Profile endpoints: `GET /api/profiles`, `POST /api/profiles`, `GET /api/profile/active`,
  `DELETE /api/profiles/<name>` (delete restricted to isolated mode).

### 1.4 Sidebar sections (`static/index.html`) and their storage

| Sidebar item | Data location (per profile) |
|---|---|
| Chats / sessions | state DB `sessions` + `messages` |
| Projects | state DB `projects` |
| Tasks / kanban | `kanban.db` + state DB |
| Scheduled jobs (crons) | `cron/` + state DB |
| Skills | `skills/` |
| Memory | `memories/`, `memory/` |
| Files / workspace | `workspace/` |
| Settings | `config.yaml` (per profile) + global `~/.hermes/webui/settings.json` (UI prefs only) |
| Terminal | tmux sessions under profile home |
| Insights / logs | derived from state DB / `logs/` |
| Outline / command palette / share | state DB or ephemeral |

Everything the sidebar renders is resolved through the active profile's home →
**profile isolation == full sidebar isolation**.

### 1.5 Auth state before this change

- No auth enabled (no password, no passkeys, no OIDC, no trusted headers).
- App binds `0.0.0.0`; only Cloudflare tunnel exposure.
- The upstream code already ships (unused) building blocks:
  - native OIDC code+PKCE flow with JWKS verification, issuer/aud/nonce/exp checks,
    mandatory groups allowlist (`api/auth_oidc.py`);
  - HMAC-signed, **session-bound** profile cookie (`sign_profile_cookie_value` /
    `verify_profile_cookie_value`, `build_profile_cookie`);
  - `bound_profile` on auth sessions + `check_auth` enforcement
    (`trusted_session_allows_active_profile`);
  - per-user profile store (`api/profiles.py::create_profile`).

**Gap:** the OIDC callback created an *anonymous* session — no identity → profile
binding, no admin concept, no auto-redirect, no admin switcher.

---

## 2. Design decisions

1. **User ↔ profile binding at OIDC callback.**
   Identity key = Authentik `sub` (stable); display = email.
   - **`hermes-admins` group member → profile `default`** (owns all legacy data; nothing
     migrated, nothing lost). *Phase 2 (2026-11-12): the old operator-email admin rule
     (`su1@vr2.in`) was removed — group membership is the ONLY admin rule.*
   - Everyone else → profile `<sanitized-email-localpart>-<sha256(sub)[:6]>`,
     auto-created on first login (`create_profile`).
   - Session record: `auth_type=oidc`, `username=email`, `bound_profile=<slug>`,
     `admin=true|false`, `sub`, `groups`.
   - Server sets the **signed** `hermes_profile` cookie bound to the session token.

2. **Enforcement in one place** — `check_auth` (runs on every GET/POST/PUT/PATCH/DELETE,
   including SSE upgrades):
   - no valid session → 302 to `/api/auth/oidc/start?next=…` (pages) or 401 (API);
   - session bound to profile P: active profile must equal P, else 403
     (existing `trusted_session_allows_active_profile` hook);
   - admin sessions (`admin=true`) may address **any** existing profile (switcher);
   - profile cookie must be signed for this session (existing
     `verify_profile_cookie_value`) → header/cookie forgery returns the caller to
     their own profile (unsigned value ignored).
   - The current user always comes from the server session, never client input.

3. **Authentik side** (created via API, not by hand):
   - Application **Hermes**, slug `hermes`; provider OAuth2 **confidential**;
     scopes `openid profile email groups`;
     redirect URI `https://12363.vr2.in/api/auth/oidc/callback` (exact match);
     default self-signed RS256 signing key.
   - Groups `hermes-admins` (operators) and `hermes-users` (regular users).
   - *Phase 2 (2026-11-12): sign-in is **open** — `HERMES_WEBUI_OIDC_ALLOW_ANY=1` makes the
     `groups` allowlist a no-op for *entering* Hermes, so any authenticated Authentik user is
     accepted. `hermes-admins` membership still drives the **admin** role. The native module's
     `allow_claim=groups` / `allow_values=hermes-users,hermes-admins` config is **kept** so OIDC
     stays enabled (empty values would disable it); it only re-activates if `ALLOW_ANY` is set to `0`.*
   - Issuer: `https://12390.vr2.in/application/o/hermes/`

4. **Admin view** (only `hermes-admins` group members — the operator-email rule was removed in Phase 2):
   - `GET /api/admin/users` — user registry (`~/.hermes/webui/users.json`), profile
     list, active profile.
   - `POST /api/admin/switch {profile}` — re-signs the profile cookie for the
     chosen profile; frontend reloads and shows a "Viewing as <user>" banner.
     Non-admins: 403 on all `/api/admin/*`.
   - Every admin cross-profile switch is appended to `~/.hermes/webui/audit.log`
     (JSON lines: ts, actor email, from/to profile).

5. **Infra / proxy:**
   - `HERMES_WEBUI_SECURE=1` → Secure cookies + https redirect URIs (app sits behind
     Cloudflare → cloudflared; tunnel terminates TLS).
   - Only the Hermes service is restarted. No tunnel/Cloudflare changes
     (`12363.vr2.in` already routed).

6. **Legacy data:** stays in profile `default`; admin is bound to it → requirement (g)
   satisfied without a migration.

---

## 3. Env vars (in `services/hermes-webui/.env`, chmod 600)

| Var | Value |
|---|---|
| `HERMES_WEBUI_OIDC_ISSUER` | `https://12390.vr2.in/application/o/hermes/` |
| `HERMES_WEBUI_OIDC_CLIENT_ID` | *(generated by Authentik, in .env only)* |
| `HERMES_WEBUI_OIDC_CLIENT_SECRET` | *(generated by Authentik, in .env only)* |
| `HERMES_WEBUI_OIDC_SCOPES` | `openid profile email groups` |
| `HERMES_WEBUI_OIDC_REDIRECT_URI` | `https://12363.vr2.in/api/auth/oidc/callback` |
| `HERMES_WEBUI_OIDC_ALLOW_CLAIM` | `groups` |
| `HERMES_WEBUI_OIDC_ALLOW_VALUES` | `hermes-users,hermes-admins` |
| `HERMES_WEBUI_SECURE` | `1` |

Session signing key: auto-generated by the WebUI (stored with state dir, 0600).

---

## 4. Files changed / backups

| File | Change | Backup |
|---|---|---|
| `.env` (chmod 600, git-ignored) | OIDC `ISSUER`/`CLIENT_ID`/`CLIENT_SECRET`/`SCOPES`/`REDIRECT_URI`/`ALLOW_CLAIM=groups`/`ALLOW_VALUES` + `HERMES_WEBUI_SECURE=1` | `.env.bak.2026-10-31` |
| `api/routes.py` | OIDC callback identity binding (`sub`/email/groups → admin); auto-create profile on first login; admin-only `/api/admin/users` + `/api/admin/switch` (with audit log); per-user `/api/profiles` visibility (non-admin → bound profile only, `single_profile_mode`); session-visibility guards (cross-profile ID access → 404/409); OIDC auto-redirect in `check_auth` | `api/routes.py.bak.2026-10-31`, `api/routes.py.bak2.2026-11-01` |
| `api/auth.py` | non-admin profile pinning (thread-local) in `ensure_trusted_auth_session`; admin allowance in `trusted_session_allows_active_profile`; OIDC session field helper (`bound_profile`) | `api/auth.py.bak.2026-10-31`, `api/auth.py.bak2.2026-11-01` |
| `api/auth_oidc.py` | outbound OIDC requests send a non-bot User-Agent (Cloudflare **1010** fix — discovery/JWKS/token fetches were 403) | `api/auth_oidc.py.bak2.2026-11-01` |
| `static/index.html` | admin switcher `<script>` + topbar mount point | `static/index.html.bak.2026-10-31`, `static/index.html.bak2.2026-11-01` |
| `static/admin_user.js` | **new** — admin user switcher UI ("Viewing as <user>" banner) | — (new file) |
| `HERMES_ISOLATION_NOTES.md` | **new** — this document | — (new file) |

> Backups: `.bak.2026-10-31` = original upstream/pre-SSO state; `.bak2.2026-11-01` = state just
> before the Step 7 (testing) session. Both kept for rollback. Group allowlist enforcement
> (`_enforce_allowlist`) was already in upstream `auth_oidc.py`; we only set `ALLOW_CLAIM`/
> `ALLOW_VALUES` in `.env`.

---

## 5. How to add a new user (Authentik)

**As of Phase 2 (2026-11-12), sign-in is open:** **any** authenticated Authentik user may sign in —
group membership is no longer a gate to *enter* Hermes. The groups claim still drives the **admin**
role.

1. Admin console → `https://12390.vr2.in/if/admin/` → Directory → Users → create user
   (or import/SCIM).
2. (Optional) Add the user to **`hermes-admins`** **only** for operators who need the admin view and
   host-level tools. Everyone else is a normal, fully-isolated user with no admin privileges.
3. Done — on first login the Hermes profile is auto-created; no other step needed.

> Note: `HERMES_WEBUI_OIDC_ALLOW_ANY=1` makes the `hermes-users` allowlist a no-op for sign-in. If you
> later want to restrict *who may sign in* to a specific group, set it back to `0` and the
> `hermes-users,hermes-admins` allowlist applies again (the crypto checks are always on regardless).

Remove access: the cleanest way to stop a user from signing in is to delete/revoke their Authentik
account or disable it (they cannot authenticate anymore; existing Hermes sessions keep working until
logout/expiry — revoke by deleting the profile's directory only if data must be destroyed). To stop a
user being an **admin**, simply remove them from the `hermes-admins` group.

---

## 6. Test plan results

Run: **2026-11-01**, live HTTP against `http://127.0.0.1:12363`, harness `/tmp/hermes_isolation_test.py`.
**Result: 33/33 checks PASS.** Machine-readable results: `/tmp/hermes_isolation_results.json`.

Method notes:
- No browser automation is available, so logins were simulated with **minted server sessions**
  (byte-equivalent to what the real OIDC callback mints: signed cookie + session record + `bound_profile`).
  The production path is unaffected — real logins create sessions via `create_session()` in the callback.
- **Gotcha:** the session store is an in-memory module global loaded once at process start
  (`api/auth.py:221 _sessions = _load_sessions()`). Sessions written to `.sessions.json` *after* startup
  are invisible to the running server, and any server-side save rewrites the file from memory.
  Therefore the sequence **mint → restart → test** is required. (Test-harness constraint, not a deployment bug.)
- Test users (Authentik): `su1@vr2.in` (pk 4, `hermes-admins`+`hermes-users`), `hermes-user-b@vr2.in`
  (pk 7, `hermes-users`), `hermes-deny@vr2.in` (pk 8, no groups).
- **Post-test cleanup (2026-11-01):** the minted test sessions were revoked by **rotating the session
  signing key** (`~/.hermes/webui/.signing_key`; the pre-rotation key is backed up as
  `.signing_key.bak.2026-11-01`, 0600) and clearing `.sessions.json` to `{}`, then restarting. Rotation
  makes every pre-rotation signed token fail the HMAC check before the store is consulted, so it is
  airtight — which matters because the session store is an in-memory module global and plain file edits
  can be lost when `agentia.sh stop` kills the short-lived `bootstrap.py` PID instead of the orphaned
  `server.py` listener (which keeps serving with its in-memory store). Re-running this matrix requires a
  fresh mint (tokens re-signed against the current key) → restart → test.

### (a) Unauthenticated access — 2/2 PASS
| # | Check | Result |
|---|---|---|
| a1 | no cookie → `/api/auth/status` reports `logged_in:false` | PASS |
| a2 | no cookie → `/api/sessions` → **401** | PASS |

### (b) user_b isolated empty workspace, creates own data — 7/7 PASS
| # | Check | Result |
|---|---|---|
| b1 | `/api/auth/status`: `is_admin:false`, bound=`hermes-user-b`, user=`hermes-user-b@vr2.in` | PASS |
| b2 | `/api/profiles`: **only** `hermes-user-b`, `single_profile_mode:true` | PASS |
| b3 | `/api/sessions`: empty (0) | PASS |
| b4 | `/api/memory` pre-write: memory+user empty; SOUL.md is own seeded default path | PASS |
| b5 | `POST /api/memory/write` → writes to `profiles/hermes-user-b/memories/MEMORY.md` | PASS |
| b6 | re-read `/api/memory` → own marker present | PASS |
| b7 | `/api/profile/active` → path under `profiles/hermes-user-b` | PASS |

### (c) Cross-access blocked for user_b — 7/7 PASS
| # | Check | Result |
|---|---|---|
| c1 | forged `hermes_profile=default` cookie → **still pinned** to `hermes-user-b` | PASS |
| c1b | forged cookie → reads B's memory + own SOUL path (pin holds) | PASS |
| c2 | `POST /api/profile/switch default` → **403** "Profile is bound to the current session" | PASS |
| c3 | `GET /api/admin/users` → **403** | PASS |
| c4 | `switch` to traversal name → **404**, active stays `hermes-user-b` | PASS |
| c4b | traversal profile cookie → rejected, active stays `hermes-user-b` | PASS |
| c5 | reading su1 session `8dd3db88…` → **409** `session_profile_mismatch` (not 200) | PASS |

### (d) su1 (admin) sees all + switches — 6/6 PASS
| # | Check | Result |
|---|---|---|
| d1 | `/api/profiles`: sees ALL (`default`,`hermes-user-b`), `single_profile_mode:false` | PASS |
| d2 | `GET /api/admin/users`: `admin:true`, lists su1 + user_b (registry + profiles) | PASS |
| d3 | `POST /api/admin/switch hermes-user-b` → ok + re-issued profile cookie | PASS |
| d4 | switched → reads B's memory (marker), active=`hermes-user-b` | PASS |
| d5 | `POST /api/admin/switch default` → ok (back to own) | PASS |
| d6 | `audit.log` records 2 `switch` events, actor `su1@vr2.in` | PASS |

### (e) OIDC group allowlist — 4/4 PASS
| # | Check | Result |
|---|---|---|
| e1 | `groups=[]` → **403** "OIDC identity is not allowed" | PASS |
| e2 | `groups=[hermes-users]` → allowed (200) | PASS |
| e3 | `groups=[hermes-admins]` → allowed (200) | PASS |
| e4 | `groups=[random-group]` → **403** | PASS |

### (g) Legacy data intact, owned by su1 — 3/3 PASS
| # | Check | Result |
|---|---|---|
| g1 | su1 SOUL.md (legacy) intact + unchanged (len 663) | PASS |
| g2 | su1 legacy session `8dd3db88…` intact, owned by `default` | PASS |
| g3 | on-disk: legacy SOUL.md in `default` home; user_b has its **own separate** SOUL.md (distinct inode) | PASS |

### (f) Logout — 4/4 PASS (run last, destructive)
| # | Check | Result |
|---|---|---|
| f1 | user_b `POST /api/auth/logout` → `{ok:true}` | PASS |
| f2 | after logout → `/api/auth/status` `logged_in:false` | PASS |
| f3 | after logout → `/api/sessions` → **401** (token not reusable) | PASS |
| f4 | su1 session unaffected by user_b logout (still logged in) | PASS |

### Known non-boundaries (by design, documented)
- `/api/workspaces` reports the same config-level workspace path for all users — it is a display/config
  value, **not** the isolation boundary. Isolation is enforced at the profile home path (pinned per user),
  which covers chat sessions, memory, tasks, and files.
- Seeded defaults (SOUL.md, bundled skills) are byte-identical across freshly-created profiles; the
  isolation boundary is the home *path*, not the default *content*.

---

## 2. Phase B audit — 2026-11-06 (SSO hardening: B1 inventory, B2 gaps, B3 agent-state finding)

> This section supersedes the single-user test matrix above for **concurrency** claims. The matrix in
> §"Test matrix" was validated one user at a time (mint → restart → test) and does **not** exercise two
> logged-in users issuing agent turns simultaneously. Section 2.3 records why that matters.

### 2.1 Central enforcement model (how isolation is *meant* to work)

- Every non-public request passes `check_auth` → `ensure_trusted_auth_session` (`api/auth.py:1236,1012`).
  For an OIDC non-admin session the server **pins** the request to the session's `bound_profile`
  (stored server-side at login, `api/routes.py:16554-16576`) and re-issues a **session-HMAC-signed**
  `hermes_profile` cookie. A forged/client-supplied profile is rejected (403) — the current user is
  always taken from the server session, never a client param.
- The active profile is a **thread-local** (`api/profiles.py` `get_active_profile_name()` /
  `set_request_profile`). Per-user data resolves off it:
  - WebUI session store: **global** dir `~/.hermes/webui/sessions/<sid>.json`, each file carrying a
    `profile` field (`api/config.py:294 SESSION_DIR = STATE_DIR/"sessions"`; `api/models.py:6801`).
  - Agent state: `state.db`, `memories/`, `skills/`, `workspace/`, `logs/` under the **active profile
    home** (`api/models.py:7693 _active_state_db_path()` = `get_active_hermes_home()/"state.db"`).

**Key structural fact:** the data layer does **not** filter by profile.
`webui_session_db.list_sessions()` (`api/webui_session_db.py:95`) returns *every* session in the global
dir. Profile scoping is applied **per-endpoint** (e.g. `/api/sessions` at `api/routes.py:17111` filters
via `_profiles_match(s.get("profile"), active_profile)`). Therefore **any endpoint that forgets the
check is an IDOR.** Enforcement is per-endpoint and inconsistent, not centralized. (This is the target
of Phase B4.)

### 2.2 B2 gaps found (concrete, with evidence)

| # | Endpoint(s) | Gap | Evidence |
|---|---|---|---|
| G1 | `POST /api/session/delete` | **No profile-ownership check.** Validates `is_safe_session_id`, read-only/subagent flags, and path-traversal on the file path, but never compares the session's `profile` to the active one. Any authenticated non-admin can delete another user's session by its id. | `api/routes.py:19351-19505` (handler body has no `_profiles_match` / `_session_visible_to_active_profile`; `get_session(...)` at :19370 is used only to read `event_profile` for a log event) |
| G2 | `Settings` panel (`GET/POST /api/settings`, `/api/default-model`, `/api/model/set`, `/api/providers*`) | **Global, not per-profile.** `SETTINGS_FILE` and model/provider config are module-level, resolved once from the global `STATE_DIR` (`~/.hermes/webui/settings.json`). Any user's change affects **all** users. | `api/config.py` `SETTINGS_FILE = _resolve_settings_file(STATE_DIR)` (module-level); handlers `api/routes.py:18701,18714,18735,18747` |
| G3 | `Projects` panel (`/api/projects*`) | **Global** `projects.json` in the webui `STATE_DIR`, shared across users (individual project rows do carry a `profile` field and some routes check it — `api/routes.py:20984,21026,21340` — but the store and the list are not centrally scoped). | `api/config.py` `PROJECTS_FILE = STATE_DIR/"projects.json"` |
| G4 | `Workspaces` panel (`/api/workspaces*`) | Named workspaces are an absolute-path list in a **global** `workspaces.json`; a non-admin can add a workspace pointing at any dir the OS user can reach (incl. another profile's home). Display/config value — the real boundary is the pinned home, but the list itself is shared. | `api/config.py WORKSPACES_FILE`; `api/routes.py:18160-18175` |
| G5 | Per-endpoint (not central) session checks | The profile boundary is enforced independently in each handler; coverage is uneven (see G1). A single central guard is missing. | `_profiles_match` appears at 31 distinct call sites in `api/routes.py`; `/api/session/delete` has none |

**Not yet fully audited** (research agents for these areas failed on transport errors; to be completed
before B4): `/share/*` public-link resolution + `/api/share/revoke` ownership, SSE endpoints
(`/api/sessions/events`, `/api/session/stream`, `/api/sessions/gateway/stream`) session-ownership
checks, `/api/terminal/*` (tmux) per-profile scoping, `/api/workspace/upload` + extract (zip-slip /
traversal / symlink), `todos` + `insights` + `tasks/kanban` storage & IDOR, and the `hermes-gateway`
(`127.0.0.1:8642`) cross-user reachability.

### 2.3 B3 finding — agent-state isolation is NOT airtight under concurrent multi-user load (architecture conflict)

The in-process agent is isolated **per request** by swapping the **process-global**
`os.environ['HERMES_HOME']` (plus `TERMINAL_CWD`, `HERMES_SESSION_*`) and monkey-patching module-level
path constants — but the swap is done under a **narrow** lock and **the agent runs outside the lock**:

- `api/streaming.py:405-413` (comment, verbatim): *"Per-session locks (`_agent_lock`) prevent concurrent
  runs of the SAME session, but two DIFFERENT sessions can still interleave their `os.environ` writes.
  This global lock serializes the env save/restore — held only briefly across the env-mutation critical
  section, **NOT for the entire agent run**. The agent runs outside the lock."*
- `api/streaming.py:14473-14490`: acquires `_ENV_LOCK`, sets `os.environ['HERMES_HOME'] = _profile_home`,
  **releases the lock**, then runs the agent. The `finally` re-acquires to restore.
- No global all-agent-run serialization lock exists (searched `_AGENT_RUN_LOCK` / global run lock — none).

**Consequence:** if user A and user B each have an agent turn running at the same time, their
process-global `HERMES_HOME` writes interleave. A turn that (or whose tools) reads
`os.environ['HERMES_HOME']` or a module-level home constant **at call time** can resolve the *other*
user's home and write into the other user's `state.db` / `memories/` / `cron/`. The codebase documents
prior bugs of exactly this class (cron jobs reading process-global `HERMES_HOME` —
`api/profiles.py:594-604`; MCP discovery loading the wrong profile's `config.yaml` — `api/streaming.py:14492-14505`;
static skill modules requiring full-turn serialization).

**Mitigation present:** a contextvars home-override (`_set_streaming_hermes_home_override`,
`api/streaming.py:14427`) gives true per-thread isolation **only when every agent tool module is
"dynamic-capable"** (resolves home from the context-local `get_hermes_home()`). Static/legacy modules
fall back to the process-global env + module-global patching, which is the race-prone path.

**Verdict:** per-user isolation of **WebUI-side** data (sessions list, memory file, workspace, logs) is
enforced (with the G1–G5 endpoint gaps above). Per-user isolation of **agent-side** state
(chat transcript in `state.db`, agent memory, scheduled cron jobs) under **concurrent** multi-user load
is **best-effort and race-prone, not guaranteed**, because it depends on a process-global env swap that
the agent reads outside the lock. This is the architecture conflict the brief's B3 asks me to stop and
surface.

**Options for the user (B4 design depends on this choice):**
- **(A) Migrate all agent state resolution to the context-local override** in `hermes-agent` so no agent
  code reads process-global `HERMES_HOME`/module globals at call time. Airtight, concurrent — but a
  sizable, higher-risk change in the separate `hermes-agent` repo.
- **(B) Globally serialize all agent turns** (one agent run at a time process-wide). Airtight and small,
  but serializes chat across all users (a second user's turn waits for the first to finish).
- **(C) Accept best-effort agent-state isolation** (current behavior) and harden only the WebUI-side
  endpoint gaps (G1–G5). Fast and low-risk, but concurrent cross-user agent turns retain a documented
  race window.

**Decision (2026-11-06, user):** **Option A** — migrate `hermes-agent` state resolution to the
context-local home override so no agent code reads process-global `HERMES_HOME`/module globals at call
time (airtight AND concurrent). **Settings/Projects/Workspaces (G2–G4) stay shared/global**; only the
definite per-user data-ownership gaps (G1 session-delete IDOR, and making session/profile checks central
per B4) are fixed.

### 2.4 B2 audit completion + gap remediation (2026-11-09)

> Supersedes the "Not yet fully audited" list in §2.2. **All B2 areas are now audited** (the
> `hermes-gateway` cross-user check is covered in §2.5; the gateway process itself is out of scope to
> modify per the brief and was only inspected read-only).

**Gap resolution status (from the §2.2 table):**

| # | Gap | Resolution | Commit |
|---|---|---|---|
| G1 | `POST /api/session/delete` IDOR | **FIXED** — central `_session_profile_gate` applied (session loaded, then profile-checked; 404/409 on mismatch) | `aef97158` |
| G2 | Settings panel global | **Kept shared** by design (user decision 2026-11-06): global UI/model/provider config is not per-user data ownership | — (no change) |
| G3 | Projects panel global | **Kept shared** by design (user decision 2026-11-06) | — (no change) |
| G4 | Workspaces panel global | **Kept shared** by design (user decision 2026-11-06); the real boundary is the pinned home path | — (no change) |
| G5 | Per-endpoint session checks (no central guard) | **FIXED** — central `_session_profile_gate` helper added and applied to every session-id endpoint that loads a session without a check | `aef97158` |
| G6 | `/api/insights` fleet-wide aggregate | **FIXED** — the `_index.json` walk is now filtered by `_profiles_match(entry["profile"], active_profile)`, matching `/api/sessions`. Legacy/untagged rows (profile `None`) resolve to `default` | `5f17685c` |
| G7 | `/api/terminal/*` cross-user PTY | **FIXED** — all 5 handlers (start/input/resize/close/output) run the central gate; a non-admin holding a victim's `session_id` now gets 404/409 instead of injecting PTY input (arbitrary command execution), reading output, resizing, or closing it | `4b048a34` |

**Central gate (B4).** `_session_profile_gate(handler, session, sid)` (`api/routes.py:546`) is the single
enforcement point for session-id endpoints. It reads the session's `profile` (accepts a Session object,
dict, or raw profile string), compares it to the active profile via
`_session_visible_to_active_profile`, and on mismatch sends the standard 409
`session_profile_mismatch` (profile set) or 404 (no profile). Applied to: session delete, clear,
truncate, branch, worktree remove/status, pin, title regenerate, status, the session SSE stream (gated
*before* subscribing to the channel), toolsets, and the 5 terminal handlers. The active profile is always
server-derived (pinned to `bound_profile` for OIDC non-admins); a forged profile cookie is rejected
upstream in `check_auth`.

**Areas audited and CONFIRMED NOT a gap (with evidence):**

- **`/share/*` + `/api/share/create` + `/api/share/revoke`.** Create/revoke are profile-scoped:
  `_resolve_share_session_pair` (`api/routes.py:6578`) enforces profile visibility and raises
  KeyError→404 on mismatch in BOTH the happy path and the CLI fallback. The public read
  `GET /api/share/<token>` (`api/routes.py:16707`) uses `load_share(token)` where `token` is
  `secrets.token_urlsafe` (unguessable, case-sensitive); the response is `no-store`/`noindex`. Public by
  design — a shared link is meant to be opened by whoever holds the token.
- **`/api/workspace/upload` + extract (zip-slip / traversal / symlink).** `api/upload.py`
  (`handle_upload`, `extract_archive:343`, `handle_upload_extract:482`, `handle_workspace_upload:689`)
  all reject an invisible session via `_reject_invisible_session` (→404); path containment via
  `is_relative_to`; the symlink/TOCTOU race is closed with `open_anchored_create_fd`
  (`O_CREAT|O_EXCL|O_NOFOLLOW` anchored); zip-slip via `member_path.is_relative_to(dest_dir.resolve())`;
  zip-bomb via an extracted-bytes cap + 10000-member cap. `handle_workspace_upload` resolves the
  workspace by the *session's* profile (`resolve_trusted_workspace(..., profile=session.profile)`).
- **`todos`.** Not a separate store — `api/todo_state.py::derive_todo_state(messages)` derives todos
  from the session's own messages, so they inherit the session's profile scope automatically.
- **`insights` / `terminal`.** See G6 / G7 above — both were real gaps and are now fixed.

**No remaining B2 gaps.** The last area — the `hermes-gateway` (`127.0.0.1:8642`) cross-user reachability —
is audited in §2.5. Agent-state isolation under concurrent multi-user load is governed by the Option A
decision in §2.3 (a separate, in-flight workstream, not a WebUI endpoint gap).

### 2.5 hermes-gateway (`127.0.0.1:8642`) cross-user audit (2026-11-09, read-only)

**Reachability.** The gateway is a single shared process (`hermes-gateway.service`) running
`HERMES_HOME=/home/realmont/.hermes` (the **default/legacy** home, su1's) and binding
**`127.0.0.1:8642` only** (confirmed via `ss`: not `0.0.0.0`). It is therefore unreachable from the
network or from any user's browser; only the WebUI process (same host) reaches it, with the shared
`API_SERVER_KEY`. **No direct external cross-user path exists.** In this deployment the chat bridge is
off (`gateway.bridge.enabled: false`), so all chat runs in-process per request under the active profile's
home; the gateway only fronts messaging platforms (Telegram/CLI/etc.) for the default home.

**Every WebUI endpoint that touches the gateway is profile-scoped or shared-infra-status:**

| Endpoint | What it returns / does | Cross-user? |
|---|---|---|
| `GET /api/gateway/status` | `_gateway_status_payload()`: the **active profile's** `<home>/sessions/sessions.json` (platforms, `session_count`) + `build_agent_health_payload()` (shared gateway `running`/`state` — an infra status, identical for all users, no user data) | **No** — session data is the caller's own profile; the rest is shared infra state |
| `POST /api/gateway/start\|stop\|restart` | `_run_gateway_lifecycle_command` runs `hermes gateway <action>` and, **whenever the active profile ≠ `default`, appends `--profile <slug>`** — so a non-admin's action targets only their own (currently empty) profile's gateway. Only the admin (profile `default`) omits the flag and thus controls the shared gateway | **No** — a non-admin cannot start/stop/restart the shared/default gateway |
| `SSE /api/sessions/gateway/stream` | Active when `show_cli_sessions=true` (**on** here). Sends `get_cli_sessions()` (`all_profiles=False` → active profile) then streams the **active profile's** watcher (`get_watcher()` → `_resolve_watcher_target` → `get_active_profile_name()`) | **No** — a subscriber sees only their own profile's CLI/messaging sessions |

**Verdict: the gateway is NOT a cross-user data-access path in this deployment.** It is local-only, and
each WebUI surface that reaches it is either profile-scoped (status session data, lifecycle command, SSE
stream) or shared-infra-status (health running/state).

**Minor hardening note (not a data leak, not fixed):** `POST /api/gateway/*` has no explicit admin gate;
it relies on the `--profile <slug>` scoping to keep a non-admin from touching the shared gateway. That
scoping is sufficient here, but an explicit admin-only gate on the lifecycle routes would be
defense-in-depth (the shared gateway is effectively su1's). Left unchanged to avoid altering the admin's
ability to manage the shared gateway and to stay within the "fix definite per-user data-ownership gaps"
scope.

### 2.6 Option A resolution — the context-local override is already upstream; the B3 race is not reachable (2026-11-10)

> Follow-up to the §2.3 Option A decision. Before touching any code, a **read-only audit** of
> `hermes-agent` was performed (after the `~/.hermes` tar backup
> `backups/hermes-home-pre-optionA-20261109T120343Z.tar.gz`). The audit found that **Option A's goal
> (airtight, concurrent per-user isolation) is already met by the existing code** — the "sizable
> hermes-agent migration" is a no-op, because upstream already implemented the context-local override and
> made every per-user state module dynamic-capable. **No code was changed and the clean upstream
> `hermes-agent` repo was not forked.**

**Evidence (all read-only, verified against the clean upstream checkout, branch `main`):**

1. **The override mechanism is upstream.** `hermes_constants.py` provides
   `_HERMES_HOME_OVERRIDE: ContextVar`, `set_hermes_home_override()` / `reset_hermes_home_override()`, and
   an **override-aware** `get_hermes_home()` (resolution order: context-local override → `HERMES_HOME`
   env → platform default). This is not something we add.
2. **Every per-user state module is already dynamic-capable** (resolves home from the override at **call
   time**, not a static import snapshot):
   - **Session store** (`state.db`, the most critical per-user state): `hermes_state.py:203`
     `_default_db_path()` calls `get_hermes_home()` **fresh at call time**; `SessionDB.__init__`
     (`hermes_state.py:583`) uses it. A bare `SessionDB()` inside an agent turn resolves to the active
     profile's `state.db`.
   - **Cron**: `cron/jobs.py` `use_cron_store()` / dynamic `_get_hermes_home()` (see the `#4707` comment —
     "Cross-profile callers must scope paths with use_cron_store() instead of mutating these
     process-wide").
   - **Skills**: `tools/skills_tool.py` `_skills_dir()` → `get_hermes_home() / "skills"` at call time.
3. **The WebUI already installs the override per agent turn** (`api/streaming.py:14427`
   `_set_streaming_hermes_home_override`), and **already skips monkey-patching** modules that are
   dynamic-capable (`_skill_modules_support_profile_home` check, `api/streaming.py:14450-14470`).
4. **No production per-user-state reader bypasses the override.** A repo-wide grep for raw
   `os.environ['HERMES_HOME']` / `get_process_hermes_home()` returned **only** `evals/` (standalone
   test/eval harnesses that set the env themselves) — **none** in the agent path.

**Conclusion:** the §2.3 race ("two concurrent turns interleave the process-global `HERMES_HOME` and a
tool that reads it at call time resolves the wrong user's home") is **not reachable** in the current
code: every per-user state reader resolves from the context-local override (set per turn), not from the
process-global env. The only residual artifact is the **redundant** process-global
`os.environ['HERMES_HOME']` swap (`api/streaming.py:14497`), kept "as fallback for tools that bypass
thread-local" — of which **none exist in production**. It is harmless (always set to the correct active
profile home) and is **not** a live race because nothing reads it.

**Actions taken (this workstream):**
- **Documented** this finding (this section) with evidence.
- **Deliberately did NOT** fork `hermes-agent` (it is a clean upstream checkout and already correct) and
  **did NOT** remove the redundant `os.environ['HERMES_HOME']` swap from the live agent path — both would
  be unnecessary risk with no isolation benefit. (Removing the swap remains an optional
  belt-and-suspenders cleanup, held pending explicit user sign-off.)
- **Verification deferred to Phase C:** the test suite will assert that a bare `SessionDB()` / skill op
  resolves to the active profile's home (the override), not the process env — proving the isolation
  holds, not just that it is argued.

**Decision (2026-11-10, user):** proceed with the **document + verify** path (accept Option A as already
satisfied upstream; prove it in the Phase C test suite). The two higher-risk alternatives — removing the
live env swap and forking `hermes-agent` — are **not** being done.

---

# Phase 2 — 2026-11-12 (open sign-in + role-gated tools)

## Goal

Make **any** user who signs in through Authentik able to use Hermes (existing + new users), each with a
strictly **isolated per-user profile**, with **admin determined ONLY by `hermes-admins` group
membership**, and with **host-touching tools/routes restricted to admins server-side** (default deny
for everyone else).

## Admin rule change

- **Before:** `is_admin` = member of `hermes-admins` **or** email in `HERMES_WEBUI_ADMIN_EMAILS`
  (default `su1@vr2.in`).
- **After:** `is_admin` = `hermes-admins` membership **ONLY** (`api/routes.py`,
  `_hermes_identity_from_oidc`). The `_hermes_admin_emails()` helper and the operator-email fallback are
  **removed**. A `su1@vr2.in` account that is **not** in `hermes-admins` is **not** an admin and gets a
  deterministic per-user profile like anyone else.

## Open sign-in (any Authentik user)

- **New config flag** `HERMES_WEBUI_OIDC_ALLOW_ANY=1` (added to `.env`, mode 600).
- When set, `_enforce_allowlist` (`api/auth_oidc.py`) returns early — the `groups` allowlist
  (`hermes-users,hermes-admins`) is **not applied to sign-in**. This does **not** weaken OIDC security:
  the token is still fully verified (signature via HS256 client secret / JWKS, issuer, audience, nonce,
  expiry) **before** the allowlist runs, and `state`/`code`/PKCE are still enforced.
- The `.env` **keeps** `ALLOW_CLAIM=groups` / `ALLOW_VALUES=hermes-users,hermes-admins` (emptying them
  would disable OIDC entirely — `is_oidc_enabled` requires them non-empty).
- `groups` is still read from the verified id_token and drives the **admin** determination, so a user
  with no groups (or no `hermes-admins`) signs in as a **non-admin** with their own profile.
- A first-time user with an empty groups claim and a missing name still auto-creates a profile and
  session (callback path unchanged; `username` now falls back to `email → sub → profile`).

## Server-side role gating (default deny)

Two independent enforcement layers, both **server-side** (not just hidden UI):

1. **Agent toolset restriction** (`api/streaming.py`, `_run_agent_streaming`):
   - New constant `_NON_ADMIN_TOOLSETS = ("web", "vision", "todo", "memory", "session_search", "clarify")`.
   - When the resolved profile is **not** `"default"` (i.e. a non-admin's per-user slug), `_toolsets` is
     forced to that allowlist **last** (overriding per-session / global config), so the `AIAgent` is
     constructed with `enabled_toolsets` as an **allowlist** that **excludes** terminal, file
     read/write, code execution, cron/scheduled jobs, delegation, computer-use, browser, connections,
     skills, and all `mcp-*`.
   - Admins (profile `"default"`) are unaffected — they keep the full toolset. The operator
     auth-disabled path (profile `None`) also keeps the full toolset (gate only fires for a real
     non-default slug).
2. **Host-route gate** (`api/routes.py`, `_hermes_host_route_refused`):
   - `/api/terminal/`, `/api/mcp/`, `/api/crons/`, and `/api/git/` are **admin-only**: a non-admin OIDC
     session calling any of these directly gets a **403** (both GET and POST, via choke points in
     `handle_get` / `handle_post`).
   - `/api/file/*` and `/api/workspace/*` are **kept** for non-admins — they are already confined to the
     user's own workspace (own-profile browsing), so they remain available.
   - Auth-disabled operator mode and trusted/password operators are not gated (they are the host owner).

## Files changed (Phase 2)

| File | Change |
|------|--------|
| `api/routes.py` | `_hermes_identity_from_oidc`: admin = `hermes-admins` only; removed `_hermes_admin_emails()`; added `_HERMES_ADMIN_ONLY_ROUTE_PREFIXES` + `_hermes_host_route_refused()` gate + choke points in `handle_get`/`handle_post`; callback `username` fallback `email → sub → profile`. |
| `api/streaming.py` | Added `_NON_ADMIN_TOOLSETS`; non-admin toolset allowlist applied last in `_run_agent_streaming`. |
| `api/auth_oidc.py` | `_resolve_oidc_config` now returns `allow_any`; `_enforce_allowlist(…, allow_any=…)` returns early when set. |
| `.env` (600) | Appended `HERMES_WEBUI_OIDC_ALLOW_ANY=1` (+ comment). |
| `tests/test_sso_phase_c_isolation.py` | Updated identity tests (admin group-only; operator email no longer admin). |
| `tests/test_hermes_role_isolation.py` | **New** — fake HS256 OIDC provider + temp server on a free 127.0.0.1 port: open sign-in, new-user auto-create, per-user isolation, su1@vr2.in without `hermes-admins` is not admin, admin sees all users + audit, tampered token/state/nonce/issuer/audience rejected, callback never 5xx, non-admin cannot run commands / read files outside own workspace via any route, admin still can. |

## Backups

- `backups/phase2-20261112T103311Z/` — pre-edit copies of `streaming.py`, `routes.py`, `auth_oidc.py`,
  `HERMES_ISOLATION_NOTES.md`, and `env` (mode 600).
- Rollback: restore the four code files + `.env` from that directory, then `agentia.sh stop hermes` /
  `start hermes`.

