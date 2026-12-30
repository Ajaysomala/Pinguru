# CSRF cookies + trusted client IP — rollout guide

Salvage PR 4 of 4 from draft PR #2 (S3), adapted to current main.
Backend runs on **FastAPI Cloud** — set every variable below in the
FastAPI Cloud app's environment settings. `.do/app.yaml` in this repo
is a template only and is not how production is deployed.

## What changed

- **Cookies.** In production/staging, session + CSRF cookies can now be
  `__Host-` prefixed and host-only (`__Host-pg_token`, `__Host-pg_csrf`,
  `__Host-pg_admin_token`, `__Host-pg_admin_csrf`): `Secure`, `Path=/`,
  no `Domain`. A sibling subdomain can no longer toss/overwrite them.
  Because the CSRF cookie then lives on the API host, the frontend
  cannot read it from `document.cookie`; it gets the token from the
  `csrf_token` field in login / verify-email / Google / sandbox
  test-login / admin login responses, or from `GET /auth/csrf`
  (`GET /admin/auth/csrf` for admin), and sends it as `X-CSRF-Token`.
- **CSRF scope.** The double-submit check (+ Origin check) applies only
  to state-changing requests authenticated by the route-relevant
  session cookie. Signature-verified webhooks (`/webhook/*`,
  `/billing/razorpay-webhook`, `/whatsapp/webhook`, Meta
  data-deletion/deauthorize callbacks), pre-auth routes (login,
  register, verify, Google callback, sandbox test-login, password
  reset), logout, and Bearer-token API clients are exempt.
- **Trusted client IP.** Rate limiting and the login lockout now key on
  a resolved client IP (`app/security.py:client_ip`):
  - `CLIENT_IP_HEADER` names the proxy header to trust
    (`cf-connecting-ip`, `x-real-ip`, `x-forwarded-for`). Empty = use
    the direct TCP peer and ignore all proxy headers.
  - `TRUSTED_PROXY_IPS` (comma-separated IPs/CIDRs): when set, the
    header is honoured only if the direct peer is in that list.
    Empty = trust the header from any peer — only safe when the origin
    is reachable solely through that proxy.
  - `TRUSTED_PROXY_COUNT` (default 1): for `x-forwarded-for`, the
    client IP is read that many entries from the **right** (entries
    appended by your own proxies), never the spoofable left side.
  - Legacy `TRUST_PROXY_HEADERS=true` still works: it is treated as
    `CLIENT_IP_HEADER=x-forwarded-for` with the right-read /
    trusted-peer rules above (previously it took the left-most,
    client-spoofable entry). Migrate to `CLIENT_IP_HEADER` when
    convenient; you do not need both.
  - `RATE_LIMIT_STORAGE_URI`: `memory://` (default, per-process) or a
    `mongodb://` / `redis://` URI so limits are shared across
    workers/instances. Changing it requires a restart/redeploy.

## Rollout order (exact)

`LEGACY_SHARED_COOKIES` defaults to **true** (safe): the old shared
parent-domain cookies (`pg_token`/`pg_csrf` on `.pinguru.me`) keep
working, so deploying this backend alone cannot break the current
frontend.

1. **Deploy backend with `LEGACY_SHARED_COOKIES=true`** (or unset — true
   is the default) in FastAPI Cloud. Existing sessions keep working;
   login/verify/Google/admin/sandbox responses now also carry
   `csrf_token`, and `/auth/csrf` + `/admin/auth/csrf` exist.
2. **Deploy the coordinated frontend** (pinguru-landing
   `feat/csrf-token`): it fetches `/auth/csrf`, sends `X-CSRF-Token` on
   state-changing cookie-auth requests, and refreshes + retries once
   on a CSRF 403. Confirm it is live everywhere (production domain,
   any staging/preview domains users actually use, cached old bundles
   aged out).
3. **Set `LEGACY_SHARED_COOKIES=false`** in FastAPI Cloud and redeploy.
   Cookies become `__Host-` host-only. **Everyone is signed out once**
   (the old cookie names are deliberately not accepted in the new
   mode — accepting them would defeat the `__Host-` guarantee) and
   signs back in normally. Do this in a low-traffic window.
4. Verify: log in, check `Set-Cookie: __Host-pg_token=…; Secure;
   Path=/` with **no** `Domain=`; make a state-changing request
   (e.g. toggle a rule) and confirm no 403; confirm webhooks still
   arrive (Razorpay/Meta dashboards).

Rollback at any step: set `LEGACY_SHARED_COOKIES=true` and redeploy
(again a one-time sign-out). No database migration is involved.

Staging note: staging is treated like production for cookies
(`Secure`, and `__Host-` once the flag is off), so run the same
three steps on the staging FastAPI Cloud app + staging frontend first.

## FastAPI Cloud: check which IP the server sees

Do this **before** setting `CLIENT_IP_HEADER` / `TRUST_PROXY_HEADERS`:

1. Deploy with `CLIENT_IP_HEADER` empty and `TRUST_PROXY_HEADERS`
   unset/false.
2. From your phone/browser (note your real public IP, e.g. from a
   "what is my IP" page on the same connection), trigger a few failed
   logins for a test account. Check the `login_lockouts` collection
   (or sandbox audit logs): the recorded `ip` should be **your real
   public IP**, not a constant proxy address shared by everyone.
   - If it is already your real IP, FastAPI Cloud is passing the peer
     through — leave the header settings off. Done.
   - If every request shows the same proxy IP, continue.
3. Set `CLIENT_IP_HEADER=x-forwarded-for` (and
   `TRUSTED_PROXY_COUNT=1` for a single proxy hop) in FastAPI Cloud,
   redeploy, repeat step 2: the recorded IP should become your real
   IP. If FastAPI Cloud publishes its proxy egress ranges, also set
   `TRUSTED_PROXY_IPS` to them so forged headers from elsewhere are
   ignored.
4. Spoof check: send a login attempt with a forged
   `X-Forwarded-For: 1.2.3.4` header (e.g. with curl) — the recorded
   IP must **not** become `1.2.3.4` unless your proxy appends after it
   and `TRUSTED_PROXY_COUNT` accounts for that. If clients can inject
   the header through the proxy unchanged, leave client-IP headers off
   (shared-IP buckets are the lesser evil vs. a spoofable lockout
   bypass) and note it for the platform.

Rate-limit note: with more than one worker/instance, also set
`RATE_LIMIT_STORAGE_URI` to a shared `mongodb://`/`redis://` URI,
otherwise each process enforces its own copy of every limit.
