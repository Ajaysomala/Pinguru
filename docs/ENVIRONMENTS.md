# Environments: development / staging / production

PinGuru runs in three environments. Each has its **own database, own
secrets, own Meta webhook config, and own Razorpay mode**. Nothing is
shared between them — that isolation is what makes sandbox testing safe.

| | Local dev | Staging | Production |
|---|---|---|---|
| Backend | `uvicorn app.main:app --reload` on your machine | Separate FastAPI Cloud app (e.g. `pinguru-api-staging`) | FastAPI Cloud prod app (`api.pinguru.me`) |
| Frontend | `http://localhost:5173` (Vite) | Preview/staging deploy (e.g. `staging.pinguru.me` or a Pages preview URL) | `https://pinguru.me` |
| `ENVIRONMENT` | `development` | `staging` | `production` |
| `SANDBOX_MODE` | `true` | `true` | **`false`** (boot fails if `true`) |
| `DB_NAME` | `pinguru_dev` | `pinguru_staging` | `pinguru` |
| `BASE_URL` | `http://localhost:8000` | `https://<staging-api-host>` | `https://api.pinguru.me` |
| `FRONTEND_URL` | `http://localhost:5173` | `https://<staging-frontend-host>` | `https://pinguru.me` |
| Razorpay | empty keys = mock sandbox provider, or `rzp_test_…` | empty (mock) or `rzp_test_…` | `rzp_live_…` only |
| Meta app | Dev app / test users (see INSTAGRAM_TESTING.md) | Same dev app or a staging app; staging webhook URL + own verify token | Live app; prod webhook URL + own verify token |
| Test login (`*@test1234.com` + OTP `1234`) | ✅ | ✅ | ❌ refused |
| Sandbox test card | ✅ mock provider | ✅ mock provider | ❌ no such endpoint |
| Webhook simulators | ✅ | ✅ | ❌ 404 |
| API docs (`/docs`) | ✅ | ✅ while `SANDBOX_MODE=true` | ❌ |

CI/pytest uses `ENVIRONMENT=test` (sandbox may be enabled in tests).

## Fail-closed startup rules (enforced in `app/config.py`)

The app **refuses to boot** when:

- `SANDBOX_MODE=true` and `ENVIRONMENT` is not `development`, `staging`,
  or `test` (production and typos like `prod` included).
- `SANDBOX_MODE=true` and `DB_NAME` is a production name (`pinguru`,
  `pinguru_prod`, `pinguru_production`, `production`) — sandbox payments
  must never grant entitlements in production data.
- `SANDBOX_MODE=true` and `RAZORPAY_KEY_ID` starts with `rzp_live_`.
- Staging/production: weak/placeholder secrets, non-HTTPS `FRONTEND_URL`,
  `DISABLE_WEBHOOK_SIGNATURE=true`, missing `RAZORPAY_WEBHOOK_SECRET`,
  `ADMIN_EMAIL` without `ADMIN_RECOVERY_EMAIL`, etc. (existing strict
  validation; staging gets the same checks as production).

Unknown `ENVIRONMENT` values are treated as production for validation.
Staging also gets production-like secure cookies, HSTS, and CORS origins
derived from `FRONTEND_URL`.

## Secrets per environment

Generate **separate** values for each environment — never copy production
secrets into staging/dev:

- `JWT_SECRET` (≥32 chars), `ENCRYPTION_KEY` (Fernet key),
  `ADMIN_API_KEY`, `ADMIN_PASSWORD_HASH`, `DEFAULT_OAUTH_PASSWORD`
- `META_APP_SECRET` / `IG_APP_SECRET` (per Meta app),
  `META_WEBHOOK_VERIFY_TOKEN` (invent a different random string per env)
- `RAZORPAY_KEY_SECRET`, `RAZORPAY_WEBHOOK_SECRET` (test-mode values in
  staging, live values only in prod)
- `MONGODB_URI` (ideally a separate Atlas cluster or at least a separate
  database user restricted to that environment's database)
- SMTP/Resend credentials (optional in dev/staging — sandbox logins send
  no email)

## FastAPI Cloud staging setup (manual steps)

1. In FastAPI Cloud, create a **second app** for staging (e.g.
   `pinguru-api-staging`) pointing at this repo. Deploy the branch you
   want to test (or `main` once merged); do **not** reuse the prod app.
2. Set the staging environment variables from the table above:
   `ENVIRONMENT=staging`, `SANDBOX_MODE=true`, `DB_NAME=pinguru_staging`,
   staging `BASE_URL`/`FRONTEND_URL`, staging-only secrets, Razorpay
   empty (mock) or `rzp_test_…` keys + test plan IDs + test webhook
   secret, staging `META_WEBHOOK_VERIFY_TOKEN`.
3. MongoDB Atlas: create the `pinguru_staging` database (it is created
   automatically on first write) and, ideally, a staging-only DB user.
   Allow FastAPI Cloud egress IPs / `0.0.0.0/0` per your Atlas policy.
4. Deploy the frontend preview with its API base URL pointing at the
   staging backend, and set backend `FRONTEND_URL` to that preview origin
   (CORS + cookie domain derive from it). Use sibling subdomains when
   possible (e.g. `staging.pinguru.me` + `api-staging.pinguru.me`) so
   auth cookies work across them.
5. Meta dashboard: point a webhook subscription at
   `https://<staging-api-host>/webhook/instagram` with the **staging**
   verify token (details in INSTAGRAM_TESTING.md). One Meta app can only
   have one webhook URL per object — use a separate dev/staging Meta app
   if production webhooks must keep flowing to prod.
6. Razorpay (only if testing real test-mode checkout): in the Razorpay
   dashboard **Test Mode**, create Starter/Pro plans, copy plan IDs into
   staging env, and add a webhook to
   `https://<staging-api-host>/billing/razorpay-webhook` with the staging
   webhook secret. Subscribe to `subscription.activated`,
   `subscription.charged`, `subscription.halted`, `subscription.paused`,
   `subscription.resumed`, `subscription.cancelled`,
   `subscription.completed`, `subscription.expired`,
   `subscription.pending`, and `payment.failed` (past_due handling).
7. Smoke test: `GET /health`, `GET /sandbox/status` (200 on staging,
   404 on prod), test-login as `pro@test1234.com`, simulate a comment.

No DNS or hosting changes are made by this codebase — the steps above are
dashboard actions for the account owner.

## Promotion flow

1. Develop locally (`development` + sandbox) → run `pytest`.
2. Push branch → deploy to **staging** → manual QA checklist
   (INSTAGRAM_TESTING.md + SANDBOX_TESTING.md) with test accounts.
3. Merge to `main` → deploy **production** with `ENVIRONMENT=production`,
   `SANDBOX_MODE=false`. Verify `GET /sandbox/status` returns 404 and
   test-login is refused on prod after every deploy.

## Data isolation

- Test accounts (`is_test_account=true`) only exist in dev/staging
  databases and cannot authenticate when sandbox is off — even if a
  staging database were accidentally pointed at production.
- Sandbox subscriptions (`sub_sandbox_…`) exist only in the staging/dev
  DB and are never sent to Razorpay.
- Never copy production user data into staging. Seed demo data instead
  (`POST /sandbox/seed`, automatic on test login).
