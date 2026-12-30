# Code-review fixes — deploy checks & contracts

Notes for the PR #10 code-review fix pass. No behaviour below needs a
code change; these are the checks/decisions to make at deploy time.

## 1. Email verification now sets the password (frontend contract)

`POST /auth/register` no longer stores the supplied password for an
unverified account (it stores an unusable random hash).
`POST /auth/verify-email` must now send `{email, otp, password}`; the
password is strength-validated, hashed, and saved atomically with
verification. A verify request **without** a password is rejected with
400 ("Password is required to complete verification…") and does not
consume an OTP attempt — an old frontend fails clearly instead of
activating a password planted by whoever registered the email first.

Deploy order: ship the frontend that sends `password` at verify
together with (or before) this backend. Until then, new signups on the
old frontend will see the 400 above and can complete verification
after updating, with the same OTP if still valid.

Sandbox note (backend PR #11, not on this branch): sandbox test-login
creates verified test users directly and does not go through
register/verify, so it is unaffected; but when PR #11 is rebased onto
this branch, any sandbox flow that registers + verifies must send the
password at verify like the real frontend.

## 2. Startup fails if MongoDB is unreachable / unique index cannot build

Intentional, keep it. `connect_db()` pings MongoDB and re-raises
unique-index failures (`users.email`, contacts pair,
`data_deletion_requests.confirmation_code`); non-unique index failures
only log. Booting "healthy" without the unique email index would let
duplicate accounts accumulate silently, which is worse than a loud
failed deploy. `/health` still returns HTTP 200 with
`{"status": "degraded"}` during a later transient outage so the
platform does not restart-loop the service.

Deploy check: if a deploy fails at startup with an index error, look
for pre-existing duplicate emails/contacts in the database and dedupe
them — do not work around it by dropping the unique index.

## 3. Client IP / `TRUST_PROXY_HEADERS` behind FastAPI Cloud

> Superseded by `docs/CSRF_TRUSTED_IP_ROLLOUT.md` (salvage PR 4):
> `CLIENT_IP_HEADER` / `TRUSTED_PROXY_IPS` / `TRUSTED_PROXY_COUNT`
> replace the crude boolean (`TRUST_PROXY_HEADERS=true` still works,
> now right-read), and the FastAPI Cloud verification steps live
> there. The notes below are kept for history.

Default is `TRUST_PROXY_HEADERS=false`: `_client_ip()` uses the TCP
peer address and ignores `X-Forwarded-For` (client-spoofable; trusting
it unconditionally nullified the email+IP login lockout). Rate
limiting (slowapi `get_remote_address`) likewise keys on the peer.

Exact deploy check for Somala on FastAPI Cloud:

1. Deploy with `TRUST_PROXY_HEADERS` unset/false.
2. From your phone/browser, trigger a few failed logins for a test
   account and check the `login_lockouts` collection / logs: the
   recorded IP should be **your real public IP**, not a constant
   proxy address shared by everyone.
3. If every request shows the same FastAPI Cloud proxy IP, set
   `TRUST_PROXY_HEADERS=true` in FastAPI Cloud env vars and redeploy,
   then repeat step 2 — the recorded IP should become your real IP
   (first `X-Forwarded-For` entry). Only enable it if FastAPI Cloud's
   proxy overwrites/appends that header itself; if clients can inject
   their own `X-Forwarded-For` through it, leave it off (shared-IP
   lockout/rate-limit buckets are the lesser evil vs. spoofable
   lockout bypass).

## 4. Mismatched Instagram ID fallbacks — do not remove without a live test

Two fallbacks remain, deliberately:

- `InstagramService.send_dm`: on 400/404 with a specific IG user id,
  retries once via `/me/messages`.
- `_find_user_for_ig_account`: for an unknown webhook `ig_account_id`,
  verifies ownership against candidate tokens via the Graph API and
  auto-maps the id (no unverified sole-candidate fallback).

Removing either needs a real deploy test first, because Meta's
webhook id, the id stored at connect time, and the id the messaging
API accepts are known to differ across login flows:

1. Connect a real Professional IG account on staging.
2. From a second real account, comment the trigger keyword on a post
   and confirm the comment-to-DM arrives.
3. DM the keyword and confirm the DM reply arrives.
4. Check logs for `/me/messages` fallback or "auto-mapped
   ig_account_id" lines. Only if neither fires across both flows is
   it safe to consider removing the fallbacks.

## 5. Webhook event payloads stored for internal retry

Failed Instagram events now store their messaging/change payload on
the `webhook_events` record so they can be replayed internally
(bounded: 5 attempts, exponential backoff, swept on each webhook
receipt). Retention is bounded by the existing 48-hour TTL index on
`received_at`. Payloads can contain DM/comment text — same data the
DM logs already hold for 90 days — but note it for privacy/data
deletion reviews.
