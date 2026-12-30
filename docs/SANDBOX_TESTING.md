# Sandbox testing: test login, mock payments, simulators

Sandbox features exist **only** when `ENVIRONMENT` is `development`,
`staging`, or `test` **and** `SANDBOX_MODE=true`. Production refuses to
boot with `SANDBOX_MODE=true`, and every sandbox endpoint returns 404
when sandbox is inactive. See ENVIRONMENTS.md for setup.

## Test login (OTP `1234`)

| Email | Plan on login |
|---|---|
| `free@test1234.com` | Free |
| `starter@test1234.com` | Starter |
| `pro@test1234.com` | Pro |
| `pro-alice@test1234.com` (also `starter-…`, `free-…`) | Pro (prefix rule) |
| any other `*@test1234.com` | Free |

- OTP is always **`1234`**. No email is sent.
- Ways in (all sandbox-only, rate-limited, audit-logged to
  `sandbox_audit`):
  - `POST /sandbox/test-login` `{"email": "pro@test1234.com", "otp": "1234"}`
  - The normal frontend flow also works: register with a test email,
    then enter OTP `1234` on the verify screen
    (`POST /auth/verify-email`).
- Accounts are created on first login, marked `is_test_account=true`,
  given a fake connected Instagram account (`sandbox_ig_…`, token prefix
  `sandbox:` — sends are simulated, Meta is never called), and seeded
  with demo rules (`[Sandbox] Comment LINK → DM`,
  `[Sandbox] DM PRICE → reply`) and contacts. Re-seed any time with
  `POST /sandbox/seed`; reset plan/demo state with `POST /sandbox/reset`.
- The plan is re-applied from the email on **every** test login, so
  `pro@…` always lands on Pro and `free@…` always lands on Free (use
  `free@…` to test the upgrade purchase flow).
- Password login and Google sign-in never work for test emails, in any
  environment. Normal OTP flow for real emails is unchanged.
- Wrong OTPs count toward the same (email, IP) login lockout as real
  logins. `GET /sandbox/status` tells the frontend sandbox is on
  (404 in production) — use it for a "SANDBOX" banner.

## Mock sandbox payments (test card `7878 …`)

For test accounts in sandbox mode, checkout uses a **mock provider** —
no Razorpay call, no keys needed:

1. `POST /billing/create-checkout` `{"plan": "starter", "billing_cycle": "monthly"}`
   → `{"provider": "sandbox", "subscription_id": "sub_sandbox_…", "pay_endpoint": "/sandbox/pay", …}`
2. `POST /sandbox/pay` with the sandbox test card:

   ```json
   {
     "subscription_id": "sub_sandbox_…",
     "card_number": "7878 7878 7878 7878",
     "expiry": "12/34",
     "cvv": "123",
     "cardholder_name": "Sandbox Tester"
   }
   ```

3. On success the backend fires signed `subscription.activated` +
   `subscription.charged` events through the **real** Razorpay webhook
   handler, so plan activation, pending-checkout clearing, upgrade
   supersession, and billing status behave exactly as in production.
   `GET /billing/status` then shows the new plan, `is_active_paid: true`,
   `payment_provider: "sandbox"`.

Notes:

- `7878 7878 7878 7878` is **not** a Razorpay test card. It only works
  in this mock provider, only for test accounts, only in sandbox mode.
  Any other card/expiry/CVV declines with HTTP 402 and does not activate.
- Card number/CVV are compared in memory only — never stored, never
  logged (audit records contain plan/cycle only).
- Real (non-test) accounts never get the sandbox provider, even in
  sandbox mode; their checkout follows the normal Razorpay path.
- Cancel a pending sandbox checkout with the existing
  `POST /billing/cancel-pending`.

## Billing webhook simulator

`POST /sandbox/billing/simulate-webhook` (test account, sandbox-only)
fires a Razorpay-style event through the real handler:

```json
{"event_type": "subscription.halted"}
```

Supported: `subscription.activated`, `subscription.charged`,
`subscription.halted`, `subscription.paused`, `subscription.resumed`,
`subscription.cancelled`, `subscription.completed`,
`subscription.expired`, `subscription.pending` (past_due, access kept),
`payment.failed` (past_due + `last_payment_failed_at`). Optional `plan` / `billing_cycle` for activation
without a pending checkout. Typical QA sequence: `charged` (renewal) →
`halted` (plan drops to Free, subscription id kept) → `resumed` (plan
restored) → `cancelled` (Free, subscription tombstoned against replays).

## Razorpay test-mode path (staging, optional)

To test the real Razorpay integration end-to-end on staging instead of
the mock provider:

1. Razorpay dashboard → **Test Mode** → Settings → API Keys: copy
   `rzp_test_…` key id/secret into staging env. **Never** put
   `rzp_live_…` keys in staging/sandbox (startup refuses live keys with
   `SANDBOX_MODE=true`).
2. Create test-mode Starter/Pro plans (monthly/quarterly/yearly) and set
   the `RAZORPAY_PLAN_*` env vars to the test plan IDs.
3. Add a test-mode webhook to
   `https://<staging-api-host>/billing/razorpay-webhook`, set its secret
   as staging `RAZORPAY_WEBHOOK_SECRET`, subscribe to the subscription
   events listed in ENVIRONMENTS.md.
4. Check out as a **real** staging user (test accounts always use the
   mock provider) and pay with Razorpay's official test instruments —
   any future expiry and any CVV:
   - Domestic Visa `4100 2800 0000 1007`, Mastercard `5500 6700 0000 1002`,
     RuPay `6527 6589 0000 1005`
   - International Visa `4012 8888 8888 1881`,
     Mastercard `5555 5555 5555 4444`
   - UPI: `success@razorpay` (success), `failure@razorpay` (failure)
   - Netbanking/wallets: mock bank page with Success/Failure buttons

   Always confirm current values in Razorpay's "Test Integration" docs
   before a QA run; test instruments change occasionally.
5. Verify the webhook arrived (Razorpay dashboard → Webhooks → delivery
   log) and `GET /billing/status` flipped to the paid plan.

## Instagram simulator

`POST /sandbox/instagram/simulate` (test account, sandbox-only) fires a
fake event into the real webhook pipeline, scoped to your test
account's Instagram id:

```json
{"event_type": "comment", "text": "LINK please"}
{"event_type": "dm", "text": "PRICE"}
{"event_type": "story_reply", "text": "interested"}
```

Returns processed/deduped counts and recent `dm_logs`. Rule matching,
follow-gate, lead capture, cooldowns, plan footer, and contact creation
all run for real; only the Meta send is simulated. Full Instagram QA
plan: INSTAGRAM_TESTING.md. The legacy `POST /webhook/dev/simulate`
(raw payload) and `GET /webhook/dev/sample-payload` are also
sandbox-gated now.

## Manual QA checklist (payments & plans)

- [ ] `GET /sandbox/status` → 200 on staging, 404 on production
- [ ] Test-login free/starter/pro → correct plan + demo rules visible
- [ ] Wrong OTP `9999` → 400; repeated failures → lockout 429
- [ ] `free@` checkout Starter → wrong card 402, plan still Free
- [ ] Pay with `7878 7878 7878 7878` / `12/34` / `123` → Starter active
- [ ] Upgrade Starter → Pro with sandbox card → Pro active, no pending
- [ ] Simulate `charged` → still Pro, `subscription_status: active`
- [ ] Simulate `halted` → Free; simulate `resumed` → Pro restored
- [ ] Simulate `cancelled` → Free; excess rules deactivated
- [ ] Plan limits: Free 5 rules/500 contacts + footer; Starter 15 rules,
      follow-gate/buttons/capture on; Pro unlimited + Hinglish matching
- [ ] Downgrade path (cancel/halt) re-locks paid features at send time
- [ ] Production: test-login refused, `/sandbox/*` 404, real checkout
      still Razorpay live
