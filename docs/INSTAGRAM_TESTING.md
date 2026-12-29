# Instagram testing plan

How to test comment-to-DM automation safely: first with the built-in
simulator (no Meta account needed), then with real Instagram test
accounts against staging, then the production smoke test.

## 1. Simulator first (no Meta setup)

On local dev or staging (`SANDBOX_MODE=true`), log in as
`pro@test1234.com` (OTP `1234`) and use
`POST /sandbox/instagram/simulate` — see SANDBOX_TESTING.md. This runs
the real webhook pipeline (dedup, keyword/Hinglish matching, follow-gate,
lead capture, cooldowns, plan limits/footer, contact + DM logging) with
only the Meta send simulated. Cover rule logic here; reserve real
Instagram accounts for connection/webhook/delivery verification.

## 2. Meta app setup for real-account testing (manual dashboard steps)

You need: a Meta developer app (the PinGuru app), Instagram
**professional** (Business/Creator) test accounts, and staging deployed.

### App roles & test users

1. developers.facebook.com → your app → **App roles → Roles**.
2. Add every tester as **Administrator**, **Developer**, or **Tester**
   (Facebook account email/username). They must accept the invite
   (facebook.com → Settings → Apps / developer invites) before the app
   will work for them in development mode.
3. **App roles → Test Users** (if using Facebook Login flows): create
   test users as needed. For Instagram Login, the Instagram account
   itself must be added as an **Instagram Tester**:
   app → **App roles → Roles → Add People → Instagram Tester** → enter
   the Instagram username. Then in the Instagram app: **Settings →
   Website permissions / Apps and websites → Tester invites → Accept**.
   Without accepting, OAuth and webhooks silently fail for that account.

### Instagram test accounts

1. Create 2–3 throwaway Instagram accounts (e.g. `pinguru.test.biz`,
   `pinguru.test.fan1`, `pinguru.test.fan2`).
2. Convert the business one to professional: Instagram app → **Settings →
   Account type and tools → Switch to professional account** (Business or
   Creator). Messaging/comment automation only works on professional
   accounts. Fan accounts can stay personal.
3. Add the business account as Instagram Tester (above) and accept.
4. Post at least one public post/reel from the business test account to
   comment on. Keep accounts public during testing (private accounts
   break comment webhooks from non-followers).

### Development vs live app mode

- **Development mode**: only app-role users/testers can connect and
  trigger webhooks. Perfect for staging QA. Permissions work without
  App Review for role users.
- **Live mode**: any Instagram professional account can connect;
  required for production customers and App Review approval of
  `instagram_business_basic`, `instagram_business_manage_messages`,
  `instagram_business_manage_comments` (names vary by login type —
  confirm in the app's permission list).
- One app = one mode + one webhook URL per object. Recommended:
  **separate Meta apps** — `PinGuru Dev` (development mode, staging
  webhook) and `PinGuru` (live, production webhook). Put each app's id/
  secret in the matching environment (`META_APP_ID`/`META_APP_SECRET`,
  `IG_APP_ID`/`IG_APP_SECRET`).

### Webhook per environment

In the Meta app → **Webhooks** (or Instagram product → Webhooks):

1. Object: **Instagram**. Callback URL:
   `https://<api-host>/webhook/instagram`
   (staging host for the dev app, `https://api.pinguru.me/webhook/instagram`
   for prod).
2. Verify token: exactly that environment's `META_WEBHOOK_VERIFY_TOKEN`.
   Click **Verify and save** — Meta sends a GET challenge; the backend
   echoes it only on token match.
3. Subscribe fields: `comments`, `messages`, `messaging_postbacks`,
   `mentions` (as supported by your login type).
4. After connecting the IG account in PinGuru, the backend subscribes
   the account to the app (`subscribed_apps`); if events don't arrive,
   reconnect the account and check `webhook_subscribed` in `/auth/me`.
5. Signature: Meta signs deliveries with the app secret
   (`X-Hub-Signature-256`); the backend verifies it in staging/prod.
   `DISABLE_WEBHOOK_SIGNATURE=true` is only allowed in local dev/test
   and startup rejects it in staging/production.

### OAuth redirect URI per environment

App → Instagram/Facebook Login settings → **Valid OAuth Redirect URIs**:
add each environment's callback exactly, e.g.
`https://<staging-api-host>/auth/instagram/callback` and
`https://api.pinguru.me/auth/instagram/callback`, and set matching
`INSTAGRAM_REDIRECT_URI`/`BASE_URL` per environment. Mismatches are the
most common "connect IG fails on staging" cause.

### Local tunnel for webhook testing

Meta cannot call `localhost`. Expose local dev with a tunnel:

```bash
# Cloudflare Tunnel (quick tunnel, no account needed for a temp URL)
cloudflared tunnel --url http://localhost:8000
# or ngrok
ngrok http 8000
```

Point the **dev Meta app's** webhook callback + redirect URI at the
tunnel URL (`https://<tunnel-host>/webhook/instagram`), set local
`BASE_URL`/`INSTAGRAM_REDIRECT_URI` to match, keep
`ENVIRONMENT=development`, `SANDBOX_MODE=true`. Tunnel URLs change on
restart (quick tunnels) — update the Meta dashboard each time, or use a
named Cloudflare Tunnel with a stable hostname.

## 3. End-to-end comment-to-DM test (staging, real accounts)

1. Open the staging frontend, test-login `pro@test1234.com` / `1234`
   (or register a real staging user if testing Razorpay test mode).
2. **Connect Instagram**: Connect page → authorize the professional test
   account → confirm connected username + `webhook_subscribed`.
   (Test accounts already have a fake IG connection; connecting a real
   test IG replaces it for delivery testing.)
3. Create a comment rule: trigger **comment**, keyword `LINK`,
   reply with a link; enable public comment reply (Pro) if testing it.
4. From a fan test account, comment `LINK` on the business account's
   post/reel.
5. Expect within seconds: public reply (if enabled) + **one** private
   reply DM to the fan account; contact created in PinGuru; DM log entry
   `sent`; rule `triggers_count`/`sent_count` incremented.
6. Fan replies in DM → 24-hour messaging window opens; DM keyword rule
   (`PRICE`) now answers in-thread.
7. Repeat with follow-gate on (Starter/Pro): fan who doesn't follow gets
   the follow prompt first; after following + confirming, full DM lands.
8. Lead capture: enable email/phone capture → fan is prompted in DM →
   reply with email/phone → contact shows captured value; re-triggering
   mid-capture must not bypass the prompt.

## 4. Meta limits to respect in QA (and production)

- **Private replies**: exactly **1 DM per comment**, sent **within 7
  days** of the comment (posts/reels); Live comments only during the
  broadcast. Further messages require the person to reply first
  (opens the 24-hour window).
- **Rate limit**: **750 private replies/hour per Instagram professional
  account** (posts/reels). Viral posts queue beyond that — plan for
  delayed delivery, don't retry-storm.
- **Messaging window**: free-form DMs only within **24 hours** of the
  person's last message (Human Agent tag extends to 7 days for human
  replies, not automation).
- Webhook retries: Meta retries failed deliveries; the backend dedups
  by event key and reclaims failed events on retry, so a 500/timeout
  should not lose or duplicate DMs. Keep webhook responses fast
  (processing runs in background tasks).

## 5. Manual QA checklist

Connection & rules
- [ ] Connect IG professional test account on staging; disconnect;
      reconnect (token refresh path)
- [ ] Comment rule keyword match (exact/contains), non-matching comment
      ignored, own-account comment ignored
- [ ] Reel comment vs post comment targeting; specific-media rule
- [ ] Public comment reply (Pro) + private DM both delivered once
- [ ] DM keyword rule, story reply, story mention triggers
- [ ] Hinglish matching on Pro (`link bhejo` matches `LINK` rule);
      not on Free/Starter

Gates & capture
- [ ] Follow-gate: non-follower prompted, follower passes, confirmation
      flow completes, re-trigger while awaiting does not deliver early
- [ ] Email capture prompt → capture → success message; invalid email
      re-prompted
- [ ] Phone capture (Starter/Pro); WhatsApp handoff link/message if the
      WhatsApp feature (PR #9) is merged in the tested build

Plans & billing
- [ ] Free: 5-rule cap, 500-contact cap, `© PinGuru` footer on DMs
- [ ] Starter: 15 rules, no footer, buttons/follow-gate/capture on
- [ ] Pro: unlimited rules, Hinglish, public reply templates
- [ ] Sandbox purchase Free → Starter → Pro (SANDBOX_TESTING.md)
- [ ] Simulate halted/cancelled → downgrade, excess rules deactivated,
      paid features locked at send time; resumed → restored

Webhooks & failure handling
- [ ] Webhook verify challenge succeeds with staging token, fails with
      wrong token
- [ ] Bad signature delivery → 403, no DM sent
- [ ] Duplicate delivery (Meta retry / simulator replay) → deduped, one DM
- [ ] Backend down during comment → Meta retries → DM delivered after
      recovery, still once
- [ ] Comment older than 7 days / second private reply attempt → Meta
      rejects; backend logs failure, no crash, no retry loop
- [ ] Burst comments stay under 750 private replies/hour/account

Production smoke (after deploy)
- [ ] `GET /sandbox/status` → 404; test-login refused
- [ ] Real account connect + one comment-to-DM on a test post
- [ ] Razorpay live checkout (small real purchase + refund) or verify
      webhook delivery log from the last real event
