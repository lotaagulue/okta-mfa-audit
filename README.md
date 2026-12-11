# okta-mfa-audit

[![CI](https://github.com/lotaagulue/okta-mfa-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/lotaagulue/okta-mfa-audit/actions/workflows/ci.yml)

A command-line audit of MFA coverage in an Okta org. For every user it reports
which authenticators they have enrolled and how strong those are against
phishing, then writes a per-user CSV, a Markdown report and a counts-only JSON
summary. It exits non-zero when risk exceeds a threshold, so it can gate CI.

```text
$ okta-mfa-audit report --max-risky 0 --require-phr-group "MFA Audit Seed Admins"
users: 8 total, 6 in scope
  phishing_resistant: 3
  mfa_not_phishing_resistant: 1
  phishable_only: 0
  no_mfa: 2
risky: 2 of 6 in-scope users (33.3%)
report: reports/2026-12-11T075106Z
FAIL
  - 2 risky users exceed --max-risky 0
  - group 'MFA Audit Seed Admins': 1 of 3 in-scope members not phishing-resistant
```

## Why phishing resistance

Having MFA is not the same as having MFA that resists phishing. One-time codes
and push approvals are real second factors, but an adversary-in-the-middle
phishing proxy can relay them in real time. FIDO2/WebAuthn passkeys, security
keys, smart cards and Okta FastPass bind the sign-in to the real origin or
device, so a relayed session fails. US federal guidance (OMB M-22-09) requires
phishing-resistant MFA for this reason.

An org dashboard usually answers "how many users have MFA?". This tool answers
"who would still lose their session to a phishing kit?", and keeps answering it
on every run so progress can be tracked.

## What it reports

Each authenticator enrollment is classified, and each user gets the tier of
their strongest **active** enrollment:

| Tier | Authenticators (Okta key) |
|---|---|
| Phishing-resistant | `webauthn` (passkeys, security keys), `smart_card_idp`, Okta FastPass |
| MFA, not phishing-resistant | Okta Verify push/TOTP, `google_otp`, `custom_otp`, `duo`, `yubikey_token` (OTP mode), other OTP |
| Phishable only | `phone_number` (SMS/voice), `okta_email`, `security_question`, `tac` |
| No MFA | nothing beyond a password |

Users with no MFA or only phishable factors count as **risky**.

Details that matter in a real org:

- **Okta Verify is one enrollment covering push, TOTP and FastPass.** The
  enrollment record doesn't say which, so the tool also reads `/factors` and
  only counts Okta Verify as phishing-resistant when an active `signed_nonce`
  (FastPass) factor exists.
- **Org settings decide what counts.** An authenticator that is inactive or
  limited to recovery (`allowedFor: recovery`) can't satisfy an MFA prompt, so
  enrollments in it count as not MFA. Identity Engine auto-enrolls email for
  every user; if email is recovery-only, those users have no MFA, and the
  report says so instead of calling them "phishable".
- **Only users who can sign in are counted** (ACTIVE, RECOVERY,
  PASSWORD_EXPIRED, LOCKED_OUT). STAGED, PROVISIONED and SUSPENDED users are
  listed but excluded unless `--include-inactive` is set.
- **Unknown authenticators are never counted as strong.** They are listed in
  the report's notes.

Each run writes a new folder:

| File | Contents |
|---|---|
| `users.csv` | one row per user: status, tier, groups, enrollments by class, Okta Verify methods, notes |
| `report.md` | result, counts, authenticators excluded by org settings, risky users, all users |
| `summary.json` | counts, thresholds and violations only: no logins, safe to keep for trends |

<details>
<summary>Sample <code>report.md</code> (from the sanitized test fixture)</summary>

```markdown
**Result: FAIL**

- 2 risky users exceed --max-risky 0
- group 'MFA Audit Seed Admins': 1 of 3 in-scope members not phishing-resistant

## Summary

In scope: 6 of 8 users (statuses ACTIVE, LOCKED_OUT, PASSWORD_EXPIRED, RECOVERY).
Risky (no MFA, or phishable factors only): **2** (33.3% of in-scope users).

| Tier | Users |
|---|---|
| Phishing-resistant | 3 |
| MFA, not phishing-resistant | 1 |
| Phishable only | 0 |
| No MFA | 2 |

Authenticators not counted as MFA (org settings):

- okta\_email: allowed for recovery only
- phone\_number: authenticator inactive
- security\_question: authenticator inactive

## Risky users

| Login | Status | Tier | Groups | Active authenticators |
|---|---|---|---|---|
| mfa-audit-seed-no-mfa@example.com | ACTIVE | No MFA | Everyone, MFA Audit Seed | okta\_password, okta\_email |
| mfa-audit-seed-email-only@example.com | ACTIVE | No MFA | Everyone, MFA Audit Seed | okta\_password, okta\_email |
```

</details>

## Commands

```text
okta-mfa-audit keygen reader|seeder     create an app key pair (private key -> macOS keychain)
okta-mfa-audit check-auth               get a token and make two read calls; prints no user data
okta-mfa-audit report [options]         run the audit
okta-mfa-audit diff OLD NEW             compare two runs
okta-mfa-audit-seed [--apply] [--teardown]   create/remove test users in a free dev org
```

`report` options:

| Option | Effect |
|---|---|
| `--max-risky N` | fail if more than N in-scope users are risky |
| `--max-risky-pct PCT` | fail if more than PCT% of in-scope users are risky |
| `--require-phr-group GROUP` | fail if any in-scope member of GROUP isn't phishing-resistant (repeatable; a group with no members also fails, so a typo can't pass) |
| `--include-inactive` | also count STAGED, PROVISIONED and SUSPENDED users |
| `--out DIR` | output folder, default `reports/` |

Exit codes: `0` pass, `1` threshold breached, `2` configuration, auth or API
error (no partial report is written).

`diff` compares two run folders (or `summary.json` files) and, with
`--fail-on-regression`, exits 1 if risky users went up or phishing-resistant
users went down:

```text
$ okta-mfa-audit diff reports/2026-12-11T071008Z reports/2026-12-11T075106Z --fail-on-regression
2026-12-11T07:10:08Z -> 2026-12-11T07:51:06Z
in scope: 1 -> 6  (+5)
risky: 0 (0.0%) -> 2 (33.3%)  (+2)
  phishing_resistant: 1 -> 3  (+2)
  mfa_not_phishing_resistant: 0 -> 1  (+1)
  phishable_only: 0 -> 0
  no_mfa: 0 -> 2  (+2)
result: PASS -> FAIL
new: 2 risky users exceed --max-risky 0
new: group 'MFA Audit Seed Admins': 1 of 3 in-scope members not phishing-resistant
REGRESSION: more risky users or fewer phishing-resistant users than before
```

## Setup with a free Okta org

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
git clone https://github.com/lotaagulue/okta-mfa-audit && cd okta-mfa-audit
uv sync
cp .env.example .env   # gitignored
```

1. **Create an org.** Sign up for the Okta Integrator Free Plan. The API host
   is `https://integrator-NNN.okta.com` (not the `-admin` console host).
2. **Enable authenticators** under Security → Authenticators: Passkey
   (FIDO2 WebAuthn), Okta Verify with FastPass, Google Authenticator. Phone
   (SMS/voice) needs a paid telephony provider on the free plan.
3. **Create a key pair** for the read-only app:
   ```sh
   uv run okta-mfa-audit keygen reader
   ```
   The private key goes into the macOS login keychain
   (`okta-mfa-audit` / `reader`); the command prints the public JWK and its key
   ID. On other systems, generate an RSA key with openssl and set
   `OKTA_PRIVATE_KEY_PATH` to a `chmod 600` file outside the repo.
4. **Create the app:** Applications → Create App Integration → **API
   Services**, named e.g. `mfa-audit-reader`.
   - Client authentication: **Public key / Private key**; add the JWK.
   - Keep **Require DPoP** on.
   - Okta API Scopes: grant `okta.users.read` and `okta.authenticators.read`
     only.
   - Admin roles: **Read-only Administrator**.
5. **Fill in `.env`:** `OKTA_ORG_URL`, `OKTA_CLIENT_ID`, `OKTA_KEY_ID`.
6. **Check it:** `uv run okta-mfa-audit check-auth`, then
   `uv run okta-mfa-audit report`.

### Least privilege

| | Reader app (audit) | Seeder app (test data only) |
|---|---|---|
| Scopes | `okta.users.read`, `okta.authenticators.read` | `okta.users.manage`, `okta.groups.manage`, `okta.authenticators.read` |
| Admin role | Read-only Administrator | Organization Administrator; deactivate the app between seeding runs |
| Credentials | `OKTA_*`, keychain account `reader` | `OKTA_SEED_*`, keychain account `seeder` |

- Okta's own APIs don't accept a client secret, so both apps use client
  credentials with a **private key JWT**. Neither app should ever get Super
  Administrator, and "Public client app admins" stays off.
- The audit command never loads the seeder's write credentials.
- Use the org authorization server (`/oauth2/v1/token`). Tokens from a custom
  authorization server such as `/oauth2/default` can't call management APIs.

### Seeding test users

`okta-mfa-audit-seed` fills a free dev org with one user per posture:
no MFA, email only, TOTP, staged, suspended, plus two users to enroll a passkey
and FastPass by hand (`--apply` asks once for their password at a hidden
prompt; every other user gets a random password nobody sees). It is a dry run
unless `--apply` is given, refuses any host other than `integrator-N` or
`dev-N.okta.com`, and `--teardown` deletes only `mfa-audit-seed-*@example.com`
users. Free orgs only accept user emails on the creator's domain, so set
`OKTA_SEED_EMAIL` to your sign-up address; seed users get plus addresses on it.

### Running in CI

Store the PEM private key, org URL, client ID and key ID as encrypted secrets,
then:

```yaml
- run: uv run okta-mfa-audit report --max-risky-pct 5 --require-phr-group Admins
  env:
    OKTA_ORG_URL: ${{ secrets.OKTA_ORG_URL }}
    OKTA_CLIENT_ID: ${{ secrets.OKTA_CLIENT_ID }}
    OKTA_KEY_ID: ${{ secrets.OKTA_KEY_ID }}
    OKTA_PRIVATE_KEY: ${{ secrets.OKTA_PRIVATE_KEY }}
```

The command prints counts and violations only, never logins, so the log is
safe to keep. Upload `summary.json` as an artifact to `diff` runs over time;
treat `users.csv` and `report.md` as sensitive.

## Security design

- **Sender-constrained tokens.** Requests use DPoP with a key generated in
  memory for each run, separate from the client-assertion key, so a leaked
  access token is useless on its own. Client assertions live 5 minutes with a
  unique `jti`.
- **Secrets stay out of output.** Errors name settings, never values; key
  parse errors aren't chained (parsers can quote key bytes); a world-readable
  key file is refused; Okta error bodies are reduced to code, summary and ID.
- **The token never leaves the org.** Pagination follows Okta's `Link` URLs
  verbatim but refuses any link to a different scheme, host or port.
- **Rate limits are respected.** 429s wait until `X-Rate-Limit-Reset`
  measured on the server's `Date` header (no local clock skew), capped and
  jittered; writes are retried only on 429, never on 5xx.
- **Reports are private and inert.** Run folders are `0700` and files `0600`.
  CSV cells that start with `= + - @` are prefixed with `'` (formula
  injection) and Markdown cells are escaped, because logins and group names
  aren't trusted input.

## Development

```sh
uv run pytest              # no Okta org needed
uv run ruff check && uv run ruff format --check
uv run mypy src tests scripts
```

Okta responses in `tests/fixtures/` were recorded from a seeded dev org with
`scripts/record_fixtures.py` and sanitized: IDs and the org host replaced,
personal profile fields rebuilt, enrollment details redacted. A separate test
fails on any leftover Okta host, real-looking email, phone number or unfaked ID
(including IDs embedded in pagination cursors), and, on the machine that made
the recording, on any exact value from the raw response. An end-to-end test
replays the seeded org through paging, classification and thresholds and pins
the live run's results.

## Limitations

- **Authentication policy isn't evaluated yet.** Having a passkey enrolled
  doesn't mean policy requires it. That is phase 2: a checker for
  authentication and global session policies (broad exclusions, rules that
  allow weak factors, coverage gaps).
- **FastPass detection depends on `/factors`**, which Okta filters by the
  highest-priority enrollment policy. If it hides `signed_nonce`, the user is
  reported as not phishing-resistant (the strict direction).
- **Identity Engine orgs only.** It relies on the authenticator enrollments
  API.
- **Calls are sequential:** three per user plus one per run, paced by Okta's
  rate limits. Large orgs will take a while; concurrency isn't implemented.
- **Third-party authenticators** (Duo, custom push apps) are counted as
  push/OTP, since Okta doesn't expose whether they enforce phishing
  resistance.
- The seeder can't create SMS users on the free plan, or passkey and FastPass
  enrollments at all (those need a real browser or device).

## License

MIT
