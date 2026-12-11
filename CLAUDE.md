# CLAUDE.md

`okta-mfa-audit`: Python CLI that audits an Okta org's MFA posture: per-user
authenticator enrollments classified as none / phishable / app-based /
phishing-resistant, written as CSV + Markdown + JSON, with a CI-friendly exit
code. Phase 2 (not started): authentication and global session policy checker.

**This repo is public.** No employer names, internal system names, real user
data, org URLs/IDs, or secrets in code, fixtures, docs, or commit messages.

## Layout

- `src/okta_mfa_audit/`: `auth` (private_key_jwt + DPoP) → `okta_client` (paging,
  429s) → `posture` (API reads) → `classify` (pure) → `summary` (thresholds) →
  `report` (files); `cli` wires them; `config` loads env/keychain
- `scripts/record_fixtures.py`: records and sanitizes fixtures from a dev org
- `tests/`: pytest; Okta responses are mocked with `httpx.MockTransport`
- `tests/fixtures/`: sanitized recorded API responses (`raw/` is gitignored)
- `.github/workflows/ci.yml`: lint, format, types, tests, gitleaks

## Commands

```sh
uv sync                       # install
uv run pytest                 # tests
uv run ruff check             # lint
uv run ruff format            # format (CI runs --check)
uv run mypy src tests scripts # strict type check
uv run okta-mfa-audit --help  # CLI
uv run okta-mfa-audit check-auth                       # verify reader app (no user data)
uv run okta-mfa-audit report --max-risky 0 \
  --require-phr-group Admins                            # exit 0 pass / 1 breach / 2 error
uv run okta-mfa-audit diff reports/A reports/B [--fail-on-regression]  # counts only
uv run okta-mfa-audit-seed [--apply] [--teardown]     # dev-org test users (dry run default)
uv run python scripts/record_fixtures.py <name> [--from-raw]  # dev org -> sanitized fixture
```

## Gotchas

- Use the **org** authorization server (`{org}/oauth2/v1/token`), never a custom
  one like `/oauth2/default`: custom-AS tokens can't call Okta management APIs.
- Okta management APIs require client credentials with **private_key_jwt**;
  client secret is not allowed.
- `OKTA_ORG_URL` is the API host (`https://integrator-NNN.okta.com`), not the
  `-admin` host.
- Reader scopes: `okta.users.read` + `okta.authenticators.read` (org authenticator
  settings: inactive or `allowedFor` recovery/none ⇒ enrollment counts as NOT_MFA).
- Coverage uses `/users/{id}/authenticator-enrollments`, not `/users/{id}/factors`:
  the factors endpoint only returns factors in the highest-priority enrollment
  policy (evaluated with the *caller's* context) and can under-report.
- One `okta_verify` enrollment covers push, TOTP and FastPass; only `/factors`
  shows which (`signed_nonce` = FastPass). WebAuthn enrollment and factor share
  an ID; Okta Verify's do not. Classification table: `classify.py`.
- Follow `Link: rel="next"` URLs verbatim; never build cursors.
- Integrator Free Plan caps the org at 10 active users; seed data must fit.
- Seeder (`seed.py`, own app + `OKTA_SEED_*`) refuses any host but
  `integrator-N`/`dev-N.okta.com`, touches only `mfa-audit-seed-*@example.com`,
  and can't create passkeys/FastPass (browser/device only). Google TOTP must be
  activated with a computed code. No SMS/voice: free orgs can't activate the
  Phone authenticator without a paid telephony provider.
- Free orgs reject user emails not on the org creator's domain (E0000001), so
  seed emails are plus addresses on `OKTA_SEED_EMAIL` (in `.env`, never in code).
- Identity Engine auto-enrolls Email (ACTIVE) for every activated user with a
  primary email, so real users are rarely "no MFA"; re-enrolling email via
  /factors returns 404 E0000007. The seeder deletes it for the no-MFA user.
- `pytest-httpx` does not support httpx 0.29; use `httpx.MockTransport`.
- Auth is DPoP with an **ephemeral per-process key** (`auth.py`), separate from
  the client-assertion key. Resource-request proofs carry `ath` and no nonce
  (verified against a live Integrator org with `check-auth`).
- `tests/fake_okta.py` plays Okta's side; it snapshots each request because
  `httpx.Auth` re-signs and resends the same `Request` object on retry.
- stdout of `report` must stay counts-only (CI logs can be public); per-user
  data goes only to the 0600 files in `reports/<timestamp>/`.
- Secret scanning: gitleaks + GitGuardian in CI, ggshield pre-commit hook
  locally. `okta_password` (an Okta key name) trips "Generic Password"; verified
  false positives go in `.gitguardian.yaml` / `.gitleaksignore` with a reason.
- Never log tokens, client assertions, private keys, or user profile fields.
  Report output contains user data and goes to gitignored `reports/`.

## Recurring mistakes

(none yet)
