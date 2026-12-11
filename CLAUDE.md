# CLAUDE.md

`okta-mfa-audit`: Python CLI that audits an Okta org's MFA posture: per-user
authenticator enrollments classified as none / phishable / app-based /
phishing-resistant, written as CSV + Markdown + JSON, with a CI-friendly exit
code. Phase 2 (not started): authentication and global session policy checker.

**This repo is public.** No employer names, internal system names, real user
data, org URLs/IDs, or secrets in code, fixtures, docs, or commit messages.

## Layout

- `src/okta_mfa_audit/`: the package (CLI in `cli.py`)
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
```

## Gotchas

- Use the **org** authorization server (`{org}/oauth2/v1/token`), never a custom
  one like `/oauth2/default`: custom-AS tokens can't call Okta management APIs.
- Okta management APIs require client credentials with **private_key_jwt**;
  client secret is not allowed.
- `OKTA_ORG_URL` is the API host (`https://integrator-NNN.okta.com`), not the
  `-admin` host.
- Coverage uses `/users/{id}/authenticator-enrollments`, not `/users/{id}/factors`:
  the factors endpoint only returns factors in the highest-priority enrollment
  policy (evaluated with the *caller's* context) and can under-report.
- One `okta_verify` enrollment covers push, TOTP and FastPass; only `/factors`
  shows which (`signed_nonce` = FastPass). WebAuthn enrollment and factor share
  an ID; Okta Verify's do not. Classification table: `classify.py`.
- Follow `Link: rel="next"` URLs verbatim; never build cursors.
- Integrator Free Plan caps the org at 10 active users; seed data must fit.
- `pytest-httpx` does not support httpx 0.29; use `httpx.MockTransport`.
- Auth is DPoP with an **ephemeral per-process key** (`auth.py`), separate from
  the client-assertion key. Resource-request proofs carry `ath` and no nonce
  (verified against a live Integrator org with `check-auth`).
- `tests/fake_okta.py` plays Okta's side; it snapshots each request because
  `httpx.Auth` re-signs and resends the same `Request` object on retry.
- Never log tokens, client assertions, private keys, or user profile fields.
  Report output contains user data and goes to gitignored `reports/`.

## Recurring mistakes

(none yet)
