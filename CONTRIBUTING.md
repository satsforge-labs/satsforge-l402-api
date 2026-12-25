# Contributing

Thanks for taking a look at the project. Issues and small, focused pull requests are welcome.

## Local setup

1. Create a virtual environment and install the development requirements:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements-dev.txt
   ```

2. Run the test suite from the repository root:

   ```bash
   pytest -q
   ```

3. Check the seccomp allowlist if you changed the container profile:

   ```bash
   python -m app.seccomp
   ```

## Ground rules

- Keep the paid endpoint prices fixed at 5, 10, 15, 20 and 35 sats and keep the 5,000-sat prepaid bundle first.
- The ledger and the Level 1 goal stay in EUR. USD fields are display estimates only.
- Do not commit `.env`, database files under `data/`, backups or credentials. Use `.env.example` for configuration examples.
- Write code and tests from scratch. Do not add external auth, L402, QR, SVG, CSV or SSRF helper packages.
- Add a regression test for bug fixes and security changes.
- Keep error messages free of secrets, preimages, macaroons and raw wallet connection strings.

## Pull requests

Describe what changed and why, and list the checks you ran. Keep unrelated refactors out of a fix. If a change affects the HTTP API, update `README.md`, `SECURITY.md` and `llms.txt` in the same pull request.

## Reporting security issues

Please read `SECURITY.md` first and report vulnerabilities privately instead of opening a public issue with exploit details or credentials.
