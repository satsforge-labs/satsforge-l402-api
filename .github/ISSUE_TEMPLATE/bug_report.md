---
name: Bug report
about: Report a reproducible problem with the API, MCP server or documentation.
title: "[Bug] "
labels: bug
assignees: ""
---

Do not include secrets, preimages, macaroons, wallet connection strings or a real `.env` file.
For security vulnerabilities, follow [SECURITY.md](../../SECURITY.md) instead of opening a public issue.

## What happened

A short description of the observed behavior.

## Expected behavior

What did you expect instead?

## Steps to reproduce

1.
2.
3.

## Version

Output of `GET /healthz` or the MCP `User-Agent` header. The current release is `1.2.0`.

## Environment (optional)

- Client or MCP host:
- Endpoint or tool:

## Sanitized logs or response body

Remove `Authorization` headers, secrets, personal data and payment preimages before posting.
