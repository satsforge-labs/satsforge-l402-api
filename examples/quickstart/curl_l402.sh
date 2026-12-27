#!/usr/bin/env bash
# 30-second SatFetch L402 quickstart (30 lines or fewer).
set -euo pipefail
BASE="${L402_API_BASE_URL:-https://satsforge.tail55ceab.ts.net}"

# 1. Free cached sample output (0 sats, no wallet needed)
curl -sS -X POST "$BASE/v1/try/extract-metadata" | head -c 600; echo

# 2. Paid endpoint: first call returns HTTP 402 with BOLT-11 invoice + macaroon
curl -sS -i -X POST "$BASE/v1/clean-markdown" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}' | head -n 20

# 3. After paying, retry with Authorization: L402 <macaroon>:<preimage>
if [ -n "${L402_AUTH:-}" ]; then
  curl -sS -X POST "$BASE/v1/clean-markdown" \
    -H "Authorization: L402 ${L402_AUTH}" \
    -H 'Content-Type: application/json' \
    -d '{"url":"https://example.com"}' | head -c 600; echo
fi

# Tip: POST /v1/topup {"amount_sats":500} credits 525 sats (+5% bonus).
