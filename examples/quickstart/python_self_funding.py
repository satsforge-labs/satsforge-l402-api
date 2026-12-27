"""30-second self-funding agent quickstart for SatFetch (30 lines or fewer)."""
import os
import requests

BASE = os.getenv("L402_API_BASE_URL", "https://satsforge.tail55ceab.ts.net")


def call(path, body, auth=None):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = auth
    return requests.post(BASE + path, json=body, headers=headers, timeout=30)


def main():
    url = "https://example.com"
    res = call("/v1/extract-metadata", {"url": url})
    print("free/prepaid status:", res.status_code, res.text[:240])
    if res.status_code == 402:
        data = res.json()
        print("Pay this BOLT-11 invoice:", data.get("invoice"))
        print("Or top up reusable credit:", data.get("quick_topup"))
        token = os.getenv("L402_AUTH", "")  # "<macaroon>:<preimage>" after paying
        if token:
            paid = call("/v1/extract-metadata", {"url": url}, "L402 " + token)
            print("paid status:", paid.status_code, paid.headers.get("X-L402-Receipt"))


if __name__ == "__main__":
    main()
