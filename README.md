# L402 Web Tools API

## Live Public Endpoint

**Base URL:** <https://dakota-uncertainty-reliance-fraction.trycloudflare.com>

Deze instantie draait live in productiemodus (`DEMO_MODE=false`): je betaalt met echte Bitcoin Lightning-invoices in sats en er is geen `demo_preimage`. De URL is een Cloudflare Quick Tunnel en blijft geldig zolang het tunnelproces draait; na een herstart verandert de hostname. De permanente opstelling staat onder [Docker en Cloudflare Tunnel](#docker-en-cloudflare-tunnel).

### Direct testen met curl (HTTP 402 / L402)

```bash
BASE=https://dakota-uncertainty-reliance-fraction.trycloudflare.com

# 1. Vraag een L402-challenge aan: HTTP 402 met een BOLT-11 invoice en een macaroon.
curl -sS -i -X POST "$BASE/v1/extract-metadata" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}'
```

De response bevat:

```http
HTTP/2 402
www-authenticate: L402 macaroon="<base64-macaroon>", invoice="lnbc..."
content-type: application/json
```

```json
{
  "error": "payment_required",
  "reason": "missing_authorization",
  "endpoint": "/v1/extract-metadata",
  "price_sats": 5,
  "payment_hash": "…",
  "invoice": "lnbc…",
  "macaroon": "…",
  "expires_at": "2026-12-20T14:26:53Z",
  "instructions": ["…"]
}
```

Betaal de BOLT-11-invoice met een Lightning-wallet en herhaal daarna dezelfde request met de macaroon en de preimage:

```bash
# 2. Betaal de invoice (5 sats) en kopieer de preimage (64 hex-tekens) uit je wallet.
# 3. Herhaal de request met het L402-token:
curl -sS -i -X POST "$BASE/v1/extract-metadata" \
  -H 'Content-Type: application/json' \
  -H 'Authorization: L402 <macaroon>:<preimage>' \
  -d '{"url":"https://example.com"}'
```

Bij succes krijg je `HTTP 200`, de JSON met metadata en de header `X-L402-Paid-Sats: 5`. Een token is single-use en hoort bij één endpoint. Gebruik je het opnieuw, dan krijg je een nieuwe 402-challenge (`reason: token_already_used`). De andere prijzen: `/v1/clean-markdown` kost 10 sats en `/v1/dns-ssl-audit` kost 15 sats.

### Discovery voor AI-agents

AI-agents en MCP-clients kunnen de API gratis uitlezen:

```bash
curl -sS "$BASE/llms.txt"                     # instructies, endpoints, prijzen en L402-flow
curl -sS "$BASE/.well-known/mcp.json"         # MCP-manifest: tools, prijzen, startcommando en env-variabelen
curl -sS "$BASE/openapi.json"                 # OpenAPI 3.1-schema met x-price-sats per endpoint
curl -sS "$BASE/.well-known/ai-plugin.json"   # AI-pluginmanifest
```

- **`/llms.txt`** is platte tekst voor LLM's: de basis-URL, alle endpoints, prijzen in sats, de L402-stappen en de limieten.
- **`/.well-known/mcp.json`** is het machine-leesbare MCP-manifest. Het noemt de stdio-server (`python mcp_server.py`), de drie tools (`clean_markdown`, `extract_metadata`, `dns_ssl_audit`), hun prijzen en `L402_API_BASE_URL` met de live URL. Een MCP-client kan dit manifest lezen of `mcp_server.py` uit deze repository starten.

## Overzicht

Pay-per-call M2M micro-API voor AI-agents, gebouwd met FastAPI en beveiligd met een Bitcoin Lightning **L402**-betaalmuur (HTTP 402). Drie betaalde endpoints, self-discovery voor bots, SSRF-beveiliging, rate limiting, een inkomsten-tracker, een MCP-server en een Docker-opstelling met een geïsoleerde Cloudflare Tunnel.

| Endpoint | Prijs | Wat het doet |
| --- | ---: | --- |
| `POST /v1/clean-markdown` | 10 sats | Haalt een publieke webpagina op (SSRF-check) en geeft schone, LLM-klare Markdown + paginatitel + woordenaantal. |
| `POST /v1/extract-metadata` | 5 sats | Haalt een publieke webpagina op en geeft OpenGraph-tags, JSON-LD, canonical URL, taal en alle externe links. |
| `POST /v1/dns-ssl-audit` | 15 sats | Directe DNS-check (A, AAAA, MX, TXT, SPF, DMARC) en TLS-certificaatcontrole, met een machine-leesbaar veiligheidsrapport en score. |

## Inhoudsopgave

- [Live Public Endpoint](#live-public-endpoint)
- [Snelstart](#snelstart)
- [Discovery-endpoints](#discovery-endpoints)
- [Betaalde endpoints](#betaalde-endpoints)
- [L402-betaalflow](#l402-betaalflow)
- [Configuratie](#configuratie)
- [Demo-modus en echte Lightning-backends](#demo-modus-en-echte-lightning-backends)
- [Inkomsten-tracker](#inkomsten-tracker)
- [Beveiliging](#beveiliging)
- [Docker en Cloudflare Tunnel](#docker-en-cloudflare-tunnel)
- [MCP-server voor AI-agents](#mcp-server-voor-ai-agents)
- [Tests draaien](#tests-draaien)
- [Projectstructuur](#projectstructuur)
- [Beperkingen en ontwerpkeuzes](#beperkingen-en-ontwerpkeuzes)

## Snelstart

Vereist Python 3.14 (of nieuwer) en Git Bash / een POSIX-shell.

```bash
cd l402-m2m-api
py -3.14 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
cp .env.example .env        # bevat alleen neppe voorbeeldwaarden; DEMO_MODE=true werkt direct
.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open daarna <http://127.0.0.1:8000/llms.txt> of <http://127.0.0.1:8000/openapi.json>. De app leest `.env` automatisch; zonder `.env` start hij ook, met `DEMO_MODE=true` en veilige standaardwaarden.

Draai **nooit** met de voorbeeldwaarden uit `.env.example` in productie. Zodra `DEMO_MODE=false` is, weigert de app te starten als `L402_SECRET_KEY` nog een placeholder bevat of als de Lightning-configuratie ontbreekt.

## Discovery-endpoints

Alle discovery-documenten zijn gratis en gebruiken overal `PUBLIC_BASE_URL`:

| Route | Inhoud |
| --- | --- |
| `GET /` | Service-index met endpoints, prijzen en links. |
| `GET /llms.txt` | Compacte instructies voor LLM's en agents: endpoints, prijzen, L402-flow, limieten. |
| `GET /openapi.json` | OpenAPI 3.1-schema met `servers`, het `L402`-security-scheme, `x-price-sats` per operatie en 402/503-responses. |
| `GET /.well-known/ai-plugin.json` | AI-pluginmanifest met beschrijving, auth en L402-metadata. |
| `GET /.well-known/mcp.json` | MCP-manifest: servernaam, startcommando, drie tools, prijzen en betaalgegevens. |
| `GET /healthz` | Health check (`status`, `service`, `version`, `demo_mode`). |

## Betaalde endpoints

Alle betaalde endpoints verwachten een JSON-object. Extra velden zijn niet toegestaan (HTTP 422 na betaling). Het maximale request-body is 1 MiB (HTTP 413).

### `POST /v1/clean-markdown` — 10 sats

```json
{"url": "https://example.com/article"}
```

Haalt de pagina op via de SSRF-beveiligde fetcher, verwijdert menu's, advertenties, cookiebanners, scripts en andere boilerplate en gebruikt daarna `trafilatura` (met een opgeschoonde DOM en een `markdownify`-fallback). JavaScript wordt niet uitgevoerd.

Respons:

```json
{
  "requested_url": "https://example.com/article",
  "url": "https://example.com/article",
  "title": "Paginatitel",
  "markdown": "# Kop\n\nSchone tekst ...",
  "word_count": 123,
  "markdown_characters": 789
}
```

### `POST /v1/extract-metadata` — 5 sats

```json
{"url": "https://example.com/article"}
```

Respons:

```json
{
  "requested_url": "https://example.com/article",
  "url": "https://example.com/article",
  "title": "Paginatitel",
  "language": "nl",
  "canonical_url": "https://example.com/article",
  "open_graph": {"og:title": "Paginatitel", "og:type": "article", "article:published_time": "2026-01-01T10:00:00Z"},
  "json_ld": [{"@context": "https://schema.org", "@type": "Article", "headline": "Paginatitel"}],
  "external_links": [{"url": "https://other.example/page", "text": "Bron", "rel": "noopener"}]
}
```

`open_graph` bevat alle `og:*`-tags en de OpenGraph-extensies (`article:*`, `book:*`, `profile:*`, `music:*`, `video:*`). Herhaalde properties worden een lijst. `json_ld` bevat elk geldig `application/ld+json`-blok. `external_links` bevat elke link waarvan de host afwijkt van de pagina-host (een voorloop-`www.` telt als dezelfde host).

### `POST /v1/dns-ssl-audit` — 15 sats

```json
{"domain": "example.com"}
```

Alleen een kale publieke domeinnaam is toegestaan: geen schema, pad, poort of IP-adres. De auditor doet directe DNS-queries via `dnspython` en verbindt voor TLS alleen met gevalideerde publieke IP's op poort 443.

Respons (samengevat):

```json
{
  "domain": "example.com",
  "ascii_domain": "example.com",
  "audited_at": "2026-12-19T12:00:00Z",
  "dns": {
    "A": {"records": ["93.184.216.34"], "status": "ok", "error": null},
    "AAAA": {"records": ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"], "status": "ok", "error": null},
    "MX": {"records": [], "status": "no_records", "error": null},
    "TXT": {"records": ["v=spf1 -all"], "status": "ok", "error": null},
    "SPF": {"found": true, "record": "v=spf1 -all", "valid": true, "all": "-all", "dns_lookups_estimated": 0, "issues": []},
    "DMARC": {"found": true, "record": "v=DMARC1; p=reject; ...", "valid": true, "policy": "reject", "subdomain_policy": null, "percentage": 100, "rua": [], "ruf": [], "alignment": {"dkim": "r", "spf": "r"}, "issues": [], "query_name": "_dmarc.example.com", "query_status": "ok"}
  },
  "tls": {
    "checked": true, "hostname": "example.com", "ip": "93.184.216.34", "port": 443,
    "valid": true, "trusted_chain": true, "hostname_matches": true,
    "issuer": "SSL Corporation", "issuer_dn": {"organization_name": "SSL Corporation", "common_name": "SSL.com TLS ECDSA Issuing CA 2025"},
    "subject": {"common_name": "example.com"}, "subject_alt_names": ["example.com"],
    "valid_from": "2026-11-01T00:00:00Z", "valid_to": "2027-02-22T23:59:59Z",
    "days_remaining": 65, "validity_days": 113, "expired": false, "not_yet_valid": false,
    "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "error": null
  },
  "findings": [{"severity": "info", "code": "tls_valid", "message": "..."}],
  "findings_summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 1},
  "score": 100
}
```

De TLS-inspectie gebruikt twee handshakes: één om het certificaat te lezen en één om de certificaatketen te verifiëren. Hostname-matching wordt apart gecontroleerd. De score start op 100 en trekt gewichten af per bevinding (critical 40, high 20, medium 10, low 5, info 0), met een minimum van 0. Aantallen en records in het voorbeeld hierboven zijn illustratief; de exacte waarden komen uit de live query.

## L402-betaalflow

1. Stuur de POST-request met het JSON-body en **zonder** `Authorization`-header.
2. De API antwoordt met `402 Payment Required`:

   ```http
   HTTP/1.1 402 Payment Required
   WWW-Authenticate: L402 macaroon="<base64-macaroon>", invoice="<bolt11-invoice>"
   Content-Type: application/json
   ```

   ```json
   {
     "error": "payment_required",
     "reason": "missing_authorization",
     "message": "Payment required (DEMO MODE). Use demo_preimage as the preimage and retry with 'Authorization: L402 <macaroon>:<preimage>'.",
     "endpoint": "/v1/clean-markdown",
     "method": "POST",
     "price_sats": 10,
     "currency": "sat",
     "payment_hash": "…",
     "invoice": "demo-invoice-10sats-… (demo) of lnbc… (echte backend)",
     "macaroon": "…",
     "expires_at": "2026-12-19T12:10:00Z",
     "expires_in_seconds": 588,
     "demo_mode": true,
     "discovery": {
       "llms_txt": "http://localhost:8000/llms.txt",
       "openapi": "http://localhost:8000/openapi.json",
       "mcp_manifest": "http://localhost:8000/.well-known/mcp.json"
     },
     "demo_preimage": "0123…cdef",
     "instructions": ["1. …", "2. …", "3. …"]
   }
   ```

   `demo_preimage` staat alleen in het 402-body als `DEMO_MODE=true`.
3. Betaal de BOLT-11-invoice (of gebruik `demo_preimage` in demo modus) en bewaar de preimage (32 bytes, 64 hex-tekens).
4. Herhaal **dezelfde** request met de header `Authorization: L402 <macaroon>:<preimage>`.
5. Bij succes: HTTP 200, de normale JSON-respons en de header `X-L402-Paid-Sats: <prijs>`.

Regels:

- Een macaroon is een echte ondertekende macaroon (via `pymacaroons`, sleutel `L402_SECRET_KEY`) met caveats voor `payment_id`, `payment_hash`, `amount_sats`, `resource` en `expires_at`.
- Tokens zijn **single-use** en gebonden aan één endpoint en één prijs. Een verlopen, hergebruikt, ongeldig of verkeerd-endpoint-token krijgt een nieuwe 402-challenge (met `reason`, bijvoorbeeld `token_already_used`).
- De 402-respons bevat altijd een verse challenge; de `WWW-Authenticate`-header wordt alleen bij 402 verstuurd.
- **Inputvalidatie vóór inwisseling:** bij een request met een geldig L402-token wordt eerst het JSON-body, de URL-syntax en het domein gevalideerd. Bij een validatiefout (HTTP 400, 403 voor geblokkeerde hosts/IP's, of 422) wordt het token **niet** ingewisseld en wordt er **geen** omzet geboekt; je kunt dezelfde macaroon met gecorrigeerde invoer opnieuw gebruiken tot `expires_at`. Zonder `Authorization`-header krijg je altijd eerst een 402-challenge, ook als de body ongeldig is.
- Fouten die pas tijdens de verwerking na inwisseling duidelijk worden (DNS-resolutie naar een privaat IP, fetch-fouten, extractiefouten, interne fouten) volgen de normale flow: het token is dan verbruikt en de betaling is geboekt. Er is geen restitutie-automaat.

### Voorbeeld met curl (demo modus)

```bash
BASE=http://127.0.0.1:8000

# 1. Challenge opvragen
curl -s -i -X POST "$BASE/v1/extract-metadata" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://example.com"}' > /tmp/l402.txt

# 2. Macaroon en demo_preimage uit de body halen
MACAROON=$(sed -n 's/.*"macaroon": "\([^"]*\)".*/\1/p' /tmp/l402.txt | head -n 1)
PREIMAGE=$(sed -n 's/.*"demo_preimage": "\([^"]*\)".*/\1/p' /tmp/l402.txt | head -n 1)

# 3. Betaalde request
curl -s -X POST "$BASE/v1/extract-metadata" \
  -H 'Content-Type: application/json' \
  -H "Authorization: L402 $MACAROON:$PREIMAGE" \
  -d '{"url":"https://example.com"}'
```

## Configuratie

Kopieer `.env.example` naar `.env` en pas de waarden aan. Alle variabelen zijn optioneel voor demo-modus; onderstaande tabel toont de belangrijkste.

| Variabele | Standaard | Omschrijving |
| --- | --- | --- |
| `PUBLIC_BASE_URL` | `http://localhost:8000` | Publieke basis-URL zonder pad of trailing slash; gebruikt in alle discovery-documenten en OpenAPI `servers`. |
| `DEMO_MODE` | `true` | `true`: vaste test-preimage, geen echte sats. `false`: echte Lightning-backend. |
| `DEMO_PREIMAGE` | vast testpreimage | 64 hex-tekens; alleen voor demo. |
| `L402_SECRET_KEY` | onveilige demo-sleutel | Macaroon-sleutel, minimaal 32 tekens. Placeholders (`change-me`, `replace-with`, `insecure`, `demo-only`) worden geweigerd bij `DEMO_MODE=false`. |
| `INVOICE_EXPIRY_SECONDS` | `600` | Geldigheid van invoice en L402-token (60–86400). |
| `REVENUE_GOAL_SATS` | `20000` | Doelbedrag (€ 15,- Level 1). |
| `REVENUE_LEDGER_PATH` | `data/revenue.jsonl` | Pad van het inkomsten-ledger. |
| `LIGHTNING_PROVIDER` | `lnbits` | `lnbits` of `alby_nwc` (alleen bij `DEMO_MODE=false`). |
| `LNBITS_URL` | leeg | Basis-URL van je LNbits-instantie. |
| `LNBITS_INVOICE_KEY` | leeg | LNbits invoice/read-only API-key (geen admin-key). |
| `ALBY_NWC_URL` | leeg | Nostr Wallet Connect-URI (`nostr+walletconnect://…`). |
| `RATE_LIMIT_REQUESTS` | `60` | Maximaal aantal requests per IP per venster (alle routes). |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Vensterduur van de rate limiter. |
| `TRUST_PROXY_HEADERS` | `false` | Vertrouw `CF-Connecting-IP` / `X-Forwarded-For` voor het client-IP. Alleen aanzetten achter een vertrouwde proxy/tunnel. In `docker-compose.yml` staat hij op `true`. |
| `FETCH_TIMEOUT_SECONDS` / `FETCH_CONNECT_TIMEOUT_SECONDS` | `15` / `5` | Time-outs voor uitgaande requests. |
| `FETCH_MAX_BYTES` | `2000000` | Maximale gedownloade omvang (gedecomprimeerd) van een op te halen pagina. |
| `FETCH_MAX_REDIRECTS` | `5` | Maximaal aantal redirects; elke hop wordt opnieuw gevalideerd. |
| `DNS_TIMEOUT_SECONDS` / `TLS_TIMEOUT_SECONDS` | `5` / `8` | Time-outs voor DNS- en TLS-controles. |
| `USER_AGENT` | `L402 Web Tools API/1.0 (+<PUBLIC_BASE_URL>)` | User-Agent voor uitgaande requests. |
| `CLOUDFLARED_TUNNEL_TOKEN` | placeholder | Token van je Cloudflare Tunnel (alleen Docker Compose). |

`MAX_PAYLOAD_BYTES` is vastgezet op maximaal 1.048.576 bytes (1 MiB); een hogere waarde wordt bij het starten geweigerd. `L402_API_BASE_URL`, `L402_MCP_NWC_URL`, `L402_MCP_MAX_PRICE_SATS` en `L402_MCP_DEMO_PREIMAGE` worden alleen door `mcp_server.py` gebruikt.

## Demo-modus en echte Lightning-backends

### Demo-modus (`DEMO_MODE=true`, standaard)

- `DemoBackend` geeft per challenge een unieke test-invoice (`demo-invoice-<sats>sats-<random>`) en gebruikt `DEMO_PREIMAGE` als vaste preimage (en daarmee als vaste `payment_hash`).
- Het 402-body bevat `demo_preimage`, zodat een client of bot de volledige L402-flow lokaal kan testen.
- Elke challenge krijgt een unieke `payment_id`, zodat onderschepte of hergebruikte tokens afzonderlijk worden geweigerd.
- Er worden **geen echte sats** ontvangen. Gebruik dit nooit met een publiek bekende preimage in productie.

### LNbits (`DEMO_MODE=false`, `LIGHTNING_PROVIDER=lnbits`)

- Vereist `LNBITS_URL` en `LNBITS_INVOICE_KEY`. Een invoice/read-only key volstaat; geef nooit een admin-key mee.
- De backend maakt een invoice via `POST {LNBITS_URL}/api/v1/payments` met `{"out": false, "amount": <sats>, "memo": ..., "expiry": <seconden>}` (het `amount`-veld van LNbits is in satoshis) en controleert de betaling via `GET {LNBITS_URL}/api/v1/payments/<payment_hash>`. De backend accepteert ook een `invoice`/read-only key.
- De preimage uit de LNbits-respons wordt gebruikt om het L402-token te verifiëren.

### Alby / Nostr Wallet Connect (`DEMO_MODE=false`, `LIGHTNING_PROVIDER=alby_nwc`)

- Vereist `ALBY_NWC_URL` (`nostr+walletconnect://…`, NIP-47) via de officiële `nostr-sdk`-bindingen.
- De backend maakt een invoice (`make_invoice`, bedrag in millisats), controleert de status (`lookup_invoice`, state `SETTLED`) en gebruikt de preimage om het token te verifiëren.

Bij een echte backend krijgt de client in het 402-body **geen** `demo_preimage`. De preimage komt alleen vrij via de wallet/het Lightning-netwerk. Bij het opvragen van een betaald endpoint wordt de invoice pas geaccepteerd als de backend de betaling als betaald rapporteert en de preimage cryptografisch klopt met de `payment_hash` in de macaroon.

## Inkomsten-tracker

- Elke geslaagde betaling wordt **één keer** duurzaam gelogd als JSONL-regel in `REVENUE_LEDGER_PATH` (flush + `fsync`), met `payment_id`, `payment_hash`, `endpoint`, `amount_sats`, `provider` en `timestamp`. De preimage wordt **nooit** in het ledger opgeslagen.
- De ledger is ook de replay-bescherming: bij een herstart worden gebruikte `payment_id`'s uit het bestand geladen, zodat een token niet opnieuw kan worden ingewisseld.
- Zodra het totaal **strikt boven** `REVENUE_GOAL_SATS` (standaard 20.000 sats, € 15,- Level 1) komt, logt de API eenmalig een `WARNING` via logger `app.revenue`:

  ```text
  REVENUE MILESTONE REACHED: total 20005 sats exceeds the 20000 sats goal (EUR 15 Level 1 goal).
  ```

  De response van die betaling bevat bovendien de header `X-Revenue-Milestone: level-1-20000-sats`. Na een herstart wordt de melding niet opnieuw gegeven als het doel al was overschreden.
- Handmatig rapport (leest het ledger, schrijft niets):

  ```bash
  .venv/Scripts/python.exe -m app.revenue
  ```

  Voorbeeld:

  ```text
  Revenue ledger : data/revenue.jsonl
  Paid requests  : 12
  Total revenue  : 115 sats
  Goal           : 20000 sats (exceeded: no)
  Sats to goal   : 19886
  Per endpoint   :
    /v1/clean-markdown: 7 payments, 70 sats
    /v1/extract-metadata: 3 payments, 15 sats
    /v1/dns-ssl-audit: 2 payments, 30 sats
  ```

## Beveiliging

### SSRF-beveiliging (uitgaande HTTP-requests)

- Alleen `http://` en `https://` URL's op poort 80 of 443. Geen credentials in de URL, geen backslashes, geen IP-literals in geblokkeerde ranges, geen single-label hosts en geen `.local`/`.internal`-namen. Numerieke shorthand-hosts zoals `127.1` of `0177.0.0.1` worden geweigerd.
- `is_ip_blocked()` blokkeert loopback, private, link-local, multicast, reserved, unspecified en CGNAT-adressen (IPv4 én IPv6, inclusief IPv4-mapped IPv6). `localhost` en vergelijkbare namen worden geweigerd.
- **DNS-pinning**: `SafeResolver` resolveert de hostname, valideert elk gevonden IP en `PinnedNetworkBackend` verbindt vervolgens naar precies dat gevalideerde IP, terwijl de originele hostname wordt gebruikt voor de `Host`-header en TLS SNI/certificaatcontrole. DNS-rebinding tussen validatie en verbinding is daardoor niet mogelijk.
- **Redirects** worden handmatig gevolgd: elke hop wordt opnieuw volledig gevalideerd en aan een gevalideerd IP gepind. Het maximum aantal redirects is ingesteld (`FETCH_MAX_REDIRECTS`).
- Limieten op time-out, responsegrootte (ook na decompressie, ter bescherming tegen zip bombs), redirects en ondersteunde content-types. Niet-HTML-responses worden voor de tekst-endpoints geweigerd.

### DNS/TLS-audit

- `dns-ssl-audit` accepteert alleen een kale publieke domeinnaam. De auditor weigert lokale/private namen en IP's.
- DNS-queries gaan rechtstreeks via `dnspython` naar de geconfigureerde resolvers. TLS-verbindingen gaan alleen naar vooraf gevalideerde publieke IP's op poort 443.

### Rate limiting, payload en headers

- Rate limiting per client-IP (sliding window, standaard 60 requests per 60 seconden over alle routes). Bij overschrijding: HTTP 429 met `Retry-After`.
- Zonder `TRUST_PROXY_HEADERS` wordt het socket-IP gebruikt; een gespoofte `X-Forwarded-For` heeft dan geen effect. Staat `TRUST_PROXY_HEADERS=true` (alleen achter de tunnel), dan wordt `CF-Connecting-IP` gebruikt, met `X-Forwarded-For` als fallback.
- Request-body's groter dan 1 MiB krijgen HTTP 413, ook als het `Content-Length`-header ontbreekt (de body wordt geteld tijdens het lezen).
- Beveiligingsheaders op alle responses (ook de generieke 500): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` en `Permissions-Policy: camera=(), microphone=(), geolocation=()`. Betaalde responses, 402/503-responses, pre-validatiefouten en de 500-response krijgen `Cache-Control: no-store`.
- Foutmeldingen lekken geen interne details of stacktraces; onverwachte fouten worden gelogd en als generieke JSON-500 teruggegeven (`{"error": "internal_error", "message": "An internal error occurred."}`).
- `/docs` (Swagger UI) en `/redoc` zijn beschikbaar voor menselijke inspectie; bots gebruiken `/openapi.json` en de self-discovery-documenten.

### Privacy

- `.env.example` bevat uitsluitend neppe voorbeeldwaarden. Er is geen `.env` meegeleverd.
- Secrets worden als `SecretStr` geladen en niet gelogd. Preimages worden niet gelogd en niet in het ledger opgeslagen.
- De trust-proxy-instelling staat standaard uit.

## Docker en Cloudflare Tunnel

De opstelling start twee containers:

- **`api`**: de FastAPI-app onder `uvicorn` (1 worker), draait als non-root uid/gid `10001`, read-only root-filesystem, alle Linux-capabilities gedropt, `no-new-privileges`, alleen `expose: 8000` op het interne Compose-netwerk. De container krijgt **alleen** de API-eigen instellingen via een expliciete allowlist in `docker-compose.yml`.
- **`cloudflared`**: de officiële Cloudflare Tunnel-client, read-only, zonder capabilities, die `https://<jouw-hostname>` naar `http://api:8000` routeert. Alleen deze container krijgt `TUNNEL_TOKEN`.

Er is **nergens een `ports:`-sectie**: er staan geen poorten open op de host. De enige inkomende route is de uitgaande verbinding van `cloudflared` naar Cloudflare. De API is vanaf de host niet direct bereikbaar.

**Geheimen blijven gescheiden.** `docker-compose.yml` gebruikt geen `env_file` voor de `api`-service. `.env` wordt door Compose alleen gebruikt om de allowlist te interpoleren. `CLOUDFLARED_TUNNEL_TOKEN`, `L402_MCP_NWC_URL`, `L402_MCP_MAX_PRICE_SATS`, `L402_API_BASE_URL` en andere hostvariabelen komen daardoor nooit in de API-container, die onbekende webpagina's parseert. De MCP-client draait op de host (of in je MCP-client) en gebruikt `.env` daar.

Let op: de `api`-service is lokaal gebouwd en gedraaid (gezond, non-root, geen poorten, geen capabilities). De `cloudflared`-service is alleen gevalideerd met `docker compose config`; een echte tunnelverbinding vereist een geldig Cloudflare-account en tunnel-token en is in deze ontwikkelomgeving niet live getest.

### Stappen

1. Maak in het Cloudflare Zero Trust-dashboard een tunnel aan (bijvoorbeeld `l402-api`) en kopieer het tunnel-token.
2. Voeg in de tunnel een Public Hostname toe, bijvoorbeeld `api.jouw-domein.nl`, met als service `http://api:8000`. Cloudflare regelt het TLS-certificaat.
3. Maak `.env` op basis van `.env.example` en stel in:

   ```dotenv
   PUBLIC_BASE_URL=https://api.jouw-domein.nl
   CLOUDFLARED_TUNNEL_TOKEN=<jouw echte tunnel-token>
   ```

   Kies daarna demo of productie:

   ```dotenv
   # Demo (testen via de tunnel, geen echte sats):
   DEMO_MODE=true

   # Productie (echte sats):
   DEMO_MODE=false
   LIGHTNING_PROVIDER=lnbits            # of alby_nwc
   LNBITS_URL=https://lnbits.jouw-domein.nl
   LNBITS_INVOICE_KEY=<echte invoice key>
   L402_SECRET_KEY=<python -c "import secrets; print(secrets.token_hex(32))">
   ```

4. Start:

   ```bash
   docker compose up -d --build
   docker compose ps
   docker compose logs -f api cloudflared
   curl -s https://api.jouw-domein.nl/healthz
   ```

5. Controleren dat er geen hostpoorten open staan:

   ```bash
   docker compose port api 8000        # toont ":0" (geen hostmapping)
   docker compose ps                   # PORT(S)-kolom blijft leeg
   ```

6. Stoppen: `docker compose down`. De ledger blijft bewaard in het named volume `api_data` (`REVENUE_LEDGER_PATH=/app/data/revenue.jsonl`).

`docker-compose.yml` zet `TRUST_PROXY_HEADERS=true`, omdat de API alleen via `cloudflared` bereikbaar is en het echte client-IP uit de Cloudflare-headers moet komen. Draai de API niet rechtstreeks op het internet met deze instelling aan.

Compose-configuratie valideren zonder iets te starten:

```bash
docker compose --env-file .env.example config
```

## MCP-server voor AI-agents

`mcp_server.py` is een stdio-MCP-server (MCP Python SDK v2) met drie tools:

| Tool | Endpoint | Prijs |
| --- | --- | ---: |
| `clean_markdown(url)` | `POST /v1/clean-markdown` | 10 sats |
| `extract_metadata(url)` | `POST /v1/extract-metadata` | 5 sats |
| `dns_ssl_audit(domain)` | `POST /v1/dns-ssl-audit` | 15 sats |

De meegeleverde `L402Client` valideert de tool-invoer eerst lokaal (JSON-schema, URL-syntax, geblokkeerde hosts/IP's en domeinnaam). Ongeldige invoer geeft direct een `InvalidInputError` zonder HTTP-call, invoice of betaling. Daarna handelt de client HTTP 402 automatisch af:

1. Eerste POST zonder `Authorization`.
2. Bij 402: challenge uit de JSON-body (of `WWW-Authenticate`-header) lezen.
3. **Demo-modus**: `demo_preimage` uit het 402-body (of `L402_MCP_DEMO_PREIMAGE`) gebruiken.
4. **Echte modus**: `price_sats` moet aanwezig zijn en mag niet boven `L402_MCP_MAX_PRICE_SATS` (standaard 100) liggen. De invoice wordt betaald via `L402_MCP_NWC_URL` (Nostr Wallet Connect, `pay_invoice`) of via een geïnjecteerde `invoice_payer`.
5. Eén keer opnieuw proberen met `Authorization: L402 <macaroon>:<preimage>`. Daarna wordt het token niet opnieuw gebruikt. Wijst de API het verzoek met 400/403/422 af, dan is het token aan API-zijde niet ingewisseld; de client probeert het niet automatisch opnieuw.

Zonder wallet en zonder demo-preimage geeft de tool een duidelijke foutmelding met de factuur, zodat de gebruiker handmatig kan betalen.

### Configuratie in een MCP-client

Voorbeeld voor een MCP-client die stdio-servers start (pas paden aan; gebruik de juiste Python uit je `.venv`):

```json
{
  "mcpServers": {
    "l402-web-tools": {
      "command": "D:/tomske/l402-m2m-api/.venv/Scripts/python.exe",
      "args": ["D:/tomske/l402-m2m-api/mcp_server.py"],
      "env": {
        "L402_API_BASE_URL": "http://127.0.0.1:8000",
        "L402_MCP_MAX_PRICE_SATS": "100",
        "L402_MCP_NWC_URL": ""
      }
    }
  }
}
```

- `L402_API_BASE_URL`: basis-URL van de API (standaard `http://127.0.0.1:8000`). In productie bijvoorbeeld `https://api.jouw-domein.nl`.
- `L402_MCP_NWC_URL`: optioneel; echte NWC-connection string voor automatische betalingen. Laat leeg voor demo of handmatige betaling.
- `L402_MCP_MAX_PRICE_SATS`: prijsplafond per tool-call in sats (standaard 100). Ontbreekt `price_sats` in een 402-respons, dan weigert de client automatisch te betalen.
- `L402_MCP_DEMO_PREIMAGE`: optioneel; normaal komt de demo-preimage uit de 402-respons.

Machine-leesbare manifesten staan op `GET /.well-known/mcp.json` en in de repository (`mcp_server.py`, `smithery.yaml` en `glama.json`). De MCP-server gebruikt dezelfde `.env` (via `python-dotenv`, zonder bestaande omgevingsvariabelen te overschrijven) en heeft geen extra afhankelijkheden nodig buiten `requirements.txt`.

## Tests draaien

```bash
cd l402-m2m-api
.venv/Scripts/python.exe -m pytest -q
```

`test_suite.py` bevat 134 tests en parametrisaties die onder andere dekken:

- configuratievalidatie en `.env.example` (demo-configuratie, productie-weigering van placeholders);
- 402-challenges, `WWW-Authenticate`, single-use tokens, replay, verlopen tokens, verkeerd endpoint, verkeerde preimage;
- inputvalidatie vóór inwisseling: een ongeldige body, URL of domein met een geldig token geeft 400/403/422 zonder ledger-regel, en hetzelfde token werkt daarna nog voor gecorrigeerde invoer;
- de volledige demo-flow voor alle drie endpoints en de echte-providerflow met een nep-backend;
- markdown-, metadata- en DNS/TLS-logica, inclusief SPF/DMARC-parsing, certificaatanalyse en scoreberekening;
- SSRF-blokkades (private/loopback/link-local/reserved, redirects, DNS-pinning, numerieke hosts, credentials, poorten);
- rate limiting per IP, payload-limiet van 1 MiB, beveiligingsheaders en generieke JSON-500-foutafhandeling;
- inkomsten-ledger, eenmalige milestone-melding boven 20.000 sats, CLI-rapport;
- discovery-documenten, OpenAPI en productie-variant zonder demo-details;
- de MCP-server: tools, lokale invoervalidatie zonder HTTP-call, automatische demo-betaling, prijsplafond, NWC-aanroep en foutpaden.

De tests gebruiken geen echte Lightning-betalingen en geen echte externe netwerken voor de functionele paden (alleen lokale sockets voor de TLS-tests).

## Projectstructuur

```text
l402-m2m-api/
├── app/
│   ├── __init__.py
│   ├── main.py              # create_app(), routes, middleware, OpenAPI, foutafhandeling
│   ├── config.py            # Settings (pydantic-settings) en validatie
│   ├── catalog.py           # endpoints, prijzen, schema's, MCP-toolnamen
│   ├── models.py            # Pydantic request/response-modellen
│   ├── errors.py            # AppError-hiërarchie en HTTP-mapping
│   ├── l402.py              # L402Service: macaroons, challenge, verificatie
│   ├── lightning.py         # DemoBackend, LnbitsBackend, AlbyNwcBackend
│   ├── revenue.py           # RevenueTracker, ledger, milestone, CLI
│   ├── middleware.py        # L402-middleware, rate limiter, bodylimiet, headers
│   ├── discovery.py         # llms.txt, ai-plugin, mcp-manifest, root-index
│   ├── request_validation.py # gedeelde invoervalidatie vóór inwisseling en 422-payload
│   ├── security.py          # URL-validatie, SSRF-blokkade, SafeResolver, PinnedNetworkBackend, SafeFetcher
│   ├── html_utils.py        # gedeelde HTML-helpers
│   ├── markdown_service.py  # clean-markdown
│   ├── metadata_service.py  # extract-metadata
│   └── dns_ssl_service.py   # dns-ssl-audit
├── mcp_server.py            # MCP stdio-server + L402Client
├── smithery.yaml            # Smithery-configuratie voor stdio-MCP-server
├── glama.json               # Glama-maintainersbestand
├── test_suite.py            # Pytest-suite
├── pytest.ini
├── requirements.txt
├── requirements-dev.txt
├── .env.example             # alleen neppe voorbeeldwaarden
├── .gitignore
├── .dockerignore
├── Dockerfile               # multi-stage, non-root uid 10001
├── docker-compose.yml       # api + cloudflared, geen hostpoorten
└── README.md
```

## Beperkingen en ontwerpkeuzes

- **Eén worker.** Rate limiter, openstaande challenges en de in-memory state van de `RevenueTracker` leven in het proces. Draai daarom één uvicorn-worker (zoals in de Dockerfile). De ledger op schijf voorkomt dubbeleboekingen en replay na herstart. Voor meerdere workers of replicas is een gedeelde store (bijvoorbeeld Redis) nodig; die zit niet in dit project.
- **Rate-limit-vensters en openstaande invoices** verdwijnen bij een herstart. Dat is veilig: ongebruikte tokens blijven geldig tot `expires_at`, gebruikte tokens staan in het ledger.
- **Geen JavaScript-rendering.** Pagina's worden als HTML opgehaald en server-side geparsed. Sites die volledig client-side renderen leveren weinig Markdown of metadata op.
- **Alleen poorten 80 en 443** voor uitgaande requests, en alleen voor URL's zonder credentials. Dat is een bewuste SSRF-beperking.
- **`dns-ssl-audit` gebruikt directe DNS-queries** via de resolvers van de host/container en een directe TLS-verbinding op poort 443 naar een gevalideerd publiek IP. Bij domeinen zonder A/AAAA-record wordt de TLS-controle overgeslagen en verschijnt er een bevinding.
- **Score is een heuristiek** (100 minus severity-gewichten), geen formeel beveiligingscertificaat. SPF telt mecanismen die extra DNS-lookups kosten; de 10-lookup-limiet van RFC 7208 is een benadering.
- **Streaming responses** worden niet ondersteund; de onderzochte pagina's zijn begrensd in grootte en tijd.
- **Echte LNbits- en NWC-betalingen** zijn in deze ontwikkelomgeving niet live tegen een wallet getest; de integratie is getest met gemockte HTTP/NWC-aanroepen en de DEMO-flow is end-to-end getest. Doe voor productie een kleine live-smoketest: zet `DEMO_MODE=false` met je LNbits- of NWC-wallet, vraag één 402-challenge op voor het goedkoopste endpoint (`extract-metadata`, 5 sats), betaal de invoice, controleer de 200-response en de header `X-L402-Paid-Sats: 5`, en bekijk daarna het ledger en het CLI-rapport (commando: python -m app.revenue). Controleer daarna de replay (zelfde token nogmaals → 402 `token_already_used`).
- **Cloudflare Tunnel** is niet live getest (geen echt token/account in de ontwikkelomgeving); de Compose-configuratie en de `api`-service zijn wel getest. Volg de stappen hierboven, controleer `docker compose logs cloudflared` en roep `https://<jouw-hostname>/healthz` aan met curl.
- **Geen restituties.** Een betaald token dat tijdens de verwerking faalt (upstream-fout, DNS-resolutie naar een privaat IP, extractiefout) is verbruikt en de omzet is geboekt. Alleen validatiefouten die vóór inwisseling worden gevonden (400/403/422 op schema, URL-syntax, geblokkeerde host of domein) laten het token intact.
- **EUR-conversie** is niet geïmplementeerd: het doel staat vast in sats (20.000 sats ≈ € 15,- Level 1). De milestone-melding gebruikt de sats-drempel.
- **`L402_SECRET_KEY` roteren** maakt alle openstaande macaroons ongeldig; dat is een veilige manier om lopende tokens in te trekken.
