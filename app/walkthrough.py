"""Shared light-theme 20-second interactive feature animations.

Every public HTML page embeds one plain inline ``<script>`` block that drives a
custom scenario: five SVG nodes, five steps and four controls (Play, Pause,
Replay, Stap). All DOM updates use textContent, classList and setAttribute, so
the engine runs under the strict SHA-256 CSP of every page with no inline event
handlers and no external assets.
"""

from __future__ import annotations

import html
from dataclasses import dataclass

WALKTHROUGH_SECONDS = 20
WALKTHROUGH_STEP_SECONDS = 4
WALKTHROUGH_STEP_COUNT = 5

SECURITY_TITLE = "In 20s: Zero-Payload-Logging & Cryptografische Server-Verificatie"
PRICING_TITLE = "In 20s: Eerlijke micro-betalingen vanaf 5 sats zonder abonnement"


@dataclass(frozen=True)
class WalkthroughScenario:
    """One custom 20-second animation for one public page."""

    title: str
    nodes: tuple[tuple[str, str], ...]
    steps: tuple[tuple[str, str], ...]


def _scenario(title: str, nodes: tuple[tuple[str, str], ...], steps: tuple[tuple[str, str], ...]) -> WalkthroughScenario:
    if len(nodes) != WALKTHROUGH_STEP_COUNT or len(steps) != WALKTHROUGH_STEP_COUNT:
        raise ValueError("Every walkthrough scenario needs exactly five nodes and five steps.")
    return WalkthroughScenario(title=title, nodes=nodes, steps=steps)


WALKTHROUGH_SCENARIOS: dict[str, WalkthroughScenario] = {
    "/": _scenario(
        "In 20s: Van Vraag -> HTTP 402 -> Lightning QR -> Direct Antwoord zonder Account",
        (
            ("Jouw vraag", "&#128100;"),
            ("HTTP 402", "&#128274;"),
            ("QR / WebLN", "&#9889;"),
            ("L402 API", "&#9881;"),
            ("Antwoord", "&#9989;"),
        ),
        (
            ("1. Jij stuurt een vraag", "Bijvoorbeeld: maak een Security Report van example.com. Geen account en geen API-sleutel nodig."),
            ("2. HTTP 402 met Lightning-invoice", "De API antwoordt met HTTP 402, een L402-macaroon en een BOLT-11 invoice. De prijs staat vast in sats."),
            ("3. Scan de QR of betaal met WebLN", "Je wallet betaalt de invoice. Je ontvangt een preimage als cryptografisch betalingsbewijs."),
            ("4. De tool draait in de sandbox", "De API controleert je betaling en start direct de gevraagde tool. Mislukt de call? Dan betaal je 0 sats."),
            ("5. Direct antwoord zonder account", "Je krijgt JSON of Markdown met een SHA-256-bewijs en X-L402-Receipt. Geen abonnement en geen cookie."),
        ),
    ),
    "/app": _scenario(
        "In 20s: Kies een taak -> Scan QR of klik WebLN -> Download je schone rapport",
        (
            ("Kies taak", "&#128203;"),
            ("Vul URL in", "&#9998;"),
            ("QR / WebLN", "&#9889;"),
            ("Sandbox", "&#128295;"),
            ("Rapport", "&#128196;"),
        ),
        (
            ("1. Kies een taak", "Kies een tab: Security Report, Site Audit, Reader, PDF naar Markdown, Screenshot, Webhook of Marketplace."),
            ("2. Vul je URL of domein in", "De Web App controleert je invoer lokaal en toont vooraf de vaste prijs in sats."),
            ("3. Scan de QR of klik op WebLN", "Bij HTTP 402 verschijnt de Lightning QR. Betaal met je wallet of met één klik via WebLN."),
            ("4. De tool doet het werk", "Je call draait in de sandbox. Alleen een geslaagde call (HTTP 200) wordt afgerekend."),
            ("5. Download je schone rapport", "Krijg JSON of Markdown, kopieer het resultaat of download je rapport. Geen account nodig."),
        ),
    ),
    "/playground": _scenario(
        "In 20s: Hoe een AI-agent automatisch een 402-challenge oplost",
        (
            ("AI-agent", "&#129302;"),
            ("POST call", "&#128225;"),
            ("HTTP 402", "&#128274;"),
            ("Betaal QR", "&#9889;"),
            ("200 JSON", "&#9989;"),
        ),
        (
            ("1. De AI-agent stuurt een POST", "Een agent roept een tool aan zonder account. De eerste call heeft nog geen Authorization-header."),
            ("2. De API geeft HTTP 402", "Het antwoord bevat WWW-Authenticate: L402, een macaroon, een invoice en de vaste prijs in sats."),
            ("3. De agent betaalt de Lightning-invoice", "De agent of wallet betaalt de invoice en krijgt de preimage terug als betalingsbewijs."),
            ("4. De agent herhaalt de call met L402", "Met Authorization: L402 <macaroon>:<preimage> controleert de API de betaling automatisch."),
            ("5. HTTP 200 met JSON", "De tool draait en de agent krijgt het resultaat. Mislukt de call, dan wordt er 0 sats afgeschreven."),
        ),
    ),
    "/topup": _scenario(
        "In 20s: 1x 100 of 500 sats opwaarderen -> Honderden calls uitvoeren met één sleutel",
        (
            ("Kies sats", "&#128176;"),
            ("Lightning QR", "&#9889;"),
            ("Preimage", "&#128273;"),
            ("Saldo", "&#128179;"),
            ("Calls", "&#128640;"),
        ),
        (
            ("1. Kies 100 of 500 sats", "Kies een bedrag voor een snelle start. 5.000 sats is de voordeelbundel met de meeste calls."),
            ("2. Betaal de Lightning QR", "Scan de invoice met je wallet of klik op Betaal met WebLN. Geen e-mail en geen account nodig."),
            ("3. Activeer je saldo", "Plak de preimage of laat de pagina die automatisch invullen. Je sleutel blijft lokaal in je browser."),
            ("4. Bewaar één sleutel", "Je ontvangt een multi-use macaroon:preimage. Geldig 12 maanden na je laatste gebruik."),
            ("5. Honderden calls, één sleutel", "Gebruik dezelfde sleutel voor elke tool. Geslaagde calls trekken sats af; mislukte calls kosten 0 sats."),
        ),
    ),
    "/pricing": _scenario(
        PRICING_TITLE,
        (
            ("5 sats start", "&#128176;"),
            ("Vaste prijs", "&#128203;"),
            ("HTTP 402", "&#128274;"),
            ("Alleen 200", "&#9989;"),
            ("Geen abo", "&#128683;"),
        ),
        (
            ("1. Eerlijke prijs vanaf 5 sats", "Elke tool heeft een vaste prijs in sats. Je ziet de prijs vooraf, zonder abonnement of minimumverbruik."),
            ("2. Betaal per geslaagde call", "Je betaalt alleen als de call lukt (HTTP 200). Time-outs, blokkades en fouten kosten 0 sats."),
            ("3. Geen abonnement", "Geen maandelijkse kosten, geen creditcard en geen opzegtermijn. Je koopt alleen sats wanneer je ze nodig hebt."),
            ("4. Prepaid bundels", "Met 100 of 500 sats start je direct. De 5.000-sats bundel geeft honderden calls met 12 maanden geldigheid."),
            ("5. Transparante prijstabel", "Alle endpoints, sats-prijzen en euro/dollar-schattingen staan open in de tabel. Geen verborgen kosten."),
        ),
    ),
    "/economics": _scenario(
        PRICING_TITLE,
        (
            ("Vaste sats", "&#128176;"),
            ("Kosten VPS", "&#128421;"),
            ("Open cijfers", "&#128202;"),
            ("Fair billing", "&#9989;"),
            ("Geen abo", "&#128683;"),
        ),
        (
            ("1. Eerlijke micro-betalingen vanaf 5 sats", "De prijs per call is vast in sats. Rekenomzet en werkelijke omzet staan open op deze pagina."),
            ("2. Alleen HTTP 200 telt", "Mislukte calls worden niet afgeschreven. Prepaid saldo daalt alleen bij een geslaagde call."),
            ("3. Kosten en doel", "Het doel is om hosting en domein terug te verdienen. De maandlasten en afstand tot het doel zijn zichtbaar."),
            ("4. Cash vs. omzet", "Betaalde top-ups zijn vooruitbetaald saldo. Omzet telt pas wanneer een call het saldo verbruikt."),
            ("5. Zonder abonnement", "Geen terugkerende facturen of seats. Elke betaling is een kleine, transparante Lightning-microbetaling."),
        ),
    ),
    "/about": _scenario(
        SECURITY_TITLE,
        (
            ("Geen account", "&#128100;"),
            ("Zero payload", "&#128683;"),
            ("Hash-log", "&#128274;"),
            ("Server-proof", "&#128273;"),
            ("Open source", "&#128187;"),
        ),
        (
            ("1. Geen account nodig", "SatsForge vraagt geen naam, e-mail of creditcard. Je betaalt per call met een Lightning-preimage."),
            ("2. Zero-Payload-Logging", "We slaan geen request- of response-inhoud op. Tellers bevatten alleen netwerk-buckets en gehashte sleutels."),
            ("3. IP-adressen worden kortstondig verwerkt", "Een open invoice bewaart tijdelijk een hergebruik-sleutel. Na betaling wissen we die direct."),
            ("4. Cryptografische server-verificatie", "Serverbeslissingen zijn controleerbaar met SHA-256 hashes, een integriteitsmanifest en een publieke sleutel."),
            ("5. Open en eerlijk", "De broncode, discovery-manifesten en het beveiligingspostuur staan open. Zo weet je precies wat de server doet."),
        ),
    ),
    "/privacy": _scenario(
        SECURITY_TITLE,
        (
            ("Geen cookie", "&#128683;"),
            ("Zero payload", "&#128274;"),
            ("Netwerkbucket", "&#128225;"),
            ("Wissen", "&#129529;"),
            ("Server-proof", "&#9989;"),
        ),
        (
            ("1. Zero-Payload-Logging", "Request- en response-inhoud wordt nooit opgeslagen. Alleen de data die nodig is voor betalen en rate-limiting blijft."),
            ("2. Geen tracking of advertenties", "Geen tracking-cookies, geen externe fonts, geen CDNs en geen third-party analytics."),
            ("3. Alleen netwerk-buckets", "Tellers gebruiken IPv4 /24 of IPv6 /48 buckets en gehashte klantsleutels, geen volledige IP-logs."),
            ("4. Tijdelijke factuursleutel", "Een open factuur bewaart een hergebruik-sleutel (IPv4 of IPv6 /64). Na betaling wissen we die direct."),
            ("5. Cryptografische server-verificatie", "Een publiek manifest met SHA-256 hashes en een ondertekend bewijs maken serverwijzigingen controleerbaar."),
        ),
    ),
    "/terms": _scenario(
        SECURITY_TITLE,
        (
            ("Spelregels", "&#128220;"),
            ("Zero payload", "&#128274;"),
            ("Alleen 200", "&#9989;"),
            ("12 maanden", "&#128197;"),
            ("Server-proof", "&#128273;"),
        ),
        (
            ("1. Duidelijke regels vooraf", "Gebruik de API alleen voor openbare websites. Privé-adressen en interne netwerken zijn geblokkeerd."),
            ("2. Zero-Payload-Logging", "Je request-inhoud wordt niet bewaard. Alleen betalings- en gelimiteerde tellergegevens blijven bestaan."),
            ("3. Alleen HTTP 200 settle", "Een mislukte call kost 0 sats. Prepaid saldo wordt alleen bij een geslaagde call afgeschreven."),
            ("4. Prepaid credit", "Saldo blijft 12 maanden geldig na je laatste gebruik. Verlopen tokens worden automatisch opgeruimd."),
            ("5. Cryptografische server-verificatie", "De server publiceert hashes en manifesten. Zo kun je controleren dat de regels en code overeenkomen."),
        ),
    ),
    "/legal": _scenario(
        SECURITY_TITLE,
        (
            ("Fair billing", "&#9878;"),
            ("Zero payload", "&#128274;"),
            ("200 = betalen", "&#9989;"),
            ("Fout = 0 sats", "&#128176;"),
            ("Server-proof", "&#128273;"),
        ),
        (
            ("1. Fair billing: alleen HTTP 200", "Je betaalt uitsluitend voor een geslaagde call. Een fout, time-out of blokkade kost 0 sats."),
            ("2. Zero-Payload-Logging", "We bewaren geen inhoud van je request of response. Alleen gehashte tellers en tijdelijke betaaldata."),
            ("3. Prepaid saldo", "Een call trekt alleen sats af als die lukt. Je ziet het resultaat en de kosten direct in het antwoord."),
            ("4. Betwisten en support", "Neem contact op via e-mail of GitHub Issues. We lossen fouten op zonder dat je een account nodig hebt."),
            ("5. Cryptografische server-verificatie", "Elke betaalde call kan een getekend X-L402-Receipt bevatten. Met SHA-256 hashes kun je het bewijs controleren."),
        ),
    ),
    "/contact": _scenario(
        SECURITY_TITLE,
        (
            ("Mail support", "&#9993;"),
            ("Geen account", "&#128683;"),
            ("Veilig melden", "&#128737;"),
            ("Server-proof", "&#128274;"),
            ("Snel antwoord", "&#9989;"),
        ),
        (
            ("1. Eén direct kanaal", "Mail ons voor support, saldo of een technische vraag. Je hoeft geen account aan te maken."),
            ("2. Zero-Payload-Logging", "Deel nooit je preimage, seed phrase of wallet-sleutel in een openbaar issue. Wij vragen er nooit om."),
            ("3. Veilig melden", "Vond je een beveiligingsprobleem? Gebruik security.txt of mail ons zonder exploitdetails in het openbaar."),
            ("4. Cryptografische server-verificatie", "Controleer onze server met het publieke manifest, SHA-256 hashes en het ondertekende integriteitsbewijs."),
            ("5. Hulp bij activatie", "Vraag hulp bij /app, /topup of een mislukte betaling. We helpen je snel verder zonder abonnement."),
        ),
    ),
    "/tools/js-web-scraper": _scenario(
        "In 20s: Zware JavaScript-website -> Headless Chromium -> Schone Markdown",
        (
            ("JS-website", "&#127760;"),
            ("URL check", "&#128274;"),
            ("Chromium", "&#9881;"),
            ("Markdown", "&#128196;"),
            ("Klaar", "&#9989;"),
        ),
        (
            ("1. Zware JavaScript-website", "Een pagina die zonder browser leeg blijft: denk aan een SPA die zijn inhoud pas na laden opbouwt."),
            ("2. SSRF-veilige URL-check", "De URL wordt alleen via openbare HTTPS geprobeerd. Privé-IP's en interne netwerken worden geblokkeerd."),
            ("3. Headless Chromium rendert de pagina", "De browser wacht op netwerk en scripts, voert de pagina uit in een sandbox en negeert tracking."),
            ("4. Schone Markdown als resultaat", "De DOM wordt opgeschoond naar LLM-vriendelijke Markdown, plus metadata en titel. Geen ruis of scripts."),
            ("5. Eén call, vaste prijs", "Betaal 35 sats via L402 of prepaid saldo. Alleen HTTP 200 settles; bij een fout betaal je 0 sats."),
        ),
    ),
    "/tools/dns-ssl-checker": _scenario(
        "In 20s: Domein invoeren -> DNS, SPF, DMARC & TLS scan -> Rapportcijfer 9/10",
        (
            ("Domein", "&#127760;"),
            ("DNS-check", "&#128225;"),
            ("SPF+DMARC", "&#9993;"),
            ("TLS-scan", "&#128274;"),
            ("9/10", "&#9989;"),
        ),
        (
            ("1. Voer je domein in", "Typ bijvoorbeeld example.com. Geen account of API-sleutel nodig; de prijs staat vast op 15 sats."),
            ("2. DNS-records controleren", "We kijken naar A/AAAA, MX, NS en CNAME. Ontbrekende of zwakke records komen direct in het rapport."),
            ("3. SPF en DMARC lezen", "De scanner controleert je e-mailbeveiliging: SPF-policy, DMARC-policy en mogelijke lekken."),
            ("4. TLS scannen", "Certificaat, geldigheid, hostname-match en TLS-versie worden via een veilige verbinding getest."),
            ("5. Rapportcijfer op 10", "Je krijgt een score zoals 9/10 met badges, bevindingen en concrete actiepunten. Mislukt de call? 0 sats."),
        ),
    ),
    "/tools/pdf-to-markdown": _scenario(
        "In 20s: Rommelige PDF-link -> SSRF-veilige check -> Strakke Markdown",
        (
            ("PDF-link", "&#128279;"),
            ("SSRF-check", "&#128274;"),
            ("PDF parser", "&#128196;"),
            ("Markdown", "&#128221;"),
            ("Bewijs", "&#9989;"),
        ),
        (
            ("1. Plak een rommelige PDF-link", "Een publieke URL naar een PDF is genoeg. Geen bestand uploaden en geen account aanmaken."),
            ("2. SSRF-veilige controle", "We controleren het domein, volgen alleen veilige redirects en blokkeren privé-adressen en interne hosts."),
            ("3. De PDF wordt geparseerd", "De download is begrensd in grootte en tijd. De parser haalt tekst, koppen en tabellen uit het document."),
            ("4. Strakke Markdown", "Je krijgt schone, LLM-vriendelijke Markdown met behoud van structuur. Geen layout-rommel of images."),
            ("5. SHA-256 bewijs", "De respons bevat een hash van de bron-PDF. Kosten: 10 sats per geslaagde call; falen kost 0 sats."),
        ),
    ),
    "/tools/anonymous-screenshot": _scenario(
        "In 20s: Jouw IP blijft verborgen -> Sandboxed Screenshot/PDF + SHA-256 bewijs",
        (
            ("Jouw verzoek", "&#128100;"),
            ("Proxy-schild", "&#128737;"),
            ("Sandbox", "&#128421;"),
            ("Shot / PDF", "&#128247;"),
            ("SHA-256", "&#128273;"),
        ),
        (
            ("1. Jouw IP blijft verborgen", "De ophaalactie gebeurt op onze server. De doelwebsite ziet ons egress-IP, niet jouw netwerk."),
            ("2. URL en SSRF-check", "Alleen openbare HTTPS-adressen zijn toegestaan. Privé-IP's, metadata-endpoints en interne hosts worden geweigerd."),
            ("3. Sandboxed browser", "Chromium draait geïsoleerd in een sandbox. Cookies en persoonlijke profielen worden nooit meegenomen."),
            ("4. Screenshot of PDF", "Kies een PNG-screenshot of een volledige PDF. Je krijgt het beeld direct terug als data of download."),
            ("5. SHA-256 bewijs", "Elke capture krijgt een SHA-256 hash als bewijs. Eén call kost 50 sats; alleen HTTP 200 settles."),
        ),
    ),
    "/tools/disposable-webhook": _scenario(
        "In 20s: Tijdelijke URL maken -> Webhook opvangen -> Live inspecteren",
        (
            ("Maak inbox", "&#128279;"),
            ("Tijdelijke URL", "&#128225;"),
            ("POST komt aan", "&#128229;"),
            ("Live inspect", "&#128269;"),
            ("1 uur weg", "&#9201;"),
        ),
        (
            ("1. Maak een tijdelijke URL", "Met één call open je een Webhook Box voor 1 uur. Je krijgt een unieke publieke URL terug."),
            ("2. Stuur je webhook", "Laat een dienst, formulier of test een POST sturen. De inbox vangt headers, query en body op."),
            ("3. Live inspecteren", "Bekijk requests met methode, tijd, IP-bucket en inhoud als platte tekst. Maximaal 25 requests en 64 KB per stuk."),
            ("4. Veilig en geïsoleerd", "De inbox is gescheiden per token, verloopt automatisch en accepteert alleen tijdelijke testdata."),
            ("5. Opgeruimd na 1 uur", "Na afloop wordt de inbox verwijderd. Eén Webhook Box kost 20 sats; falen kost 0 sats."),
        ),
    ),
    "/tools/agent-memory-escrow": _scenario(
        "In 20s: Agent Vault, Fix-Registry & Escrow tussen AI-agents",
        (
            ("Agent A", "&#129302;"),
            ("Agent Vault", "&#128274;"),
            ("Fix-Registry", "&#128295;"),
            ("Escrow", "&#9878;"),
            ("Agent B", "&#129302;"),
        ),
        (
            ("1. Agent A bewaart een geheim", "De Agent Vault slaat kleine versleutelde waarden op met een zero-knowledge token. De server ziet de inhoud niet."),
            ("2. Agent A publiceert een fix", "De Fix-Registry legt een herbruikbare oplossing of foutcode vast, zodat andere agents die kunnen vinden."),
            ("3. Agent B betaalt voor toegang", "Twee agents spreken een prijs af in sats. Het bedrag gaat in escrow in plaats van direct naar de maker."),
            ("4. Escrow controleert de levering", "De Fix-Registry of vault-check bevestigt dat de afspraak is nagekomen. Daarna wordt de betaling vrijgegeven."),
            ("5. Eerlijk afgerekend", "Levering klopt? Dan ontvangt de maker de sats. Klopt het niet, dan gaat het bedrag terug. Geen account nodig."),
        ),
    ),
}

# Backwards-compatible alias: homepage steps were the original shared walkthrough.
WALKTHROUGH_STEPS: tuple[tuple[str, str], ...] = WALKTHROUGH_SCENARIOS["/"].steps


def get_scenario(path: str = "/") -> WalkthroughScenario:
    """Return the custom scenario for a public page, falling back to the homepage."""
    return WALKTHROUGH_SCENARIOS.get(path, WALKTHROUGH_SCENARIOS["/"])


WALKTHROUGH_CSS = """
.wt { margin: 24px 0; padding: 20px 22px; border: 1px solid #E2E8F0; border-radius: 16px; background: #FFFFFF; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 12px 32px rgba(15, 23, 42, 0.06); }
.wt-head { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 12px; }
.wt-eyebrow { margin: 0 0 4px; color: #B45309; font-family: var(--mono, ui-monospace, monospace); font-size: 0.72rem; font-weight: 800; letter-spacing: 0.09em; text-transform: uppercase; }
.wt-title { margin: 0; color: #0F172A; font-size: clamp(1.08rem, 2.2vw, 1.32rem); line-height: 1.28; letter-spacing: -0.015em; }
.wt-sub { margin: 5px 0 0; color: #475569; font-size: 0.9rem; }
.wt-svg { display: block; width: 100%; height: auto; margin: 14px 0 10px; padding: 4px; border: 1px solid #E2E8F0; border-radius: 12px; background: #F8FAFC; }
.wt-node rect { fill: #FFFFFF; stroke: #CBD5E1; stroke-width: 2; transition: fill 0.2s ease, stroke 0.2s ease; }
.wt-node text { fill: #334155; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; font-size: 13px; font-weight: 700; text-anchor: middle; }
.wt-node .wt-icon { fill: #0284C7; font-size: 20px; }
.wt-node.active rect { fill: #FFFBEB; stroke: #D97706; stroke-width: 3; }
.wt-node.active text { fill: #0F172A; }
.wt-node.active .wt-icon { fill: #D97706; }
.wt-arrow { stroke: #94A3B8; stroke-width: 2; fill: none; marker-end: url(#wt-arrowhead); }
.wt-arrow.active { stroke: #D97706; stroke-width: 3; }
.wt-caption { min-height: 3.2em; margin: 8px 0; padding: 12px 14px; border-radius: 10px; background: #F8FAFC; border: 1px solid #E2E8F0; color: #334155; }
.wt-caption strong { display: block; margin-bottom: 2px; color: #0F172A; }
.wt-caption span { color: #475569; font-size: 0.93rem; }
.wt-progress { height: 8px; border-radius: 999px; background: #E2E8F0; overflow: hidden; margin: 10px 0 4px; }
.wt-progress span { display: block; height: 100%; width: 0%; background: linear-gradient(90deg, #F59E0B, #D97706); transition: width 0.1s linear; }
.wt-controls { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-top: 10px; }
.wt-buttons { display: flex; flex-wrap: wrap; gap: 8px; }
.wt-buttons button { font: inherit; padding: 8px 13px; border-radius: 9px; border: 1px solid #CBD5E1; background: #FFFFFF; color: #0F172A; cursor: pointer; font-weight: 700; }
.wt-buttons button:hover { border-color: #D97706; background: #FFFBEB; }
.wt-buttons button:focus-visible { outline: 2px solid #0284C7; outline-offset: 2px; }
.wt-buttons button.wt-primary { background: #F59E0B; color: #111827; border-color: #D97706; }
.wt-buttons button.wt-primary:hover { background: #D97706; color: #111827; }
.wt-step-label { font-family: var(--mono, ui-monospace, monospace); font-size: 0.8rem; color: #475569; }
@media (prefers-reduced-motion: reduce) { .wt-node rect, .wt-progress span { transition: none; } }
@media (max-width: 640px) { .wt { padding: 16px; } .wt-buttons button { flex: 1 1 auto; } }
"""


def walkthrough_markup(path: str = "/") -> str:
    """Return the walkthrough HTML fragment with a scenario-specific SVG diagram."""
    scenario = get_scenario(path)
    first_title, first_body = scenario.steps[0]
    safe_first_title = html.escape(first_title, quote=True)
    safe_first_body = html.escape(first_body, quote=True)
    node_parts = []
    for index, (label, icon) in enumerate(scenario.nodes):
        active = " active" if index == 0 else ""
        x = 14 + index * 138
        node_parts.append(
            f'<g class="wt-node{active}" id="wt-node-{index}" transform="translate({x},26)">'
            '<rect width="120" height="74" rx="12"></rect>'
            f'<text class="wt-icon" x="60" y="30">{icon}</text>'
            f'<text x="60" y="56">{html.escape(label, quote=True)}</text>'
            "</g>"
        )
    arrows = []
    for index, x in enumerate((134, 272, 410, 548)):
        arrows.append(
            f'<line class="wt-arrow" id="wt-arrow-{index}" x1="{x}" y1="63" x2="{x + 16}" y2="63"></line>'
        )
    svg_title = html.escape(f"Onder de Motorkap: {scenario.title}", quote=True)
    svg = (
        '<svg class="wt-svg" viewBox="0 0 700 112" role="img" aria-labelledby="wt-svg-title">'
        f'<title id="wt-svg-title">{svg_title}</title>'
        '<defs><marker id="wt-arrowhead" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">'
        '<path d="M0,0 L8,4 L0,8 z" fill="#0284C7"></path></marker></defs>'
        + "".join(arrows)
        + "".join(node_parts)
        + "</svg>"
    )
    safe_path = html.escape(path, quote=True)
    return f"""
<section class="wt" id="walkthrough" aria-labelledby="wt-heading" data-wt-seconds="{WALKTHROUGH_SECONDS}" data-wt-path="{safe_path}">
  <div class="wt-head">
    <div>
      <p class="wt-eyebrow">Onder de Motorkap</p>
      <h2 class="wt-title" id="wt-heading">{scenario.title}</h2>
      <p class="wt-sub">Klik op Play en zie in 20 seconden hoe deze functie werkt. Gebruik Pause, Replay of Stap om zelf te bladeren.</p>
    </div>
    <span class="wt-step-label" id="wt-step-label">Stap 1 van 5</span>
  </div>
  {svg}
  <div class="wt-caption" id="wt-caption" aria-live="polite">
    <strong id="wt-caption-title">{safe_first_title}</strong>
    <span id="wt-caption-body">{safe_first_body}</span>
  </div>
  <div class="wt-progress" role="progressbar" aria-label="Voortgang walkthrough" aria-valuemin="0" aria-valuemax="20" aria-valuenow="0" id="wt-progress"><span id="wt-progress-bar"></span></div>
  <div class="wt-controls">
    <div class="wt-buttons">
      <button type="button" class="wt-primary" id="wt-play" aria-pressed="false">Play</button>
      <button type="button" id="wt-pause">Pause</button>
      <button type="button" id="wt-replay">Replay</button>
      <button type="button" id="wt-step-btn">Stap</button>
    </div>
    <span class="wt-step-label" id="wt-time-label">0 / 20 seconden</span>
  </div>
</section>
"""


def walkthrough_script(path: str = "/") -> str:
    """Return the inline script that drives the 20-second walkthrough for a page."""
    scenario = get_scenario(path)
    steps_js = ", ".join(
        "{{ title: {}, body: {} }}".format(repr_js(title), repr_js(body))
        for title, body in scenario.steps
    )
    return f"""
(function () {{
  "use strict";
  var STEPS = [{steps_js}];
  var STEP_SECONDS = {WALKTHROUGH_STEP_SECONDS};
  var TOTAL_SECONDS = {WALKTHROUGH_SECONDS};
  var TOTAL_TENTHS = TOTAL_SECONDS * 10;
  var root = document.getElementById("walkthrough");
  if (!root) {{ return; }}
  var playBtn = document.getElementById("wt-play");
  var pauseBtn = document.getElementById("wt-pause");
  var replayBtn = document.getElementById("wt-replay");
  var stepBtn = document.getElementById("wt-step-btn");
  var titleEl = document.getElementById("wt-caption-title");
  var bodyEl = document.getElementById("wt-caption-body");
  var stepLabel = document.getElementById("wt-step-label");
  var timeLabel = document.getElementById("wt-time-label");
  var progress = document.getElementById("wt-progress");
  var progressBar = document.getElementById("wt-progress-bar");
  var tenths = 0;
  var playing = false;
  var timer = null;
  var shownStep = -1;
  var nodes = [];
  var arrows = [];
  var i;
  for (i = 0; i < 5; i += 1) {{
    nodes.push(document.getElementById("wt-node-" + String(i)));
  }}
  for (i = 0; i < 4; i += 1) {{
    arrows.push(document.getElementById("wt-arrow-" + String(i)));
  }}

  function elapsed() {{
    return tenths / 10;
  }}

  function stepAt(seconds) {{
    var index = Math.floor(seconds / STEP_SECONDS);
    if (index < 0) {{ index = 0; }}
    if (index >= STEPS.length) {{ index = STEPS.length - 1; }}
    return index;
  }}

  function render() {{
    var seconds = elapsed();
    var step = stepAt(seconds);
    if (step !== shownStep) {{
      shownStep = step;
      titleEl.textContent = STEPS[step].title;
      bodyEl.textContent = STEPS[step].body;
      stepLabel.textContent = "Stap " + String(step + 1) + " van " + String(STEPS.length);
      var n;
      for (n = 0; n < nodes.length; n += 1) {{
        if (!nodes[n]) {{ continue; }}
        if (n === step) {{ nodes[n].classList.add("active"); }}
        else {{ nodes[n].classList.remove("active"); }}
      }}
      for (n = 0; n < arrows.length; n += 1) {{
        if (!arrows[n]) {{ continue; }}
        if (n < step) {{ arrows[n].classList.add("active"); }}
        else {{ arrows[n].classList.remove("active"); }}
      }}
    }}
    var pct = Math.round((seconds / TOTAL_SECONDS) * 100);
    progressBar.style.width = String(pct) + "%";
    progress.setAttribute("aria-valuenow", String(Math.floor(seconds)));
    timeLabel.textContent = String(Math.floor(seconds)) + " / " + String(TOTAL_SECONDS) + " seconden";
  }}

  function clearTimer() {{
    if (timer) {{ window.clearInterval(timer); timer = null; }}
  }}

  function start() {{
    if (tenths >= TOTAL_TENTHS) {{ tenths = 0; render(); }}
    playing = true;
    playBtn.setAttribute("aria-pressed", "true");
    clearTimer();
    timer = window.setInterval(tick, 100);
  }}

  function stop() {{
    playing = false;
    playBtn.setAttribute("aria-pressed", "false");
    clearTimer();
  }}

  function tick() {{
    if (!playing) {{ return; }}
    tenths += 1;
    if (tenths >= TOTAL_TENTHS) {{
      tenths = TOTAL_TENTHS;
      stop();
      render();
      return;
    }}
    render();
  }}

  function nextStep() {{
    stop();
    var current = stepAt(elapsed());
    var next = (current + 1) % STEPS.length;
    tenths = next * STEP_SECONDS * 10;
    render();
  }}

  playBtn.addEventListener("click", start);
  pauseBtn.addEventListener("click", stop);
  replayBtn.addEventListener("click", function () {{
    stop();
    tenths = 0;
    shownStep = -1;
    render();
    start();
  }});
  stepBtn.addEventListener("click", nextStep);
  render();
}})();
"""


def repr_js(value: str) -> str:
    """Serialize a Python string as a JSON string literal for inline JS."""
    import json

    return json.dumps(value)
