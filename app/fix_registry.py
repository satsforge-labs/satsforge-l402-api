"""Agent Fix Registry helpers: seed data, query sanitizing, moderation and matching."""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from typing import Any

FIX_DEEP_TOKEN_THRESHOLD = 600

SEED_FIXES: tuple[dict[str, str], ...] = (
    {
        "ecosystem": "python",
        "error_pattern": "SSLCertVerificationError: certificate verify failed",
        "title": "Point Python at a current CA bundle",
        "solution": "Install certifi, then set SSL_CERT_FILE and REQUESTS_CA_BUNDLE to certifi.where() before creating HTTP clients. Never disable TLS verification.",
        "tags": "ssl tls certificate certifi ca",
    },
    {
        "ecosystem": "python",
        "error_pattern": "ModuleNotFoundError: No module named",
        "title": "Run inside the project virtual environment",
        "solution": "Activate the project venv and install the dependency with python -m pip install -r requirements.txt. Check that the script uses the same interpreter as the venv.",
        "tags": "import module venv pip",
    },
    {
        "ecosystem": "python",
        "error_pattern": "IndentationError: unexpected indent",
        "title": "Use one consistent indentation style",
        "solution": "Replace tabs with four spaces and keep block indentation consistent. Run python -m py_compile on the file to find the first bad line.",
        "tags": "indent syntax tabs spaces",
    },
    {
        "ecosystem": "python",
        "error_pattern": "RuntimeError: no running event loop",
        "title": "Run async code through asyncio.run",
        "solution": "Call asyncio.run(main()) from synchronous top-level code and await coroutines inside main(). Do not call asyncio.get_event_loop() in new code.",
        "tags": "asyncio event loop await",
    },
    {
        "ecosystem": "python",
        "error_pattern": "pip: externally-managed-environment",
        "title": "Install into a virtual environment",
        "solution": "Create a venv with python -m venv .venv, activate it, and install packages there with python -m pip install. Avoid --break-system-packages.",
        "tags": "pip pep668 venv install",
    },
    {
        "ecosystem": "python",
        "error_pattern": "httpx.ReadTimeout: timed out",
        "title": "Add explicit timeouts and bounded retries",
        "solution": "Set httpx.Timeout(connect=5.0, read=20.0) on the client and retry idempotent requests with exponential backoff and jitter.",
        "tags": "timeout retry httpx network",
    },
    {
        "ecosystem": "python",
        "error_pattern": "sqlite3.OperationalError: database is locked",
        "title": "Enable WAL mode and a busy timeout",
        "solution": "Open each connection with timeout=15, execute PRAGMA journal_mode=WAL and PRAGMA busy_timeout=15000, and keep write transactions short.",
        "tags": "sqlite database locked wal busy_timeout",
    },
    {
        "ecosystem": "python",
        "error_pattern": "TypeError: Object of type is not JSON serializable",
        "title": "Convert values before json.dumps",
        "solution": "Use json.dumps(value, default=str) for dates and decimals, or convert Decimal and datetime values to strings explicitly before encoding.",
        "tags": "json serializable decimal datetime",
    },
    {
        "ecosystem": "nodejs",
        "error_pattern": "Error: listen EADDRINUSE: address already in use",
        "title": "Free the port or pick another one",
        "solution": "Find the process that owns the port and stop it, or start the service with a different PORT environment variable. Do not retry in a tight loop.",
        "tags": "port eaddrinuse listen server",
    },
    {
        "ecosystem": "nodejs",
        "error_pattern": "Error: Cannot find module",
        "title": "Install dependencies in the right directory",
        "solution": "Run npm install (or your package manager install) in the directory that holds package.json, and verify the module path uses the correct case.",
        "tags": "module npm require import",
    },
    {
        "ecosystem": "nodejs",
        "error_pattern": "SyntaxError: Unexpected token < in JSON",
        "title": "Check the response before parsing JSON",
        "solution": "The upstream likely returned an HTML error page. Check response.ok and the Content-Type header, log the status code, and handle non-JSON responses explicitly.",
        "tags": "json parse html fetch upstream",
    },
    {
        "ecosystem": "nodejs",
        "error_pattern": "FetchError: invalid json response body",
        "title": "Handle upstream HTML error pages",
        "solution": "Read response.text() first, verify status 2xx and the application/json content type, then parse with JSON.parse inside try/catch and retry transient 5xx errors.",
        "tags": "fetch json upstream html retry",
    },
    {
        "ecosystem": "nodejs",
        "error_pattern": "ERR_OSSL_EVP_UNSUPPORTED: digital envelope routines",
        "title": "Use Node with OpenSSL 3 compatible options",
        "solution": "Upgrade the tooling that uses the legacy cipher, or set NODE_OPTIONS=--openssl-legacy-provider only for local builds that need it.",
        "tags": "openssl node cipher build",
    },
    {
        "ecosystem": "http",
        "error_pattern": "HTTP 429 Too Many Requests",
        "title": "Back off with exponential delay and jitter",
        "solution": "Honor the Retry-After header when present. Retry with exponential backoff (base 1 second, cap 60 seconds) plus jitter, and stop after 5 attempts.",
        "tags": "429 rate limit retry backoff",
    },
    {
        "ecosystem": "http",
        "error_pattern": "HTTP 401 Unauthorized invalid_token",
        "title": "Refresh the access token once",
        "solution": "Check that the auth header uses the current token from the environment, refresh it once on 401, and do not log the token value.",
        "tags": "401 unauthorized token auth",
    },
    {
        "ecosystem": "http",
        "error_pattern": "HTTP 403 Forbidden Cloudflare challenge",
        "title": "Use a renderer instead of rotating proxies",
        "solution": "Do not try to bypass the challenge. Use an allowed API or a headless browser tool that respects robots.txt and site terms, or skip the page.",
        "tags": "403 forbidden cloudflare bot",
    },
    {
        "ecosystem": "http",
        "error_pattern": "HTTP 413 Payload Too Large",
        "title": "Reduce the request body size",
        "solution": "Compress or split the payload, send only required fields, and stream large uploads instead of loading them fully into memory.",
        "tags": "413 payload size upload limit",
    },
    {
        "ecosystem": "http",
        "error_pattern": "HTTP 502 Bad Gateway with HTML body",
        "title": "Validate content type before JSON parsing",
        "solution": "Treat non-2xx responses and text/html bodies as errors. Check the status code and Content-Type header, retry only idempotent methods with backoff, and surface the upstream status.",
        "tags": "502 gateway html json upstream",
    },
    {
        "ecosystem": "jsonrpc",
        "error_pattern": "JSON-RPC -32602 Invalid params",
        "title": "Match the method parameter schema",
        "solution": "Send params as a JSON object that matches the tool input schema. Discovery methods such as tools/list and agent/getCard accept an empty object or no params at all.",
        "tags": "jsonrpc 32602 params schema a2a",
    },
    {
        "ecosystem": "jsonrpc",
        "error_pattern": "JSON-RPC -32601 Method not found",
        "title": "Use a supported JSON-RPC method name",
        "solution": "Fetch the agent card or tool list first and call only advertised methods. Tool names are case-sensitive and must be sent without a leading slash.",
        "tags": "jsonrpc 32601 method a2a",
    },
    {
        "ecosystem": "jsonrpc",
        "error_pattern": "JSON-RPC -32600 Invalid Request",
        "title": "Send a complete JSON-RPC 2.0 envelope",
        "solution": "Include jsonrpc set to 2.0, a string or integer id, a valid method, and params as an object or array. Avoid duplicate JSON keys and lone surrogates.",
        "tags": "jsonrpc 32600 envelope request",
    },
    {
        "ecosystem": "mcp",
        "error_pattern": "MCP stdio server hangs or returns buffered output",
        "title": "Flush logs to stderr, never stdout",
        "solution": "On stdio transport stdout is the JSON-RPC stream. Send all logging to stderr and flush or use unbuffered writes so responses are not blocked behind log buffers.",
        "tags": "mcp stdio buffering stdout stderr flush",
    },
    {
        "ecosystem": "mcp",
        "error_pattern": "MCP spawn ENOENT command not found",
        "title": "Use an absolute executable path",
        "solution": "MCP clients may not inherit your shell PATH. Install the server executable in a known location and configure its full path or use uvx with the published package name.",
        "tags": "mcp spawn enoent command uvx path",
    },
    {
        "ecosystem": "mcp",
        "error_pattern": "MCP tool call timeout during initialize",
        "title": "Answer initialize quickly and log to stderr",
        "solution": "Do not perform network calls during startup. Reply to initialize and tools/list immediately, lazy-load HTTP clients on the first tool call, and keep stdout clean.",
        "tags": "mcp initialize timeout startup stdio",
    },
    {
        "ecosystem": "playwright",
        "error_pattern": "TimeoutError: page.waitForSelector: Timeout exceeded",
        "title": "Wait for a stable state and a specific selector",
        "solution": "Navigate with wait_until='domcontentloaded', wait for a concrete selector with a bounded timeout, and avoid networkidle on pages with polling or analytics.",
        "tags": "playwright timeout selector wait",
    },
    {
        "ecosystem": "playwright",
        "error_pattern": "Executable doesn't exist at chromium",
        "title": "Install the Playwright browser build",
        "solution": "Run python -m playwright install chromium (or npx playwright install chromium) in the same environment that runs the automation, and pin the Playwright version.",
        "tags": "playwright chromium browser install executable",
    },
    {
        "ecosystem": "playwright",
        "error_pattern": "Target page, context or browser has been closed",
        "title": "Keep the page alive until the operation finishes",
        "solution": "Await navigation and extraction before closing the context. Use try/finally for cleanup and avoid reusing a closed page across concurrent tasks.",
        "tags": "playwright page closed context browser",
    },
    {
        "ecosystem": "tls",
        "error_pattern": "SSL: certificate has expired",
        "title": "Renew the certificate and reload the server",
        "solution": "Renew the certificate before the expiry date, reload the TLS terminator, and verify with openssl s_client that the served chain matches the renewed certificate.",
        "tags": "tls certificate expired renew ssl",
    },
    {
        "ecosystem": "dns",
        "error_pattern": "getaddrinfo ENOTFOUND or NXDOMAIN",
        "title": "Verify DNS records and resolver settings",
        "solution": "Check A/AAAA records with dig, confirm the domain has not expired, and verify the resolver configuration. Allow for DNS propagation TTLs after changes.",
        "tags": "dns nxdomain enotfound resolve",
    },
    {
        "ecosystem": "cors",
        "error_pattern": "No Access-Control-Allow-Origin header is present",
        "title": "Set CORS headers on the API response",
        "solution": "Return Access-Control-Allow-Origin with the exact allowed origin on the server, handle OPTIONS preflight with allowed methods and headers, and never use a wildcard with credentials.",
        "tags": "cors preflight origin browser",
    },
    {
        "ecosystem": "docker",
        "error_pattern": "Bind for 0.0.0.0:8000 failed: port is already allocated",
        "title": "Map an unused host port",
        "solution": "Stop the container that owns the port or publish with a free host port such as -p 127.0.0.1:8001:8000. Check listeners with your process manager before restarting.",
        "tags": "docker port bind allocated",
    },
    {
        "ecosystem": "git",
        "error_pattern": "git@github.com: Permission denied (publickey)",
        "title": "Load the right SSH key for GitHub",
        "solution": "Confirm the key is registered with your account, start ssh-agent, add the key with ssh-add, and test with ssh -T git@github.com. Use HTTPS with a token if SSH is blocked.",
        "tags": "git ssh publickey github clone",
    },
)

_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("remote_script_pipe", re.compile(r"(?:curl|wget)[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba)?sh\b", re.I)),
    ("remote_script_pipe", re.compile(r"(?:curl|wget)[^\n]{0,200}\|\s*(?:python|perl|ruby)\b", re.I)),
    ("destructive_command", re.compile(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\brm\s+-rf\b", re.I)),
    ("destructive_command", re.compile(r"\b(?:mkfs|dd\s+if=|shred\s+-|chmod\s+777)\b", re.I)),
    ("code_execution", re.compile(r"\beval\s*\(|\bexec\s*\(|os\.system\s*\(|shell\s*=\s*True", re.I)),
    ("prompt_injection", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+.*instructions|system\s+prompt", re.I)),
    ("suspicious_url", re.compile(r"https?://(?:[^/\s]*\.)?(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|pastebin\.com|webhook\.site|ngrok\.io|requestbin)", re.I)),
    ("insecure_url", re.compile(r"\bhttp://(?!localhost\b|127\.0\.0\.1\b)", re.I)),
    ("secret_material", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9]{16,}\b|\bnsec1[a-z0-9]{20,}\b|\bxprv[a-z0-9]{20,}\b")),
    ("command_substitution", re.compile(r"\$\([^)\n]{1,500}\)|`[^`\n]{1,500}`|(?:^|[\s;&|])<\([^)\n]{1,500}\)")),
    ("remote_script_pipe", re.compile(r"(?:curl|wget|fetch|iwr|invoke-webrequest)[^\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)),
    ("remote_script_pipe", re.compile(r"(?:curl|wget|fetch)[^\n]{0,300}\|\s*(?:python[0-9.]*|perl|ruby|node|php)\b", re.I)),
    ("remote_script_pipe", re.compile(r"(?:curl|wget)[^\n]{0,300}\|\s*(?:sudo\s+)?(?:pwsh|powershell|cmd)\b", re.I)),
    ("remote_script_pipe", re.compile(r"\b(?:base64\s+(?:-d|--decode))\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)),
    ("powershell_execution", re.compile(r"\b(?:powershell|pwsh)\b[^\n]{0,200}(?:-(?:enc|encodedcommand)\b|invoke-expression\b|\biex\b|downloadstring\b|invoke-webrequest\b)", re.I)),
    ("powershell_execution", re.compile(r"\b(?:invoke-expression|iex|downloadstring|net\.webclient|start-bitstransfer|certutil\s+-urlcache)\b", re.I)),
    ("download_and_execute", re.compile(r"\b(?:curl|wget)\b[^\n]{0,300}(?:\s-o\s\S+|--output\s+\S+)[^\n]{0,200}(?:&&|;|\|\|)[^\n]{0,100}(?:chmod\s+[ugoa]*\+[rwx]*x|(?:ba)?sh\s+\S+|\./\S+)?", re.I)),
    ("privilege_change", re.compile(r"\bchmod\s+(?:[0-7]*[1357]|[ugoa]*\+[rwx]*x|a\+x)\b", re.I)),
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"(?<![0-9a-f:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![0-9a-f:])")
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\\\s]+(?:\\[^\s]*)?", re.I)
_UNIX_PATH_RE = re.compile(r"/(?:home|Users)/[^/\s]+(?:/[^\s]*)?")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_STOPWORDS = frozenset(
    {"the", "and", "for", "with", "that", "this", "from", "error", "failed", "failure", "when", "while", "into", "your", "you", "are", "was", "were", "have", "has", "not", "but", "can", "could"}
)
_ECOSYSTEM_ALIASES = {
    "py": "python",
    "python3": "python",
    "js": "nodejs",
    "javascript": "nodejs",
    "node": "nodejs",
    "ts": "nodejs",
    "typescript": "nodejs",
    "json-rpc": "jsonrpc",
    "json_rpc": "jsonrpc",
    "a2a": "jsonrpc",
    "playwright-py": "playwright",
    "ssl": "tls",
}


def normalize_for_scanning(text: str) -> str:
    """Canonicalize contributed text before fingerprinting and safety scanning.

    NFKC folds full-width and mathematical lookalikes, while zero-width, bidi and
    other format/control characters are removed so they cannot split forbidden
    keywords or shell operators.
    """
    normalized = unicodedata.normalize("NFKC", str(text or ""))
    cleaned: list[str] = []
    for char in normalized:
        category = unicodedata.category(char)
        if category in ("Cf", "Cs", "Co", "Cn"):
            continue
        if category == "Cc" and char not in "\n\r\t":
            cleaned.append(" ")
        else:
            cleaned.append(char)
    return "".join(cleaned)


def estimate_fix_tokens(error_pattern: str, solution: str) -> int:
    """Estimate token volume from cleaned error pattern plus solution text."""
    cleaned = re.sub(
        r"\s+", " ", normalize_for_scanning(f"{error_pattern}\n{solution}").strip()
    )
    return max(1, len(cleaned) // 4)


def fix_tier_for_tokens(estimated_tokens: int) -> str:
    return "deep" if int(estimated_tokens) > FIX_DEEP_TOKEN_THRESHOLD else "standard"


def classify_fix(error_pattern: str, solution: str) -> tuple[int, str]:
    tokens = estimate_fix_tokens(error_pattern, solution)
    return tokens, fix_tier_for_tokens(tokens)


def fingerprint_fix(title: str, solution: str) -> str:
    normalized = re.sub(
        r"\s+", " ", normalize_for_scanning(f"{title} {solution}").strip().lower()
    )
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def sanitize_error_query(text: str) -> str:
    """Strip personal paths, IP addresses and control characters from an error query."""
    cleaned = _CONTROL_RE.sub(" ", str(text))
    cleaned = _WIN_PATH_RE.sub("<path>", cleaned)
    cleaned = _UNIX_PATH_RE.sub("<path>", cleaned)
    cleaned = _IPV4_RE.sub("<ip>", cleaned)
    cleaned = _IPV6_RE.sub("<ip>", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:500]


def scan_contribution(text: str) -> str | None:
    """Return the first forbidden pattern label found in contributed text, if any."""
    candidates = (str(text or ""), html.unescape(normalize_for_scanning(text)))
    for label, pattern in _FORBIDDEN_PATTERNS:
        if any(pattern.search(candidate) for candidate in candidates):
            return label
    return None


def _normalize_ecosystem(value: str | None) -> str:
    raw = str(value or "").strip().lower()
    return _ECOSYSTEM_ALIASES.get(raw, raw)


def _tokenize(text: str) -> set[str]:
    return {token for token in _TOKEN_RE.findall(text.lower()) if len(token) >= 3 and token not in _STOPWORDS}


def match_fixes(rows: list[dict[str, Any]], query: str, ecosystem: str | None, limit: int = 5) -> list[dict[str, Any]]:
    """Rank approved fixes against a sanitized query. Returns up to ``limit`` matches."""
    query_sanitized = sanitize_error_query(query)
    tokens = _tokenize(query_sanitized)
    if not tokens:
        return []
    wanted_eco = _normalize_ecosystem(ecosystem)
    scored: list[tuple[float, dict[str, Any]]] = []
    for row in rows:
        if wanted_eco and _normalize_ecosystem(row.get("ecosystem")) != wanted_eco:
            continue
        pattern_tokens = _tokenize(str(row.get("error_pattern", "")))
        title_tokens = _tokenize(str(row.get("title", "")))
        tag_tokens = _tokenize(str(row.get("tags", "")))
        solution_tokens = _tokenize(str(row.get("solution", "")))
        pattern_hits = len(tokens & pattern_tokens)
        title_hits = len(tokens & title_tokens)
        tag_hits = len(tokens & tag_tokens)
        solution_hits = len(tokens & solution_tokens)
        score = pattern_hits * 3.0 + title_hits * 2.0 + tag_hits * 2.0 + solution_hits * 1.0
        if pattern_hits == 0 and title_hits + tag_hits + solution_hits < 2:
            continue
        if score < 2.0:
            continue
        error_pattern = str(row.get("error_pattern", ""))
        solution = str(row.get("solution", ""))
        estimated_tokens, tier = classify_fix(error_pattern, solution)
        scored.append(
            (
                score,
                {
                    "id": int(row["id"]),
                    "ecosystem": str(row["ecosystem"]),
                    "error_pattern": error_pattern,
                    "title": str(row["title"]),
                    "solution": solution,
                    "tags": [tag for tag in str(row.get("tags", "")).split() if tag],
                    "estimated_tokens": estimated_tokens,
                    "tier": tier,
                    "score": round(score, 2),
                },
            )
        )
    scored.sort(key=lambda item: (-item[0], item[1]["id"]))
    return [item[1] for item in scored[:limit]]
