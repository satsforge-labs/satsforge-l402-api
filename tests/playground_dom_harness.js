"use strict";

// Minimal DOM harness for the /playground inline script. It runs the real page
// script in a vm context and checks click -> fetch -> 402 payment panel -> snippets
// plus the stale-response guard, without adding a browser dependency to the app.

const fs = require("fs");
const vm = require("vm");

const scriptPath = process.argv[2];
if (!scriptPath) {
  console.error("usage: node playground_dom_harness.js <playground.js>");
  process.exit(2);
}
const scriptText = fs.readFileSync(scriptPath, "utf8");

class Element {
  constructor(id, tag) {
    this.id = id;
    this.tagName = (tag || "div").toUpperCase();
    this.textContent = "";
    this.className = "";
    this.hidden = false;
    this.value = "";
    this.placeholder = "";
    this.disabled = false;
    this.attributes = {};
    this.listeners = {};
    this.src = undefined;
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
    if (name === "src") this.src = String(value);
  }
  getAttribute(name) {
    if (Object.prototype.hasOwnProperty.call(this.attributes, name)) return this.attributes[name];
    return null;
  }
  removeAttribute(name) {
    delete this.attributes[name];
    if (name === "src") this.src = undefined;
  }
  addEventListener(type, handler) {
    if (!this.listeners[type]) this.listeners[type] = [];
    this.listeners[type].push(handler);
  }
  click() {
    const handlers = this.listeners.click || [];
    for (const handler of handlers) handler.call(this, { target: this });
  }
}

const ids = {
  "pg-status": new Element("pg-status", "div"),
  "pg-result": new Element("pg-result", "pre"),
  "pg-meta": new Element("pg-meta", "p"),
  "pg-input": new Element("pg-input", "input"),
  "pg-input-label": new Element("pg-input-label", "label"),
  "run-test": new Element("run-test", "button"),
  "payment-box": new Element("payment-box", "section"),
  "pg-payment-reason": new Element("pg-payment-reason", "p"),
  "pg-invoice-wrap": new Element("pg-invoice-wrap", "div"),
  "pg-invoice": new Element("pg-invoice", "pre"),
  "pg-qr": new Element("pg-qr", "img"),
  "pg-payment-status": new Element("pg-payment-status", "p"),
  "pg-curl": new Element("pg-curl", "pre"),
  "pg-mcp": new Element("pg-mcp", "pre"),
  "pg-snippet-note": new Element("pg-snippet-note", "p"),
};
ids["pg-input"].value = "https://example.com";
ids["payment-box"].hidden = true;
ids["pg-invoice-wrap"].hidden = true;
ids["pg-qr"].hidden = true;

const buttons = [new Element("endpoint-metadata", "button"), new Element("endpoint-audit", "button")];
buttons[0].setAttribute("data-endpoint", "/v1/extract-metadata");
buttons[0].setAttribute("aria-pressed", "true");
buttons[1].setAttribute("data-endpoint", "/v1/dns-ssl-audit");
buttons[1].setAttribute("aria-pressed", "false");

const timers = new Map();
const timerDelays = [];
let timerSeq = 0;
const fetchCalls = [];
const fetchHandlers = [];

function makeResponse(status, body, headers) {
  const text = typeof body === "string" ? body : JSON.stringify(body);
  const headerMap = headers || {};
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: {
      get(name) {
        const wanted = String(name).toLowerCase();
        for (const key of Object.keys(headerMap)) {
          if (key.toLowerCase() === wanted) return String(headerMap[key]);
        }
        return null;
      },
    },
    async text() {
      return text;
    },
    async json() {
      return JSON.parse(text);
    },
  };
}

class FakeImage {
  constructor() {
    this.onload = null;
    this.onerror = null;
    this._src = "";
  }
  set src(value) {
    this._src = value;
    queueMicrotask(() => {
      if (typeof this.onload === "function") this.onload();
    });
  }
  get src() {
    return this._src;
  }
}

const sandbox = {
  console,
  document: {
    getElementById(id) {
      return ids[id] || null;
    },
    querySelectorAll(selector) {
      if (selector === ".endpoint-btn") return buttons;
      return [];
    },
  },
  Image: FakeImage,
  setInterval(callback) {
    timerSeq += 1;
    timers.set(timerSeq, callback);
    timerDelays.push(3000);
    return timerSeq;
  },
  clearInterval(id) {
    timers.delete(id);
  },
  setTimeout(callback, delay) {
    timerSeq += 1;
    timers.set(timerSeq, callback);
    timerDelays.push(delay);
    return timerSeq;
  },
  clearTimeout(id) {
    timers.delete(id);
  },
  fetch(url, options) {
    const call = { url: String(url), options: options || {} };
    fetchCalls.push(call);
    const handler = fetchHandlers.shift();
    if (!handler) return Promise.reject(new Error("unexpected fetch: " + call.url));
    return Promise.resolve(handler(call));
  },
};

function assert(condition, message) {
  if (!condition) throw new Error("assertion failed: " + message);
}

async function flush() {
  for (let i = 0; i < 8; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

function lastTimerDelay() {
  return timerDelays[timerDelays.length - 1];
}

async function fireNextTimer() {
  const entry = timers.entries().next();
  if (entry.done) throw new Error("expected a pending poll timer");
  const [id, callback] = entry.value;
  timers.delete(id);
  callback();
  await flush();
}

(async () => {
  vm.runInNewContext(scriptText, sandbox, { filename: "playground.js" });

  const statusEl = ids["pg-status"];
  const resultEl = ids["pg-result"];
  const metaEl = ids["pg-meta"];
  const inputEl = ids["pg-input"];
  const labelEl = ids["pg-input-label"];
  const runBtn = ids["run-test"];
  const paymentBox = ids["payment-box"];
  const paymentReasonEl = ids["pg-payment-reason"];
  const invoiceWrap = ids["pg-invoice-wrap"];
  const invoiceEl = ids["pg-invoice"];
  const qrEl = ids["pg-qr"];
  const paymentStatusEl = ids["pg-payment-status"];
  const curlEl = ids["pg-curl"];
  const mcpEl = ids["pg-mcp"];
  const snippetNoteEl = ids["pg-snippet-note"];

  assert(statusEl.textContent === "Ready: POST /v1/extract-metadata (5 sats, free trial available).", "initial status");
  assert(paymentBox.hidden === true, "payment box starts hidden");
  assert(qrEl.hidden === true, "qr starts hidden");
  assert(curlEl.textContent.includes("curl -sS -X POST https://api.example.test/v1/extract-metadata \\"), "initial curl");
  assert(curlEl.textContent.includes('SatsForge-Playground/1.1.8'), "curl playground UA");
  assert(curlEl.textContent.includes("'Content-Type: application/json'"), "curl content type");
  assert(curlEl.textContent.includes("-d '{\"url\":\"https://example.com\"}'"), "curl payload");
  const mcp = JSON.parse(mcpEl.textContent);
  assert(mcp.mcpServers["l402-web-tools"].command === "uvx", "mcp command");
  assert(mcp.mcpServers["l402-web-tools"].args.includes("satsforge-mcp"), "mcp args");
  assert(mcp.mcpServers["l402-web-tools"].env.L402_API_BASE_URL === "https://api.example.test", "mcp base");
  assert(snippetNoteEl.textContent.includes("Tool: extract_metadata (5 sats)"), "snippet note");

  // 1. Successful metadata call renders JSON strictly as text and reports headers.
  const xssTitle = "<img src=x onerror=alert(1)>";
  fetchHandlers.push(() =>
    makeResponse(
      200,
      { requested_url: "https://example.com", url: "https://example.com", title: xssTitle },
      { "X-Free-Calls-Remaining": "4", "X-Free-Calls-Limit": "5", "X-Free-Calls-Reset": "3600" },
    ),
  );
  runBtn.click();
  await flush();
  assert(fetchCalls.length === 1, "one fetch on metadata run");
  const firstCall = fetchCalls[0];
  assert(firstCall.url === "https://api.example.test/v1/extract-metadata", "metadata URL");
  assert(firstCall.options.method === "POST", "POST method");
  assert(firstCall.options.headers["X-Playground-Client"] === "browser", "playground marker");
  assert(firstCall.options.headers["Content-Type"] === "application/json", "content type");
  assert(firstCall.options.body === '{"url":"https://example.com"}', "metadata body");
  assert(firstCall.options.credentials === "omit", "credentials omit");
  assert(resultEl.textContent.includes(xssTitle), "JSON rendered as literal text");
  assert(resultEl.textContent.startsWith("{\n"), "pretty-printed JSON");
  assert(metaEl.textContent.includes("HTTP 200"), "HTTP 200 meta");
  assert(metaEl.textContent.includes("free calls remaining: 4 of 5"), "remaining meta");
  assert(statusEl.textContent === "Request succeeded.", "success status");
  assert(runBtn.disabled === false, "run button re-enabled");

  // 2. Switching to the DNS/TLS endpoint updates labels, defaults and snippets.
  buttons[1].click();
  await flush();
  assert(statusEl.textContent === "Ready: POST /v1/dns-ssl-audit (15 sats, free trial available).", "audit ready");
  assert(inputEl.value === "example.com", "audit default input");
  assert(labelEl.textContent === "Public domain", "audit label");
  assert(resultEl.textContent === "No request sent yet.", "result reset on switch");
  assert(curlEl.textContent.includes("https://api.example.test/v1/dns-ssl-audit \\"), "audit curl URL");
  assert(curlEl.textContent.includes("-d '{\"domain\":\"example.com\"}'"), "audit curl payload");
  assert(snippetNoteEl.textContent.includes("Tool: dns_ssl_audit (15 sats)"), "audit snippet note");
  assert(buttons[0].getAttribute("aria-pressed") === "false", "old tab aria");
  assert(buttons[1].getAttribute("aria-pressed") === "true", "new tab aria");

  // 3. HTTP 402 shows the invoice, QR probe, payment status poll and top-up link stays in HTML.
  const paymentHash = "a".repeat(64);
  const invoice = "lnbc150n1testinvoice";
  fetchHandlers.push(() =>
    makeResponse(402, {
      error: "payment_required",
      reason: "free_tier_exhausted",
      message: "Payment required.",
      price_sats: 15,
      invoice,
      payment_hash: paymentHash,
      macaroon: "test-macaroon",
    }),
  );
  fetchHandlers.push(() =>
    makeResponse(200, { payment_hash: paymentHash, paid: true }),
  );
  runBtn.click();
  await flush();
  assert(fetchCalls.length === 3, "audit fetch plus status poll");
  assert(fetchCalls[1].url === "https://api.example.test/v1/dns-ssl-audit", "audit URL");
  assert(fetchCalls[1].options.body === '{"domain":"example.com"}', "audit body");
  assert(resultEl.textContent.includes('"reason": "free_tier_exhausted"'), "402 body text");
  assert(paymentBox.hidden === false, "payment box shown");
  assert(invoiceWrap.hidden === false, "invoice wrap shown");
  assert(invoiceEl.textContent === invoice, "invoice text");
  assert(paymentReasonEl.textContent.includes("free light calls for your network are used up"), "payment reason");
  assert(metaEl.textContent.includes("Single call: 15 sats."), "single-call price meta");
  assert(qrEl.hidden === false, "qr probe loaded");
  assert(qrEl.getAttribute("src") === "https://api.example.test/topup/qr.svg?invoice=" + encodeURIComponent(invoice), "qr url");
  assert(fetchCalls[2].url === "https://api.example.test/topup/status?payment_hash=" + paymentHash, "status poll URL");
  assert(paymentStatusEl.textContent.includes("Payment seen."), "paid status text");
  assert(paymentStatusEl.className.includes("ok"), "paid status style");
  assert(timers.size === 0, "polling stopped after payment");
  assert(statusEl.textContent.includes("HTTP 402"), "402 status line");

  // 4. Stale responses are ignored after an endpoint switch during an in-flight request.
  buttons[0].click();
  await flush();
  let resolvePending;
  const pending = new Promise((resolve) => {
    resolvePending = resolve;
  });
  fetchHandlers.push(() => pending);
  runBtn.click();
  await flush();
  assert(metaEl.textContent === "", "meta cleared during request");
  assert(statusEl.textContent === "Sending POST /v1/extract-metadata...", "sending status");
  buttons[1].click();
  await flush();
  assert(resultEl.textContent === "No request sent yet.", "switch clears pending result");
  resolvePending(makeResponse(200, { title: "stale metadata" }, { "X-Free-Calls-Remaining": "2" }));
  await flush();
  assert(resultEl.textContent === "No request sent yet.", "stale response ignored");
  assert(statusEl.textContent === "Ready: POST /v1/dns-ssl-audit (15 sats, free trial available).", "status not overwritten by stale response");
  assert(metaEl.textContent === "", "meta not overwritten by stale response");
  assert(runBtn.disabled === false, "run button usable after stale response");

  // 5. Polling backs off on 429/5xx, caps at 64 seconds, stops on 404 and page switches.
  const backoffHash = "b".repeat(64);
  const backoffStart = fetchCalls.length;
  fetchHandlers.push(() =>
    makeResponse(402, {
      error: "payment_required",
      reason: "free_tier_exhausted",
      message: "Payment required.",
      price_sats: 15,
      invoice: "lnbc150n1backoffinvoice",
      payment_hash: backoffHash,
      macaroon: "test-macaroon",
    }),
  );
  fetchHandlers.push(() => makeResponse(429, { error: "rate_limited" }, { "Retry-After": "60" }));
  runBtn.click();
  await flush();
  assert(fetchCalls.length === backoffStart + 2, "402 plus immediate status poll");
  assert(
    fetchCalls[backoffStart + 1].url === "https://api.example.test/topup/status?payment_hash=" + backoffHash,
    "backoff status poll URL",
  );
  assert(timers.size === 1, "one backoff timer scheduled");
  assert(lastTimerDelay() === 60000, "Retry-After 60 yields a 60-second timer");

  fetchHandlers.push(() => makeResponse(429, { error: "rate_limited" }));
  await fireNextTimer();
  assert(timers.size === 1, "timer rescheduled after 429 without Retry-After");
  assert(lastTimerDelay() === 64000, "exponential backoff is capped at 64 seconds");

  fetchHandlers.push(() => makeResponse(503, { error: "temporarily_unavailable" }, { "Retry-After": "1" }));
  await fireNextTimer();
  assert(timers.size === 1, "timer rescheduled after 503");
  assert(lastTimerDelay() === 64000, "backoff stays capped at 64 seconds on 5xx");

  const callsBefore404 = fetchCalls.length;
  fetchHandlers.push(() => makeResponse(404, { detail: "Unknown payment_hash." }));
  await fireNextTimer();
  assert(fetchCalls.length === callsBefore404 + 1, "404 poll reached the status endpoint once");
  assert(timers.size === 0, "404 stops polling");
  assert(paymentStatusEl.textContent === "Invoice not found or expired.", "404 status message");
  assert(paymentStatusEl.className.includes("err"), "404 status style");
  await flush();
  assert(fetchCalls.length === callsBefore404 + 1, "no polling after 404");

  const switchHash = "c".repeat(64);
  fetchHandlers.push(() =>
    makeResponse(402, {
      error: "payment_required",
      reason: "free_tier_exhausted",
      message: "Payment required.",
      price_sats: 15,
      invoice: "lnbc150n1switchinvoice",
      payment_hash: switchHash,
      macaroon: "test-macaroon",
    }),
  );
  fetchHandlers.push(() => makeResponse(429, { error: "rate_limited" }, { "Retry-After": "30" }));
  runBtn.click();
  await flush();
  assert(timers.size === 1, "active poll timer before endpoint switch");
  assert(lastTimerDelay() === 30000, "Retry-After 30 schedules a 30-second timer");
  const callsBeforeSwitch = fetchCalls.length;
  buttons[0].click();
  await flush();
  assert(timers.size === 0, "page switch cancels the pending poll timer");
  assert(fetchCalls.length === callsBeforeSwitch, "page switch causes no extra status fetch");
  assert(resultEl.textContent === "No request sent yet.", "page switch resets the result");

  console.log("DOM_CHECK_OK");
})().catch((error) => {
  console.error(error && error.stack ? error.stack : String(error));
  process.exit(1);
});
