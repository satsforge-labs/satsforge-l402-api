"use strict";

const fs = require("fs");
const vm = require("vm");

const mode = process.argv[2];
const scriptPath = process.argv[3];
if (!mode || !scriptPath || !["app", "topup"].includes(mode)) {
  console.error("Usage: node clear_state_dom_harness.js <app|topup> <script.js>");
  process.exit(2);
}
const script = fs.readFileSync(scriptPath, "utf8");

function assert(condition, message) {
  if (!condition) { throw new Error(message); }
}

const elements = new Map();
const allListeners = {};
function makeElement(id) {
  const attrs = {};
  const classes = new Set();
  const listeners = {};
  const children = [];
  return {
    id: id || "",
    tagName: "DIV",
    textContent: "",
    className: "",
    value: "",
    hidden: false,
    disabled: false,
    style: {},
    children: children,
    get firstChild() { return children.length ? children[0] : null; },
    classList: {
      add: function (n) { classes.add(n); },
      remove: function (n) { classes.delete(n); },
      contains: function (n) { return classes.has(n); },
      toggle: function (n) { if (classes.has(n)) { classes.delete(n); } else { classes.add(n); } }
    },
    setAttribute: function (name, value) {
      attrs[name] = String(value);
      if (name === "hidden") { this.hidden = true; }
    },
    getAttribute: function (name) {
      return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null;
    },
    hasAttribute: function (name) { return Object.prototype.hasOwnProperty.call(attrs, name); },
    removeAttribute: function (name) {
      delete attrs[name];
      if (name === "hidden") { this.hidden = false; }
    },
    addEventListener: function (type, fn) {
      if (!listeners[type]) { listeners[type] = []; }
      listeners[type].push(fn);
    },
    removeEventListener: function () {},
    appendChild: function (child) { children.push(child); return child; },
    removeChild: function (child) {
      const index = children.indexOf(child);
      if (index >= 0) { children.splice(index, 1); }
      return child;
    },
    replaceChildren: function () {
      children.length = 0;
      for (let i = 0; i < arguments.length; i += 1) { children.push(arguments[i]); }
    },
    querySelectorAll: function () { return []; },
    querySelector: function () { return null; },
    closest: function () { return null; },
    click: function () {
      const callbacks = listeners.click || [];
      for (let i = 0; i < callbacks.length; i += 1) {
        callbacks[i].call(this, { target: this, preventDefault: function () {}, stopPropagation: function () {} });
      }
    },
    focus: function () {},
    blur: function () {},
    select: function () {},
    scrollIntoView: function () {},
    remove: function () {},
    insertBefore: function (child) { children.push(child); return child; }
  };
}
function getElementById(id) {
  if (!elements.has(id)) { elements.set(id, makeElement(id)); }
  return elements.get(id);
}
const body = makeElement("body");
const documentElement = makeElement("html");
let topupAmountButton = null;
const document = {
  readyState: "complete",
  body: body,
  documentElement: documentElement,
  getElementById: getElementById,
  querySelectorAll: function (selector) {
    if (mode === "app" && selector === ".topup-amount") {
      topupAmountButton = makeElement("test-topup-amount");
      topupAmountButton.setAttribute("data-amount", "100");
      return [topupAmountButton];
    }
    return [];
  },
  querySelector: function () { return null; },
  createElement: function (tag) {
    const el = makeElement("");
    el.tagName = String(tag).toUpperCase();
    return el;
  },
  createTextNode: function (text) { return { nodeType: 3, textContent: String(text) }; },
  addEventListener: function (type, fn) {
    if (!allListeners[type]) { allListeners[type] = []; }
    allListeners[type].push(fn);
  },
  importNode: function (node) { return node; }
};

const storage = new Map();
const localStorage = {
  getItem: function (key) { return storage.has(key) ? storage.get(key) : null; },
  setItem: function (key, value) {
    if (value === undefined || value === null) { throw new Error("Storage value missing"); }
    storage.set(String(key), String(value));
  },
  removeItem: function (key) { storage.delete(String(key)); },
  clear: function () { storage.clear(); },
  key: function (index) { return Array.from(storage.keys())[index] || null; },
  get length() { return storage.size; }
};

let timerId = 1;
const activeIntervals = new Set();
const weblnResolvers = [];
const window = {
  localStorage: localStorage,
  location: { hash: "" },
  isSecureContext: true,
  document: document,
  navigator: null,
  setInterval: function (fn, ms) { const id = timerId; timerId += 1; activeIntervals.add(id); return id; },
  clearInterval: function (id) { activeIntervals.delete(id); },
  setTimeout: function () { const id = timerId; timerId += 1; return id; },
  clearTimeout: function () {},
  atob: function (value) { return Buffer.from(String(value), "base64").toString("binary"); },
  open: function () {},
  webln: {
    enable: function () { return Promise.resolve(); },
    sendPayment: function (invoice) {
      return new Promise(function (resolve) {
        weblnResolvers.push({ invoice: String(invoice), resolve: resolve });
      });
    }
  }
};
const navigator = { clipboard: { writeText: function () { return Promise.resolve(); } } };
window.navigator = navigator;

const pendingFetches = [];
function fetchStub(url, init) {
  return new Promise(function (resolve) {
    pendingFetches.push({ url: String(url), init: init, resolve: resolve });
  });
}
function response(status, data) {
  return {
    status: status,
    ok: status >= 200 && status < 300,
    headers: { get: function () { return null; } },
    json: function () { return Promise.resolve(data || {}); },
    text: function () { return Promise.resolve(JSON.stringify(data || {})); }
  };
}
function DummyDOMParser() {}
DummyDOMParser.prototype.parseFromString = function () {
  return { documentElement: null, querySelector: function () { return null; } };
};
const sandbox = {
  window: window,
  document: document,
  navigator: navigator,
  fetch: fetchStub,
  DOMParser: DummyDOMParser,
  console: console,
  setTimeout: window.setTimeout,
  clearTimeout: window.clearTimeout,
  setInterval: window.setInterval,
  clearInterval: window.clearInterval,
  URL: { createObjectURL: function () { return "blob:test"; }, revokeObjectURL: function () {} },
  Blob: function (parts, options) { this.parts = parts; this.options = options; }
};

function flush() {
  return new Promise(function (resolve) { setImmediate(resolve); });
}

(async function main() {
  if (mode === "app") {
    localStorage.setItem("satsforge_l402_key", "macaroon-secret:preimage-secret");
    localStorage.setItem("satsforge_l402_balance", "95");
    getElementById("topup-preimage").value = "secret-preimage";
    getElementById("topup-invoice").textContent = "lnbc-secret-invoice";
    getElementById("topup-summary").textContent = "secret summary";
    getElementById("topup-panel").removeAttribute("hidden");
    getElementById("topup-qr").setAttribute("src", "/topup/qr.svg?invoice=secret");
    getElementById("pay-preimage").value = "secret-pay-preimage";
    getElementById("pay-invoice").textContent = "lnbc-pay-secret";
    getElementById("pay-panel").removeAttribute("hidden");
    getElementById("hook-result").appendChild(makeElement("hook-secret"));
    vm.runInNewContext(script, sandbox);
    await flush();
    assert(getElementById("balance").textContent === "Balance: 95 sats", "initial balance rendered");
    assert(pendingFetches.length >= 1, "app init fetches marketplace/balance");

    // Start an in-flight top-up invoice and a pending WebLN payment before clearing.
    assert(topupAmountButton !== null, "topup amount button bound");
    topupAmountButton.click();
    const topupFetch = pendingFetches.find(function (item) { return item.url === "/v1/topup"; });
    assert(topupFetch, "topup click starts a /v1/topup request");
    topupFetch.resolve(response(402, {
      price_sats: 100,
      invoice: "lnbc-webln-test",
      payment_hash: "a".repeat(64),
      macaroon: "macaroon-webln",
      demo_preimage: ""
    }));
    await flush();
    assert(!getElementById("topup-panel").hasAttribute("hidden"), "topup panel opened");
    getElementById("topup-webln").click();
    await flush(); await flush();
    assert(weblnResolvers.length === 1, "WebLN sendPayment is pending");

    // Start an in-flight paid report call before clearing.
    getElementById("report-domain").value = "example.com";
    getElementById("report-run").click();
    await flush();
    const paidFetch = pendingFetches.find(function (item) { return item.url.indexOf("dns") >= 0; });
    assert(paidFetch, "paid report call is pending");

    getElementById("clear-balance").click();
    assert(storage.size === 0, "app clear removes localStorage key and balance");
    assert(getElementById("balance").textContent === "Balance: no balance", "app balance cleared");
    assert(getElementById("topup-panel").hasAttribute("hidden"), "app topup panel hidden");
    assert(getElementById("topup-preimage").value === "", "app topup preimage cleared");
    assert(getElementById("topup-invoice").textContent === "", "app topup invoice cleared");
    assert(getElementById("topup-summary").textContent === "", "app topup summary cleared");
    assert(getElementById("topup-qr").getAttribute("src") === null, "app topup QR src removed");
    assert(getElementById("pay-panel").hasAttribute("hidden"), "app pay panel hidden");
    assert(getElementById("pay-preimage").value === "", "app pay preimage cleared");
    assert(getElementById("pay-invoice").textContent === "", "app pay invoice cleared");
    assert(getElementById("hook-result").children.length === 0, "app webhook secret DOM cleared");

    // Late WebLN completion must not write a preimage back into cleared DOM/state.
    weblnResolvers[0].resolve({ preimage: "b".repeat(64) });
    await flush(); await flush();
    assert(getElementById("topup-preimage").value === "", "late WebLN preimage cannot repopulate topup DOM");
    assert(getElementById("pay-preimage").value === "", "late WebLN preimage cannot repopulate pay DOM");
    assert(getElementById("topup-panel").hasAttribute("hidden"), "late WebLN cannot reopen topup panel");
    assert(storage.size === 0, "late WebLN cannot restore localStorage");

    // A late successful paid call must not repopulate result or payment panels.
    paidFetch.resolve(response(200, { domain: "example.com", score: 95, findings: [] }));
    await flush(); await flush(); await flush();
    assert(getElementById("report-result").children.length === 0, "late tool result cannot repopulate result DOM");
    assert(getElementById("pay-panel").hasAttribute("hidden"), "late tool result cannot reopen payment panel");
    assert(storage.size === 0, "late tool result cannot restore localStorage");

    const fetches = pendingFetches.filter(function (item) { return item !== topupFetch && item !== paidFetch; });
    for (let i = 0; i < fetches.length; i += 1) {
      fetches[i].resolve(response(200, { balance_sats: 95, tools: [] }));
    }
    await flush(); await flush(); await flush();
    assert(getElementById("balance").textContent === "Balance: no balance", "in-flight balance cannot restore cleared balance");
    assert(storage.size === 0, "in-flight response cannot restore localStorage");
    console.log("CLEAR_STATE_DOM_CHECK_OK app");
    return;
  }

  localStorage.setItem("satsforge_l402_key", "macaroon-secret:preimage-secret");
  localStorage.setItem("satsforge_l402_balance", "95");
  getElementById("invoice-text").textContent = "lnbc-secret-invoice";
  getElementById("preimage").value = "secret-preimage";
  getElementById("invoice-box").removeAttribute("hidden");
  getElementById("result").removeAttribute("hidden");
  getElementById("qr").textContent = "<svg-secret>";
  getElementById("auth-header").textContent = "Authorization: secret";
  getElementById("mcp-config").textContent = "secret config";
  vm.runInNewContext(script, sandbox);
  await flush();
  assert(getElementById("balance").textContent === "Balance: 95 sats", "topup initial balance rendered");
  getElementById("clear-balance").click();
  await flush();
  assert(storage.size === 0, "topup clear removes localStorage key and balance");
  assert(getElementById("balance").textContent === "Balance: no balance", "topup balance cleared");
  assert(getElementById("invoice-box").hidden === true, "topup invoice box hidden");
  assert(getElementById("result").hidden === true, "topup result box hidden");
  assert(getElementById("qr").textContent === "", "topup QR cleared");
  assert(getElementById("invoice-text").textContent === "", "topup invoice cleared");
  assert(getElementById("preimage").value === "", "topup preimage cleared");
  assert(getElementById("activate").disabled === true, "topup activate button disabled");
  assert(getElementById("auth-header").textContent === "", "topup auth header cleared");
  assert(getElementById("mcp-config").textContent === "", "topup MCP config cleared");
  assert(getElementById("quick-mcp").textContent.includes("L402 <macaroon>:<preimage>"), "topup quickstart reset");
  const fetches = pendingFetches.splice(0);
  for (let i = 0; i < fetches.length; i += 1) {
    fetches[i].resolve(response(200, { balance_sats: 95 }));
  }
  await flush(); await flush(); await flush();
  assert(getElementById("balance").textContent === "Balance: no balance", "in-flight topup balance cannot restore cleared balance");
  assert(storage.size === 0, "in-flight topup response cannot restore localStorage");
  console.log("CLEAR_STATE_DOM_CHECK_OK topup");
})().catch(function (err) {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
