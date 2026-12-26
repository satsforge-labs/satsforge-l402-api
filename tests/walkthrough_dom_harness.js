"use strict";

const fs = require("fs");
const vm = require("vm");

const scriptPath = process.argv[2];
if (!scriptPath) {
  console.error("Missing walkthrough script path");
  process.exit(2);
}
const script = fs.readFileSync(scriptPath, "utf8");

function makeElement(id) {
  const attrs = {};
  const classes = new Set();
  const listeners = {};
  return {
    id: id,
    textContent: "",
    style: {},
    classList: {
      add: function (name) { classes.add(name); },
      remove: function (name) { classes.delete(name); },
      contains: function (name) { return classes.has(name); }
    },
    setAttribute: function (name, value) { attrs[name] = String(value); },
    getAttribute: function (name) {
      return Object.prototype.hasOwnProperty.call(attrs, name) ? attrs[name] : null;
    },
    addEventListener: function (type, fn) {
      if (!listeners[type]) { listeners[type] = []; }
      listeners[type].push(fn);
    },
    click: function () {
      const callbacks = listeners.click || [];
      for (let i = 0; i < callbacks.length; i += 1) { callbacks[i](); }
    }
  };
}

const ids = [
  "walkthrough", "wt-play", "wt-pause", "wt-replay", "wt-step-btn",
  "wt-caption-title", "wt-caption-body", "wt-step-label", "wt-time-label",
  "wt-progress", "wt-progress-bar"
];
for (let i = 0; i < 5; i += 1) { ids.push("wt-node-" + String(i)); }
for (let i = 0; i < 4; i += 1) { ids.push("wt-arrow-" + String(i)); }
const elements = {};
ids.forEach(function (id) { elements[id] = makeElement(id); });

const intervals = new Map();
let nextId = 1;
const window = {
  setInterval: function (fn, ms) {
    const id = nextId;
    nextId += 1;
    intervals.set(id, { fn: fn, ms: ms });
    return id;
  },
  clearInterval: function (id) { intervals.delete(id); }
};
const document = {
  getElementById: function (id) { return elements[id] || null; }
};

vm.runInNewContext(script, { document: document, window: window });

function assert(condition, message) {
  if (!condition) { throw new Error(message); }
}
function advance(ticks) {
  for (let t = 0; t < ticks; t += 1) {
    const snapshot = Array.from(intervals.values());
    for (let i = 0; i < snapshot.length; i += 1) { snapshot[i].fn(); }
  }
}
const el = elements;

assert(el["wt-step-label"].textContent === "Stap 1 van 5", "initial step label");
assert(el["wt-caption-title"].textContent.length > 0, "initial caption title");
assert(el["wt-time-label"].textContent === "0 / 20 seconden", "initial time label");
assert(el["wt-progress-bar"].style.width === "0%", "initial progress width");
assert(el["wt-node-0"].classList.contains("active"), "initial node active");
assert(!el["wt-arrow-0"].classList.contains("active"), "initial arrow idle");
assert(intervals.size === 0, "walkthrough must not auto-play");

el["wt-play"].click();
assert(el["wt-play"].getAttribute("aria-pressed") === "true", "play sets aria-pressed");
assert(intervals.size === 1 && Array.from(intervals.values())[0].ms === 100, "play starts 100ms timer");
advance(50);
assert(el["wt-time-label"].textContent === "5 / 20 seconden", "5s elapsed");
assert(el["wt-step-label"].textContent === "Stap 2 van 5", "step 2 active at 5s");
assert(el["wt-progress-bar"].style.width === "25%", "25% progress at 5s");
assert(el["wt-node-1"].classList.contains("active") && !el["wt-node-0"].classList.contains("active"), "node 1 active");
assert(el["wt-arrow-0"].classList.contains("active") && !el["wt-arrow-1"].classList.contains("active"), "arrow 0 active");

el["wt-pause"].click();
assert(intervals.size === 0, "pause clears timer");
assert(el["wt-play"].getAttribute("aria-pressed") === "false", "pause releases play button");
advance(20);
assert(el["wt-time-label"].textContent === "5 / 20 seconden", "pause freezes elapsed time");

el["wt-play"].click();
assert(intervals.size === 1, "play resumes timer");
advance(10);
assert(el["wt-time-label"].textContent === "6 / 20 seconden", "resume advances one second");

el["wt-replay"].click();
assert(intervals.size === 1, "replay starts playing");
assert(el["wt-time-label"].textContent === "0 / 20 seconden", "replay resets time");
assert(el["wt-step-label"].textContent === "Stap 1 van 5", "replay resets step");
assert(el["wt-node-0"].classList.contains("active"), "replay resets nodes");
advance(20);
assert(el["wt-time-label"].textContent === "2 / 20 seconden", "replay advances after reset");

el["wt-step-btn"].click();
assert(intervals.size === 0, "step pauses playback");
assert(el["wt-step-label"].textContent === "Stap 2 van 5", "step advances one step");
assert(el["wt-time-label"].textContent === "4 / 20 seconden", "step jumps to step start");
for (let i = 0; i < 4; i += 1) { el["wt-step-btn"].click(); }
assert(el["wt-step-label"].textContent === "Stap 1 van 5", "step wraps to first step");
assert(el["wt-time-label"].textContent === "0 / 20 seconden", "step wrap resets time");

el["wt-replay"].click();
advance(200);
assert(el["wt-time-label"].textContent === "20 / 20 seconden", "finishes at 20 seconds");
assert(el["wt-progress-bar"].style.width === "100%", "finishes at 100% progress");
assert(el["wt-step-label"].textContent === "Stap 5 van 5", "stays on last step");
assert(el["wt-node-4"].classList.contains("active"), "last node active at finish");
assert(intervals.size === 0, "timer stops at 20 seconds");

el["wt-play"].click();
assert(intervals.size === 1, "play after finish restarts");
assert(el["wt-time-label"].textContent === "0 / 20 seconden", "restart resets time");
assert(el["wt-step-label"].textContent === "Stap 1 van 5", "restart resets step");

console.log("WT_DOM_CHECK_OK");
