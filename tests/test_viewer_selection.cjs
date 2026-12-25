// Regression test for Web Viewer async selection race condition.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const htmlPath = path.join(__dirname, "..", "src", "commit_holmes", "viewer", "index.html");
const html = fs.readFileSync(htmlPath, "utf8");
const match = html.match(/<script>([\s\S]*?)<\/script>/);
assert.ok(match, "Could not find <script> block in viewer/index.html");

function makeDeferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeEl(id) {
  return {
    id,
    value: "",
    checked: false,
    disabled: false,
    innerHTML: "",
    textContent: "",
    listeners: {},
    addEventListener(type, fn) {
      this.listeners[type] = fn;
    },
    focus() {},
  };
}

async function main() {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };

  const deferreds = {};
  const putRequests = [];

  class FakeAbortController {
    constructor() {
      this.signal = { aborted: false };
    }
    abort() {
      this.signal.aborted = true;
    }
  }

  const fakeFetch = (url, opts = {}) => {
    if (url === "/api/stats") {
      return Promise.resolve({
        ok: true,
        json: async () => ({
          totals: { commits: 2, units: 2, dedup_dropped: 0, seeds: 0, reviews_done: 0 },
          funnel: { verify_vuln_fixes: 0 },
          repos: [{ name: "demo", commits: 2 }],
        }),
      });
    }
    if (url.startsWith("/api/units?")) {
      return Promise.resolve({
        ok: true,
        json: async () => ({
          total: 2,
          items: [
            { id: 1, repo: "demo", short_sha: "111111", subject: "unit 1", sources: [], review_verdict: "unreviewed" },
            { id: 2, repo: "demo", short_sha: "222222", subject: "unit 2", sources: [], review_verdict: "unreviewed" },
          ],
        }),
      });
    }
    if (url === "/api/units/1" || url === "/api/units/2") {
      const id = url.endsWith("1") ? 1 : 2;
      const d = makeDeferred();
      deferreds[id] = { d, signal: opts.signal };
      return d.promise;
    }
    if (opts.method === "PUT" && url.endsWith("/review")) {
      putRequests.push({ url, body: JSON.parse(opts.body) });
      return Promise.resolve({
        ok: true,
        json: async () => ({ ...JSON.parse(opts.body), unit_id: Number(url.split("/")[3]) }),
      });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  const ctx = {
    document: {
      getElementById: getEl,
      activeElement: { tagName: "BODY" },
      addEventListener: () => {},
    },
    fetch: fakeFetch,
    URLSearchParams,
    AbortController: FakeAbortController,
    console,
  };
  vm.createContext(ctx);
  vm.runInContext(match[1], ctx);

  // Wait for initial loadList() -> selectIdx(0) to start fetching unit 1.
  await new Promise((r) => setImmediate(r));
  assert.ok(deferreds[1], "Expected initial fetch for unit 1");

  // Rapidly switch to unit 2 before unit 1 resolves.
  const p2 = ctx.selectIdx(1);
  assert.equal(deferreds[1].signal.aborted, true, "Unit 1 request should be aborted");

  // Resolve unit 2 FIRST, then stale unit 1 SECOND (out-of-order network response).
  deferreds[2].d.resolve({
    ok: true,
    json: async () => ({
      unit: { id: 2, canonical_repo: "demo", canonical_sha: "2".repeat(40), duplicate_count: 0, is_seed: false },
      commit: { subject: "unit 2", message: "msg 2" },
      evidences: [],
      verdicts: {},
      code_slice: null,
      review: { unit_id: 2, verdict: "unreviewed", tags: [], note: "" },
    }),
  });
  await p2;

  deferreds[1].d.resolve({
    ok: true,
    json: async () => ({
      unit: { id: 1, canonical_repo: "demo", canonical_sha: "1".repeat(40), duplicate_count: 0, is_seed: false },
      commit: { subject: "unit 1", message: "msg 1" },
      evidences: [],
      verdicts: {},
      code_slice: null,
      review: { unit_id: 1, verdict: "unreviewed", tags: [], note: "" },
    }),
  });
  await new Promise((r) => setImmediate(r));

  // Now save a review; it MUST target unit 2, never stale unit 1.
  getEl("tags").value = "race-ok";
  getEl("note").value = "verified";
  await ctx.saveReview("valid");

  assert.equal(putRequests.length, 1);
  assert.equal(putRequests[0].url, "/api/units/2/review");
  assert.equal(putRequests[0].body.verdict, "valid");
  console.log("viewer async selection race test PASSED");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
