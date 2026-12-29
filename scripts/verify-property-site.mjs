// Integration checks use only localhost and synthetic data. Never contact the live CRM.
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";

const mock = http.createServer(async (req, res) => {
  let body = "";
  for await (const chunk of req) body += chunk;
  received.push(JSON.parse(body));
  res.setHeader("Content-Type", "application/json");
  res.end(
    JSON.stringify(
      mode === "ok"
        ? { ok: true, type: "inquiry" }
        : mode === "wrong"
          ? { ok: true, type: "booking" }
          : { ok: false }
    )
  );
});
let mode = "ok";
const received = [];
mock.listen(0, "127.0.0.1");
await once(mock, "listening");
const mockPort = mock.address().port;
const port = 4328;
let logs = "";
const child = spawn(process.execPath, ["dist/index.js"], {
  env: {
    ...process.env,
    HOST: "127.0.0.1",
    PORT: String(port),
    QUOTE_WEBHOOK_URL: `http://127.0.0.1:${mockPort}`,
    QUOTE_WEBHOOK_TOKEN: "LOCAL-TEST-ONLY",
  },
  stdio: ["ignore", "pipe", "pipe"],
});
child.stdout.on("data", chunk => {
  logs += chunk;
});
child.stderr.on("data", chunk => {
  logs += chunk;
});
const base = `http://127.0.0.1:${port}`;
const post = body =>
  fetch(base + "/api/quote", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
try {
  for (let i = 0; i < 80; i++) {
    if (logs.includes("listening")) break;
    if (child.exitCode !== null) throw new Error("Server exited before ready");
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.match(logs, /listening/);
  const sitemap = await (await fetch(base + "/sitemap.xml")).text();
  const routes = [
    ...sitemap.matchAll(
      /<loc>https:\/\/www\.whistlecleantexas\.com([^<]*)<\/loc>/g
    ),
  ].map(match => match[1]);
  assert.equal(routes.length, 14);
  assert.doesNotMatch(sitemap, /pressure-washing/i);
  const retired = await fetch(base + "/pressure-washing-san-antonio", { redirect: "manual" });
  assert.equal(retired.status, 404);
  assert.equal(retired.headers.get("x-robots-tag"), "noindex");
  const titles = new Set();
  for (const route of routes) {
    const response = await fetch(base + route);
    assert.equal(response.status, 200, route);
    const html = await response.text();
    const title = html.match(/<title>(.*?)<\/title>/)?.[1];
    assert.ok(title);
    titles.add(title);
    assert.ok(
      html.includes(
        `rel="canonical" href="https://www.whistlecleantexas.com${route}"`
      ),
      route + " canonical"
    );
    assert.ok(
      html.includes(`property="og:title" content="${title}"`),
      route + " social title"
    );
    assert.doesNotMatch(
      html,
      /5-Star Rated|Window Cleaning|foundingDate|openingHoursSpecification/
    );
    assert.ok(response.headers.get("content-security-policy"));
    assert.equal(response.headers.get("x-frame-options"), "DENY");
  }
  assert.equal(titles.size, 14, "Every route has unique metadata");
  const redirect = await fetch(base + "/pricing/?ref=test", {
    redirect: "manual",
  });
  assert.equal(redirect.status, 301);
  assert.equal(redirect.headers.get("location"), "/pricing?ref=test");
  assert.equal((await fetch(base + "/does-not-exist")).status, 404);
  assert.equal(
    (await fetch(base + "/does-not-exist")).headers.get("x-robots-tag"),
    "noindex"
  );
  assert.equal((await fetch(base + "/api/missing")).status, 404);
  assert.equal((await fetch(base + "/api/quote")).status, 405);
  const malformed = await fetch(base + "/api/quote", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{",
  });
  assert.equal(malformed.status, 400);
  assert.equal((await malformed.json()).error, "Invalid JSON request.");
  const oversized = await fetch(base + "/api/quote", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ message: "x".repeat(11000) }),
  });
  assert.equal(oversized.status, 413);
  assert.equal((await oversized.json()).error, "Request is too large.");
  assert.equal((await post({ name: "QA", email: "invalid" })).status, 400);
  assert.equal(
    (await post({ name: "QA", email: "qa@example.test", date: "2026-02-31" }))
      .status,
    400
  );
  const request = {
    name: "Synthetic QA",
    email: "qa@example.test",
    phone: "",
    message:
      "Property: QA only\nRequested services: Apartment deep cleaning, Carpet cleaning\nReferred by (self-reported): QA\nCampaign (self-reported): ref=qa",
    service: "Multiple property services",
    date: "2026-10-08",
    ignored: "must not forward",
  };
  const delivered = await post(request);
  assert.equal(delivered.status, 200);
  assert.equal((await delivered.json()).success, true);
  assert.equal(received.length, 1);
  assert.equal(received[0].message, request.message);
  assert.equal(received[0].type, "inquiry");
  assert.equal(received[0].token, "LOCAL-TEST-ONLY");
  assert.equal(received[0].ignored, undefined);
  mode = "wrong";
  assert.equal(
    (await post(request)).status,
    502,
    "Wrong acknowledgement must not show success"
  );
  mode = "error";
  assert.equal(
    (await post(request)).status,
    502,
    "Downstream errors must remain errors"
  );
  assert.equal(
    (await post(request)).status,
    429,
    "Rate limit must remain enabled"
  );
  assert.doesNotMatch(
    logs,
    /qa@example.test|Synthetic QA|LOCAL-TEST-ONLY|Property: QA/
  );
  console.log(
    "PASS: 14 routes and unique metadata; redirects; 404/API guards; security headers; valid/invalid dates; mock delivery; referral/service context; acknowledgement failures; rate limit; no PII in server logs."
  );
} finally {
  child.kill();
  mock.closeAllConnections();
  mock.close();
}
