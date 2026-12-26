// Tes ujung ke ujung: aplikasi tiruan + klien MCP tiruan.
// Jalankan `npx wrangler dev --port 8787`, lalu `node test/e2e.mjs`.
import assert from "node:assert/strict";
import crypto from "node:crypto";

const base = process.env.RELAY || "http://127.0.0.1:8787";
const sid = "test" + crypto.randomBytes(6).toString("hex"), token = "secret-token";
const seen = [];
const app = new WebSocket(base.replace("http", "ws") + "/___");
const registered = new Promise((ok) => {
  app.onopen = () => app.send(JSON.stringify({ type: "register", session: sid, token, require_token: true, info: {} }));
  app.onmessage = (e) => {
    const m = JSON.parse(e.data);
    seen.push(m.type);
    if (m.type === "registered") ok(m.mcp_url);
    if (m.type === "auth_request") app.send(JSON.stringify({ type: "auth_decision", auth_id: m.auth_id, approved: true }));
    if (m.type === "request") {
      app.send(JSON.stringify({
        type: "response", id: m.id,
        initialized: m.message.method === "initialize" ? "test" : null,
        response: { jsonrpc: "2.0", id: m.message.id, result: { echo: m.message.method } },
      }));
    }
  };
});
const mcpUrl = await registered;
assert.equal(new URL(mcpUrl).host, new URL(base).host);
assert.ok(mcpUrl.endsWith(`/__mcp/${sid}`));

const mcp = `${base}/__mcp/${sid}`;
const post = (auth, method, accept = "application/json") =>
  fetch(mcp, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: accept, ...(auth && { Authorization: `Bearer ${auth}` }) },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method }),
  });

const denied = await post(null, "initialize");
assert.equal(denied.status, 401);
const prm = await (await fetch(/resource_metadata="([^"]+)"/.exec(denied.headers.get("www-authenticate"))[1])).json();
assert.equal(prm.resource, mcp);
const meta = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();

const redirect = "https://client.example/cb";
const client = await (await fetch(meta.registration_endpoint, {
  method: "POST", body: JSON.stringify({ client_name: "Test", redirect_uris: [redirect] }),
})).json();
const verifier = crypto.randomBytes(32).toString("base64url");
const authorize = new URL(meta.authorization_endpoint);
authorize.search = new URLSearchParams({
  response_type: "code", client_id: client.client_id, redirect_uri: redirect, state: "xyz", resource: mcp,
  code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
});
const page = await (await fetch(authorize)).text();
const authId = /name="auth_id" value="([0-9a-f]+)"/.exec(page)[1];
await new Promise((r) => setTimeout(r, 500));
const status = await (await fetch(`${base}/__mcp_oauth/status?auth_id=${authId}`)).json();
assert.equal(status.status, "approved");
const code = new URL(status.redirect).searchParams.get("code");
const exchange = (body) => fetch(meta.token_endpoint, { method: "POST", body: new URLSearchParams(body) });
const grant = { grant_type: "authorization_code", code, client_id: client.client_id, redirect_uri: redirect, code_verifier: verifier };
const tokens = await (await exchange(grant)).json();
assert.ok(tokens.access_token);
assert.equal((await exchange(grant)).status, 400, "kode hanya sekali pakai");

const init = await post(tokens.access_token, "initialize");
assert.equal(init.status, 200);
assert.ok(init.headers.get("mcp-session-id"));
const call = await (await post(tokens.access_token, "tools/call", "text/event-stream")).text();
assert.match(call, /"echo":"tools\/call"/);
const fresh = await (await exchange({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client.client_id })).json();
assert.equal((await post(fresh.access_token, "tools/list")).status, 200);

app.send(JSON.stringify({ type: "revoke_all" }));
await new Promise((r) => setTimeout(r, 500));
assert.equal((await post(fresh.access_token, "tools/list")).status, 401);
app.close();
await new Promise((r) => setTimeout(r, 500));
assert.equal((await (await post(token, "tools/call")).json()).result.isError, true);
console.log("LULUS", [...new Set(seen)].join(","));
