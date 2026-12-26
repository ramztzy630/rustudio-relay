// Relay MCP untuk Rustudio di Cloudflare Workers (satu Durable Object).
// Protokol mengikuti scripts/mcp-relay.mjs dan src/mcp/native_relay.rs
// dari https://github.com/rustudio-org/rustudio (GPL-3.0).
import { DurableObject } from "cloudflare:workers";

const SID = /^[a-zA-Z0-9_-]{8,64}$/;
const ENDPOINT = /^\/__mcp\/([a-zA-Z0-9_-]{8,64})(?:\/mcp)?\/?$/;
const MIN = 60_000, DAY = 86_400_000;
const AUTH_TTL = 10 * MIN, ACCESS_TTL = DAY, REFRESH_TTL = 90 * DAY, CALL_TIMEOUT = 5 * MIN;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, Mcp-Protocol-Version, WWW-Authenticate",
  "Cache-Control": "no-store",
};

const json = (status, body, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json", ...headers } });
const empty = (status, headers = {}) => new Response(null, { status, headers: { ...CORS, ...headers } });
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const rand = (n = 24) =>
  [...crypto.getRandomValues(new Uint8Array(n))].map((b) => b.toString(16).padStart(2, "0")).join("");
const same = (a, b) => {
  const x = new TextEncoder().encode(String(a)), y = new TextEncoder().encode(String(b));
  return x.length === y.length && crypto.subtle.timingSafeEqual(x, y);
};
async function s256(v) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v));
  return btoa(String.fromCharCode(...new Uint8Array(d))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export default {
  fetch(req, env) {
    return env.RELAY.get(env.RELAY.idFromName("main")).fetch(req);
  },
};

export class Relay extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.pending = new Map(); // id panggilan -> { resolve, sid }
    // Ping aplikasi dijawab tanpa membangunkan objek (hemat kuota).
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}'));
  }

  get db() {
    return this.ctx.storage;
  }

  async live(key) {
    const v = await this.db.get(key);
    if (v && v.expiresAt && v.expiresAt < Date.now()) {
      await this.db.delete(key);
      return undefined;
    }
    return v;
  }

  socket(sid) {
    return this.ctx.getWebSockets().find((w) => w.readyState === 1 && w.deserializeAttachment()?.sid === sid);
  }

  async fetch(req) {
    const url = new URL(req.url);
    // Semua path diterima untuk WebSocket, karena APK memakai path pengisi.
    if (req.headers.get("Upgrade")?.toLowerCase() === "websocket") {
      const [client, server] = Object.values(new WebSocketPair());
      this.ctx.acceptWebSocket(server);
      // Alamat yang dipakai aplikasi = alamat publik relay (workers.dev atau domain sendiri).
      server.serializeAttachment({ origin: `https://${url.host}` });
      return new Response(null, { status: 101, webSocket: client });
    }
    if (req.method === "OPTIONS") return empty(204);
    const p = url.pathname;
    if (p === "/__mcp_health") return json(200, { ok: true });
    if (p.includes("/.well-known/")) return this.discovery(url);
    if (p.startsWith("/__mcp_oauth/")) return this.oauth(req, url);
    const m = ENDPOINT.exec(p);
    if (m) return this.mcp(req, url, m[1]);
    return new Response("Not found", { status: 404, headers: CORS });
  }

  // ---- WebSocket dari aplikasi Rustudio ----

  async webSocketMessage(ws, raw) {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (msg.type === "register") return this.register(ws, msg);
    const sid = ws.deserializeAttachment()?.sid;
    if (!sid) return ws.send(JSON.stringify({ type: "error", message: "Must register first" }));

    if (msg.type === "ping") ws.send('{"type":"pong"}');
    else if (msg.type === "settings") {
      const s = (await this.db.get(`s:${sid}`)) || {};
      if (msg.token) s.token = msg.token;
      if (typeof msg.require_token === "boolean") s.requireToken = msg.require_token;
      await this.db.put(`s:${sid}`, s);
    } else if (msg.type === "response") {
      const call = this.pending.get(msg.id);
      if (call?.sid === sid) call.resolve(msg);
    } else if (msg.type === "auth_decision") {
      const a = await this.live(`a:${msg.auth_id}`);
      if (a?.sid === sid) await this.db.put(`a:${msg.auth_id}`, { ...a, decision: msg.approved ? "approved" : "denied" });
    } else if (msg.type === "revoke_all" || msg.type === "revoke_client") {
      for (const prefix of ["at:", "rt:"]) {
        for (const [k, v] of await this.db.list({ prefix })) {
          if (v.sid === sid && (msg.type === "revoke_all" || v.clientId === msg.client_id)) await this.db.delete(k);
        }
      }
      await this.sendClients(ws, sid);
    }
  }

  async register(ws, msg) {
    const sid = String(msg.session || "");
    const reject = (message) => {
      ws.send(JSON.stringify({ type: "error", message }));
      ws.close(1008, message);
    };
    if (!SID.test(sid)) return reject("Invalid session id");
    // Opsional: batasi relay hanya untuk session milik sendiri.
    const allowed = (this.env.ALLOWED_SESSIONS || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (allowed.length && !allowed.includes(sid)) return reject("Session not allowed on this relay");
    const old = await this.db.get(`s:${sid}`);
    const token = typeof msg.token === "string" ? msg.token : "";
    if (old?.token && !same(old.token, token)) return reject("Session id is already in use");

    for (const other of this.ctx.getWebSockets()) {
      if (other !== ws && other.deserializeAttachment()?.sid === sid) other.close(1000, "Replaced by newer connection");
    }
    const { origin } = ws.deserializeAttachment();
    ws.serializeAttachment({ sid, origin });
    await this.db.put(`s:${sid}`, { token, requireToken: msg.require_token !== false });
    ws.send(JSON.stringify({ type: "registered", session: sid, mcp_url: `${origin}/__mcp/${sid}` }));
    await this.sendClients(ws, sid);
  }

  async sendClients(ws, sid) {
    const seen = new Map();
    for (const v of (await this.db.list({ prefix: "rt:" })).values()) {
      if (v.sid === sid && v.expiresAt > Date.now()) seen.set(v.clientId, v.clientName);
    }
    const oauth_clients = [...seen].map(([client_id, name]) => ({ client_id, name }));
    ws.send(JSON.stringify({ type: "clients", clients: [], oauth_clients }));
  }

  webSocketClose(ws) {
    const sid = ws.deserializeAttachment()?.sid;
    if (!sid || this.socket(sid)) return;
    for (const call of this.pending.values()) if (call.sid === sid) call.resolve(null);
  }

  webSocketError(ws) {
    this.webSocketClose(ws);
  }

  // ---- OAuth 2.1 ----

  discovery(url) {
    const { origin, pathname } = url;
    if (pathname.startsWith("/.well-known/oauth-protected-resource")) {
      const suffix = pathname.slice("/.well-known/oauth-protected-resource".length);
      return json(200, {
        resource: origin + (suffix || "/__mcp"),
        authorization_servers: [origin],
        bearer_methods_supported: ["header"],
        scopes_supported: ["mcp:tools"],
      });
    }
    if (pathname === "/.well-known/oauth-authorization-server" || pathname === "/.well-known/openid-configuration") {
      return json(200, {
        issuer: origin,
        authorization_endpoint: `${origin}/__mcp_oauth/authorize`,
        token_endpoint: `${origin}/__mcp_oauth/token`,
        registration_endpoint: `${origin}/__mcp_oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        token_endpoint_auth_methods_supported: ["none"],
        code_challenge_methods_supported: ["S256"],
        scopes_supported: ["mcp:tools"],
        authorization_response_iss_parameter_supported: true,
      });
    }
    return json(404, { error: "not_found" });
  }

  redirect(a, origin, params) {
    const u = new URL(a.redirectUri);
    for (const [k, v] of Object.entries({ ...params, state: a.state, iss: origin })) if (v) u.searchParams.set(k, v);
    return u.toString();
  }

  async grant(a, origin) {
    const code = rand();
    await this.db.put(`code:${code}`, { ...a, expiresAt: Date.now() + AUTH_TTL });
    return this.redirect(a, origin, { code });
  }

  consent(authId, a, status = 200, error = "") {
    const html = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sambungkan ke Rustudio</title>
<body style="font-family:system-ui;max-width:420px;margin:24px auto;padding:0 16px">
<h2>Sambungkan ${esc(a.clientName)} ke Rustudio</h2>
<p>Setelah diizinkan, akses dikirim ke <b>${esc(new URL(a.redirectUri).host)}</b>. Lanjutkan hanya jika kamu yang memulai.</p>
<p>Buka Rustudio lalu tekan <b>Allow</b>, atau isi token di bawah.</p>
${error ? `<p style="color:#c00">${esc(error)}</p>` : ""}
<form method="POST" action="/__mcp_oauth/authorize">
<input type="hidden" name="auth_id" value="${esc(authId)}">
${a.sid ? "" : '<p>Session ID atau URL endpoint<br><input name="session_id" required style="width:100%"></p>'}
<p>Token (MCP &gt; Copy Token)<br><input name="token" type="password" autocomplete="off" style="width:100%"></p>
<button name="action" value="allow">Izinkan</button> <button name="action" value="deny" formnovalidate>Batal</button>
</form>
<script>setInterval(async()=>{const r=await fetch("/__mcp_oauth/status?auth_id=${esc(authId)}");const j=await r.json();if(j.redirect)location.href=j.redirect},1500)</script>`;
    return new Response(html, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Frame-Options": "DENY" } });
  }

  async oauth(req, url) {
    const origin = url.origin, p = url.pathname;

    if (req.method === "POST" && p === "/__mcp_oauth/register") {
      const body = await req.json().catch(() => null);
      const uris = (Array.isArray(body?.redirect_uris) ? body.redirect_uris : []).filter((u) => {
        try {
          const x = new URL(u);
          return x.protocol === "https:" || ["localhost", "127.0.0.1"].includes(x.hostname);
        } catch {
          return false;
        }
      });
      if (!uris.length) return json(400, { error: "invalid_client_metadata" });
      const record = {
        client_id: `c_${rand(12)}`,
        client_name: String(body.client_name || "MCP Client").slice(0, 120),
        redirect_uris: uris.slice(0, 8),
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      };
      await this.db.put(`c:${record.client_id}`, record);
      return json(201, record);
    }

    if (req.method === "GET" && p === "/__mcp_oauth/authorize") {
      const q = url.searchParams;
      const client = await this.db.get(`c:${q.get("client_id")}`);
      const redirectUri = q.get("redirect_uri");
      if (!client || !client.redirect_uris.includes(redirectUri)) return json(400, { error: "invalid_client" });
      if (q.get("response_type") !== "code" || q.get("code_challenge_method") !== "S256" || !q.get("code_challenge")) {
        return json(400, { error: "invalid_request" });
      }
      let sid = "";
      try {
        const r = new URL(q.get("resource"));
        if (r.origin === origin) sid = ENDPOINT.exec(r.pathname)?.[1] || "";
      } catch {}
      const authId = rand(16);
      const a = {
        sid,
        clientId: client.client_id,
        clientName: client.client_name,
        redirectUri,
        state: q.get("state") || "",
        challenge: q.get("code_challenge"),
        expiresAt: Date.now() + AUTH_TTL,
      };
      await this.db.put(`a:${authId}`, a);
      this.socket(sid)?.send(JSON.stringify({ type: "auth_request", auth_id: authId, client_name: a.clientName, client_id: a.clientId }));
      return this.consent(authId, a);
    }

    if (req.method === "GET" && p === "/__mcp_oauth/status") {
      const authId = url.searchParams.get("auth_id");
      const a = await this.live(`a:${authId}`);
      if (!a) return json(404, { status: "expired" });
      if (!a.decision) return json(200, { status: "pending" });
      await this.db.delete(`a:${authId}`);
      const redirect = a.decision === "approved" ? await this.grant(a, origin) : this.redirect(a, origin, { error: "access_denied" });
      return json(200, { status: a.decision, redirect });
    }

    if (req.method === "POST" && p === "/__mcp_oauth/authorize") {
      const form = new URLSearchParams(await req.text());
      const authId = form.get("auth_id");
      const a = await this.live(`a:${authId}`);
      if (!a) return json(400, { error: "authorization_expired" });
      if (form.get("action") !== "allow") {
        await this.db.delete(`a:${authId}`);
        return empty(302, { Location: this.redirect(a, origin, { error: "access_denied" }) });
      }
      const typed = (form.get("session_id") || "").trim();
      const sid = a.sid || (SID.test(typed) ? typed : /\/__mcp\/([a-zA-Z0-9_-]{8,64})/.exec(typed)?.[1]);
      const session = sid && (await this.db.get(`s:${sid}`));
      if (!session) return this.consent(authId, a, 404, "Session tidak ditemukan. Nyalakan MCP Server di Rustudio.");
      // Persetujuan lewat halaman web selalu wajib token.
      const token = (form.get("token") || "").trim();
      if (!session.token || !same(token, session.token)) return this.consent(authId, a, 403, "Token salah.");
      await this.db.delete(`a:${authId}`);
      return empty(302, { Location: await this.grant({ ...a, sid }, origin) });
    }

    if (req.method === "POST" && p === "/__mcp_oauth/token") {
      const q = new URLSearchParams(await req.text());
      let rec, refresh;
      if (q.get("grant_type") === "authorization_code") {
        rec = await this.live(`code:${q.get("code")}`);
        await this.db.delete(`code:${q.get("code")}`); // sekali pakai
        if (!rec || rec.clientId !== q.get("client_id") || rec.redirectUri !== q.get("redirect_uri") ||
            (await s256(q.get("code_verifier") || "")) !== rec.challenge) {
          return json(400, { error: "invalid_grant" });
        }
        refresh = `rt_${rand()}`;
      } else if (q.get("grant_type") === "refresh_token") {
        refresh = q.get("refresh_token");
        rec = await this.live(`rt:${refresh}`);
        if (!rec || rec.clientId !== q.get("client_id")) return json(400, { error: "invalid_grant" });
      } else {
        return json(400, { error: "unsupported_grant_type" });
      }
      const who = { sid: rec.sid, clientId: rec.clientId, clientName: rec.clientName };
      const access = `at_${rand()}`;
      await this.db.put(`at:${access}`, { ...who, expiresAt: Date.now() + ACCESS_TTL });
      await this.db.put(`rt:${refresh}`, { ...who, expiresAt: Date.now() + REFRESH_TTL });
      const ws = this.socket(rec.sid);
      if (ws) await this.sendClients(ws, rec.sid);
      return json(200, { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL / 1000, refresh_token: refresh, scope: "mcp:tools" });
    }

    return json(404, { error: "not_found" });
  }

  // ---- Endpoint MCP (Streamable HTTP) ----

  async mcp(req, url, sid) {
    const session = await this.db.get(`s:${sid}`);
    const given = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
    let who = null;
    if (session) {
      if (!session.requireToken || (session.token && same(given, session.token))) who = "client";
      else {
        const t = given && (await this.live(`at:${given}`));
        if (t?.sid === sid) who = t.clientName;
      }
    }
    if (!who) {
      return json(401, { error: "missing or wrong token" }, {
        "WWW-Authenticate": `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource${url.pathname}"`,
      });
    }
    if (req.method === "DELETE") return empty(200);
    if (req.method === "HEAD") return empty(200);
    if (req.method !== "POST") return empty(405, { Allow: "POST, DELETE, OPTIONS, HEAD" });
    const rpc = await req.json().catch(() => null);
    if (!rpc) return json(400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    if (rpc.id === undefined || rpc.id === null) return empty(202);

    if (rpc.method === "tools/call" && (req.headers.get("Accept") || "").includes("text/event-stream")) {
      const { readable, writable } = new TransformStream();
      const writer = writable.getWriter();
      const write = (s) => writer.write(new TextEncoder().encode(s)).catch(() => {});
      const beat = setInterval(() => write(": keepalive\n\n"), 15_000);
      this.ctx.waitUntil(this.call(sid, rpc, who).then(async ({ response }) => {
        clearInterval(beat);
        await write(`event: message\ndata: ${JSON.stringify(response)}\n\n`);
        await writer.close().catch(() => {});
      }));
      write(": keepalive\n\n");
      return new Response(readable, { headers: { ...CORS, "Content-Type": "text/event-stream" } });
    }

    const { response, initialized } = await this.call(sid, rpc, who);
    const headers = {};
    if (initialized) headers["Mcp-Session-Id"] = rand(16);
    return response ? json(200, response, headers) : empty(202, headers);
  }

  call(sid, rpc, client) {
    const fail = (message) => ({
      response: rpc.method === "tools/call"
        ? { jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: message }], isError: true } }
        : { jsonrpc: "2.0", id: rpc.id, error: { code: -32000, message } },
    });
    const ws = this.socket(sid);
    if (!ws) return Promise.resolve(fail("Rustudio tidak tersambung. Buka aplikasinya dan nyalakan MCP Server."));
    return new Promise((done) => {
      const id = rand(12);
      const finish = (value) => {
        clearTimeout(timer);
        this.pending.delete(id);
        done(value);
      };
      const timer = setTimeout(() => finish(fail("Rustudio tidak menjawab (mungkin ada di background).")), CALL_TIMEOUT);
      this.pending.set(id, { sid, resolve: (msg) => finish(msg || fail("Sambungan Rustudio terputus di tengah panggilan.")) });
      ws.send(JSON.stringify({ type: "request", id, client, message: rpc }));
    });
  }
}
