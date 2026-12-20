// Baby Central kiosk ordering backend — Supabase Edge Function (Deno/TypeScript).
// Dec 17, 2026. NOT deployed. No secrets in code: everything comes from env.
//
// One function, POST JSON {action, ...}:
//   health | create-quote | find-quote | update-quote |
//   registry-search | registry-get | staff-confirm-purchased |
//   staff-list | staff-pin-setup | staff-pin-active |
//   staff-device-unlock (worker PIN once -> device token, bypasses
//   the store-IP lock on that phone; discount/customer search still
//   need their own PIN entry every time) |
//   staff-discount-approve (worker PIN -> one-time discount token) |
//   staff-customer-unlock/search/select (PIN-gated customer lookup)
// GET ?action=oauth-start / oauth-callback  (Mike authorizes Lightspeed once)
//
// Flow: customer orders on kiosk -> uncompleted Sale + Quote in Lightspeed
// R-Series under the customer -> pay at counter. Registry gifts are marked
// purchased ONLY via staff-confirm-purchased (staff PIN) after payment.
// Email via Resend. Text via Mike's existing Ikeono (note on quote +
// audit flag; Ikeono texts quotes from its Lightspeed connection — verify
// automation vs one-tap send in go-live test, README step 5).
//
// Registry reality check: registries.items is JSONB; public access is via
// RPCs get_registry_by_code / find_registries / mark_item_purchased
// (baby-central-registry-site/schema.sql). This backend calls those RPCs
// with the service-role key, so the kiosk page needs no Supabase key at all.

import { createClient } from "jsr:@supabase/supabase-js@2";

const env = (k: string) => Deno.env.get(k) ?? "";
const SUPABASE_URL = env("SUPABASE_URL");
// Supabase new key system (docs: migrating-to-new-api-keys, Dec 2026):
// SUPABASE_SECRET_KEYS is a JSON object keyed by key name, e.g.
// {"default":"sb_secret_..."}. Legacy SUPABASE_SERVICE_ROLE_KEY is a plain
// JWT string and may be empty/deactivated on new-key projects — that was
// the Dec 17 2026 OAuth failure: DB writes silently failed, state row
// never persisted, callback state check always failed. Prefer the new
// secret key, fall back to legacy. Never log key values, only the source.
function resolveServiceKey(): { key: string; source: string } {
  const raw = env("SUPABASE_SECRET_KEYS");
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      const named = parsed?.default ?? Object.values(parsed ?? {})[0];
      if (typeof named === "string" && named) return { key: named, source: "SUPABASE_SECRET_KEYS" };
    } catch { console.error("kiosk-quote env SUPABASE_SECRET_KEYS is not valid JSON"); }
  }
  const legacy = env("SUPABASE_SERVICE_ROLE_KEY");
  if (legacy) return { key: legacy, source: "SUPABASE_SERVICE_ROLE_KEY" };
  return { key: "", source: "none" };
}
const { key: SERVICE_KEY, source: SERVICE_KEY_SOURCE } = resolveServiceKey();
const LS_CLIENT_ID = env("LIGHTSPEED_CLIENT_ID");
const LS_CLIENT_SECRET = env("LIGHTSPEED_CLIENT_SECRET");
const LS_ACCOUNT_ID = env("LIGHTSPEED_ACCOUNT_ID");
const LS_SHOP_ID = env("LIGHTSPEED_SHOP_ID");
const LS_EMPLOYEE_ID = env("LIGHTSPEED_EMPLOYEE_ID");
const LS_REGISTER_ID = env("LIGHTSPEED_REGISTER_ID");
const LS_TAX_CATEGORY_ID = env("LIGHTSPEED_TAX_CATEGORY_ID");
// Safe defaults (Dec 17, 2026): redirect URI is this function's known URL;
// allowed origins are the planned kiosk hosting. Env secrets still override.
const LS_REDIRECT_URI = env("LIGHTSPEED_REDIRECT_URI") ||
  "https://sywoefzcfpeazlfdgltk.supabase.co/functions/v1/kiosk-quote?action=oauth-callback";
const RESEND_API_KEY = env("RESEND_API_KEY");
const QUOTE_FROM = env("QUOTE_EMAIL_FROM") || "Baby Central <quotes@mystrollers.com>";
// Mike Dec 18, 2026: every quote made also emails staff automatically.
const STAFF_QUOTE_EMAIL = env("STAFF_QUOTE_EMAIL") || "orders1@mystrollers.com";
const STAFF_PIN_SHA256 = env("STAFF_PIN_SHA256"); // hex sha256 of staff PIN, never the PIN itself
// Built-in origins always allowed (order.mystrollers.com added Dec 18,
// 2026 when the short ordering domain went live — without it CORS
// blocks every backend call from that page); ALLOWED_ORIGINS env adds
// more, it cannot remove the built-ins.
const ALLOWED_ORIGINS = [...new Set([
  "https://mystrollers.github.io", "https://app.mystrollers.com",
  "https://order.mystrollers.com",
  ...env("ALLOWED_ORIGINS").split(",").map((s) => s.trim()).filter(Boolean),
])];
// Store-only IP allowlist (Mike Dec 17, 2026: "restrict to store internet
// only"). KIOSK_ALLOWED_IPS = comma list of IPs/CIDR (IPv4 and/or IPv6);
// Unset/empty = OPEN, so ordering is not locked before Mike supplies the
// store public IP. When set, enforced on every customer/staff action
// (create/update/find-quote, registry-search/get, product-variants,
// staff-discount-approve, staff-confirm-purchased), unless the call
// carries a valid staff device token (PIN once per phone, Dec 18
// 2026 — staff phones on cellular/Private Relay never match the
// store IPs). Health stays open
// (reports only ipRestrictionConfigured boolean, never the IPs) so the
// lock can be verified; oauth-start/callback stay open so Mike can
// reconnect Lightspeed from anywhere (state + Lightspeed login still
// gate it) — attempts are logged with the client IP.
// Client IPs: cf-connecting-ip + x-real-ip + every x-forwarded-for hop
// are all checked (see Dec 18 fix below); primary IP for logs/rate
// limits is cf-connecting-ip first.
const normalizeIp = (s: string) => {
  let ip = s.trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (ip.startsWith("::ffff:")) ip = ip.slice(7); // IPv4-mapped IPv6
  return ip;
};
const KIOSK_ALLOWED_IPS = new Set(
  env("KIOSK_ALLOWED_IPS").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean));
// Dec 18, 2026 fix: store has a static IPv4, but phones on store Wi-Fi
// often connect over IPv6 with a rotating privacy host address, so an
// exact IPv6 match fails even in the store. Check EVERY forwarded IP
// (cf-connecting-ip, x-real-ip, all x-forwarded-for hops) and allow if
// ANY matches; an allowed IPv6 also matches its whole /56 prefix (the
// store's delegated block — each LAN/SSID gets its own /64 inside it,
// so /64 alone still blocked Mike in-store Dec 18 midday), and
// allowlist entries may be CIDR (e.g. 71.183.120.29/32 or
// 2a04:...::/64) to narrow/widen explicitly. Note: the Supabase/
// Cloudflare gateway strips spoofed forwarding headers (verified
// Dec 18), so cf-connecting-ip is the real egress IP; this is a soft
// store gate, not hard security — staff actions still need a PIN.
// If the ISP rotates the delegated prefix itself, no widening helps:
// open GET ?action=ip-check on store Wi-Fi to see the egress IP the
// backend sees, then update the KIOSK_ALLOWED_IPS secret.
function expandIpv6(ip: string): number[] | null {
  let s = normalizeIp(ip);
  if (!s.includes(":")) return null;
  if (s.includes(".")) { // embedded IPv4 tail
    const i = s.lastIndexOf(":");
    const v4 = s.slice(i + 1).split(".").map(Number);
    if (v4.length !== 4 || v4.some((n) => !(n >= 0 && n <= 255))) return null;
    s = s.slice(0, i + 1) + ((v4[0] << 8) | v4[1]).toString(16) + ":" +
      ((v4[2] << 8) | v4[3]).toString(16);
  }
  const [head, tail] = s.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  if (s.includes("::") ? h.length + t.length > 7 : h.length !== 8) return null;
  const parts = s.includes("::")
    ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  const nums = parts.map((p) => parseInt(p || "0", 16));
  return nums.length === 8 && nums.every((n) => n >= 0 && n <= 0xffff) ? nums : null;
}
function ipMatchesAllowed(ip: string, allowed: string): boolean {
  const [base, bitsRaw] = allowed.split("/");
  const cand = normalizeIp(ip), want = normalizeIp(base);
  if (cand === want) return true;
  const c6 = expandIpv6(cand), w6 = expandIpv6(want);
  if (c6 && w6) {
    const bits = bitsRaw === undefined ? 56 : Number(bitsRaw); // default /56 for IPv6 (delegated block)
    if (!(bits >= 0 && bits <= 128)) return false;
    for (let i = 0; i < 8; i++) {
      const take = Math.min(16, Math.max(0, bits - i * 16));
      if (!take) break;
      const mask = take === 16 ? 0xffff : (0xffff << (16 - take)) & 0xffff;
      if ((c6[i] & mask) !== (w6[i] & mask)) return false;
    }
    return true;
  }
  if (bitsRaw !== undefined && cand.includes(".") && want.includes(".")) {
    const bits = Number(bitsRaw);
    const toNum = (v: string) => v.split(".").reduce((a, n) => a * 256 + Number(n), 0);
    if (!(bits >= 0 && bits <= 32)) return false;
    const div = 2 ** (32 - bits);
    return Math.floor(toNum(cand) / div) === Math.floor(toNum(want) / div);
  }
  return false;
}
function clientIps(req: Request): string[] {
  const out: string[] = [];
  const add = (v: string | null) => {
    for (const p of (v ?? "").split(",")) {
      const ip = normalizeIp(p);
      if (ip && ip !== "unknown" && !out.includes(ip)) out.push(ip);
    }
  };
  add(req.headers.get("cf-connecting-ip"));
  add(req.headers.get("x-real-ip"));
  add(req.headers.get("x-forwarded-for"));
  return out;
}
function clientIp(req: Request): string {
  return clientIps(req)[0] ?? "unknown";
}
const ipAllowed = (reqOrIp: Request | string) => {
  if (KIOSK_ALLOWED_IPS.size === 0) return true;
  const ips = typeof reqOrIp === "string" ? [reqOrIp] : clientIps(reqOrIp);
  return ips.some((ip) => [...KIOSK_ALLOWED_IPS].some((a) => ipMatchesAllowed(ip, a)));
};
const STORE_ONLY = "This ordering page only works in the store.";
const LS_API = "https://api.lightspeedapp.com/API/V3";
const LS_AUTH = "https://cloud.lightspeedapp.com/auth/oauth";

// sb_secret_ keys are not JWTs: send on apikey header only. If the client
// also sends Authorization: Bearer sb_secret_..., the platform rejects it
// as Invalid JWT (Supabase docs). Strip that header for new-format keys.
const fetchTimeout = (input: any, init: any = {}, ms = 15000) =>
  fetch(input, { ...init, signal: init.signal ?? AbortSignal.timeout(ms) });
const dbFetch = (input: any, init: any = {}) => {
  const headers = new Headers(init.headers ?? (input instanceof Request ? input.headers : undefined));
  const auth = headers.get("authorization") ?? "";
  if (SERVICE_KEY.startsWith("sb_") && auth.includes(SERVICE_KEY)) headers.delete("authorization");
  if (SERVICE_KEY && !headers.get("apikey")) headers.set("apikey", SERVICE_KEY);
  return fetchTimeout(input, { ...init, headers }, 10000);
};
const db = createClient(SUPABASE_URL, SERVICE_KEY, {
  auth: { persistSession: false },
  global: { fetch: dbFetch },
});
// Log DB failures with stage + error code/message only — never row values,
// tokens, codes, or secrets. Silent DB errors hid the Dec 17 OAuth failure.
function logDbError(stage: string, error: any) {
  if (error) console.error("kiosk-quote db", stage, error.code ?? "", String(error.message ?? error).slice(0, 300));
}

function cors(req: Request) {
  const origin = req.headers.get("origin") ?? "";
  const allow = ALLOWED_ORIGINS.includes("*") || ALLOWED_ORIGINS.includes(origin) ? origin || "*" : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "content-type, authorization",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  };
}
const json = (req: Request, body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...cors(req) } });
const fail = (req: Request, msg: string, status = 400) => json(req, { error: msg }, status);
const GENERIC = "Something went wrong. Please ask us at the counter.";
const NO_QUOTE = "No quote found. Check the phone or quote number, or ask us at the counter.";

const digits = (s: unknown) => String(s ?? "").replace(/\D/g, "").replace(/^1(?=\d{10}$)/, "");
const clean = (s: unknown, max = 200) => String(s ?? "").trim().slice(0, max);
const isEmail = (s: string) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s);
async function sha256(s: string) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- rate limit + audit (kiosk_audit table, see sql/schema.sql) ----------
async function rateLimited(key: string, maxPerHour: number): Promise<boolean> {
  const since = new Date(Date.now() - 3600_000).toISOString();
  const { count, error } = await db.from("kiosk_audit").select("id", { count: "exact", head: true })
    .eq("rate_key", key).gte("created_at", since);
  logDbError("rate-limit", error);
  return (count ?? 0) >= maxPerHour;
}
async function audit(event: string, rateKey: string, detail: Record<string, unknown> = {}) {
  const { error } = await db.from("kiosk_audit").insert({ event, rate_key: rateKey, detail });
  logDbError("audit", error);
}

// ---------- Lightspeed OAuth (tokens server-side only) ----------
// Stage-tagged Lightspeed errors: logs name the exact stage + status
// (never tokens/secrets); customers still see GENERIC.
class LsError extends Error {
  stage: string; status: number; lsMessage: string;
  constructor(stage: string, status: number, lsMessage: string) {
    super(GENERIC); this.stage = stage; this.status = status; this.lsMessage = lsMessage;
  }
}
// SHARED TOKEN RACE (Dec 17 2026 night): kiosk-quote and gift-money
// share ONE kiosk_oauth_tokens row, and Lightspeed rotates the
// refresh token on every refresh. If both functions (or two warm
// isolates) refresh at once, one wins and the other's refresh is
// rejected and the access token revoked (gift-money search died
// this way; kiosk had the identical plain-Error code). Now: refresh
// failure re-reads the row and uses the newer token (retrying the
// refresh once with it if needed), saves are conditional on the
// refresh token we used so we never clobber a newer token, a 401
// invalidates the memory cache and retries once, and every failure
// is an LsError with a real stage/status for the logs.
let cachedToken = "", cachedTokenExp = 0;
let tokenInFlight: Promise<string> | null = null;
const tokenRowFresh = (row: any) =>
  row?.access_token && new Date(row.expires_at).getTime() > Date.now() + 60_000;
function cacheToken(row: any): string {
  cachedToken = row.access_token;
  cachedTokenExp = new Date(row.expires_at).getTime();
  return cachedToken;
}
async function readTokenRow(): Promise<any> {
  const { data, error } = await db.from("kiosk_oauth_tokens").select("*")
    .eq("provider", "lightspeed").maybeSingle();
  logDbError("token-lookup", error);
  if (!data) throw new LsError("token-lookup", 0, "no lightspeed token row");
  return data;
}
async function refreshOnce(refreshToken: string) {
  try {
    const r = await fetchTimeout(`${LS_AUTH}/token`, {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: LS_CLIENT_ID,
        client_secret: LS_CLIENT_SECRET, refresh_token: refreshToken,
      }),
    });
    const body = await r.json().catch(() => ({}));
    return { ok: r.ok && !!body.access_token, status: r.status, body,
      err: clean(body?.error_description ?? body?.error ?? "", 160) };
  } catch (e: any) {
    return { ok: false, status: 0, body: null as any,
      err: clean(e?.message ?? "refresh fetch failed", 160) };
  }
}
async function saveRefreshed(usedRefresh: string, t: any): Promise<string> {
  const expiresAt = new Date(Date.now() + (t.expires_in ?? 3600) * 1000).toISOString();
  // Conditional save: only if nobody else rotated since we read.
  const { data: saved, error } = await db.from("kiosk_oauth_tokens").update({
    access_token: t.access_token, refresh_token: t.refresh_token ?? usedRefresh,
    expires_at: expiresAt, updated_at: new Date().toISOString(),
  }).eq("provider", "lightspeed").eq("refresh_token", usedRefresh).select("provider");
  logDbError("token-refresh-save", error);
  if (!error && !(saved?.length)) {
    // Another isolate/function saved a newer token first; prefer it.
    const row = await readTokenRow().catch(() => null);
    if (tokenRowFresh(row)) return cacheToken(row);
    console.error("kiosk-quote token save raced; using own refreshed token without overwriting");
  }
  cachedToken = t.access_token;
  cachedTokenExp = new Date(expiresAt).getTime();
  return cachedToken;
}
async function lsTokenInner(force: boolean, failedToken: string): Promise<string> {
  const row = await readTokenRow();
  // Row may already hold a newer token than the one that just failed
  // (gift-money refreshed it) — use it instead of refreshing again.
  if (tokenRowFresh(row) && (!force || row.access_token !== failedToken))
    return cacheToken(row);
  let usedRefresh = row.refresh_token;
  let attempt = await refreshOnce(usedRefresh);
  if (attempt.ok) return saveRefreshed(usedRefresh, attempt.body);
  console.error("kiosk-quote lightspeed stage=token-refresh status=" + attempt.status,
    "message=" + attempt.err);
  // Lost a rotation race? Give the winner a moment to save, re-read,
  // and use/retry with the newer token exactly once.
  await new Promise((r) => setTimeout(r, 700));
  const row2 = await readTokenRow().catch(() => null);
  if (row2 && row2.refresh_token !== usedRefresh) {
    if (tokenRowFresh(row2)) return cacheToken(row2);
    usedRefresh = row2.refresh_token;
    attempt = await refreshOnce(usedRefresh);
    if (attempt.ok) return saveRefreshed(usedRefresh, attempt.body);
    console.error("kiosk-quote lightspeed stage=token-refresh-retry status=" + attempt.status,
      "message=" + attempt.err);
  } else if (tokenRowFresh(row2) && row2.access_token !== failedToken) {
    return cacheToken(row2);
  }
  throw new LsError("token-refresh", attempt.status,
    attempt.err || "Lightspeed connection expired");
}
async function lsToken(force = false, failedToken = ""): Promise<string> {
  if (!force && cachedToken && cachedTokenExp > Date.now() + 60_000) return cachedToken;
  if (tokenInFlight) return tokenInFlight; // one refresh per isolate
  tokenInFlight = lsTokenInner(force, failedToken)
    .finally(() => { tokenInFlight = null; });
  return tokenInFlight;
}
const asArray = (v: any) => (Array.isArray(v) ? v : v ? [v] : []);
// Account/shop/employee IDs: env secrets win; otherwise auto-discover
// from the connected Lightspeed account after OAuth.
let cachedAccountId = LS_ACCOUNT_ID, cachedShopId = LS_SHOP_ID,
  cachedEmployeeId = LS_EMPLOYEE_ID;
async function accountId(): Promise<string> {
  if (cachedAccountId) return cachedAccountId;
  let token = await lsToken();
  for (let attempt = 0; attempt < 2; attempt++) {
    const r = await fetchTimeout(`${LS_API}/Account.json`, {
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    });
    const body = await r.json().catch(() => ({}));
    const acct = asArray(body.Account)[0];
    if (r.ok && acct?.accountID) {
      cachedAccountId = String(acct.accountID);
      return cachedAccountId;
    }
    const msg = clean(body?.message ?? body?.error ?? JSON.stringify(body), 300);
    console.error("kiosk-quote lightspeed stage=account-discover status=" + r.status,
      "message=" + msg);
    if (r.status === 401 && attempt === 0) { token = await lsToken(true, token); continue; }
    throw new LsError("account-discover", r.status, msg);
  }
  throw new LsError("account-discover", 0, "unreachable");
}
async function ls(path: string, init: RequestInit = {}, stage = path.split("?")[0]): Promise<any> {
  const acct = await accountId();
  let token = await lsToken();
  for (let attempt = 0; attempt < 2; attempt++) {
    const r = await fetchTimeout(`${LS_API}/Account/${acct}/${path}`, {
      ...init,
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json" },
    });
    const body = await r.json().catch(() => ({}));
    if (r.ok) return body;
    const msg = clean(body?.message ?? body?.error ?? JSON.stringify(body), 300);
    console.error("kiosk-quote lightspeed stage=" + stage, "path=" + path.split("?")[0],
      "status=" + r.status, "message=" + msg);
    // Stale/rotated access token: drop cache, take the row's newer
    // token or refresh, retry the request exactly once.
    if (r.status === 401 && attempt === 0) { token = await lsToken(true, token); continue; }
    throw new LsError(stage, r.status, msg);
  }
  throw new LsError(stage, 0, "unreachable");
}
const notArchived = (x: any) => x && x.archived !== true && x.archived !== "true";
async function shopId(): Promise<string> {
  if (cachedShopId) return cachedShopId;
  const d = await ls("Shop.json?limit=10");
  const shop = asArray(d.Shop).find(notArchived) ?? asArray(d.Shop)[0];
  if (!shop?.shopID) throw new Error(GENERIC);
  cachedShopId = String(shop.shopID);
  return cachedShopId;
}
async function employeeId(): Promise<string> {
  if (cachedEmployeeId) return cachedEmployeeId;
  const d = await ls("Employee.json?limit=10");
  const emp = asArray(d.Employee).find(notArchived) ?? asArray(d.Employee)[0];
  if (!emp?.employeeID) throw new Error(GENERIC);
  cachedEmployeeId = String(emp.employeeID);
  return cachedEmployeeId;
}
// Sale create REQUIRES registerID (live 400 Dec 17 2026: "registerID must
// be set for Create"; Sale docs list registerID + employeeID, Quote has
// no registerID field — quoteID/issueDate/notes/archived/employeeID/
// saleID only, so Quote payload stays unchanged). Discover from
// GET Register.json: registers carry registerID/name/shopID/open/archived.
// Pick this shop's register, prefer open, lowest ID for determinism.
// Env LIGHTSPEED_REGISTER_ID overrides. Cache: memory + a metadata row in
// kiosk_oauth_tokens (provider 'lightspeed-register', same transient-row
// pattern as state/discount tokens; no schema change). If Lightspeed
// rejects the register, cache is cleared and discovery retries once.
let cachedRegisterId = LS_REGISTER_ID;
let cachedTaxCategoryId = LS_TAX_CATEGORY_ID;
const isTrue = (v: any) => v === true || v === "true";
async function taxCategoryId(): Promise<string> {
  if (cachedTaxCategoryId) return cachedTaxCategoryId;
  try {
    const sid = await shopId();
    const d = await ls(`Shop/${sid}.json`, {}, "shop-tax-category");
    const tc = d.Shop?.taxCategoryID;
    if (tc && String(tc) !== "0") cachedTaxCategoryId = String(tc);
  } catch { /* tax category optional; register/shop/employee are the gates */ }
  return cachedTaxCategoryId;
}
async function registerId(forceRediscover = false): Promise<string> {
  if (LS_REGISTER_ID) return LS_REGISTER_ID;
  if (cachedRegisterId && !forceRediscover) return cachedRegisterId;
  const sid = await shopId();
  if (!forceRediscover) {
    const { data, error } = await db.from("kiosk_oauth_tokens").select("*")
      .eq("provider", "lightspeed-register").maybeSingle();
    logDbError("register-cache-lookup", error);
    try {
      const meta = JSON.parse(data?.access_token || "{}");
      if (meta.registerID && String(meta.shopID) === sid) {
        cachedRegisterId = String(meta.registerID);
        return cachedRegisterId;
      }
    } catch { /* stale/garbled cache row: rediscover below */ }
  }
  let registers: any[] = [], url = "Register.json?limit=100";
  for (let page = 0; page < 5 && url; page++) {
    const d = await ls(url, {}, "register-discover");
    registers = registers.concat(asArray(d.Register));
    url = d["@attributes"]?.next ? d["@attributes"].next.replace(/^.*\/Account\/[^/]+\//, "") : "";
  }
  const mine = registers.filter((r) => String(r.shopID) === sid && notArchived(r) && r.registerID)
    .sort((a, b) => Number(a.registerID) - Number(b.registerID));
  const reg = mine.find((r) => isTrue(r.open)) ?? mine[0];
  if (!reg) {
    console.error("kiosk-quote lightspeed stage=register-discover shopID=" + sid,
      "registersSeen=" + registers.length, "inShop=" + mine.length);
    throw new LsError("register-discover", 0, `no register found for shop ${sid}`);
  }
  cachedRegisterId = String(reg.registerID);
  console.log("kiosk-quote register discovered", "registerID=" + cachedRegisterId,
    "name=" + clean(reg.name, 60), "shopID=" + sid, "open=" + isTrue(reg.open));
  const { error: saveErr } = await db.from("kiosk_oauth_tokens").upsert({
    provider: "lightspeed-register",
    access_token: JSON.stringify({ registerID: cachedRegisterId, shopID: sid, name: clean(reg.name, 80) }),
    expires_at: new Date(Date.now() + 365 * 24 * 3600_000).toISOString(),
    updated_at: new Date().toISOString(),
  });
  logDbError("register-cache-save", saveErr);
  return cachedRegisterId;
}
async function clearRegisterCache() {
  if (LS_REGISTER_ID) return; // env override is Mike's word; never second-guess
  cachedRegisterId = "";
  const { error } = await db.from("kiosk_oauth_tokens").delete().eq("provider", "lightspeed-register");
  logDbError("register-cache-clear", error);
}

// ---------- customer find/create by phone ----------
// Our own kiosk_quotes row is the fast, exact source: phone stored as
// normalized 10 digits at create, quote_id is the number shown to the
// customer. Lightspeed customer scan is only a fallback — it pages up
// to 2,000 customers sequentially, and duplicate customers sharing one
// phone made find-quote verify against the WRONG customerID, so a real
// quote (2668, Dec 17 2026) came back "No quote found".
async function kioskQuoteRow(phone: string, qnum = ""): Promise<any | null> {
  // Robust (Dec 17 2026, quote 2668 still 404 with correct phone):
  // quote_id is text PK. Query by quote_id ALONE first, then compare
  // normalized phone in code — no combined PostgREST filter can hide
  // the row (type/format/order), and stage logs show exactly where a
  // lookup stops. Never log the phone itself.
  if (qnum) {
    const { data, error } = await db.from("kiosk_quotes").select("*")
      .eq("quote_id", qnum).maybeSingle();
    logDbError("kiosk-quote-lookup-by-id", error);
    console.log("kiosk-quote find stage=row-by-id quote=" + qnum,
      "found=" + !!data, "dbError=" + (error?.code ?? "none"),
      "phoneMatch=" + (data ? digits(data.phone) === phone : false),
      "storedPhoneLen=" + (data ? digits(data.phone).length : 0));
    if (data && digits(data.phone) === phone) return data;
    if (data) return null; // quote exists, phone mismatch: generic no-match
  }
  const { data, error } = await db.from("kiosk_quotes").select("*")
    .eq("phone", phone).order("created_at", { ascending: false }).limit(1).maybeSingle();
  logDbError("kiosk-quote-lookup-by-phone", error);
  console.log("kiosk-quote find stage=row-by-phone",
    "found=" + !!data, "dbError=" + (error?.code ?? "none"),
    "quote=" + (data?.quote_id ?? "none"));
  return data ?? null;
}
async function findCustomerByPhone(phone: string): Promise<any | null> {
  const row = await kioskQuoteRow(phone);
  if (row?.customer_id) return { customerID: row.customer_id };
  // R-Series: phones live on Contact. Page through customers with Contact
  // relation and match normalized digits. Verify search params in test;
  // swap for a server-side filter if the account supports it.
  let url = `Customer.json?load_relations=["Contact"]&limit=100`;
  for (let page = 0; page < 20 && url; page++) {
    const d = await ls(url);
    for (const c of asArray(d.Customer)) {
      const phones = asArray(c.Contact?.Phones?.ContactPhone).map((p: any) => digits(p.number));
      if (phones.includes(phone)) return c;
    }
    url = d["@attributes"]?.next ? d["@attributes"].next.replace(/^.*\/Account\/[^/]+\//, "") : "";
  }
  return null;
}
// ---------- delivery address (Mike Dec 17 2026) ----------
// Checkout fields: street, apt, city, state, ZIP. Required (apt always
// optional) only when a delivery service is in the cart; optional
// otherwise, but a started address must be complete so a half address
// never overwrites a good one. Lightspeed R-Series Customer docs
// (developers.lightspeedhq.com/retail/endpoints/Customer/, checked
// Dec 17 2026): address lives at Contact.Addresses.ContactAddress with
// address1/address2/city/state/stateCode/zip/country/countryCode;
// PUT Customer/{id}.json updates it. Existing customers are merged
// field-by-field: a blank kiosk field never blanks a saved value.
type Address = { street: string; apt: string; city: string; state: string; zip: string };
const DELIVERY_CODES = ["210000041890", "210000062162"];
const emptyAddress = (): Address => ({ street: "", apt: "", city: "", state: "", zip: "" });
function parseAddress(raw: any): Address {
  const a = raw && typeof raw === "object" ? raw : {};
  return {
    street: clean(a.street ?? a.address1, 160), apt: clean(a.apt ?? a.address2, 80),
    city: clean(a.city, 80), state: clean(a.state, 40).toUpperCase(), zip: clean(a.zip, 10),
  };
}
const addressStarted = (a: Address) => !!(a.street || a.city || a.state || a.zip);
const addressComplete = (a: Address) => !!(a.street && a.city && a.state && a.zip);
const hasDeliveryItem = (items: any[]) => items.some((i) =>
  [i.sku, i.ean, i.upc].some((c) => DELIVERY_CODES.includes(clean(c, 80))));
// Returns an error message, or "" when the address may be used.
function addressError(a: Address, items: any[], fulfillment = ""): string {
  if (fulfillment === "pickup") return "";
  if ((fulfillment === "delivery" || hasDeliveryItem(items) || addressStarted(a)) && !addressComplete(a))
    return "Please enter the street address, city, state, and ZIP code for delivery. Apartment is optional.";
  if (a.zip && !/^\d{5}(-\d{4})?$/.test(a.zip))
    return "Please check the ZIP code. Example: 11223.";
  return "";
}
// Pick up today or delivery (Mike Dec 20 2026): customer must choose at
// checkout. Pickup = no delivery line, no address needed. Delivery =
// address required (service line optional: baby gear delivery is free).
const parseFulfillment = (b: any) =>
  b?.fulfillment === "pickup" ? "pickup" : b?.fulfillment === "delivery" ? "delivery" : "";
const fulfillmentLabel = (f: string, freeDelivery = false) =>
  f === "pickup" ? "PICK UP TODAY"
  : f === "delivery" ? (freeDelivery ? "DELIVERY — FREE (no charge)" : "DELIVERY") : "";
// Explicit "Free delivery" choice (Mike Dec 20 2026): no delivery line
// is added and nothing is charged; it just records the choice on the
// quote note / emails so staff do not add a $99/$149 charge. It cannot
// be combined with a paid delivery line.
const parseFreeDelivery = (b: any, fulfillment: string, items: any[]) =>
  fulfillment === "delivery" && b?.freeDelivery === true && !hasDeliveryItem(items);
const addressLine = (a: Address) => addressStarted(a)
  ? [a.street, a.apt, [a.city, a.state].filter(Boolean).join(", "), a.zip].filter(Boolean).join(", ")
  : "";
function contactAddress(a: Address, existing: any = {}) {
  const pick = (v: string, old: any) => v || clean(old, 160);
  const state = pick(a.state, existing.state);
  return {
    address1: pick(a.street, existing.address1), address2: pick(a.apt, existing.address2),
    city: pick(a.city, existing.city), state,
    stateCode: state.length === 2 ? state : clean(existing.stateCode, 10),
    zip: pick(a.zip, existing.zip),
    country: clean(existing.country, 60) || "USA",
    countryCode: clean(existing.countryCode, 10) || "US",
  };
}
async function customerAddress(customerID: string): Promise<Address> {
  if (!customerID) return emptyAddress();
  const d = await ls(`Customer/${customerID}.json?load_relations=["Contact"]`,
    {}, "customer-address-read").catch(() => null);
  const ca = asArray(d?.Customer?.Contact?.Addresses?.ContactAddress)[0] ?? {};
  return parseAddress(ca);
}
// Save a non-blank address onto the Lightspeed customer. Failure never
// loses the quote: returns false, caller warns staff; the address is
// still on the quote notes + kiosk_quotes row.
async function saveCustomerAddress(customerID: string, a: Address): Promise<boolean> {
  if (!customerID || !addressStarted(a)) return true;
  try {
    const d = await ls(`Customer/${customerID}.json?load_relations=["Contact"]`,
      {}, "customer-address-read");
    const existing = asArray(d?.Customer?.Contact?.Addresses?.ContactAddress)[0] ?? {};
    await ls(`Customer/${customerID}.json`, {
      method: "PUT",
      body: JSON.stringify({ Contact: { Addresses: { ContactAddress: contactAddress(a, existing) } } }),
    }, "customer-address-update");
    return true;
  } catch (e) {
    console.error("kiosk-quote stage=customer-address-update failed",
      e instanceof LsError ? `status=${e.status} message=${e.lsMessage}` : String(e).slice(0, 200));
    return false;
  }
}
async function findOrCreateCustomer(name: string, phone: string, email: string,
    address: Address = emptyAddress()): Promise<{ customerID: string; addressSaved: boolean }> {
  const existing = await findCustomerByPhone(phone);
  if (existing) {
    const customerID = String(existing.customerID);
    return { customerID, addressSaved: await saveCustomerAddress(customerID, address) };
  }
  const [first, ...rest] = name.split(/\s+/);
  const created = await ls("Customer.json", {
    method: "POST",
    body: JSON.stringify({
      firstName: first || name, lastName: rest.join(" "),
      Contact: {
        ...(email ? { Emails: { ContactEmail: [{ address: email, useType: "Primary" }] } } : {}),
        Phones: { ContactPhone: [{ number: phone, useType: "Mobile" }] },
        ...(addressStarted(address)
          ? { Addresses: { ContactAddress: contactAddress(address) } } : {}),
      },
    }),
  }, "customer-create");
  return { customerID: String(created.Customer.customerID), addressSaved: true };
}


// ---------- staff customer search (Mike Dec 17 2026) ----------
// Kiosk is public, so customer lookup is PIN-gated: worker/shared PIN
// unlocks a 10-minute server-side token. Search results are masked
// (phone last 4, email first letter + domain); full details are only
// returned on select. Lightspeed Customer docs + Searching tutorial
// (checked Dec 17 2026): Customer.json, scope employee:customers
// (already in oauth-start), name fields filter with ~,%text% (like),
// Contact relation searched via Contact.email / Contact.mobile /
// Contact.phoneHome / Contact.phoneWork with load_relations=["Contact"].
type CustomerSearchAuth = StaffAuth & { expiresAt: number };
async function readCustomerSearchToken(token: unknown): Promise<CustomerSearchAuth | null> {
  const t = clean(token, 80);
  if (!t) return null;
  const { data, error } = await db.from("kiosk_oauth_tokens").select("*")
    .eq("provider", `customer-search:${t}`).maybeSingle();
  logDbError("customer-search-token-lookup", error);
  if (!data || new Date(data.expires_at).getTime() < Date.now()) return null;
  try { return JSON.parse(data.access_token || "{}"); } catch { return null; }
}
async function staffCustomerUnlock(req: Request, b: any, ip: string) {
  if (await rateLimited(`customer-search-pin:${ip}`, 10))
    return fail(req, "Too many PIN tries. Please wait or ask at the counter.", 429);
  const staff = await verifyStaff(b);
  if (staff && "ambiguous" in staff) return needName(req, staff.ambiguous);
  if (!staff) {
    await audit("customer-search-pin-wrong", `customer-search-pin:${ip}`,
      { employeeId: clean(b.employeeId, 20) || undefined });
    return fail(req, "Wrong PIN. If your PIN is not set up yet, use the shared PIN or set it up on the staff setup page.", 403);
  }
  const token = crypto.randomUUID();
  const auth: CustomerSearchAuth = { ...staff, expiresAt: Date.now() + 10 * 60_000 };
  const { error } = await db.from("kiosk_oauth_tokens").upsert({
    provider: `customer-search:${token}`, access_token: JSON.stringify(auth),
    expires_at: new Date(auth.expiresAt).toISOString(),
    updated_at: new Date().toISOString(),
  });
  if (error) { logDbError("customer-search-token-save", error); return fail(req, GENERIC, 500); }
  await audit("customer-search-unlocked", `customer-search:${ip}`,
    { employeeId: staff.employeeId, employeeName: staff.employeeName, sharedPin: staff.sharedPin });
  return json(req, { ok: true, customerSearchToken: token, employeeName: staff.employeeName });
}
const customerPhones = (c: any) => asArray(c?.Contact?.Phones?.ContactPhone)
  .map((x: any) => clean(x.number, 40)).filter(Boolean);
const customerEmails = (c: any) => asArray(c?.Contact?.Emails?.ContactEmail)
  .map((x: any) => clean(x.address, 200)).filter(Boolean);
const maskPhone = (v: string) => { const d = digits(v); return d ? `***-***-${d.slice(-4)}` : ""; };
const maskEmail = (v: string) => {
  const [local, domain] = v.split("@");
  return local && domain ? `${local.slice(0, 1)}***@${domain}` : "";
};
function customerSummary(c: any) {
  const a = parseAddress(asArray(c?.Contact?.Addresses?.ContactAddress)[0] ?? {});
  return {
    customerId: String(c.customerID),
    name: [c.firstName, c.lastName].map((x: any) => clean(x, 80)).filter(Boolean).join(" ") || clean(c.company, 120),
    company: clean(c.company, 120),
    phoneMasked: maskPhone(customerPhones(c)[0] ?? ""),
    emailMasked: maskEmail(customerEmails(c)[0] ?? ""),
    city: a.city, state: a.state, zip: a.zip,
  };
}
function customerFull(c: any) {
  const phones = customerPhones(c), emails = customerEmails(c);
  return {
    customerId: String(c.customerID),
    name: [c.firstName, c.lastName].map((x: any) => clean(x, 80)).filter(Boolean).join(" ") || clean(c.company, 120),
    phone: digits(phones.find((x) => digits(x).length === 10) ?? phones[0] ?? ""),
    email: emails[0] ?? "",
    address: parseAddress(asArray(c?.Contact?.Addresses?.ContactAddress)[0] ?? {}),
  };
}
const likeValue = (v: string) => encodeURIComponent(`~,%${v.replace(/[%|,]/g, " ").trim()}%`);
async function staffCustomerSearch(req: Request, b: any, ip: string) {
  const auth = await readCustomerSearchToken(b.customerSearchToken);
  if (!auth) return fail(req, "Staff customer search expired. Staff: please enter the PIN again.", 403);
  if (await rateLimited(`customer-search:${ip}`, 120))
    return fail(req, "Too many customer searches. Please wait a little.", 429);
  const q = clean(b.query, 80);
  const qDigits = digits(q);
  if (q.length < 3 && qDigits.length < 4)
    return fail(req, "Type at least 3 letters, or the last 4 digits of the phone number.");
  const base = `Customer.json?load_relations=["Contact"]&archived=false&limit=20&`;
  const queries: string[] = [];
  if (qDigits.length >= 4 && q.replace(/[\d\s()+-]/g, "").length === 0) {
    // Stored formatting varies; last-4 like-search catches most formats,
    // exact digit match is then verified in code below.
    for (const f of ["Contact.mobile", "Contact.phoneHome", "Contact.phoneWork"])
      queries.push(`${base}${f}=${likeValue(qDigits.slice(-4))}`);
  } else if (q.includes("@")) {
    queries.push(`${base}Contact.email=${likeValue(q.toLowerCase())}`);
  } else {
    for (const token of q.toLowerCase().split(/\s+/).filter((x) => x.length >= 2).slice(0, 3))
      for (const f of ["firstName", "lastName", "company"])
        queries.push(`${base}${f}=${likeValue(token)}`);
    if (q.includes(".")) queries.push(`${base}Contact.email=${likeValue(q.toLowerCase())}`);
  }
  const pages = await Promise.all(queries.map((u) => ls(u, {}, "customer-search").catch(() => null)));
  const byId = new Map<string, any>();
  for (const d of pages) for (const c of asArray(d?.Customer))
    if (c.customerID && notArchived(c)) byId.set(String(c.customerID), c);
  const tokens = q.toLowerCase().split(/\s+/).filter(Boolean);
  const scored = [...byId.values()].map((c) => {
    const name = [c.firstName, c.lastName, c.company].join(" ").toLowerCase();
    const emails = customerEmails(c).join(" ").toLowerCase();
    const phones = customerPhones(c).map(digits);
    let score = 0;
    if (qDigits.length >= 4 && phones.some((x) => x.endsWith(qDigits))) score += 100;
    if (emails.includes(q.toLowerCase())) score += 80;
    for (const t of tokens) {
      if (name.split(/\s+/).includes(t)) score += 30;
      else if (name.includes(t)) score += 15;
      if (emails.includes(t)) score += 10;
    }
    return { c, score };
  }).filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || String(a.c.lastName).localeCompare(String(b.c.lastName)))
    .slice(0, 12);
  await audit("customer-search", `customer-search:${ip}`,
    { employeeId: auth.employeeId, employeeName: auth.employeeName,
      queryKind: qDigits.length >= 4 && !/[a-z@]/i.test(q) ? "phone" : q.includes("@") ? "email" : "name",
      results: scored.length });
  return json(req, { ok: true, customers: scored.map((x) => customerSummary(x.c)) });
}
async function staffCustomerSelect(req: Request, b: any, ip: string) {
  const auth = await readCustomerSearchToken(b.customerSearchToken);
  if (!auth) return fail(req, "Staff customer search expired. Staff: please enter the PIN again.", 403);
  const customerId = clean(b.customerId, 20);
  if (!/^\d+$/.test(customerId)) return fail(req, "Please pick a customer from the list.");
  const d = await ls(`Customer/${customerId}.json?load_relations=["Contact"]`, {}, "customer-select")
    .catch(() => null);
  if (!d?.Customer || !notArchived(d.Customer)) return fail(req, "Customer not found. Please search again.", 404);
  await audit("customer-selected", `customer-search:${ip}`,
    { employeeId: auth.employeeId, employeeName: auth.employeeName, customerId });
  return json(req, { ok: true, customer: customerFull(d.Customer) });
}

// ---------- item mapping: variant sku/ean -> Retail itemID ----------
// Variation chosen on kiosk carries its own sku/ean. NEVER map by bare
// product URL when a variation was chosen: every color shares that URL.
async function resolveItemID(item: any): Promise<string | null> {
  if (item.itemID) return String(item.itemID);
  const url = clean(item.url, 500);
  const variantId = clean(item.variantId, 40);
  const cacheKey = url ? (variantId ? `${url}#variant=${variantId}` : url) : "";
  let codes = [item.ean, item.upc, item.sku].map((c) => clean(c, 80)).filter(Boolean);
  // Mike Dec 20 2026 video error: catalog items carry NO sku/ean, so an
  // item added without a chosen variant never mapped and the whole order
  // failed "need help at the counter". Fetch the eCom product JSON and
  // take codes from the chosen variant, or the only/default variant.
  if (!codes.length && url) {
    try {
      const u = new URL(url);
      if (/(^|\.)mystrollers\.com$/.test(u.hostname) && u.pathname.endsWith(".html")) {
        const r = await fetchTimeout(u.origin + u.pathname + "?format=json",
          { headers: { Accept: "application/json" } }).catch(() => null);
        const prod = r?.ok ? (await r.json().catch(() => ({})))?.product : null;
        // Single-variant products return variants:false and carry the
        // codes at product level (Mike's $170 Doona base, Dec 20 2026:
        // sku/ean on prod, no variants — still "need help at counter").
        // Product-level codes equal ONE variant on matrix products, so
        // only trust them when there are no variants to choose between.
        const vars = (prod?.variants && typeof prod.variants === "object")
          ? Object.values(prod.variants) as any[] : [];
        const v = vars.find((x: any) => String(x.id) === variantId)
          ?? (vars.length === 1 ? vars[0] : undefined)
          ?? vars.find((x: any) => clean(x.title, 80).toLowerCase() === "default");
        if (v) codes = [v.ean, v.sku].map((c) => clean(c, 80)).filter(Boolean);
        if (!codes.length && !vars.length && prod)
          codes = [prod.ean, prod.sku, prod.code].map((c) => clean(c, 80)).filter(Boolean);
      }
    } catch { /* fall through to unmapped */ }
  }
  if (cacheKey) {
    const { data } = await db.from("kiosk_item_map").select("item_id").eq("product_url", cacheKey).maybeSingle();
    if (data?.item_id) return String(data.item_id);
  }
  // Live lookup: itemCode matches UPC/EAN/itemID in R-Series (this is how
  // Mike's delivery/setup service codes 210000041890 / 210000062162 map);
  // customSku matches SKU.
  // itemCode first (ean/upc/sku in parallel), then customSku in parallel.
  const querySets = [
    codes.map((c) => `Item.json?itemCode=${encodeURIComponent(c)}&limit=5`),
    codes.map((c) => `Item.json?customSku=${encodeURIComponent(c)}&limit=5`),
  ];
  for (const queries of querySets) {
   const results = await Promise.all(queries.map((q) => ls(q).catch(() => null)));
   for (const d of results) {
    const hit = asArray(d?.Item).find((x: any) =>
      codes.includes(clean(x.upc, 80)) || codes.includes(clean(x.ean, 80)) ||
      codes.includes(clean(x.customSku, 80)) || codes.includes(clean(x.manufacturerSku, 80))) ?? asArray(d?.Item)[0];
    if (hit) {
      if (cacheKey) await db.from("kiosk_item_map").upsert(
        { product_url: cacheKey, item_id: hit.itemID, sku: clean(item.sku, 100),
          upc: clean(item.ean || item.upc, 40), name: clean(item.name, 200),
          updated_at: new Date().toISOString() },
        { onConflict: "product_url" });
      return String(hit.itemID);
    }
   }
  }
  return null;
}

// ---------- product variations (on demand, cached) ----------
// mystrollers.com sends no CORS header, so the kiosk page cannot fetch
// variations itself. Backend fetches the Lightspeed eCom product JSON
// (?format=json) for the ONE product tapped — no 2,164-page scrape.
// product.variants[] each carry title ("Color : ..."/"Size : ..."),
// sku, ean, price, image id, stock. Cached in memory 6 hours.
const variantCache = new Map<string, { at: number; data: any }>();
async function productVariants(req: Request, b: any, ip: string) {
  let u: URL;
  try { u = new URL(clean(b.url, 500)); } catch { return fail(req, GENERIC, 400); }
  if (!/(^|\.)mystrollers\.com$/.test(u.hostname) || !u.pathname.endsWith(".html"))
    return fail(req, GENERIC, 400);
  const key = u.origin + u.pathname;
  const hit = variantCache.get(key);
  if (hit && Date.now() - hit.at < 6 * 3600_000) return json(req, hit.data);
  if (await rateLimited(`variants:${ip}`, 120))
    return fail(req, "Too many tries. Please ask us at the counter.", 429);
  await audit("product-variants", `variants:${ip}`, { url: key });
  const r = await fetchTimeout(key + "?format=json", { headers: { Accept: "application/json" } }).catch(() => null);
  if (!r?.ok) return fail(req, "Could not load choices for this item. Please ask us at the counter.", 502);
  const prod = (await r.json().catch(() => ({})))?.product;
  if (!prod) return fail(req, "Could not load choices for this item. Please ask us at the counter.", 502);
  const rawVars = (prod.variants && typeof prod.variants === "object")
    ? Object.values(prod.variants) as any[] : [];
  const variants = rawVars.map((v: any) => ({
    variantId: String(v.id),
    label: clean(v.title, 160).replace(/\u200b/g, "").trim(),
    sku: clean(v.sku, 80), ean: clean(v.ean, 40),
    priceNum: Number(v.price?.price ?? prod.price?.price ?? 0) || 0,
    image_url: v.image ? `https://cdn.shoplightspeed.com/shops/608968/files/${v.image}/650x650x2/image.jpg` : "",
    inStock: !!v.stock?.on_stock,
    stockNote: clean(v.stock?.delivery?.title, 80),
  })).filter((v: any) => v.label && v.label.toLowerCase() !== "default");
  // No choices to pick: hand the page the product-level codes so the
  // cart line carries sku/ean from the start (variants:false products).
  const data = { variants,
    sku: variants.length ? "" : clean(prod.sku || prod.code, 80),
    ean: variants.length ? "" : clean(prod.ean, 40) };
  variantCache.set(key, { at: Date.now(), data });
  return json(req, data);
}
async function buildSaleLines(items: any[], needPrices = false): Promise<{ lines: any[]; unmapped: string[] }> {
  // Items resolve in parallel; server price lookup only when a staff
  // discount needs it (it was an extra Lightspeed call per item always).
  const resolved = await Promise.all(items.slice(0, 50).map(async (it) => {
    const qty = Math.min(99, Math.max(1, parseInt(it.qty) || 1));
    const itemID = await resolveItemID(it);
    if (!itemID) return { unmapped: clean(it.name, 120) || "An item" };
    return { line: { itemID, unitQuantity: qty,
      _unitPrice: needPrices ? await linePrice(itemID, Number(it.priceNum) || 0) : Number(it.priceNum) || 0 } };
  }));
  return { lines: resolved.flatMap((r: any) => r.line ? [r.line] : []),
    unmapped: resolved.flatMap((r: any) => r.unmapped ? [r.unmapped] : []) };
}
// ---------- staff discount (PIN approved, entered per customer) ----------
// Lightspeed docs (developers.lightspeedhq.com/retail/endpoints/Discount/,
// /Sale/, /Sale-SaleLine/, checked Dec 17 2026): percent discounts can
// apply to a whole Sale; dollar discounts apply to SaleLines only; a
// Discount has discountAmount XOR discountPercent (percent as 0..1).
// So: percent -> one Discount record attached to the Sale; dollar ->
// split proportionally across lines, one Discount record per line share,
// attached to that SaleLine. Discount records are named/dated so they are
// recognizable in Admin > Sales > Discounts; archive old ones in cleanup.
// Creating Discount records needs OAuth scope employee:admin_purchases
// ("payment types, discounts, and taxes" — Lightspeed Access Scopes doc,
// checked Dec 17 2026). The Dec 17 connection was granted WITHOUT it
// (register/customers/inventory only), so Discount.json returned 403
// "Insufficient rights" and killed the whole quote. Two fixes: oauth-start
// now requests the scope (Mike must reconnect once to grant it; the
// authorizing employee must also hold that right in Retail), AND a
// discount failure must never lose the order — see createUncompletedSale:
// quote is created WITHOUT the discount + clear staff warning.
type Discount = { type: "percent" | "dollar"; value: number;
  employeeId?: string; employeeName?: string; sharedPin?: boolean };
const round2 = (n: number) => Math.round(n * 100) / 100;
// Mike Dec 17 2026: most discount is 30% off. Percent is capped here;
// dollar is capped at 30% of the server-priced subtotal at quote time
// (discountCapError below) — page prices are never trusted for the cap.
const MAX_DISCOUNT_PERCENT = 30;
// Most dollars off, rounded DOWN to the cent so it never passes 30%.
const maxDiscountDollars = (subtotal: number) =>
  Math.floor(Math.round(subtotal * 100) * MAX_DISCOUNT_PERCENT / 100) / 100;
function discountCapError(discount: Discount, subtotal: number): string {
  if (discount.type === "percent" && discount.value > MAX_DISCOUNT_PERCENT)
    return "Most discount is 30% off. Staff: please remove the discount and enter 30 or less.";
  if (discount.type === "dollar" && discount.value > maxDiscountDollars(subtotal))
    return `Most discount is 30% off. On this order the most is $${maxDiscountDollars(subtotal).toFixed(2)}. Staff: please remove the discount and enter that or less.`;
  return "";
}
function parseDiscount(b: any): Discount | null {
  const type = b?.type === "percent" ? "percent" : b?.type === "dollar" ? "dollar" : null;
  const value = round2(Number(b?.value));
  if (!type || !isFinite(value) || value <= 0) return null;
  if (type === "percent" && value > MAX_DISCOUNT_PERCENT) return null;
  if (type === "dollar" && value > 100000) return null;
  return { type, value,
    employeeId: clean(b?.employeeId, 20) || undefined,
    employeeName: clean(b?.employeeName, 120) || undefined,
    sharedPin: b?.sharedPin === true };
}
const discountLabel = (d: Discount) =>
  d.type === "percent" ? `${d.value}% staff discount` : `$${d.value.toFixed(2)} staff discount`;

async function checkStaffPin(pin: unknown): Promise<boolean> {
  return !!STAFF_PIN_SHA256 && (await sha256(clean(pin, 20))) === STAFF_PIN_SHA256;
}

// ---------- per-worker PINs, same numbers as Lightspeed (Mike Dec 17 2026) ----------
// Lightspeed never returns/verifies accessPin (write-only; no verify
// endpoint), so the same NUMBER is copied once into kiosk_staff_pins as a
// salted SHA-256 hash (pin_hash = sha256(salt + ":" + pin), salt random
// per worker). Plain PINs are never stored or logged. Setup/reset/disable
// is gated by the existing shared staff PIN (admin gate). Discount +
// registry-confirm: enter PIN only (Mike Dec 17 2026 — automatic by PIN,
// no name tap); backend checks every active worker hash, a unique match
// identifies the worker, duplicates ask to tap a name, and the shared
// PIN is only a fallback when no worker matches. Employee list comes live from
// Lightspeed Employee.json (needs employee:admin_employees scope — Mike
// reconnects once); archived/locked-out/other-shop-limited workers drop
// off automatically, so their PIN stops working. PIN changes inside
// Lightspeed do NOT sync: re-enter here once (staff-setup.html).
type StaffMember = { employeeId: string; name: string };
let staffCache: { at: number; list: StaffMember[] } | null = null;
async function staffList(): Promise<StaffMember[]> {
  if (staffCache && Date.now() - staffCache.at < 5 * 60_000) return staffCache.list;
  const sid = await shopId();
  let emps: any[] = [], url = "Employee.json?limit=100";
  for (let page = 0; page < 10 && url; page++) {
    const d = await ls(url, {}, "employee-list");
    emps = emps.concat(asArray(d.Employee));
    url = d["@attributes"]?.next ? d["@attributes"].next.replace(/^.*\/Account\/[^/]+\//, "") : "";
  }
  const list = emps.filter((e) => e.employeeID && notArchived(e) && !isTrue(e.lockOut) &&
      (!e.limitToShopID || String(e.limitToShopID) === "0" || String(e.limitToShopID) === sid))
    .map((e) => ({ employeeId: String(e.employeeID),
      name: [e.firstName, e.lastName].map((x) => clean(x, 60)).filter(Boolean).join(" ") ||
        `Employee ${e.employeeID}` }))
    .sort((a, b) => a.name.localeCompare(b.name));
  staffCache = { at: Date.now(), list };
  return list;
}
async function staffPinRows(): Promise<Map<string, any>> {
  const { data, error } = await db.from("kiosk_staff_pins").select("*");
  // Table not migrated yet: everyone shows PIN-not-set, shared PIN works.
  if (error) { logDbError("staff-pins-lookup", error); return new Map(); }
  return new Map((data ?? []).map((r: any) => [String(r.employee_id), r]));
}
async function staffListAction(req: Request) {
  const [list, rows] = await Promise.all([staffList(), staffPinRows()]);
  return json(req, { staff: list.map((m) => ({ ...m,
    pinSet: !!rows.get(m.employeeId)?.pin_hash && rows.get(m.employeeId)?.active !== false })) });
}
const validWorkerPin = (pin: unknown) => /^\d{4,10}$/.test(clean(pin, 20));
async function staffPinSetup(req: Request, b: any, ip: string) {
  if (await rateLimited(`staff-setup:${ip}`, 20))
    return fail(req, "Too many tries. Please wait.", 429);
  if (!(await checkStaffPin(b.adminPin))) {
    await audit("staff-setup-wrong-admin-pin", `staff-setup:${ip}`, {});
    return fail(req, "Wrong shared staff PIN.", 403);
  }
  const employeeId = clean(b.employeeId, 20);
  const member = (await staffList()).find((m) => m.employeeId === employeeId);
  if (!member) return fail(req, "That worker is not on the active Lightspeed list for this shop.", 404);
  if (!validWorkerPin(b.pin))
    return fail(req, "PIN must be 4 to 10 numbers — use the same PIN as Lightspeed.");
  // No two active workers may share a PIN: PIN-only entry identifies the
  // worker, so a duplicate would force a name tap every time.
  const rows = await staffPinRows();
  for (const [otherId, row] of rows) {
    if (otherId === employeeId || !row?.pin_hash || row.active === false) continue;
    if (await sha256(`${row.salt}:${clean(b.pin, 20)}`) === row.pin_hash)
      return fail(req, "Another worker already uses that PIN. Each worker needs their own PIN number — please change it in Lightspeed first, then save it here.", 409);
  }
  if (await checkStaffPin(b.pin))
    return fail(req, "That is the shared staff PIN. Please use your own Lightspeed PIN.", 409);
  const salt = [...crypto.getRandomValues(new Uint8Array(16))]
    .map((x) => x.toString(16).padStart(2, "0")).join("");
  const { error } = await db.from("kiosk_staff_pins").upsert({
    employee_id: employeeId, name: member.name, salt,
    pin_hash: await sha256(`${salt}:${clean(b.pin, 20)}`),
    active: true, updated_at: new Date().toISOString(),
  });
  if (error) { logDbError("staff-pin-setup", error);
    return fail(req, "PIN table is not set up yet. Please tell Muse to run the staff PIN SQL.", 500); }
  await audit("staff-pin-setup", `staff-setup:${ip}`,
    { employeeId, employeeName: member.name });
  return json(req, { ok: true, employeeId, name: member.name });
}
async function staffPinActive(req: Request, b: any, ip: string) {
  if (await rateLimited(`staff-setup:${ip}`, 20))
    return fail(req, "Too many tries. Please wait.", 429);
  if (!(await checkStaffPin(b.adminPin))) {
    await audit("staff-setup-wrong-admin-pin", `staff-setup:${ip}`, {});
    return fail(req, "Wrong shared staff PIN.", 403);
  }
  const employeeId = clean(b.employeeId, 20);
  const { data, error } = await db.from("kiosk_staff_pins")
    .update({ active: b.active !== false, updated_at: new Date().toISOString() })
    .eq("employee_id", employeeId).select("employee_id,name").maybeSingle();
  if (error) { logDbError("staff-pin-active", error); return fail(req, GENERIC, 500); }
  if (!data) return fail(req, "No PIN set for that worker yet.", 404);
  await audit("staff-pin-active", `staff-setup:${ip}`,
    { employeeId, employeeName: data.name, active: b.active !== false });
  return json(req, { ok: true, employeeId, active: b.active !== false });
}
type StaffAuth = { employeeId?: string; employeeName: string; sharedPin: boolean };
type StaffVerify = StaffAuth | { ambiguous: StaffMember[] } | null;
// PIN only (Mike Dec 17 2026): check every active worker's hash — a
// unique match identifies the worker automatically. Same PIN on 2+
// workers (setup now prevents this) returns the choices so the page can
// ask for a name tap, then resubmits with employeeId. Shared PIN is a
// fallback only when NO worker matches (worker match wins).
async function verifyStaff(b: any): Promise<StaffVerify> {
  const pin = clean(b.pin, 20);
  const employeeId = clean(b.employeeId, 20);
  const [list, rows] = await Promise.all([staffList(), staffPinRows()]);
  const matches: StaffMember[] = [];
  for (const m of list) {
    if (employeeId && m.employeeId !== employeeId) continue;
    const row = rows.get(m.employeeId);
    if (!row?.pin_hash || row.active === false) continue;
    if (await sha256(`${row.salt}:${pin}`) === row.pin_hash) matches.push(m);
  }
  if (matches.length === 1)
    return { employeeId: matches[0].employeeId, employeeName: matches[0].name, sharedPin: false };
  if (matches.length > 1) return { ambiguous: matches };
  if (!employeeId && await checkStaffPin(pin))
    return { employeeName: "Shared staff PIN", sharedPin: true };
  return null;
}
const needName = (req: Request, choices: StaffMember[]) => json(req, {
  needName: true, choices,
  message: "Two workers use that PIN. Tap your name to continue." });

// ---------- staff device unlock (Mike Dec 18, 2026) ----------
// Problem: staff phones in the store often reach the backend over
// cellular / Private Relay, not store Wi-Fi, so the store-IP lock
// blocks ordering even standing in the store, and a website cannot
// see a MAC address or IMEI. Fix Mike picked: enter the existing
// per-worker PIN once on that phone; backend issues a long-lived
// device token the page stores on the device and sends with every
// call. A valid token bypasses ONLY the IP lock — discount and
// customer search still ask for a PIN every time, exactly as
// before. Token is 32 random bytes; only its SHA-256 is stored
// (provider device-unlock:<hash> in kiosk_oauth_tokens, same table
// as the other short-lived tokens, so no SQL migration). The token
// is tied to the PIN that issued it: change/reset that worker's PIN
// (or the shared PIN), disable the worker, or archive them in
// Lightspeed, and existing device tokens stop working. 180 days,
// then staff enter the PIN once again. Revoke one phone early by
// deleting its device-unlock: row, or tap "lock" on the page.
const DEVICE_UNLOCK_DAYS = 180;
type DeviceAuth = StaffAuth & { pinFingerprint: string; expiresAt: number };
async function staffDeviceUnlock(req: Request, b: any, ip: string) {
  if (await rateLimited(`device-unlock-pin:${ip}`, 10))
    return fail(req, "Too many PIN tries. Please wait or ask at the counter.", 429);
  const staff = await verifyStaff(b);
  if (staff && "ambiguous" in staff) return needName(req, staff.ambiguous);
  if (!staff) {
    await audit("device-unlock-pin-wrong", `device-unlock-pin:${ip}`,
      { employeeId: clean(b.employeeId, 20) || undefined });
    return fail(req, "Wrong PIN. If your PIN is not set up yet, use the shared PIN or set it up on the staff setup page.", 403);
  }
  const pinFingerprint = staff.sharedPin ? STAFF_PIN_SHA256
    : (await staffPinRows()).get(staff.employeeId ?? "")?.pin_hash ?? "";
  const token = [...crypto.getRandomValues(new Uint8Array(32))]
    .map((x) => x.toString(16).padStart(2, "0")).join("");
  const auth: DeviceAuth = { ...staff, pinFingerprint,
    expiresAt: Date.now() + DEVICE_UNLOCK_DAYS * 24 * 3600_000 };
  const { error } = await db.from("kiosk_oauth_tokens").upsert({
    provider: `device-unlock:${await sha256(token)}`,
    access_token: JSON.stringify(auth),
    expires_at: new Date(auth.expiresAt).toISOString(),
    updated_at: new Date().toISOString(),
  });
  if (error) { logDbError("device-token-save", error); return fail(req, GENERIC, 500); }
  await audit("device-unlocked", `device-unlock:${ip}`,
    { employeeId: staff.employeeId, employeeName: staff.employeeName, sharedPin: staff.sharedPin });
  return json(req, { ok: true, deviceToken: token,
    employeeName: staff.employeeName, expiresAt: auth.expiresAt });
}
async function deviceTokenAllowed(token: unknown): Promise<boolean> {
  const t = clean(token, 128);
  if (t.length < 32) return false;
  const { data, error } = await db.from("kiosk_oauth_tokens").select("*")
    .eq("provider", `device-unlock:${await sha256(t)}`).maybeSingle();
  logDbError("device-token-lookup", error);
  if (!data || new Date(data.expires_at).getTime() < Date.now()) return false;
  let auth: DeviceAuth;
  try { auth = JSON.parse(data.access_token || "{}"); } catch { return false; }
  if (!auth.pinFingerprint || !(auth.expiresAt > Date.now())) return false;
  if (auth.sharedPin) return auth.pinFingerprint === STAFF_PIN_SHA256;
  if (!auth.employeeId) return false;
  const row = (await staffPinRows()).get(auth.employeeId);
  if (!row?.pin_hash || row.active === false || row.pin_hash !== auth.pinFingerprint)
    return false;
  // Archived / locked-out / other-shop workers drop off staffList;
  // their device tokens die with them. If Lightspeed is unreachable
  // the PIN fingerprint above already matched, so do not lock staff
  // out of ordering over a Lightspeed hiccup.
  try {
    return (await staffList()).some((m) => m.employeeId === auth.employeeId);
  } catch { return true; }
}

// PIN -> one-time token (15 min), stored server-side only. The kiosk page
// never holds the PIN after entry and cannot forge a discount: create /
// update-quote re-verify + consume the token before applying anything.
async function staffDiscountApprove(req: Request, b: any, ip: string) {
  if (await rateLimited(`discount-pin:${ip}`, 10))
    return fail(req, "Too many PIN tries. Please wait or ask at the counter.", 429);
  if (b?.type === "percent" && Number(b?.value) > MAX_DISCOUNT_PERCENT)
    return fail(req, "Most discount is 30% off. Enter 30 or less.");
  const discount = parseDiscount(b);
  if (!discount) return fail(req, "Enter a discount: percent up to 30, or a dollar amount above $0 (most 30% off).");
  const staff = await verifyStaff(b);
  if (staff && "ambiguous" in staff) return needName(req, staff.ambiguous);
  if (!staff) {
    await audit("discount-pin-wrong", `discount-pin:${ip}`,
      { employeeId: clean(b.employeeId, 20) || undefined });
    return fail(req, "Wrong PIN. If your PIN is not set up yet, use the shared PIN or set it up on the staff setup page.", 403);
  }
  discount.employeeId = staff.employeeId;
  discount.employeeName = staff.employeeName;
  discount.sharedPin = staff.sharedPin;
  const token = crypto.randomUUID();
  const { error } = await db.from("kiosk_oauth_tokens").upsert({
    provider: `discount:${token}`,
    access_token: JSON.stringify(discount),
    expires_at: new Date(Date.now() + 15 * 60_000).toISOString(),
    updated_at: new Date().toISOString(),
  });
  if (error) { logDbError("discount-token-save", error); return fail(req, GENERIC, 500); }
  await audit("discount-approved", `discount:${ip}`, { ...discount });
  return json(req, { ok: true, discountToken: token, discount,
    label: discountLabel(discount) + (staff.sharedPin ? "" : ` by ${staff.employeeName}`),
    employeeName: staff.employeeName });
}

async function readDiscountToken(token: unknown, consume: boolean): Promise<Discount | null> {
  const t = clean(token, 80);
  if (!t) return null;
  const { data, error } = await db.from("kiosk_oauth_tokens").select("*")
    .eq("provider", `discount:${t}`).maybeSingle();
  logDbError("discount-token-lookup", error);
  if (!data || new Date(data.expires_at).getTime() < Date.now()) return null;
  const discount = parseDiscount(JSON.parse(data.access_token || "{}"));
  if (!discount) return null;
  if (consume) {
    // Single use: delete before applying so a replay cannot reuse it.
    await db.from("kiosk_oauth_tokens").delete().eq("provider", `discount:${t}`);
  }
  return discount;
}
const peekDiscountToken = (token: unknown) => readDiscountToken(token, false);
const consumeDiscountToken = (token: unknown) => readDiscountToken(token, true);
// Server-priced subtotal of built sale lines (only set when a discount
// is present — buildSaleLines fetches real Lightspeed prices then).
const linesSubtotal = (lines: any[]) =>
  round2(lines.reduce((sum, l) => sum + (l._unitPrice || 0) * l.unitQuantity, 0));

// Server-side line prices (page prices are display-only, never trusted
// for a dollar cap or proportional split).
async function linePrice(itemID: string, fallback: number): Promise<number> {
  // Prices is returned by default on Item; it is NOT a loadable relation
  // (load_relations=["Prices"] -> 400, seen Dec 17 2026).
  const d = await ls(`Item/${itemID}.json`).catch(() => null);
  const prices = asArray(d?.Item?.Prices?.ItemPrice);
  const amt = parseFloat(prices.find((x: any) => x.useType === "Default")?.amount ?? prices[0]?.amount ?? "");
  return isFinite(amt) && amt > 0 ? amt : fallback;
}

// Returns saleID + discount dollars Lightspeed actually applied
// (calcDiscount re-read), so a silent non-apply is caught + warned.
const DISCOUNT_FAIL_WARNING =
  "Staff discount could not be added in Lightspeed — quote saved WITHOUT the discount. Staff: please add the discount at the counter.";
async function createUncompletedSale(customerID: string, lines: any[],
    discount: Discount | null = null): Promise<{ saleID: string; discountApplied: number; discountWarning: string }> {
  const payload: any = {
    customerID, shopID: await shopId(),
    // Worker who approved the discount owns the sale/quote in Lightspeed
    // (verified active in this shop at PIN entry); otherwise default.
    employeeID: discount?.employeeId || await employeeId(),
    registerID: await registerId(), completed: false,
    SaleLines: { SaleLine: lines },
  };
  const taxCat = await taxCategoryId();
  if (taxCat) payload.taxCategoryID = taxCat;
  let expected = 0, discountWarning = "";
  // No staff discount -> Discount.json is NEVER called (Dec 17 403 came
  // from a PIN-approved discount token on the order; a plain order has
  // discount=null here and cannot reach createDiscountRecord).
  if (discount) {
    // Direct SaleLine fields (SaleLine POST attributes include
    // discountAmount/discountPercent, XOR; percent 0..1) — no Discount
    // record creation, which kept 403ing even with admin_purchases
    // scope (quotes 2667/2668 notes-only, Dec 17 2026). Percent on
    // every line = same total as sale-level percent.
    const subtotal = linesSubtotal(lines);
    const capErr = discountCapError(discount, subtotal);
    if (capErr) throw new Error(capErr);
    expected = discount.type === "percent" ? round2(subtotal * discount.value / 100) : discount.value;
    if (discount.type === "percent") {
      for (const l of lines) l.discountPercent = discount.value / 100;
    } else {
      let assigned = 0;
      lines.forEach((l, i) => {
        const share = i === lines.length - 1 ? round2(discount.value - assigned)
          : round2(discount.value * ((l._unitPrice || 0) * l.unitQuantity) / subtotal);
        assigned = round2(assigned + share);
        if (share > 0) l.discountAmount = share;
      });
    }
  }
  for (const l of lines) delete l._unitPrice;
  let d: any;
  try {
    d = await ls("Sale.json", { method: "POST", body: JSON.stringify(payload) }, "sale-create");
  } catch (e) {
    // Stale/archived cached register: clear, rediscover, retry exactly once.
    if (e instanceof LsError && discount && !discountWarning &&
        (e.status === 403 || /discount|insufficient rights/i.test(e.lsMessage))) {
      // Direct line discount refused (rights): retry the
      // Sale once with all discount references stripped.
      console.error("kiosk-quote stage=sale-create discount refused, retrying without discount",
        "status=" + e.status, "message=" + e.lsMessage);
      for (const l of lines) { delete l.discountAmount; delete l.discountPercent; }
      expected = 0; discountWarning = DISCOUNT_FAIL_WARNING;
      d = await ls("Sale.json", { method: "POST", body: JSON.stringify(payload) }, "sale-create-no-discount");
    } else if (e instanceof LsError && /register/i.test(e.lsMessage) && !LS_REGISTER_ID) {
      console.error("kiosk-quote stage=sale-create register rejected, rediscovering",
        "registerID=" + payload.registerID, "message=" + e.lsMessage);
      await clearRegisterCache();
      payload.registerID = await registerId(true);
      d = await ls("Sale.json", { method: "POST", body: JSON.stringify(payload) }, "sale-create-retry");
    } else throw e;
  }
  const saleID = String(d.Sale.saleID);
  let discountApplied = parseFloat(d.Sale.calcDiscount ?? "0") || 0;
  if (discount && Math.abs(discountApplied - expected) > 0.02) {
    const check = await ls(`Sale/${saleID}.json`).catch(() => null);
    discountApplied = parseFloat(check?.Sale?.calcDiscount ?? "0") || 0;
    if (Math.abs(discountApplied - expected) > 0.02) {
      console.error("kiosk-quote discount mismatch", saleID, "expected", expected, "applied", discountApplied);
      if (!discountWarning) discountWarning = DISCOUNT_FAIL_WARNING;
    }
  }
  return { saleID, discountApplied: discountWarning ? 0 : discountApplied, discountWarning };
}

// ---------- email via Resend ----------
async function emailQuote(to: string, name: string, quoteNumber: string, items: any[], totalNote: string,
    discount: Discount | null = null, discountApplied = 0, address: Address = emptyAddress(), fulfillment = "", freeDelivery = false) {
  if (!RESEND_API_KEY || !isEmail(to)) return false;
  const rows = items.map((i) => `<tr><td>${clean(i.name, 140)}</td><td>× ${i.qty}</td></tr>`).join("");
  const r = await fetchTimeout("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({
      from: QUOTE_FROM, to: [to],
      subject: `Your Baby Central quote #${quoteNumber}`,
      html: `<p>Hi ${clean(name, 80)},</p><p>Here is your Baby Central quote <b>#${quoteNumber}</b>:</p>
        <table>${rows}</table>
        ${discount && discountApplied > 0 ? `<p>Staff discount (${discountLabel(discount)}): -$${discountApplied.toFixed(2)}</p>` : ""}
        ${fulfillment ? `<p><b>${fulfillment === "pickup" ? "Pick up today at Baby Central." : freeDelivery ? "Free delivery." : "Delivery."}</b></p>` : ""}
        ${fulfillment !== "pickup" && addressLine(address) ? `<p>Delivery address: ${clean(addressLine(address), 300)}</p>` : ""}
        <p>${totalNote}</p>
        <p>Pay at the counter — give your name or quote number.<br>
        Baby Central, 2436 McDonald Ave, Brooklyn, NY 11223 · 718-372-2229</p>`,
    }),
  });
  return r.ok;
}


const escHtml = (v: unknown) => clean(String(v ?? ""), 500)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

// Staff copy (Mike Dec 18, 2026): EVERY quote made emails
// orders1@mystrollers.com automatically, whether or not the customer
// asked for their own email. Updated quotes email too, marked Updated.
// A failed staff email never blocks/fails the quote itself.
async function emailStaffQuote(kind: "new" | "updated", quoteNumber: string,
    customer: { name: string; phone: string; email?: string; mode?: string; notes?: string },
    items: any[], discount: Discount | null = null, discountApplied = 0,
    address: Address = emptyAddress(), unmapped: string[] = [], fulfillment = "", freeDelivery = false) {
  if (!RESEND_API_KEY || !isEmail(STAFF_QUOTE_EMAIL)) {
    console.error("kiosk-quote staff email skipped: Resend or STAFF_QUOTE_EMAIL not configured");
    return false;
  }
  const rows = items.map((i) => {
    const price = Number(i.price ?? i.priceNum ?? 0);
    return `<tr><td>${escHtml(i.name)}</td><td>× ${escHtml(i.qty ?? 1)}</td>` +
      `<td>${price > 0 ? "$" + price.toFixed(2) : ""}</td></tr>`;
  }).join("");
  try {
    const r = await fetchTimeout("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${RESEND_API_KEY}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        from: QUOTE_FROM, to: [STAFF_QUOTE_EMAIL],
        subject: `${kind === "new" ? "New" : "Updated"} kiosk quote #${quoteNumber} — ${clean(customer.name, 80)}`,
        html: `<p><b>${kind === "new" ? "New" : "Updated"} kiosk quote #${escHtml(quoteNumber)}</b></p>
          <p>Customer: ${escHtml(customer.name)}<br>Cell: ${escHtml(customer.phone)}` +
          `${customer.email ? `<br>Email: ${escHtml(customer.email)}` : ""}` +
          `${customer.mode ? `<br>Type: ${escHtml(customer.mode)}` : ""}</p>
          <table>${rows}</table>
          ${discount && discountApplied > 0 ? `<p>Staff discount (${escHtml(discountLabel(discount))}): -$${discountApplied.toFixed(2)}</p>` : ""}
          ${fulfillment ? `<p><b>${escHtml(fulfillmentLabel(fulfillment, freeDelivery))}</b></p>` : ""}
          ${fulfillment !== "pickup" && addressLine(address) ? `<p>Delivery address: ${escHtml(addressLine(address))}</p>` : ""}
          ${customer.notes ? `<p>Notes: ${escHtml(customer.notes)}</p>` : ""}
          ${unmapped.length ? `<p><b>Ask at counter about:</b> ${escHtml(unmapped.join(", "))}</p>` : ""}
          <p>Pay at the counter. Tax is calculated at the counter.</p>`,
      }),
    });
    if (!r.ok) console.error("kiosk-quote staff email failed", "status=" + r.status, "quote=" + quoteNumber);
    return r.ok;
  } catch (e) {
    console.error("kiosk-quote staff email error", "quote=" + quoteNumber, String(e).slice(0, 200));
    return false;
  }
}

// ---------- registry helpers (existing RPCs) ----------
async function registryByCode(code: string) {
  const { data, error } = await db.rpc("get_registry_by_code", { p_code: code });
  if (error || !data) return null;
  return data;
}

// ---------- actions ----------
async function createQuote(req: Request, b: any, ip: string) {
  const name = clean(b.name, 120), phone = digits(b.phone);
  // Email is optional (shop + registry): required only when Email me my
  // quote is checked. Blank/mistyped optional email is dropped, never
  // sent to Lightspeed, and never blocks the quote.
  let email = clean(b.email, 200);
  if (b.wantEmail && !isEmail(email)) return fail(req, "Please enter your email, or uncheck Email me my quote.");
  if (!isEmail(email)) email = "";
  const items = Array.isArray(b.items) ? b.items : [];
  if (!name || phone.length !== 10 || !items.length) return fail(req, "Please enter your name, cell phone, and at least one item.");
  const fulfillment = parseFulfillment(b);
  if (!fulfillment) return fail(req, "Please choose Pick up today or Delivery.");
  if (b?.freeDelivery === true && hasDeliveryItem(items))
    return fail(req, "Please choose only one delivery option.");
  const freeDelivery = parseFreeDelivery(b, fulfillment, items);
  const address = fulfillment === "pickup" ? emptyAddress() : parseAddress(b.address);
  const addrErr = addressError(address, items, fulfillment);
  if (addrErr) return fail(req, addrErr);
  const [cRlIp, cRlPhone] = await Promise.all([rateLimited(`create:${ip}`, 30), rateLimited(`create:${phone}`, 10)]);
  if (cRlIp || cRlPhone)
    return fail(req, "Too many orders from this kiosk. Please ask us at the counter.", 429);

  let notes = "Kiosk order";
  if (b.mode === "registry") {
    const reg = await registryByCode(clean(b.registryCode, 20));
    if (!reg) return fail(req, "Registry not found. Please ask us at the counter.");
    // Double-buy re-check at submit.
    const bought = new Set((reg.items ?? []).filter((i: any) => i.purchased).map((i: any) => String(i.id)));
    const clash = items.filter((i: any) => i.registryItemId && bought.has(String(i.registryItemId)));
    if (clash.length) return fail(req, "Sorry — one of these gifts was just purchased. Please remove it and try again.", 409);
    notes = `Registry gift for ${reg.parents} (code ${reg.short_code})`;
    // Record pending registry purchase for staff-confirm step.
    b._registry = reg;
  }
  notes += ` · ${fulfillmentLabel(fulfillment, freeDelivery)}`;
  if (fulfillment === "delivery" && addressLine(address)) notes += ` · Delivery address: ${addressLine(address)}`;
  if (b.wantText) notes += " · Text quote via Ikeono";
  if (b.note) notes += ` · ${clean(b.note, 200)}`;
  let discount: Discount | null = null;
  if (b.discountToken) {
    discount = await peekDiscountToken(b.discountToken);
    if (!discount) return fail(req, "Staff discount expired. Staff: please enter the PIN and discount again.", 403);
  }

  const { lines, unmapped } = await buildSaleLines(items, !!discount);
  if (!lines.length) return fail(req, "These items need help at the counter. Please ask us and we will add them for you.");
  if (discount) {
    const capErr = discountCapError(discount, linesSubtotal(lines));
    if (capErr) return fail(req, capErr);
    discount = await consumeDiscountToken(b.discountToken);
    if (!discount) return fail(req, "Staff discount expired. Staff: please enter the PIN and discount again.", 403);
    notes += ` · ${discountLabel(discount)} (${discount.sharedPin || !discount.employeeName ? "shared staff PIN" : "by " + discount.employeeName})`;
  }
  let customerID = "", addressSaved = true;
  if (b.customerId) {
    // Staff picked this exact Lightspeed customer (PIN search): attach
    // that record, never a phone-match duplicate. Token must be live.
    const auth = await readCustomerSearchToken(b.customerSearchToken);
    if (!auth || !/^\d+$/.test(clean(b.customerId, 20)))
      return fail(req, "Staff customer search expired. Staff: please search and pick the customer again.", 403);
    customerID = clean(b.customerId, 20);
    addressSaved = await saveCustomerAddress(customerID, address);
  } else {
    ({ customerID, addressSaved } = await findOrCreateCustomer(name, phone, email, address));
  }
  const { saleID, discountApplied, discountWarning } = await createUncompletedSale(customerID, lines, discount);
  if (discountWarning) notes += ` · DISCOUNT NOT APPLIED (${discount ? discountLabel(discount) : ""}) — add at counter`;
  const q = await ls("Quote.json", {
    method: "POST",
    body: JSON.stringify({ saleID, employeeID: discount?.employeeId || await employeeId(), notes, issueDate: new Date().toISOString() }),
  }, "quote-create");
  const quoteNumber = String(q.Quote.quoteID);

  const quoteRow: any = {
    quote_id: quoteNumber, sale_id: saleID, customer_id: customerID,
    customer_name: name, phone, email: email || null, mode: b.mode || "shop",
    registry_code: b._registry?.short_code ?? null,
    registry_item_ids: b.mode === "registry" ? items.map((i: any) => i.registryItemId).filter(Boolean) : [],
    want_text: !!b.wantText, want_email: !!b.wantEmail, notes,
    discount_type: discount?.type ?? null, discount_value: discount?.value ?? null,
    discount_amount: discount ? discountApplied : null,
    discount_employee_id: discount?.employeeId ?? null,
    discount_employee_name: discount?.employeeName ?? null,
    address_street: address.street || null, address_apt: address.apt || null,
    address_city: address.city || null, address_state: address.state || null,
    address_zip: address.zip || null,
  };
  // Optional columns (discount/address) may not be migrated yet: strip
  // address columns first, then discount, so the quote row always lands.
  let insErr = (await db.from("kiosk_quotes").insert(quoteRow)).error;
  if (insErr) {
    logDbError("kiosk_quotes insert", insErr);
    for (const k of ["address_street", "address_apt", "address_city", "address_state", "address_zip"])
      delete quoteRow[k];
    insErr = (await db.from("kiosk_quotes").insert(quoteRow)).error;
    if (insErr) {
      logDbError("kiosk_quotes insert retry", insErr);
      delete quoteRow.discount_type; delete quoteRow.discount_value; delete quoteRow.discount_amount;
      delete quoteRow.discount_employee_id; delete quoteRow.discount_employee_name;
      logDbError("kiosk_quotes insert retry2",
        (await db.from("kiosk_quotes").insert(quoteRow)).error);
    }
  }
  await Promise.all([
    audit("create-quote", `create:${ip}`, { quoteNumber, mode: b.mode,
      discount: discount ? { ...discount, applied: discountApplied } : null, discountWarning: discountWarning || undefined }),
    audit("create-quote", `create:${phone}`, { quoteNumber })]);

  const [emailed, staffEmailed] = await Promise.all([
    b.wantEmail ? emailQuote(email, name, quoteNumber, items,
      "Tax is calculated at the counter. Baby gear delivered & assembled FREE; furniture delivery & assembly $149.",
      discount, discountApplied, address, fulfillment, freeDelivery) : Promise.resolve(false),
    emailStaffQuote("new", quoteNumber,
      { name, phone, email, mode: b.mode || "shop", notes },
      items, discount, discountApplied, address, unmapped, fulfillment, freeDelivery),
  ]);
  const warnings = [
    !addressSaved ? "Delivery address is on your quote — staff: please check it on the customer record at the counter." : "",
    unmapped.length ? `Please ask at the counter about: ${unmapped.join(", ")}` : "",
    discountWarning || (discount && discountApplied <= 0 ? "Staff discount did not apply in Lightspeed — please ask at the counter to add it." : ""),
  ].filter(Boolean);
  return json(req, { quoteNumber, emailed, staffEmailed, unmapped,
    discount: discount ? { ...discount, applied: discountApplied } : null,
    warning: warnings.length ? warnings.join(" ") : undefined });
}

async function loadQuoteSale(quote: any) {
  const d = await ls(`Sale/${quote.saleID}.json?load_relations=["SaleLines","Customer"]`);
  const sale = d.Sale;
  const items = await Promise.all(asArray(sale.SaleLines?.SaleLine).map(async (l: any) => {
    let name = l.Item?.description ?? "", priceNum = parseFloat(l.unitPrice ?? "0") || 0;
    if (!name && l.itemID) {
      const it = await ls(`Item/${l.itemID}.json`).catch(() => null);
      name = it?.Item?.description ?? `Item ${l.itemID}`;
      if (!priceNum) priceNum = parseFloat(it?.Item?.Prices?.ItemPrice?.[0]?.amount ?? "0") || 0;
    }
    return { itemID: String(l.itemID), name, qty: parseInt(l.unitQuantity) || 1, priceNum };
  }));
  const cust = sale.Customer ?? {};
  return { sale, items, customerID: String(sale.customerID ?? ""),
    discountApplied: parseFloat(sale.calcDiscount ?? "0") || 0,
    customerName: [cust.firstName, cust.lastName].filter(Boolean).join(" ") };
}

async function findQuote(req: Request, b: any, ip: string) {
  const phone = digits(b.phone), qnum = clean(b.quoteNumber, 20).replace(/\D/g, "");
  if (phone.length !== 10) return fail(req, NO_QUOTE, 404);
  const [rlIp, rlPhone] = await Promise.all([rateLimited(`find:${ip}`, 30), rateLimited(`find:${phone}`, 15)]);
  if (rlIp || rlPhone) return fail(req, "Too many tries. Please ask us at the counter.", 429);
  await Promise.all([audit("find-quote", `find:${ip}`, {}), audit("find-quote", `find:${phone}`, {})]);

  // Fast exact path: our row by normalized phone (+ quote number when
  // given). Fixes Dec 17 2026 quote 2668 "No quote found": old code
  // scanned Lightspeed customers and could match a duplicate customer
  // with the same phone, then rejected the real quote's customerID.
  const row = await kioskQuoteRow(phone, qnum);
  if (row) {
    const d = await ls(`Quote/${row.quote_id}.json`, {}, "find-quote-ls").catch((e) => {
      console.error("kiosk-quote find stage=ls-quote quote=" + row.quote_id,
        "status=" + (e?.status ?? "error"), String(e?.message ?? e).slice(0, 200));
      return null;
    });
    console.log("kiosk-quote find stage=ls-quote quote=" + row.quote_id,
      "found=" + !!d?.Quote, "archived=" + JSON.stringify(d?.Quote?.archived ?? null),
      "saleID=" + (d?.Quote?.saleID ?? "none"));
    if (d?.Quote && notArchived(d.Quote)) {
      const { items, customerName, discountApplied, customerID } = await loadQuoteSale(d.Quote);
      let address = parseAddress({ street: row.address_street, apt: row.address_apt,
        city: row.address_city, state: row.address_state, zip: row.address_zip });
      if (!addressStarted(address)) address = await customerAddress(customerID || row.customer_id);
      return json(req, { quote: { quoteNumber: String(d.Quote.quoteID),
        customerName: customerName || row.customer_name, items, discountApplied, address } });
    }
    if (qnum) return fail(req, NO_QUOTE, 404);
  }
  // Fallback for quotes not created on the kiosk: Lightspeed scan.
  const customer = await findCustomerByPhone(phone);
  if (!customer) return fail(req, NO_QUOTE, 404);
  let quotes: any[] = [];
  if (qnum) {
    const d = await ls(`Quote/${qnum}.json`).catch(() => null);
    if (d?.Quote && notArchived(d.Quote)) quotes = [d.Quote];
  } else {
    const d = await ls("Quote.json?limit=100&sort=-quoteID");
    quotes = asArray(d.Quote).filter((q: any) => notArchived(q));
  }
  for (let i = 0; i < Math.min(quotes.length, 30); i += 5) {
    const batch = await Promise.all(quotes.slice(i, i + 5).map(async (q: any) => {
      try { return { q, ...(await loadQuoteSale(q)) }; } catch { return null; }
    }));
    for (const hit of batch) {
      if (hit && hit.customerID === String(customer.customerID))
        return json(req, { quote: { quoteNumber: String(hit.q.quoteID),
          customerName: hit.customerName, items: hit.items, discountApplied: hit.discountApplied,
          address: await customerAddress(hit.customerID) } });
    }
    if (qnum) break;
  }
  return fail(req, NO_QUOTE, 404);
}

async function updateQuote(req: Request, b: any, ip: string) {
  const phone = digits(b.phone), qnum = clean(b.quoteNumber, 20).replace(/\D/g, "");
  // Email optional here too: required only if Email me my quote checked.
  let email = clean(b.email, 200);
  if (b.wantEmail && !isEmail(email)) return fail(req, "Please enter your email, or uncheck Email me my quote.");
  if (!isEmail(email)) email = "";
  const items = Array.isArray(b.items) ? b.items : [];
  if (phone.length !== 10 || !qnum || !items.length) return fail(req, NO_QUOTE, 404);
  if (await rateLimited(`update:${ip}`, 30)) return fail(req, "Too many tries. Please ask us at the counter.", 429);
  const row = await kioskQuoteRow(phone, qnum);
  // Submitted address wins; blank fields fall back to the saved row so
  // updating a quote never blanks a delivery address already on file.
  const savedAddress = row ? parseAddress({ street: row.address_street, apt: row.address_apt,
    city: row.address_city, state: row.address_state, zip: row.address_zip }) : emptyAddress();
  const fulfillment = parseFulfillment(b);
  if (!fulfillment) return fail(req, "Please choose Pick up today or Delivery.");
  if (b?.freeDelivery === true && hasDeliveryItem(items))
    return fail(req, "Please choose only one delivery option.");
  const freeDelivery = parseFreeDelivery(b, fulfillment, items);
  const submitted = fulfillment === "pickup" ? emptyAddress() : parseAddress(b.address);
  const address: Address = {
    street: submitted.street || savedAddress.street, apt: submitted.apt || savedAddress.apt,
    city: submitted.city || savedAddress.city, state: submitted.state || savedAddress.state,
    zip: submitted.zip || savedAddress.zip,
  };
  const addrErr = addressError(address, items, fulfillment);
  if (addrErr) return fail(req, addrErr);
  const d = await ls(`Quote/${qnum}.json`).catch(() => null);
  if (!d?.Quote || !notArchived(d.Quote)) return fail(req, NO_QUOTE, 404);
  const { customerID } = await loadQuoteSale(d.Quote);
  if (!row) {
    const customer = await findCustomerByPhone(phone);
    if (!customer || customerID !== String(customer.customerID)) return fail(req, NO_QUOTE, 404);
  }

  let discount: Discount | null = null;
  if (b.discountToken) {
    discount = await peekDiscountToken(b.discountToken);
    if (!discount) return fail(req, "Staff discount expired. Staff: please enter the PIN and discount again.", 403);
  }
  const { lines, unmapped } = await buildSaleLines(items, !!discount);
  if (!lines.length) return fail(req, "These items need help at the counter. Please ask us.");
  if (discount) {
    const capErr = discountCapError(discount, linesSubtotal(lines));
    if (capErr) return fail(req, capErr);
    discount = await consumeDiscountToken(b.discountToken);
    if (!discount) return fail(req, "Staff discount expired. Staff: please enter the PIN and discount again.", 403);
  }
  // Lightspeed: every quote modification gets a NEW saleID.
  const addressSaved = await saveCustomerAddress(customerID, address);
  const { saleID, discountApplied, discountWarning } = await createUncompletedSale(customerID, lines, discount);
  let notes = d.Quote.notes || "Kiosk order";
  if (!notes.includes(fulfillmentLabel(fulfillment, freeDelivery))) notes += ` · ${fulfillmentLabel(fulfillment, freeDelivery)}`;
  if (fulfillment === "delivery" && addressLine(address) && !notes.includes(addressLine(address)))
    notes += ` · Delivery address: ${addressLine(address)}`;
  if (b.wantText && !notes.includes("Ikeono")) notes += " · Text quote via Ikeono";
  if (discount) notes += ` · ${discountLabel(discount)} (${discount.sharedPin || !discount.employeeName ? "shared staff PIN" : "by " + discount.employeeName})`;
  if (discountWarning) notes += ` · DISCOUNT NOT APPLIED (${discount ? discountLabel(discount) : ""}) — add at counter`;
  if (b.note) notes += ` · ${clean(b.note, 200)}`;
  await ls(`Quote/${qnum}.json`, {
    method: "PUT",
    body: JSON.stringify({ saleID, employeeID: discount?.employeeId || await employeeId(), notes }),
  }, "quote-update");
  const upd: any = { sale_id: saleID, want_text: !!b.wantText,
    want_email: !!b.wantEmail, ...(email ? { email } : {}), notes,
    address_street: address.street || null, address_apt: address.apt || null,
    address_city: address.city || null, address_state: address.state || null,
    address_zip: address.zip || null };
  if (discount) { upd.discount_type = discount.type; upd.discount_value = discount.value;
    upd.discount_amount = discountApplied;
    upd.discount_employee_id = discount.employeeId ?? null;
    upd.discount_employee_name = discount.employeeName ?? null; }
  let updErr = (await db.from("kiosk_quotes").update(upd).eq("quote_id", qnum)).error;
  if (updErr) { logDbError("kiosk_quotes update", updErr);
    for (const k of ["address_street", "address_apt", "address_city", "address_state", "address_zip"])
      delete upd[k];
    updErr = (await db.from("kiosk_quotes").update(upd).eq("quote_id", qnum)).error;
    if (updErr) { logDbError("kiosk_quotes update retry", updErr);
      delete upd.discount_type; delete upd.discount_value; delete upd.discount_amount;
      delete upd.discount_employee_id; delete upd.discount_employee_name;
      await db.from("kiosk_quotes").update(upd).eq("quote_id", qnum); } }
  await audit("update-quote", `update:${ip}`, { quoteNumber: qnum,
    discount: discount ? { ...discount, applied: discountApplied } : null });
  const [emailed, staffEmailed] = await Promise.all([
    b.wantEmail && email ? emailQuote(email, clean(b.name, 120), qnum, items,
      "Updated quote. Tax is calculated at the counter.", discount, discountApplied, address, fulfillment, freeDelivery)
      : Promise.resolve(false),
    emailStaffQuote("updated", qnum,
      { name: clean(b.name, 120) || row?.customer_name || "Customer", phone, email,
        mode: row?.mode || "shop", notes },
      items, discount, discountApplied, address, unmapped, fulfillment, freeDelivery),
  ]);
  return json(req, { quoteNumber: qnum, emailed, staffEmailed, unmapped,
    discount: discount ? { ...discount, applied: discountApplied } : null,
    warning: [discountWarning || (discount && discountApplied <= 0
      ? "Staff discount did not apply in Lightspeed — please ask at the counter to add it." : ""),
      !addressSaved ? "Delivery address is on your quote — staff: please check it on the customer record at the counter." : ""]
      .filter(Boolean).join(" ") || undefined });
}

async function staffConfirm(req: Request, b: any, ip: string) {
  // Staff only: PIN checked against stored SHA-256. Marks registry gifts
  // purchased AFTER payment at the register.
  if (await rateLimited(`staff-pin:${ip}`, 10))
    return fail(req, "Too many PIN tries. Please wait or ask at the counter.", 429);
  const staff = await verifyStaff(b);
  if (staff && "ambiguous" in staff) return needName(req, staff.ambiguous);
  if (!staff) {
    await audit("staff-pin-wrong", `staff-pin:${ip}`,
      { employeeId: clean(b.employeeId, 20) || undefined });
    return fail(req, "Wrong PIN. If your PIN is not set up yet, use the shared PIN or set it up on the staff setup page.", 403);
  }
  const qnum = clean(b.quoteNumber, 20).replace(/\D/g, "");
  const { data: row } = await db.from("kiosk_quotes").select("*").eq("quote_id", qnum).maybeSingle();
  if (!row?.registry_code) return fail(req, "No registry gifts on that quote.", 404);
  if (row.purchased_marked_at) return json(req, { ok: true, already: true, employeeName: staff.employeeName });
  for (const itemId of row.registry_item_ids ?? []) {
    const { error } = await db.rpc("mark_item_purchased", {
      p_code: row.registry_code, p_item_id: String(itemId),
      p_by: row.customer_name, p_purchased: true,
    });
    if (error) { console.error("mark_item_purchased", error); return fail(req, GENERIC, 500); }
  }
  await db.from("kiosk_quotes").update({ purchased_marked_at: new Date().toISOString() }).eq("quote_id", qnum);
  await audit("staff-confirm", `staff:${ip}`, { quoteNumber: qnum,
    employeeId: staff.employeeId, employeeName: staff.employeeName, sharedPin: staff.sharedPin });
  return json(req, { ok: true, employeeName: staff.employeeName });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors(req) });
  const url = new URL(req.url);
  const ip = clientIp(req);
  try {
    if (req.method === "GET") {
      const action = url.searchParams.get("action");
      if (action === "oauth-start") {
        // Exempt from IP lock (Mike may reconnect from anywhere); logged.
        console.log("kiosk-quote oauth-start ip=" + ip,
          "ipRestrictionConfigured=" + (KIOSK_ALLOWED_IPS.size > 0),
          "ipAllowed=" + ipAllowed(req));
        if (!LS_CLIENT_ID || !LS_CLIENT_SECRET)
          return new Response("Connection failed at stage: lightspeed-keys-missing. Please tell Muse.", { status: 500 });
        const state = crypto.randomUUID();
        const { error: stateErr } = await db.from("kiosk_oauth_tokens").upsert({ provider: "lightspeed-state", access_token: state, expires_at: new Date(Date.now() + 600_000).toISOString() });
        if (stateErr) {
          logDbError("oauth-state-save", stateErr);
          return new Response(`Connection failed at stage: state-save (db ${stateErr.code ?? "error"}, key source ${SERVICE_KEY_SOURCE}). Please tell Muse.`, { status: 500 });
        }
        const auth = `${LS_AUTH}/authorize?response_type=code&client_id=${LS_CLIENT_ID}` +
          `&scope=employee:register employee:customers employee:inventory employee:admin_purchases employee:admin_employees` +
          `&redirect_uri=${encodeURIComponent(LS_REDIRECT_URI)}&state=${state}`;
        return Response.redirect(auth, 302);
      }
      if (action === "oauth-callback") {
        const code = url.searchParams.get("code") ?? "", state = url.searchParams.get("state") ?? "";
        const lsError = clean(url.searchParams.get("error"), 80);
        if (lsError) {
          console.error("kiosk-quote oauth callback lightspeed error", lsError);
          return new Response(`Connection failed at stage: lightspeed-authorize (${lsError}). Please try again.`, { status: 400 });
        }
        if (!code) return new Response("Connection failed at stage: missing-code. Please try again.", { status: 400 });
        const { data, error: stateErr } = await db.from("kiosk_oauth_tokens").select("*").eq("provider", "lightspeed-state").maybeSingle();
        if (stateErr) {
          logDbError("oauth-state-lookup", stateErr);
          return new Response(`Connection failed at stage: state-lookup (db ${stateErr.code ?? "error"}, key source ${SERVICE_KEY_SOURCE}). Please tell Muse.`, { status: 500 });
        }
        if (!data || data.access_token !== state)
          return new Response("Connection failed at stage: state-mismatch. Please open the connect link again and approve once.", { status: 400 });
        const r = await fetch(`${LS_AUTH}/token`, {
          method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ grant_type: "authorization_code", client_id: LS_CLIENT_ID,
            client_secret: LS_CLIENT_SECRET, code, redirect_uri: LS_REDIRECT_URI }),
        });
        if (!r.ok) {
          const e = await r.json().catch(() => ({}));
          const errName = clean(e.error, 80);
          console.error("kiosk-quote lightspeed token exchange failed", r.status, errName);
          return new Response(`Connection failed at stage: token-exchange (Lightspeed ${r.status}${errName ? " " + errName : ""}). Please tell Muse.`, { status: 400 });
        }
        const t = await r.json();
        const { error: saveErr } = await db.from("kiosk_oauth_tokens").upsert({
          provider: "lightspeed", access_token: t.access_token, refresh_token: t.refresh_token,
          expires_at: new Date(Date.now() + (t.expires_in ?? 3600) * 1000).toISOString(),
          updated_at: new Date().toISOString(),
        });
        if (saveErr) {
          logDbError("oauth-token-save", saveErr);
          return new Response(`Connection failed at stage: token-save (db ${saveErr.code ?? "error"}, key source ${SERVICE_KEY_SOURCE}). Please tell Muse.`, { status: 500 });
        }
        // Show what was found so Mike can confirm it is the right store.
        let found = "";
        try {
          const acct = await accountId();
          const shops = asArray((await ls("Shop.json?limit=10")).Shop);
          const emps = asArray((await ls("Employee.json?limit=10")).Employee);
          const shop = shops.find(notArchived) ?? shops[0];
          const emp = emps.find(notArchived) ?? emps[0];
          if (shop?.shopID) cachedShopId = cachedShopId || String(shop.shopID);
          if (emp?.employeeID) cachedEmployeeId = cachedEmployeeId || String(emp.employeeID);
          let regLine = "";
          try { regLine = `\nRegister used for quotes: ID ${await registerId()}`; }
          catch { regLine = "\nRegister: not found yet — check in test quote."; }
          found = `\nAccount ID: ${acct}` +
            `\nShop: ${shop?.name ?? "?"} (ID ${shop?.shopID ?? "?"})` +
            `\nEmployee used for quotes: ${[emp?.firstName, emp?.lastName].filter(Boolean).join(" ") || "?"} (ID ${emp?.employeeID ?? "?"})` +
            regLine +
            `\nPlease screenshot this page for Muse to confirm.`;
        } catch { found = "\nConnected, but shop/employee lookup needs checking in the test quote."; }
        return new Response("Lightspeed is connected. You can close this page." + found,
          { headers: { "Content-Type": "text/plain" } });
      }
      if (action === "ip-check") {
        // Diagnostic (Dec 18, 2026): shows the caller their OWN egress
        // IP as the backend sees it + whether the store lock allows
        // it, so Mike can open this on store Wi-Fi and we can fix the
        // KIOSK_ALLOWED_IPS secret with the real value. Reveals
        // nothing about the allowlist itself.
        return json(req, { ok: true, ip, ips: clientIps(req),
          ipAllowed: ipAllowed(req),
          ipRestrictionConfigured: KIOSK_ALLOWED_IPS.size > 0 });
      }
      return json(req, { ok: true, service: "kiosk-quote" });
    }
    const b = await req.json().catch(() => ({}));
    // Store-only lock: everything except health and staff-device-
    // unlock requires an allowed IP once KIOSK_ALLOWED_IPS is set —
    // or a valid staff device token (PIN entered once on that phone,
    // Mike Dec 18, 2026; see staffDeviceUnlock). Unknown action also
    // blocked (no information leak about which actions exist).
    if (b.action !== "health" && b.action !== "gate-check" &&
        b.action !== "staff-device-unlock" &&
        !ipAllowed(req) && !(await deviceTokenAllowed(b.deviceToken))) {
      console.error("kiosk-quote ip-blocked action=" + clean(b.action, 40),
        "ip=" + ip, "ips=" + clientIps(req).join(","));
      return fail(req, STORE_ONLY, 403);
    }
    switch (b.action) {
      case "health": return json(req, { ok: true, lightspeedConfigured: !!(LS_CLIENT_ID && LS_CLIENT_SECRET),
        dbKeySource: SERVICE_KEY_SOURCE, dbConfigured: !!(SUPABASE_URL && SERVICE_KEY),
        ipRestrictionConfigured: KIOSK_ALLOWED_IPS.size > 0,
        ipFix: "2026-12-18g", staffQuoteEmail: STAFF_QUOTE_EMAIL, ipAllowed: ipAllowed(req),
        staffDeviceUnlock: true,
        registerSource: LS_REGISTER_ID ? "env" : cachedRegisterId ? "discovered" : "auto-discover" });
      case "gate-check": {
        // Diagnostic only since Mike Dec 18, 2026 (PIN every Shop
        // tap): the page no longer uses gate-check to bypass the
        // Shop PIN — store IP / unlocked device never skip it. Kept
        // exempt + boolean-only for old cached pages / diagnostics.
        const deviceAllowed = await deviceTokenAllowed(b.deviceToken);
        const ipOk = ipAllowed(req);
        return json(req, { ok: true,
          allowed: ipOk || deviceAllowed,
          ipAllowed: ipOk, deviceAllowed,
          ipRestrictionConfigured: KIOSK_ALLOWED_IPS.size > 0,
          ipFix: "2026-12-18g", staffQuoteEmail: STAFF_QUOTE_EMAIL, staffDeviceUnlock: true });
      }
      case "registry-search": {
        const code = clean(b.code, 20);
        if (code) {
          const reg = await registryByCode(code);
          return json(req, { registries: reg ? [{ short_code: reg.short_code, parents: reg.parents, due_date: reg.due_date,
            needed_qty: (reg.items ?? []).filter((i: any) => !i.purchased).length }] : [] });
        }
        const { data, error } = await db.rpc("find_registries",
          { p_first: clean(b.first, 60), p_last: clean(b.last, 60), p_due: null });
        if (error) return fail(req, GENERIC, 500);
        return json(req, { registries: data ?? [] });
      }
      case "registry-get": {
        const reg = await registryByCode(clean(b.code, 20));
        if (!reg) return fail(req, "Registry not found. Please ask us at the counter.", 404);
        return json(req, { registry: reg });
      }
      case "product-variants": return await productVariants(req, b, ip);
      case "create-quote": return await createQuote(req, b, ip);
      case "find-quote": return await findQuote(req, b, ip);
      case "update-quote": return await updateQuote(req, b, ip);
      case "staff-confirm-purchased": return await staffConfirm(req, b, ip);
      case "staff-discount-approve": return await staffDiscountApprove(req, b, ip);
      case "staff-customer-unlock": return await staffCustomerUnlock(req, b, ip);
      case "staff-customer-search": return await staffCustomerSearch(req, b, ip);
      case "staff-customer-select": return await staffCustomerSelect(req, b, ip);
      case "staff-list": return await staffListAction(req);
      case "staff-pin-setup": return await staffPinSetup(req, b, ip);
      case "staff-pin-active": return await staffPinActive(req, b, ip);
      case "staff-device-unlock": return await staffDeviceUnlock(req, b, ip);
      default: return fail(req, GENERIC, 400);
    }
  } catch (e) {
    console.error(e);
    return fail(req, e instanceof LsError && e.stage === "token-lookup"
      ? "Lightspeed is not connected yet."
      : e instanceof Error && e.message.includes("Most discount is 30%")
      ? e.message : GENERIC, 500);
  }
});
