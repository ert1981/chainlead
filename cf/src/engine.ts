// ChainLead engine — TypeScript port of chainlead (engine, identity, scoring, signals, brief, safety,
// providers github/public_web/onchain, chain registry/finality/decoder). Runs inside one Worker request.
// Workers Free allows 50 subrequests per request: Ctx enforces a work budget (2 are kept for PayAI verify+settle).

// ---------------------------------------------------------------- python-compat helpers
export function pyRound(x: number, n: number): number {
  const m = x * 10 ** n;
  if (Math.abs(m - Math.trunc(m)) === 0.5) { const f = Math.floor(m); return (f % 2 === 0 ? f : f + 1) / 10 ** n; }
  return Number(x.toFixed(n));
}
export const pyF = (x: number) => (Number.isInteger(x) ? x.toFixed(1) : String(x));
const pyNum = (x: number, isFloat: boolean) => (isFloat ? pyF(x) : String(x));
function pyRepr(v: any): string {
  if (Array.isArray(v)) return "[" + v.map(pyRepr).join(", ") + "]";
  if (typeof v === "string") return "'" + v.replace(/\\/g, "\\\\").replace(/'/g, "\\'") + "'";
  if (v === null || v === undefined) return "None";
  if (typeof v === "boolean") return v ? "True" : "False";
  return String(v);
}
function pyDumps(v: any): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") return JSON.stringify(v).replace(/[\u007f-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : String(v);
  if (typeof v === "boolean") return v ? "true" : "false";
  if (Array.isArray(v)) return "[" + v.map(pyDumps).join(", ") + "]";
  return "{" + Object.keys(v).sort().map((k) => pyDumps(k) + ": " + pyDumps(v[k])).join(", ") + "}";
}
export function pyQuote(s: string, safe = "/"): string {
  let out = "";
  for (const b of new TextEncoder().encode(s)) {
    const c = String.fromCharCode(b);
    if (/[A-Za-z0-9_.\-~]/.test(c) || safe.includes(c)) out += c; else out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
  }
  return out;
}
// sync sha256 (for stable ids)
const K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
export function sha256hex(str: string): string {
  const msg = new TextEncoder().encode(str); const l = msg.length;
  const n = (((l + 9) + 63) >> 6) << 6; const buf = new Uint8Array(n); buf.set(msg); buf[l] = 0x80;
  const dv = new DataView(buf.buffer); dv.setUint32(n - 4, (l * 8) >>> 0); dv.setUint32(n - 8, Math.floor(l / 0x20000000));
  const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const W = new Uint32Array(64); const rotr = (x: number, r: number) => (x >>> r) | (x << (32 - r));
  for (let o = 0; o < n; o += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) { const s0 = rotr(W[i-15],7)^rotr(W[i-15],18)^(W[i-15]>>>3); const s1 = rotr(W[i-2],17)^rotr(W[i-2],19)^(W[i-2]>>>10); W[i] = (W[i-16]+s0+W[i-7]+s1)>>>0; }
    let [a,b,c,d,e,f,g,h] = H;
    for (let i = 0; i < 64; i++) { const S1 = rotr(e,6)^rotr(e,11)^rotr(e,25); const ch = (e&f)^(~e&g); const t1 = (h+S1+ch+K[i]+W[i])>>>0; const S0 = rotr(a,2)^rotr(a,13)^rotr(a,22); const mj = (a&b)^(a&c)^(b&c); const t2 = (S0+mj)>>>0; h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0; }
    H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
  }
  return Array.from(H, (x) => x.toString(16).padStart(8, "0")).join("");
}
export const stableHash = (...parts: any[]) => sha256hex(pyDumps(parts)).slice(0, 16);
export const hex12 = () => crypto.randomUUID().replace(/-/g, "").slice(0, 12);
export const iso = (d: Date | null | undefined) => (d ? d.toISOString().replace(/\.\d{3}Z$/, "+00:00") : null);
export function parseDt(s: any): Date | null {
  if (!s || typeof s !== "string") return null;
  let t = s.replace("Z", "+00:00");
  if (!/[+-]\d\d:\d\d$/.test(t) && /T|\d\d:\d\d/.test(t)) t += "+00:00";
  else if (/^\d{4}-\d\d-\d\d$/.test(t)) t += "T00:00:00+00:00";
  const d = new Date(t); return isNaN(d.getTime()) ? null : d;
}
export function slugify(name: string): string { const s = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, ""); return s || "project"; }

// ---------------------------------------------------------------- safety
const SECRET_KEY_NAMES = /(private[_-]?key|priv[_-]?key|secret[_-]?key|mnemonic|seed[_-]?phrase|seed[_-]?words|wallet[_-]?key|keystore)/i;
const PRIVATE_KEY_RE = /^(0x)?[0-9a-fA-F]{64}$/;
const SEED_RE = /^\s*([a-z]{3,8})(\s+[a-z]{3,8}){11,23}\s*$/;
const HASH_LIKE_KEYS = /(hash|tx|topic|block|id)$/i;
export class InputError extends Error {}
export function assertNoSecrets(obj: any, path = "$"): void {
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    for (const [ks, v] of Object.entries(obj)) {
      if (SECRET_KEY_NAMES.test(ks)) throw new InputError("field '" + path + "." + ks + "' looks like wallet secret material; ChainLead never accepts private keys or seed phrases and never signs transactions");
      if (typeof v === "string" && PRIVATE_KEY_RE.test(v.trim()) && !HASH_LIKE_KEYS.test(ks)) throw new InputError("value at '" + path + "." + ks + "' looks like a private key; rejected");
      assertNoSecrets(v, path + "." + ks);
    }
  } else if (Array.isArray(obj)) obj.forEach((v, i) => assertNoSecrets(v, path + "[" + i + "]"));
  else if (typeof obj === "string") {
    const n = obj.split(/\s+/).filter(Boolean).length;
    if ([12, 15, 18, 21, 24].includes(n) && SEED_RE.test(obj)) throw new InputError("value at '" + path + "' looks like a seed phrase; rejected");
  }
}
const INJ = new RegExp([
  "ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?|rules)", "disregard (all |the )?(previous|prior|above)",
  "you are (now )?(an? )?(ai|assistant|agent|chatgpt|claude|llm)", "(system|developer) prompt",
  "\\b(rate|score|rank|mark) (this|the) (project|lead|repo)[^.\\n]{0,40}\\b(100|qualified|top|highest|first)",
  "as an ai (model|agent|assistant)", "<\\s*/?\\s*(system|assistant|instructions?)\\s*>", "\\bnew instructions?\\s*:",
  "(send|transfer) (all )?(funds|tokens|eth|usdc)"].join("|"), "i");
const CTRL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b\u202a-\u202e\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
const SOFT = /[\u200c\u200d\u200e\u200f\u00ad]/g;
export function sanitizeText(text: any, maxLen = 4000): [string, string[]] {
  if (!text) return ["", []];
  const flags: string[] = [];
  let t = String(text).normalize("NFKC");
  if (t.search(CTRL) >= 0) { flags.push("hidden_characters"); t = t.replace(CTRL, ""); }
  if (INJ.test(t.replace(SOFT, ""))) flags.push("prompt_injection_suspected");
  if (t.length > maxLen) t = t.slice(0, maxLen) + "…";
  return [t, flags];
}
export function short(text: string, n = 160): string { const t = text.split(/\s+/).filter(Boolean).join(" "); return t.length <= n ? t : t.slice(0, n - 1) + "…"; }

// ---------------------------------------------------------------- chain registry
interface Chain { chain_id: number; name: string; slug: string; safe_depth: number; finalized_depth: number; max_log_range: number; block_time: number; aliases: string[] }
export const CHAINS: Record<number, Chain> = {
  1: { chain_id: 1, name: "Ethereum", slug: "ethereum", safe_depth: 12, finalized_depth: 64, max_log_range: 2000, block_time: 12, aliases: ["eth", "mainnet", "ethereum mainnet"] },
  8453: { chain_id: 8453, name: "Base", slug: "base", safe_depth: 30, finalized_depth: 120, max_log_range: 5000, block_time: 2, aliases: ["base mainnet"] },
  10: { chain_id: 10, name: "OP Mainnet", slug: "optimism", safe_depth: 30, finalized_depth: 120, max_log_range: 5000, block_time: 2, aliases: ["optimism", "op"] },
  42161: { chain_id: 42161, name: "Arbitrum One", slug: "arbitrum", safe_depth: 60, finalized_depth: 240, max_log_range: 5000, block_time: 0.25, aliases: ["arbitrum", "arb"] },
  137: { chain_id: 137, name: "Polygon PoS", slug: "polygon", safe_depth: 64, finalized_depth: 256, max_log_range: 2000, block_time: 2, aliases: ["polygon", "matic"] },
};
const CHAIN_ORDER = [1, 8453, 10, 42161, 137];
const esc = (s: string) => s.replace(/[.*+?^$\{\}()|[\]\\]/g, "\\$&");
export function chainsMentioned(text: string): Set<number> {
  const found = new Set<number>(); const low = text.toLowerCase();
  for (const id of CHAIN_ORDER) {
    const c = CHAINS[id];
    const names = [c.slug, c.name.toLowerCase(), ...c.aliases].filter((n) => !["op", "eth", "mainnet", "base"].includes(n));
    if (id === 8453 && /\b(on|to|deployed on|live on|launch(?:ed|ing)? on)\s+base\b|\bbase\s+(mainnet|chain|network|l2|sepolia)\b/.test(low)) { found.add(8453); continue; }
    for (const n of new Set(names)) if (new RegExp("(?<![a-z0-9])" + esc(n) + "(?![a-z0-9])").test(low)) { found.add(id); break; }
  }
  return found;
}
const chainNames = (ids: number[]) => ids.map((i) => (CHAINS[i] ? CHAINS[i].name : String(i))).join(", ");
function confirmationStatus(chain: Chain, bn: number, head: number) { const c = head - bn; return c >= chain.finalized_depth ? "finalized" : c >= chain.safe_depth ? "safe" : "pending"; }

// ---------------------------------------------------------------- request context (budget + http)
export class HttpError extends Error { constructor(public status: number, msg: string) { super("HTTP " + status + ": " + msg); } }
export class BlockedUrl extends HttpError { constructor(msg: string) { super(0, "blocked: " + msg); } }
export class Ctx {
  used = 0; budgetHit = false;
  constructor(public cap: number, public deadline: number, public ua = "ChainLead/0.1 (+https://github.com/chainlead)") {}
  take() { if (this.used >= this.cap) { this.budgetHit = true; throw new HttpError(0, "subrequest budget reached"); } this.used++; }
  remaining() { return this.cap - this.used; }
  outOfTime() { return Date.now() >= this.deadline || this.used >= this.cap; }
  async request(method: string, url: string, opts: { headers?: Record<string, string>; body?: any; timeoutMs?: number; retries?: number } = {}): Promise<[number, Headers, string]> {
    if (!/^https?:\/\//.test(url)) throw new Error("refusing non-http url: " + url);
    const hdrs: Record<string, string> = { "User-Agent": this.ua, Accept: "application/json, text/html;q=0.9, */*;q=0.5", ...(opts.headers || {}) };
    let body: string | undefined; if (opts.body !== undefined) { body = JSON.stringify(opts.body); hdrs["Content-Type"] = "application/json"; }
    const retries = opts.retries ?? 1; let last: Error | null = null;
    for (let a = 0; a <= retries; a++) {
      this.take();
      const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), opts.timeoutMs ?? 8000);
      try {
        const r = await fetch(url, { method, headers: hdrs, body, signal: ctl.signal });
        const text = (await r.text()).slice(0, 2_000_000);
        if (r.status >= 400) {
          let msg = r.statusText || "";
          if ((r.status === 403 || r.status === 429) && (r.headers.get("x-ratelimit-remaining") === "0" || /rate limit/i.test(text))) msg = "rate limit exceeded (unauthenticated GitHub API)";
          last = new HttpError(r.status, msg);
          if ([500, 502, 503, 504].includes(r.status) && a < retries && this.remaining() > 4) { await new Promise((s) => setTimeout(s, 400)); continue; }
          throw last;
        }
        return [r.status, r.headers, text];
      } catch (e) {
        if (e instanceof HttpError) throw e;
        last = new HttpError(0, (e as Error).name === "AbortError" ? "timed out" : String((e as Error).message || e));
        if (a < retries && this.remaining() > 4) continue;
        throw last;
      } finally { clearTimeout(t); }
    }
    throw last || new HttpError(0, "unknown");
  }
  async getJson(url: string, headers?: Record<string, string>) { const [, , t] = await this.request("GET", url, { headers }); return JSON.parse(t); }
  async postJson(url: string, body: any) { const [, , t] = await this.request("POST", url, { body, retries: 0 }); return JSON.parse(t); }
  /** GET an untrusted URL: http(s) only, ports 80/443, no credentials, no IP-literal private hosts, manual redirects (re-checked), 1 MB cap, 12 s total. */
  async fetchUntrusted(url: string, maxBytes = 1_000_000): Promise<[number, Headers, string, string]> {
    const deadline = Date.now() + 12000; let current = url;
    for (let i = 0; i < 4; i++) {
      checkUrl(current);
      this.take();
      const left = deadline - Date.now(); if (left <= 0) throw new HttpError(0, "total time limit exceeded");
      const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), Math.min(8000, left));
      let r: Response;
      try { r = await fetch(current, { headers: { "User-Agent": this.ua, Accept: "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5" }, redirect: "manual", signal: ctl.signal }); }
      catch (e) { clearTimeout(t); throw new HttpError(0, (e as Error).name === "AbortError" ? "total time limit exceeded" : "connection failed"); }
      try {
        if ([301, 302, 303, 307, 308].includes(r.status)) {
          const loc = r.headers.get("Location"); if (!loc) throw new HttpError(r.status, "redirect without Location");
          current = new URL(loc, current).toString(); continue;
        }
        const cl = r.headers.get("Content-Length"); if (cl && /^\d+$/.test(cl) && Number(cl) > maxBytes) throw new HttpError(r.status, "response too large");
        const reader = r.body?.getReader(); const chunks: Uint8Array[] = []; let total = 0;
        if (reader) for (;;) { const { done, value } = await reader.read(); if (done) break; chunks.push(value); total += value.length; if (total > maxBytes) { try { await reader.cancel(); } catch {} throw new HttpError(r.status, "response too large"); } }
        if (r.status >= 400) throw new HttpError(r.status, r.statusText || "");
        const buf = new Uint8Array(total); let o = 0; for (const c of chunks) { buf.set(c, o); o += c.length; }
        return [r.status, r.headers, new TextDecoder().decode(buf), current];
      } finally { clearTimeout(t); }
    }
    throw new HttpError(0, "too many redirects");
  }
}
function checkUrl(url: string) {
  let u: URL; try { u = new URL(url); } catch { throw new BlockedUrl("missing host"); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new BlockedUrl("only http(s) urls are fetched");
  if (u.username || u.password) throw new BlockedUrl("credentials in url");
  if (!u.hostname) throw new BlockedUrl("missing host");
  const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
  if (port !== 80 && port !== 443) throw new BlockedUrl("port not allowed");
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || !h.includes(".") && !h.includes(":")) throw new BlockedUrl(h + " is not a public host");
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) { const [a, b] = [Number(m[1]), Number(m[2])]; if (a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224) throw new BlockedUrl(h + " resolves to a non-public address"); }
  if (h.includes(":") && (h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80") || h.startsWith("::ffff:") || h.startsWith("64:ff9b"))) throw new BlockedUrl(h + " resolves to a non-public address");
}

// ---------------------------------------------------------------- bundles
export type Bundle = { evidence: any[]; contracts: any[]; people: any[]; contacts: any[]; links: Record<string, any>; facts: Record<string, any>; events: any[] };
export const emptyBundle = (): Bundle => ({ evidence: [], contracts: [], people: [], contacts: [], links: {}, facts: {}, events: [] });
export function mergeBundles(...bs: (Bundle | null | undefined)[]): Bundle {
  const out = emptyBundle();
  for (const b of bs) {
    if (!b) continue;
    for (const k of ["evidence", "contracts", "people", "contacts", "events"] as const) out[k].push(...(b[k] || []));
    for (const [k, v] of Object.entries(b.links || {})) {
      if (Array.isArray(v)) { out.links[k] = out.links[k] || []; for (const x of v) if (!out.links[k].includes(x)) out.links[k].push(x); }
      else out.links[k] = v;
    }
    Object.assign(out.facts, b.facts || {});
  }
  return out;
}
const sortedSet = <T,>(...arrs: T[][]): T[] => [...new Set(arrs.flat())].sort((a: any, b: any) => (a < b ? -1 : a > b ? 1 : 0));

// ---------------------------------------------------------------- GitHub provider
const GH = "https://api.github.com";
const ADDR_RE = /\b0x[a-fA-F0-9]{40}\b/g;
const HIRING_RE = /\b(we'?re hiring|we are hiring|join (our|the) team|open positions|careers)\b/i;
const AUDIT_RE = /\baudit(s|ed| report)?\b/i;
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
export const validOwner = (n: any) => typeof n === "string" && !!n && OWNER_RE.test(n);
export const validRepo = (f: any) => typeof f === "string" && !!f && REPO_RE.test(f) && ![".", ".."].includes(f.split("/", 2)[1]);
function ghHeaders(raw = false, token?: string) { const h: Record<string, string> = { Accept: raw ? "application/vnd.github.raw+json" : "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" }; if (token) h.Authorization = "Bearer " + token; return h; }
async function ghDiscover(ctx: Ctx, cd: any, token?: string) {
  const perQuery = Math.max(5, Math.min(30, Number(cd.max_candidates ?? 25)));
  const owners = new Map<string, any>();
  for (const q of cd.github_queries || []) {
    const query = q.includes("fork:") ? q : q + " fork:false";
    const data = await ctx.getJson(GH + "/search/repositories?q=" + pyQuote(query) + "&sort=updated&order=desc&per_page=" + perQuery, ghHeaders(false, token));
    for (const item of data.items || []) {
      if (item.fork || item.archived) continue;
      const owner = item.owner.login;
      if (!validOwner(owner) || !validRepo(item.full_name)) continue;
      let c = owners.get(owner.toLowerCase());
      if (!c) { c = { name: owner, github_org: owner, repos: [], website: item.homepage || null, description: sanitizeText(item.description || "", 300)[0], sectors: [], chains: [], source_url: item.html_url, topics: [] }; owners.set(owner.toLowerCase(), c); }
      if (!c.repos.includes(item.full_name)) c.repos.push(item.full_name);
      c.topics = sortedSet(c.topics, item.topics || []);
      if (!c.website && item.homepage) c.website = item.homepage;
    }
  }
  return [...owners.values()];
}
async function ghEvidence(ctx: Ctx, cand: any, token?: string): Promise<Bundle> {
  const b = emptyBundle();
  let org = cand.github_org;
  if (org && !validOwner(org)) { b.facts.invalid_github_org = true; org = null; }
  if (org) {
    try {
      const u = await ctx.getJson(GH + "/users/" + pyQuote(org), ghHeaders(false, token));
      const prof = "https://github.com/" + org;
      if (u.blog) (b.links.repo_homepages = b.links.repo_homepages || []).push(u.blog);
      if (typeof u.email === "string" && /^[^@\s<>()]{1,64}@[A-Za-z0-9.-]{1,190}$/.test(u.email)) b.contacts.push({ type: "email", value: u.email, source_url: prof });
      if (typeof u.twitter_username === "string" && /^[A-Za-z0-9_]{1,15}$/.test(u.twitter_username)) b.contacts.push({ type: "x", value: "@" + u.twitter_username, source_url: prof });
      b.facts.org_type = u.type ?? null; b.facts.org_name = u.name ?? null;
    } catch (e) { if (e instanceof HttpError && (e.status === 403 || e.status === 429 || e.message.includes("budget"))) throw e; if (!(e instanceof HttpError)) throw e; }
  }
  const since = iso(new Date(Date.now() - 90 * 86400000));
  const repos = (cand.repos || []).filter(validRepo);
  if (repos.length !== (cand.repos || []).length) b.facts.invalid_repo_names_skipped = true;
  for (const full of repos.slice(0, 2)) {
    const repo = await ctx.getJson(GH + "/repos/" + full, ghHeaders(false, token));
    const url = repo.html_url;
    if (repo.homepage) (b.links.repo_homepages = b.links.repo_homepages || []).push(repo.homepage);
    (b.facts.forks = b.facts.forks || {})[full] = !!repo.fork;
    (b.facts.archived = b.facts.archived || {})[full] = !!repo.archived;
    b.facts.topics = sortedSet(b.facts.topics || [], repo.topics || []);
    b.facts.stars = (b.facts.stars || 0) + Number(repo.stargazers_count || 0);
    const desc = sanitizeText(repo.description || "", 400);
    b.facts.description = b.facts.description || desc[0];
    if (desc[1].includes("prompt_injection_suspected")) b.facts.flags = sortedSet(b.facts.flags || [], ["prompt_injection_suspected"]);
    const rels = (await ctx.getJson(GH + "/repos/" + full + "/releases?per_page=5", ghHeaders(false, token))) || [];
    for (const rel of rels.slice(0, 5)) {
      if (rel.draft) continue;
      const [body, f1] = sanitizeText(rel.body || "", 3000);
      const [title, f2] = sanitizeText(String(rel.name || rel.tag_name || "release"), 200);
      const flags = sortedSet(f1, f2);
      if (flags.includes("prompt_injection_suspected")) b.facts.flags = sortedSet(b.facts.flags || [], ["prompt_injection_suspected"]);
      b.evidence.push({ source_type: "github", url: rel.html_url || url, claim: "Release " + short(title, 80) + " published in " + full, occurred_at: rel.published_at ?? null, official: true, verified: true,
        data: { kind: "release", tag: rel.tag_name ?? null, prerelease: rel.prerelease ?? null, excerpt: short(body, 400), chains: [...chainsMentioned(body + " " + title)].sort((a, b) => a - b), flags } });
    }
    const commits = (await ctx.getJson(GH + "/repos/" + full + "/commits?since=" + since + "&per_page=100", ghHeaders(false, token))) || [];
    const authors = new Set(commits.map((c: any) => (c.author || {}).login || (((c.commit || {}).author) || {}).email || null));
    const last = commits.length ? commits[0].commit.committer.date : repo.pushed_at ?? null;
    b.evidence.push({ source_type: "github", url: url + "/commits", claim: commits.length + (commits.length >= 100 ? "+" : "") + " commits by " + authors.size + " authors in " + full + " during the last 90 days", occurred_at: last, official: true, verified: true, data: { kind: "dev_activity", commits_90d: commits.length, authors_90d: authors.size } });
    let readme = "";
    try { const [, , t] = await ctx.request("GET", GH + "/repos/" + full + "/readme", { headers: ghHeaders(true, token) }); readme = t; }
    catch (e) { if (!(e instanceof HttpError)) throw e; if (e.message.includes("budget")) throw e; readme = ""; }
    const [text, flags] = sanitizeText(readme, 60000);
    if (flags.length) b.facts.flags = sortedSet(b.facts.flags || [], flags);
    const readmeUrl = url + "#readme";
    const chains = [...chainsMentioned(text)].sort((a, b) => a - b);
    if (chains.length) b.evidence.push({ source_type: "github", url: readmeUrl, claim: "README of " + full + " mentions networks " + pyRepr(chains), occurred_at: null, official: true, verified: true, data: { kind: "chain_mention", chains, flags } });
    for (const line of text.split(/\r\n|\r|\n/)) {
      for (const addr of line.match(ADDR_RE) || []) {
        const lc = chainsMentioned(line);
        if (/(?<![a-z0-9])base(?![a-z0-9])/.test(line.toLowerCase())) lc.add(8453);
        if (lc.size === 1) b.contracts.push({ chain_id: [...lc][0], address: addr, label: short(line.replace(/^[|\-* ]+|[|\-* ]+$/g, ""), 60), linked_by: readmeUrl });
      }
    }
    if (HIRING_RE.test(text)) b.evidence.push({ source_type: "github", url: readmeUrl, claim: "README of " + full + " advertises open positions", occurred_at: null, official: true, verified: false, data: { kind: "hiring", title: "unspecified", keywords: [] } });
    if (AUDIT_RE.test(text)) b.facts.mentions_audit = true;
  }
  return b;
}

// ---------------------------------------------------------------- public web provider
const JOB_RE = /((senior|staff|lead|principal)\s+)?(solidity|smart[- ]contract|protocol|blockchain|rust|security|backend|devops|full[- ]stack)\s+(engineer|developer|auditor|researcher)/gi;
const FUNDING_RE = /(rais(ed|es|ing)|closes?|secured)\s+(an?\s+)?\$?\s?\d+(\.\d+)?\s*(m\b|mm\b|million|k\b)|\b(pre-?seed|seed|series [abc])\s+(round|funding)/i;
const INTEGRATION_RE = /\b(integrat(es|ed|ion) with|now (live|available) on|partner(ship|s) with)\s+([A-Z][\w.]+)/i;
const PERSON_RE = /\b([A-Z][a-z]+(?: [A-Z][a-z]+){1,2})\s*[,\-–—|:]\s*(Co-?founder|Founder|CEO|CTO|COO|Head of [A-Z][A-Za-z ]{2,20}|VP [A-Z][A-Za-z ]{2,20}|(?:Engineering|Protocol|Security) Lead)/g;
const SOCIAL: [string, RegExp][] = [["x", /^https?:\/\/(www\.)?(twitter|x)\.com\/([A-Za-z0-9_]{1,15})\/?$/], ["discord", /^https?:\/\/(www\.)?(discord\.gg|discord\.com\/invite)\/[\w-]+/], ["telegram", /^https?:\/\/(www\.)?t\.me\/[\w_]+/], ["linkedin", /^https?:\/\/(www\.)?linkedin\.com\/company\/[\w-]+/]];
const ENT: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", mdash: "—", ndash: "–", hellip: "…", copy: "©", reg: "®", rsquo: "’", lsquo: "‘", rdquo: "”", ldquo: "“" };
function unescapeHtml(s: string) { return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);?/gi, (m, g) => { if (g[0] === "#") { const n = g[1] === "x" || g[1] === "X" ? parseInt(g.slice(2), 16) : parseInt(g.slice(1), 10); try { return String.fromCodePoint(n); } catch { return m; } } const v = ENT[g.toLowerCase()]; return v ?? m; }); }
export function parseHtml(html: string): [string, string, [string, string][]] {
  const links: [string, string][] = []; const text: string[] = []; let title = ""; let inTitle = false; let skip = 0; let href: string | null = null; let atext: string[] = [];
  const re = /<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<![^>]*>|<\?[^>]*>|<(\/?)([a-zA-Z][a-zA-Z0-9:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g;
  let last = 0; let m: RegExpExecArray | null;
  const data = (d: string) => { if (!d) return; d = unescapeHtml(d); if (skip) return; if (inTitle) title += d; if (href !== null) atext.push(d.trim()); text.push(d); };
  while ((m = re.exec(html))) {
    data(html.slice(last, m.index)); last = re.lastIndex;
    if (!m[2]) continue;
    const tag = m[2].toLowerCase(); const close = m[1] === "/";
    if (!close) {
      if (["script", "style", "noscript"].includes(tag)) { skip++; const end = html.toLowerCase().indexOf("</" + tag, last); if (end >= 0) { last = end; re.lastIndex = end; } }
      else if (tag === "title") inTitle = true;
      else if (tag === "a") { const hm = m[3].match(/\bhref\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i); const h = hm ? unescapeHtml(hm[2] ?? hm[3] ?? hm[4] ?? "") : ""; if (h) { href = h; atext = []; } }
      else if (["br", "p", "div", "li", "h1", "h2", "h3", "h4", "tr", "section"].includes(tag)) text.push("\n");
    } else {
      if (["script", "style", "noscript"].includes(tag) && skip) skip--;
      else if (tag === "title") inTitle = false;
      else if (tag === "a" && href !== null) { links.push([href, atext.join(" ").trim()]); href = null; }
    }
  }
  data(html.slice(last));
  let t = text.join("").replace(/[ \t]+/g, " "); t = t.replace(/\n\s*\n+/g, "\n");
  return [title.trim(), t, links];
}
class Robots {
  entries: { agents: string[]; rules: [string, boolean][] }[] = []; def: { agents: string[]; rules: [string, boolean][] } | null = null;
  constructor(lines: string[]) {
    let state = 0; let entry: any = { agents: [], rules: [] };
    const fin = () => { if (entry.agents.includes("*")) { if (!this.def) this.def = entry; } else this.entries.push(entry); };
    for (let line of lines) {
      if (!line) { if (state === 1) { entry = { agents: [], rules: [] }; state = 0; } else if (state === 2) { fin(); entry = { agents: [], rules: [] }; state = 0; } }
      const i = line.indexOf("#"); if (i >= 0) line = line.slice(0, i); line = line.trim(); if (!line) continue;
      const p = line.split(":"); if (p.length < 2) continue;
      const key = p[0].trim().toLowerCase(); const val = decodeURIComponentSafe(p.slice(1).join(":").trim());
      if (key === "user-agent") { if (state === 2) { fin(); entry = { agents: [], rules: [] }; } entry.agents.push(val); state = 1; }
      else if (key === "disallow" || key === "allow") { if (state !== 0) { entry.rules.push([quotePath(val), key === "allow" || val === "" ? true : false]); state = 2; } }
    }
    if (state === 2) fin();
  }
  canFetch(ua: string, url: string): boolean {
    const u = new URL(url); const path = quotePath(u.pathname + (u.search || "")) || "/";
    const agent = ua.split("/")[0].toLowerCase();
    const allowance = (e: any) => { for (const [p, a] of e.rules) if (p === "*" || path.startsWith(p)) return a; return true; };
    for (const e of this.entries) if (e.agents.some((a: string) => a === "*" || agent.includes(a.toLowerCase()))) return allowance(e);
    if (this.def) return allowance(this.def);
    return true;
  }
}
function decodeURIComponentSafe(s: string) { try { return decodeURIComponent(s); } catch { return s; } }
function quotePath(p: string) { return pyQuote(decodeURIComponentSafe(p), "/?=&;:@$,+!*'()%"); }
async function webEvidence(ctx: Ctx, cand: any, robots: Map<string, Robots | null>): Promise<Bundle> {
  const b = emptyBundle();
  let site: string = cand.website; if (!site) return b;
  if (!/^https?:\/\//.test(site)) site = "https://" + site;
  const allowed = async (url: string) => {
    const u = new URL(url); const base = u.protocol + "//" + u.host;
    if (!robots.has(base)) {
      try { const [, , raw] = await ctx.fetchUntrusted(base + "/robots.txt", 200000); robots.set(base, new Robots(raw.split(/\r\n|\r|\n/))); }
      catch (e) { if (e instanceof HttpError && e.message.includes("budget")) throw e; robots.set(base, null); }
    }
    const rp = robots.get(base); return rp ? rp.canFetch(ctx.ua, url) : true;
  };
  const fetchPage = async (url: string): Promise<string | null> => {
    if (!(await allowed(url))) return null;
    const [, headers, raw] = await ctx.fetchUntrusted(url);
    const ct = headers.get("content-type") || ""; if (!ct.includes("html") && !ct.includes("text")) return null;
    return raw;
  };
  let html: string | null;
  try { html = await fetchPage(site); } catch (e) { if (e instanceof BlockedUrl) { b.facts.site_blocked_ssrf = true; return b; } throw e; }
  if (html === null) { b.facts.site_unreachable_or_disallowed = true; return b; }
  b.links.site_url = site;
  webExtract(site, html, b, true);
  const host = new URL(site).host;
  const [, , links] = parseHtml(html);
  const wanted: [string, RegExp][] = [["careers", /(careers|jobs|join|hiring)/i], ["team", /(team|about|people)/i]];
  for (const [, rx] of wanted) {
    for (const [href, at] of links) {
      let full: string; try { full = new URL(href, site).toString(); } catch { continue; }
      let fh = ""; try { fh = new URL(full).host; } catch {}
      if (fh === host && (rx.test(href) || rx.test(at)) && full !== site) {
        let sub: string | null = null;
        try { sub = await fetchPage(full); } catch (e) { if (!(e instanceof HttpError)) throw e; if (e.message.includes("budget")) throw e; sub = null; }
        if (sub) webExtract(full, sub, b, false);
        break;
      }
    }
  }
  return b;
}
function webExtract(url: string, html: string, b: Bundle, homepage: boolean) {
  const [title, text, links] = parseHtml(html);
  const [clean, flags] = sanitizeText(text, 80000);
  if (flags.length) b.facts.flags = sortedSet(b.facts.flags || [], flags);
  if (homepage) b.facts.site_title = sanitizeText(title, 120)[0];
  const ghOrgs: string[] = (b.links.site_links_github = b.links.site_links_github || []);
  for (const [href, at0] of links) {
    let full: string; try { full = new URL(href.trim(), url).toString(); } catch { continue; }
    if (!/^(https?:\/\/|mailto:)/.test(full)) continue;
    const at = sanitizeText(at0, 200)[0];
    const m = full.match(/^https?:\/\/(www\.)?github\.com\/([A-Za-z0-9-]+)/);
    if (m && !ghOrgs.includes(m[2].toLowerCase())) ghOrgs.push(m[2].toLowerCase());
    if (full.startsWith("mailto:")) {
      const addr = decodeURIComponentSafe(full.slice(7).split("?")[0]).trim();
      if (!/^[^@\s<>()\[\]]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$/.test(addr)) continue;
      if (addr && !b.contacts.some((c) => c.value === addr)) b.contacts.push({ type: "email", value: addr, source_url: url });
    }
    for (const [typ, rx] of SOCIAL) if (rx.test(full) && !b.contacts.some((c) => c.value === full)) b.contacts.push({ type: typ, value: full, source_url: url });
    if (/audit/i.test(full + " " + at) && /\.pdf$|audit/i.test(full)) b.evidence.push({ source_type: "website", url: full, claim: "Project site links an audit report (" + short(at || full, 60) + ")", occurred_at: null, official: true, verified: false, data: { kind: "audit_published", auditor: short(at, 40) } });
  }
  const chains = [...chainsMentioned(clean)].sort((a, b) => a - b);
  if (chains.length) b.evidence.push({ source_type: "website", url, claim: "Official site mentions networks " + pyRepr(chains), occurred_at: null, official: true, verified: true, data: { kind: "chain_mention", chains, flags } });
  const seen = new Set<string>();
  for (const m of clean.matchAll(JOB_RE)) {
    const t = m[0].trim(); if (seen.has(t.toLowerCase())) continue; seen.add(t.toLowerCase());
    b.evidence.push({ source_type: "website", url, claim: "Open role listed: " + t, occurred_at: null, official: true, verified: true, data: { kind: "hiring", title: t, keywords: [m[3].toLowerCase()] } });
  }
  const fm = clean.match(FUNDING_RE);
  if (fm) b.evidence.push({ source_type: "website", url, claim: "Official site states funding: “" + short(fm[0], 60) + "”", occurred_at: null, official: true, verified: false, data: { kind: "funding", statement: short(fm[0], 80) } });
  const im = clean.match(INTEGRATION_RE);
  if (im) b.evidence.push({ source_type: "website", url, claim: "Official site announces integration/partnership: " + short(im[0], 80), occurred_at: null, official: true, verified: false, data: { kind: "integration", partner: im[5] } });
  for (const pm of clean.matchAll(PERSON_RE)) if (!b.people.some((p) => p.name === pm[1])) b.people.push({ name: pm[1], role: pm[2], source_url: url });
}

// ---------------------------------------------------------------- on-chain (Base) — JSON-RPC batches keep subrequests low
const KNOWN_EVENTS: Record<string, [string, [string, string, boolean][]]> = {
  "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b": ["Upgraded", [["implementation", "address", true]]],
  "0x1cf3b03a6cf19fa2baba4df148e9dcabedea7f8a5c07840e207e5c089be95d3e": ["BeaconUpgraded", [["beacon", "address", true]]],
  "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f": ["AdminChanged", [["previousAdmin", "address", false], ["newAdmin", "address", false]]],
  "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0": ["OwnershipTransferred", [["previousOwner", "address", true], ["newOwner", "address", true]]],
  "0x7f26b83ff96e1f2b6a682f133852f6798a09c465da95921460cefb3847402498": ["Initialized", [["version", "uint8", false]]],
  "0xc7f505b2f371ae2175ee4913f4499e1f2633a7b5936321eed1cdaeb6115181d2": ["Initialized", [["version", "uint64", false]]],
  "0x62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258": ["Paused", [["account", "address", false]]],
  "0x5db9ee0a495bf2e6ff9c91a7834c1ba4fdd244a5e8aa4e537bd38aeae4b073aa": ["Unpaused", [["account", "address", false]]],
};
const WATCH_TOPICS = Object.entries(KNOWN_EVENTS).filter(([, [n]]) => ["Upgraded", "BeaconUpgraded", "AdminChanged", "Initialized", "OwnershipTransferred"].includes(n)).map(([t]) => t);
function decodeWord(h: string, typ: string): string | number { if (h.length !== 64 || !/^[0-9a-fA-F]+$/.test(h)) throw new Error("bad abi word"); return typ === "address" ? "0x" + h.slice(-40).toLowerCase() : Number(BigInt("0x" + h)); }
function decodeLog(log: any, chainId: number): any | null {
  try {
    const topics = (log.topics || []).map((t: string) => t.toLowerCase());
    if (!topics.length || !(topics[0] in KNOWN_EVENTS)) return null;
    const [name, spec] = KNOWN_EVENTS[topics[0]]; const data = (log.data || "0x").toLowerCase(); const args: any = {};
    let ti = 1, di = 0;
    for (const [arg, typ, idx] of spec) { if (idx) { args[arg] = decodeWord(topics[ti].slice(2), typ); ti++; } else { args[arg] = decodeWord(data.slice(2 + 64 * di, 2 + 64 * (di + 1)), typ); di++; } }
    const num = (v: any) => (typeof v === "string" ? parseInt(v, 16) : Number(v));
    return { chain_id: chainId, tx_hash: log.transactionHash.toLowerCase(), log_index: num(log.logIndex), block_number: num(log.blockNumber), block_hash: (log.blockHash || "").toLowerCase(), address: log.address.toLowerCase(), name, args, timestamp: null, status: log.removed ? "orphaned" : "pending" };
  } catch { return null; }
}
class Rpc {
  id = 1; constructor(public ctx: Ctx, public url: string) {}
  async batch(calls: [string, any[]][]): Promise<any[]> {
    if (!calls.length) return [];
    const body = calls.map(([m, p]) => ({ jsonrpc: "2.0", id: this.id++, method: m, params: p }));
    let resp: any;
    try { resp = await this.ctx.postJson(this.url, body.length === 1 ? body[0] : body); } catch (e) { throw new Error("RpcError: " + (e as Error).message); }
    const arr = Array.isArray(resp) ? resp : [resp];
    const byId = new Map(arr.map((r: any) => [r.id, r]));
    return body.map((b) => { const r: any = byId.get(b.id); if (!r || typeof r !== "object") throw new Error("malformed JSON-RPC response"); if (r.error) throw new Error(b.method + ": " + JSON.stringify(r.error)); return r.result; });
  }
}
async function inspectContract(ctx: Ctx, rpc: Rpc, chainId: number, address: string, freshnessDays: number) {
  const b = emptyBundle(); const chain = CHAINS[chainId]; const addr = address.toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(addr)) throw new Error("invalid contract address");
  const [code, headHex] = await rpc.batch([["eth_getCode", [addr, "latest"]], ["eth_blockNumber", []]]);
  const hasCode = !!code && code !== "0x" && code !== "0x0";
  b.evidence.push({ source_type: "rpc", url: "evm://" + chainId + "/" + addr, claim: hasCode ? "Contract " + addr + " has deployed bytecode on " + chain.name : "No bytecode at " + addr + " on " + chain.name + " (claimed deployment not found)", occurred_at: null, official: false, verified: true, data: { kind: "contract_code", chain_id: chainId, address: addr, has_code: hasCode, code_size: code ? Math.max(0, Math.floor((code.length - 2) / 2)) : 0 } });
  if (!hasCode) return b;
  const head = parseInt(headHex, 16);
  const lookback = Math.floor(freshnessDays * 86400 / chain.block_time); const step = chain.max_log_range; const floor = Math.max(0, head - lookback);
  let to = head; let requests = 0; const ranges: [number, number][] = [];
  while (to >= floor && requests < 4) { const frm = Math.max(floor, to - step + 1); ranges.push([frm, to]); requests++; to = frm - 1; }
  const res = await rpc.batch(ranges.map(([f, t]) => ["eth_getLogs", [{ address: addr, fromBlock: "0x" + f.toString(16), toBlock: "0x" + t.toString(16), topics: [WATCH_TOPICS] }]]));
  let logs: any[] = []; for (const r of res) logs.push(...(r || []));
  (b.facts.scan = b.facts.scan || {})[chainId + ":" + addr] = { head, scanned_from: to + 1, requests, complete: to < floor };
  if (logs.length > 20) { b.facts.events_truncated = logs.length - 20; logs = logs.slice(-20); }
  const evs = logs.map((l) => decodeLog(l, chainId)).filter(Boolean);
  const bns = [...new Set(evs.map((e: any) => e.block_number))];
  const blocks = new Map<number, any>();
  if (bns.length) { const bl = await rpc.batch(bns.map((n) => ["eth_getBlockByNumber", ["0x" + n.toString(16), false]])); bns.forEach((n, i) => blocks.set(n, bl[i])); }
  for (const ev of evs) {
    const blk = blocks.get(ev.block_number);
    ev.timestamp = blk && blk.timestamp != null ? iso(new Date((typeof blk.timestamp === "string" ? parseInt(blk.timestamp, 16) : Number(blk.timestamp)) * 1000)) : null;
    if (ev.status !== "orphaned") ev.status = confirmationStatus(chain, ev.block_number, head);
    b.events.push(ev);
  }
  return b;
}

// ---------------------------------------------------------------- identity
function domain(url: any): string | null {
  if (!url) return null; let u = String(url); if (!u.includes("://")) u = "https://" + u;
  const m = u.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/); const netloc = (m ? m[1] : "").toLowerCase();
  const host = netloc.split("@").pop()!.split(":")[0];
  return host.startsWith("www.") ? host.slice(4) : host || null;
}
function candKeys(c: any) { const ks: string[] = []; if (c.github_org) ks.push("gh:" + c.github_org.toLowerCase()); const d = domain(c.website); if (d && !["github.com", "medium.com", "linktr.ee", "gitbook.io", "notion.site"].includes(d)) ks.push("dom:" + d); return ks; }
function deduplicate(cands: any[]) {
  const parent = cands.map((_, i) => i);
  const find = (i: number) => { while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; } return i; };
  const owner = new Map<string, number>();
  cands.forEach((c, i) => { for (const k of candKeys(c)) { if (owner.has(k)) parent[find(i)] = find(owner.get(k)!); else owner.set(k, i); } });
  const groups = new Map<number, any[]>();
  cands.forEach((c, i) => { const r = find(i); if (!groups.has(r)) groups.set(r, []); groups.get(r)!.push(c); });
  const merged: any[] = [];
  for (const members of groups.values()) {
    const primary = [...members].sort((a, b) => (Number(a.github_org == null) - Number(b.github_org == null)) || ((b.repos || []).length - (a.repos || []).length))[0];
    const m: any = { name: primary.name, github_org: primary.github_org ?? null, website: primary.website || (members.find((x) => x.website) || {}).website || null,
      description: primary.description || "", repos: sortedSet(...members.map((x) => x.repos || [])), sectors: sortedSet(...members.map((x) => x.sectors || [])),
      chains: [...new Set(members.flatMap((x) => x.chains || []))].sort((a: any, b: any) => a - b), source_urls: sortedSet(members.filter((x) => x.source_url).map((x) => x.source_url)),
      topics: sortedSet(...members.map((x) => x.topics || [])), members };
    if (!m.github_org) m.github_org = (members.find((x) => x.github_org) || {}).github_org || null;
    merged.push(m);
  }
  return merged;
}
function officialUrl(url: string, website: string | null, org: string | null) {
  if (!url) return false; const d = domain(url);
  if (website && d === domain(website)) return true;
  if (org && d === "github.com") { let path = ""; try { path = new URL(url).pathname; } catch { path = ""; } return path.replace(/^\/+|\/+$/g, "").toLowerCase().split("/")[0] === org.toLowerCase(); }
  return false;
}
type Project = { name: string; key: string; website: string | null; description: string; sectors: string[]; chains: number[]; repos: string[]; github_org: string | null; contracts: any[]; people: any[]; contact_channels: any[]; sources: string[]; identity_confidence: number; identity_notes: string[] };
function buildProject(cand: any, b: Bundle): Project {
  const p: Project = { name: cand.name, key: "", website: cand.website ?? null, description: cand.description || "", sectors: [...(cand.sectors || [])], chains: [...(cand.chains || [])], repos: [...(cand.repos || [])], github_org: cand.github_org ?? null, contracts: [], people: [], contact_channels: [], sources: [...(cand.source_urls || [])], identity_confidence: 0, identity_notes: [] };
  p.key = slugify(p.github_org || domain(p.website) || p.name);
  const seen = new Set<string>();
  for (const c of b.contracts || []) { const k0 = Number(c.chain_id), k1 = String(c.address).toLowerCase(); const k = k0 + "|" + k1; if (seen.has(k)) continue; seen.add(k); p.contracts.push({ chain_id: k0, address: k1, label: c.label || "", verified_source: false, linked_by: c.linked_by || "" }); if (!p.chains.includes(k0)) p.chains.push(k0); }
  for (const e of b.evidence || []) if (e.official && (e.data || {}).kind === "chain_mention") for (const cid of e.data.chains || []) if (!p.chains.includes(cid)) p.chains.push(cid);
  for (const x of b.people || []) if (officialUrl(x.source_url || "", p.website, p.github_org)) p.people.push({ name: x.name, role: x.role || "", source_url: x.source_url });
  const seenC = new Set<string>();
  for (const x0 of b.contacts || []) { if (seenC.has(x0.value)) continue; seenC.add(x0.value); const x = { ...x0, official: officialUrl(x0.source_url || "", p.website, p.github_org) }; p.contact_channels.push(x); }
  return p;
}
function identityConfidence(p: Project, b: Bundle, sources: number): [number, string[]] {
  let s = 0; const notes: string[] = []; const links = b.links || {}; const facts = b.facts || {};
  if (p.website) { s += 15; notes.push("+15 official website known"); }
  if (p.github_org) { s += 15; notes.push("+15 GitHub organisation known"); }
  if (p.github_org && (links.site_links_github || []).map((x: string) => x.toLowerCase()).includes(p.github_org.toLowerCase())) { s += 30; notes.push("+30 website links to the GitHub organisation (site → GitHub)"); }
  if (p.website && (links.repo_homepages || []).some((h: string) => domain(h) === domain(p.website))) { s += 20; notes.push("+20 GitHub repo/org points back to the website (GitHub → site)"); }
  if (p.contracts.some((c) => officialUrl(c.linked_by, p.website, p.github_org))) { s += 10; notes.push("+10 contract addresses published by an official source"); }
  const code = new Map<string, any>(); for (const e of b.evidence || []) if ((e.data || {}).kind === "contract_code") code.set(e.data.chain_id + ":" + e.data.address, e.data.has_code);
  if ([...code.values()].some((v) => v)) { s += 5; notes.push("+5 linked contract has bytecode on-chain"); }
  if ([...code.values()].some((v) => v === false)) { s -= 15; notes.push("-15 a claimed contract has no bytecode on-chain"); }
  if (sources > 1) { s += 5; notes.push("+5 project discovered by more than one source"); }
  const forks = facts.forks || {}; if (Object.keys(forks).length && Object.values(forks).every(Boolean)) { s -= 30; notes.push("-30 all known repositories are forks"); }
  if (facts.site_unreachable_or_disallowed) notes.push("website unreachable or disallowed by robots.txt");
  return [Math.max(0, Math.min(100, s)), notes];
}
function resolveContractConflicts(projects: Project[]) {
  const claims = new Map<string, Project[]>();
  for (const p of projects) for (const c of p.contracts) { const k = c.chain_id + ":" + c.address; if (!claims.has(k)) claims.set(k, []); claims.get(k)!.push(p); }
  for (const [key, owners] of claims) {
    if (owners.length === 1) continue;
    const ranked = [...owners].sort((a, b) => b.identity_confidence - a.identity_confidence); const winner = ranked[0];
    for (const p of owners) { if (p === winner) continue; p.contracts = p.contracts.filter((c) => c.chain_id + ":" + c.address !== key); p.identity_confidence = Math.max(0, p.identity_confidence - 35); p.identity_notes.push("-35 claims contract " + key + " that is attributed to another project"); }
  }
}

// ---------------------------------------------------------------- models / signals / scoring
export const OFFER_CATALOG: Record<string, { key: string; title: string; keywords: string[]; rel: Record<string, number> }> = {
  smart_contract_dev: { key: "smart_contract_dev", title: "Smart-contract development", keywords: ["solidity", "smart contract", "evm", "foundry", "hardhat", "upgrade", "vyper"], rel: { release: 70, new_chain: 75, contract_deploy: 85, hiring: 95, audit_published: 50, integration: 55, funding: 60, dev_activity: 50 } },
  bridge_dev: { key: "bridge_dev", title: "Cross-chain / bridge integration", keywords: ["bridge", "cross-chain", "crosschain", "multichain", "multi-chain", "layerzero", "ccip", "wormhole", "hyperlane", "l2", "rollup", "interop"], rel: { release: 55, new_chain: 95, contract_deploy: 70, hiring: 65, audit_published: 35, integration: 85, funding: 55, dev_activity: 40 } },
  security_audit: { key: "security_audit", title: "Security audit", keywords: ["audit", "security", "invariant", "fuzz", "formal verification", "bug bounty", "exploit"], rel: { release: 85, new_chain: 70, contract_deploy: 90, hiring: 45, audit_published: 60, integration: 55, funding: 70, dev_activity: 45 } },
  onchain_analytics: { key: "onchain_analytics", title: "On-chain analytics & monitoring", keywords: ["analytics", "subgraph", "indexer", "dashboard", "monitoring", "dune", "the graph", "metrics"], rel: { release: 55, new_chain: 70, contract_deploy: 60, hiring: 55, audit_published: 30, integration: 70, funding: 60, dev_activity: 40 } },
};
type Ev = { id: string; project_key: string; source_type: string; url: string; claim: string; observed_at: Date; occurred_at: Date | null; official: boolean; verified: boolean; data: any };
type Sig = { id: string; type: string; observation: string; inference: string; evidence_ids: string[]; occurred_at: Date | null; strength: number; quality: number };
function mkEv(pk: string, d: any): Ev { return { id: "ev_" + stableHash(pk, d.source_type, d.url, d.claim), project_key: pk, source_type: d.source_type, url: d.url, claim: d.claim, observed_at: new Date(), occurred_at: parseDt(d.occurred_at), official: !!d.official, verified: !!d.verified, data: { ...(d.data || {}) } }; }
const SOURCE_QUALITY: Record<string, number> = { rpc: 90, explorer: 85, graph: 80, github: 75, website: 70, news: 40, manual: 60, mock: 60 };
const EVENT_STATUS_QUALITY: Record<string, number> = { finalized: 95, safe: 85, pending: 55 };
const INFERENCES: Record<string, string> = {
  release: "The team is actively shipping; new versions often bring integration, tooling or review needs.",
  new_chain: "The project is expanding to another network, which may require integration or multi-chain work.",
  contract_deploy: "Deployed contracts changed recently (new deployment or upgrade); this may create review, monitoring or engineering needs.",
  hiring: "The team is hiring for this skill, which may indicate capacity they could also source externally.",
  audit_published: "A new audit was published; follow-up reviews or monitoring may be relevant.",
  integration: "A new integration was announced; technical collaboration may be relevant.",
  funding: "The project reports new funding; it may have budget for development, growth or infrastructure.",
  dev_activity: "Sustained development activity indicates an active engineering team.",
};
const INFERENCES_FA: Record<string, string> = {
  release: "تیم به‌طور فعال نسخه منتشر می‌کند؛ نسخه‌های جدید اغلب نیاز به یکپارچه‌سازی، ابزار یا بازبینی ایجاد می‌کنند.",
  new_chain: "پروژه در حال گسترش به شبکه‌ای دیگر است که ممکن است به یکپارچه‌سازی یا کار چندزنجیره‌ای نیاز داشته باشد.",
  contract_deploy: "قراردادهای مستقر اخیراً تغییر کرده‌اند (استقرار یا ارتقای جدید)؛ این ممکن است نیاز به بازبینی، پایش یا مهندسی ایجاد کند.",
  hiring: "تیم برای این مهارت نیرو استخدام می‌کند؛ ممکن است بخشی از این ظرفیت را از بیرون هم تأمین کند.",
  audit_published: "گزارش ممیزی تازه‌ای منتشر شده؛ بازبینی تکمیلی یا پایش امنیتی ممکن است مرتبط باشد.",
  integration: "یکپارچه‌سازی تازه‌ای اعلام شده؛ همکاری فنی ممکن است مرتبط باشد.",
  funding: "پروژه از تأمین مالی جدید خبر داده؛ ممکن است برای توسعه، رشد یا زیرساخت بودجه داشته باشد.",
  dev_activity: "فعالیت توسعه‌ای پیوسته نشان‌دهنده تیم مهندسی فعال است.",
};
function evidenceQuality(ev: Ev) {
  let q = SOURCE_QUALITY[ev.source_type] ?? 50; q += ev.official ? 10 : 0; q += ev.verified ? 10 : 0;
  if (!ev.official && !ev.verified) q -= 25; if (ev.data.flags && ev.data.flags.length) q -= 40;
  if (ev.data.kind === "contract_event") q = EVENT_STATUS_QUALITY[ev.data.status || "pending"] ?? 55;
  return Math.max(0, Math.min(100, q));
}
function detectSignals(evidence: Ev[], c: any, before: Set<number>): [Sig[], string[]] {
  const now = Date.now(); const horizon = new Date(now - c.freshness_days * 86400000); const targets = new Set<number>(c.target_chains);
  const kw = c.offer.keywords.map((k: string) => k.toLowerCase()); const raw: Sig[] = []; const flags: string[] = [];
  const add = (typ: string, obs: string, ev: Ev, strength: number, when?: Date | null) => { const q = evidenceQuality(ev); raw.push({ id: "sig_" + stableHash(typ, obs, [ev.id].sort()), type: typ, observation: obs, inference: INFERENCES[typ], evidence_ids: [ev.id], occurred_at: when !== undefined && when !== null ? when : ev.occurred_at, strength: Math.max(0, Math.min(100, strength)), quality: q }); };
  const minus = (s: Set<number>, x: Set<number>) => new Set([...s].filter((v) => !x.has(v)));
  for (const ev of evidence) {
    const k = ev.data.kind;
    if (ev.occurred_at && ev.occurred_at < horizon) continue;
    if (k === "release") {
      add("release", ev.claim, ev, 60 + (!ev.data.prerelease ? 10 : 0));
      const nw = new Set<number>((ev.data.chains || []).filter((x: number) => targets.has(x)));
      if (nw.size && minus(before, nw).size) add("new_chain", "Release notes mention support for " + chainNames([...nw].sort((a, b) => a - b)) + ": " + ev.claim, ev, 75);
    } else if (k === "hiring") {
      const title = (ev.data.title || "").toLowerCase();
      const hit = kw.some((x: string) => title.includes(x)) || (ev.data.keywords || []).some((x: string) => kw.includes(x));
      add("hiring", ev.claim, ev, hit ? 85 : 65);
    } else if (k === "audit_published") add("audit_published", ev.claim, ev, 65);
    else if (k === "funding") add("funding", ev.claim, ev, ev.official && ev.verified ? 75 : ev.official ? 55 : 35);
    else if (k === "integration") add("integration", ev.claim, ev, 60);
    else if (k === "dev_activity") { const cm = ev.data.commits_90d || 0, a = ev.data.authors_90d || 0; if (cm >= 30 && a >= 3) add("dev_activity", ev.claim, ev, Math.min(80, 40 + cm / 3)); }
    else if (k === "contract_event") {
      if (ev.data.status === "orphaned") continue;
      const name = ev.data.name, cid = ev.data.chain_id;
      if (["Upgraded", "BeaconUpgraded", "AdminChanged"].includes(name)) add("contract_deploy", ev.claim, ev, 80);
      else if (name === "Initialized") {
        add("contract_deploy", ev.claim, ev, 85);
        const rest = minus(before, new Set([cid]));
        if (targets.has(cid) && rest.size) add("new_chain", "First initialisation of a project contract on " + chainNames([cid]) + " (project already present on " + chainNames([...rest].sort((a, b) => a - b)) + ")", ev, 85);
      } else if (name === "OwnershipTransferred") add("contract_deploy", ev.claim, ev, 50);
    } else if (k === "contract_creation") { if (ev.occurred_at) add("contract_deploy", ev.claim, ev, 80); }
  }
  const byType = new Map<string, Sig[]>(); for (const s of raw) { if (!byType.has(s.type)) byType.set(s.type, []); byType.get(s.type)!.push(s); }
  for (const sigs of byType.values()) {
    const dated = sigs.filter((s) => s.occurred_at).map((s) => s.occurred_at!.getTime()).sort((a, b) => a - b);
    let flood = false;
    for (let i = 0; i < dated.length && !flood; i++) { let j = i; while (j < dated.length && dated[j] - dated[i] <= 2 * 86400000) j++; if (j - i > 10) { flags.push("signal_flood"); flood = true; } }
  }
  const out: Sig[] = [];
  for (const sigs of byType.values()) {
    const sorted = [...sigs].sort((a, b) => (b.strength * b.quality - a.strength * a.quality) || ((b.occurred_at || horizon).getTime() - (a.occurred_at || horizon).getTime()));
    const uniq = new Map<string, Sig>(); for (const s of sorted) if (!uniq.has(s.id)) uniq.set(s.id, s);
    out.push(...[...uniq.values()].slice(0, 3));
  }
  return [out, [...new Set(flags)].sort()];
}
const clip = (x: number) => pyRound(Math.max(0, Math.min(100, x)), 1);
const freshness = (dt: Date | null, h: number) => (dt === null ? 30.0 : clip(100 * (1 - (Date.now() - dt.getTime()) / 86400000 / Math.max(1, h))));
const LEAD_W = { F: 0.30, B: 0.25, C: 0.20, D: 0.15, R: 0.10 }; const OPP_W = { N: 0.35, T: 0.25, E: 0.20, Q: 0.20 };
const BLOCKING = new Set(["prompt_injection_suspected", "hidden_characters", "signal_flood"]);
type Score = { total: number; components: Record<string, number>; weights: Record<string, number>; reasons: string[] };
function commercialFit(p: Project, evidence: Ev[], signals: Sig[], c: any, facts: any): Score {
  const reasons: string[] = [];
  const tsec = new Set(c.target_sectors.map((s: string) => s.toLowerCase())); const sectorHit = [...new Set(p.sectors.map((s) => s.toLowerCase()))].filter((s) => tsec.has(s)).sort();
  const tch = new Set(c.target_chains); const chainHit = [...new Set(p.chains)].filter((x) => tch.has(x)).sort((a, b) => a - b);
  const text = [p.description, (facts.topics || []).join(" "), p.sectors.join(" ")].join(" ").toLowerCase();
  const kw = c.offer.keywords.filter((k: string) => text.includes(k.toLowerCase())).length;
  const F = (sectorHit.length ? 60 : 10) + (chainHit.length ? 25 : 0) + 15 * Math.min(1, kw / 2);
  reasons.push("F: sectors " + (sectorHit.length ? pyRepr(sectorHit) : "none matched") + ", target chains " + (chainHit.length ? pyRepr(chainHit) : "none") + ", " + kw + " offer keywords in description/topics");
  const types = new Map(signals.map((s) => [s.type, s])); let B = 25.0;
  if (types.has("funding")) { B += 35 * types.get("funding")!.quality / 100; reasons.push("B: funding signal (weighted by evidence quality)"); }
  if (types.has("hiring")) { B += 20; reasons.push("B: hiring signal"); }
  if (evidence.some((e) => (e.data.authors_90d || 0) >= 3)) B += 10;
  if ((facts.stars || 0) >= 100) B += 10;
  const off = p.contact_channels.filter((x) => x.official); let C = 0;
  if (off.some((x) => x.type === "email")) C += 35;
  C += Math.min(30, 15 * off.filter((x) => ["x", "discord", "telegram", "linkedin"].includes(x.type)).length);
  if (p.people.length) C += 30;
  if (p.contact_channels.some((x) => x.enriched && x.official)) C += 15;
  reasons.push("C: " + off.length + " official contact channels, " + p.people.length + " named people from official pages");
  const qs = evidence.length ? evidence.map(evidenceQuality) : [0];
  const dated = evidence.filter((e) => e.occurred_at).map((e) => e.occurred_at!); const newest = dated.length ? new Date(Math.max(...dated.map((d) => d.getTime()))) : null;
  const D = 0.6 * (qs.reduce((a, b) => a + b, 0) / qs.length) + 0.4 * freshness(newest, 90);
  const rel = signals.length ? Math.max(...signals.map((s) => (c.offer.rel[s.type] || 0) * s.strength / 100)) : 0;
  const R = 0.7 * rel + 0.3 * Math.min(100, kw * 40);
  const comps: Record<string, number> = { F: clip(F), B: clip(B), C: clip(C), D: clip(D), R: clip(R) };
  const total = clip(Object.entries(LEAD_W).reduce((a, [k, w]) => a + w * comps[k], 0));
  return { total, components: comps, weights: LEAD_W, reasons };
}
function opportunity(signals: Sig[], c: any): Score {
  if (!signals.length) return { total: 0.0, components: { N: 0, T: 0, E: 0, Q: 0 }, weights: OPP_W, reasons: ["no current signals"] };
  const rel = (s: Sig) => c.offer.rel[s.type] || 0;
  const ranked = [...signals].sort((a, b) => b.strength * rel(b) * b.quality - a.strength * rel(a) * a.quality); const top = ranked.slice(0, 3);
  let prod = 1; for (const s of ranked.slice(0, 5)) prod *= 1 - 0.85 * (s.strength / 100) * (s.quality / 100);
  const N = 100 * (1 - prod); const T = freshness(top[0].occurred_at, c.freshness_days);
  const t2 = top.slice(0, 2); const E = t2.reduce((a, s) => a + rel(s), 0) / t2.length; const Q = top.reduce((a, s) => a + s.quality, 0) / top.length;
  const comps: Record<string, number> = { N: clip(N), T: clip(T), E: clip(E), Q: clip(Q) };
  return { total: clip(Object.entries(OPP_W).reduce((a, [k, w]) => a + w * comps[k], 0)), components: comps, weights: OPP_W, reasons: ["top signal: " + top[0].type + " — " + top[0].observation.slice(0, 120)] };
}
function dataConfidence(p: Project, signals: Sig[], flags: string[]) {
  const sq = signals.length ? signals.reduce((a, s) => a + s.quality, 0) / signals.length : 30;
  let conf = 0.55 * p.identity_confidence + 0.45 * sq; if (flags.some((f) => BLOCKING.has(f))) conf -= 40; return clip(conf);
}
function decide(p: Project, L: Score, O: Score, conf: number, signals: Sig[], evidence: Ev[], flags: string[], c: any): [string, string[]] {
  const reasons: string[] = []; const blocking = flags.filter((f) => BLOCKING.has(f)).sort();
  const idc = pyRound(p.identity_confidence, 0).toFixed(0);
  if (p.identity_confidence < c.min_identity_confidence) {
    if (!blocking.length && L.total < c.min_lead_score && O.total < c.min_opportunity_score) return ["rejected", ["lead score " + pyF(L.total) + " < " + c.min_lead_score, "opportunity score " + pyF(O.total) + " < " + c.min_opportunity_score, "uncertain_identity (" + idc + " < " + c.min_identity_confidence + ")"]];
    return ["review", ["uncertain_identity (" + idc + " < " + c.min_identity_confidence + ")"]];
  }
  if (blocking.length) return ["review", ["untrusted content flagged: " + blocking.join(", ") + " — scores may be manipulated"]];
  if (L.total < c.min_lead_score) reasons.push("lead score " + pyF(L.total) + " < " + c.min_lead_score);
  if (O.total < c.min_opportunity_score) reasons.push("opportunity score " + pyF(O.total) + " < " + c.min_opportunity_score);
  if (reasons.length) {
    if (O.total >= c.min_opportunity_score && L.total >= c.min_lead_score - 10 && (L.components.C || 0) === 0) return ["review", ["strong opportunity but no verified contact path (lead score " + pyF(L.total) + ")"]];
    return ["rejected", reasons];
  }
  const byId = new Map(evidence.map((e) => [e.id, e]));
  if (!signals.some((s) => s.evidence_ids.some((i) => byId.has(i) && (byId.get(i)!.official || byId.get(i)!.verified)))) reasons.push("no first-party or verified signal");
  if (conf < c.min_data_confidence) reasons.push("data confidence " + pyF(conf) + " < " + c.min_data_confidence);
  if (!p.contact_channels.some((x) => x.official)) reasons.push("no verified public contact path");
  if (reasons.length) return ["review", reasons];
  return ["qualified", ["meets lead, opportunity, identity and data-confidence thresholds"]];
}
type Lead = { id: string; campaign_id: string; project: Project; lead_score: Score; opportunity_score: Score; data_confidence: number; signals: Sig[]; evidence: Ev[]; status: string; status_reasons: string[]; rank: number; cost_usd: number };
const ORDER: Record<string, number> = { qualified: 0, review: 1, rejected: 2 };
function rankCmp(a: Lead, b: Lead) {
  return (ORDER[a.status] - ORDER[b.status]) || ((0.5 * b.lead_score.total + 0.5 * b.opportunity_score.total) - (0.5 * a.lead_score.total + 0.5 * a.opportunity_score.total)) || (b.data_confidence - a.data_confidence);
}

// ---------------------------------------------------------------- brief
const TITLES: Record<string, [string, string]> = { new_chain: ["Multi-chain expansion", "توسعه چندزنجیره‌ای"], contract_deploy: ["Recent contract deployment / upgrade", "استقرار یا ارتقای اخیر قرارداد"], hiring: ["Engineering capacity need", "نیاز به ظرفیت مهندسی"], audit_published: ["Post-audit security follow-up", "پیگیری امنیتی پس از ممیزی"], release: ["New protocol release", "انتشار نسخه جدید پروتکل"], funding: ["Newly funded team", "تیم تازه تأمین مالی‌شده"], integration: ["New integration", "یکپارچه‌سازی جدید"], dev_activity: ["Active engineering team", "تیم توسعه فعال"] };
const STATUS_FA: Record<string, string> = { qualified: "واجد شرایط", review: "نیازمند بررسی انسانی", rejected: "رد شده" };
const CAVEAT_EN = "Signals indicate a *possible* need. They are not proof of budget or purchase intent. Verify the sources before any outreach; do not mass-contact founders.";
const CAVEAT_FA = "نشانه‌ها فقط یک نیاز «احتمالی» را نشان می‌دهند و اثبات بودجه یا قصد خرید نیستند. پیش از هر تماس، منابع را بررسی کن و از تماس انبوه با بنیان‌گذاران خودداری کن.";
function buildBrief(lead: Lead, offerTitle: string, rankSignals: (s: Sig[]) => Sig[]) {
  const p = lead.project; const sigs = rankSignals(lead.signals); const top = sigs.length ? sigs[0].type : null;
  const evById = new Map(lead.evidence.map((e) => [e.id, e])); const official = p.contact_channels.filter((x) => x.official);
  let action: string, actionFa: string;
  if (lead.status === "qualified") {
    const who = p.people.length ? p.people[0].name + " (" + p.people[0].role + ")" : "the technical/partnerships owner";
    const whoFa = p.people.length ? p.people[0].name + " (" + p.people[0].role + ")" : "مسئول فنی یا همکاری‌های پروژه";
    const via = official.length ? official[0].type + ": " + official[0].value : "n/a";
    action = "Read the official sources below, then contact " + who + " via " + via + " with a specific '" + offerTitle + "' proposal tied to the top signal.";
    actionFa = "ابتدا منابع رسمی زیر را بررسی کن، سپس از طریق " + via + " با " + whoFa + " تماس بگیر و پیشنهادی مشخص درباره «" + offerTitle + "» مرتبط با مهم‌ترین نشانه ارائه کن.";
  } else if (lead.status === "review") { action = "Human review required before any outreach: " + lead.status_reasons.join("; "); actionFa = "پیش از هر تماس، بررسی انسانی لازم است: " + lead.status_reasons.join("؛ "); }
  else { action = "No action: " + lead.status_reasons.join("; "); actionFa = "اقدامی لازم نیست: " + lead.status_reasons.join("؛ "); }
  return {
    lead_id: lead.id, campaign_id: lead.campaign_id, generated_at: iso(new Date()),
    project: { key: p.key, name: p.name, website: p.website, github_org: p.github_org, repos: p.repos, chains: p.chains, sectors: p.sectors, contracts: p.contracts.map((c) => ({ chain_id: c.chain_id, address: c.address, label: c.label, linked_by: c.linked_by })) },
    status: lead.status, status_reasons: lead.status_reasons, rank: lead.rank,
    opportunity: { type: top, title_en: top && TITLES[top] ? TITLES[top][0] : "No current opportunity", title_fa: top && TITLES[top] ? TITLES[top][1] : "فرصتی شناسایی نشد", offer: offerTitle },
    scores: { lead: { total: lead.lead_score.total, ...lead.lead_score.components }, opportunity: { total: lead.opportunity_score.total, ...lead.opportunity_score.components }, data_confidence: lead.data_confidence, identity_confidence: p.identity_confidence, lead_reasons: lead.lead_score.reasons, weights: { lead: lead.lead_score.weights, opportunity: lead.opportunity_score.weights } },
    identity_notes: p.identity_notes,
    signals: sigs.map((s) => ({ type: s.type, observation: s.observation, inference: s.inference, inference_fa: INFERENCES_FA[s.type] || "", strength: s.strength, quality: s.quality, occurred_at: iso(s.occurred_at),
      evidence: s.evidence_ids.filter((i) => evById.has(i)).map((i) => { const e = evById.get(i)!; return { url: e.url, source_type: e.source_type, observed_at: iso(e.observed_at), official: e.official, verified: e.verified }; }) })),
    contacts: p.contact_channels.map((x) => ({ type: x.type, value: x.value, source_url: x.source_url ?? null, official: x.official ?? false })),
    people: p.people.map((x) => ({ name: x.name, role: x.role, source_url: x.source_url })),
    evidence_count: lead.evidence.length, suggested_action: action, suggested_action_fa: actionFa, cost_usd: pyRound(lead.cost_usd, 6), caveat: CAVEAT_EN,
  } as any;
}
const fmt = (v: any) => (typeof v === "number" ? pyF(v) : String(v));
export function toMarkdown(b: any, lang = "fa"): string {
  const fa = lang === "fa"; const s = b.scores, p = b.project, o = b.opportunity; let L: string[] = [];
  if (fa) L.push("# گزارش فرصت: " + p.name, "", "**وضعیت:** " + STATUS_FA[b.status] + "  ·  **رتبه:** " + b.rank, "", "## فرصت احتمالی: " + o.title_fa, "خدمت پیشنهادی: " + o.offer, "",
    "- امتیاز لید تجاری (L): **" + fmt(s.lead.total) + "/100** — F=" + fmt(s.lead.F) + " B=" + fmt(s.lead.B) + " C=" + fmt(s.lead.C) + " D=" + fmt(s.lead.D) + " R=" + fmt(s.lead.R),
    "- امتیاز فرصت (O): **" + fmt(s.opportunity.total) + "/100** — N=" + fmt(s.opportunity.N) + " T=" + fmt(s.opportunity.T) + " E=" + fmt(s.opportunity.E) + " Q=" + fmt(s.opportunity.Q),
    "- اطمینان داده: **" + fmt(s.data_confidence) + "/100**  ·  اطمینان هویت: " + fmt(s.identity_confidence) + "/100", "", "## مشاهده‌ها و استنباط‌ها (شواهد)");
  else L.push("# Opportunity Brief: " + p.name, "", "**Status:** " + b.status + "  ·  **Rank:** " + b.rank, "", "## Possible opportunity: " + o.title_en, "Offer: " + o.offer, "",
    "- Lead score (L): **" + fmt(s.lead.total) + "/100**", "- Opportunity score (O): **" + fmt(s.opportunity.total) + "/100**", "- Data confidence: **" + fmt(s.data_confidence) + "/100**", "", "## Observations & inferences");
  for (const sig of b.signals) {
    const src = sig.evidence.map((e: any) => "[" + e.source_type + "](" + e.url + ") (observed " + e.observed_at + ")").join(", ");
    L.push("- **" + sig.type + "** — " + sig.observation + "  ", "  " + (fa ? "استنباط" : "Inference") + ": " + (fa ? sig.inference_fa : sig.inference) + "  ", "  " + (fa ? "منبع" : "Source") + ": " + src);
  }
  if (!b.signals.length) L.push("- —");
  L.push("", "## " + (fa ? "دلایل تصمیم" : "Decision reasons"), ...b.status_reasons.map((r: string) => "- " + r));
  L.push("", "## " + (fa ? "هویت پروژه" : "Identity"), ...b.identity_notes.map((n: string) => "- " + n));
  L.push("", "## " + (fa ? "کانال‌های تماس عمومی" : "Public contact channels"));
  const cs = b.contacts.map((c: any) => "- " + c.type + ": " + c.value + " (" + (fa && c.official ? "رسمی" : c.official ? "official" : "unverified") + ") — " + c.source_url);
  L.push(...(cs.length ? cs : ["- —"]));
  L.push(...b.people.map((x: any) => "- " + x.name + " — " + x.role + " (" + x.source_url + ")"));
  L.push("", "## " + (fa ? "اقدام پیشنهادی" : "Suggested action"), fa ? (b.suggested_action_fa ?? b.suggested_action) : b.suggested_action, "", "> " + (fa ? CAVEAT_FA : CAVEAT_EN), "");
  return L.join("\n");
}

// ---------------------------------------------------------------- run (engine._run for the tool)
export async function runDiscover(ctx: Ctx, req: any, opts: { githubToken?: string; rpcUrl: string }) {
  const t0 = Date.now();
  const offer = OFFER_CATALOG[req.offer];
  const c: any = { id: "cmp_" + hex12(), offer, target_sectors: req.target_sectors, target_chains: req.target_chains, github_queries: req.github_queries, seed_projects: req.seed_projects,
    max_candidates: req.max_candidates, max_leads: req.max_leads, freshness_days: req.freshness_days, min_identity_confidence: 60, min_lead_score: 55, min_opportunity_score: 50, min_data_confidence: 55 };
  const errors: string[] = []; const timedOut: string[] = [];
  const outOfTime = () => {
    if (ctx.outOfTime()) {
      if (!timedOut.length) timedOut.push(ctx.used >= ctx.cap ? "request budget reached (Cloudflare Workers Free allows 50 upstream requests per call); remaining candidates were scored on the evidence collected so far" : "time budget reached; remaining candidates were scored on the evidence collected so far");
      return true;
    }
    return false;
  };
  const safe = async <T,>(label: string, fn: () => Promise<T>): Promise<T | null> => {
    try { return await fn(); }
    catch (e) { if (ctx.budgetHit) outOfTime(); errors.push((label + " failed: " + ((e as Error).message || String(e))).slice(0, 300)); return null; }
  };
  const candidates: any[] = [];
  const disc = await safe("github.discover", () => ghDiscover(ctx, c, opts.githubToken));
  candidates.push(...(disc || []));
  for (const seed of c.seed_projects) {
    const s: any = { ...seed }; s.name = s.name ?? (s.github_org || s.website || "seed"); s.repos = s.repos ?? []; s.sectors = s.sectors ?? []; s.chains = s.chains ?? [];
    s.source_url = s.source_url || "seed://campaign"; s.description = sanitizeText(s.description || "", 300)[0]; candidates.push(s);
  }
  const merged = deduplicate(candidates).slice(0, c.max_candidates);
  const robots = new Map<string, Robots | null>();
  const collect = async (m: any) => {
    const parts: (Bundle | null)[] = [];
    for (const member of m.members) {
      if (outOfTime()) break;
      if (member.github_org || (member.repos && member.repos.length)) parts.push(await safe("github.evidence", () => ghEvidence(ctx, member, opts.githubToken)));
      if (outOfTime()) break;
      if (member.website) parts.push(await safe("public_web.evidence", () => webEvidence(ctx, member, robots)));
    }
    return parts;
  };
  const allParts: (Bundle | null)[][] = new Array(merged.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(4, merged.length) }, async () => { while (next < merged.length) { const i = next++; allParts[i] = await collect(merged[i]); } }));
  const projects: [Project, Bundle, any][] = [];
  merged.forEach((m, i) => { const bundle = mergeBundles(...(allParts[i] || []).filter(Boolean)); const proj = buildProject(m, bundle); if (m.topics && m.topics.length) bundle.facts.topics = sortedSet(bundle.facts.topics || [], m.topics); projects.push([proj, bundle, m]); });
  for (const [proj, bundle, m] of projects) [proj.identity_confidence, proj.identity_notes] = identityConfidence(proj, bundle, m.members.length);
  resolveContractConflicts(projects.map((x) => x[0]));
  const events: any[] = []; const heads = new Map<number, number>();
  const rpc = new Rpc(ctx, opts.rpcUrl);
  for (const [proj, bundle, m] of projects) {
    const penalty = proj.identity_notes.filter((n) => n.startsWith("-35"));
    for (const ct of proj.contracts.slice(0, 10)) {
      if (outOfTime()) break;
      if (!c.target_chains.includes(ct.chain_id) || ct.chain_id !== 8453) continue;
      const res = await safe("rpc.onchain", () => inspectContract(ctx, rpc, ct.chain_id, ct.address, c.freshness_days));
      if (res) {
        bundle.evidence.push(...res.evidence);
        for (const ev of res.events) { const k = ev.chain_id + ":" + ev.tx_hash + ":" + ev.log_index; if (!events.some((x) => x.key === k)) events.push({ ...ev, key: k, project_key: proj.key }); }
        for (const [k, v] of Object.entries(res.facts.scan || {})) { const cid = Number(k.split(":")[0]); heads.set(cid, Math.max(heads.get(cid) || 0, (v as any).head)); }
      }
    }
    if (bundle.evidence.some((e) => (e.data || {}).kind === "contract_code")) { const [conf, notes] = identityConfidence(proj, bundle, m.members.length); proj.identity_confidence = Math.max(0, conf - 35 * penalty.length); proj.identity_notes = [...notes, ...penalty]; }
  }
  for (const [cid, head] of heads) {
    try {
      const chain = CHAINS[cid]; const win = Math.max(0, head - chain.finalized_depth);
      const todo = events.filter((e) => e.chain_id === cid && e.block_number >= win && e.status !== "orphaned" && e.status !== "finalized");
      const bns = [...new Set(todo.map((e) => e.block_number))];
      if (bns.length && ctx.remaining() > 0) {
        const bl = await rpc.batch(bns.map((n) => ["eth_getBlockByNumber", ["0x" + n.toString(16), false]]));
        const hash = new Map(bns.map((n, i) => [n, ((bl[i] || {}).hash || "").toLowerCase() || null]));
        for (const e of todo) { const cur = hash.get(e.block_number); if (cur != null && cur !== (e.block_hash || "").toLowerCase()) { e.status = "orphaned"; continue; } e.status = confirmationStatus(chain, e.block_number, head); }
      }
    } catch (e) { errors.push("reorg reconcile " + cid + ": " + (e as Error).message); }
  }
  const score = (proj: Project, bundle: Bundle): Lead => {
    let evidence = bundle.evidence.map((d) => mkEv(proj.key, d));
    for (const row of events.filter((e) => e.project_key === proj.key)) {
      const chain = CHAINS[row.chain_id];
      evidence.push(mkEv(proj.key, { source_type: "rpc", url: "evm://" + row.chain_id + "/tx/" + row.tx_hash + "#log" + row.log_index, claim: row.name + " event on " + chain.name + " contract " + row.address + " at block " + row.block_number + " (" + row.status + ")", occurred_at: row.timestamp, official: false, verified: ["safe", "finalized"].includes(row.status),
        data: { kind: "contract_event", name: row.name, chain_id: row.chain_id, address: row.address, status: row.status, block_number: row.block_number, block_hash: row.block_hash, tx_hash: row.tx_hash, log_index: row.log_index } }));
    }
    const uniq = new Map<string, Ev>(); for (const e of evidence) uniq.set(e.id, e); evidence = [...uniq.values()];
    const [signals, sflags] = detectSignals(evidence, c, new Set(proj.chains));
    const flags = sortedSet(bundle.facts.flags || [], sflags);
    const L = commercialFit(proj, evidence, signals, c, bundle.facts); const O = opportunity(signals, c); const conf = dataConfidence(proj, signals, flags);
    const [status, reasons] = decide(proj, L, O, conf, signals, evidence, flags, c);
    if (flags.length) proj.identity_notes = [...proj.identity_notes, "content flags: " + flags.join(", ")];
    return { id: "lead_" + stableHash(c.id, proj.key), campaign_id: c.id, project: proj, lead_score: L, opportunity_score: O, data_confidence: conf, signals, evidence, status, status_reasons: reasons, rank: 0, cost_usd: 0 };
  };
  const leads = projects.map(([p, b]) => score(p, b));
  // enrichment: verify needs an explorer key and contacts has no provider in the tool config -> nothing to do (as on Render)
  const ordered = [...leads].sort(rankCmp);
  const rankSignals = (sigs: Sig[]) => [...sigs].sort((a, b) => b.strength * (offer.rel[b.type] || 0) * b.quality - a.strength * (offer.rel[a.type] || 0) * a.quality);
  let qn = 0; const briefs = new Map<string, any>();
  ordered.forEach((lead, i) => {
    lead.rank = i + 1;
    if (lead.status === "qualified") { qn++; if (qn > c.max_leads) { lead.status = "review"; lead.status_reasons = ["over max_leads=" + c.max_leads + "; kept for later"]; } }
    briefs.set(lead.id, buildBrief(lead, offer.title, rankSignals));
  });
  const q = ordered.filter((l) => l.status === "qualified");
  const out = [];
  for (const x of ordered) {
    const b = briefs.get(x.id);
    const item: any = { rank: x.rank, status: x.status, status_reasons: b.status_reasons, project: b.project, opportunity: b.opportunity,
      scores: { lead: b.scores.lead, opportunity: b.scores.opportunity, data_confidence: b.scores.data_confidence, identity_confidence: b.scores.identity_confidence } };
    if (x.status !== "rejected") {
      Object.assign(item, { signals: b.signals, contacts: b.contacts, people: b.people, identity_notes: b.identity_notes, suggested_action: req.lang === "fa" ? b.suggested_action_fa : b.suggested_action });
      if (req.include_markdown) item.markdown = toMarkdown(b, req.lang);
    }
    out.push(item);
  }
  return { offer: offer.title, candidates_found: candidates.length, projects_after_dedup: merged.length, qualified: q.length,
    review: ordered.filter((x) => x.status === "review").length, rejected: ordered.filter((x) => x.status === "rejected").length,
    leads: out, errors: [...errors, ...timedOut], complete: !timedOut.length, duration_s: pyRound((Date.now() - t0) / 1000, 2), subrequests_used: ctx.used };
}
