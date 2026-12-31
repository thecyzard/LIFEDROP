const crypto = require('node:crypto');

function cleanEnvValue(value) {
  let out = String(value || '').trim();
  if ((out.startsWith('\"') && out.endsWith('\"')) || (out.startsWith("'") && out.endsWith("'"))) out = out.slice(1, -1).trim();
  return out;
}
const SUPABASE_URL = cleanEnvValue(process.env.SUPABASE_URL).replace(/\/$/, '');
const PUBLIC_KEY_CANDIDATES = [
  cleanEnvValue(process.env.SUPABASE_PUBLISHABLE_KEY),
  cleanEnvValue(process.env.SUPABASE_ANON_KEY),
  cleanEnvValue(process.env.SUPABASE_PUBLIC_KEY)
].filter(Boolean);
const SUPABASE_SERVICE_ROLE_KEY = cleanEnvValue(process.env.SUPABASE_SERVICE_ROLE_KEY);
const COOKIE_NAME = process.env.NODE_ENV === 'production' ? '__Host-ld_session' : 'ld_session';
const OAUTH_COOKIE = process.env.NODE_ENV === 'production' ? '__Host-ld_oauth' : 'ld_oauth';
const SESSION_SECONDS = 60 * 60 * 24 * 30;

function jwtProjectRef(value) {
  try {
    const parts = String(value).split('.');
    if (parts.length !== 3) return '';
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    return typeof payload.ref === 'string' ? payload.ref : '';
  } catch { return ''; }
}
function publicApiKey() {
  if (!SUPABASE_URL || !PUBLIC_KEY_CANDIDATES.length) return '';
  let projectRef = '';
  try {
    const host = new URL(SUPABASE_URL).hostname;
    if (host.endsWith('.supabase.co')) projectRef = host.split('.')[0];
  } catch {}
  if (projectRef) {
    // Prefer a legacy JWT anon key whose embedded project ref matches the URL.
    // This also avoids selecting a stale opaque publishable key when a valid
    // matching legacy key is configured alongside it.
    const matchingJwt = PUBLIC_KEY_CANDIDATES.find(candidate => jwtProjectRef(candidate) === projectRef);
    if (matchingJwt) return matchingJwt;
    // New sb_publishable_* keys do not expose a project ref in their payload.
    const opaquePublicKey = PUBLIC_KEY_CANDIDATES.find(candidate => !jwtProjectRef(candidate));
    if (opaquePublicKey) return opaquePublicKey;
    const e = new Error('The configured Supabase public API key belongs to a different project than SUPABASE_URL. Copy the publishable/anon key from the same Supabase project and update Vercel.');
    e.status = 503; throw e;
  }
  return PUBLIC_KEY_CANDIDATES[0];
}
function config() {
  if (!SUPABASE_URL || !publicApiKey() || !SUPABASE_SERVICE_ROLE_KEY || !process.env.SESSION_ENCRYPTION_KEY) {
    const e = new Error('Server authentication is not configured. Set the required Vercel environment variables.');
    e.status = 503; throw e;
  }
  if (!/^[a-f0-9]{64}$/i.test(process.env.SESSION_ENCRYPTION_KEY)) {
    const e = new Error('SESSION_ENCRYPTION_KEY must be a 64-character hexadecimal value.');
    e.status = 503; throw e;
  }
}
function key() { config(); return Buffer.from(process.env.SESSION_ENCRYPTION_KEY, 'hex'); }
function encrypt(value) {
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64url');
}
function decrypt(value) {
  const b = Buffer.from(value, 'base64url'), iv = b.subarray(0, 12), tag = b.subarray(12, 28), data = b.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key(), iv); decipher.setAuthTag(tag);
  return JSON.parse(Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8'));
}
function cookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) { const i = part.indexOf('='); if (i > 0 && part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim()); }
  return '';
}
function setCookie(res, name, value, maxAge) {
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`);
}
function clearCookie(res, name) { setCookie(res, name, '', 0); }
function json(res, status, body) { res.statusCode = status; res.setHeader('Content-Type', 'application/json; charset=utf-8'); res.setHeader('Cache-Control', 'no-store'); res.end(JSON.stringify(body)); }
function method(req, res, allowed) { if (!allowed.includes(req.method)) { res.setHeader('Allow', allowed.join(', ')); json(res, 405, { error: 'Method not allowed.' }); return false; } return true; }
function body(req) { if (req.body && typeof req.body === 'object') return Promise.resolve(req.body); if (typeof req.body === 'string') { try { return Promise.resolve(JSON.parse(req.body)); } catch { return Promise.reject(Object.assign(new Error('Invalid request body.'), {status:400})); } } return new Promise((resolve, reject) => { let s=''; req.on('data', c => { s += c; if (s.length > 20000) reject(Object.assign(new Error('Request is too large.'), {status:413})); }); req.on('end', () => { try { resolve(s ? JSON.parse(s) : {}); } catch { reject(Object.assign(new Error('Invalid request body.'), {status:400})); } }); req.on('error', reject); }); }
function sameOrigin(req) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return true;
  const origin = req.headers.origin;
  if (!origin) return false;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}
async function authFetch(path, options={}) {
  config();
  const headers = { apikey: publicApiKey(), 'Content-Type': 'application/json', ...(options.headers || {}) };
  const r = await fetch(`${SUPABASE_URL}/auth/v1/${path}`, { ...options, headers });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { let message = data.msg || data.message || data.error_description || data.error || 'Authentication request failed.'; if (/invalid api key/i.test(String(message))) message = 'Supabase rejected the server API key. Check that Vercel SUPABASE_ANON_KEY (or SUPABASE_PUBLISHABLE_KEY) is the public key for the same project as SUPABASE_URL.'; const e = new Error(message); e.status = r.status; throw e; }
  return data;
}
async function adminAuthFetch(path, options={}) {
  config();
  const headers = { apikey: SUPABASE_SERVICE_ROLE_KEY, Authorization: `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`, 'Content-Type': 'application/json', ...(options.headers || {}) };
  const r = await fetch(`${SUPABASE_URL}/auth/v1/${path}`, { ...options, headers });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(data.msg || data.message || data.error_description || data.error || 'Supabase admin authentication request failed.'); e.status = r.status; throw e; }
  return data;
}
function siteOrigin(req) {
  const configured = String(process.env.SITE_URL || '').trim();
  const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const value = configured || `${proto}://${host}`;
  let url;
  try { url = new URL(value); } catch { const e = new Error('SITE_URL must be a valid absolute website URL.'); e.status = 503; throw e; }
  if (process.env.NODE_ENV === 'production' && url.protocol !== 'https:') { const e = new Error('SITE_URL must use HTTPS in production.'); e.status = 503; throw e; }
  return url.origin;
}
async function adminRest(path, options={}) {
  config();
  const r = await fetch(`${SUPABASE_URL}/rest/v1/${path}`, { ...options, headers: { apikey: SUPABASE_SERVICE_ROLE_KEY, Authorization: `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`, 'Content-Type': 'application/json', ...(options.headers || {}) } });
  if (!r.ok) { const t = await r.text(); throw new Error(`Session store error (${r.status}): ${t.slice(0,300)}`); }
  return r.status === 204 ? null : r.json().catch(() => null);
}
async function saveSession(tokens) {
  const sid = crypto.randomBytes(32).toString('base64url');
  const sidHash = crypto.createHash('sha256').update(sid).digest('hex');
  const expiresAt = new Date(Date.now() + SESSION_SECONDS * 1000).toISOString();
  const accessExpiresAt = new Date(Date.now() + Math.max(60, Number(tokens.expires_in || 3600)) * 1000).toISOString();
  await adminRest('ld_auth_sessions?on_conflict=sid_hash', { method:'POST', headers:{ Prefer:'resolution=merge-duplicates,return=minimal' }, body: JSON.stringify({ sid_hash:sidHash, user_id:tokens.user.id, access_token_enc:encrypt(tokens.access_token), refresh_token_enc:encrypt(tokens.refresh_token), access_expires_at:accessExpiresAt, expires_at:expiresAt, updated_at:new Date().toISOString() }) });
  return sid;
}
async function getSession(req, res) {
  const sid = cookie(req, COOKIE_NAME); if (!sid) return null;
  const sidHash = crypto.createHash('sha256').update(sid).digest('hex');
  const rows = await adminRest(`ld_auth_sessions?sid_hash=eq.${sidHash}&select=sid_hash,user_id,access_token_enc,refresh_token_enc,access_expires_at,expires_at&limit=1`);
  const row = rows && rows[0]; if (!row || new Date(row.expires_at).getTime() <= Date.now()) { await deleteSession(sidHash); clearCookie(res, COOKIE_NAME); return null; }
  let accessToken = decrypt(row.access_token_enc), refreshToken = decrypt(row.refresh_token_enc);
  if (new Date(row.access_expires_at).getTime() <= Date.now() + 30000) {
    try {
      const refreshed = await authFetch('token?grant_type=refresh_token', { method:'POST', body:JSON.stringify({ refresh_token:refreshToken }) });
      accessToken = refreshed.access_token; refreshToken = refreshed.refresh_token;
      await adminRest(`ld_auth_sessions?sid_hash=eq.${sidHash}`, { method:'PATCH', headers:{ Prefer:'return=minimal' }, body:JSON.stringify({ access_token_enc:encrypt(accessToken), refresh_token_enc:encrypt(refreshToken), access_expires_at:new Date(Date.now()+Math.max(60,Number(refreshed.expires_in||3600))*1000).toISOString(), updated_at:new Date().toISOString() }) });
    } catch { await deleteSession(sidHash); clearCookie(res, COOKIE_NAME); return null; }
  }
  const user = await authFetch('user', { headers:{ Authorization:`Bearer ${accessToken}` } });
  return { sidHash, accessToken, user };
}
async function deleteSession(sidHash) { await adminRest(`ld_auth_sessions?sid_hash=eq.${sidHash}`, { method:'DELETE', headers:{ Prefer:'return=minimal' } }); }
async function rateLimit(req, action, limit=10, windowSeconds=900) { const ip=String(req.headers['x-forwarded-for']||req.socket?.remoteAddress||'unknown').split(',')[0].trim(); const rateKey=crypto.createHmac('sha256',key()).update(`${action}|${ip}`).digest('hex'); const allowed=await adminRest('rpc/ld_auth_rate_limit_hit',{method:'POST',body:JSON.stringify({p_key:rateKey,p_limit:limit,p_window_seconds:windowSeconds})}); if(allowed!==true){const e=new Error('Too many attempts. Please wait a little and try again.');e.status=429;throw e;} }
function issueCookie(res, sid) { setCookie(res, COOKIE_NAME, sid, SESSION_SECONDS); }
function clearSessionCookie(res) { clearCookie(res, COOKIE_NAME); }
function handleError(res, e) { json(res, e.status || 500, { error: e.status && e.status < 500 ? e.message : (e.status===503 ? e.message : 'The request could not be completed. Please try again.') }); }
module.exports = { config, publicApiKey, COOKIE_NAME, OAUTH_COOKIE, SESSION_SECONDS, encrypt, decrypt, cookie, setCookie, clearCookie, json, method, body, sameOrigin, siteOrigin, authFetch, adminAuthFetch, adminRest, saveSession, getSession, deleteSession, rateLimit, issueCookie, clearSessionCookie, handleError };
