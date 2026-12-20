// Passkey (Face ID / fingerprint) gate for the dashboard.
// The training data is bundled into this function and only returned to a browser holding a valid session cookie.
// Env vars (set in Netlify): SETUP_CODE (one-time code to register a new device), SESSION_SECRET (random string).
import { getStore } from '@netlify/blobs';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import crypto from 'node:crypto';
import data from './data/data.json' with { type: 'json' };
import segs from './data/segs.json' with { type: 'json' };

export const config = { path: '/api/*' };

const SESSION_DAYS = 30;
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const fromB64u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const secret = () => process.env.SESSION_SECRET || '';
const sign = (v) => crypto.createHmac('sha256', secret()).update(v).digest('base64url');
const safeEq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

function cookies(req) {
  const out = {};
  for (const p of (req.headers.get('cookie') || '').split(';')) { const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); }
  return out;
}
const cookie = (name, value, maxAge) => `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
function json(body, status = 200, extra = {}) {
  const h = new Headers({ 'content-type': 'application/json', 'cache-control': 'no-store' });
  for (const [k, v] of Object.entries(extra)) for (const x of [].concat(v)) h.append(k, x);
  return new Response(JSON.stringify(body), { status, headers: h });
}

function signed(value, seconds) { const exp = Date.now() + seconds * 1000; const v = `${value}.${exp}`; return `${v}.${sign(v)}`; }
function readSigned(token) {
  if (!token) return null; const i = token.lastIndexOf('.'); if (i < 0) return null;
  const v = token.slice(0, i), mac = token.slice(i + 1); if (!safeEq(sign(v), mac)) return null;
  const j = v.lastIndexOf('.'); if (+v.slice(j + 1) < Date.now()) return null; return v.slice(0, j);
}
const store = () => getStore({ name: 'passkeys', consistency: 'strong' });
async function creds() { return (await store().get('credentials', { type: 'json' })) || []; }
async function saveCreds(list) { await store().setJSON('credentials', list); }


// ---- Strava: on-demand 100 m detail for any run (athlete's own Strava API app; keys kept in Blobs, never in code) ----
const sv = () => getStore({ name: 'strava', consistency: 'strong' });
const SA = 'https://www.strava.com';
async function stravaToken() {
  const s = sv(), app = await s.get('app', { type: 'json' }), tok = await s.get('token', { type: 'json' });
  if (!app || !tok) return null;
  if (tok.expires_at * 1000 > Date.now() + 60000) return tok.access_token;
  const r = await fetch(SA + '/oauth/token', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_id: app.id, client_secret: app.secret, grant_type: 'refresh_token', refresh_token: tok.refresh_token }) });
  if (!r.ok) return null; const t = await r.json(); await s.setJSON('token', t); return t.access_token;
}
async function sget(path, at) { const r = await fetch(SA + '/api/v3' + path, { headers: { authorization: 'Bearer ' + at } }); if (!r.ok) throw Object.assign(new Error('Strava ' + r.status), { status: r.status }); return r.json(); }
function segments(d, t, h, alt) {
  const mv = [0]; for (let k = 1; k < d.length; k++) { const dd = d[k] - d[k - 1], dt = t[k] - t[k - 1]; mv.push(mv[k - 1] + (dt <= 0 || dd / dt > 1 ? dt : dd / 2.5)); }
  const at = (x, a) => { for (let k = 1; k < d.length; k++) if (d[k] >= x) { const f = (x - d[k - 1]) / Math.max(0.01, d[k] - d[k - 1]); return a[k - 1] + f * (a[k] - a[k - 1]); } return a[a.length - 1]; };
  const out = []; let prev = 0, pm = at(0, mv), k0 = 0;
  for (let e = 100; e <= d[d.length - 1] + 1e-6; e += 100) {
    const m = at(e, mv); let s = 0, n = 0; while (k0 < d.length && d[k0] < e) { if (h && d[k0] >= prev) { s += h[k0]; n++; } k0++; }
    out.push([Math.round((m - pm) * 10), h ? Math.round(n ? s / n : at(e, h)) : 0, alt ? Math.round(at(e, alt) * 10) / 10 : 0]); prev = e; pm = m;
  }
  return out;
}

export default async (req) => {
  if (!secret() || !process.env.SETUP_CODE) return json({ error: 'Server not configured' }, 500);
  const url = new URL(req.url), route = url.pathname.replace(/^\/api\//, '');
  const rpID = url.hostname, origin = url.origin, ck = cookies(req);
  const body = req.method === 'POST' ? await req.json().catch(() => ({})) : {};

  if (route === 'data') {
    if (readSigned(ck.sess) !== 'ok') return json({ error: 'locked' }, 401);
    return json(data);
  }
  if (route === 'status') {
    return json({ unlocked: readSigned(ck.sess) === 'ok', devices: (await creds()).length });
  }
  if (route === 'logout') return json({ ok: true }, 200, { 'set-cookie': cookie('sess', '', 0) });


  if (route === 'seg') {
    if (readSigned(ck.sess) !== 'ok') return json({ error: 'locked' }, 401);
    const d = url.searchParams.get('d') || '', km = +url.searchParams.get('km') || 0;
    const c = (segs[d] || []).filter((x) => Math.abs(x[0] - km) <= Math.max(0.3, km * 0.05)).sort((a, b) => Math.abs(a[0] - km) - Math.abs(b[0] - km))[0];
    if (!c) return json({ error: 'No second-by-second file for this run in your Garmin export.' }, 404);
    return json({ d, km: c[0], alt0: c[1], seg: c[2] });
  }
  if (route.startsWith('strava/')) {
    const s = sv(), sub = route.slice(7), ok = readSigned(ck.sess) === 'ok';
    if (sub === 'callback') {
      if (readSigned(url.searchParams.get('state')) !== 'strava') return new Response('Link expired. Go back to the dashboard and tap Connect Strava again.', { status: 400 });
      const app = await s.get('app', { type: 'json' }); const code = url.searchParams.get('code');
      if (!app || !code) return new Response('Strava did not send a code. Try again from the dashboard.', { status: 400 });
      const r = await fetch(SA + '/oauth/token', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_id: app.id, client_secret: app.secret, code, grant_type: 'authorization_code' }) });
      if (!r.ok) return new Response('Strava refused the connection (' + r.status + '). Check the Client ID and Secret.', { status: 400 });
      const t = await r.json(); await s.setJSON('token', { access_token: t.access_token, refresh_token: t.refresh_token, expires_at: t.expires_at });
      return new Response(null, { status: 302, headers: { location: '/#workouts' } });
    }
    if (!ok) return json({ error: 'locked' }, 401);
    if (sub === 'status') return json({ app: !!(await s.get('app')), connected: !!(await s.get('token')) });
    if (sub === 'setup' && req.method === 'POST') {
      const id = String(body.id || '').replace(/\D/g, ''), sec = String(body.secret || '').trim();
      if (!id || sec.length < 20) return json({ error: 'That does not look like a Client ID and Client Secret.' }, 400);
      await s.setJSON('app', { id, secret: sec }); await s.delete('token');
      return json({ go: `${SA}/oauth/authorize?client_id=${id}&response_type=code&approval_prompt=auto&scope=activity:read_all&redirect_uri=${encodeURIComponent(origin + '/api/strava/callback')}&state=${encodeURIComponent(signed('strava', 900))}` });
    }
    if (sub === 'connect') {
      const app = await s.get('app', { type: 'json' }); if (!app) return json({ error: 'no app' }, 400);
      return json({ go: `${SA}/oauth/authorize?client_id=${app.id}&response_type=code&approval_prompt=auto&scope=activity:read_all&redirect_uri=${encodeURIComponent(origin + '/api/strava/callback')}&state=${encodeURIComponent(signed('strava', 900))}` });
    }
    if (sub === 'run') {
      const date = url.searchParams.get('d') || '', km = +url.searchParams.get('km') || 0;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return json({ error: 'bad date' }, 400);
      const key = 'seg/' + date + '/' + km.toFixed(1), cached = await s.get(key, { type: 'json' }); if (cached) return json(cached);
      const at = await stravaToken(); if (!at) return json({ error: 'not connected' }, 409);
      try {
        const t0 = Date.parse(date + 'T00:00:00Z') / 1000;
        const list = await sget(`/athlete/activities?after=${t0 - 86400}&before=${t0 + 2 * 86400}&per_page=50`, at);
        const runs = list.filter((a) => /Run/.test(a.sport_type || a.type) && (a.start_date_local || '').slice(0, 10) === date);
        const best = runs.sort((a, b) => Math.abs(a.distance / 1000 - km) - Math.abs(b.distance / 1000 - km))[0];
        if (!best || Math.abs(best.distance / 1000 - km) > Math.max(0.5, km * 0.08)) return json({ error: 'No matching run on Strava for that day.' }, 404);
        const st = await sget(`/activities/${best.id}/streams?keys=distance,time,heartrate,altitude&key_by_type=true`, at);
        if (!st.distance || !st.time) return json({ error: 'That run has no GPS distance on Strava (treadmill?).' }, 404);
        const out = { id: String(best.id), d: date, n: best.name, km: Math.round(best.distance / 10) / 100, alt0: st.altitude ? st.altitude.data[0] : 0,
          seg: segments(st.distance.data, st.time.data, st.heartrate && st.heartrate.data, st.altitude && st.altitude.data) };
        await s.setJSON(key, out); return json(out);
      } catch (e) { return json({ error: e.status === 429 ? 'Strava rate limit reached, try again in 15 minutes.' : e.message }, e.status === 429 ? 429 : 502); }
    }
    return json({ error: 'not found' }, 404);
  }

  if (route === 'register/options') {
    const norm = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (!safeEq(norm(body.code), norm(process.env.SETUP_CODE))) {
      await new Promise((r) => setTimeout(r, 1200));
      return json({ error: 'That setup code is not right.' }, 403);
    }
    const list = await creds();
    const opts = await generateRegistrationOptions({
      rpName: 'Training dashboard', rpID, userName: 'athlete', userDisplayName: 'Athlete',
      userID: new TextEncoder().encode('athlete-dashboard'), attestationType: 'none',
      excludeCredentials: list.map((c) => ({ id: c.id, transports: c.transports })),
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
    });
    return json(opts, 200, { 'set-cookie': cookie('chal', signed('reg:' + opts.challenge, 300), 300) });
  }
  if (route === 'register/verify') {
    const ch = readSigned(ck.chal); if (!ch || !ch.startsWith('reg:')) return json({ error: 'Setup timed out, try again.' }, 400);
    let v; try {
      v = await verifyRegistrationResponse({ response: body, expectedChallenge: ch.slice(4), expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true });
    } catch (e) { return json({ error: e.message }, 400); }
    if (!v.verified) return json({ error: 'Could not verify this device.' }, 400);
    const c = v.registrationInfo.credential, list = await creds();
    list.push({ id: c.id, publicKey: b64u(c.publicKey), counter: c.counter, transports: c.transports || [], added: new Date().toISOString(), ua: (req.headers.get('user-agent') || '').slice(0, 120) });
    await saveCreds(list);
    return json({ ok: true }, 200, { 'set-cookie': [cookie('chal', '', 0), cookie('sess', signed('ok', SESSION_DAYS * 86400), SESSION_DAYS * 86400)] });
  }
  if (route === 'devices/reset') {
    // Forget every registered device (for a lost phone). Needs the setup code.
    const norm = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (req.method !== 'POST' || !safeEq(norm(body.code), norm(process.env.SETUP_CODE))) { await new Promise((r) => setTimeout(r, 1200)); return json({ error: 'That setup code is not right.' }, 403); }
    await saveCreds([]);
    return json({ ok: true, devices: 0 }, 200, { 'set-cookie': cookie('sess', '', 0) });
  }
  if (route === 'login/options') {
    const list = await creds(); if (!list.length) return json({ error: 'no-devices' }, 409);
    const opts = await generateAuthenticationOptions({ rpID, userVerification: 'required', allowCredentials: list.map((c) => ({ id: c.id, transports: c.transports })) });
    return json(opts, 200, { 'set-cookie': cookie('chal', signed('auth:' + opts.challenge, 300), 300) });
  }
  if (route === 'login/verify') {
    const ch = readSigned(ck.chal); if (!ch || !ch.startsWith('auth:')) return json({ error: 'Unlock timed out, try again.' }, 400);
    const list = await creds(), c = list.find((x) => x.id === body.id); if (!c) return json({ error: 'This device is not set up yet.' }, 400);
    let v; try {
      v = await verifyAuthenticationResponse({ response: body, expectedChallenge: ch.slice(5), expectedOrigin: origin, expectedRPID: rpID, requireUserVerification: true,
        credential: { id: c.id, publicKey: fromB64u(c.publicKey), counter: c.counter, transports: c.transports } });
    } catch (e) { return json({ error: e.message }, 400); }
    if (!v.verified) return json({ error: 'Could not verify.' }, 401);
    c.counter = v.authenticationInfo.newCounter; c.last = new Date().toISOString(); await saveCreds(list);
    return json({ ok: true }, 200, { 'set-cookie': [cookie('chal', '', 0), cookie('sess', signed('ok', SESSION_DAYS * 86400), SESSION_DAYS * 86400)] });
  }
  return json({ error: 'not found' }, 404);
};
