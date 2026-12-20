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
