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
  // 'Stopped' is judged over a few samples: watches repeat a distance for a second then jump.
  const n = d.length, mv = [0];
  for (let k = 1; k < n; k++) {
    const dd = d[k] - d[k - 1], dt = t[k] - t[k - 1];
    if (dt <= 0) { mv.push(mv[k - 1]); continue; }
    if (dt > 10) { mv.push(mv[k - 1] + (dd / dt > 1 ? dt : dd / 2.5)); continue; }
    const a = Math.max(0, k - 4), b = Math.min(n - 1, k + 3), wt = t[b] - t[a], ws = wt > 0 ? (d[b] - d[a]) / wt : 0;
    mv.push(mv[k - 1] + (ws > 1 ? dt : dd / 2.5));
  }
  const at = (x, a) => { for (let k = 1; k < d.length; k++) if (d[k] >= x) { const f = (x - d[k - 1]) / Math.max(0.01, d[k] - d[k - 1]); return a[k - 1] + f * (a[k] - a[k - 1]); } return a[a.length - 1]; };
  const out = []; let prev = 0, pm = at(0, mv), k0 = 0;
  for (let e = 100; e <= d[d.length - 1] + 1e-6; e += 100) {
    const m = at(e, mv); let s = 0, n = 0; while (k0 < d.length && d[k0] < e) { if (h && d[k0] >= prev) { s += h[k0]; n++; } k0++; }
    out.push([Math.round((m - pm) * 10), h ? Math.round(n ? s / n : at(e, h)) : 0, alt ? Math.round(at(e, alt) * 10) / 10 : 0]); prev = e; pm = m;
  }
  return out;
}
function despike(seg) {
  const ps = seg.map((x) => x[0]).filter((x) => x > 0).sort((a, b) => a - b); if (!ps.length) return seg;
  const med = ps[Math.floor(ps.length / 2)];
  seg.forEach((x, i) => { if (x[0] > 0 && x[0] < 0.62 * med) { const nb = seg.slice(Math.max(0, i - 2), i + 3).filter((y, j) => y !== x && y[0] >= 0.62 * med).map((y) => y[0]).sort((a, b) => a - b); if (nb.length) x[0] = nb[Math.floor(nb.length / 2)]; } });
  return seg;
}


// ---- Live sync from intervals.icu (Will's own API key, saved once from the dashboard, kept in Blobs) ----
const icuS = () => getStore({ name: 'icu', consistency: 'strong' });
const ATH = 'i408567';
const LIVE_MIN = 30; // minutes a pull stays fresh
const ymd = (d) => d.toLocaleDateString('en-CA', { timeZone: 'Europe/London' });
const addDays = (s, n) => { const d = new Date(s + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };
async function icuGet(key, path) {
  const r = await fetch('https://intervals.icu/api/v1/athlete/' + ATH + path, { headers: { authorization: 'Basic ' + Buffer.from('API_KEY:' + key).toString('base64') } });
  if (!r.ok) throw Object.assign(new Error(r.status === 401 || r.status === 403 ? 'intervals.icu did not accept the API key.' : 'intervals.icu error ' + r.status), { status: r.status });
  return r.json();
}
async function pullLive(force) {
  const key = await icuS().get('key');
  if (!key) return null;
  if (!force) { const c = await icuS().get('cache', { type: 'json' }); if (c && Date.now() - c.at < LIVE_MIN * 60e3) return c; }
  const today = ymd(new Date());
  const [well, acts, ev] = await Promise.all([
    icuGet(key, `/wellness?oldest=${addDays(today, -160)}&newest=${today}`),
    icuGet(key, `/activities?oldest=${addDays(today, -100)}&newest=${today}`),
    icuGet(key, `/events?oldest=${addDays(today, -30)}&newest=${addDays(today, 150)}&category=WORKOUT`),
  ]);
  const c = { at: Date.now(), today, well, acts, ev };
  await icuS().setJSON('cache', c);
  return c;
}
const r1 = (x, n = 1) => (x == null ? null : Math.round(x * 10 ** n) / 10 ** n);
const mean = (a) => a.reduce((s, x) => s + x, 0) / a.length;
function zs(vals, v) { vals = vals.filter((x) => x != null); if (v == null || vals.length < 14) return null; const m = mean(vals); const sd = Math.sqrt(mean(vals.map((x) => (x - m) ** 2))) || 1; return (v - m) / sd; }
const clamp = (x, a, b) => Math.max(a, Math.min(b, x));
const TYPE = { Run: 'Run', Ride: 'Ride', EBikeRide: 'E-bike', GravelRide: 'Ride', VirtualRide: 'Ride', Golf: 'Golf', Padel: 'Padel', Walk: 'Walk', WeightTraining: 'Strength' };
function merge(base, L) {
  const D = structuredClone(base);
  // wellness and Claude's readiness (same formula as the build script)
  let well = L.well.map((r) => ({ d: r.id, hrv: r.hrv ?? null, rhr: r.restingHR ?? null, sleep: r.sleepSecs ? r1(r.sleepSecs / 3600, 2) : null, ss: r.sleepScore ?? null, ctl: r1(r.ctl), atl: r1(r.atl), vo2: r.vo2max ?? null, steps: r.steps ?? null }));
  well.forEach((r, i) => {
    const prior = well.slice(Math.max(0, i - 60), i);
    const zh = zs(prior.map((p) => p.hrv), r.hrv), zr = zs(prior.map((p) => p.rhr), r.rhr), zz = zs(prior.map((p) => p.sleep), r.sleep);
    const tsb = r.ctl == null ? null : r.ctl - r.atl;
    if (zh == null || zr == null || zz == null) { r.ready = null; return; }
    const hp = clamp(8 * zh, -20, 20), rp = clamp(-6 * zr, -15, 15), sp = clamp(5 * zz, -12, 12), fp = clamp(0.4 * (tsb || 0), -10, 5);
    r.ready = Math.round(clamp(65 + hp + rp + sp + fp, 0, 100));
    r.drv = { hrv: Math.round(hp), rhr: Math.round(rp), sleep: Math.round(sp), form: Math.round(fp) };
    r.tsb = r1(tsb);
  });
  const withReady = well.filter((r) => r.ready != null);
  if (!withReady.length) return D;
  const last = withReady[withReady.length - 1], idx = well.indexOf(last), bw = well.slice(Math.max(0, idx - 60), idx);
  const bl = (k, n = 1) => { const v = bw.map((p) => p[k]).filter((x) => x != null); return v.length ? r1(mean(v), n) : null; };
  well = well.slice(-91);
  // carry VO2max forward on days the watch didn't send one
  let vo2 = null; for (const r of well) { if (r.vo2 != null) vo2 = r.vo2; }
  D.well = well;
  D.baseline = { hrv: bl('hrv'), rhr: bl('rhr'), sleep: bl('sleep', 2), ss: bl('ss') };
  D.today = { d: last.d, ready: last.ready, drv: last.drv, hrv: last.hrv, rhr: last.rhr, sleep: last.sleep, ss: last.ss, ctl: last.ctl, atl: last.atl, tsb: last.tsb, vo2: last.vo2 ?? vo2 };
  // activities: keep the Strava list from the last build, add anything newer from intervals.icu (Garmin)
  const full = L.acts.filter((x) => x.type);
  const byStrava = new Map(full.filter((x) => x.strava_id).map((x) => [String(x.strava_id), x]));
  D.acts.forEach((a) => { const x = byStrava.get(String(a.id)); if (x) { a.load = x.icu_training_load ?? a.load; a.hr = x.average_heartrate ?? a.hr; } });
  const lastKey = D.acts.length ? D.acts[D.acts.length - 1].d + D.acts[D.acts.length - 1].t : '';
  for (const x of full) {
    const d = x.start_date_local.slice(0, 10), t = x.start_date_local.slice(11, 16);
    if (d + t <= lastKey || D.acts.some((a) => String(a.id) === String(x.strava_id))) continue;
    const km = (x.distance || 0) / 1000;
    D.acts.push({ id: x.id, d, t, type: TYPE[x.type] || x.type, name: x.name, km: r1(km, 2), min: Math.round((x.moving_time || 0) / 60), load: x.icu_training_load ?? null, hr: x.average_heartrate ?? null, pace: x.type === 'Run' && km ? Math.round(x.moving_time / km) : null, src: 'Garmin via intervals.icu' });
  }
  const cut = addDays(L.today, -92);
  D.acts = D.acts.filter((a) => a.d >= cut).sort((a, b) => (a.d + a.t < b.d + b.t ? -1 : 1));
  const wk = {};
  for (const a of D.acts) {
    const dd = new Date(a.d + 'T12:00:00Z'), m = addDays(a.d, -((dd.getUTCDay() + 6) % 7));
    const W = (wk[m] ||= { run: 0, ride: 0, other: 0, load: 0, runs: 0 });
    if (a.type === 'Run') { W.run += a.km; W.runs++; } else if (a.type === 'Ride' || a.type === 'E-bike') W.ride += a.km; else W.other += a.min / 60;
    W.load += a.load || 0;
  }
  D.weeks = Object.keys(wk).sort().map((k) => ({ w: k, run: r1(wk[k].run), ride: r1(wk[k].ride), other: r1(wk[k].other), load: wk[k].load, runs: wk[k].runs }));
  const sp = {}; for (const a of D.acts) sp[a.type] = (sp[a.type] || 0) + a.min / 60;
  D.split = Object.fromEntries(Object.entries(sp).sort((a, b) => b[1] - a[1]).map(([k, v]) => [k, r1(v)]));
  // history (Analyse, pace trend, training bands): add runs newer than the Garmin export
  const lastHist = D.hist.length ? D.hist[D.hist.length - 1][0] : '';
  for (const x of full.filter((y) => y.type === 'Run' && y.distance > 500).sort((a, b) => (a.start_date_local < b.start_date_local ? -1 : 1))) {
    const d = x.start_date_local.slice(0, 10); if (d <= lastHist) continue;
    D.hist.push([d, r1(x.distance / 1000, 2), x.moving_time || 0, x.average_heartrate ?? null, x.total_elevation_gain != null ? Math.round(x.total_elevation_gain) : null, x.name || 'Run',
      x.average_cadence ? Math.round(x.average_cadence * 2) : null, x.average_stride != null ? r1(x.average_stride, 2) : null, x.average_stance_time != null ? Math.round(x.average_stance_time) : null,
      x.average_vertical_oscillation != null ? r1(x.average_vertical_oscillation / 10) : null, null, null, null, x.icu_average_watts ?? null, null, x.max_heartrate ?? null, null]);
  }
  // plan from the intervals.icu calendar (BackStraight pushes workouts there)
  if (L.ev && L.ev.length) {
    const plan = L.ev.map((e) => ({ d: e.start_date_local.slice(0, 10), name: (e.name || '').replace(/×/g, 'x').replace(/—/g, '-'), km: r1((e.distance || 0) / 1000), desc: (e.description || '').slice(0, 400) }));
    const keep = D.plan.filter((p) => p.d < addDays(L.today, -30));
    D.plan = keep.concat(plan).sort((a, b) => (a.d < b.d ? -1 : 1));
  }
  // newest run card
  const runs = D.acts.filter((a) => a.type === 'Run');
  const lr = runs[runs.length - 1];
  if (lr && lr.d > D.lastRun.d) {
    const mm = (s) => `${Math.floor(s / 60)}:${String(Math.round(s % 60)).padStart(2, '0')}`;
    D.lastRun = { name: lr.name, d: lr.d, km: lr.km, time: mm(lr.min * 60), pace: lr.pace ? mm(lr.pace) : '', cad: null, hr: lr.hr, note: '', prs: null, route: null, trimmed: 0, src: 'Garmin via intervals.icu' };
  }
  // coach notes that quote today's numbers are rewritten from the fresh data
  if (last.d !== base.today.d) {
    const B = D.baseline, T = D.today;
    const rd = T.ready >= 70 ? 'good to train as planned' : T.ready >= 57 ? 'fine for the planned session, keep easy days easy' : 'a day to back off: run the session by feel or swap it for easy miles';
    const todayPlan = D.plan.find((p) => p.d === L.today);
    D.coach.today = `Readiness is ${T.ready} (your normal is about 65), so it's ${rd}. ${todayPlan ? 'Today: ' + todayPlan.name + '.' : 'Nothing planned today.'}`;
    const hrvTxt = T.hrv == null || B.hrv == null ? '' : T.hrv >= B.hrv ? `HRV (${Math.round(T.hrv)} ms) is at or above your ${B.hrv} ms baseline.` : `HRV (${Math.round(T.hrv)} ms) is below your ${B.hrv} ms baseline.`;
    const slTxt = T.sleep == null || B.sleep == null ? '' : ` Sleep was ${T.sleep.toFixed(1)} h against your ${B.sleep.toFixed(1)} h norm.`;
    const rhTxt = T.rhr == null || B.rhr == null ? '' : ` Resting HR is ${T.rhr} bpm (normal ${B.rhr}).`;
    D.coach.health = (hrvTxt + slTxt + rhTxt).trim() || D.coach.health;
  }
  D.pulled = L.today;
  D.live = { at: L.at, src: 'intervals.icu' };
  return D;
}

export default async (req) => {
  if (!secret() || !process.env.SETUP_CODE) return json({ error: 'Server not configured' }, 500);
  const url = new URL(req.url), route = url.pathname.replace(/^\/api\//, '');
  const rpID = url.hostname, origin = url.origin, ck = cookies(req);
  const body = req.method === 'POST' ? await req.json().catch(() => ({})) : {};

  if (route === 'data') {
    if (readSigned(ck.sess) !== 'ok') return json({ error: 'locked' }, 401);
    try { const L = await pullLive(false); if (L) return json(merge(data, L)); }
    catch (e) { return json({ ...data, liveError: e.message }); }
    return json({ ...data, liveOff: true });
  }
  if (route === 'refresh') {
    if (readSigned(ck.sess) !== 'ok') return json({ error: 'locked' }, 401);
    if (req.method !== 'POST') return json({ error: 'POST only' }, 405);
    try { const L = await pullLive(true); if (!L) return json({ error: 'Live sync is not connected yet.' }, 409); return json({ ok: true, latest: L.well.filter((r) => r.hrv != null || r.sleepSecs != null).map((r) => r.id).pop() }); }
    catch (e) { return json({ error: e.message }, e.status === 401 || e.status === 403 ? 400 : 502); }
  }
  if (route === 'icu/key') {
    if (readSigned(ck.sess) !== 'ok') return json({ error: 'locked' }, 401);
    if (req.method !== 'POST') return json({ error: 'POST only' }, 405);
    const key = String(body.key || '').trim();
    if (!/^[A-Za-z0-9]{10,80}$/.test(key)) return json({ error: 'That does not look like an intervals.icu API key.' }, 400);
    try { await icuGet(key, '/wellness?oldest=' + addDays(ymd(new Date()), -1)); } catch (e) { return json({ error: e.message }, 400); }
    await icuS().set('key', key); await icuS().delete('cache');
    return json({ ok: true });
  }
  if (route === 'status') {
    return json({ unlocked: readSigned(ck.sess) === 'ok', devices: (await creds()).length });
  }
  if (route === 'logout') return json({ ok: true }, 200, { 'set-cookie': cookie('sess', '', 0) });


  if (route === 'seg') {
    if (readSigned(ck.sess) !== 'ok') return json({ error: 'locked' }, 401);
    const d = url.searchParams.get('d') || '', km = +url.searchParams.get('km') || 0;
    const c = (segs[d] || []).filter((x) => Math.abs(x[0] - km) <= Math.max(0.3, km * 0.05)).sort((a, b) => Math.abs(a[0] - km) - Math.abs(b[0] - km))[0];
    if (!c) {
      const key = await icuS().get('key');
      if (!key) return json({ error: 'No second-by-second file for this run yet. Turn on live sync at the top of the page.' }, 404);
      try {
        const list = await icuGet(key, `/activities?oldest=${d}&newest=${d}`);
        const run = list.filter((x) => x.type === 'Run' && x.distance).sort((a, b) => Math.abs(a.distance / 1000 - km) - Math.abs(b.distance / 1000 - km))[0];
        if (!run) return json({ error: 'intervals.icu has no run on this day.' }, 404);
        const ck2 = 'seg/' + run.id, hit = await icuS().get(ck2, { type: 'json' });
        if (hit) return json(hit);
        const r = await fetch(`https://intervals.icu/api/v1/activity/${run.id}/streams?types=time,distance,heartrate,altitude`, { headers: { authorization: 'Basic ' + Buffer.from('API_KEY:' + key).toString('base64') } });
        if (!r.ok) return json({ error: 'intervals.icu would not send the detail for this run (' + r.status + ').' }, 502);
        const raw = await r.json(), S = {};
        for (const x of Array.isArray(raw) ? raw : Object.entries(raw).map(([type, data]) => ({ type, data }))) S[x.type] = x.data;
        if (!S.time || !S.distance) return json({ error: 'This run has no distance stream in intervals.icu.' }, 404);
        const T = [], Dd = [], H = [], A = [];
        S.time.forEach((tt, i) => { const dv = S.distance[i]; if (tt == null || dv == null) return; T.push(tt); Dd.push(Math.max(dv, Dd.length ? Dd[Dd.length - 1] : 0)); H.push(S.heartrate ? S.heartrate[i] || 0 : 0); A.push(S.altitude ? S.altitude[i] ?? 0 : 0); });
        if (Dd.length < 30) return json({ error: 'Not enough detail in this run.' }, 404);
        const out = { d, km: Math.round(Dd[Dd.length - 1] / 10) / 100, alt0: A[0] || 0, seg: despike(segments(Dd, T, S.heartrate ? H : null, S.altitude ? A : null)), src: 'intervals.icu' };
        await icuS().setJSON(ck2, out);
        return json(out);
      } catch (e) { return json({ error: e.message }, 502); }
    }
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
    const opts = await generateAuthenticationOptions({ rpID, userVerification: 'required', allowCredentials: list.map((c) => ({ id: c.id, transports: [...new Set([...(c.transports || []), 'hybrid', 'internal'])] })) });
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
