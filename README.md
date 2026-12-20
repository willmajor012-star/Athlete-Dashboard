# Athlete dashboard

A personal 2027 training and health dashboard: readiness, HRV, sleep, training load, race plan and a coach's memory view.

- **Live site:** Netlify project `athlete-dashboard-2027`, locked with a passkey (Face ID / fingerprint).
- **Data is never committed here.** `netlify/functions/data/data.json` is git-ignored and uploaded only with each deploy. The page itself holds no numbers; the `api` function returns them after a passkey unlock.

## How it fits together

| Part | What it does |
|---|---|
| `src/template.html` | The whole dashboard UI (one file, inline CSS/JS, SVG and canvas charts). Expects `window.DATA`. |
| `tools/make_data.py` (kept private, not in this repo) | Builds the `DATA` object from intervals.icu, Strava and the BackStraight plan pulls. |
| `tools/build_site.py` | Turns the template into `public/index.html` with the lock screen and no embedded data. |
| `netlify/functions/api.mjs` | Passkey register/unlock (SimpleWebAuthn), session cookie, and `/api/data`. |

Netlify environment variables: `SETUP_CODE` (one-time code to add a device) and `SESSION_SECRET`.
Device keys are stored in Netlify Blobs (store `passkeys`). `POST /api/devices/reset` with the setup code forgets all devices.

## Refresh

Ask Claude in the project: "Refresh my dashboard". It re-pulls the data, rebuilds `data.json`, updates the Claude artifact and redeploys Netlify.
