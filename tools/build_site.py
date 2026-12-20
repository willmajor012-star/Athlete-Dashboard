"""Build the Netlify page from the shared template: no data in the page, passkey lock screen added."""
import sys, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
tpl = pathlib.Path(sys.argv[1]).read_text()
head_extra = '''<meta name="robots" content="noindex, nofollow">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="Training">
<meta name="theme-color" content="#121314">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icon-512.png">
<style>[hidden]{display:none!important}</style>
'''
lock = '''<div class="lock" id="lock" hidden>
 <div class="box">
  <div class="badge" style="margin:0 auto 6px;width:56px;height:56px;font-size:20px;border-radius:16px" aria-hidden="true"></div>
  <h1 style="font-size:28px;margin:0">Training dashboard</h1>
  <p class="purpose" id="lockMsg">Unlock with Face ID or your fingerprint.</p>
  <button class="btn" id="unlockBtn" type="button">Unlock</button>
  <form id="setupForm" hidden style="width:100%;display:flex;flex-direction:column;gap:10px">
   <input id="setupCode" autocomplete="off" autocapitalize="characters" placeholder="Setup code" aria-label="Setup code">
   <button class="btn" type="submit">Set up Face ID on this device</button>
  </form>
  <button class="alt" id="setupLink" type="button">Set up this device</button>
 </div>
</div>
'''
gate = '''<script src="/webauthn-13.2.2.umd.min.js"></script>
<script>
{
const $=s=>document.querySelector(s),lock=$('#lock'),msg=$('#lockMsg');
const say=t=>msg.textContent=t;
async function post(u,b){const r=await fetch(u,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b||{}),credentials:'same-origin'});const j=await r.json().catch(()=>({}));if(!r.ok)throw Object.assign(new Error(j.error||'Something went wrong'),{status:r.status});return j}
async function load(){const r=await fetch('/api/data',{credentials:'same-origin',cache:'no-store'});if(r.ok){lock.hidden=true;boot(await r.json());return true}return false}
async function unlock(){try{say('Waiting for Face ID or fingerprint...');const o=await post('/api/login/options');const a=await SimpleWebAuthnBrowser.startAuthentication({optionsJSON:o});await post('/api/login/verify',a);if(!await load())say('Unlocked, but the data did not load. Try again.')}catch(e){if(e.status===409){say('No device set up yet. Enter your setup code.');$('#setupForm').hidden=false;$('#unlockBtn').hidden=true}else say(e.name==='NotAllowedError'?'Cancelled. Tap Unlock to try again.':e.message)}}
async function setup(ev){ev.preventDefault();try{say('Checking code...');const o=await post('/api/register/options',{code:$('#setupCode').value});say('Confirm with Face ID or fingerprint...');const a=await SimpleWebAuthnBrowser.startRegistration({optionsJSON:o});await post('/api/register/verify',a);$('#setupCode').value='';if(!await load())say('Set up, but the data did not load. Tap Unlock.')}catch(e){say(e.name==='InvalidStateError'?'This device is already set up. Tap Unlock.':e.name==='NotAllowedError'?'Cancelled. Try again.':e.message)}}
$('#unlockBtn').onclick=unlock;$('#setupForm').onsubmit=setup;$('#setupLink').onclick=()=>{$('#setupForm').hidden=false;$('#setupLink').hidden=true;$('#setupCode').focus()};
load().then(ok=>{if(!ok){lock.hidden=false;if(!window.PublicKeyCredential)say('This browser does not support Face ID or fingerprint sign-in.')}}).catch(()=>{lock.hidden=false;say('Could not reach the server. Check your connection.')});
}
</script>
'''
t = tpl.replace('<link rel="preconnect" href="https://fonts.googleapis.com">', head_extra + '<link rel="preconnect" href="https://fonts.googleapis.com">', 1)
t = t.replace('window.DATA = __DATA__;', 'window.DATA = null; /* loaded from /api/data after unlock */')
t = t.replace('<main id="app"', lock + '<main id="app"', 1)
i = t.rindex('</body>')
t = t[:i] + gate + t[i:]
(root / 'public' / 'index.html').write_text(t)
print('built', len(t))
