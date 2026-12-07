const $ = id => document.getElementById(id);
let state = {}, signedIn = false, busy = false;
const decode = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const encode = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
function message(text, error = false) { $('status').textContent = text; $('status').classList.toggle('error', error); }
async function post(path, body) {
  const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const result = await r.json();
  if (!r.ok) throw Error(result.detail || 'This action could not be completed.');
  return result;
}
function render() {
  const hardware = state.mode === 'hardware', key = state.hardware || {};
  const needsSetup = hardware && !key.bundle_ready, connected = hardware && key.connected;
  $('mode-notice').classList.toggle('warning', !hardware || !connected || needsSetup || key.state === 'other_app_active');
  $('mode-notice').textContent = !state.mode ? 'Checking the connected key…' : !hardware ? 'Simulation mode — the workload uses a software key. USB hardware protection is not active.' : !connected ? 'Ankhor is unavailable. Connect the key and start the local key service, then refresh.' : key.state === 'other_app_active' ? 'Another Ankhor application is active. Close it before continuing.' : needsSetup ? 'Your Ankhor key is connected. Complete setup to enable hardware-backed access.' : 'Hardware mode — a connected Ankhor key is required for every calculation.';
  $('device-dot').classList.toggle('connected', !!connected);
  $('device-label').textContent = connected ? `Ankhor key · firmware ${key.firmware}` : hardware ? 'Key unavailable' : state.mode ? 'Software simulation' : 'Checking key';
  $('account-title').textContent = signedIn ? 'You’re signed in' : needsSetup ? key.pin_configured ? 'Prepare your key' : 'Create your password' : state.enrolled ? 'Welcome back' : 'Set up your sign-in';
  $('account-description').textContent = signedIn ? 'Your protected workload is ready.' : needsSetup ? key.pin_configured ? 'Use the BYO password already set on this key.' : 'Choose a password for your Ankhor key, then add security-key verification.' : state.enrolled ? 'Enter your password, then confirm with your security key.' : 'Enter your BYO password and register a security key.';
  if (!hardware && !signedIn) $('account-description').textContent = 'Test WebAuthn sign-in. This mode does not verify a BYO password.';
  $('setup-details').hidden = signedIn || (!needsSetup && state.enrolled);
  $('password-fields').hidden = !hardware;
  $('password').required = hardware && !signedIn;
  $('password').autocomplete = needsSetup && !key.pin_configured ? 'new-password' : 'current-password';
  $('confirm-fields').hidden = !needsSetup;
  $('confirm-password').required = needsSetup && !signedIn;
  $('setup-consent').required = needsSetup && !signedIn;
  $('continue').textContent = needsSetup ? 'Prepare key and continue' : state.enrolled ? 'Continue with security key' : 'Register security key';
  $('continue').disabled = busy || !state.mode || (hardware && (!connected || key.state === 'other_app_active'));
  $('access-form').hidden = signedIn;
  $('signed-in').hidden = !signedIn;
  document.querySelector('.session-message').textContent = hardware ? 'Password verified. Security key confirmed.' : 'Security key confirmed. The workload uses a software key.';
  $('compute').disabled = busy || !signedIn;
  $('access-state').textContent = signedIn ? 'VERIFIED' : 'LOCKED';
  $('workload-state').textContent = signedIn ? 'READY' : 'LOCKED';
  for (const id of ['access-state','workload-state']) $(id).classList.toggle('active', signedIn);
  for (const id of ['step-password','step-fido','step-access']) $(id).classList.toggle('done', signedIn);
  $('step-password').hidden = !hardware;
  $('open-reset').disabled = busy || !state.reset_available;
  $('logout').disabled = busy;
}
async function refresh() {
  const response = await fetch('/demo/status');
  if (!response.ok) throw Error('Could not check the demo. Refresh to try again.');
  state = await response.json(); signedIn = !!state.authenticated; render();
}
async function ceremony(kind) {
  const begin = await post(`/auth/${kind}/begin`, {enrollment_token:$('setup-code').value.trim()});
  const p = begin.options.publicKey; p.challenge = decode(p.challenge);
  if (p.user) p.user.id = decode(p.user.id);
  for (const c of [...(p.allowCredentials || []), ...(p.excludeCredentials || [])]) c.id = decode(c.id);
  message('Confirm with your security key in the browser prompt.');
  const cred = kind === 'register' ? await navigator.credentials.create({publicKey:p}) : await navigator.credentials.get({publicKey:p});
  if (!cred) throw Error('Security-key verification was cancelled.');
  const out = {id:cred.id, rawId:encode(cred.rawId), type:cred.type, clientExtensionResults:cred.getClientExtensionResults(), response:{clientDataJSON:encode(cred.response.clientDataJSON)}};
  if (kind === 'register') { out.response.attestationObject = encode(cred.response.attestationObject); out.response.transports = cred.response.getTransports?.() || []; }
  else { out.response.authenticatorData = encode(cred.response.authenticatorData); out.response.signature = encode(cred.response.signature); out.response.userHandle = cred.response.userHandle ? encode(cred.response.userHandle) : null; }
  await post(`/auth/${kind}/complete`, {transaction:begin.transaction, credential:out});
  $('setup-code').value = '';
}
async function action(fn) {
  if (busy) return;
  busy = true; render();
  try { await fn(); } catch (e) { message(e.name === 'NotAllowedError' ? 'Security-key verification was cancelled or timed out. Enter your password to try again.' : e.message, true); }
  finally { busy = false; render(); }
}
$('access-form').onsubmit = e => { e.preventDefault(); action(async () => {
  const hardware = state.mode === 'hardware', needsSetup = hardware && !state.hardware?.bundle_ready;
  let password = $('password').value;
  try {
    if ((!state.enrolled || needsSetup) && !$('setup-code').value.trim()) { $('setup-details').open = true; $('setup-code').focus(); throw Error('Enter the first-time setup code supplied by the demo operator.'); }
    if (needsSetup) {
      if (!$('setup-consent').checked) throw Error('Confirm key setup before continuing.');
      if (password !== $('confirm-password').value) throw Error('The passwords do not match.');
      const size = new TextEncoder().encode(password).length;
      if ((!state.hardware.pin_configured && size < 8) || size > 32) throw Error('Choose a password between 8 and 32 UTF-8 bytes.');
      message('Preparing your key. Press and release the Ankhor button when it requests confirmation.');
      const prepared = await post('/demo/setup', {enrollment_token:$('setup-code').value.trim(), pin:password, confirm_pin:$('confirm-password').value, initialize:true});
      if (prepared.reconnect_required) {
        state.hardware.connected = false;
        message('Your BYO password is set. Unplug and reconnect the Ankhor key, click Refresh, then enter that same password to finish setup.');
        return;
      }
      await refresh();
    }
    if (hardware) {
      message('Checking your password with Ankhor…');
      await post('/auth/password', {pin:password});
      $('step-password').classList.add('done');
    }
    password = ''; $('password').value = ''; $('confirm-password').value = '';
    const kind = state.enrolled ? 'authenticate' : 'register';
    await ceremony(kind);
    await refresh();
    message(kind === 'register' ? 'Security key registered. Sign in with your password and security key to continue.' : 'You’re signed in. Try the calculation.');
  } finally { password = ''; $('password').value = ''; $('confirm-password').value = ''; }
}); };
$('compute-form').onsubmit = e => { e.preventDefault(); action(async () => {
  message('Unlocking the workload with your key…');
  const answer = await post('/api/compute', {value:Number($('value').value)});
  $('result').textContent = String(answer.result);
  $('result-caption').textContent = state.mode === 'hardware' ? 'Completed with Ankhor hardware authorization.' : 'Completed using a simulated software key.';
  message('Calculation complete.');
}); };
$('logout').onclick = () => action(async () => { await post('/auth/logout', {}); signedIn = false; $('result').textContent = '—'; $('result-caption').textContent = 'Sign in to run the workload.'; await refresh(); message('You’re signed out.'); });
$('refresh').onclick = () => action(async () => { await refresh(); message('Key status updated.'); });
$('open-reset').onclick = () => { $('reset-dialog').showModal(); };
$('close-reset').onclick = () => $('reset-dialog').close();
$('reset-dialog').addEventListener('close', () => { $('new-code').value = ''; $('reset-code').value = ''; $('reset-confirmation').value = ''; $('reset-success').hidden = true; $('reset-form').hidden = false; $('reset-status').textContent = ''; });
$('reset-form').onsubmit = async e => {
  e.preventDefault(); $('reset-submit').disabled = true; $('close-reset').disabled = true;
  $('reset-status').textContent = 'Creating a new setup code with Ankhor…';
  try {
    const result = await post('/demo/reset', {enrollment_token:$('reset-code').value.trim(), confirmation:$('reset-confirmation').value});
    $('reset-code').value = ''; $('setup-code').value = ''; $('reset-form').hidden = true;
    $('new-code').value = result.token; $('reset-success').hidden = false;
    $('reset-status').textContent = 'Save this code before closing.';
    signedIn = false; $('result').textContent = '—'; await refresh(); message('Demo reset. Your BYO password is unchanged.');
  } catch (err) { $('reset-status').textContent = err.message; }
  finally { $('reset-submit').disabled = false; $('close-reset').disabled = false; }
};
$('reset-dialog').addEventListener('cancel', e => { if ($('reset-submit').disabled) e.preventDefault(); });
$('save-code').onclick = () => { const url = URL.createObjectURL(new Blob([$('new-code').value], {type:'text/plain'})); const a = document.createElement('a'); a.href = url; a.download = 'ankhor-setup-code.txt'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); };
refresh().catch(e => message(e.message, true));
