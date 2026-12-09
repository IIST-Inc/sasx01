const $ = id => document.getElementById(id);
let state = {}, signedIn = false, busy = false;
let refreshSequence = 0;
let licenseReport = null;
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
  const connected = hardware && key.connected;
  const needsSetup = connected && !key.manufacturer_bound && (key.pin_configured === false || !key.bundle_ready);
  const needsNewPin = needsSetup && key.pin_configured === false;
  const reconnect = key.state === 'reconnect_required';
  const recoveryRequired = key.manufacturer_bound && key.state === 'licensed_key_required';
  $('fido-options').hidden = !state.mode || state.enrolled || signedIn || needsNewPin || recoveryRequired || (hardware && !connected);
  $('require-fido-verification').disabled = busy || state.enrolled || signedIn;
  $('mode-notice').classList.toggle('warning', !hardware || !connected || needsSetup || recoveryRequired || key.state === 'other_app_active');
  $('mode-notice').textContent = !state.mode ? 'Checking the demo.' : !hardware ? 'Simulation mode. USB hardware protection is not active.' : key.message || (!connected ? 'Connect your Ankhor key, then click Refresh. Reset demo works without the key.' : key.state === 'other_app_active' ? 'Close the other Ankhor application, reconnect the key and click Refresh.' : needsSetup ? 'Your key is connected. Prepare the demo using the setup form below.' : 'Your key is connected and the protected workload is ready.');
  $('reconnect-guide').hidden = !reconnect;
  $('device-dot').classList.toggle('connected', !!connected);
  $('device-label').textContent = connected ? `Ankhor key · firmware ${key.firmware}` : hardware ? 'Key unavailable' : state.mode ? 'Software simulation' : 'Checking key';
  $('account-title').textContent = hardware && !connected ? 'Connect your key' : signedIn ? 'You are signed in' : needsSetup ? needsNewPin ? 'Create your BYO PIN' : 'Finish demo setup' : state.enrolled ? 'Welcome back' : 'Set up your sign in';
  $('account-description').textContent = signedIn ? 'Your protected workload is ready.' : needsSetup ? needsNewPin ? 'Step 1 of 2. Create your PIN, then reconnect the key when prompted.' : 'Step 2 of 2. Your BYO PIN is already set. Enter that same PIN to prepare the workload and continue with security key verification.' : state.enrolled ? 'Enter your BYO PIN, then confirm with your security key.' : 'Enter your existing BYO PIN and register a security key.';
  if (!hardware && !signedIn) $('account-description').textContent = 'Test WebAuthn sign-in. This mode does not verify a BYO password.';
  $('setup-details').hidden = signedIn || (!needsSetup && state.enrolled);
  $('password-fields').hidden = !hardware;
  $('password').required = hardware && !signedIn;
  $('password').autocomplete = needsNewPin ? 'new-password' : 'current-password';
  $('password-label').textContent = needsNewPin ? 'New BYO PIN' : 'Existing BYO PIN';
  $('confirm-fields').hidden = !needsSetup;
  $('new-pin-fields').hidden = !needsNewPin;
  $('confirm-password').required = needsNewPin && !signedIn;
  $('setup-code-help').textContent = needsSetup && !needsNewPin ? 'Use the same setup code as before reconnecting. It authorizes preparing the demo and does not create another PIN.' : 'Use the setup code supplied by the person running this demo. It is needed for setup or reset.';
  $('setup-consent-text').textContent = needsNewPin ? 'Create the PIN I chose. I will touch and release the key when requested, then reconnect it.' : 'Prepare the encrypted workload with my existing PIN. Create a signing key in the selected empty slot if needed.';
  $('setup-consent').required = needsSetup && !signedIn;
  $('continue').textContent = needsSetup ? needsNewPin ? 'Create PIN' : 'Prepare workload and continue' : state.enrolled ? 'Continue with security key' : 'Register security key';
  $('continue').disabled = busy || !state.mode || (hardware && (!connected || key.state === 'other_app_active' || key.state === 'licensed_key_required'));
  $('access-form').hidden = signedIn;
  $('signed-in').hidden = !signedIn;
  document.querySelector('.session-message').textContent = hardware ? 'Password verified. Security key confirmed.' : 'Security key confirmed. The workload uses a software key.';
  $('compute').disabled = busy || !signedIn || (hardware && !connected) || (key.manufacturer_bound && !licenseReport);
  $('license-panel').hidden = !key.manufacturer_bound;
  $('image-uid').textContent = key.image_uid || licenseReport?.image_uid || 'Not available';
  $('license-proof').textContent = licenseReport ? `Licensed key verified. ${licenseReport.algorithm}. Last check ${new Date(licenseReport.verified_at * 1000).toLocaleTimeString()}.` : 'Sign in to verify the signed license and the original key.';
  $('license-key').textContent = licenseReport?.device_fingerprint || 'Waiting for proof';
  $('license-mac').textContent = key.host_mac || 'No MAC restriction';
  $('open-recovery').hidden = !key.manufacturer_bound;
  $('open-recovery').disabled = busy;
  if (recoveryRequired) {
    $('account-title').textContent = 'Manufacturer recovery required';
    $('account-description').textContent = 'This key has no BYO PIN. If BYO was reset, its licensed identity was erased. A new PIN or browser registration cannot restore that identity. Use Manufacturer recovery below to request a replacement licensed image.';
    $('continue').textContent = 'Recovery required';
    $('setup-details').hidden = true;
    $('password-fields').hidden = true;
    $('password').required = false;
    $('license-proof').textContent = 'Registration is locked. Use Manufacturer recovery with the original key. FIDO2 does not need to be reset.';
    $('open-byo-reset').disabled = true;
  }
  $('access-state').textContent = signedIn ? 'VERIFIED' : 'LOCKED';
  $('workload-state').textContent = signedIn ? 'READY' : 'LOCKED';
  for (const id of ['access-state','workload-state']) $(id).classList.toggle('active', signedIn);
  for (const id of ['step-password','step-fido','step-access']) $(id).classList.toggle('done', signedIn);
  $('step-password').hidden = !hardware;
  $('open-reset').disabled = busy || !state.reset_available;
  $('open-change-pin').hidden = !hardware || !signedIn;
  $('open-change-pin').disabled = busy || !connected;
  $('open-byo-reset').hidden = !hardware;
  $('open-byo-reset').disabled = busy || !connected || !state.reset_available || recoveryRequired || key.state === 'other_app_active';
  $('refresh').disabled = busy;
  $('refresh').textContent = reconnect ? 'Refresh after reconnect' : 'Refresh';
  $('logout').disabled = busy;
}
async function refresh(checkHardware = true) {
  const sequence = ++refreshSequence;
  const response = await fetch(`/demo/status?check_hardware=${checkHardware}`);
  if (!response.ok) throw Error('Could not check the demo. Refresh to try again.');
  const next = await response.json();
  if (sequence !== refreshSequence) return;
  state = {...next, hardware:next.hardware || state.hardware}; signedIn = !!state.authenticated; render();
  if (signedIn && state.mode === 'hardware') await checkLicense();
  else licenseReport = null;
}
async function checkLicense() {
  try {
    const report = await post('/demo/license', {});
    if (report.verified !== true || report.simulated !== false) throw Error('The licensed Ankhor key could not be verified.');
    licenseReport = report;
  } catch (error) {
    licenseReport = null; signedIn = false; state.authenticated = false;
    throw error;
  } finally { render(); }
}
function requireReconnect(text) {
  signedIn = false;
  licenseReport = null;
  state.authenticated = false;
  state.hardware = {...state.hardware, connected:false, bundle_ready:false, state:'reconnect_required', message:text};
  message(text); render();
}
async function ceremony(kind) {
  const body = {enrollment_token:$('setup-code').value.trim()};
  if (kind === 'register') body.require_user_verification = $('require-fido-verification').checked;
  const begin = await post(`/auth/${kind}/begin`, body);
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
  try { await fn(); } catch (e) {
    if (e.message.includes('Unplug the Ankhor key')) requireReconnect(e.message);
    if (e.message.includes('This key has no BYO PIN')) {
      signedIn = false;
      state.hardware = {...state.hardware, pin_configured:false, bundle_ready:false, state:'pin_not_set', message:e.message};
    }
    message(e.name === 'NotAllowedError' ? 'Security key verification was cancelled or timed out. Enter your known BYO PIN to begin again.' : e.message, true);
  }
  finally { busy = false; render(); }
}
$('access-form').onsubmit = e => { e.preventDefault(); action(async () => {
  const hardware = state.mode === 'hardware', needsSetup = hardware && !state.hardware?.manufacturer_bound && (state.hardware?.pin_configured === false || !state.hardware?.bundle_ready);
  const needsNewPin = needsSetup && state.hardware?.pin_configured === false;
  let password = $('password').value;
  try {
    if ((!state.enrolled || needsSetup) && !$('setup-code').value.trim()) { $('setup-details').open = true; $('setup-code').focus(); throw Error('Enter the first-time setup code supplied by the demo operator.'); }
    if (needsSetup) {
      if (!$('setup-consent').checked) throw Error('Confirm key setup before continuing.');
      if (needsNewPin && password !== $('confirm-password').value) throw Error('The new PINs do not match.');
      const size = new TextEncoder().encode(password).length;
      if ((needsNewPin && size < 8) || size < 1 || size > 32) throw Error(needsNewPin ? 'Choose a PIN containing 8 to 32 UTF8 bytes.' : 'Enter your existing BYO PIN.');
      message(needsNewPin ? 'Creating your BYO PIN. Touch and release the key when requested.' : 'Preparing the workload with your existing PIN. Touch and release the key if requested.');
      const prepared = await post('/demo/setup', {enrollment_token:$('setup-code').value.trim(), pin:password, confirm_pin:needsNewPin ? $('confirm-password').value : password, initialize:true});
      if (prepared.reconnect_required) {
        requireReconnect('Your BYO PIN was created. Unplug the Ankhor key, plug it back in, then click Refresh. Enter that same PIN to finish preparing the workload.');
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
$('refresh').onclick = () => action(async () => { await refresh(); message(state.hardware?.message || 'Key status updated. Continue using the form above.'); });
$('open-reset').onclick = () => { $('reset-dialog').showModal(); };
$('close-reset').onclick = () => $('reset-dialog').close();
$('reset-dialog').addEventListener('close', () => { $('reset-code').value = ''; $('reset-confirmation').value = ''; $('reset-success').hidden = true; $('reset-form').hidden = false; $('reset-status').textContent = ''; });
$('reset-form').onsubmit = async e => {
  e.preventDefault(); if (busy) return; busy = true; render(); $('reset-submit').disabled = true; $('close-reset').disabled = true;
  $('reset-status').textContent = 'Clearing the local demo. No USB key operation is needed.';
  try {
    await post('/demo/reset', {enrollment_token:$('reset-code').value.trim(), confirmation:$('reset-confirmation').value});
    $('reset-code').value = ''; $('setup-code').value = ''; $('reset-form').hidden = true;
    $('reset-success').hidden = false;
    $('reset-status').textContent = 'Reset complete. Keep using the original setup code.';
    signedIn = false; state.hardware = {...state.hardware, bundle_ready:false}; $('result').textContent = '';
    $('password').value = ''; $('confirm-password').value = ''; $('setup-consent').checked = false;
    await refresh(false); message('Demo cleared. Your original setup code and USB key are unchanged. Connect the key and click Refresh to start again.');
  } catch (err) { $('reset-status').textContent = err.message; }
  finally { busy = false; render(); $('reset-submit').disabled = false; $('close-reset').disabled = false; }
};
$('reset-dialog').addEventListener('cancel', e => { if ($('reset-submit').disabled) e.preventDefault(); });
for (const kind of ['change-pin', 'byo-reset']) {
  $(`open-${kind}`).onclick = () => $(`${kind}-dialog`).showModal();
  $(`close-${kind}`).onclick = () => $(`${kind}-dialog`).close();
  $(`${kind}-dialog`).addEventListener('close', () => { $(`${kind}-form`).reset(); $(`${kind}-status`).textContent = ''; });
  $(`${kind}-dialog`).addEventListener('cancel', e => { if (busy) e.preventDefault(); });
}
$('change-pin-form').onsubmit = async e => {
  e.preventDefault(); if (busy) return; busy = true; render();
  $('change-pin-submit').disabled = true; $('close-change-pin').disabled = true;
  $('change-pin-status').textContent = 'Touch and release the key when its light requests confirmation. Keep it connected until the result appears.';
  try {
    if ($('new-pin').value !== $('confirm-new-pin').value) throw Error('The new PINs do not match.');
    const size = new TextEncoder().encode($('new-pin').value).length;
    if (size < 8 || size > 32) throw Error('Choose a new PIN containing 8 to 32 UTF8 bytes.');
    const changed = await post('/demo/change-pin', {old_pin:$('old-pin').value, new_pin:$('new-pin').value, confirm_pin:$('confirm-new-pin').value});
    $('change-pin-dialog').close();
    requireReconnect(changed.binding_preserved ? 'Your BYO PIN changed and the licensed identity is preserved. Unplug the Ankhor key, plug it back in, then click Refresh and sign in with your new PIN. FIDO2 was not changed.' : 'Your BYO PIN changed. Unplug the Ankhor key, plug it back in, then click Refresh. Use the new PIN and original setup code to prepare the workload again, then sign in.');
  } catch (err) { if (err.message.includes('Unplug the Ankhor key')) requireReconnect(err.message); $('change-pin-status').textContent = err.message; }
  finally { $('change-pin-form').reset(); busy = false; render(); $('change-pin-submit').disabled = false; $('close-change-pin').disabled = false; }
};
$('byo-reset-form').onsubmit = async e => {
  e.preventDefault(); if (busy) return; busy = true; render();
  $('byo-reset-submit').disabled = true; $('close-byo-reset').disabled = true;
  $('byo-reset-status').textContent = 'Touch and release the key to approve erasing BYO. Keep it connected until the result appears.';
  try {
    await post('/demo/reset-byo', {enrollment_token:$('byo-reset-code').value.trim(), confirmation:$('byo-reset-confirmation').value});
    $('byo-reset-dialog').close(); state.enrolled = false;
    requireReconnect(state.hardware?.manufacturer_bound ? 'BYO was erased and this licensed identity is no longer available. Reconnect the key and use Manufacturer recovery. Creating a new PIN alone cannot unlock this image. FIDO2 was not changed.' : 'BYO was erased. Unplug the Ankhor key, plug it back in, then click Refresh. Use the original setup code to create a new BYO PIN.');
  } catch (err) { if (err.message.includes('Unplug the Ankhor key')) requireReconnect(err.message); $('byo-reset-status').textContent = err.message; }
  finally { $('byo-reset-form').reset(); busy = false; render(); $('byo-reset-submit').disabled = false; $('close-byo-reset').disabled = false; }
};
refresh(false).then(() => refresh()).catch(e => message(e.message, true));
setInterval(() => {
  if (signedIn && state.mode === 'hardware' && !busy && !document.hidden) action(checkLicense);
}, 10000);
$('open-recovery').onclick = () => $('recovery-dialog').showModal();
$('close-recovery').onclick = () => $('recovery-dialog').close();
$('recovery-dialog').addEventListener('close', () => { $('recovery-setup-code').value = ''; $('recovery-output').textContent = ''; });
$('recovery-form').onsubmit = e => { e.preventDefault(); action(async () => {
  $('recovery-output').textContent = '';
  try {
    const result = await post('/demo/recovery-code', {enrollment_token:$('recovery-setup-code').value.trim()});
    $('recovery-output').textContent = `Image ${result.image_uid}. Recovery code: ${result.code}. Send this current code to your manufacturer. It changes every 30 seconds.`;
    setTimeout(() => { $('recovery-output').textContent = 'Code hidden. Request a fresh code when the manufacturer is ready.'; }, 30000);
  } finally {
    $('recovery-setup-code').value = '';
    requireReconnect('Recovery uses the separate OTP application. Unplug the Ankhor key, reconnect it and click Refresh before signing in again. FIDO2 was not changed.');
  }
}); };
