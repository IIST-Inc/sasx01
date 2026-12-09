const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const root = path.join(__dirname, '../src/ankhor_secure/static');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
const code = fs.readFileSync(path.join(root, 'app.js'), 'utf8');

async function screen(snapshot) {
  const nodes = new Map();
  function element(id) {
    const listeners = {};
    return {id, value:'', textContent:'', hidden:false, disabled:false, checked:false,
      classList:{toggle(){}, add(){}},
      addEventListener(name, callback){ listeners[name] = callback; },
      showModal(){ this.open = true; },
      close(){ this.open = false; listeners.close?.(); },
      reset(){ for (const input of nodes.values()) if (input.id.includes('pin')) input.value = ''; },
      focus(){},
    };
  }
  for (const match of html.matchAll(/\bid="([^"]+)"/g)) nodes.set(match[1], element(match[1]));
  const requests = [];
  const intervals = [];
  const context = vm.createContext({TextEncoder, Uint8Array, atob, btoa, console,
    setInterval:fn => intervals.push(fn), setTimeout:() => 1,
    document:{getElementById:id => { assert(nodes.has(id), `Missing element ${id}`); return nodes.get(id); }, querySelector:() => element('message')},
    fetch:async (url, options) => {
      requests.push({url, options});
      const data = url === '/demo/license' ? {verified:true, simulated:false, algorithm:'P-256', verified_at:1} : options?.method === 'POST' ? {ok:true, reconnect_required:true} : snapshot;
      return {ok:true, json:async () => data};
    },
  });
  vm.runInContext(code, context);
  await new Promise(resolve => setImmediate(resolve));
  return {nodes, requests, context, intervals};
}

(async () => {
  const offline = await screen({mode:'hardware', reset_available:true, enrolled:true, authenticated:false, hardware:{connected:false, state:'service_unavailable'}});
  assert.equal(offline.nodes.get('open-reset').disabled, false);
  assert.equal(offline.nodes.get('continue').disabled, true);
  offline.requests.length = 0;
  offline.nodes.get('reset-code').value = 'original setup code';
  offline.nodes.get('reset-confirmation').value = 'RESET DEMO';
  await offline.nodes.get('reset-form').onsubmit({preventDefault(){}});
  assert.deepEqual(offline.requests.map(r => r.url), ['/demo/reset', '/demo/status?check_hardware=false']);
  assert.match(offline.nodes.get('reset-status').textContent, /original setup code/);

  const unset = await screen({mode:'hardware', reset_available:true, enrolled:true, hardware:{connected:true, pin_configured:false, bundle_ready:true}});
  assert.equal(unset.nodes.get('account-title').textContent, 'Create your BYO PIN');
  assert.equal(unset.nodes.get('confirm-fields').hidden, false);
  assert.equal(unset.nodes.get('continue').disabled, false);
  assert.equal(unset.nodes.get('new-pin-fields').hidden, false);
  assert.equal(unset.nodes.get('confirm-password').required, true);
  assert.equal(unset.nodes.get('password-label').textContent, 'New BYO PIN');

  const finishing = await screen({mode:'hardware', reset_available:true, enrolled:false, hardware:{connected:true, pin_configured:true, bundle_ready:false}});
  assert.equal(finishing.nodes.get('fido-options').hidden, false);
  assert.equal(finishing.nodes.get('require-fido-verification').checked, false);
  assert(!/<input[^>]*id="require-fido-verification"[^>]*\bchecked\b/.test(html));
  assert.equal(finishing.nodes.get('account-title').textContent, 'Finish demo setup');
  assert.equal(finishing.nodes.get('password-label').textContent, 'Existing BYO PIN');
  assert.equal(finishing.nodes.get('password').autocomplete, 'current-password');
  assert.equal(finishing.nodes.get('new-pin-fields').hidden, true);
  assert.equal(finishing.nodes.get('confirm-password').required, false);
  assert.match(finishing.nodes.get('setup-code-help').textContent, /same setup code/);
  finishing.nodes.get('password').value = 'existing PIN';
  finishing.nodes.get('setup-code').value = 'original setup code';
  finishing.nodes.get('setup-consent').checked = true;
  finishing.nodes.get('access-form').onsubmit({preventDefault(){}});
  await new Promise(resolve => setImmediate(resolve));
  const preparation = finishing.requests.find(r => r.url === '/demo/setup');
  assert(preparation, 'An existing PIN must not require the hidden confirmation field');
  assert.equal(JSON.parse(preparation.options.body).confirm_pin, 'existing PIN');

  const signed = await screen({mode:'hardware', reset_available:true, enrolled:true, authenticated:true, hardware:{connected:true, pin_configured:true, bundle_ready:true}});
  assert.equal(signed.nodes.get('fido-options').hidden, true);
  assert.equal(signed.nodes.get('open-change-pin').hidden, false);
  signed.nodes.get('old-pin').value = 'old PIN';
  signed.nodes.get('new-pin').value = 'new known PIN';
  signed.nodes.get('confirm-new-pin').value = 'new known PIN';
  await signed.nodes.get('change-pin-form').onsubmit({preventDefault(){}});
  assert.equal(signed.requests.filter(r => r.url === '/demo/change-pin').length, 1);
  assert.equal(signed.nodes.get('reconnect-guide').hidden, false);
  assert.equal(signed.nodes.get('continue').disabled, true);
  assert.equal(signed.nodes.get('old-pin').value, '');
  assert.match(signed.nodes.get('status').textContent, /new PIN and original setup code/);
  const licensed = await screen({mode:'hardware', reset_available:true, enrolled:false, authenticated:false, hardware:{connected:true, pin_configured:false, bundle_ready:true, manufacturer_bound:true, state:'licensed_key_required', image_uid:'a'.repeat(32)}});
  assert.equal(licensed.nodes.get('confirm-fields').hidden, true);
  assert.equal(licensed.nodes.get('continue').disabled, true);
  assert.equal(licensed.nodes.get('account-title').textContent, 'Manufacturer recovery required');
  assert.equal(licensed.nodes.get('continue').textContent, 'Recovery required');
  assert.equal(licensed.nodes.get('password-fields').hidden, true);
  assert.equal(licensed.nodes.get('open-recovery').disabled, false);
  assert.equal(licensed.nodes.get('open-byo-reset').disabled, true);
  assert.equal(licensed.nodes.get('license-panel').hidden, false);
  assert.equal(licensed.nodes.get('image-uid').textContent, 'a'.repeat(32));
  const active = await screen({mode:'hardware', reset_available:true, enrolled:true, authenticated:true, hardware:{connected:true, pin_configured:true, bundle_ready:true, manufacturer_bound:true}});
  active.context.fetch = async () => ({ok:false, json:async () => ({detail:'Licensed key verification failed.'})});
  active.intervals[0]();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(active.nodes.get('compute').disabled, true);
  assert.equal(active.nodes.get('access-form').hidden, false);
  assert.match(active.nodes.get('status').textContent, /Licensed key verification failed/);
  for (const checked of [false, true]) {
    const registration = await screen({mode:'hardware', enrolled:false, hardware:{connected:true, pin_configured:true, bundle_ready:true}});
    registration.nodes.get('require-fido-verification').checked = checked;
    // Capture the begin request before the mocked browser ceremony receives options.
    await vm.runInContext("ceremony('register').catch(() => {})", registration.context);
    const request = registration.requests.find(r => r.url === '/auth/register/begin');
    assert.equal(JSON.parse(request.options.body).require_user_verification, checked);
  }
  console.log('PASS: offline reset, missing PIN with an old bundle, PIN change and reconnect guidance.');
})().catch(error => { console.error(error); process.exitCode = 1; });
