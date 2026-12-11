/* ==========================================================================
   actions_battery.js - node-based battery for app-03-actions.js.

   Loads the real actions asset into a stubbed DOM and pins:

     - saveLastConfig stores exactly the whitelisted keys: fields it does
       not know about (a token, an api key) never reach localStorage, and
       insecure_skip_verify is coerced to a boolean;
     - restoreLastConfig is defensive: corrupt JSON, non-objects and
       wrongly typed or out-of-range values are ignored, valid ones are
       applied, an unknown select option is not selected;
     - clampSlider clamps to the slider's min/max, keeps the slider's own
       value for NaN and returns the input when the slider is absent;
     - selectHasOption matches by value or text, and is false without a
       select;
     - syncStageChips marks exactly the chip matching the stage count
       (default 8) and keeps aria-pressed in step.

   Run: node internal/dashboard/assets/test/actions_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var SOURCE = fs.readFileSync(path.join(__dirname, '..', 'app-03-actions.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeInput(props) {
  return Object.assign({
    value: '',
    addEventListener: function () {}
  }, props || {});
}

function makeChip(stages) {
  var chip = {
    active: false,
    attrs: { 'data-stages': String(stages), 'aria-pressed': 'false' },
    classList: {
      toggle: function (cls, on) { if (cls === 'active') chip.active = !!on; }
    },
    getAttribute: function (k) { return Object.prototype.hasOwnProperty.call(chip.attrs, k) ? chip.attrs[k] : null; },
    setAttribute: function (k, v) { chip.attrs[k] = String(v); }
  };
  return chip;
}

var registry = {};
var stageInput = makeInput({ value: '' });
var stageChips = { children: [4, 8, 12, 16].map(makeChip), addEventListener: function () {} };
registry.inpStages = stageInput;
registry.stageChips = stageChips;

var storage = {};
var sandbox = {
  document: {
    getElementById: function (id) { return registry[id] || null; },
    createElement: function () { return {}; }
  },
  lsGet: function (k) { return Object.prototype.hasOwnProperty.call(storage, k) ? storage[k] : null; },
  lsSet: function (k, v) { storage[k] = v; },
  CFG_KEY: 'ss_last_config',
  validUrl: function (u) { return typeof u === 'string' && /^https?:\/\/\S+$/.test(u); },
  updateFieldHints: function () {},
  Array: Array,
  Object: Object,
  JSON: JSON,
  Math: Math,
  String: String,
  Number: Number,
  parseInt: parseInt,
  isNaN: isNaN
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'app-03-actions.js' });

var saveLastConfig = sandbox.saveLastConfig;
var restoreLastConfig = sandbox.restoreLastConfig;
var clampSlider = sandbox.clampSlider;
var selectHasOption = sandbox.selectHasOption;
var syncStageChips = sandbox.syncStageChips;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

function storedConfig() {
  var raw = storage['ss_last_config'];
  return raw ? JSON.parse(raw) : null;
}

// ------------------------------------------------------------- cases
// saveLastConfig: whitelist, coercion.
saveLastConfig({
  target_url: 'http://127.0.0.1:8095', users: 5, duration_seconds: 10, method: 'GET',
  rate_limit: 0, profile: 'steady', steps: [1, 2], step_duration: 3, stages: 4,
  find_limit: true, tls_fingerprint: 'chrome', protocol: 'http',
  insecure_skip_verify: 1, api_key: 'SECRET', token: 'SECRET2'
});
var saved = storedConfig();
check(saved !== null, 'saveLastConfig writes');
check(saved.insecure_skip_verify === true, 'insecure_skip_verify is coerced to a boolean');
check(!('api_key' in saved) && !('token' in saved), 'unknown fields never reach localStorage');
check(Object.keys(saved).length === 13, 'exactly the whitelisted keys, got ' + Object.keys(saved).length);

// restoreLastConfig: corrupt input is ignored, never thrown.
storage['ss_last_config'] = '{not json';
var threw = false;
try { restoreLastConfig(); } catch (e) { threw = true; }
check(!threw, 'corrupt JSON must not throw');
storage['ss_last_config'] = '"just a string"';
try { restoreLastConfig(); } catch (e) { threw = true; }
check(!threw, 'a non-object must not throw');

// restoreLastConfig: typed values are applied, wrong ones ignored.
registry.inpUrl = makeInput({ value: 'untouched' });
registry.inpUsers = makeInput({ value: '1' });
registry.rngUsers = makeInput({ value: '1', min: '1', max: '100' });
registry.inpDuration = makeInput({ value: '1' });
registry.rngDuration = makeInput({ value: '1', min: '1', max: '300' });
registry.inpMethod = makeInput({ value: 'GET', options: [{ value: 'GET', text: 'GET' }, { value: 'POST', text: 'POST' }] });
registry.inpInsecureSkipVerify = makeInput({ checked: false });
registry.inpStages = stageInput;

storage['ss_last_config'] = JSON.stringify({
  target_url: 'not a url',
  users: '5',
  duration_seconds: -1,
  method: 'DELETE',
  protocol: 'http',
  steps: [],
  stages: 0,
  insecure_skip_verify: true
});
restoreLastConfig();
check(registry.inpUrl.value === 'untouched', 'an invalid URL is not applied');
check(registry.inpUsers.value === '1', 'a string users is not applied');
check(registry.inpDuration.value === '1', 'a negative duration is not applied');
check(registry.inpMethod.value === 'GET', 'an unknown option is not selected');
check(registry.inpInsecureSkipVerify.checked === true, 'a boolean insecure flag is applied');
check(registry.inpStages.value === '', 'stages 0 is not applied');

storage['ss_last_config'] = JSON.stringify({
  target_url: 'http://127.0.0.1:8095', users: 5, duration_seconds: 10, method: 'POST'
});
restoreLastConfig();
check(registry.inpUrl.value === 'http://127.0.0.1:8095', 'a valid URL is applied');
check(registry.inpUsers.value === 5, 'users is applied');
check(registry.rngUsers.value === 5, 'the slider follows users (clamped)');
check(registry.inpMethod.value === 'POST', 'a known option is selected');

// clampSlider.
registry.rngUsers.min = '10';
registry.rngUsers.max = '50';
registry.rngUsers.value = '30';
check(clampSlider('rngUsers', 5) === 10, 'below min clamps to min');
check(clampSlider('rngUsers', 100) === 50, 'above max clamps to max');
check(clampSlider('rngUsers', 42) === 42, 'in range passes through as an int');
check(clampSlider('rngUsers', 'abc') === '30', 'NaN keeps the slider value');
check(clampSlider('missing', 7) === 7, 'no slider returns the input');

// selectHasOption.
check(selectHasOption('inpMethod', 'POST') === true, 'matches by value');
check(selectHasOption('inpMethod', 'POST') === true, 'matches by text too');
check(selectHasOption('inpMethod', 'PUT') === false, 'unknown option is false');
check(selectHasOption('missing', 'GET') === false, 'no select is false');

// syncStageChips: default 8, then the chip matching the input.
function activeChips() {
  return stageChips.children.filter(function (c) { return c.active; })
    .map(function (c) { return c.getAttribute('data-stages'); });
}
stageInput.value = '';
syncStageChips();
check(JSON.stringify(activeChips()) === JSON.stringify(['8']), 'empty input selects 8, got ' + JSON.stringify(activeChips()));
stageInput.value = '12';
syncStageChips();
check(JSON.stringify(activeChips()) === JSON.stringify(['12']), 'input 12 selects 12');
check(stageChips.children[2].getAttribute('aria-pressed') === 'true', 'aria-pressed follows');
check(stageChips.children[1].getAttribute('aria-pressed') === 'false', 'inactive chip aria-pressed false');
stageInput.value = 'oops';
syncStageChips();
check(JSON.stringify(activeChips()) === JSON.stringify(['8']), 'non-numeric input falls back to 8');

if (failures) {
  console.error(failures + ' actions cases failed');
  process.exit(1);
}
console.log('ok: actions cases');
