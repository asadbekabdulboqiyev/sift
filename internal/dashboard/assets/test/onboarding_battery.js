/* ==========================================================================
   onboarding_battery.js - node-based battery for app-04-onboarding.js.

   Loads the real onboarding asset (with the real formatDuration from
   app-06) into a stubbed DOM and pins the first-run decision and the
   field-hint logic:

     - shouldShowOnboarding: hidden once dismissed, once history
       exists, or once a run has started; shown only in the idle,
       empty, first-run state;
     - fmtUsersHint/fmtDurationHint: parsed numbers or nothing;
     - updateFieldHints: the staircase fields only for the step
       profile, the insecure field only for HTTP/3, the number inputs
       driving the sliders (clamped) and the hints;
     - reducedMotion: follows matchMedia and degrades to false.

   Run: node internal/dashboard/assets/test/onboarding_battery.js
   ========================================================================== */
'use strict';

var fs = require('fs');
var path = require('path');
var vm = require('vm');

var ASSETS = path.join(__dirname, '..');
var SOURCE = fs.readFileSync(path.join(ASSETS, 'app-06-charts.js'), 'utf8') + '\n' +
  fs.readFileSync(path.join(ASSETS, 'app-04-onboarding.js'), 'utf8');

// ------------------------------------------------------------ DOM stubs
function makeEl(tag) {
  var classes = {};
  return {
    tagName: String(tag || 'div'),
    value: '',
    min: '1',
    max: '100',
    hidden: false,
    textContent: '',
    className: '',
    style: {},
    children: [],
    classList: {
      add: function (c) { classes[c] = true; },
      remove: function (c) { delete classes[c]; },
      contains: function (c) { return !!classes[c]; }
    },
    appendChild: function (c) { this.children.push(c); return c; },
    addEventListener: function () {},
    setAttribute: function () {}
  };
}

var registry = {};
function el(id, props) {
  var e = makeEl('div');
  Object.keys(props || {}).forEach(function (k) { e[k] = props[k]; });
  registry[id] = e;
  return e;
}

var storage = {};
var matchMediaResult = false;

var bodyClasses = {};
var sandbox = {
  document: {
    getElementById: function (id) { return registry[id] || null; },
    createElement: function (tag) { return makeEl(tag); },
    body: { classList: { contains: function (c) { return !!bodyClasses[c]; } } }
  },
  window: {
    matchMedia: function () { return { matches: matchMediaResult }; },
    devicePixelRatio: 1
  },
  lsGet: function (k) { return Object.prototype.hasOwnProperty.call(storage, k) ? storage[k] : null; },
  lsSet: function (k, v) { storage[k] = String(v); },
  OB_KEY: 'ss_onboarding_dismissed',
  S: { history: [], run: { status: 'idle' } },
  // Bundle-global clamp used by syncSliderFromInput (same contract as app-03).
  clampSlider: function (id, v) {
    var s = registry[id];
    if (!s) return v;
    var min = parseInt(s.min, 10) || 0, max = parseInt(s.max, 10) || 100;
    v = parseInt(v, 10);
    if (isNaN(v)) return s.value;
    return v < min ? min : v > max ? max : v;
  },
  setTimeout: function () {},
  Math: Math, JSON: JSON, String: String, Number: Number, Array: Array, Object: Object,
  parseInt: parseInt, isNaN: isNaN
};
vm.runInNewContext(SOURCE, sandbox, { filename: 'onboarding bundle' });

var shouldShowOnboarding = sandbox.shouldShowOnboarding;
var fmtUsersHint = sandbox.fmtUsersHint;
var fmtDurationHint = sandbox.fmtDurationHint;
var updateFieldHints = sandbox.updateFieldHints;
var reducedMotion = sandbox.reducedMotion;

// ------------------------------------------------------------- helpers
var failures = 0;

function check(cond, msg) {
  if (!cond) {
    failures++;
    console.error('FAIL: ' + msg);
  }
}

// ------------------------------------------------------------- cases
// First-run decision.
check(shouldShowOnboarding() === true, 'fresh state shows onboarding');
storage.ss_onboarding_dismissed = '1';
check(shouldShowOnboarding() === false, 'dismissed hides it');
storage.ss_onboarding_dismissed = '0';
sandbox.S.history = [{}];
check(shouldShowOnboarding() === false, 'history hides it');
sandbox.S.history = [];
['running', 'completed', 'stopped', 'failed'].forEach(function (st) {
  sandbox.S.run.status = st;
  check(shouldShowOnboarding() === false, 'run status ' + st + ' hides it');
});
sandbox.S.run.status = 'idle';
check(shouldShowOnboarding() === true, 'idle and empty shows it');
// The seat picker owns the first screen: the onboarding panel waits.
bodyClasses['role-open'] = true;
check(shouldShowOnboarding() === false, 'an open role picker hides onboarding');
delete bodyClasses['role-open'];
check(shouldShowOnboarding() === true, 'closing the picker restores it');

// Hint formatters.
check(fmtUsersHint('5') === '5 users', 'users hint');
check(fmtUsersHint('abc') === '', 'invalid users hint is empty');
check(fmtDurationHint('30') === '30s', 'duration hint uses formatDuration');
check(fmtDurationHint('90') === '1m 30s', 'duration hint over a minute');
check(fmtDurationHint('') === '', 'empty duration hint');

// reducedMotion.
matchMediaResult = true;
check(reducedMotion() === true, 'matchMedia true');
matchMediaResult = false;
check(reducedMotion() === false, 'matchMedia false');
sandbox.window.matchMedia = function () { throw new Error('nope'); };
check(reducedMotion() === false, 'a throwing matchMedia degrades to false');

// updateFieldHints.
el('inpUsers', { value: '50' });
el('inpDuration', { value: '90' });
el('rngUsers', { value: '10', min: '1', max: '100' });
el('rngDuration', { value: '10', min: '1', max: '300' });
el('hintUsers');
el('hintDuration');
el('inpProfile', { value: 'steady' });
el('inpProtocol', { value: 'http' });
el('fieldSteps');
el('fieldStepDuration');
el('fieldFindLimit');
el('fieldInsecure');

updateFieldHints();
check(registry.hintUsers.textContent === '50 users', 'users hint = ' + registry.hintUsers.textContent);
check(registry.hintDuration.textContent === '1m 30s', 'duration hint = ' + registry.hintDuration.textContent);
check(registry.rngUsers.value === 50, 'users slider follows the input');
check(registry.rngDuration.value === 90, 'duration slider follows the input');
check(registry.fieldSteps.hidden === true, 'staircase fields hidden for steady');
check(registry.fieldInsecure.hidden === true, 'insecure hidden for http');

registry.inpProfile.value = 'step';
registry.inpProtocol.value = 'http3';
updateFieldHints();
check(registry.fieldSteps.hidden === false, 'staircase fields shown for step');
check(registry.fieldStepDuration.hidden === false, 'step duration shown for step');
check(registry.fieldFindLimit.hidden === false, 'find limit shown for step');
check(registry.fieldInsecure.hidden === false, 'insecure shown for http3');

// The slider clamps an over-range input, the hint keeps the typed value.
registry.inpUsers.value = '500';
updateFieldHints();
check(registry.rngUsers.value === 100, 'users slider clamps to max, got ' + registry.rngUsers.value);
check(registry.hintUsers.textContent === '500 users', 'hint keeps the typed value');

// A non-numeric input leaves the slider alone and clears the hint.
registry.rngUsers.value = '42';
registry.inpUsers.value = 'abc';
updateFieldHints();
check(registry.rngUsers.value === '42', 'non-numeric input leaves the slider');
check(registry.hintUsers.textContent === '', 'non-numeric input clears the hint');

if (failures) {
  console.error(failures + ' onboarding cases failed');
  process.exit(1);
}
console.log('ok: onboarding cases');
