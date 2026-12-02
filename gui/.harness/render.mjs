// Mount the REAL dashboard component in jsdom: no Tauri, so the page takes
// its documented demo stand-in for the lib stats handle, and its real
// 2 s poll + 1 s clock intervals drive live updates. Snapshots at two times
// prove the view renders with ticking values. Then the harness opens the
// settings dialog through the gear control and drives the settings
// round-trip, capability gating of the demo lease loop, validation
// rejection, pause/resume, register and unregister through the same demo
// paths a browser preview uses.
// Run with: node --conditions=browser .harness/render.mjs
import { JSDOM } from 'jsdom';

const dom = new JSDOM('<!doctype html><html><body><div id="app"></div></body></html>', {
	url: 'http://127.0.0.1:1423/',
	pretendToBeVisual: true
});

// Browser globals must exist before the svelte client runtime is imported.
globalThis.window = dom.window;
globalThis.document = dom.window.document;
Object.defineProperty(globalThis, 'navigator', { value: dom.window.navigator, configurable: true });
globalThis.HTMLElement = dom.window.HTMLElement;
globalThis.Element = dom.window.Element;
globalThis.Node = dom.window.Node;
globalThis.Text = dom.window.Text;
globalThis.Comment = dom.window.Comment;
globalThis.DocumentFragment = dom.window.DocumentFragment;
globalThis.MouseEvent = dom.window.MouseEvent;
globalThis.Event = dom.window.Event;
globalThis.localStorage = dom.window.localStorage;
globalThis.MutationObserver = dom.window.MutationObserver;
globalThis.requestAnimationFrame = dom.window.requestAnimationFrame.bind(dom.window);
globalThis.cancelAnimationFrame = dom.window.cancelAnimationFrame.bind(dom.window);
globalThis.addEventListener = dom.window.addEventListener.bind(dom.window);
globalThis.removeEventListener = dom.window.removeEventListener.bind(dom.window);

const { mount } = await import('svelte');
const { default: Page } = await import('./page.client.js');
const demo = await import('#lib/demo.js');

mount(Page, { target: document.getElementById('app') });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const grab = () => document.getElementById('app').textContent.replace(/\s+/g, ' ').trim();

/** @type {string[]} */
const failures = [];
/** @param {string[]} need @param {string} where @param {string} hay */
function checkStrings(need, where, hay) {
	const missing = need.filter((s) => !hay.includes(s));
	for (const s of missing) failures.push(`missing in ${where}: "${s}"`);
	console.log(`${where}-MISSING-STRINGS:`, missing.length ? missing.join(' | ') : 'none');
	return missing.length === 0;
}

await sleep(6000);
const t1 = grab();
await sleep(9000);
const t2 = grab();

console.log('SNAPSHOT@6s:', t1.slice(0, 400));
console.log('SNAPSHOT@15s:', t2.slice(0, 400));
const live = t1 !== t2;
console.log('LIVE-UPDATES:', live ? 'yes — values changed between polls' : 'NO');
if (!live) failures.push('no live updates between polls');

checkStrings(
	[
		'Civil Awareness Warrior',
		'demo mode — synthetic data',
		'online',
		'last poll',
		'Activity',
		'running',
		'Leased —',
		'Bytes staged',
		'Session uptime',
		'Total runtime, all sessions',
		'Community total',
		'Dry run (no results submitted)',
		'Quit'
	],
	'dashboard',
	t2
);
const leaseTimer = /\b\d{1,2}:\d{2}\b/.test(t2);
console.log('LEASE-ELAPSED-TIMER-RENDERED:', leaseTimer ? 'yes' : 'NO');
if (!leaseTimer) failures.push('per-lease elapsed timer not rendered');

// ── gear → settings dialog ─────────────────────────────────────────────────
const gear = document.querySelector('button[aria-label="Open settings"]');
if (!gear) {
	failures.push('gear button (aria-label "Open settings") not found');
} else {
	gear.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(400);
	const dlg = grab();
	checkStrings(
		[
			'Settings',
			'Capabilities',
			'Examination',
			'Ingest',
			'Alt-Source Probe',
			'State Walk',
			'Search',
			'two independent workers must agree', // examination description (landing wording)
			"county's GIS service", // ingest description
			'structured reconnaissance', // alt_source description
			'municipal code library', // state_walk description
			'Brave, Bing', // search description
			'Concurrency',
			'Parallel slots',
			'1–8 simultaneous leases',
			'Schedule',
			'Limit to an active window',
			'Always active (default)',
			'Dry run (stages locally, submits nothing)',
			'Coordinator',
			'Contract public key (ed25519, 64 hex)',
			'Identity',
			'client_id',
			'not registered yet',
			'none yet (created on register)',
			'/demo/app-data',
			'Register',
			'Unregister',
			'Test connection',
			'Some search-grading jobs are unavailable without a local model',
			'Click-only check',
			'Save settings'
		],
		'dialog',
		dlg
	);
	if (!document.querySelector('[role="dialog"]')) failures.push('settings dialog role=dialog missing');
	const keyInput = document.querySelector('#dlg-pubkey');
	const placeholder = keyInput?.getAttribute('placeholder') ?? '';
	const tailOk = placeholder.includes('unchanged (…e8a1c4)');
	console.log('PUBKEY-PLACEHOLDER-TAIL:', tailOk ? `yes — "${placeholder}"` : `NO — "${placeholder}"`);
	if (!tailOk) failures.push('public key tail placeholder missing');
	// Close via the scrim and confirm the dialog unmounts.
	document.querySelector('.scrim')?.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(400);
	if (document.querySelector('[role="dialog"]')) failures.push('dialog did not close on scrim click');
	console.log('DIALOG-CLOSE-ON-SCRIM:', document.querySelector('[role="dialog"]') ? 'NO' : 'yes');
}

// ── settings round-trip: save → persisted store (what a restart reads) ─────
demo.demoSaveSettings({
	capabilities: { examination: true, ingest: false, alt_source: true, state_walk: true, search: false },
	schedule: { enabled: true, active_from: '00:00', active_until: '23:59' },
	concurrency: 3
});
const stored = demo.makeDemoSettingsView();
const st3 = demo.makeDemoStatus(10);
console.log('STORED-CAPS:', JSON.stringify(stored.capabilities));
console.log('STORED-SCHEDULE:', JSON.stringify(stored.schedule), 'CONCURRENCY:', stored.concurrency);
console.log(
	'STATUS-REFLECTS-STORE:',
	st3.concurrency === 3 && st3.slots.length === 3 && st3.schedule_enabled === true && st3.schedule_in_window === true
		? 'yes'
		: 'NO'
);
if (!(st3.concurrency === 3 && st3.slots.length === 3)) failures.push('status does not reflect stored concurrency');
if (!(st3.schedule_enabled && st3.schedule_in_window)) failures.push('status schedule flags wrong');

// Capability gating: with ALL caps except examination off, every demo lease
// must be an examination lease — the same filter the real lease polls carry.
demo.demoSaveSettings({ capabilities: { examination: true, ingest: false, alt_source: false, state_walk: false, search: false } });
/** @type {Set<string>} */
const seenTypes = new Set();
for (let tick = 10; tick < 40; tick += 3) {
	for (const slot of demo.makeDemoStatus(tick).slots) {
		if (slot.chunk_type) seenTypes.add(slot.chunk_type);
	}
}
console.log('CAPABILITY-GATED-LEASE-TYPES:', [...seenTypes].join(',') || '(none seen)');
if (seenTypes.size !== 1 || !seenTypes.has('examination')) failures.push('demo lease loop ignored capability filter');

// Validation surfaces the same FieldError shape the Rust rejection carries.
const storeBeforeBadSave = JSON.stringify(demo.demoReadPersistedSettings());
/** @type {any} */
let rejected = null;
try {
	demo.demoSaveSettings({ capabilities: { examination: false, ingest: false, alt_source: false, state_walk: false, search: false } });
} catch (e) {
	rejected = e;
}
const validationOk = rejected?.field === 'capabilities' && typeof rejected?.message === 'string';
console.log('VALIDATION-ALL-CAPS-OFF:', validationOk ? `rejected field=${rejected.field} msg="${rejected.message}"` : 'NO (BUG)');
if (!validationOk) failures.push('empty-capability validation missing');
const storeAfterBadSave = JSON.stringify(demo.demoReadPersistedSettings());
if (storeAfterBadSave !== storeBeforeBadSave) {
	failures.push('rejected save corrupted the persisted store');
} else {
	console.log('REJECTED-SAVE-LEFT-STORE-UNCHANGED: yes');
}

// Restore sane values, prove persistence survived the rejected attempt.
demo.demoSaveSettings({ capabilities: { examination: true, ingest: true, alt_source: true, state_walk: true, search: true } });

// ── inline field errors in the REAL dialog UI (clicks, not module calls) ───
gear.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
await sleep(400);
const capsBeforeUiSave = JSON.stringify(demo.demoReadPersistedSettings()?.capabilities);
for (const id of ['examination', 'ingest', 'alt_source', 'state_walk', 'search']) {
	const cb = document.querySelector(`#${id}`);
	if (!cb?.checked) {
		failures.push(`capability checkbox #${id} not rendered checked on reopen`);
		continue;
	}
	cb.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
}
await sleep(200);
const saveBtn = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Save settings');
if (!saveBtn) {
	failures.push('Save settings button not found');
} else {
	saveBtn.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(500);
	const afterSave = grab();
	const inlineOk =
		afterSave.includes('enable at least one chunk type') && !afterSave.includes('Settings saved');
	console.log('INLINE-FIELD-ERROR:', inlineOk ? 'shown under Capabilities, no save note' : 'NO');
	if (!inlineOk) failures.push('inline field error not rendered in dialog');
	const capsAfterUiSave = JSON.stringify(demo.demoReadPersistedSettings()?.capabilities);
	if (capsAfterUiSave !== capsBeforeUiSave) {
		failures.push('UI-rejected save leaked into the persisted store');
	} else {
		console.log('REJECTED-UI-SAVE-LEFT-STORE-UNCHANGED: yes');
	}
	document.querySelector('.scrim')?.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(300);
}

// ── web dashboard trio (CUA-4): seed → controls → save → persisted store ────
gear.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
await sleep(400);
const dashEnabled = document.querySelector('#dash-enabled');
const dashPort = document.querySelector('#dash-port');
const dashHost = document.querySelector('#dash-host');
const trioRendered = !!dashEnabled && !!dashPort && !!dashHost;
console.log('DASH-TRIO-RENDERED:', trioRendered ? 'yes' : 'NO');
if (!trioRendered) failures.push('web dashboard trio controls missing');
const trioSeeded =
	dashEnabled && !dashEnabled.checked && dashPort?.value === '8420' && dashHost?.value === '';
console.log('DASH-TRIO-SEED:', trioSeeded ? 'unchecked · 8420 · empty' : `NO (${dashEnabled?.checked}/${dashPort?.value}/${dashHost?.value})`);
if (!trioSeeded) failures.push('web dashboard trio seeds wrong from the persisted view');
if (trioRendered) {
	dashEnabled.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	dashPort.value = '8421';
	dashPort.dispatchEvent(new Event('input', { bubbles: true }));
	dashHost.value = 'box.example.test';
	dashHost.dispatchEvent(new Event('input', { bubbles: true }));
	await sleep(200);
	const saveBtn2 = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Save settings');
	saveBtn2?.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(500);
	const saved = demo.demoReadPersistedSettings();
	const roundTripOk =
		saved?.web_dashboard_enabled === true &&
		saved?.web_dashboard_port === 8421 &&
		saved?.web_dashboard_host === 'box.example.test';
	console.log(
		'DASH-TRIO-ROUNDTRIP:',
		roundTripOk
			? 'enabled · 8421 · box.example.test persisted'
			: `NO (${JSON.stringify(saved && { e: saved.web_dashboard_enabled, p: saved.web_dashboard_port, h: saved.web_dashboard_host })})`
	);
	if (!roundTripOk) failures.push('web dashboard trio save did not persist');

	// Port-0 bite: the save must come back as an inline FieldError on the
	// field and never touch the persisted store (the Rust validate() twin).
	dashPort.value = '0';
	dashPort.dispatchEvent(new Event('input', { bubbles: true }));
	await sleep(200);
	saveBtn2?.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(500);
	const portRejected = grab().includes('dashboard port must be between 1 and 65535');
	console.log('DASH-PORT-0-REJECTED:', portRejected ? 'inline field error shown' : 'NO');
	if (!portRejected) failures.push('port 0 save not rejected inline');
	if (JSON.stringify(demo.demoReadPersistedSettings()) !== JSON.stringify(saved)) {
		failures.push('rejected port-0 save leaked into the persisted store');
	} else {
		console.log('REJECTED-PORT-0-LEFT-STORE-UNCHANGED: yes');
	}

	// Restore the defaults so the persisted demo state stays sane.
	dashEnabled.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	dashPort.value = '8420';
	dashPort.dispatchEvent(new Event('input', { bubbles: true }));
	dashHost.value = '';
	dashHost.dispatchEvent(new Event('input', { bubbles: true }));
	await sleep(200);
	saveBtn2?.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(500);
	const restored = demo.demoReadPersistedSettings();
	const restoreOk =
		restored?.web_dashboard_enabled === false &&
		restored?.web_dashboard_port === 8420 &&
		restored?.web_dashboard_host === '';
	console.log(
		'DASH-TRIO-RESTORE:',
		restoreOk
			? 'disabled · 8420 · empty'
			: `NO (${JSON.stringify(restored && { e: restored.web_dashboard_enabled, p: restored.web_dashboard_port, h: restored.web_dashboard_host })})`
	);
	if (!restoreOk) failures.push('web dashboard trio restore save did not persist');
}
document.querySelector('.scrim')?.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
await sleep(300);

// ── pause / resume ─────────────────────────────────────────────────────────
demo.demoPauseContributor();
const paused = demo.makeDemoStatus(10);
const pauseOk = paused.phase === 'paused' && paused.pause_reason === 'user';
console.log('PAUSE:', pauseOk ? 'phase=paused reason=user' : `NO (${paused.phase}/${paused.pause_reason})`);
if (!pauseOk) failures.push('pause semantics wrong');
const frozen = paused.stats.uptime_secs;
demo.demoStartContributor();
const resumed = demo.makeDemoStatus(10);
const resumeOk = resumed.phase === 'running' && resumed.pause_reason === null;
console.log('RESUME:', resumeOk ? 'phase=running' : `NO (${resumed.phase}/${resumed.pause_reason})`);
if (!resumeOk) failures.push('resume semantics wrong');

// ── register → unregister ──────────────────────────────────────────────────
const regMsg = demo.demoRegister();
const withId = demo.makeDemoSettingsView();
const regOk = regMsg.includes('registered as') && withId.client_id?.startsWith('demo-warrior-') && withId.credentials_present;
console.log('REGISTER:', regOk ? `client_id=${withId.client_id}` : `NO (${regMsg})`);
if (!regOk) failures.push('demo register path broken');

// Unregister refuses while the loop is live (mirror of the Rust guard).
/** @type {any} */
let liveReject = null;
try {
	demo.demoUnregister();
} catch (e) {
	liveReject = e;
}
const refuseOk = typeof liveReject === 'string' && liveReject.includes('pause the contributor loop before unregistering');
console.log('UNREGISTER-REFUSED-WHILE-LIVE:', refuseOk ? `yes — "${liveReject}"` : 'NO (BUG)');
if (!refuseOk) failures.push('unregister guard while live missing');

demo.demoPauseContributor();
const unregMsg = demo.demoUnregister();
const goneView = demo.makeDemoSettingsView();
const unregOk = unregMsg.includes('identity removed locally') && goneView.client_id === null && goneView.credentials_present === false;
console.log('UNREGISTER:', unregOk ? 'credentials gone, client_id=null' : `NO (${unregMsg})`);
if (!unregOk) failures.push('unregister path broken');

// ── engine-drawn checkboxes (ARM first-boot fix, t_f9da39ab) ────────────────
// jsdom cannot tell us what WebKitGTK paints, so the CSS contract is asserted
// at the source: every checkbox must be drawn by the engine (appearance:none
// + explicit geometry + a :checked tick via background-image) and never ride
// the native theme path (accent-color on a checkbox rule is the old path's
// fingerprint). The DOM half asserts the controls + label association still
// exist after the fix (a11y: for= must not regress).
import { readFileSync } from 'node:fs';
const cssSource = readFileSync(new URL('../src/app.css', import.meta.url), 'utf8');
const checkboxRule = cssSource.match(/input\[type='checkbox'\]\s*\{([^}]*)\}/);
const checkedRule = cssSource.match(/input\[type='checkbox'\]:checked\s*\{([^}]*)\}/);
const cbBody = checkboxRule?.[1] ?? '';
console.log(
	'CSS-CHECKBOX-ENGINE-DRAWN:',
	checkboxRule && /appearance:\s*none/.test(cbBody) && /width:\s*14px/.test(cbBody) && /height:\s*14px/.test(cbBody)
		? 'yes (appearance:none + explicit 14px geometry)'
		: `NO (${checkboxRule ? 'rule lacks appearance/geometry' : 'rule not found'})`
);
if (!checkboxRule || !/appearance:\s*none/.test(cbBody) || !/width:\s*14px/.test(cbBody) || !/height:\s*14px/.test(cbBody))
	failures.push('checkbox base rule is not engine-drawn (native theme path regression)');
console.log(
	'CSS-CHECKBOX-CHECKED-TICK:',
	checkedRule && /background-image/.test(checkedRule[1]) ? 'yes (:checked carries an SVG tick)' : 'NO'
);
if (!checkedRule || !/background-image/.test(checkedRule[1]))
	failures.push(':checked rule lost the background-image tick');
const nativeCbRules = cssSource
	.split('\n')
	.map((line) => line.includes('checkbox') && line.includes('accent-color'))
	.filter(Boolean).length;
console.log('CSS-CHECKBOX-NATIVE-PATH:', nativeCbRules === 0 ? 'absent' : `found on ${nativeCbRules} line(s)`);
if (nativeCbRules !== 0) failures.push('a checkbox rule still carries accent-color (native theme path)');

// Checkbox controls + label association survive (a11y contract: for= ids).
// The dialog was closed by the previous section — reopen it through the gear
// (the real user path) before asserting the dialog-side controls.
gear.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
await sleep(400);
const dlgDry = document.querySelector('#dlg-dryrun');
const dlgDryLabel = document.querySelector('label[for="dlg-dryrun"]');
console.log(
	'DIALOG-DRYRUN-CONTROL:',
	dlgDry && dlgDryLabel ? 'yes (input + label[for] association)' : `NO (input=${!!dlgDry} label=${!!dlgDryLabel})`
);
if (!dlgDry || !dlgDryLabel) failures.push('settings dialog dry-run control or its label[for] missing');
const dashDry = document.querySelector('#dryrun');
const dashDryLabel = document.querySelector('label[for="dryrun"]');
console.log(
	'DASHBOARD-DRYRUN-CONTROL:',
	dashDry && dashDryLabel ? 'yes (input + label[for] association)' : `NO (input=${!!dashDry} label=${!!dashDryLabel})`
);
if (!dashDry || !dashDryLabel) failures.push('dashboard dry-run control or its label[for] missing');
// Leave the UI state as the following checks expect it: dialog closed.
document.querySelector('.scrim')?.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true, cancelable: true }));
await sleep(300);

// ── operator button absent in demo mode (CAW-BRIDGE-2) ─────────────────────
// The demo status carries no operator_bridge, and the button is
// web-dashboard-only anyway: it must never render on the demo preview.
const opBtnDemo = [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === 'Operator');
console.log('OPERATOR-BUTTON-DEMO-ABSENT:', opBtnDemo ? 'NO — rendered (BUG)' : 'yes');
if (opBtnDemo) failures.push('operator button rendered in demo mode');

console.log('FAILURES:', failures.length ? failures.join(' || ') : 'none');
process.exit(failures.length ? 1 : 0);
