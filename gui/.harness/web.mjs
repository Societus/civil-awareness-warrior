// WD-3 web-transport harness: mounts the REAL page/dialog/lock-screen
// components in jsdom with a mocked daemon (fetch stub) and proves the
// behaviors the card names (plus the WD-F1/F2 red-team bites):
//   page       — b64url decode + encode vectors, focus-gated polling
//                (hidden/unfocused → ZERO fetches + honest "paused
//                (background)" pill), web run/pause (pending label on the
//                button + inline result), web-mode chrome (banner, no
//                Quit, read-only dry run)
//   lockflow   — Lock button with a live session → POST /api/auth/lock →
//                session cleared, bootstrap kept
//   lockscreen — password unlock: 401 / 429 + Retry-After / success →
//                onUnlocked(token, expires_at); WD-F2 bite: a stubbed
//                navigator.credentials returning real ArrayBuffers must
//                reach /api/auth/webauthn/verify as non-empty b64url
//                strings on every response.* field
//   lockfirst  — LOCK-FIRST: the raw URL (shell marker, NO token) is the
//                dashboard: tokenless ceremony probe → lock screen with
//                zero /api/status calls, wrong/right password round-trip,
//                and dead stored tokens still land on the lock screen
//                (never badtoken) after an app restart
//   lockfirst-methodless — fresh-install state: the methodless daemon
//                answers the probe and the configure-hint lock renders
//   lockfirst-demo-fallback — the bite: WITHOUT the shell marker a
//                tokenless page stays demo (zero requests) even when a
//                daemon-shaped server would answer
//   webhost    — WD-F1 bite: mounting from a configured-host URL carrying
//                ?t= runs the REAL dashboard (detectMode 'web', no
//                .demo-tag, live status fetches) — never the demo
//   dialog     — the REAL dialog mounted with mode='web' renders NO write
//                affordance (harness BITES — see the task report), auth
//                facts rendered, registration flow: token → options →
//                rpId/origin display → create() attempt surfaces errors
//
// Each phase runs in its OWN process: a compiled Svelte module builds its
// DOM templates against the document that exists at first import, so a
// second jsdom realm cannot reuse the first realm's module instances.
//
// Compile first: node .harness/compile-page.mjs
// Run with:      node --conditions=browser .harness/web.mjs
import { spawnSync } from 'node:child_process';

const PHASES = ['page', 'lockflow', 'lockscreen', 'lockfirst', 'lockfirst-methodless', 'lockfirst-demo-fallback', 'webhost', 'dialog', 'operator', 'operator-tauri', 'startlabels'];
const phaseArg = process.argv.find((a) => a.startsWith('--phase='));

if (!phaseArg) {
	// Orchestrator: one fresh process (fresh module realm) per phase.
	let totalPass = 0;
	let totalChecks = 0;
	const bad = [];
	for (const phase of PHASES) {
		const r = spawnSync(process.execPath, ['--conditions=browser', import.meta.filename, `--phase=${phase}`], {
			encoding: 'utf8'
		});
		process.stdout.write(r.stdout ?? '');
		process.stderr.write(r.stderr ?? '');
		const m = String(r.stdout ?? '').match(/PHASE\(([\w-]+)\):\s*(\d+)\/(\d+)\s*PASS/);
		if (r.status !== 0 || !m) {
			bad.push(`${phase} (exit ${r.status ?? '?'}${m ? ', no tally' : ''})`);
			continue;
		}
		totalPass += Number(m[2]);
		totalChecks += Number(m[3]);
	}
	console.log(`WEB-HARNESS: ${totalPass}/${totalChecks} PASS across ${PHASES.length} phases`);
	if (bad.length) console.log('PHASE FAILURES:', bad.join(' || '));
	process.exit(bad.length ? 1 : 0);
}

// ── per-phase child ──────────────────────────────────────────────────────────
const PHASE = phaseArg.split('=')[1];
import { JSDOM } from 'jsdom';

const b64u = (s) => Buffer.from(s, 'utf8').toString('base64url');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Un-awaited async work inside mounted components (effects, handlers) can
// reject — surface it instead of dying with buffered stdout lost.
process.on('unhandledRejection', (e) => {
	console.error('UNHANDLED REJECTION:', e && (e.stack || e.message || String(e)));
	process.exit(2);
});

/** @type {string[]} */
const failures = [];
let passes = 0;
/** @param {boolean} ok @param {string} what @param {string} [detail] */
function check(ok, what, detail = '') {
	if (ok) {
		passes += 1;
		console.log(`PASS: ${what}`);
	} else {
		failures.push(`${what}${detail ? ` — ${detail}` : ''}`);
		console.log(`FAIL: ${what}${detail ? ` — ${detail}` : ''}`);
	}
}

/** Fresh Response per call — a Response body is single-read. */
/** @param {any} body @param {{ status?: number, headers?: Record<string, string> }} [opts] */
function jsonResponse(body, opts = {}) {
	return new Response(body === null ? 'null' : JSON.stringify(body), {
		status: opts.status ?? 200,
		headers: { 'content-type': 'application/json', ...(opts.headers ?? {}) }
	});
}

/** One fetch router per phase; counts calls per path. */
function makeFetchRouter() {
	/** @type {Map<string, number>} */
	const counts = new Map();
	/** @type {Array<(path: string, init: any) => Response | null>} */
	const handlers = [];
	const router = {
		counts,
		/** @param {(path: string, init: any) => Response | null} h */
		on: (h) => handlers.push(h),
		/** @param {string} p */
		count: (p) => [...counts.entries()].filter(([k]) => k.includes(p)).reduce((a, [, n]) => a + n, 0),
		fetch: /** @param {any} input @param {any} init */ async (input, init) => {
			const path = typeof input === 'string' ? input : /** @type {any} */ (input).url;
			const key = `${init?.method ?? 'GET'} ${path}`;
			counts.set(key, (counts.get(key) ?? 0) + 1);
			for (const h of handlers) {
				const r = h(path, init ?? {});
				if (r) return r;
			}
			return jsonResponse({ ok: false, error: `unhandled ${path}` }, { status: 404 });
		}
	};
	return router;
}

/** Bind a fresh jsdom as the browser globals (must precede component import). */
/** @param {string} url @param {{ marked?: boolean }} [opts] */
function freshDom(url, opts = {}) {
	const dom = new JSDOM('<!doctype html><html><body><div id="app"></div></body></html>', {
		url,
		pretendToBeVisual: true
	});
	if (opts.marked) {
		// LOCK-FIRST: the daemon injects this meta into every shell it
		// serves; the SPA's detectMode reads it to tell "raw URL on the
		// daemon" (web) from "npm dev/preview origin" (demo).
		const meta = dom.window.document.createElement('meta');
		meta.setAttribute('name', 'caw-web-dashboard');
		meta.setAttribute('content', 'lock-first');
		dom.window.document.head.appendChild(meta);
	}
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
	globalThis.HTMLMediaElement = dom.window.HTMLMediaElement;
	globalThis.localStorage = dom.window.localStorage;
	globalThis.MutationObserver = dom.window.MutationObserver;
	globalThis.location = dom.window.location;
	globalThis.history = dom.window.history;
	// NOTE: do NOT bind jsdom's atob onto globalThis — jsdom's own atob
	// resolves the GLOBAL atob internally, so that binding recurses
	// infinitely. Node's native atob handles the normalized b64url input.
	globalThis.requestAnimationFrame = dom.window.requestAnimationFrame.bind(dom.window);
	globalThis.cancelAnimationFrame = dom.window.cancelAnimationFrame.bind(dom.window);
	globalThis.addEventListener = dom.window.addEventListener.bind(dom.window);
	globalThis.removeEventListener = dom.window.removeEventListener.bind(dom.window);
	return dom;
}

const grab = () => document.getElementById('app').textContent.replace(/\s+/g, ' ').trim();
const click = (el) => el.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
/** @param {string} text */
const buttonByText = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === text);
const BOOTSTRAP = 'ab'.repeat(32);

/** Status payload fixture shaped like contributor::UiStatus. */
/** @param {string} phase */
function statusFixture(phase) {
	return {
		phase,
		error: null,
		coordinator_ok: true,
		last_health_ok_ms: Date.now(),
		dry_run: true,
		concurrency: 2,
		pause_reason: phase === 'paused' ? 'user' : null,
		schedule_enabled: false,
		schedule_in_window: true,
		total_runtime_secs: 100,
		staging: 'staging: local (dry run)',
		credentials_present: true,
		client_id: 'web-test',
		stats: { chunks_completed: 1, chunks_failed: 0, chunks_verified: 2, bytes_staged: 1000, uptime_secs: 10 },
		slots: [],
		client_version: '0.1.0',
		gui_version: '0.1.6',
		llm: { status: 'off', api_key_present: false }
	};
}

/** SettingsView payload fixture shaped like contributor::SettingsView. */
// svelte-ignore state_referenced_locally
/** @param {{ pwSet?: boolean, keys?: any[] }} [opts] */
function viewFixture(opts = {}) {
	return {
		coordinator_url: 'https://caw.example.test',
		concurrency: 2,
		dry_run: true,
		capabilities: { examination: true, ingest: true, alt_source: false, state_walk: true, search: false, classify: false },
		schedule: { enabled: false, active_from: '09:00', active_until: '17:00' },
		autostart: false,
		staging_mode: 'staging: local (dry run)',
		public_key_configured: true,
		public_key_tail: 'e8a1c4',
		data_dir: '/app-data',
		credentials_path: '/app-data/credentials.json',
		credentials_present: true,
		client_id: 'web-test',
		local_model: { mode: 'none' },
		bundled_models: [],
		llm: { status: 'off', api_key_present: true },
		web_dashboard_enabled: true,
		web_dashboard_port: 8420,
		web_dashboard_host: '',
		web_dashboard_password_set: opts.pwSet ?? true,
		webauthn_credentials: opts.keys ?? [{ label: 'Backup YubiKey', created_at: 1730000000 }]
	};
}

if (PHASE === 'page') {
	// b64url vectors (the fiddly WebAuthn wire half).
	freshDom('http://127.0.0.1:8420/');
	const transport = await import('#lib/transport.js');
	const hello = transport.b64urlToBytes('aGVsbG8');
	const expected = [...'hello'].map((c) => c.charCodeAt(0));
	check(JSON.stringify([...hello]) === JSON.stringify(expected), 'b64url decode unpadded', JSON.stringify([...hello]));
	check(
		JSON.stringify([...transport.b64urlToBytes('aGVsbG8=')]) === JSON.stringify(expected),
		'b64url decode padded-equivalent'
	);
	// standard base64 '+/+_' → b64url '-_-_'
	check(
		JSON.stringify([...transport.b64urlToBytes('-_-_')]) === JSON.stringify([251, 255, 191]),
		'b64url decode accepts - and _',
		JSON.stringify([...transport.b64urlToBytes('-_-_')])
	);
	// Encode half (WD-F2): bytes → unpadded b64url, the inverse direction.
	check(
		transport.bytesToB64url(new Uint8Array([251, 255, 191])) === '-_-_',
		'bytesToB64url encodes unpadded b64url',
		transport.bytesToB64url(new Uint8Array([251, 255, 191]))
	);
	check(transport.bytesToB64url(new ArrayBuffer(0)) === '', 'bytesToB64url encodes empty input');
	const rt = crypto.getRandomValues(new Uint8Array(64));
	check(
		JSON.stringify([...transport.b64urlToBytes(transport.bytesToB64url(rt))]) === JSON.stringify([...rt]),
		'bytesToB64url round-trips b64urlToBytes'
	);

	freshDom(`http://127.0.0.1:8420/?t=${BOOTSTRAP}&keep=1`);
	const router = makeFetchRouter();
	let daemonPhase = 'running';
	// CUA-2 bite setup: (1) a once-armed 401 so the page runs the real
	// mid-poll re-probe churn (refresh 401 → probeWeb → unlocked), and
	// (2) an interval-arm counter — the contract is exactly ONE 2 s ticker
	// for the component's lifetime; every extra arm is the teardown/re-arm
	// churn the live CUA pass caught corrupting the cadence both ways
	// (silent stall / double ticker after minimize→restore).
	let failStatusOnce = false;
	let tickerArms = 0;
	const realSetInterval = globalThis.setInterval;
	globalThis.setInterval = /** @param {any} fn @param {any} delay @param {any[]} rest */
		(fn, delay, ...rest) => {
			const id = realSetInterval(fn, delay, ...rest);
			if (delay === 2000) tickerArms += 1;
			return id;
		};
	// Registered BEFORE the main handler so the once-flag wins the race.
	router.on((path, init) => {
		if (failStatusOnce && path.endsWith('/api/status') && (init.method ?? 'GET') === 'GET') {
			failStatusOnce = false;
			return jsonResponse({ ok: false, error: 'invalid credentials' }, { status: 401 });
		}
		return null;
	});
	router.on((path, init) => {
		if (path.endsWith('/api/status') && (init.method ?? 'GET') === 'GET') return jsonResponse(statusFixture(daemonPhase));
		if (path.endsWith('/api/settings-view')) return jsonResponse(viewFixture());
		if (path.endsWith('/api/community-stats')) return jsonResponse(null);
		if (path.endsWith('/api/run-pause') && init.method === 'POST') {
			const body = JSON.parse(init.body);
			if (body.action === 'pause') daemonPhase = 'paused';
			if (body.action === 'start') daemonPhase = 'running';
			return jsonResponse({ ok: true, action: body.action, phase: daemonPhase === 'running' ? 'starting' : 'stopping' });
		}
		return null;
	});
	globalThis.fetch = router.fetch;

	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });

	await sleep(500); // probe + initial fetches
	check(window.location.search === '?keep=1', 'bootstrap token stripped from the URL', window.location.search);
	check(document.title === 'Civil Awareness Warrior', 'document.title set clean (CUA-3)', JSON.stringify(document.title));
	check(!document.title.includes(BOOTSTRAP), 'document.title carries no token substring');
	const stored = JSON.parse(localStorage.getItem('lh-web-dash') ?? 'null');
	check(stored?.bootstrap === BOOTSTRAP && stored?.origin === 'http://127.0.0.1:8420', 'bootstrap token stored origin-scoped', JSON.stringify(stored?.origin));
	check(router.count('/api/status') > 0, 'unlocked probe reached /api/status');
	check(grab().includes('My contribution'), 'dashboard rendered in web mode');

	// Focus gate: hidden + unfocused → ZERO requests, honest indicator.
	const doc = /** @type {any} */ (document);
	let focused = true;
	let visible = true;
	Object.defineProperty(doc, 'visibilityState', { get: () => (visible ? 'visible' : 'hidden'), configurable: true });
	doc.hasFocus = () => focused;
	const n0 = router.count('/api/status');
	visible = false;
	focused = false;
	document.dispatchEvent(new window.Event('visibilitychange'));
	await sleep(2600); // > one 2 s tick
	const n1 = router.count('/api/status');
	check(n1 === n0, 'hidden+unfocused doc → ZERO status fetches across a tick', `before=${n0} after=${n1}`);
	check(grab().includes('paused (background)'), '"paused (background)" indicator rendered while gated');
	visible = true;
	focused = true;
	document.dispatchEvent(new window.Event('visibilitychange'));
	await sleep(500); // immediate refresh on regaining focus
	const n2 = router.count('/api/status');
	check(n2 > n1, 'focus regained → immediate refresh', `after=${n2}`);
	check(!grab().includes('paused (background)'), 'indicator cleared when polling resumed');

	// CUA-2 bite: drive the mid-poll 401 → re-probe churn at the restore
	// boundary, then prove the 2 s ticker survived it — one arm total, and
	// a steady cadence over a 7 s window (a stall fails low, a duplicate
	// arm fails high).
	failStatusOnce = true;
	await sleep(2600); // > one 2 s tick: the 401 + re-probe + refresh cycle
	check(router.count('/api/status') >= 2, 'mid-poll 401 → re-probe churn ran', String(router.count('/api/status')));
	check(tickerArms === 1, 'exactly ONE 2 s ticker arm across mount + unlock + churn (no rearm churn)', String(tickerArms));
	const n3 = router.count('/api/status');
	await sleep(7000); // cadence window while visible + focused
	const n4 = router.count('/api/status');
	check(n4 - n3 >= 2 && n4 - n3 <= 5, 'restored focus → steady 2 s cadence (stall fails low, duplicate ticker fails high)', `7 s window: ${n4 - n3}`);

	// Web run/pause: pendingLabel swap + inline result; Quit absent.
	const pauseBtn = buttonByText('Pause');
	check(!!pauseBtn, 'primary Pause button rendered');
	if (pauseBtn) {
		click(pauseBtn);
		await sleep(400);
		check(router.count('/api/run-pause') === 1, 'POST /api/run-pause fired once');
		check(grab().includes('accepted — daemon is'), 'inline green result line rendered', grab().slice(-160));
		check(!!buttonByText('Resume'), 'button flipped to Resume after pause');
	}
	check(!buttonByText('Quit'), 'Quit button absent in web mode');
	check(!document.querySelector('#dryrun'), 'dry-run checkbox absent in web mode (read-only text instead)');
	check(grab().includes('change it in the desktop app'), 'dry-run state rendered read-only');
	check(grab().includes('Web dashboard · connected to local daemon'), 'web banner rendered');
	check(!grab().includes('demo mode'), 'demo banner absent in web mode');
	check(!document.querySelector('button[aria-label="Lock the dashboard"]'), 'Lock button hidden without a session (bootstrap only)');
	unmount(page);
}

if (PHASE === 'lockflow') {
	freshDom(`http://127.0.0.1:8420/?t=${BOOTSTRAP}`);
	const router = makeFetchRouter();
	router.on((path, init) => {
		if (path.endsWith('/api/status')) return jsonResponse(statusFixture('running'));
		if (path.endsWith('/api/auth/lock') && init.method === 'POST') return jsonResponse({ ok: true });
		if (path.endsWith('/api/settings-view')) return jsonResponse(viewFixture({ pwSet: false, keys: [] }));
		if (path.endsWith('/api/community-stats')) return jsonResponse(null);
		return null;
	});
	globalThis.fetch = router.fetch;

	const transport = await import('#lib/transport.js');
	transport.setSession('sess-abc', 999); // as if the unlock ceremony ran earlier
	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(500);
	const lockBtn = document.querySelector('button[aria-label="Lock the dashboard"]');
	check(!!lockBtn, 'Lock button rendered with a live session');
	if (lockBtn) {
		click(lockBtn);
		await sleep(400);
		check(router.count('/api/auth/lock') === 1, 'POST /api/auth/lock fired');
		const afterLock = JSON.parse(localStorage.getItem('lh-web-dash') ?? 'null');
		check(afterLock?.session === '' && afterLock?.bootstrap === BOOTSTRAP, 'session cleared locally, bootstrap kept', JSON.stringify(afterLock));
		check(!document.querySelector('button[aria-label="Lock the dashboard"]'), 'Lock button gone after lock');
	}
	unmount(page);
}

if (PHASE === 'lockfirst') {
	// LOCK-FIRST: the RAW URL (no ?t=, nothing stored) on a daemon-served
	// shell (marker present) IS the dashboard — the page mounts in web
	// mode, probes the ceremony tokenless, and renders the lock screen
	// with zero data fetches. A stale bootstrap (rotated at restart) is
	// anonymous on the ceremony, so the SAME raw URL still lands there.
	freshDom('http://127.0.0.1:8420/', { marked: true });
	const router = makeFetchRouter();
	/** @param {any} init */
	const bearerOf = (init) => String(init?.headers?.Authorization ?? '');
	router.on((path, init) => {
		if (path.endsWith('/api/status')) {
			// Only a LIVE session reads data; anything else 401s.
			return bearerOf(init).startsWith('Bearer sess-')
				? jsonResponse(statusFixture('running'))
				: jsonResponse({ ok: false, error: 'locked — unlock required' }, { status: 401 });
		}
		if (path.endsWith('/api/auth/options') && init.method === 'POST') {
			// The daemon answers tokenless (and stale-bearer) probes alike.
			return jsonResponse({
				challenge: b64u('0123456789abcdef0123456789abcdef'),
				password_enabled: true,
				webauthn_enabled: true
			});
		}
		if (path.endsWith('/api/auth/password')) {
			const body = JSON.parse(init.body ?? '{}');
			return body.password === 'correct-horse'
				? jsonResponse({ ok: true, token: 'sess-raw-1', expires_at: 99 })
				: jsonResponse({ ok: false, error: 'invalid credentials' }, { status: 401 });
		}
		return null;
	});
	globalThis.fetch = router.fetch;

	const transport = await import('#lib/transport.js');
	check(transport.detectMode() === 'web', 'marker present + no tokens → web mode (raw URL)');
	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(500);
	check(grab().includes('Dashboard locked'), 'raw URL lands on the lock screen');
	check(router.count('/api/status') === 0, 'tokenless probe never touches /api/status');
	check(router.count('/api/auth/options') >= 1, 'tokenless ceremony probe fired');
	check(!document.querySelector('button[aria-label="Open settings"]'), 'settings hidden while locked');
	check(!grab().includes('demo mode'), 'no demo fallback in web mode');

	// Wrong password → generic inline error; right one → full dashboard.
	const submitPw = async () => {
		document
			.querySelector('form.lock-row')
			?.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
		await sleep(250);
	};
	/** @type {any} */
	const pwInput = document.querySelector('#lock-password');
	pwInput.value = 'wrong';
	pwInput.dispatchEvent(new window.Event('input', { bubbles: true }));
	await submitPw();
	check(grab().includes('invalid credentials'), 'raw-URL unlock: wrong password → inline 401');
	pwInput.value = 'correct-horse';
	pwInput.dispatchEvent(new window.Event('input', { bubbles: true }));
	await submitPw();
	await sleep(300);
	check(grab().includes('running') || grab().includes('Activity'), 'unlock grants the full dashboard');
	check(!!document.querySelector('button[aria-label="Lock the dashboard"]'), 'Lock button back after unlock');
	unmount(page);

	// Restart discipline: the app restarted, every token is dead. The SAME
	// raw URL (marker, dead stored bootstrap) still lands on the lock
	// screen — never a badtoken dead-end.
	const before = { status: router.count('/api/status'), options: router.count('/api/auth/options') };
	localStorage.setItem(
		'lh-web-dash',
		JSON.stringify({
			origin: location.origin,
			bootstrap: 'dead'.repeat(16),
			session: '',
			sessionExpires: null
		})
	);
	const page2 = mount(Page, { target: document.getElementById('app') });
	await sleep(500);
	check(
		router.count('/api/status') === before.status + 1,
		'stale bootstrap is re-classified via /api/status'
	);
	check(
		router.count('/api/auth/options') > before.options,
		'stale bearer falls through to the tokenless ceremony probe'
	);
	check(grab().includes('Dashboard locked'), 'dead tokens → lock screen, not badtoken');
	check(!grab().includes('cannot reach the dashboard daemon'), 'no daemon-unreachable false alarm');
	unmount(page2);
}

if (PHASE === 'lockfirst-methodless') {
	// LOCK-FIRST, fresh install: the daemon answers the tokenless probe
	// with NO method configured — the configure-hint lock state renders
	// (first-run needs the tray ?t= URL; registration is desktop-only).
	freshDom('http://127.0.0.1:8420/', { marked: true });
	const router = makeFetchRouter();
	router.on((path, init) => {
		if (path.endsWith('/api/status')) {
			return jsonResponse({ ok: false, error: 'locked — unlock required' }, { status: 401 });
		}
		if (path.endsWith('/api/auth/options') && init.method === 'POST') {
			return jsonResponse({ challenge: null, password_enabled: false, webauthn_enabled: false });
		}
		return null;
	});
	globalThis.fetch = router.fetch;

	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(500);
	check(grab().includes('Dashboard locked'), 'methodless daemon still renders the LOCK state');
	check(
		grab().includes('No unlock method is configured yet'),
		'configure hint renders (desktop app registers the first method)'
	);
	check(
		grab().includes('copy URL'),
		'hint names the tray affordance for first-run setup'
	);
	check(router.count('/api/status') === 0, 'tokenless probe never touches /api/status');
	check(!grab().includes('demo mode'), 'no demo fallback on a live daemon');
	unmount(page);
}

if (PHASE === 'lockfirst-demo-fallback') {
	// The bite: WITHOUT the daemon's shell marker, a tokenless page must
	// stay in demo mode — even when a daemon-shaped server would answer.
	// This is what keeps `npm run dev`/preview synthetic, and it proves
	// the marker is the ONLY tokenless route into web mode.
	freshDom('http://localhost:5173/'); // dev-server origin, unmarked shell
	const router = makeFetchRouter();
	router.on((path, init) => {
		if (path.endsWith('/api/auth/options') && init.method === 'POST') {
			return jsonResponse({ challenge: null, password_enabled: true, webauthn_enabled: true });
		}
		return null;
	});
	globalThis.fetch = router.fetch;

	const transport = await import('#lib/transport.js');
	check(transport.detectMode() === 'demo', 'no marker + no token → demo (bite)');
	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(400);
	check(router.count('/api/auth/options') === 0, 'demo mode never probes the ceremony');
	const total = [...router.counts.values()].reduce((a, n) => a + n, 0);
	check(total === 0, 'demo mode makes ZERO requests', String(total));
	check(grab().includes('demo mode'), 'demo tag honest about being synthetic');
	unmount(page);
}

if (PHASE === 'lockscreen') {
	freshDom('http://127.0.0.1:8420/');
	const router = makeFetchRouter();
	const pwQueue = [
		{ res: jsonResponse({ ok: false, error: 'invalid credentials' }, { status: 401 }) },
		{ res: jsonResponse({ ok: false, error: 'too many attempts — slow down' }, { status: 429, headers: { 'retry-after': '7' } }) },
		{ res: jsonResponse({ ok: true, token: 'sess-token-1', expires_at: 123 }) }
	];
	router.on((path, init) => {
		if (path.endsWith('/api/auth/options')) {
			return jsonResponse({ challenge: b64u('0123456789abcdef0123456789abcdef'), password_enabled: true, webauthn_enabled: true });
		}
		if (path.endsWith('/api/auth/password')) {
			return pwQueue.shift()?.res ?? jsonResponse({ ok: false, error: 'invalid credentials' }, { status: 401 });
		}
		return null;
	});
	globalThis.fetch = router.fetch;

	const { mount, unmount } = await import('svelte');
	const { default: LockScreen } = await import('./lockscreen.client.js');
	let unlockedWith = /** @type {any} */ (null);
	const screen = mount(LockScreen, {
		target: document.getElementById('app'),
		props: { flags: { password_enabled: true, webauthn_enabled: false }, onUnlocked: (t, e) => (unlockedWith = { t, e }) }
	});
	await sleep(200);
	check(grab().includes('Dashboard locked'), 'lock screen mounted');
	check(!!document.querySelector('#lock-password'), 'password input rendered (password_enabled)');
	check(!grab().includes('security key'), 'webauthn button absent when webauthn_enabled=false');

	const submitPw = async () => {
		document.querySelector('form.lock-row')?.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
		await sleep(250);
	};
	const pwInput = /** @type {any} */ (document.querySelector('#lock-password'));
	pwInput.value = 'wrong';
	pwInput.dispatchEvent(new window.Event('input', { bubbles: true }));
	await submitPw();
	check(grab().includes('invalid credentials'), '401 → inline red result');
	pwInput.value = 'still-wrong';
	pwInput.dispatchEvent(new window.Event('input', { bubbles: true }));
	await submitPw();
	check(grab().includes('wait 7 seconds'), '429 + Retry-After rendered in the result line');
	pwInput.value = 'correct-horse';
	pwInput.dispatchEvent(new window.Event('input', { bubbles: true }));
	await submitPw();
	check(
		unlockedWith?.t === 'sess-token-1' && unlockedWith?.e === 123,
		'success handed token + expires_at to onUnlocked',
		JSON.stringify(unlockedWith)
	);
	unmount(screen);
	await sleep(100);

	// ── WD-F2 bite: the ceremony forwards b64url STRINGS, not buffers ──
	// jsdom has no navigator.credentials; stub it with REAL ArrayBuffers,
	// exactly what a browser hands the component. Without the bytesToB64url
	// encode step the verify body carries raw ArrayBuffers (which
	// JSON.stringify to {}), and every assertion below fails.
	let capturedVerify = /** @type {any} */ (null);
	Object.defineProperty(globalThis, 'navigator', {
		configurable: true,
		value: {
			credentials: {
				get: async () => ({
					id: 'AAAA',
					response: {
						clientDataJSON: new ArrayBuffer(4),
						authenticatorData: new ArrayBuffer(4),
						signature: new ArrayBuffer(8)
					}
				})
			}
		}
	});
	router.on((path, init) => {
		if (path.endsWith('/api/auth/webauthn/verify') && init.method === 'POST') {
			capturedVerify = JSON.parse(init.body);
			return jsonResponse({ ok: true, token: 'sess-key-1', expires_at: 456 });
		}
		return null;
	});
	let unlockedByKey = /** @type {any} */ (null);
	const keyScreen = mount(LockScreen, {
		target: document.getElementById('app'),
		props: { flags: { password_enabled: true, webauthn_enabled: true }, onUnlocked: (t, e) => (unlockedByKey = { t, e }) }
	});
	await sleep(200);
	const keyBtn = buttonByText('Unlock with security key');
	check(!!keyBtn, 'security-key button rendered when webauthn_enabled=true');
	check(!!navigator.credentials, 'navigator.credentials stub in place');
	if (keyBtn) {
		click(keyBtn);
		await sleep(400);
		check(
			unlockedByKey?.t === 'sess-key-1' && unlockedByKey?.e === 456,
			'key unlock handed token + expires_at to onUnlocked',
			JSON.stringify(unlockedByKey)
		);
		check(router.count('/api/auth/webauthn/verify') === 1, 'POST /api/auth/webauthn/verify fired');
	}
	check(!!capturedVerify, 'verify route captured the forwarded assertion body');
	const forwarded = capturedVerify?.response ?? {};
	for (const field of ['clientDataJSON', 'authenticatorData', 'signature']) {
		const v = forwarded[field];
		check(
			typeof v === 'string' && v.length > 0 && /^[A-Za-z0-9_-]+$/.test(v),
			`forwarded response.${field} is a non-empty b64url string (WD-F2)`,
			JSON.stringify(v)
		);
	}
	unmount(keyScreen);
}

if (PHASE === 'webhost') {
	// WD-F1 bite: the tray's HOST-mode URL carries the bootstrap token
	// (dashboard_url emits https://host/?t=…), so a page mounted from a
	// configured-host URL runs as the REAL dashboard — never the synthetic
	// demo. Pre-fix, the product URL carried no token and this exact
	// mount landed in demo mode (fabricated status, no daemon calls).
	freshDom(`https://box.example.test/?t=${BOOTSTRAP}`);
	const transport = await import('#lib/transport.js');
	check(transport.detectMode() === 'web', 'host-mode URL with token → detectMode() === web', transport.detectMode());
	const router = makeFetchRouter();
	router.on((path) => {
		if (path.endsWith('/api/status')) return jsonResponse(statusFixture('running'));
		if (path.endsWith('/api/settings-view')) return jsonResponse(viewFixture());
		if (path.endsWith('/api/community-stats')) return jsonResponse(null);
		return null;
	});
	globalThis.fetch = router.fetch;

	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(500);
	check(!document.querySelector('.demo-tag'), 'NO .demo-tag in the DOM for a host-mode URL');
	check(!grab().includes('demo mode'), 'no demo banner text');
	check(grab().includes('Web dashboard · connected to local daemon'), 'web banner rendered from the configured host');
	check(router.count('/api/status') > 0, 'host-mode page fetched LIVE status (demo never touches the wire)');
	const stored = JSON.parse(localStorage.getItem('lh-web-dash') ?? 'null');
	check(
		stored?.bootstrap === BOOTSTRAP && stored?.origin === 'https://box.example.test',
		'bootstrap token stored for the host origin',
		JSON.stringify(stored?.origin)
	);
	check(grab().includes('My contribution'), 'real status rendered in host mode', grab().slice(0, 160));
	unmount(page);
}

if (PHASE === 'dialog') {
	freshDom('http://127.0.0.1:8420/');
	const router = makeFetchRouter();
	router.on((path, init) => {
		if (path.endsWith('/api/auth/register/options') && init.method === 'POST') {
			if (JSON.parse(init.body).token !== 'regtok-123') {
				return jsonResponse({ ok: false, error: 'registration window invalid or expired' }, { status: 400 });
			}
			return jsonResponse({
				rp: { id: 'dash.example.test', name: 'Civil Awareness Warrior dashboard' },
				user: { id: b64u('caw-dashboard-local'), name: 'dashboard', displayName: 'Dashboard operator' },
				challenge: b64u('fedcba9876543210fedcba9876543210'),
				pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
				timeout: 600000,
				attestation: 'none',
				authenticatorSelection: { userVerification: 'preferred' },
				excludeCredentials: []
			});
		}
		return null;
	});
	globalThis.fetch = router.fetch;

	const { mount, unmount } = await import('svelte');
	const { default: SettingsDialog } = await import('./dialog.client.js');
	let closeRequested = false;
	const dlg = mount(SettingsDialog, {
		target: document.getElementById('app'),
		props: {
			view: viewFixture(),
			status: { phase: 'running', staging: 'staging: local (dry run)', llm: { status: 'off', api_key_present: true } },
			mode: 'web',
			onClose: () => (closeRequested = true)
		}
	});
	await sleep(300);
	check(!!document.querySelector('[role="dialog"]'), 'dialog mounted with mode=web');
	for (const forbidden of ['Save settings', 'Test connection', 'Check now', 'Register', 'Unregister', 'Download model', 'Free disk', 'Can I AI?', 'Remove key', 'Remove stored key', 'Register security key', 'Remove password', 'Copy token', 'Remove']) {
		check(!buttonByText(forbidden), `write affordance absent in web mode: "${forbidden}" button`);
	}
	for (const sel of ['#coord-url', '#dlg-pubkey', '#conc-range', '#lm-key', '#lm-mode', 'input[type=password]', 'input[type=range]', 'input[type=checkbox]']) {
		check(!document.querySelector(sel), `write-only input absent in web mode: ${sel}`);
	}
	check(grab().includes('Dashboard password') && grab().includes('set'), 'password_set fact rendered');
	check(grab().includes('Backup YubiKey'), 'webauthn key label rendered');
	check(grab().includes('1 registered'), 'key count rendered');
	check(grab().includes('configured (…e8a1c4)'), 'contract-key presence rendered');
	check(grab().includes('stored (sent only to the endpoint)'), 'api_key_present fact rendered');
	check(grab().includes('enabled · port 8420'), 'web dashboard config rendered');
	check(grab().includes('Register a security key'), 'registration section rendered');

	// Registration flow through the real dialog: token → options → rpId/origin.
	const regToken = /** @type {any} */ (document.querySelector('#reg-token'));
	check(!!regToken, 'registration token input rendered');
	regToken.value = 'bad-token';
	regToken.dispatchEvent(new window.Event('input', { bubbles: true }));
	click(buttonByText('Continue'));
	await sleep(250);
	check(grab().includes('registration window invalid or expired'), 'invalid window token → inline red');
	regToken.value = 'regtok-123';
	regToken.dispatchEvent(new window.Event('input', { bubbles: true }));
	click(buttonByText('Continue'));
	await sleep(250);
	check(grab().includes('dash.example.test'), 'effective rpId displayed before create()');
	check(grab().includes('http://127.0.0.1:8420'), 'page origin displayed');
	check(grab().includes('no WebAuthn'), 'honest no-WebAuthn hint in a WebAuthn-less environment');
	click(buttonByText('Create key on this host'));
	await sleep(250);
	check(grab().includes('navigator.credentials'), 'create() failure surfaced inline (no silent dead button)');
	check(router.count('/api/auth/register/options') === 2, 'options route called once per attempt');

	// Close via the head ✕: the dialog asks the PARENT to close (onClose);
	// the parent unmounts. Unmounting is asserted on the parent side here.
	click(document.querySelector('button[aria-label="Close settings"]'));
	await sleep(200);
	check(closeRequested, 'head ✕ requested close from the parent');
	unmount(dlg);
	await sleep(100);
	check(!document.querySelector('[role="dialog"]'), 'dialog unmounts cleanly');
}

if (PHASE === 'operator') {
	// CAW-BRIDGE-2: the Operator button. Renders IFF /api/status says
	// operator_bridge.ready === true (web transport only); click → POST
	// /api/operator-handoff (Origin + JSON on the wire) → window.open of the
	// URL from the response. Failure → inline line, button stays (retry
	// re-mints server-side). Direction 2 (ready flips false → absent) and
	// the Tauri-mode absence live at the end of this phase / next phase.
	freshDom(`http://127.0.0.1:8420/?t=${BOOTSTRAP}`);
	const router = makeFetchRouter();
	let bridge = { detected: true, ready: true };
	const opened = [];
	// The FIRST handoff answer is held back so the in-flight label swap is
	// observable; later calls answer immediately.
	let releaseHandoff = () => {};
	let handoffGate = Promise.resolve();
	let gateArmed = false;
	let handoffFailOnce = false;
	router.on((path, init) => {
		if (path.endsWith('/api/status') && (init.method ?? 'GET') === 'GET') {
			return jsonResponse({ ...statusFixture('paused'), operator_bridge: bridge });
		}
		if (path.endsWith('/api/settings-view')) return jsonResponse(viewFixture());
		if (path.endsWith('/api/community-stats')) return jsonResponse(null);
		return null;
	});
	router.on(async (path, init) => {
		if (path.endsWith('/api/operator-handoff') && init.method === 'POST') {
			// The daemon's browser gate — assert the parts OUR code puts on
			// the wire: application/json + Bearer. Same-origin Origin is
			// attached by the REAL browser runtime on every POST fetch;
			// jsdom's stubbed fetch has no such layer, so demanding it here
			// would 403 every leg (it is verified in the live smoke pass).
			const h = init.headers ?? {};
			const ct = String(h['Content-Type'] ?? h['content-type'] ?? '');
			if (!ct.startsWith('application/json')) {
				return jsonResponse({ ok: false, error: 'gate refused' }, { status: 415 });
			}
			const auth = String(h['Authorization'] ?? h['authorization'] ?? '');
			if (!auth.startsWith('Bearer ')) {
				return jsonResponse({ ok: false, error: 'no token' }, { status: 401 });
			}
			if (gateArmed) {
				gateArmed = false;
				await handoffGate;
			}
			if (handoffFailOnce) {
				handoffFailOnce = false;
				return jsonResponse({ ok: false, error: 'operator app did not accept the handoff' }, { status: 502 });
			}
			return jsonResponse({ ok: true, url: 'http://127.0.0.1:8421/', code: 'feedface'.repeat(8) });
		}
		return null;
	});
	globalThis.fetch = router.fetch;
	window.open = (u) => {
		opened.push(String(u));
		return null;
	};

	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(600); // probe + initial fetches

	// Direction 1: ready → the button renders in the status header.
	const btn = buttonByText('Operator');
	check(!!btn, 'ready=true → Operator button renders');

	// Click: the POST carries Origin + JSON + Bearer; the pending label
	// swaps ON the button while the handoff is in flight.
	gateArmed = true;
	handoffGate = new Promise((r) => (releaseHandoff = r));
	click(btn);
	await sleep(250);
	check(!!buttonByText('Opening…'), 'in-flight label on the button');
	check(router.count('/api/operator-handoff') === 1, 'click POSTs /api/operator-handoff');
	releaseHandoff();
	await sleep(300);
	check(
		opened.length === 1 && opened[0] === 'http://127.0.0.1:8421/',
		'success opens the RESPONSE url in a new tab',
		opened.join(', ')
	);
	check(
		grab().includes('paste this sign-in code') && grab().includes('feedface'.repeat(8)),
		'the sign-in code renders inline for the console login paste'
	);
	check(!!buttonByText('Operator'), 'label restores after success');

	// Operator-side failure: inline red line, button stays (retryable).
	handoffFailOnce = true;
	click(buttonByText('Operator'));
	await sleep(300);
	check(
		grab().includes('operator app did not accept the handoff'),
		'operator-side failure renders the server message inline'
	);
	check(!!buttonByText('Operator'), 'button stays after failure (retry, never a ghost)');
	check(router.count('/api/operator-handoff') === 2, 'retry issues a fresh POST');

	// Direction 2: the probe flips ready=false → the button ABSENTS on the
	// next poll cycle (never a disabled ghost).
	bridge = { detected: true, ready: false };
	await sleep(2500); // one 2 s poll cycle + slack
	check(!buttonByText('Operator'), 'ready=false → button absent (render gap, no ghost)');
	check(!buttonByText('Opening…'), 'no pending residue after removal');
	unmount(page);
}

if (PHASE === 'operator-tauri') {
	// The button is WEB-ONLY by design (the handoff route is /api/*): the
	// Tauri webview gets operator_bridge on get_status but must never
	// render a click target that would fetch a route it does not have.
	freshDom('http://tauri.localhost/');
	// Minimal Tauri internals: detectMode flips to 'tauri'; transformCallback
	// exists in the real runtime (the page's listen() needs it); invoke NEVER
	// SETTLES so the tauri transport stays pending without unhandled
	// rejections — this phase only asserts zero web fetches + no button.
	let cbSeq = 0;
	globalThis.window.__TAURI_INTERNALS__ = {
		transformCallback: (cb) => {
			cbSeq += 1;
			globalThis.window[`_tauri_cb_${cbSeq}`] = cb;
			return cbSeq;
		},
		invoke: () => new Promise(() => {})
	};
	const router = makeFetchRouter();
	router.on((path, init) => {
		if (path.endsWith('/api/status')) return jsonResponse({ ...statusFixture('running'), operator_bridge: { detected: true, ready: true } });
		return null;
	});
	let fetched = 0;
	globalThis.fetch = (input, init) => {
		fetched += 1;
		return router.fetch(input, init);
	};
	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(700);
	check(!buttonByText('Operator'), 'tauri mode: ready=true but the button never renders');
	check(fetched === 0, 'tauri mode: zero /api fetches', String(fetched));
	unmount(page);
}

if (PHASE === 'startlabels') {
	// OC-RT-04 defense-in-depth (ARM first-boot checkbox card, t_f9da39ab):
	// the Start control must state the mode OUTSIDE the checkbox — dry-run
	// wording when dry_run is true (or unknown), LIVE wording when persisted
	// dry_run=false, never silently as dry. Tauri-stubbed mount with a real
	// user path: the main-window #dryrun checkbox's onchange saves through
	// invoke('save_settings') and the page's own refresh() re-reads status,
	// so the assertions ride the exact flow a volunteer drives. The stubbed
	// backend mirrors the save into scripted state; phase flips are scripted
	// between clicks because a fresh boot sits in idle, not running.
	freshDom('http://tauri.localhost/');
	let cbSeq = 0;
	/** @type {{ phase: string, dry_run: boolean }} */
	let scripted = { phase: 'idle', dry_run: true };
	globalThis.window.__TAURI_INTERNALS__ = {
		transformCallback: (cb) => {
			cbSeq += 1;
			globalThis.window[`_tauri_cb_${cbSeq}`] = cb;
			return cbSeq;
		},
		invoke: /** @param {string} cmd @param {any} [args] */ (cmd, args) => {
			if (cmd === 'get_status') {
				return Promise.resolve({
					...statusFixture(scripted.phase),
					dry_run: scripted.dry_run,
					operator_bridge: { detected: false, ready: false }
				});
			}
			if (cmd === 'get_settings_view') {
				return Promise.resolve({ ...viewFixture(), dry_run: scripted.dry_run });
			}
			if (cmd === 'save_settings') {
				scripted.dry_run = Boolean(args?.input?.dry_run);
				return Promise.resolve(null);
			}
			return Promise.resolve(null);
		}
	};
	const { mount, unmount } = await import('svelte');
	const { default: Page } = await import('./page.client.js');
	const page = mount(Page, { target: document.getElementById('app') });
	await sleep(700);
	const startBtn = document.querySelector('button.primary');
	check(!!startBtn, 'idle first boot: primary button rendered');
	check(
		startBtn?.textContent.trim() === 'Start (dry run — submits nothing)',
		'idle dry_run=true: label states dry run',
		startBtn?.textContent.trim() ?? 'none'
	);
	const dryBox = document.querySelector('#dryrun');
	check(!!dryBox && dryBox.checked === true, 'idle dry_run=true: checkbox rendered checked');
	dryBox?.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(600);
	check(
		startBtn?.textContent.trim() === 'Start (LIVE — will submit results)',
		'saved dry_run=false reads LIVE on the button, never as dry',
		startBtn?.textContent.trim() ?? 'none'
	);
	scripted.phase = 'error';
	dryBox?.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(600);
	check(
		startBtn?.textContent.trim() === 'Retry (dry run — submits nothing)',
		'error dry_run=true: Retry states dry run',
		startBtn?.textContent.trim() ?? 'none'
	);
	dryBox?.dispatchEvent(new window.MouseEvent('click', { bubbles: true, cancelable: true }));
	await sleep(600);
	check(
		startBtn?.textContent.trim() === 'Retry (LIVE — will submit results)',
		'error dry_run=false: Retry states LIVE',
		startBtn?.textContent.trim() ?? 'none'
	);
	unmount(page);
}

console.log(`PHASE(${PHASE}): ${passes}/${passes + failures.length} PASS`);
if (failures.length) console.log('FAILURES:', failures.join(' || '));
process.exit(failures.length ? 1 : 0);
