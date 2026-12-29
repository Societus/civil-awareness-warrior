<script>
	import { invoke } from '@tauri-apps/api/core';
	import { listen } from '@tauri-apps/api/event';
	import { untrack } from 'svelte';
	import SettingsDialog from '#lib/SettingsDialog.svelte';
	import LockScreen from '#lib/LockScreen.svelte';
	import UpdateNotice from '#lib/UpdateNotice.svelte';
	import { detectMode, captureBootstrapToken, clearSession, getTokens, setSession, api, apiData } from '#lib/transport.js';
	import {
		makeDemoStatus,
		makeDemoCommunity,
		makeDemoSettingsView,
		demoSaveSettings,
		demoStartContributor,
		demoPauseContributor
	} from '#lib/demo.js';

	// Three transports share this SPA (WD-3): the Tauri webview (invoke),
	// the web dashboard (fetch /api/* with the dashboard token), and the
	// browser demo preview (synthetic data, untouched). Detection lives in
	// the transport shim.
	const MODE = detectMode();
	const inTauri = MODE === 'tauri';
	const isWeb = MODE === 'web';
	const demoStartedAtMs = Date.now();

	/** @type {any} */
	let status = $state(null);
	/** @type {any} */
	let view = $state(null);
	/** @type {any} */
	let community = $state(null);
	let error = $state('');
	let note = $state('');
	let busy = $state(false);
	/** Web session state: 'connecting' | 'unlocked' | 'locked' | 'badtoken'. */
	let webState = $state('connecting');
	/** Auth-method flags for the lock screen (POST /api/auth/options). @type {any} */
	let lockFlags = $state(null);
	let webHasSession = $state(false);
	/** Focus-gate: the status poll holds while the doc is hidden/unfocused. */
	let pollGated = $state(false);
	/** Web run/pause: pending label on the button + inline result line. */
	let runPending = $state('');
	let runResult = $state(/** @type {{ ok: boolean, text: string } | null} */ (null));
	/** Operator handoff (web): pending label on the button + inline result line. */
	let opPending = $state('');
	let opResult = $state(/** @type {{ ok: boolean, text: string, code: string } | null} */ (null));
	// ?settings in the URL opens the dialog on load — a dev affordance that
	// lets headless-browser verification reach the dialog without clicking.
	const openSettingsParam =
		typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('settings');
	let settingsOpen = $state(openSettingsParam);
	/** Wall-clock anchor so the per-lease timers tick between polls. */
	let now = $state(Date.now());

	/**
	 * Per-lease elapsed tracking. The lib's stats handle carries no lease
	 * age, so each slot's current chunk_id gets a first-seen timestamp;
	 * elapsed is keyed on chunk_id, so verifying→executing→submitting all
	 * share one timer and a new lease resets it. Accuracy is ± the poll
	 * interval (2 s), plenty for a glance-at display.
	 * @type {Map<number, { chunkId: string | null, sinceMs: number }>}
	 */
	const leaseStarts = new Map();

	/** @param {any} st */
	function trackLeases(st) {
		const at = Date.now();
		/** @type {any[]} */
		const slots = st?.slots ?? [];
		for (const s of slots) {
			const id = s.chunk_id ?? null;
			const rec = leaseStarts.get(s.slot);
			if (!rec || rec.chunkId !== id) {
				leaseStarts.set(s.slot, { chunkId: id, sinceMs: at });
			}
		}
		for (const key of [...leaseStarts.keys()]) {
			if (!slots.some((s) => s.slot === key)) leaseStarts.delete(key);
		}
	}

	/**
	 * Pull the lib's stats handle via get_status (2 s tick, async invoke —
	 * the UI thread never blocks). On the web transport the same three
	 * payloads arrive over /api/*; outside both, the synthetic demo status
	 * takes the same code path so the dashboard + settings are previewable
	 * in a browser.
	 *
	 * IMPORTANT: results land in LOCAL variables before being written to
	 * state, and all reads of them use the locals. Calling this synchronously
	 * from the polling $effect would otherwise make the effect READ the same
	 * state it WRITES (trackLeases(status)) → self-triggering →
	 * effect_update_depth_exceeded. (In the Tauri branch the awaits untrack
	 * the writes, but the demo branch has none.)
	 */
	async function refresh() {
		if (isWeb && webState !== 'unlocked') return; // locked/connecting: zero requests
		try {
			/** @type {any} */
			let st;
			/** @type {any} */
			let vw;
			/** @type {any} */
			let cm;
			if (inTauri) {
				st = await invoke('get_status');
				vw = await invoke('get_settings_view');
				cm = await invoke('community_stats');
			} else if (isWeb) {
				st = await apiData('/api/status');
				vw = await apiData('/api/settings-view');
				cm = await apiData('/api/community-stats');
			} else {
				const t = Math.max(1, Math.floor((Date.now() - demoStartedAtMs) / 1000));
				st = makeDemoStatus(t);
				vw = makeDemoSettingsView();
				cm = makeDemoCommunity();
			}
			status = st;
			view = vw;
			community = cm;
			trackLeases(st);
		} catch (e) {
			if (isWeb && /** @type {any} */ (e)?.status === 401) {
				// Session expired or revoked mid-poll: re-classify the stored
				// tokens (drops the dead session; lands on the lock screen when
				// auth is configured) instead of flashing an error banner.
				status = null;
				view = null;
				community = null;
				await probeWeb();
				return;
			}
			error = errText(e);
		}
	}

	/**
	 * Focus-gated polling: the 2 s tick fires ONLY while the document is
	 * visible AND focused — zero requests when minimized or on another tab
	 * (the operator's explicit efficiency requirement). Regaining focus
	 * refreshes immediately instead of waiting out the interval. The
	 * "paused (background)" pill keeps the state honest.
	 */
	function pollAllowed() {
		return document.visibilityState === 'visible' && document.hasFocus();
	}

	$effect(() => {
		const update = () => {
			const allowed = pollAllowed();
			pollGated = !allowed;
			if (allowed) refresh();
		};
		document.addEventListener('visibilitychange', update);
		window.addEventListener('focus', update);
		window.addEventListener('blur', update);
		return () => {
			document.removeEventListener('visibilitychange', update);
			window.removeEventListener('focus', update);
			window.removeEventListener('blur', update);
		};
	});

	/**
	 * Web session probe: classify what we hold against the daemon. A
	 * session token that reads /api/status → unlocked; a dead session is
	 * dropped and the bootstrap re-classified (200 = no auth configured —
	 * WD-1 back-compat —, 401 = configured → lock screen with the method
	 * flags from /api/auth/options). With NO token at all (raw URL,
	 * LOCK-FIRST) the ceremony probe decides directly: method flags →
	 * locked; the daemon answering at all proves the origin IS the
	 * dashboard, so an unconfigured method renders the lock screen's
	 * configure hint. Anything else → badtoken hint; there is no demo
	 * fallback in web mode — synthetic data would lie.
	 */
	async function probeWeb() {
		webState = 'connecting';
		const { session, bootstrap } = getTokens();
		if (session || bootstrap) {
			try {
				await apiData('/api/status');
				webState = 'unlocked';
				webHasSession = Boolean(session);
				error = '';
				await refresh();
				return;
			} catch (e) {
				if (/** @type {any} */ (e)?.status !== 401) {
					webState = 'badtoken';
					error = errText(e);
					return;
				}
			}
			if (session) {
				clearSession();
				webHasSession = false;
				await probeWeb();
				return;
			}
		}
		const opt = await api('/api/auth/options', { method: 'POST', body: {} });
		if (opt.ok && opt.data && typeof opt.data === 'object' && 'webauthn_enabled' in opt.data) {
			// It IS the daemon. Method flags present → the lock screen;
			// methodless → the same lock screen renders its configure hint
			// (first-run setup needs the tray-copied ?t= URL, registration
			// is desktop-only).
			lockFlags = opt.data;
			webState = 'locked';
			error = '';
		} else {
			webState = 'badtoken';
			error =
				'cannot reach the dashboard daemon — reopen the URL from the tray (Web dashboard — copy URL)';
		}
	}

	$effect(() => {
		// CUA-3: the title is derived from the URL at load, so the pre-strip
		// ?t=<bootstrap token> sat in the window/tab title (window lists,
		// shoulder-surfing). Nothing else ever sets it — set it clean here.
		if (typeof document !== 'undefined') document.title = 'Civil Awareness Warrior';
		if (!isWeb) return;
		captureBootstrapToken();
		probeWeb();
	});

	$effect(() => {
		// CUA-2: the ticker is armed EXACTLY ONCE for the component's
		// lifetime. refresh() reads `webState` before its first await, so a
		// tracked call here would make every session-state flip re-run this
		// effect (teardown + re-arm of the interval) — the churn the live
		// CUA pass caught corrupting the cadence both ways after
		// minimize→restore (silent stall / duplicate ticker). Session
		// transitions already refresh through probeWeb/onWebUnlocked, and
		// the tick callback runs outside tracking by nature. Contract: 2 s
		// while visible && focused, zero otherwise, exactly one ticker.
		untrack(refresh);
		const poll = setInterval(() => {
			if (pollAllowed()) refresh();
			else pollGated = true;
		}, 2000); // 1–2 s stats tick, focus-gated
		const clock = setInterval(() => (now = Date.now()), 1000); // lease timers
		return () => {
			clearInterval(poll);
			clearInterval(clock);
		};
	});

	// Tray "Settings…" opens the settings dialog (the Rust side shows the
	// window and emits this event; Tauri only). The write happens inside an
	// event callback, not the effect body, so it never re-triggers the effect.
	$effect(() => {
		if (!inTauri) return;
		/** @type {any} */
		let unlisten = null;
		let alive = true;
		listen('lh-settings', () => {
			error = '';
			note = '';
			settingsOpen = true;
		}).then((f) => {
			if (alive) unlisten = f;
			else f();
		});
		return () => {
			alive = false;
			unlisten?.();
		};
	});

	/** FieldError-shaped rejections ({field, message}) arrive as objects. */
	/** @param {any} e @returns {string} */
	function errText(e) {
		return e && typeof e === 'object' && typeof e.message === 'string' ? e.message : String(e);
	}

	/**
	 * @param {string} cmd
	 * @param {any} [args]
	 */
	async function call(cmd, args) {
		busy = true;
		error = '';
		note = '';
		try {
			const r = args === undefined ? await invoke(cmd) : await invoke(cmd, args);
			if (typeof r === 'string') note = r;
			await refresh();
		} catch (e) {
			error = errText(e);
			await refresh();
		} finally {
			busy = false;
		}
	}

	/** Demo-mode Start/Pause: drive the synthetic session, then re-render. */
	/** @param {() => void} fn */
	function demoRunAction(fn) {
		error = '';
		note = '';
		try {
			fn();
			refresh();
		} catch (e) {
			error = errText(e);
		}
	}

	/**
	 * Web Start/Pause: the ONE operational write the dashboard exposes —
	 * POST /api/run-pause, the same wire the tray menu drives. In-flight
	 * state shows ON the button (pendingLabel swap); the outcome renders
	 * inline next to the controls, where the eyes are.
	 */
	async function webRunAction() {
		if (runPending) return;
		const toPause = phase === 'running';
		runPending = toPause ? 'Pausing…' : 'Starting…';
		runResult = null;
		error = '';
		try {
			const r = await apiData('/api/run-pause', {
				method: 'POST',
				body: { action: toPause ? 'pause' : 'start' }
			});
			runResult = {
				ok: true,
				text: `${r?.action ?? (toPause ? 'pause' : 'start')} accepted — daemon is ${r?.phase ?? 'settling'}`
			};
		} catch (e) {
			runResult = { ok: false, text: errText(e) };
		} finally {
			runPending = '';
			await refresh();
		}
	}

	/**
	 * Operator handoff (web only): POST /api/operator-handoff — the daemon
	 * verifies this browser's session, mints a single-use 60 s code, deposits
	 * it with the local operator console, and returns the console URL + the
	 * code. The console tab opens on its own sign-in page, where the code is
	 * PASTED (the console's CSRF gate refuses cross-origin redeem fetches, so
	 * there is no automatic path — its login page says exactly this). The code
	 * is shown here because this browser is already the authenticated party.
	 * Failures render inline and the button stays — each retry re-mints a
	 * fresh code, never a replay.
	 */
	async function operatorHandoff() {
		if (opPending) return;
		opPending = 'Opening…';
		opResult = null;
		error = '';
		try {
			const r = await apiData('/api/operator-handoff', { method: 'POST', body: {} });
			const url = typeof r?.url === 'string' ? r.url : '';
			const code = typeof r?.code === 'string' ? r.code : '';
			if (!url || !code) throw new Error('handoff response missing the console URL or code');
			opResult = {
				ok: true,
				text: 'Operator console opened in a new tab — paste this sign-in code (single-use, expires in 60 s):',
				code
			};
			window.open(url, '_blank', 'noopener');
		} catch (e) {
			opResult = { ok: false, text: errText(e), code: '' };
		} finally {
			opPending = '';
		}
	}

	/** Explicit Lock: revoke the session server-side, clear it locally. */
	async function lockNow() {
		error = '';
		note = '';
		try {
			await api('/api/auth/lock', { method: 'POST', body: {} });
		} catch {
			/* network error — the local session clears regardless */
		}
		clearSession();
		webHasSession = false;
		status = null;
		view = null;
		community = null;
		leaseStarts.clear();
		runResult = null;
		opResult = null;
		settingsOpen = false;
		await probeWeb();
	}

	/** LockScreen callback: the unlock ceremony minted a session token. */
	/** @param {string} token @param {number | null | undefined} expiresAt */
	async function onWebUnlocked(token, expiresAt) {
		setSession(token, expiresAt);
		webHasSession = true;
		webState = 'unlocked';
		error = '';
		note = '';
		runResult = null;
		opResult = null;
		await refresh();
	}

	const phase = $derived(status?.phase ?? 'idle');
	/** @type {any[]} */
	const slots = $derived(status?.slots ?? []);
	const leasedSlots = $derived(slots.filter((s) => s.chunk_id != null));
	const coordinatorPill = $derived(
		status?.coordinator_ok === true ? 'ok' : status?.coordinator_ok === false ? 'down' : ''
	);

	const activityText = $derived.by(() => {
		if (phase === 'paused') {
			if (status?.pause_reason === 'security_update') {
				return 'Paused — a security update is pending; contributing resumes once you install it';
			}
			if (status?.pause_reason === 'schedule') {
				return 'Paused — outside your active window; resumes automatically when the window opens';
			}
			return 'Paused — leases released, nothing being worked';
		}
		if (phase === 'stopping') return 'Stopping — in-flight leases settling';
		if (phase === 'starting') return 'Starting the run loop…';
		if (leasedSlots.length > 0) {
			const first = leasedSlots[0];
			const parts = [first.chunk_type ?? 'chunk', first.target_key ?? shortId(first.chunk_id)];
			const extra = leasedSlots.length > 1 ? ` (+${leasedSlots.length - 1} more)` : '';
			return `Leased — ${parts.filter(Boolean).join(' · ')}${extra}`;
		}
		if (phase === 'running') return 'Idle — polling the coordinator for work';
		return 'Idle — no run in progress';
	});

	// Separator-joined meta line computed in JS: Svelte whitespace collapse
	// eats the spaces around inline {#if} blocks and glues fragments.
	const fineLine = $derived.by(() => {
		const parts = [
			status ? (status.dry_run ? 'dry run — staged locally, nothing submitted' : 'live run') : null,
			status?.staging ?? null,
			status ? `${status.concurrency ?? '—'} slots` : null
		];
		if (status?.schedule_enabled) {
			const sched = view?.schedule;
			const windowText = sched ? `active window ${sched.active_from}–${sched.active_until}` : 'active window';
			parts.push(status.schedule_in_window ? `${windowText} · now inside` : `${windowText} · now outside`);
		}
		return parts.filter(Boolean).join(' · ') || '—';
	});

	function primaryAction() {
		if (phase === 'running' || phase === 'paused' || phase === 'error') {
			const isRun = phase === 'running';
			if (isWeb) {
				webRunAction();
			} else if (inTauri) {
				call(isRun ? 'pause_contributor' : 'start_contributor');
			} else {
				demoRunAction(isRun ? demoPauseContributor : demoStartContributor);
			}
		} else if (phase === 'starting') {
			error = 'Startup already in progress.';
		} else if (isWeb) {
			webRunAction();
		} else if (inTauri) {
			call('start_contributor');
		} else {
			demoRunAction(demoStartContributor);
		}
	}

	/** @returns {string} */
	function primaryLabel() {
		if (runPending) return runPending;
		if (phase === 'running') return 'Pause';
		if (phase === 'stopping') return 'Pausing…';
		if (phase === 'paused') return 'Resume';
		// OC-RT-04 defense-in-depth: state the mode OUTSIDE the checkbox so
		// mode stays legible even if the control fails to render. Undefined
		// reads as dry run; persisted dry_run=false must read as LIVE and is
		// never silently presented as dry.
		const dry = status?.dry_run ?? view?.dry_run ?? true;
		const tag = dry ? 'dry run — submits nothing' : 'LIVE — will submit results';
		return phase === 'error' ? `Retry (${tag})` : `Start (${tag})`;
	}

	/** @param {Event & { currentTarget: HTMLInputElement }} e */
	async function toggleDryRun(e) {
		if (isWeb) return; // settings writes are Tauri-only; the web row renders read-only
		error = '';
		try {
			const input = { dry_run: e.currentTarget.checked };
			if (inTauri) {
				await invoke('save_settings', { input });
				note = 'Dry-run setting applies on the next start.';
			} else {
				demoSaveSettings(input);
				note = 'Dry-run setting applies on the next start (demo).';
			}
			await refresh();
		} catch (err) {
			error = errText(err);
		}
	}

	function quit() {
		call('quit_app');
	}

	/** @param {number} slotId */
	function leaseElapsed(slotId) {
		const rec = leaseStarts.get(slotId);
		if (!rec || rec.chunkId == null) return null;
		return Math.max(0, now - rec.sinceMs);
	}

	/** @param {any} s @returns {string} */
	function slotText(s) {
		const idPart = s.target_key ?? (s.chunk_id ? shortId(s.chunk_id) : null);
		return [idPart, s.chunk_type].filter(Boolean).join(' · ') || 'waiting for a lease';
	}

	/** @param {number | null | undefined} n */
	function fmtBytes(n) {
		if (n == null) return '—';
		const units = ['B', 'KB', 'MB', 'GB', 'TB'];
		let i = 0;
		let v = n;
		while (v >= 1024 && i < units.length - 1) {
			v /= 1024;
			i += 1;
		}
		return `${v.toFixed(i ? 1 : 0)} ${units[i]}`;
	}

	/** @param {number | null | undefined} s */
	function fmtUptime(s) {
		if (s == null) return '—';
		const d = Math.floor(s / 86400);
		const h = Math.floor((s % 86400) / 3600);
		const m = Math.floor((s % 3600) / 60);
		const sec = s % 60;
		if (d) return `${d}d ${h}h`;
		if (h) return `${h}h ${m}m`;
		if (m) return `${m}m ${sec}s`;
		return `${sec}s`;
	}

	/** mm:ss (h:mm:ss past an hour) — the live per-lease timer. @param {number} ms */
	function fmtElapsed(ms) {
		const sec = Math.floor(ms / 1000);
		const h = Math.floor(sec / 3600);
		const m = Math.floor((sec % 3600) / 60);
		const s = sec % 60;
		return h
			? `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`
			: `${m}:${String(s).padStart(2, '0')}`;
	}

	/** @param {number} ms */
	function fmtClock(ms) {
		return new Date(ms).toLocaleTimeString([], { hour12: false });
	}

	/** @param {number | null | undefined} n */
	function fmtNum(n) {
		return (n ?? 0).toLocaleString();
	}

	/** @param {string | null | undefined} id */
	function shortId(id) {
		if (!id) return '—';
		return id.length > 12 ? `${id.slice(0, 12)}…` : id;
	}
</script>

<main>
	<header>
		<div class="brand">
			<span class="logo" aria-hidden="true">⌖</span>
			<h1>Civil Awareness Warrior</h1>
		</div>
		<span class="conn">
			{#if pollGated}
				<span class="poll-hold" role="status">paused (background)</span>
			{/if}
			<span class="pill {coordinatorPill}" role="status">
				{status?.coordinator_ok === true ? 'online' : status?.coordinator_ok === false ? 'down' : 'checking…'}
			</span>
			<span class="conn-when">
				{status?.last_health_ok_ms ? `last poll ${fmtClock(status.last_health_ok_ms)}` : 'contacting coordinator'}
			</span>
			{#if isWeb && status?.operator_bridge?.ready === true}
				<!-- CAW-BRIDGE-2: the brokered handoff into the operator console's
				     web surface. Web-only (the handoff route is /api), and only
				     while the probe says the console is configured — never a
				     ghost/disabled variant; config happens in the desktop dialog. -->
				<button
					class="op-btn"
					onclick={operatorHandoff}
					disabled={opPending !== ''}
					title="Open the operator console — this session vouches for you"
				>
					{opPending || 'Operator'}
				</button>
			{/if}
			{#if isWeb && webHasSession}
				<button class="icon-btn" aria-label="Lock the dashboard" title="Lock" onclick={lockNow}>
					<span aria-hidden="true">🔒</span>
				</button>
			{/if}
			{#if !(isWeb && webState === 'locked')}
				<button class="icon-btn" aria-label="Open settings" title="Settings" onclick={() => (settingsOpen = true)}>
					<span aria-hidden="true">⚙</span>
				</button>
			{/if}
		</span>
	</header>

	{#if isWeb && webState === 'locked'}
		<LockScreen flags={lockFlags} onUnlocked={onWebUnlocked} />
	{:else}
		<!-- UPD-D: Tauri transport only — the update module is wrapper-binary
		     only, so web dashboard and demo transports have nothing to show. -->
		{#if inTauri}
			<UpdateNotice />
		{/if}
		{#if error || status?.error}
			<div class="banner" role="alert">{error || status.error}</div>
		{:else if note}
			<div class="note" role="status">{note}</div>
		{/if}
		{#if opResult}
			<p class="fine action-result {opResult.ok ? 'result-ok' : 'result-err'}" role="status">
				{opResult.text}
				{#if opResult.code}<code class="op-code">{opResult.code}</code>{/if}
			</p>
		{/if}

	<section class="card" aria-label="Current activity">
		<h2>Activity</h2>
		<div class="status-row">
			<span class="pill {phase}">{phase}</span>
			<span class="activity">{activityText}</span>
		</div>
		<p class="fine">{fineLine}</p>
		{#if slots.length}
			<div class="leases">
				{#each slots as s (s.slot)}
					{@const elapsed = leaseElapsed(s.slot)}
					<div class="slot">
						<span class="pill {s.activity}">{s.activity} #{s.slot}</span>
						<span class="ids">{slotText(s)}</span>
						{#if elapsed != null}
							<span class="elapsed">{fmtElapsed(elapsed)}</span>
						{/if}
					</div>
				{/each}
			</div>
		{:else}
			<p class="empty">No slots yet — Start begins the run loop.</p>
		{/if}
	</section>

	<section class="card" aria-label="Contribution totals">
		<h2>My contribution</h2>
		<div class="grid4">
			<div class="tile">
				<div class="section-label">Completed</div>
				<div class="num">{fmtNum(status?.stats?.chunks_completed)}</div>
			</div>
			<div class="tile">
				<div class="section-label">Verified</div>
				<div class="num">{fmtNum(status?.stats?.chunks_verified)}</div>
			</div>
			<div class="tile">
				<div class="section-label">Failed</div>
				<div class="num">{fmtNum(status?.stats?.chunks_failed)}</div>
			</div>
			<div class="tile">
				<div class="section-label">Bytes staged</div>
				<div class="num">{fmtBytes(status?.stats?.bytes_staged)}</div>
			</div>
		</div>
		<div class="meta-rows">
			<div class="meta-row">
				<span>Session uptime</span>
				<b>{fmtUptime(status?.stats?.uptime_secs)}</b>
			</div>
			<div class="meta-row">
				<span>Total runtime, all sessions</span>
				<b>{fmtUptime(status?.total_runtime_secs)}</b>
			</div>
		</div>
	</section>

	{#if community}
		<p class="community" role="status">
			Community total —
			<b>{fmtNum(community.chunks_verified)}</b> chunks verified ·
			<b>{fmtNum(community.chunks_pending)}</b> pending ·
			<b>{fmtNum(community.warriors_online)}/{fmtNum(community.warriors_total)}</b> volunteers online
		</p>
	{/if}

	<div class="controls">
		<button class="primary" onclick={primaryAction} disabled={busy || phase === 'starting' || phase === 'stopping'}>
			{primaryLabel()}
		</button>
		{#if !isWeb}
			<button class="danger" onclick={quit} disabled={busy}>Quit</button>
		{/if}
	</div>
	{#if runResult}
		<p class="fine action-result {runResult.ok ? 'result-ok' : 'result-err'}" role="status">{runResult.text}</p>
	{/if}

	<div class="toggle-row">
		{#if isWeb}
			<span class="fine">
				Dry run: {status?.dry_run === false ? 'off — this is a live run' : 'on — staged locally, nothing submitted'} · change it in the desktop app
			</span>
		{:else}
			<label for="dryrun">Dry run (no results submitted)</label>
			<input id="dryrun" type="checkbox" checked={status?.dry_run ?? true} onchange={toggleDryRun} />
		{/if}
	</div>

	<footer>
		<span>app v{status?.gui_version ?? '0.1.0'} · lib v{status?.client_version ?? '—'}</span>
		{#if inTauri}
			<span>closing minimizes to tray</span>
		{:else if isWeb}
			<span class="web-tag" role="status">Web dashboard · connected to local daemon</span>
		{:else}
			<span class="demo-tag" role="status">demo mode — synthetic data (run npm run tauri dev for live values)</span>
		{/if}
	</footer>
	{/if}
</main>

{#if settingsOpen}
	<SettingsDialog mode={MODE} {view} {status} onClose={() => (settingsOpen = false)} onChanged={refresh} />
{/if}
