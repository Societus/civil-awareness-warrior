<script>
	import { invoke } from '@tauri-apps/api/core';
	import { CAPABILITIES } from '#lib/capabilities.js';
	import { scheduleInWindow, LOCAL_MODEL_MODES, LOCAL_MODEL_CAPS, LOCAL_MODEL_BUNDLED, LOCAL_MODEL_BUNDLED_DEFAULT_ID, bundledModelCaption, fmtBytes, fmtGiB } from '#lib/settings-util.js';
	import { demoSaveSettings, demoRegister, demoUnregister } from '#lib/demo.js';
	import SettingsReadOnly from '#lib/SettingsReadOnly.svelte';

	const inTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

	// Defaults are typed `any` (not a $props() cast): a recognized $props()
	// pattern keeps svelte2tsx's component-props extraction working, so the
	// parent's <SettingsDialog {view} {status} .../> attributes type-check.
	let {
		view = /** @type {any} */ (null),
		status = /** @type {any} */ (null),
		onClose = /** @type {any} */ (null),
		onChanged = /** @type {any} */ (null),
		mode = /** @type {any} */ (null)
	} = $props();

	// Transport mode from the parent ('tauri' | 'web' | 'demo'); a standalone
	// mount (no prop) falls back to environment detection. 'web' — the web
	// dashboard — renders the READ-ONLY view: no Save, no draft-probe
	// buttons, no write-only inputs. Settings changes are Tauri-only by
	// doctrine, so in web mode this component must not even RENDER a path
	// that could invoke/save (the .harness read-only gate bites on exactly
	// that).
	// One-shot capture on purpose: the transport classification is fixed per
	// page load (same reasoning as the initialDraft seed below).
	// svelte-ignore state_referenced_locally
	const effMode = mode ?? (inTauri ? 'tauri' : 'demo');
	const webMode = effMode === 'web';

	const phase = $derived(status?.phase ?? 'idle');
	const loopActive = $derived(phase === 'running' || phase === 'starting' || phase === 'stopping');

	/**
	 * Snapshot the persisted settings into the draft ONCE at dialog mount.
	 * Deliberately not a $derived: poll updates to `view` while the dialog
	 * is open must NOT clobber unsaved edits — capturing the initial value
	 * is the requirement, so the reactive read happens in a plain one-shot
	 * init outside any rune initializer.
	 * @param {any} v
	 * @returns {any}
	 */
	function seedDraft(v) {
		const c = v?.capabilities ?? {};
		const sc = v?.schedule ?? {};
		return {
			coordinator_url: v?.coordinator_url ?? '',
			public_key_hex: '',
			concurrency: v?.concurrency ?? 2,
			dry_run: v?.dry_run ?? true,
			impersonate: v?.impersonate ?? true,
			capabilities: {
				examination: c.examination ?? true,
				ingest: c.ingest ?? true,
				alt_source: c.alt_source ?? true,
				state_walk: c.state_walk ?? true,
				search: c.search ?? true
			},
			schedule: {
				enabled: sc.enabled ?? false,
				active_from: sc.active_from ?? '09:00',
				active_until: sc.active_until ?? '17:00'
			},
			// Launch-at-login intent (the Rust side applies the OS entry on
			// save and re-points it every startup — see README autostart).
			autostart: v?.autostart ?? false,
			// Web dashboard persisted config (WD-1): the trio rides the same
			// partial merge as every other field; the listener binds it on
			// the NEXT launch.
			web_dashboard_enabled: v?.web_dashboard_enabled ?? false,
			web_dashboard_port: v?.web_dashboard_port ?? 8420,
			web_dashboard_host: v?.web_dashboard_host ?? '',
			local_model: {
				mode: v?.local_model?.mode ?? 'none',
				cap: v?.local_model?.cap ?? 'cpu_third',
				model_id: v?.local_model?.model_id ?? LOCAL_MODEL_BUNDLED_DEFAULT_ID,
				endpoint: v?.local_model?.endpoint ?? '',
				llama_server_bin: v?.local_model?.llama_server_bin ?? '',
				model_name: v?.local_model?.model_name ?? '',
				ctx_tokens: v?.local_model?.ctx_tokens ?? 4096
			},
			// API keys never round-trip through any settings view; this field is
			// for ENTERING a new key only (the backend stores it out-of-band in
			// llm_api_key.json and never echoes it back).
			llm_api_key: '',
			// Dashboard password (WD-2 surface): write-only like the API key —
			// this field carries a NEW password to save_settings (Argon2id-hashed
			// into its own 0600 file) and never round-trips through any view.
			web_dashboard_password: ''
		};
	}

	// Intentional one-shot capture of the persisted view (see seedDraft doc):
	// a $derived would re-seed on every 2 s poll and clobber unsaved edits, so
	// the compiler hint on the next line is the honest opt-out.
	// svelte-ignore state_referenced_locally
	const initialDraft = seedDraft(view);
	/** @type {any} */
	let draft = $state(initialDraft);

	/** field → message, filled from FieldError-shaped rejections. @type {Record<string, string>} */
	let errors = $state({});
	let note = $state('');
	let busy = $state(false);
	let armedUnregister = $state(false);
	/** @type {ReturnType<typeof setTimeout> | null} */
	let disarmTimer = null; // plain let: a timer, not reactive state
	/** Wall clock, refreshed every 30 s so the "inside/outside window" hint is honest. */
	let nowMs = $state(Date.now());

	// Operator panel state

	/** @type {HTMLDivElement | null} */
	let panel = $state(null);

	$effect(() => {
		panel?.focus();
		const tick = setInterval(() => (nowMs = Date.now()), 30000);
		const onKey = (/** @type {KeyboardEvent} */ e) => {
			if (e.key === 'Escape') onClose?.();
		};
		window.addEventListener('keydown', onKey);
		return () => {
			clearInterval(tick);
			window.removeEventListener('keydown', onKey);
			if (disarmTimer) clearTimeout(disarmTimer);
		};
	});

	/** FieldError wire shape ({field, message}) or a plain string error. */
	/** @param {any} e @returns {Record<string, string>} */
	function toFieldErrors(e) {
		if (e && typeof e === 'object' && typeof e.field === 'string') {
			return { [e.field]: String(e.message ?? e) };
		}
		return { form: String(e) };
	}

	async function save() {
		// Client-side password floor (the server enforces the same minimum,
		// web_auth::PW_MIN_LEN): refuse the save before any round trip when a
		// typed password is short. Remove-password saves skip the check.
		const dashPw = draft.web_dashboard_password.trim();
		if (!removeDashPw && dashPw !== '' && dashPw.length < 8) {
			errors = { web_dashboard_password: 'dashboard password must be at least 8 characters' };
			return;
		}
		busy = true;
		note = '';
		errors = {};
		const key = draft.public_key_hex.trim();
		const input = {
			coordinator_url: draft.coordinator_url,
			// Key handling mirrors the LLM key: sent ONLY when a new key was
			// typed (replace), Remove stored key was pressed ('' clears the
			// stored override — the built-in pinned key takes over), or the
			// field is untouched (omitted entirely).
			public_key_hex: /** @type {string | undefined} */ (
				removeStoredKey ? '' : key === '' ? undefined : key
			),
			concurrency: Number(draft.concurrency),
			dry_run: draft.dry_run,
			impersonate: draft.impersonate,
			capabilities: {
				examination: draft.capabilities.examination,
				ingest: draft.capabilities.ingest,
				alt_source: draft.capabilities.alt_source,
				state_walk: draft.capabilities.state_walk,
				search: draft.capabilities.search
			},
			schedule: {
				enabled: draft.schedule.enabled,
				active_from: draft.schedule.active_from,
				active_until: draft.schedule.active_until
			},
			autostart: draft.autostart,
			web_dashboard_enabled: draft.web_dashboard_enabled,
			// Port rides as a number (an emptied field becomes 0, which the
			// server rejects with a FieldError on web_dashboard_port).
			web_dashboard_port: Number(draft.web_dashboard_port),
			web_dashboard_host: draft.web_dashboard_host,
			local_model: { ...draft.local_model },
			// Key handling: sent ONLY when a new key was typed (replace) or
			// Remove key was pressed ('' → backend deletes the stored file).
			// Untouched saves omit it entirely.
			llm_api_key: removeLlmKey ? '' : draft.llm_api_key.trim() === '' ? undefined : draft.llm_api_key.trim(),
			// Dashboard password: EXACT api-key semantics — a typed value
			// sets (the backend Argon2id-hashes it into its own 0600 file
			// and revokes every live dashboard session), Remove password
			// sends '' (removes), blank omits entirely (untouched).
			web_dashboard_password: removeDashPw ? '' : dashPw === '' ? undefined : dashPw,
		};
		try {
			const next = inTauri ? await invoke('save_settings', { input }) : demoSaveSettings(input);
			// Re-seed from the persisted view (canonical clamped values).
			draft = {
				coordinator_url: next.coordinator_url,
				public_key_hex: '',
				concurrency: next.concurrency,
				dry_run: next.dry_run,
				impersonate: next.impersonate ?? true,
				capabilities: { ...next.capabilities },
				schedule: { ...next.schedule },
				autostart: next.autostart,
				web_dashboard_enabled: next.web_dashboard_enabled ?? false,
				web_dashboard_port: next.web_dashboard_port ?? 8420,
				web_dashboard_host: next.web_dashboard_host ?? '',
				local_model: { ...next.local_model },
				llm_api_key: '',
				web_dashboard_password: ''
			};
			removeLlmKey = false;
			removeStoredKey = false;
			removeDashPw = false;
			note = 'Settings saved. Concurrency, capabilities and dry-run apply on the next start; the run window, the launch-at-login entry and the local-model lane are reconciled immediately (a live sidecar restarts with the new caps when needed).';
			await onChanged?.();
		} catch (e) {
			errors = toFieldErrors(e);
		} finally {
			busy = false;
		}
	}

	async function register() {
		busy = true;
		note = '';
		errors = {};
		try {
			note = inTauri ? String(await invoke('register_client')) : demoRegister();
			await onChanged?.();
		} catch (e) {
			errors = toFieldErrors(e);
		} finally {
			busy = false;
		}
	}

	/** Two-step destructive action: first click arms, second click executes. */
	async function unregister() {
		if (!armedUnregister) {
			armedUnregister = true;
			if (disarmTimer) clearTimeout(disarmTimer);
			disarmTimer = setTimeout(() => (armedUnregister = false), 5000);
			return;
		}
		if (disarmTimer) clearTimeout(disarmTimer);
		armedUnregister = false;
		busy = true;
		note = '';
		errors = {};
		try {
			note = inTauri ? String(await invoke('unregister_identity')) : demoUnregister();
			await onChanged?.();
		} catch (e) {
			errors = toFieldErrors(e);
		} finally {
			busy = false;
		}
	}

	/** Per-button pending indicator + inline results for the test actions.
	 *  The dialog is long — results were only ever visible in the top
	 *  banner, and the only in-progress signal was the disabled attribute. */
	let pendingLabel = $state('');
	let coordResult = $state(/** @type {{ok: boolean, text: string} | null} */ (null));
	let lmResult = $state(/** @type {{ok: boolean, text: string} | null} */ (null));

	async function testConnection() {
		if (!inTauri) {
			note = 'Connection test is only available in the real app — demo mode has no network side.';
			return;
		}
		busy = true;
		pendingLabel = 'Test connection';
		note = '';
		errors = {};
		try {
			const r = String(await invoke('check_coordinator', { url: draft.coordinator_url }));
			coordResult = { ok: true, text: r };
			note = r;
			await onChanged?.();
		} catch (e) {
			coordResult = { ok: false, text: String(e) };
			errors = toFieldErrors(e);
		} finally {
			pendingLabel = '';
			busy = false;
		}
	}

	const windowNow = $derived(scheduleInWindow(draft.schedule, new Date(nowMs)));

	// Local model (t_3067589d). `llm` is the LIVE lane view: the parent
	// polls get_status/get_settings_view every 2 s, so model status and
	// download progress refresh here while the dialog stays open. The draft
	// (what the user is about to save) drives which controls show.
	const llm = $derived(status?.llm ?? view?.llm ?? null);
	const lmMode = $derived(draft.local_model.mode);
	let removeLlmKey = $state(false);
	// RT2 F2: the stored contract-key override (a v0.1.0–0.1.3 paste that
	// silently beats the app's pinned key forever) must be clearable from
	// the UI — same arm-then-save pattern as the LLM key's Remove button.
	let removeStoredKey = $state(false);

	// Web dashboard (CUA-4, the WD-2 surface in the settings dialog): the
	// password field rides the draft above; these hold the key-management
	// state. dashKeys is the WINDOW's key list — ids included, because
	// remove_webauthn_key needs a stable handle (the scrubbed settings view
	// carries labels only). regWindow is the one-time registration token
	// minted by start_key_registration: memory-only, never persisted or
	// logged, gone when the dialog unmounts.
	/** @type {any} */
	let dashKeys = $state(null);
	let dashKeysFailed = $state(false);
	let removeDashPw = $state(false);
	/** @type {{ token: string, expires_at: number } | null} */
	let regWindow = $state(null);

	// The window's key list goes stale when a registration completes in the
	// browser; re-sync whenever the scrubbed view's key count disagrees.
	$effect(() => {
		const n = (view?.webauthn_credentials ?? []).length;
		if (inTauri && dashKeys?.length !== n) loadDashKeys();
	});

	const CAP_HINTS = /** @type {Record<string, string>} */ ({
		gpu: 'Offload every layer the GPU can take (--n-gpu-layers 999). No GPU? llama-server falls back to CPU — this cap never hard-fails.',
		cpu_third: 'CPU-only (--n-gpu-layers 0), threads capped to a third of your logical cores (--threads max(1, floor(cores/3))).',
		cpu_half: 'CPU-only (--n-gpu-layers 0), threads capped to half your logical cores (--threads max(1, floor(cores/2))).'
	});
	const lmCapHint = $derived(CAP_HINTS[draft.local_model.cap] ?? '');

	// Bundled model menu: SettingsView.bundled_models is the ground truth
	// (sidecar::bundled_models in Rust); the settings-util mirror only
	// covers the browser demo, which has no Rust behind it.
	const bundledModels = $derived(view?.bundled_models ?? LOCAL_MODEL_BUNDLED);

	// "Can I AI?" hardware advisor (t_10daf382): click-only RAM/VRAM probe +
	// suggestion matrix. Results render here and nowhere else — the check
	// never runs at startup or in the background, and it NEVER changes
	// settings by itself (the tier-2 deep link only preselects the UNSAVED
	// form draft; saving stays a human act).
	/** @type {any} */
	let hwAdvice = $state(null);
	let hwBusy = $state(false);

	async function runHwCheck() {
		if (!inTauri) {
			note = 'Can I AI? reads real hardware — only available in the real app; the browser demo mirrors the UI shape only.';
			return;
		}
		hwBusy = true;
		hwAdvice = null;
		note = '';
		errors = {};
		try {
			hwAdvice = await invoke('check_hardware');
		} catch (e) {
			hwAdvice = null;
			errors = toFieldErrors(e);
		} finally {
			hwBusy = false;
		}
	}

	/** AdviceLine → render parts: AdviceLink splices inline at the
	 *  {{link}} marker (mirrors hardware.rs INLINE_LINK_MARKER); otherwise
	 *  the anchor is appended after the sentence.
	 *  @param {any} line @returns {Array<{ t?: string, a?: any }>} */
	function lineParts(line) {
		const marker = '{{link}}';
		const text = String(line.text ?? '');
		if (line.link && text.includes(marker)) {
			/** @type {Array<{ t?: string, a?: any }>} */
			const out = [];
			const chunks = text.split(marker);
			chunks.forEach((chunk, i) => {
				if (chunk) out.push({ t: chunk });
				if (i < chunks.length - 1) out.push({ a: line.link });
			});
			return out;
		}
		/** @type {Array<{ t?: string, a?: any }>} */
		const out = [{ t: text }];
		if (line.link) out.push({ a: line.link });
		return out;
	}

	/** Open an advisor link in the SYSTEM browser via the opener plugin
	 *  (capability-scoped to huggingface.co only). The anchor href stays
	 *  real for the demo and as a copyable fallback; if the plugin rejects,
	 *  the URL is surfaced verbatim for opening by hand.
	 *  @param {MouseEvent} e @param {string} url */
	async function openLink(e, url) {
		if (!inTauri) return; // demo/browser: default anchor behaviour
		e.preventDefault();
		try {
			await invoke('plugin:opener|open_url', { url });
		} catch {
			note = `Could not open the link in-app — copy it by hand: ${url}`;
		}
	}

	/** Tier-2 deep link: preselect Custom endpoint in the FORM only —
	 *  nothing saves until Save settings is pressed (advisor doctrine:
	 *  purely advisory, never changes settings). */
	function openCustomEndpoint() {
		draft.local_model.mode = 'custom';
		note = 'Custom endpoint preselected in the form above — nothing is saved until you press Save settings.';
		// One tick so the custom form renders, then focus its endpoint input.
		setTimeout(() => document.getElementById('lm-endpoint-c')?.focus(), 0);
	}

	/** Result of check_binary_update (backend shape), null until asked. */
	/** @type {{installed: boolean, current_tag: string, latest_tag: string, latest_asset: string, latest_bytes: number, update_available: boolean, backend: string, override_set: boolean} | null} */
	let binaryUpdate = $state(null);

	const lmStatusText = $derived.by(() => {
		switch (llm?.status) {
			case 'model_missing':
				return 'not downloaded';
			case 'downloading':
				return `downloading… ${llm?.progress?.percent ?? 0}%`;
			case 'model_error':
				return 'download failed';
			case 'model_ready':
				return 'ready on disk — Start boots the sidecar';
			case 'binary_downloading':
				return `fetching the pinned llama.cpp release… ${llm?.progress?.percent ?? 0}%`;
			case 'binary_missing':
				return llm?.binary_fetch_supported === false
					? 'model ready — no llama-server found, and this OS/arch is outside the auto-install matrix: install llama.cpp yourself, set its path below, or switch to Custom endpoint'
					: 'model ready — no llama-server yet; Start fetches the pinned llama.cpp build automatically (sha256-verified before use)';
			case 'starting':
				return 'starting sidecar…';
			case 'ready':
				return `ready — ${llm?.model_line ?? 'local model'} · ctx ${draft.local_model.ctx_tokens}${llm?.reused_external_server ? ' — reusing your own server at that endpoint (the app never kills it)' : ''}`;
			case 'unhealthy':
				return 'not answering — Start will refuse until fixed';
			case 'off':
				return 'off';
			default:
				return '—';
		}
	});

	/** download / check / free-disk backend commands (real app only). */
	async function lmAction(/** @type {string} */ cmd, /** @type {string} */ label, /** @type {Record<string, unknown> | undefined} */ args = undefined) {
		if (!inTauri) {
			note = `${label} is only available in the real app — the browser demo mirrors the UI shape only.`;
			return;
		}
		busy = true;
		pendingLabel = label;
		note = '';
		errors = {};
		try {
			const r = String(await invoke(cmd, args ?? {}));
			if (cmd === 'check_local_model') lmResult = { ok: true, text: r };
			note = r;
			await onChanged?.();
		} catch (e) {
			if (cmd === 'check_local_model') lmResult = { ok: false, text: String(e) };
			errors = toFieldErrors(e);
		} finally {
			pendingLabel = '';
			busy = false;
		}
	}

	/** Ask the backend to re-resolve upstream llama.cpp releases and compare
	 *  with what is installed. Reports only — installs nothing. */
	async function checkBinaryUpdates() {
		if (!inTauri) {
			note = 'binary update check is only available in the real app.';
			return;
		}
		busy = true;
		note = '';
		errors = {};
		try {
			/** @type {{installed: boolean, current_tag: string, latest_tag: string, latest_asset: string, latest_bytes: number, update_available: boolean, backend: string, override_set: boolean}} */
			const res = await invoke('check_binary_update');
			binaryUpdate = res;
			note = res.update_available
				? `llama.cpp ${res.latest_tag} is available (${res.backend} build, ${fmtBytes(res.latest_bytes)}). You ${res.installed ? `run ${res.current_tag}` : `have nothing installed yet — the pinned default is ${res.current_tag}`}.${res.override_set ? ' Note: a llama-server path override is set, so what actually runs stays yours until you clear it.' : ''}`
				: `no newer release than ${res.installed ? `installed ${res.current_tag}` : `the pinned default ${res.current_tag}`}.`;
		} catch (e) {
			binaryUpdate = null;
			errors = toFieldErrors(e);
		} finally {
			busy = false;
		}
	}

	async function installBinaryUpdate() {
		await lmAction('install_binary_update', 'Binary update');
		binaryUpdate = null;
	}

	async function removeInstalledBinary() {
		await lmAction('remove_installed_binary', 'Remove llama-server');
		binaryUpdate = null;
	}

	/** Load the WINDOW's key list (ids included) for the management rows. */
	async function loadDashKeys() {
		if (!inTauri) return;
		try {
			dashKeys = /** @type {any} */ (await invoke('list_webauthn_keys'));
			dashKeysFailed = false;
		} catch {
			dashKeysFailed = true;
		}
	}

	/**
	 * Remove a key WITHOUT the key present — the deliberate lost-key
	 * escape hatch (the daemon signs every browser session out).
	 * @param {any} k
	 */
	async function removeDashKey(k) {
		if (!inTauri) return;
		busy = true;
		note = '';
		errors = {};
		try {
			dashKeys = /** @type {any} */ (await invoke('remove_webauthn_key', { credentialId: k.credential_id }));
			await onChanged?.();
		} catch (e) {
			errors = toFieldErrors(e);
		} finally {
			busy = false;
		}
	}

	/** Mint the ONE-TIME 10-minute registration window token. */
	async function startReg() {
		if (!inTauri) {
			note = 'Minting a registration token is only available in the real app — the browser demo mirrors the UI shape only.';
			return;
		}
		busy = true;
		pendingLabel = 'Register security key';
		note = '';
		errors = {};
		try {
			regWindow = /** @type {{ token: string, expires_at: number }} */ (await invoke('start_key_registration'));
		} catch (e) {
			errors = toFieldErrors(e);
		} finally {
			pendingLabel = '';
			busy = false;
		}
	}

	/** Copy the registration token — the only way it leaves this dialog. */
	async function copyRegToken() {
		try {
			await navigator.clipboard.writeText(regWindow?.token ?? '');
			note = 'Registration token copied — it lives only in this dialog and is never stored or logged.';
		} catch {
			note = 'Could not reach the clipboard — select the token text and copy it by hand.';
		}
	}

	/** created_at / expires_at are unix seconds (display only). */
	/** @param {number | null | undefined} secs @returns {string} */
	function fmtKeyDate(secs) {
		if (secs == null) return '—';
		return new Date(secs * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
	}
</script>

<div class="settings-overlay">
	<button class="scrim" aria-label="Close settings" onclick={() => onClose?.()}></button>
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="settings-panel" role="dialog" aria-modal="true" aria-labelledby="settings-title" tabindex="-1" bind:this={panel}>
		<div class="settings-head">
			<h2 id="settings-title">Settings</h2>
			<button class="icon-btn" aria-label="Close settings" onclick={() => onClose?.()}>✕</button>
		</div>

		{#if errors.form}
			<div class="banner" role="alert">{errors.form}</div>
		{:else if note}
			<div class="note" role="status">{note}</div>
		{/if}

		{#if webMode}
			<SettingsReadOnly {view} {status} />
		{:else}
		<section class="settings-section" aria-labelledby="caps-title">
			<h3 class="section-label" id="caps-title">Capabilities</h3>
			<p class="fine" id="caps-help">Which chunk types this machine offers. Descriptions match the coordinator's landing page.</p>
			{#if errors.capabilities}
				<p class="field-error" role="alert">{errors.capabilities}</p>
			{/if}
			<div class="cap-list" role="group" aria-describedby="caps-help">
				{#each CAPABILITIES as cap (cap.id)}
					<label class="cap-row" for={cap.id}>
						<input type="checkbox" id={cap.id} bind:checked={draft.capabilities[cap.id]} aria-describedby={`${cap.id}-desc`} />
						<span class="cap-text">
							<b>{cap.label}</b>
							<span class="cap-desc" id={`${cap.id}-desc`}>{cap.description}</span>
						</span>
					</label>
				{/each}
			</div>
			<p class="fine">
				Search-grading (classify) is not a manual toggle — it unlocks automatically when a local model below is
				configured and its endpoint is healthy.
			</p>
		</section>

		<section class="settings-section" aria-labelledby="conc-title">
			<h3 class="section-label" id="conc-title">Concurrency</h3>
			<div class="concurrency-row">
				<label for="conc-range">Parallel slots</label>
				<input id="conc-range" type="range" min="1" max="8" step="1" bind:value={draft.concurrency} />
				<output for="conc-range" class="conc-num">{draft.concurrency}</output>
			</div>
			<p class="fine">1–8 simultaneous leases. Applies on the next start.</p>
			{#if errors.concurrency}
				<p class="field-error" role="alert">{errors.concurrency}</p>
			{/if}
		</section>

		<section class="settings-section" aria-labelledby="sched-title">
			<h3 class="section-label" id="sched-title">Schedule</h3>
			<div class="toggle-row">
				<label for="sched-enabled">Limit to an active window</label>
				<input id="sched-enabled" type="checkbox" bind:checked={draft.schedule.enabled} />
			</div>
			{#if draft.schedule.enabled}
				<div class="window-row">
					<div class="window-field">
						<label for="sched-from">Active from</label>
						<input id="sched-from" type="time" bind:value={draft.schedule.active_from} />
					</div>
					<div class="window-field">
						<label for="sched-until">Active until</label>
						<input id="sched-until" type="time" bind:value={draft.schedule.active_until} />
					</div>
				</div>
				<p class="fine">
					Currently {windowNow ? 'inside' : 'outside'} your window. Outside the window the loop pauses politely —
					in-flight leases may finish — and resumes automatically when the window opens again.
				</p>
			{:else}
				<p class="fine">Always active (default).</p>
			{/if}
			{#if errors.schedule}
				<p class="field-error" role="alert">{errors.schedule}</p>
			{/if}
		</section>

		<section class="settings-section" aria-labelledby="autostart-title">
			<h3 class="section-label" id="autostart-title">System</h3>
			<div class="toggle-row">
				<label for="autostart-enabled">Launch at login</label>
				<input id="autostart-enabled" type="checkbox" bind:checked={draft.autostart} />
			</div>
			<p class="fine">
				Registers this app for your user only (Windows: Run key entry · Linux: autostart entry ·
				macOS: login LaunchAgent). Each launch re-points the entry at the app you last ran, so it
				never points at a stale or old-path build.
			</p>
			{#if errors.autostart}
				<p class="field-error" role="alert">{errors.autostart}</p>
			{/if}
		</section>

		<section class="settings-section" aria-labelledby="mode-title">
			<h3 class="section-label" id="mode-title">Mode</h3>
			<div class="toggle-row">
				<label for="dlg-dryrun">Dry run (stages locally, submits nothing)</label>
				<input id="dlg-dryrun" type="checkbox" bind:checked={draft.dry_run} />
			</div>
			<p class="fine">{status?.staging ?? view?.staging_mode ?? '—'}</p>
			<div class="toggle-row">
				<label for="dlg-impersonate">Browser TLS for source fetches</label>
				<input
					id="dlg-impersonate"
					type="checkbox"
					bind:checked={draft.impersonate}
					aria-describedby="dlg-impersonate-desc"
				/>
			</div>
			<p class="fine" id="dlg-impersonate-desc">
				Probes and page fetches present a real browser TLS/HTTP2 fingerprint (rotating recent
				Chrome profiles) so bot-walled public records answer like they would to a browser.
				On by default. It is a transport detail only — no browser profile is read, and your
				home IP is still the address the source sees. Any fetch the browser lane cannot
				complete falls back to the plain client and the result records which lane answered.
				Off sends every request with the plain client.
			</p>
		</section>

		<section class="settings-section" aria-labelledby="coord-title">
			<h3 class="section-label" id="coord-title">Coordinator</h3>
			<div>
				<label for="coord-url">Coordinator URL</label>
				<input id="coord-url" type="text" bind:value={draft.coordinator_url} />
				{#if errors.coordinator_url}
					<p class="field-error" role="alert">{errors.coordinator_url}</p>
				{/if}
			</div>
			<div>
				<label for="dlg-pubkey">Contract public key (ed25519, 64 hex)</label>
				<!-- The contract key is PUBLIC (the coordinator publishes it);
				     masking it would only hide what a volunteer needs to
				     verify, and triggers the browser's password-in-form hint. -->
				<input
					id="dlg-pubkey"
					type="text"
					spellcheck="false"
					bind:value={draft.public_key_hex}
					placeholder={view?.public_key_configured ? `unchanged (…${view.public_key_tail})` : 'advanced — pre-filled automatically; leave blank unless your operator told you otherwise'}
					autocomplete="off"
				/>
				{#if removeStoredKey}
					<p class="fine lm-detail">The stored key override will be cleared when you save — the app falls back to its built-in pinned key.</p>
				{:else if view?.public_key_configured}
					<!-- RT2 F2: a stored override silently beats the pinned key on
					     every rotation, so it must be clearable from here. -->
					<button class="danger" onclick={() => (removeStoredKey = true)} disabled={busy}>Remove stored key</button>
				{/if}
				{#if errors.public_key_hex}
					<p class="field-error" role="alert">{errors.public_key_hex}</p>
				{/if}
			</div>
			<button onclick={testConnection} disabled={busy}>{pendingLabel === 'Test connection' ? 'Testing…' : 'Test connection'}</button>
			{#if coordResult}
				<p class="fine action-result {coordResult.ok ? 'result-ok' : 'result-err'}">{coordResult.text}</p>
			{/if}
		</section>

		<section class="settings-section" aria-labelledby="ident-title">
			<h3 class="section-label" id="ident-title">Identity</h3>
			<div class="identity-box">
				<div class="meta-row">
					<span>client_id</span>
					<b>{view?.client_id ?? 'not registered yet'}</b>
				</div>
				<div class="meta-row">
					<span>credentials</span>
					<b>{view?.credentials_present ? view.credentials_path : 'none yet (created on register)'}</b>
				</div>
				<div class="meta-row">
					<span>app data dir</span>
					<b>{view?.data_dir ?? '—'}</b>
				</div>
			</div>
				<div class="settings-actions">
				<button onclick={register} disabled={busy || loopActive}>Register</button>
				<button class={armedUnregister ? 'danger armed' : 'danger'} onclick={unregister} disabled={busy || !view?.credentials_present}>
					{armedUnregister ? 'Confirm unregister?' : 'Unregister'}
				</button>
			</div>
			<p class="fine">
				Unregister deletes the local credentials, and this client stops acting: the coordinator has no revoke
				endpoint, so any open leases simply lapse and requeue for other volunteers.
			</p>
		</section>

		<section class="settings-section" aria-labelledby="lm-title">
			<h3 class="section-label" id="lm-title">Local model</h3>
			<div>
				<label for="lm-mode">Local model</label>
				<select id="lm-mode" bind:value={draft.local_model.mode}>
					{#each LOCAL_MODEL_MODES as m (m.value)}
						<option value={m.value}>{m.label}</option>
					{/each}
				</select>
			</div>
			{#if errors.local_model}
				<p class="field-error" role="alert">{errors.local_model}</p>
			{/if}

			{#if lmMode === 'none'}
				<p class="fine">
					Some search-grading jobs are unavailable without a local model. Every other job type works normally —
					this is not an error.
				</p>
			{:else}
				<p class="fine">
					{lmMode === 'auto'
						? 'Runs a small local model on this machine to grade search results — nothing is uploaded except the verdict JSON.'
						: 'Grades search results through an OpenAI-compatible endpoint you run or subscribe to. The verdict JSON schema is identical to Auto-configure.'}
				</p>

				{#if lmMode === 'auto'}
					<div>
						<label for="lm-model-pick">Bundled model</label>
						<select id="lm-model-pick" bind:value={draft.local_model.model_id}>
							{#each bundledModels as m (m.id)}
								<option value={m.id}>
									{bundledModelCaption(m.id)}{m.id === LOCAL_MODEL_BUNDLED_DEFAULT_ID ? ' — default' : ''}
								</option>
							{/each}
						</select>
					</div>
					<p class="fine">
						Each entry is its own sha256-pinned download: switching models re-kicks the download of the
						chosen file (the other model's verified file stays on disk), and a live sidecar restarts
						against the new pick. The 9B-class file is opt-in — only worth picking if your machine
						clears the "Can I AI?" check below.
					</p>
					<div>
						<label for="lm-cap">Resource cap</label>
						<select id="lm-cap" bind:value={draft.local_model.cap}>
							{#each LOCAL_MODEL_CAPS as c (c.value)}
								<option value={c.value}>{c.label}</option>
							{/each}
						</select>
					</div>
					<p class="fine">{lmCapHint}</p>
					<div class="identity-box">
						<div class="meta-row">
							<span>Model</span>
							<b>{llm?.model_line ?? bundledModelCaption(draft.local_model.model_id)}</b>
						</div>
						<div class="meta-row">
							<span>Status</span>
							<b>{lmStatusText}</b>
						</div>
						{#if llm?.binary_version}
							<div class="meta-row">
								<span>llama-server</span>
								<b>
									{llm.binary_version}
									{llm.binary_tag
										? `— installed ${llm.binary_tag} (${llm.binary_backend ?? 'local'} build under the app data dir)`
										: '— from your own install (override/PATH)'}
								</b>
							</div>
						{:else if !llm?.binary_found}
							<div class="meta-row">
								<span>llama-server</span>
								<b>{llm?.binary_fetch_supported === false
										? 'not found — this OS/arch needs a manual install (see path override below)'
										: 'not installed yet — Start fetches the pinned llama.cpp build for you'}</b>
							</div>
						{/if}
						{#if llm?.model_bytes_on_disk}
							<div class="meta-row">
								<span>on disk</span>
								<b>{fmtBytes(llm.model_bytes_on_disk)}</b>
							</div>
						{/if}
						</div>
						{#if llm?.progress}
						<div class="meta-row lm-progress">
							<span>{llm.status === 'binary_downloading' ? 'llama-server download' : 'download'}</span>
							<b>
								<progress max={llm.progress.total_bytes || 1} value={llm.progress.done_bytes}></progress>
								{llm.progress.percent}%
							</b>
						</div>
						{/if}
						{#if llm?.detail}
						<p class="fine lm-detail">{llm.detail}</p>
						{/if}
				<div class="settings-actions">
						<button onclick={() => lmAction('download_local_model', 'Model download')} disabled={busy}>{pendingLabel === 'Model download' ? 'Downloading…' : 'Download model'}</button>
						<button onclick={() => lmAction('check_local_model', 'Endpoint check')} disabled={busy}>{pendingLabel === 'Endpoint check' ? 'Checking…' : 'Check now'}</button>
						{#if lmResult}
							<p class="fine action-result {lmResult.ok ? 'result-ok' : 'result-err'}">{lmResult.text}</p>
						{/if}
						<button class="danger" onclick={() => lmAction('delete_local_model', 'Free disk')} disabled={busy}>Free disk</button>
						</div>
				<div class="settings-actions">
						<button onclick={checkBinaryUpdates} disabled={busy}>Check for binary updates</button>
						{#if binaryUpdate?.update_available}
							<button onclick={installBinaryUpdate} disabled={busy}>Install llama.cpp {binaryUpdate.latest_tag}</button>
						{/if}
						{#if llm?.binary_tag}
							<button class="danger" onclick={removeInstalledBinary} disabled={busy}>Remove llama-server</button>
						{/if}
						</div>
						<p class="fine">
						Auto-configure fetches the pinned llama.cpp release itself (sha256-verified against the release digest,
						self-checked before install; Vulkan build when the hardware check sees a GPU). Nothing auto-updates:
						"Check for binary updates" only tells you what upstream has, and installing it is a separate press.
						</p>
					<div>
						<label for="lm-endpoint">Endpoint override (optional)</label>
						<input
							id="lm-endpoint"
							type="text"
							bind:value={draft.local_model.endpoint}
							placeholder="default http://127.0.0.1:8081/v1 — set only if your own llama-server already listens there"
							autocomplete="off"
						/>
					</div>
				{:else}
					<div>
						<label for="lm-endpoint-c">Endpoint URL</label>
						<input
							id="lm-endpoint-c"
							type="text"
							bind:value={draft.local_model.endpoint}
							placeholder="http://127.0.0.1:1234/v1 (LM Studio) · http://192.168.1.20:8081/v1 (LAN) · or a provider https URL"
							autocomplete="off"
						/>
					</div>
					<div>
						<label for="lm-model">Model name</label>
						<input
							id="lm-model"
							type="text"
							bind:value={draft.local_model.model_name}
							placeholder="slug sent to the endpoint (llama-server ignores it; cloud providers need the exact name)"
							autocomplete="off"
						/>
					</div>
					<div>
						<label for="lm-key">API key (only if your endpoint requires one)</label>
						<input
							id="lm-key"
							type="password"
							bind:value={draft.llm_api_key}
							placeholder={llm?.api_key_present ? 'stored — type to replace, or press Remove key' : 'only ever sent to the endpoint above'}
							autocomplete="off"
						/>
						{#if removeLlmKey}
							<p class="fine lm-detail">The stored key will be deleted when you save.</p>
						{:else if llm?.api_key_present}
							<button class="danger" onclick={() => (removeLlmKey = true)} disabled={busy}>Remove key</button>
						{/if}
						{#if errors.llm_api_key}
							<p class="field-error" role="alert">{errors.llm_api_key}</p>
						{/if}
					</div>
					<p class="fine">
						The key lives in its own 0600 file (same protection class as credentials.json) — never displayed,
						never logged, and sent only to the endpoint above.
					</p>
					{#if llm?.endpoint_is_cloud}
						<p class="banner" role="note">
							Cloud endpoint selected: search result snippets transit this third-party provider for grading —
							only the chunk input and the verdict JSON are exchanged.
						</p>
					{/if}
					<div class="identity-box">
						<div class="meta-row">
							<span>Status</span>
							<b>{llm?.status === 'ready'
								? 'healthy — Start/Register will advertise search grading'
								: llm?.status === 'unhealthy'
									? 'not answering — Start will refuse until fixed'
									: 'not probed since the last save'}</b>
						</div>
					</div>
					{#if llm?.detail}
						<p class="fine lm-detail">{llm.detail}</p>
					{/if}
					<button onclick={() => lmAction('check_local_model', 'Endpoint check', { endpoint: draft.local_model.endpoint, model: draft.local_model.model_name, api_key: draft.llm_api_key })} disabled={busy}>{pendingLabel === 'Endpoint check' ? 'Checking…' : 'Check now'}</button>
					{#if lmResult}
						<p class="fine action-result {lmResult.ok ? 'result-ok' : 'result-err'}">{lmResult.text}</p>
					{/if}
				{/if}

				<div>
					<label for="lm-ctx">Context tokens (1024–32768)</label>
					<input id="lm-ctx" type="number" min="1024" max="32768" step="512" bind:value={draft.local_model.ctx_tokens} />
				</div>
			{/if}

			{#if lmMode === 'auto'}
				<details>
					<summary>Advanced (sidecar binary)</summary>
					<div>
						<label for="lm-bin">llama-server binary path</label>
						<input
							id="lm-bin"
							type="text"
							bind:value={draft.local_model.llama_server_bin}
							placeholder="empty = search PATH (llama.cpp install)"
							autocomplete="off"
						/>
					</div>
					<p class="fine">
						Bundled model selected above: every choice is a resumable download with its pinned sha256
						verified after landing, with per-model bookkeeping under {view?.data_dir ?? 'the app data dir'}/models/.
						"Free disk" removes the active model's file; re-enabling Auto downloads it again.
					</p>
				</details>
			{/if}

			<div class="hw-advisor">
				<div class="hw-advisor-row">
					<button onclick={runHwCheck} disabled={busy || hwBusy}>{hwBusy ? 'Checking…' : 'Can I AI?'}</button>
					<span class="fine">
						Click-only check: reads this machine's RAM and graphics memory locally — nothing is stored,
						uploaded, or transmitted, and the answer never changes any setting.
					</span>
				</div>
				{#if hwAdvice}
					<div class="identity-box hw-result">
						<div class="meta-row"><span>OS</span><b>{hwAdvice.os_label}</b></div>
						{#if hwAdvice.ram_bytes != null}
							<div class="meta-row">
								<span>System RAM</span>
								<b>{fmtGiB(hwAdvice.ram_bytes)}{hwAdvice.unified_memory ? ' · unified (the GPU shares it)' : ''}</b>
							</div>
						{/if}
						{#if hwAdvice.gpu_state === 'detected'}
							<div class="meta-row">
								<span>GPU</span>
								<b>{fmtGiB(hwAdvice.vram_bytes)} dedicated VRAM · raw ({hwAdvice.gpu_source})</b>
							</div>
						{:else if hwAdvice.gpu_state === 'absent'}
							<div class="meta-row">
								<span>GPU</span>
								<b>{hwAdvice.unified_memory ? 'integrated — unified memory, no separate VRAM' : 'no discrete GPU detected'}</b>
							</div>
						{:else}
							<div class="meta-row"><span>GPU</span><b>couldn't determine</b></div>
						{/if}
						{#if hwAdvice.usable_vram_estimate != null}
							<div class="meta-row">
								<span>VRAM usable est.</span>
								<b>≈{fmtGiB(hwAdvice.usable_vram_estimate)} — Windows + desktop composition reserve part of the raw {fmtGiB(hwAdvice.vram_bytes)}</b>
							</div>
						{/if}
						{#each hwAdvice.lines as line, li (li)}
							<p class="fine hw-line">
								{#each lineParts(line) as part, pi (pi)}
									{#if part.a}
										<a class="hw-link" href={part.a.url} title={part.a.url} target="_blank" rel="noopener noreferrer" onclick={(/** @type {MouseEvent} */ e) => openLink(e, part.a.url)}>{part.a.label}</a>
									{:else}
										{part.t}
									{/if}
								{/each}
							</p>
						{/each}
						{#if hwAdvice.offer_custom_endpoint}
				<div class="settings-actions">
								<button onclick={openCustomEndpoint} disabled={busy}>Open Custom endpoint settings</button>
							</div>
							<p class="fine">This button only preselects the Custom endpoint form above — nothing is saved until you press Save settings.</p>
						{/if}
					</div>
				{/if}
						</div>
						</section>

						<section class="settings-section" aria-labelledby="dash-title">
						<h3 class="section-label" id="dash-title">Web dashboard</h3>
						<div class="identity-box">
							<div class="meta-row">
								<span>dashboard</span>
								<b>{view?.web_dashboard_enabled ? `enabled · port ${view.web_dashboard_port}${view?.web_dashboard_host ? ` · ${view.web_dashboard_host}` : ''}` : 'disabled'}</b>
							</div>
							<div class="meta-row">
								<span>unlock methods</span>
								<b>{[view?.web_dashboard_password_set ? 'password' : null, (view?.webauthn_credentials?.length ?? 0) > 0 ? 'security key' : null].filter(Boolean).join(' + ') || 'none — the bootstrap token alone reaches the lock screen'}</b>
							</div>
						</div>
						<div class="toggle-row">
							<label for="dash-enabled">Enable web dashboard</label>
							<input id="dash-enabled" type="checkbox" bind:checked={draft.web_dashboard_enabled} />
						</div>
						<p class="fine">Applies on next launch. Local only — pair with <code>tailscale serve</code> for remote access.</p>
						{#if errors.web_dashboard_enabled}
							<p class="field-error" role="alert">{errors.web_dashboard_enabled}</p>
						{/if}
						<div>
							<label for="dash-port">Port</label>
							<input id="dash-port" type="number" min="1" max="65535" step="1" bind:value={draft.web_dashboard_port} />
							{#if errors.web_dashboard_port}
								<p class="field-error" role="alert">{errors.web_dashboard_port}</p>
							{/if}
						</div>
						<div>
							<label for="dash-host">Host</label>
							<input
								id="dash-host"
								type="text"
								bind:value={draft.web_dashboard_host}
								placeholder="empty = localhost only"
								autocomplete="off"
								spellcheck="false"
							/>
							<p class="fine">
								ts.net hostname when fronted by tailscale serve; empty = localhost only. Also used as
								the WebAuthn rpId.
							</p>
							{#if errors.web_dashboard_host}
								<p class="field-error" role="alert">{errors.web_dashboard_host}</p>
							{/if}
						</div>
						<p class="fine">
							The dashboard serves this app's status page on localhost — pair it with
							<code>tailscale serve</code> for remote access; the configured hostname doubles as the security-key rpId.
							Once a password or security key is registered, the tray's <b>Web dashboard — copy
							URL</b> hands out the raw bookmark (no token in it): the page starts locked and your
							key or password unlocks the full menu. Until then the copied URL carries the
							one-time bootstrap token a fresh install needs.
						</p>
						<div>
							<label for="dash-password">Dashboard password</label>
							<input
								id="dash-password"
								type="password"
								bind:value={draft.web_dashboard_password}
								placeholder={view?.web_dashboard_password_set ? 'stored — type to replace, or press Remove password' : 'sets the browser unlock password (min 8 characters)'}
								autocomplete="new-password"
							/>
							{#if removeDashPw}
								<p class="fine lm-detail">The stored password will be removed when you save.</p>
							{:else if view?.web_dashboard_password_set}
								<button class="danger" onclick={() => (removeDashPw = true)} disabled={busy}>Remove password</button>
							{/if}
							{#if errors.web_dashboard_password}
								<p class="field-error" role="alert">{errors.web_dashboard_password}</p>
							{/if}
							<p class="fine">
								The password is Argon2id-hashed into its own 0600 file — never displayed, never logged, never sent
								anywhere. Setting or removing it signs every browser session out of the dashboard.
							</p>
						</div>
						<p class="fine"><b>Security keys</b></p>
						{#if inTauri}
							{#if dashKeysFailed}
								<p class="field-error" role="alert">could not read the security-key store</p>
							{:else if dashKeys !== null && dashKeys.length === 0}
								<p class="fine lm-detail">no security keys registered</p>
							{:else if dashKeys !== null}
								<div class="identity-box">
									{#each dashKeys as k (k.credential_id)}
										<div class="meta-row">
											<span>{k.label || 'security key'} · {fmtKeyDate(k.created_at)}</span>
											<button class="danger" onclick={() => removeDashKey(k)} disabled={busy}>Remove</button>
										</div>
									{/each}
								</div>
								<p class="fine lm-detail">
									Removing a key without the key present is the deliberate lost-key escape hatch — the credential
									stops unlocking the dashboard even though the physical key still holds it. Every browser session
									is signed out.
								</p>
							{/if}
						{:else}
							<p class="fine lm-detail">{view?.webauthn_credentials?.length ?? 0} registered — key management is available in the real app.</p>
						{/if}
						<div class="settings-actions">
							<button onclick={startReg} disabled={busy}>
								{pendingLabel === 'Register security key' ? 'Minting…' : 'Register security key'}
							</button>
						</div>
						{#if regWindow}
							<div class="identity-box">
								<div class="meta-row">
									<span>window closes</span>
									<b>{fmtKeyDate(regWindow.expires_at)}</b>
								</div>
							</div>
							<div>
								<label for="dash-reg-token">Registration window token (one-time, 10 minutes)</label>
								<input
									id="dash-reg-token"
									type="text"
									readonly
									value={regWindow.token}
									spellcheck="false"
									autocomplete="off"
									onclick={(/** @type {Event & { currentTarget: HTMLInputElement }} */ e) => e.currentTarget.select()}
								/>
							</div>
							<div class="settings-actions">
								<button onclick={copyRegToken}>Copy token</button>
							</div>
							<p class="fine lm-detail">
								Open http://localhost:{view?.web_dashboard_port ?? 8420} in your browser within 10 minutes —
								registration only works from localhost. Paste the token into this page's "Register a security key"
								section. The token lives only in this dialog: never stored, never logged, gone when the dialog closes.
							</p>
						{/if}
						</section>

						<div class="settings-actions">
						<button class="primary" onclick={save} disabled={busy}>Save settings</button>
					<button onclick={() => onClose?.()} disabled={busy}>Close</button>
				</div>
				{/if}
	</div>
</div>
