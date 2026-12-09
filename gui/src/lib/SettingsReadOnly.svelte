<script>
	import RegisterKey from '#lib/RegisterKey.svelte';
	import { fmtGiB } from '#lib/settings-util.js';

	/**
	 * Web-dashboard settings VIEW (WD-3): the same live SettingsView payload
	 * the Tauri dialog edits, rendered with zero write affordances — no Save,
	 * no draft-probe buttons, no input fields. Settings CHANGES are
	 * Tauri-only by doctrine; the register/unregister identity operations
	 * and every auth-config change also live only in the window.
	 */
	let {
		view = /** @type {any} */ (null),
		status = /** @type {any} */ (null)
	} = $props();

	const caps = $derived(view?.capabilities ?? {});
	const llm = $derived(status?.llm ?? view?.llm ?? null);
	const keys = $derived(Array.isArray(view?.webauthn_credentials) ? view.webauthn_credentials : []);

	/** @param {number | null | undefined} secs */
	function fmtDate(secs) {
		if (secs == null) return '—';
		return new Date(secs * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
	}
</script>

<p class="fine">
	Read-only view — settings changes are made in the desktop app. Everything below is the live
	configuration, refreshed while this tab is focused.
</p>

<section class="settings-section" aria-labelledby="ro-caps-title">
	<h3 class="section-label" id="ro-caps-title">Capabilities</h3>
	<div class="cap-list">
		{#each [['examination', 'Examination'], ['ingest', 'Ingest'], ['alt_source', 'Alt-Source Probe'], ['state_walk', 'State Walk'], ['search', 'Search']] as [id, label] (id)}
			<div class="meta-row">
				<span>{label}</span>
				<b>{caps[id] ? 'enabled' : 'off'}</b>
			</div>
		{/each}
	</div>
</section>

<section class="settings-section" aria-labelledby="ro-conc-title">
	<h3 class="section-label" id="ro-conc-title">Concurrency</h3>
	<div class="meta-row"><span>Parallel slots</span><b>{view?.concurrency ?? '—'} (applies on next start)</b></div>
</section>

<section class="settings-section" aria-labelledby="ro-sched-title">
	<h3 class="section-label" id="ro-sched-title">Schedule</h3>
	<div class="meta-row">
		<span>Run window</span>
		<b>{view?.schedule?.enabled ? `${view.schedule.active_from}–${view.schedule.active_until}` : 'always active (default)'}</b>
	</div>
	<div class="meta-row"><span>Launch at login</span><b>{view?.autostart ? 'on' : 'off'}</b></div>
	<div class="meta-row"><span>Dry run</span><b>{view?.dry_run ? 'on — staged locally, nothing submitted' : 'off (live run)'}</b></div>
	<div class="meta-row"><span>Browser TLS fetches</span><b>{(view?.impersonate ?? true) ? 'on — browser fingerprint with plain fallback' : 'off (plain client only)'}</b></div>
	<p class="fine">{status?.staging ?? view?.staging_mode ?? '—'}</p>
</section>

<section class="settings-section" aria-labelledby="ro-coord-title">
	<h3 class="section-label" id="ro-coord-title">Coordinator</h3>
	<div class="meta-row"><span>Coordinator URL</span><b>{view?.coordinator_url ?? '—'}</b></div>
	<div class="meta-row">
		<span>Contract public key</span>
		<b>{view?.public_key_configured ? `configured (…${view.public_key_tail})` : 'not configured'}</b>
	</div>
</section>

<section class="settings-section" aria-labelledby="ro-ident-title">
	<h3 class="section-label" id="ro-ident-title">Identity</h3>
	<div class="identity-box">
		<div class="meta-row"><span>client_id</span><b>{view?.client_id ?? 'not registered yet'}</b></div>
		<div class="meta-row"><span>credentials</span><b>{view?.credentials_present ? view.credentials_path : 'none yet (created on register)'}</b></div>
		<div class="meta-row"><span>app data dir</span><b>{view?.data_dir ?? '—'}</b></div>
	</div>
	<p class="fine">Registering or unregistering this volunteer identity happens in the desktop app.</p>
</section>

<section class="settings-section" aria-labelledby="ro-lm-title">
	<h3 class="section-label" id="ro-lm-title">Local model</h3>
	<div class="meta-row"><span>Mode</span><b>{view?.local_model?.mode ?? '—'}</b></div>
	<div class="meta-row"><span>Status</span><b>{llm?.status ?? '—'}</b></div>
	{#if llm?.model_line}
		<div class="meta-row"><span>Model</span><b>{llm.model_line}</b></div>
	{/if}
	<div class="meta-row">
		<span>Endpoint API key</span>
		<b>{llm?.api_key_present ? 'stored (sent only to the endpoint)' : 'none stored'}</b>
	</div>
	{#if llm?.model_bytes_on_disk}
		<div class="meta-row"><span>Model on disk</span><b>{fmtGiB(llm.model_bytes_on_disk)}</b></div>
	{/if}
	{#if llm?.detail}
		<p class="fine lm-detail">{llm.detail}</p>
	{/if}
</section>

<section class="settings-section" aria-labelledby="ro-dash-title">
	<h3 class="section-label" id="ro-dash-title">Web dashboard &amp; access</h3>
	<div class="meta-row"><span>Dashboard</span><b>{view?.web_dashboard_enabled ? `enabled · port ${view.web_dashboard_port}${view?.web_dashboard_host ? ` · ${view.web_dashboard_host}` : ''}` : 'disabled'}</b></div>
	<div class="meta-row">
		<span>Dashboard password</span>
		<b>{view?.web_dashboard_password_set ? 'set' : 'not set'}</b>
	</div>
	<div class="meta-row">
		<span>Security keys</span>
		<b>{keys.length ? `${keys.length} registered` : 'none registered'}</b>
	</div>
	{#if keys.length}
		<div class="identity-box">
			{#each keys as k, i (i)}
				<div class="meta-row"><span>{k.label}</span><b>registered {fmtDate(k.created_at)}</b></div>
			{/each}
		</div>
	{/if}
	<p class="fine">Keys are minted here (once a one-time window is opened in the desktop app) and can only be REMOVED in the desktop app — the window is the lost-key escape hatch.</p>
</section>

<section class="settings-section" aria-labelledby="ro-reg-title">
	<h3 class="section-label" id="ro-reg-title">Register a security key</h3>
	<RegisterKey />
</section>
