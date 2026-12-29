<script>
	import { invoke } from '@tauri-apps/api/core';

	// TRAY-STATUS: the compact view the tray left-click popup renders
	// (+layout.svelte mounts this — instead of the full dashboard — when
	// the window label is `tray-status`). It polls the Rust-side mapping
	// (tray_summary) built from the same status_payload the main window
	// and the web dashboard use, so the three surfaces can't drift.
	/** @type {any} */
	let summary = $state(null);
	let error = $state('');
	let busy = $state(false);

	async function refresh() {
		try {
			summary = await invoke('tray_summary');
			error = '';
		} catch (e) {
			error = String(e);
		}
	}

	$effect(() => {
		refresh();
		// 2 s — the same cadence as the main window's stats tick.
		const poll = setInterval(refresh, 2000);
		return () => clearInterval(poll);
	});

	async function toggle() {
		if (busy || !summary?.action_enabled) return;
		busy = true;
		try {
			await invoke('tray_toggle_run');
			await refresh();
		} catch (e) {
			error = String(e);
		} finally {
			busy = false;
		}
	}

	/**
	 * Pill tone per headline word, reusing the main window's palette:
	 * LIVE/ACTIVE → ok (green), PENDING/PAUSED → paused (amber),
	 * ERROR → error (red), IDLE/STOPPING → neutral.
	 */
	const tone = $derived(
		summary == null
			? ''
			: summary.word === 'LIVE' || summary.word === 'ACTIVE'
				? 'ok'
				: summary.word === 'PENDING' || summary.word === 'PAUSED'
					? 'paused'
					: summary.word === 'ERROR'
						? 'error'
						: ''
	);
</script>

<div class="tray-status">
	<div class="head">
		<span class="logo" aria-hidden="true">⌖</span>
		<span class="pill {tone}" role="status">{summary?.word ?? '…'}</span>
	</div>
	<p class="detail">
		{summary?.detail ?? 'contacting the app…'}
	</p>
	<p class="verified">
		<b>{summary?.verified ?? '—'}</b> chunks verified
	</p>
	<button class="primary" onclick={toggle} disabled={busy || !summary?.action_enabled}>
		{summary?.action_label ?? 'Start'}
	</button>
	{#if error}
		<p class="err-line" role="alert">{error}</p>
	{/if}
</div>

<style>
	.tray-status {
		display: flex;
		flex-direction: column;
		gap: 7px;
		height: 100vh;
		padding: 10px 12px;
		background: var(--panel);
		color: var(--text);
		user-select: none;
		overflow: hidden;
	}

	.head {
		display: flex;
		align-items: center;
		gap: 8px;
	}

	.logo {
		color: var(--accent);
		font-size: 15px;
		line-height: 1;
	}

	.detail {
		margin: 0;
		font-size: 11.5px;
		line-height: 1.35;
		color: var(--muted);
		/* two lines max — the window is sized for it */
		display: -webkit-box;
		-webkit-line-clamp: 2;
		line-clamp: 2;
		-webkit-box-orient: vertical;
		overflow: hidden;
	}

	.verified {
		margin: 0;
		font-size: 12px;
	}

	.verified b {
		font-size: 15px;
		font-variant-numeric: tabular-nums;
	}

	button.primary {
		margin-top: auto;
		width: 100%;
	}

	.err-line {
		margin: 0;
		font-size: 10.5px;
		color: var(--err);
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}
</style>