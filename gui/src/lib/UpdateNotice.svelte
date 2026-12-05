<script>
	/**
	 * Update notices (UPD-D): the UI half of the wrapper update channel
	 * that UPD-C landed as the `update` module. Consumes its contract:
	 *
	 * - `get_update_notice` → pending NoticeOut | null. Called once at
	 *   mount: the backend re-emits stored notices when the app starts,
	 *   but that event can fire before this component's listener exists,
	 *   so the command is the bootstrap for "what is pending right now".
	 * - `lh-update-notice` event → NoticeOut as checks and installs land.
	 *
	 * NoticeOut is `{ state, version }` (+ `applied` on security) and the
	 * states render per plan §5:
	 * - 'content_applied'   → nothing at all. Silent.
	 * - 'new_version'       → badge + text strip. Dismissal covers this
	 *   session only; the backend re-shows it on later starts until that
	 *   version is actually installed (resolved_at in the trust store).
	 * - 'security_required' → the loud path: modal + sound + persistent
	 *   banner, re-shown on every app start until the security update is
	 *   installed. `applied: false` = pending (the automatic install is
	 *   failing); `applied: true` = just applied (content apply or key
	 *   rotation adopt) — persisted by the backend since UPD-RT U8, so a
	 *   late-mounted window still sees it; the OK button acknowledges.
	 * - 'trust_lost'        → the loud incident path (UPD-RT U8, scope add):
	 *   the trust store is gone and every check refuses. Same modal + sound
	 *   + banner loudness, OK acknowledges the notice (the store itself is
	 *   only fixed by reinstalling or restoring — the notice returns with
	 *   the next refused check until then).
	 *
	 * Mounted only in the Tauri transport (+page gates on `inTauri`): the
	 * update module lives in the wrapper binary, so web and demo transports
	 * have nothing to consume.
	 */
	import { invoke } from '@tauri-apps/api/core';
	import { listen } from '@tauri-apps/api/event';

	/** Releases page for the new-version path. github.com/** is already on
	 *  the opener capability's allow-list — no capability change needed. */
	const RELEASES_URL = 'https://github.com/Societus/civil-awareness-warrior/releases/latest';

	/** Latest notice from the update module. @type {any} */
	let notice = $state(null);
	/** The modal is up (loud pending dialog, or the applied acknowledgment). */
	let modalOpen = $state(false);
	/** Pending notice the user sent away this session (version string);
	 *  re-emits of the SAME pending notice stay quiet until next start. */
	let dismissedPending = $state('');
	/** Session-dismissed new_version version ('' = none dismissed). */
	let dismissedVersion = $state('');
	/** Retry-check button state + inline result line in the modal. */
	let checkBusy = $state(false);
	let checkResult = $state('');
	/** Copyable URL fallback when the opener plugin refuses the link. */
	let linkNote = $state('');
	/** @type {HTMLDivElement | null} */
	let panel = $state(null);

	$effect(() => {
		let alive = true;
		/** @type {any} */
		let unlisten = null;
		invoke('get_update_notice')
			.then((n) => {
				if (alive) applyNotice(n);
			})
			.catch(() => {}); // backend hiccup: stay silent, next check re-emits
		listen('lh-update-notice', (/** @type {any} */ e) => {
			if (alive) applyNotice(e?.payload ?? null);
		}).then((f) => {
			if (alive) unlisten = f;
			else f();
		});
		return () => {
			alive = false;
			unlisten?.();
		};
	});

	/** A fresh NoticeOut arrived (command bootstrap or live event). */
	/** @param {any} n */
	function applyNotice(n) {
		if (!n || typeof n !== 'object' || typeof n.state !== 'string') return;
		notice = n;
		if (n.state === 'trust_lost') {
			// UPD-RT U8: the trust-lost incident is loud at every start until
			// the store is restored — no session-dismiss marker, ever.
			dismissedPending = '';
			modalOpen = true;
			playAlert();
			return;
		}
		if (n.state !== 'security_required') return;
		if (n.applied) {
			// One-time "just applied" acknowledgment: always shows, no sound.
			dismissedPending = '';
			modalOpen = true;
			return;
		}
		// Pending: loud at every app START — this component mounts fresh on
		// each start, so the first pending notice always opens the modal and
		// plays. A mid-session re-emit of the SAME pending notice (a failed
		// scheduled check) stays quiet once the user sent it away; the
		// persistent banner remains and Review reopens it.
		if (n.version !== dismissedPending) {
			dismissedPending = '';
			modalOpen = true;
			playAlert();
		}
	}

	/** Three-beep attention pattern via WebAudio. Best-effort: a blocked
	 *  context (autoplay policy, no audio device) is caught and the modal
	 *  + banner carry the alert visually. */
	function playAlert() {
		try {
			const Ctx = window.AudioContext || /** @type {any} */ (window).webkitAudioContext;
			if (!Ctx) return;
			const ctx = new Ctx();
			if (ctx.state === 'suspended') ctx.resume().catch(() => {});
			const beep = (
				/** @type {number} */ at,
				/** @type {number} */ freq,
				/** @type {number} */ dur
			) => {
				const osc = ctx.createOscillator();
				const gain = ctx.createGain();
				osc.type = 'triangle';
				osc.frequency.value = freq;
				gain.gain.setValueAtTime(0.0001, at);
				gain.gain.exponentialRampToValueAtTime(0.25, at + 0.02);
				gain.gain.exponentialRampToValueAtTime(0.0001, at + dur);
				osc.connect(gain).connect(ctx.destination);
				osc.start(at);
				osc.stop(at + dur + 0.05);
			};
			const t0 = ctx.currentTime + 0.05;
			beep(t0, 784, 0.16); // G5
			beep(t0 + 0.26, 988, 0.16); // B5
			beep(t0 + 0.52, 784, 0.3); // G5, held
			setTimeout(() => ctx.close().catch(() => {}), 1500);
		} catch {
			/* audio unavailable — visual loudness carries the alert */
		}
	}

	/** Explicit retry from the pending modal: run a check now and sync the
	 *  notice from the report — `notice` on CheckReport is the backend's
	 *  current pending view, so null there means the alert is resolved. */
	async function retryCheck() {
		checkBusy = true;
		checkResult = '';
		try {
			/** @type {any} */
			const report = await invoke('check_for_updates');
			const oc = report?.outcome ?? {};
			const st = typeof oc === 'string' ? oc : oc.state;
			notice = report?.notice ?? null;
			if (!notice) {
				// Nothing pending: resolved (or up to date) — event/next start
				// confirms; drop the modal and any session-dismiss marker.
				dismissedPending = '';
				checkResult = '';
				modalOpen = false;
			} else {
				if (notice.applied) modalOpen = true; // flips into the ack dialog
				checkResult = outcomeLine(st);
			}
		} catch (e) {
			checkResult = `Retry failed: ${errText(e)}`;
		} finally {
			checkBusy = false;
		}
	}

	/** One honest line per CheckOutcome state while a notice stays pending. */
	/** @param {string} st @returns {string} */
	function outcomeLine(st) {
		switch (st) {
			case 'busy':
				return 'An update check is already running — try again in a moment.';
			case 'failed':
				return 'The update server could not be reached. The app keeps retrying on its own.';
			case 'refused':
				return 'The update was refused by trust checks. Nothing on this device changed.';
			case 'not_configured':
				return 'Updates are not configured yet.';
			case 'new_version':
				return 'A newer version of the app is available.';
			default:
				// up_to_date / applied / key_adopted with a notice still pending
				// is not a state worth narrating; the notice itself is the truth.
				return '';
		}
	}

	/** @param {any} e @returns {string} */
	function errText(e) {
		return e && typeof e === 'object' && typeof e.message === 'string' ? e.message : String(e);
	}

	/** Close affordances for the modal. Dismissing a PENDING security modal
	 *  marks that version quiet for the session (the banner stays); the
	 *  applied and trust-lost dialogs acknowledge on close — the OK button,
	 *  Escape and the scrim all land here (UPD-RT U8: `ack_update_notice`). */
	function closeModal() {
		if (notice?.state === 'security_required' && notice.applied === false) {
			dismissedPending = notice.version;
		} else if (notice?.state === 'trust_lost' || notice?.applied === true) {
			// Acknowledge the persisted applied / trust-lost notice. Best-
			// effort: a backend hiccup leaves it persisted, and the next
			// start (or check) re-shows it — honest, never silent.
			invoke('ack_update_notice').catch(() => {});
		}
		modalOpen = false;
	}

	/** Open the releases page in the system browser (house pattern: real
	 *  anchor href stays for demo/fallback, opener plugin in-Tauri). */
	/** @param {MouseEvent} e */
	async function openReleases(e) {
		e.preventDefault();
		try {
			await invoke('plugin:opener|open_url', { url: RELEASES_URL });
		} catch {
			linkNote = `Could not open the link in-app — copy it by hand: ${RELEASES_URL}`;
		}
	}

	// Modal keyboard handling: focus lands on the panel at open (the house
	// SettingsDialog pattern), Escape closes, Tab is trapped inside. The
	// listener sits on window like the settings dialog's; when both dialogs
	// are somehow up, Escape closes both — the security modal renders on
	// top (z-index) and the settings dialog is unreachable beneath it.
	$effect(() => {
		if (!modalOpen) return;
		panel?.focus();
		const onKey = (/** @type {KeyboardEvent} */ e) => {
			if (e.key === 'Escape') {
				closeModal();
				return;
			}
			if (e.key !== 'Tab' || !panel) return;
			const items = Array.from(
				panel.querySelectorAll('button, [href], input, select, textarea')
			).filter((/** @type {any} */ el) => !el.disabled);
			if (items.length === 0) {
				e.preventDefault();
				return;
			}
			const first = /** @type {HTMLElement} */ (items[0]);
			const last = /** @type {HTMLElement} */ (items[items.length - 1]);
			const active = document.activeElement;
			if (e.shiftKey && (active === first || active === panel)) {
				e.preventDefault();
				last.focus();
			} else if (!e.shiftKey && active === last) {
				e.preventDefault();
				first.focus();
			}
		};
		window.addEventListener('keydown', onKey);
		return () => window.removeEventListener('keydown', onKey);
	});

	const pendingSecurity = $derived(notice?.state === 'security_required' && notice.applied === false);
	const appliedSecurity = $derived(notice?.state === 'security_required' && notice.applied === true);
	const trustLost = $derived(notice?.state === 'trust_lost');
	const showNewVersion = $derived(notice?.state === 'new_version' && notice.version !== dismissedVersion);
</script>

{#if pendingSecurity}
	<div class="update-banner" role="alert">
		<span class="update-banner-text">
			<b>Security update required.</b> Version {notice.version} is pending — the app retries automatically.
		</span>
		<button type="button" class="update-banner-btn" onclick={() => (modalOpen = true)}>Review</button>
	</div>
{/if}

{#if trustLost}
	<div class="update-banner" role="alert">
		<span class="update-banner-text">
			<b>Trust store lost.</b> The app's update trust record is missing — update checks are refused until it is
			reinstalled or restored.
		</span>
		<button type="button" class="update-banner-btn" onclick={() => (modalOpen = true)}>Review</button>
	</div>
{/if}

{#if showNewVersion}
	<div class="update-strip" role="status">
		<span class="pill update-pill">Update available</span>
		<span class="update-strip-text">
			Version <b>{notice.version}</b> is out — this app version won't load its new content until you install
			it. <a href={RELEASES_URL} onclick={openReleases}>Get the new version</a>
		</span>
		<button
			type="button"
			class="icon-btn"
			aria-label="Dismiss the update-available notice for this session"
			onclick={() => (dismissedVersion = notice.version)}>✕</button
		>
	</div>
	{#if linkNote}<p class="fine update-link-note" role="status">{linkNote}</p>{/if}
{/if}

{#if modalOpen && (notice?.state === 'security_required' || trustLost)}
	<div class="update-overlay">
		<button
			type="button"
			class="scrim"
			aria-label={pendingSecurity
				? 'Close the security alert — the persistent banner stays until the update is installed'
				: 'Close the update notice'}
			onclick={closeModal}
		></button>
		<div
			class="update-panel {pendingSecurity ? 'update-panel-loud' : ''}"
			role="dialog"
			aria-modal="true"
			aria-labelledby="update-notice-title"
			aria-describedby="update-notice-desc"
			tabindex="-1"
			bind:this={panel}
		>
			<div class="update-head">
				<h2 id="update-notice-title">
					{pendingSecurity ? 'Security update required' : appliedSecurity ? 'Security update installed' : 'Trust store lost'}
				</h2>
				<button type="button" class="icon-btn" aria-label="Close" onclick={closeModal}>✕</button>
			</div>
			<div class="update-body">
				{#if appliedSecurity}
					<p id="update-notice-desc">Version <b>{notice.version}</b> was applied — you are up to date.</p>
				{:else if pendingSecurity}
					<p id="update-notice-desc">
						A required security update (version <b>{notice.version}</b>) has not installed yet. The app
						retries automatically and will alert on every start until the update is installed.
					</p>
					{#if checkResult}<p class="update-result" role="status">{checkResult}</p>{/if}
				{:else}
					<p id="update-notice-desc">
						Trust store lost — reinstall or restore. This app's update trust record is missing or
						unreadable, so every update check is refused: nothing can be updated, and a reinstall from
						the Releases page is the fix. The app stays loud about this until the trust store is back.
					</p>
					{#if checkResult}<p class="update-result" role="status">{checkResult}</p>{/if}
				{/if}
			</div>
			<div class="update-actions">
				{#if pendingSecurity}
					<button type="button" class="primary" onclick={retryCheck} disabled={checkBusy}>
						{checkBusy ? 'Checking…' : 'Retry update now'}
					</button>
				{/if}
				<button type="button" onclick={closeModal}>{pendingSecurity ? 'Later' : 'OK'}</button>
			</div>
		</div>
	</div>
{/if}
