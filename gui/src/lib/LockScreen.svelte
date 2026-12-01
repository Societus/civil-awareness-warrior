<script>
	import { api, b64urlToBytes, bytesToB64url } from '#lib/transport.js';

	/**
	 * Unlock methods the server reports are enabled (from the dashboard's
	 * probe of POST /api/auth/options). Null/empty flags render the
	 * "no method" fallback; both methods show when both are enabled.
	 */
	let {
		flags = /** @type {any} */ (null),
		onUnlocked = /** @type {any} */ (null)
	} = $props();

	let pw = $state('');
	let busy = $state(false);
	let webauthnBusy = $state(false);
	/** Inline green/red result line — where the eyes are (test-button UX). */
	let result = $state(/** @type {{ ok: boolean, text: string } | null} */ (null));

	const pwEnabled = $derived(flags?.password_enabled === true);
	const keyEnabled = $derived(flags?.webauthn_enabled === true);
	const waSupported =
		typeof navigator !== 'undefined' &&
		!!navigator.credentials &&
		typeof navigator.credentials.get === 'function';

	/** @param {any} e @returns {string} */
	function errText(e) {
		return e && typeof e === 'object' && typeof e.message === 'string' ? e.message : String(e);
	}

	/** @param {Event} e */
	async function unlockPassword(e) {
		e.preventDefault();
		if (busy) return;
		busy = true;
		result = null;
		try {
			const r = await api('/api/auth/password', { method: 'POST', body: { password: pw } });
			if (r.ok && r.data?.token) {
				result = { ok: true, text: 'Unlocked.' };
				onUnlocked?.(r.data.token, r.data.expires_at);
			} else if (r.status === 429) {
				const wait = r.headers.get('retry-after');
				result = {
					ok: false,
					text: `too many attempts — wait ${wait ?? 'a few'} second${wait === '1' ? '' : 's'} and try again`
				};
			} else {
				result = { ok: false, text: r.data?.error ?? 'invalid credentials' };
			}
		} catch (err) {
			result = { ok: false, text: errText(err) };
		} finally {
			busy = false;
			pw = '';
		}
	}

	/**
	 * WebAuthn unlock. The HTTP surface cannot enumerate credential ids
	 * (settings-view carries labels only), so the assertion request runs
	 * discoverable-credential style — no allowCredentials — and the
	 * authenticator picks a credential minted for this rpId. rpId is the
	 * effective domain of this page's origin, which is exactly what the
	 * server derived from the request Host when the key was registered.
	 */
	async function unlockKey() {
		if (webauthnBusy) return;
		webauthnBusy = true;
		result = null;
		try {
			const opt = await api('/api/auth/options', { method: 'POST', body: {} });
			if (!opt.ok || !opt.data?.challenge) {
				result = { ok: false, text: opt.data?.error ?? 'could not get a challenge from the daemon' };
				return;
			}
			/** @type {any} */ const cred = await navigator.credentials.get({
				publicKey: {
					challenge: b64urlToBytes(opt.data.challenge),
					rpId: location.hostname,
					userVerification: 'preferred'
				}
			});
			// The browser hands the assertion fields back as ArrayBuffers;
			// the daemon's ceremony routes expect b64url strings for them
			// (WD-F2). The camelCase dictionary names stay on the wire by
			// contract — only the encoding changes.
			const v = await api('/api/auth/webauthn/verify', {
				method: 'POST',
				body: {
					id: cred.id,
					response: {
						clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
						authenticatorData: bytesToB64url(cred.response.authenticatorData),
						signature: bytesToB64url(cred.response.signature)
					}
				}
			});
			if (v.ok && v.data?.token) {
				result = { ok: true, text: 'Unlocked.' };
				onUnlocked?.(v.data.token, v.data.expires_at);
			} else {
				result = { ok: false, text: v.data?.error ?? 'invalid credentials' };
			}
		} catch (err) {
			result = { ok: false, text: errText(err) };
		} finally {
			webauthnBusy = false;
		}
	}
</script>

<section class="card lock-card" aria-label="Unlock the dashboard">
	<h2>Dashboard locked</h2>
	<p class="fine">Unlock this browser session to view status and control the run loop. The desktop app always has full access.</p>

	{#if keyEnabled}
		<div class="lock-row">
			<button class="primary" onclick={unlockKey} disabled={webauthnBusy}>
				{webauthnBusy ? 'Touch your security key…' : 'Unlock with security key'}
			</button>
			{#if !waSupported}
				<p class="field-error" role="alert">This browser exposes no WebAuthn (navigator.credentials) — use the password, or open the dashboard in a current Chrome/Firefox.</p>
			{/if}
		</div>
	{/if}

	{#if pwEnabled}
		<form class="lock-row" onsubmit={unlockPassword}>
			<label for="lock-password">Password</label>
			<input id="lock-password" type="password" bind:value={pw} autocomplete="current-password" />
			<button class="primary" type="submit" disabled={busy || pw.length === 0}>
				{busy ? 'Unlocking…' : 'Unlock'}
			</button>
		</form>
	{/if}

	{#if flags && !keyEnabled && !pwEnabled}
		<p class="fine">
			No unlock method is configured yet. Register a security key or set a password in the desktop
			app (Settings ▸ Web dashboard) — this raw URL becomes the permanent bookmark once one exists.
			For first-time setup, open the URL the tray copies (<b>Web dashboard — copy URL</b>), which
			carries the one-time bootstrap token.
		</p>
	{/if}

	{#if result}
		<p class="action-result {result.ok ? 'result-ok' : 'result-err'}" role="status">{result.text}</p>
	{/if}
</section>
