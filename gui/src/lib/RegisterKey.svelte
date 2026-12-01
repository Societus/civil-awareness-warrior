<script>
	import { api, b64urlToBytes, bytesToB64url } from '#lib/transport.js';

	/**
	 * Security-key registration (web dashboard side). The one-time window
	 * token is minted by the Tauri window's `start_key_registration`
	 * command (10 minutes, single-use, never persisted) and pasted here;
	 * this component then runs navigator.credentials.create() against
	 * /api/auth/register/* in the operator's REAL browser — WebKitGTK
	 * WebAuthn is deliberately avoided.
	 */
	let { onChanged = /** @type {any} */ (null) } = $props();

	let token = $state('');
	let label = $state('');
	/** Options step completed: holds the server's create() dict. @type {any} */
	let prepared = $state(null);
	let busy = $state(false);
	let result = $state(/** @type {{ ok: boolean, text: string } | null} */ (null));

	const waSupported =
		typeof navigator !== 'undefined' &&
		!!navigator.credentials &&
		typeof navigator.credentials.create === 'function';

	/** @param {any} e @returns {string} */
	function errText(e) {
		return e && typeof e === 'object' && typeof e.message === 'string' ? e.message : String(e);
	}

	/**
	 * Step 1 — validate the window token and fetch the create() options.
	 * The response carries rp.id (derived server-side from the request
	 * Host): shown to the operator BEFORE the browser prompt so it is
	 * plain which host the key is being minted for.
	 */
	async function prepare() {
		if (busy || token.trim() === '') return;
		busy = true;
		result = null;
		prepared = null;
		try {
			const r = await api('/api/auth/register/options', { method: 'POST', body: { token: token.trim() } });
			if (!r.ok || !r.data?.challenge) {
				result = { ok: false, text: r.data?.error ?? 'could not fetch registration options' };
				return;
			}
			prepared = r.data;
		} catch (err) {
			result = { ok: false, text: errText(err) };
		} finally {
			busy = false;
		}
	}

	/** Step 2 — create() in this browser, then complete the registration. */
	async function createKey() {
		if (busy || !prepared) return;
		busy = true;
		result = null;
		try {
			/** @type {any} */
			const publicKey = {
				challenge: b64urlToBytes(prepared.challenge),
				rp: prepared.rp,
				user: { ...prepared.user, id: b64urlToBytes(prepared.user.id) },
				pubKeyCredParams: prepared.pubKeyCredParams,
				timeout: prepared.timeout,
				attestation: prepared.attestation,
				// residentKey: 'preferred' + userVerification: 'required' are set
				// HERE, client-side, on purpose: the unlock ceremony cannot
				// enumerate allowCredentials over HTTP (settings-view carries
				// labels only), so unlock runs the discoverable-credential
				// flow — a non-discoverable credential could never assert.
				// UV is forced because keys with credProtect level 2+
				// ("UV required for discoverable credentials") silently
				// downgrade a no-UV creation to non-discoverable — live-why
				// a real Yubikey registered fine yet could never unlock.
				// The server verifies challenge/rpId/origin and the
				// signature, not these selection hints.
				authenticatorSelection: {
					...(prepared.authenticatorSelection ?? {}),
					residentKey: 'preferred',
					userVerification: 'required'
				},
				excludeCredentials: (prepared.excludeCredentials ?? []).map(
					/** @param {any} c @returns {any} */
					(c) => ({ type: c.type, id: b64urlToBytes(c.id) })
				)
			};
			/** @type {any} */
			const cred = await navigator.credentials.create({ publicKey });
			/** @type {Record<string, unknown>} */
			const body = {
				token: token.trim(),
				id: cred.id,
				// ArrayBuffers → unpadded b64url strings (WD-F2): the daemon
				// parses these fields as Strings, and a raw ArrayBuffer
				// JSON-stringifies to {}.
				response: {
					clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
					attestationObject: bytesToB64url(cred.response.attestationObject)
				}
			};
			if (label.trim() !== '') body.label = label.trim();
			const r = await api('/api/auth/register/complete', { method: 'POST', body });
			if (r.ok) {
				result = { ok: true, text: `Security key "${r.data?.label ?? label.trim()}" registered for ${prepared.rp.id} — this window is used up.` };
				prepared = null;
				token = '';
				label = '';
				await onChanged?.();
			} else {
				result = { ok: false, text: r.data?.error ?? 'registration failed' };
			}
		} catch (err) {
			result = { ok: false, text: errText(err) };
		} finally {
			busy = false;
		}
	}
</script>

<div class="reg-key">
	<p class="fine">
		Registering a security key stores this browser's credential for unlock — the key itself never
		leaves your device. Mint it for the host you actually open this dashboard on.
	</p>
	{#if !waSupported}
		<p class="field-error" role="alert">This browser exposes no WebAuthn (navigator.credentials) — open the dashboard in a current Chrome/Firefox to register a key.</p>
	{/if}
	{#if !prepared}
		<div class="lock-row">
			<label for="reg-token">Registration window token (from the desktop app)</label>
			<input id="reg-token" type="text" bind:value={token} placeholder="paste the one-time token" autocomplete="off" spellcheck="false" />
			<button onclick={prepare} disabled={busy || token.trim() === ''}>
				{busy ? 'Checking…' : 'Continue'}
			</button>
		</div>
		<p class="fine">The token is valid for 10 minutes and single-use. If you opened this page via 127.0.0.1, registration is refused — use the http://localhost:{location.port} form (browsers reject raw-IP key hosts).</p>
	{:else}
		<div class="identity-box">
			<div class="meta-row">
				<span>rpId (key is bound to this host)</span>
				<b>{prepared.rp.id}</b>
			</div>
			<div class="meta-row">
				<span>page origin</span>
				<b>{location.origin}</b>
			</div>
		</div>
		<div class="lock-row">
			<label for="reg-label">Key label (optional)</label>
			<input id="reg-label" type="text" bind:value={label} placeholder="Security key" autocomplete="off" />
		</div>
		<div class="lock-row">
			<button class="primary" onclick={createKey} disabled={busy}>
				{busy ? 'Touch your security key…' : 'Create key on this host'}
			</button>
			<button onclick={() => (prepared = null)} disabled={busy}>Cancel</button>
		</div>
	{/if}
	{#if result}
		<p class="action-result {result.ok ? 'result-ok' : 'result-err'}" role="status">{result.text}</p>
	{/if}
</div>
