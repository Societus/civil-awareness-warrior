/**
 * Transport shim (WD-3): the same SPA serves three transports.
 *
 * - 'tauri' — the Tauri webview: Tauri invoke, exactly as before this file
 *   existed. The page keeps its direct `invoke` import for this arm; the
 *   shim only decides WHICH arm is live.
 * - 'web'   — the web dashboard (this card): plain `fetch` against the
 *   daemon's `/api/*` routes, carrying the dashboard token. Detection: no
 *   Tauri internals AND a dashboard token is available (the `?t=` URL
 *   parameter, or one stored for this origin by an earlier load), OR the
 *   served shell carries the daemon's `caw-web-dashboard` marker (LOCK-FIRST:
 *   a raw URL with no token at all is the dashboard, in its locked state).
 * - 'demo'  — the browser preview (`src/lib/demo.js`), untouched: no Tauri
 *   and no token means there is no daemon to talk to, so the synthetic
 *   demo data drives the same render path.
 *
 * Token bootstrap: on load the page calls captureBootstrapToken(), which
 * lifts `?t=` out of the address bar (history.replaceState — the token
 * never stays in a copyable/shareable URL) and stores it in localStorage
 * keyed by origin, so a plain bookmark of the stripped URL keeps working.
 * A successful unlock stores the SESSION token alongside the bootstrap
 * token; API calls always prefer the session (the server treats the two
 * classes differently: bootstrap grants only the lock screen once auth is
 * configured, a session grants everything until Lock/TTL/revocation).
 */

const STORE_KEY = 'lh-web-dash';

/** @typedef {{ bootstrap: string, session: string }} Tokens */

/** @returns {Tokens} */
function readStore() {
	try {
		const v = JSON.parse(localStorage.getItem(STORE_KEY) ?? 'null');
		if (!v || v.origin !== location.origin) return { bootstrap: '', session: '' };
		return { bootstrap: typeof v.bootstrap === 'string' ? v.bootstrap : '', session: typeof v.session === 'string' ? v.session : '' };
	} catch {
		return { bootstrap: '', session: '' };
	}
}

/** @param {Tokens & { sessionExpires?: number | null }} v */
function writeStore(v) {
	localStorage.setItem(STORE_KEY, JSON.stringify({ origin: location.origin, bootstrap: v.bootstrap, session: v.session, sessionExpires: v.sessionExpires ?? null }));
}

/**
 * Which transport is live. Computed fresh per caller (cheap, and it must
 * be correct at module-init time AND after a ?t= capture).
 * @returns {'tauri' | 'web' | 'demo'}
 */
export function detectMode() {
	if (typeof window === 'undefined') return 'demo';
	if ('__TAURI_INTERNALS__' in window) return 'tauri';
	try {
		if (new URLSearchParams(window.location.search).get('t')) return 'web';
	} catch {
		/* malformed URL — fall through to the stored-token check */
	}
	const t = readStore();
	if (t.bootstrap || t.session) return 'web';
	// LOCK-FIRST: the daemon injects this marker into every shell it
	// serves, so a RAW URL (no ?t=, nothing stored) on the daemon is the
	// web dashboard — the SPA renders the lock screen and the unlock
	// ceremony runs tokenless. Without the marker (npm run dev/preview
	// serving the unmodified app.html, no daemon present) the demo
	// transport stays, exactly as before.
	try {
		if (typeof document !== 'undefined' && document.querySelector('meta[name="caw-web-dashboard"]')) {
			return 'web';
		}
	} catch {
		/* no document to query — demo */
	}
	return 'demo';
}

/**
 * Lift `?t=` out of the address bar into localStorage (origin-scoped).
 * Other query parameters (e.g. the ?settings dev affordance) survive.
 * No-op outside a browser and when no `t` parameter is present.
 */
export function captureBootstrapToken() {
	if (typeof window === 'undefined') return;
	let t = null;
	try {
		t = new URLSearchParams(window.location.search).get('t');
	} catch {
		return;
	}
	if (!t) return;
	const u = new URL(window.location.href);
	u.searchParams.delete('t');
	const rest = u.searchParams.toString();
	window.history.replaceState(null, '', u.pathname + (rest ? `?${rest}` : '') + u.hash);
	writeStore({ ...readStore(), bootstrap: t });
}

/** @returns {Tokens} */
export function getTokens() {
	return typeof localStorage === 'undefined' ? { bootstrap: '', session: '' } : readStore();
}

/** A session token from a successful unlock rides along until Lock/TTL. */
/** @param {string} token @param {number | null | undefined} expiresAt */
export function setSession(token, expiresAt) {
	if (typeof localStorage === 'undefined') return;
	writeStore({ ...readStore(), session: token, sessionExpires: expiresAt ?? null });
}

/** Lock (or session invalidation) clears the session, keeps the bootstrap. */
export function clearSession() {
	if (typeof localStorage === 'undefined') return;
	const t = readStore();
	writeStore({ bootstrap: t.bootstrap, session: '' });
}

/** @returns {boolean} */
export function hasSession() {
	return Boolean(getTokens().session);
}

/**
 * One fetch against the daemon. Attaches the session token (preferred) or
 * the bootstrap token; sends/receives JSON. Never throws on HTTP error
 * statuses — the envelope carries them, because the auth ceremony needs
 * the 401 body (`{ok:false,error}`) AND the 429 `Retry-After` header.
 * Only a network-level failure (daemon down) rejects.
 * @param {string} path
 * @param {{ method?: string, body?: unknown }} [opts]
 * @returns {Promise<{ status: number, ok: boolean, data: any, headers: Headers }>}
 */
export async function api(path, { method = 'GET', body } = {}) {
	const t = getTokens();
	const token = t.session || t.bootstrap;
	/** @type {Record<string, string>} */
	const headers = { Accept: 'application/json' };
	if (token) headers.Authorization = `Bearer ${token}`;
	if (body !== undefined) headers['Content-Type'] = 'application/json';
	const res = await fetch(path, {
		method,
		headers,
		body: body === undefined ? undefined : JSON.stringify(body)
	});
	const raw = await res.text();
	/** @type {any} */
	let data = null;
	if (raw) {
		try {
			data = JSON.parse(raw);
		} catch {
			data = raw; // plain-text error bodies ("locked — unlock required")
		}
	}
	return { status: res.status, ok: res.ok, data, headers: res.headers };
}

/**
 * `api` + throw-on-not-ok for the read/pause paths: resolves with the
 * parsed body, rejects with an Error carrying `.status` and the server's
 * message (`error` / `message` field, or the raw text).
 * @param {string} path
 * @param {{ method?: string, body?: unknown }} [opts]
 * @returns {Promise<any>}
 */
export async function apiData(path, opts) {
	const r = await api(path, opts);
	if (!r.ok) {
		const d = r.data;
		const msg =
			d && typeof d === 'object' && typeof (/** @type {any} */ (d).error) === 'string'
				? /** @type {any} */ (d).error
				: d && typeof d === 'object' && typeof (/** @type {any} */ (d).message) === 'string'
					? /** @type {any} */ (d).message
					: typeof d === 'string' && d
						? d
						: `HTTP ${r.status}`;
		throw Object.assign(new Error(msg), { status: r.status });
	}
	return r.data;
}

/**
 * Base64url → bytes (the fiddly half of the WebAuthn wire: the server
 * speaks unpadded b64url per RFC 4648 §5, the browser dictionaries want
 * BufferSource). Tolerates padded input — JS-side encoders produce both.
 * @param {string} s
 * @returns {Uint8Array<ArrayBuffer>}
 */
export function b64urlToBytes(s) {
	const norm = s.replace(/-/g, '+').replace(/_/g, '/');
	const pad = (4 - (norm.length % 4)) % 4;
	const bin = atob(norm + '='.repeat(pad));
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

/**
 * bytes → unpadded base64url (RFC 4648 §5) — the encode half of the
 * WebAuthn wire. `navigator.credentials` hands back ArrayBuffers; the
 * daemon's ceremony routes expect b64url strings for those fields.
 * @param {ArrayBuffer | ArrayBufferView} buf
 * @returns {string}
 */
export function bytesToB64url(buf) {
	const u8 = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
	let bin = '';
	for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
