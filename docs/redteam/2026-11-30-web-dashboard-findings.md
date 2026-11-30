# WD-RT — Web dashboard red-team findings (listener, auth subsystem, web frontend)

**Scope:** `lh-contributor` @ `4014feb83fa75656bcbb8aa3e298daf979e7b2ee` (wd chain tip: WD-1 `6baf580` listener → WD-2 `3b2ef4b` auth → WD-3 `4014feb` frontend; local main, 2026-11-30). READ-ONLY review: every probe below was traced in source; nothing was built, run, or modified except this document.
**Verdict up front:** the listener's defensive core is sound and unusually well-tested — Host allow-list kills rebinding, every POST is Origin+JSON gated, the token gate is uniform and fails closed, the WebAuthn verifier has no algorithm-confusion path, the settings scrub has one builder, and the frontend has zero HTML-injection sinks. The serious problems are contract breaks between the three lanes: the remote (configured-host) path renders the synthetic demo instead of the dashboard, the WebAuthn ceremony cannot succeed in a real browser (binary fields serialize to `{}`), and the password fallback has no minimum length behind a 30 s-capped backoff.

Severity scale: **HIGH** = feature broken or exploitable before/at next release · **MED** = exploitable with a precondition (token holder, shared machine, tailnet position) or a cheap-to-close hardening gap · **LOW** = hardening / defense in depth. Findings tagged **(functional)** are liveness defects with a security consequence, not an exploit.

---

## WD-F1 — Remote (configured-host) dashboard is dead on arrival and renders the synthetic demo · HIGH (functional)

**Narrative.**
1. The operator sets `web_dashboard_host` (e.g. `box.example.test`) and fronts the listener with `tailscale serve`, per the design's "per-host remote path". The tray copies `dashboard_url(port, host, token)` — which, for a non-empty host, returns **`https://{host}` with no token** (web_dashboard.rs:175-182; doc at 170-174 says "tailnet identity is the gate there").
2. WD-2 made a token mandatory on **every** `/api/*` route, including the ceremony routes (web_dashboard.rs:327, 396-423). A remote browser with no token gets 401 on `/api/status` and on `/api/auth/options` — it can never even reach the lock screen.
3. Worse: WD-3's mode detection is `?t=` present OR a stored token, else `'demo'` (transport.js:52-60). `MODE` is computed once at init (routes/+page.svelte:20). So `https://box.example.test/` loads the **synthetic demo** — "online" pill, running slots, fake totals — labelled only by the small footer "demo mode — synthetic data (run npm run tauri dev for live values)" (+page.svelte:646-648). A volunteer checking their contributor from another machine sees fabricated status; a paused or dead contributor looks healthy.
4. Even hand-appending `?t=` (reading the 0600 token file) only works because the SPA strips and stores it; the product path never produces that URL. The harness never exercises a host-mode URL (web.mjs phases all use `http://127.0.0.1:8420/?t=…`), which is why 66/66 PASS certifies a path that does not exist.

**Evidence.** web_dashboard.rs:170-182 (`dashboard_url`), 1111 (`copy_dashboard_url` passes `info.token` — unused in host mode); transport.js:52-60 (`detectMode`); routes/+page.svelte:20-22, 646-648 (demo footer); web_dashboard.rs:396-423 (token gate on all `/api/*`).

**Fix (verbatim).** Put the token on the remote URL too — identical semantics on both paths, and the tailnet stays the outer layer:

```rust
pub(crate) fn dashboard_url(port: u16, host: &str, token: &str) -> String {
    let host = host.trim();
    if host.is_empty() {
        format!("http://127.0.0.1:{port}/?t={token}")
    } else {
        format!("https://{host}/?t={token}")
    }
}
```

Update the doc comment at 170-174 to: "Host configured → tailscale serve fronts the listener (TLS at the boundary); the URL still carries the per-session bootstrap token because WD-2 gates every /api route on it — tailnet identity is the outer layer, the token reaches the lock screen like loopback." Extend `tray_url_shape_follows_the_host_setting` (web_dashboard.rs:1796) to assert the `?t=` suffix in host mode, and add a `web.mjs` phase: `freshDom('https://box.example.test/?t=' + BOOTSTRAP)` → `detectMode() === 'web'`, no `.demo-tag` in the DOM. (Alternative — exempt `/api/auth/*` from the token gate when `Host == configured_host` — was considered and rejected: it makes the remote and loopback trust models diverge and exposes the options route tailnet-wide for no gain.)

---

## WD-F2 — WebAuthn unlock and registration cannot succeed in a real browser: binary assertion fields serialize to `{}` · HIGH (functional)

**Narrative.**
1. In a browser, `PublicKeyCredential.response.clientDataJSON`, `.authenticatorData`, `.signature` (assertion) and `.attestationObject` (create) are **`ArrayBuffer`s**, not strings.
2. `LockScreen.svelte:89-96` forwards them raw inside `body`, and `RegisterKey.svelte:85-92` does the same for `clientDataJSON`/`attestationObject`. `api()` does `JSON.stringify(body)` (transport.js:127) with no byte→b64url step. `JSON.stringify(new ArrayBuffer(n))` is `"{}"`.
3. The server's `WebAuthnRespIn`/`RegisterRespIn` declare those fields as `String` (web_dashboard.rs:697-705, 898-904). A JSON object where a string is expected fails `serde_json::from_slice` → `fail()` → **401 "invalid credentials"** (716-718) / 400 "malformed registration payload" (920-922). Every real-browser key unlock and every key registration ends there. The path fails closed, so this is not a bypass — but the *preferred* auth method is dead, which pushes every operator onto the password fallback (WD-F3) and makes the registered-key count a lie.
4. WD-3 built the decode half (`b64urlToBytes`, transport.js:174-181) but not the encode half; the comment "forward the assertion fields verbatim" (LockScreen.svelte:85-86) documents the defect as a feature. The harness cannot catch it: jsdom has no `navigator.credentials`, so the lock-screen phase runs with `webauthn_enabled: false` (web.mjs:328) and the registration phase asserts only the *failure* path (`'create() failure surfaced inline'`, web.mjs:448).

**Evidence.** LockScreen.svelte:78-97; RegisterKey.svelte:63-94; transport.js:117-140, 174-181; web_dashboard.rs:691-718, 889-922; web.mjs:328, 448.

**Fix (verbatim).** Add the inverse helper to `gui/src/lib/transport.js` next to `b64urlToBytes`:

```js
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
```

Then in `LockScreen.svelte` (import `bytesToB64url`):

```js
body: {
	id: cred.id,
	response: {
		clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
		authenticatorData: bytesToB64url(cred.response.authenticatorData),
		signature: bytesToB64url(cred.response.signature)
	}
}
```

and in `RegisterKey.svelte`:

```js
response: {
	clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
	attestationObject: bytesToB64url(cred.response.attestationObject)
}
```

Harness bite: in `web.mjs`'s lockscreen phase, stub `navigator.credentials = { get: async () => ({ id: 'AAAA', response: { clientDataJSON: new ArrayBuffer(4), authenticatorData: new ArrayBuffer(4), signature: new ArrayBuffer(8) } }) }`, return `webauthn_enabled: true` from the options fixture, route `/api/auth/webauthn/verify` through a capture, and assert every `response.*` value matches `/^[A-Za-z0-9_-]+$/` and is non-empty. Without the fix that assertion fails on `{}`.

---

## WD-F3 — No minimum password length behind a 30 s-capped backoff: short passwords are brute-forceable online by any bootstrap-token holder · MED

**Narrative.**
1. `set_password` accepts any non-empty trimmed string (web_auth.rs:190-223); `save_settings` passes the field straight through (contributor.rs:2509-2512). A 1-character or 4-digit PIN password is configurable.
2. The password route's limiter is a growing delay capped at **30 s** (web_auth.rs:631-633, 873-882). Steady state after six failures = one guess per 30 s ≈ **2,880 guesses/day**, forever (no absolute lockout). A 4-digit PIN falls in a few days; a 6-digit one in under a year.
3. Who reaches the route? Anyone holding the bootstrap token — it is in the tray URL (loopback mode), in clipboard history (WD-F9), in browser history before `replaceState` lands, and, once WD-F1 is fixed, in the remote URL handed to the operator's phone. With a password configured the token is *designed* to be low-privilege ("the lock screen"), so it must not be a brute-force credential.
4. The Argon2id cost is irrelevant against an online attacker limited only by the limiter; the limiter is the whole defence and its ceiling is too low for a password of arbitrary weakness.

**Evidence.** web_auth.rs:190-223, 631-633, 828-882; contributor.rs:2509-2512; web_dashboard.rs:649-687.

**Fix (verbatim).** In `web_auth.rs`:

```rust
pub const PW_MIN_LEN: usize = 8;
pub const PW_GATE_MAX_MS: u64 = 300_000; // was 30_000: 5 min ceiling ≈ 288 guesses/day
```

and at the top of the `Some(pw) =>` arm of `set_password`:

```rust
Some(pw) => {
    if pw.chars().count() < PW_MIN_LEN {
        return Err(format!("dashboard password must be at least {PW_MIN_LEN} characters"));
    }
    use argon2::{Algorithm, Argon2, Params, Version};
    /* unchanged */
```

`save_settings` already maps the `Err` to a `FieldError` on `web_dashboard_password` (contributor.rs:2511). Also trim the attempt the same way the stored value is trimmed (`verify_password(dash.st.data_dir(), attempt.trim())` at web_dashboard.rs:674) so a stray space cannot lock an operator out of a password they set without one. Update the rate-limit test (web_dashboard.rs:2298) for the new ceiling (it asserts the 429, not the value — `Retry-After` is what changes) and add a `set_password_rejects_short` unit test in web_auth.rs.

---

## WD-F4 — Password limiter keys on the peer IP, which is 127.0.0.1 for everyone behind `tailscale serve`: any tailnet client can lock the operator out of password unlock · MED

**Narrative.**
1. `api_auth_password` takes `ConnectInfo(peer)` and uses `peer.ip()` as the limiter key (web_dashboard.rs:651-658). Good news: it never reads `X-Forwarded-For`, so there is no header-spoof bypass. Bad news: `tailscale serve` proxies to the loopback socket, so **every remote client and the local operator share the single bucket `127.0.0.1`**.
2. A tailnet client holding the bootstrap token (WD-F1 fix puts it in the remote URL) POSTs a wrong password every 30 s. The operator's own correct attempt interleaves and gets 429 "too many attempts" with the attacker's `Retry-After`. With WD-F2 unfixed there is no working key unlock to fall back on, so the dashboard is effectively unavailable to its owner for as long as the attacker keeps it up. Not permanent, not a bypass — a sustained nuisance DoS against the only working auth path.
3. The table also never distinguishes sources when the dashboard is reached through a reverse proxy on the same host (any future non-tailscale fronting), so the design assumption "source = peer address" only holds for direct loopback clients.

**Evidence.** web_dashboard.rs:287-291 (connect-info make service), 649-671 (`source = peer.ip()`); web_auth.rs:645-649, 828-856 (per-source records).

**Fix (verbatim).** Key the limiter on an identity tailscaled attests, not the socket, when the request arrived through serve; keep the peer address for direct loopback clients. In `web_dashboard.rs`:

```rust
/// Limiter identity. Requests that arrived through `tailscale serve`
/// (Host == the configured public host, peer == loopback) carry a
/// `Tailscale-User-Login` header set by tailscaled — use it so remote
/// clients get one bucket each instead of sharing the proxy's address.
/// Direct loopback clients (any other Host) keep the peer address: a
/// same-machine client can forge the header, but a same-machine client
/// can also read the token file, so nothing new is lost.
fn limiter_source(peer: &SocketAddr, headers: &HeaderMap, configured_host: &str) -> String {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let via_serve = !configured_host.trim().is_empty()
        && host.eq_ignore_ascii_case(configured_host.trim())
        && peer.ip().is_loopback();
    if via_serve {
        headers
            .get("tailscale-user-login")
            .and_then(|v| v.to_str().ok())
            .map(|l| format!("ts:{l}"))
            .unwrap_or_else(|| "ts:anon".to_string())
    } else {
        peer.ip().to_string()
    }
}
```

and replace line 658 with `let source = limiter_source(&peer, &headers, &dash.host);`. Add an in-process test: two requests with different `Tailscale-User-Login` values and the configured Host → the second is not gated by the first's failures; a request with the loopback Host and a forged header → still keyed on `127.0.0.1`. (Verify the exact header name against the current Tailscale serve documentation before landing; the logic is header-name-agnostic.)

---

## WD-F5 — No `frame-ancestors` / `X-Frame-Options`: an unlocked dashboard can be framed and its Start/Pause/Lock buttons clickjacked; no `nosniff`/`no-store`/`Referrer-Policy` on responses · MED

**Narrative.**
1. `WEB_DASHBOARD_CSP` (web_dashboard.rs:78-79) sets `default-src/script-src/style-src/img-src/connect-src` but no `frame-ancestors`, `base-uri`, `form-action`, or `object-src`. `serve_html_or_asset` (1067-1081) sets only `Content-Type` + CSP; API responses set nothing beyond the body.
2. The SPA stores the session in `localStorage` (transport.js:90-93). An attacker page on the volunteer's browser embeds `<iframe src="http://127.0.0.1:8420/">`: the iframe is same-origin for *storage* purposes (it is the dashboard's own origin), so it loads **unlocked** with the victim's session. The attacker cannot read it, but can position it under an opaque overlay; a click meant for "Play" lands on **Pause** (or Start). Loopback is reachable from any page the browser renders; Chrome's Private Network Access gates fetches, not iframe navigations. Impact is bounded to run/pause and Lock — still, it is the one operational write the surface exposes, driven without consent.
3. No `Cache-Control: no-store` on API bodies: a browser may cache `GET /api/status` responses (Bearer-authenticated GETs are cacheable by private caches by default), so status/settings-view bytes — which include `client_id`, `data_dir`, `credentials_path` — can persist on disk in the profile after Lock. No `Referrer-Policy`: the initial `?t=` page load's subresource requests carry the token-bearing URL as same-origin `Referer`; harmless today (nothing logs it) but one access-log line away from a leak. No `X-Content-Type-Options: nosniff`.

**Evidence.** web_dashboard.rs:78-79, 1067-1081; transport.js:90-93; routes/+page.svelte:530-539 (Lock/Settings buttons), 618-625 (Start/Pause).

**Fix (verbatim).** Extend the CSP and add the header set once, as a response middleware so API and SPA both get it. In `web_dashboard.rs`:

```rust
pub const WEB_DASHBOARD_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

/// Headers every response carries (SPA and /api alike): framing denied,
/// MIME sniffing denied, nothing written to a cache, no Referer echo.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.entry(header::CACHE_CONTROL).or_insert_with(|| HeaderValue::from_static("no-store"));
    resp
}
```

and in `build_router` add `.layer(middleware::from_fn(security_headers))` on the outer `Router` **before** the `host_gate` layer (so 421s carry them too). For hashed assets, relax in `serve_html_or_asset`: if the path starts with `_app/immutable/` set `Cache-Control: public, max-age=31536000, immutable` (overrides the middleware's default via the `entry().or_insert` order — set it in the handler, the middleware only fills a missing value). Extend `csp_is_the_app_csp_without_ipc_directives` (1824) to assert `frame-ancestors 'none'` and add a test that `GET /api/status` carries `Cache-Control: no-store` + `X-Frame-Options: DENY`.

---

## WD-F6 — Registration window's "exactly one key per mint" breaks under a concurrent double-complete; `Box::leak` on the store-error path · LOW

**Narrative.**
1. `register/options` and `register/complete` both **validate** the window token read-only (web_dashboard.rs:850, 926-928 → `registration_valid`, web_auth.rs:743-760); the burn happens only after a successful store (web_dashboard.rs:1013-1017 → `consume_registration`, web_auth.rs:763-779) and is a *separate* lock acquisition whose return value is ignored.
2. Two `register/complete` requests carrying the same window token and two freshly created credentials arrive together: both pass `registration_valid`, both `store_credential` succeeds (different ids), the first `consume_registration` clears the slot, the second returns `false` silently. Two keys exist; one was never authorised by the operator's single mint. Precondition is the window token *plus* an unlocked context (614-619) — i.e. the attacker is already operator-adjacent — so this is a guarantee break, not an escalation path.
3. On a store failure the handler does `auth_error(StatusCode::CONFLICT, Box::leak(e.into_boxed_str()))` (1014) — a deliberate leak per failure. Bounded (a duplicate credential loops only for the window's remaining minutes, bytes per iteration), but it is a leak on an attacker-reachable path.
4. Registration `excludeCredentials` is server-provided from the stored ids (867-870) and the authenticator enforces it; the server's own duplicate check is the string equality in `store_credential` (web_auth.rs:300-305). That part is fine.

**Evidence.** web_dashboard.rs:850-852, 926-928, 1013-1017; web_auth.rs:298-309, 743-779.

**Fix (verbatim).** Make the take atomic and do it *before* the store, so a failed store burns the window (the operator re-mints; the "transient failure keeps the window" property is not worth a race). In `web_auth.rs`:

```rust
/// Validate AND clear the window under one lock. `true` = this caller
/// won the one-shot. Call it before persisting the credential.
pub(crate) fn take_registration(&self, token: &str, now: u64) -> bool {
    let Ok(mut slot) = self.registration.lock() else { return false };
    match slot.as_ref() {
        Some(w) => {
            let t = token.trim();
            let bytes_ok = w.token.bytes().zip(t.bytes()).map(|(a, b)| a ^ b).fold(0u8, |acc, d| acc | d) == 0
                && w.token.len() == t.len();
            if bytes_ok && w.expires_ms > now { *slot = None; true } else { false }
        }
        None => false,
    }
}
```

In `api_auth_register_complete`, replace lines 926-928 with the existing validation (keep — it gives the cheap early 400) and insert, immediately **before** `store_credential` (line 1013):

```rust
    if !dash.auth.take_registration(&parsed.token, now) {
        return fail_bad("registration window invalid or expired");
    }
```

Delete the `consume_registration` call at 1017. Replace 1014 with a static message — the only `Err` `store_credential` returns is the duplicate case:

```rust
    if web_auth::store_credential(dash.st.data_dir(), cred).is_err() {
        return auth_error(StatusCode::CONFLICT, "credential is already registered");
    }
```

Test: two concurrent `register/complete` calls against one window token with two valid created credentials → exactly one 200, one 400.

---

## WD-F7 — Challenge-table flood evicts the operator's in-flight unlock challenge · LOW

**Narrative.** `/api/auth/options` mints a challenge on every call (web_dashboard.rs:638-640). `mint_challenge` caps the table at 64 and, when full, evicts the **soonest-expiring** entry (web_auth.rs:686-704) — which under flood is always the legitimate client's older challenge. A bootstrap-token holder POSTing `/api/auth/options` in a loop makes every key unlock fail with "invalid credentials" (challenge gone before `consume_challenge`, web_dashboard.rs:780). Nuisance only — the attacker gains nothing but denial — and only against key unlock, which WD-F2 currently makes moot anyway.

**Evidence.** web_dashboard.rs:626-647, 780-782; web_auth.rs:636, 686-704.

**Fix.** Fail closed instead of evicting: after `retain`, `if table.len() >= CHALLENGE_CAP { return None; }` and have `api_auth_options` map `None` (when keys exist) to `429 {"ok":false,"error":"busy — try again"}`. Optionally reuse the `pw_gate` table as a 1 req/s mint throttle per `limiter_source` (WD-F4). Defer until WD-F2 lands and key unlock is actually exercisable.

---

## WD-F8 — Session tokens are accepted via `?t=` on data routes · LOW

**Narrative.** `provided_token` falls back to the query string for *both* token classes on every route (web_dashboard.rs:444-454, 403-406). WD-3 never puts a session in a URL (Bearer only, transport.js:119-122), so this is dormant — but a session in a query string is a session in history, proxy logs, and `Referer`. The query form only needs to exist for the bootstrap hand-off.

**Evidence.** web_dashboard.rs:396-409, 444-454.

**Fix.** In `token_gate`, consult `session_valid` only when the token came from the `Authorization` header:

```rust
    let bearer = headers_bearer(req.headers());            // Option<String>
    let query = query_token(req.uri().query());
    let kind = if let Some(b) = bearer.as_deref().filter(|b| token_matches(b, &dash.token))
        || query.as_deref().filter(|q| token_matches(q, &dash.token)) { Some(AuthKind::Bootstrap) }
        else if let Some(b) = bearer.as_deref().filter(|b| dash.auth.session_valid(b, web_auth::now_ms())) { Some(AuthKind::Session) }
        else { None };
```

(keep the rest of the gate as is; `provided_token` stays for `/api/auth/lock`, which also should only honour Bearer sessions). Defer.

---

## WD-F9 — `web_dashboard_host` / `web_dashboard_port` are never validated · LOW

**Narrative.** `GuiSettings::validate` has no branch for either field (settings.rs:521-655). Port `0` passes → `bind_loopback(0)` binds an ephemeral port while `DashboardRuntime.port`, the Host allow-list (`localhost:0`) and the tray URL all say 0 — the listener is up and unreachable. A host typed with a scheme or path (`https://box.example.test/`) never matches any `Host` the browser sends (exact compare, web_dashboard.rs:343-352) → every request 421s; the tray URL becomes `https://https://box.example.test//`. Operator-input only (Tauri window), so no privilege is crossed — it is a self-DoS with a confusing failure.

**Evidence.** settings.rs:373-395, 521-655; web_dashboard.rs:175-182, 343-352, 300-302.

**Fix.** In `validate`:

```rust
        if self.web_dashboard_port == 0 {
            return Err(FieldError::new("web_dashboard_port", "port must be 1–65535"));
        }
        let h = self.web_dashboard_host.trim();
        if !h.is_empty()
            && !(h.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-' || c == ':')
                && !h.contains("//")
                && h.rsplit_once(':').map(|(_, p)| p.is_empty() || p.chars().all(|c| c.is_ascii_digit())).unwrap_or(true))
        {
            return Err(FieldError::new(
                "web_dashboard_host",
                "host must be a bare lowercase hostname, optionally with a port (e.g. box.example.ts.net) — no scheme, path, or spaces",
            ));
        }
```

Defer.

---

## WD-F10 — `allowed_origins` admits `http://{host}` for the configured tailnet name · LOW

**Narrative.** web_dashboard.rs:486-497 allows both `https://box.example.test` and `http://box.example.test`. Serve is HTTPS-only on 443 and redirects 80→443, so the plain origin is only reachable by someone controlling port 80 at the tailnet address — i.e. the box itself. Dormant, but it widens the WebAuthn origin check (767-772, 983-988) and the POST Origin check for no benefit.

**Fix.** Delete `v.push(format!("http://{host}"));` at 494 and update `allowed_origins_match_the_host_config` (1850). Defer.

---

## WD-F11 — Bootstrap token rides through the clipboard; in no-password mode it is full access · LOW

**Narrative.** `copy_dashboard_url` puts `http://127.0.0.1:8420/?t=<64-hex>` on the system clipboard (web_dashboard.rs:1104-1116). Clipboard managers with history (Klipper, CopyQ, GNOME extension) retain it indefinitely. While **no** auth method is configured — the default for every operator who enables the dashboard and sets nothing else — that token is the *entire* gate (data routes + run/pause, web_dashboard.rs:420-423). With auth configured it is lock-screen-only and the exposure is acceptable.

**Evidence.** web_dashboard.rs:1104-1116, 420-423; capabilities/default.json (opener scoped to huggingface/github only).

**Fix.** Open the URL in the browser instead of copying it, so the token never touches the clipboard: extend `capabilities/default.json`'s `opener:allow-open-url` allow-list with `{ "url": "http://127.0.0.1:*/*" }, { "url": "http://localhost:*/*" }` (and `https://<configured-host>/*` cannot be pre-declared — keep "copy URL" as the tray's second item for host mode), and have the tray item call `app.opener().open_url(url, None::<&str>)`. Verify the opener scope's port-wildcard syntax against the plugin docs before landing. Cheaper interim: document "set a password" next to the enable toggle. Defer.

---

## WD-F12 — `begin_run` check-then-act window under two near-simultaneous Starts (pre-existing; the web route adds a trigger) · LOW

**Narrative.** `web_run_pause` validates phase, then spawns `begin_run` (contributor.rs:1008-1026). `begin_run` re-checks `active` and `phase == Starting` and only then sets `Starting` (849-861) — the check and the set are not one atomic step, so two tasks polled on two workers in the same instant can both pass. Both then build a `Runner`; the second `*guard(&st.active) = Some(...)` drops the first's `stop_tx`, the first loop exits and **reaps the sidecar the second is using** (917-923). The tray's own Start has always had this window; the HTTP route adds a second caller. Nanosecond-wide; noted for completeness.

**Fix.** Add `starting: AtomicBool` to `AppState`; in `begin_run`: `if st.starting.swap(true, Ordering::SeqCst) { return Err("startup already in progress") }` at the top, and `st.starting.store(false, …)` on every exit path (fail closure + after `set_phase(Running)`). Defer to the next contributor.rs touch.

---

## WD-F13 — The dashboard shell (Start button, settings gear) renders while `connecting` / `badtoken` in web mode · LOW

**Narrative.** Only `webState === 'locked'` swaps in the `LockScreen`; `connecting` and `badtoken` fall into the `{:else}` branch and render the full shell with `status = null` (routes/+page.svelte:543-545) — Start enabled (phase `idle`, 619), settings gear visible (535-539), empty totals. Clicking Start POSTs `/api/run-pause` with the bad/absent token → 401 → inline red. Fails closed at the server, so this is UX/defense-in-depth: an unauthenticated page should not present operational controls at all.

**Evidence.** routes/+page.svelte:543-545, 535-539, 618-625.

**Fix.** Replace line 543 with a three-way branch: `locked` → `<LockScreen>`; `connecting` → `<p class="fine" role="status">Connecting…</p>`; `badtoken` → `<p class="banner" role="alert">{error}</p>`; only `unlocked` reaches the `{:else}` shell. Add a harness assertion: in badtoken state `buttonByText('Start') === null`. Defer.

---

## WD-F14 — `tailscale funnel` exposure is neither detected nor refused · LOW (deployment)

**Narrative.** The design assumes `tailscale serve` (tailnet-only). `tailscale funnel` is the same command family and publishes the hostname on the public internet; the listener cannot tell the difference, so an operator who types `funnel` exposes the dashboard publicly with only the password/key (and, post-WD-F1, the token in the URL). Nothing in the UI warns.

**Fix.** Tailscale marks funnel requests with a request header (`Tailscale-Funnel-Request: ?1` — confirm the name in current docs). In `host_gate`, after the Host check: `if req.headers().get("tailscale-funnel-request").is_some() { eprintln!("web dashboard: refusing public funnel exposure"); return (StatusCode::FORBIDDEN, "public exposure refused — use tailscale serve").into_response(); }`. Defer.

---

## WD-F15 — Sessions have no idle timeout (fixed 8 h, 24 h cap) · INFO

**Narrative.** A stolen session token is live until TTL, Lock, auth-config change, or app exit (web_auth.rs:622-627, 784-805). The focus-gated poller means an unattended tab stops calling `/api/status` — a sliding expiry would make "tab not in focus for N minutes" equal "locked", at zero cost. Draft: `session_valid` extends `exp` to `now + ttl` on each successful check, capped by an absolute `minted + MAX_SESSION_TTL_MS` (store the mint time alongside `exp`). Defer.

---

## Verified-clean probes (for the record)

- **DNS rebinding / Host allow-list:** exact, case-insensitive, port-pinned match on `localhost:<port>`, `127.0.0.1:<port>`, and the configured host verbatim; missing Host → 421; evil Host → 421 on SPA *and* `/api/*` (web_dashboard.rs:343-367; tests 1427-1483). Browser canonicalisations (`127.1`, `0.0.0.0`) produce a non-allowed Host → 421. Absolute-form request-targets carry a Host the attacker already controls — no gain. **Bind address is a module constant** (`BIND_HOST`, 73, 300-302); no setting, env var, or API path reaches it.
- **Cross-origin POSTs:** every POST route requires an `Origin` that exactly matches the allow-list (508-538); `null` origin → 403; `text/plain`, form-encoded, multipart → 415 (530-536); no CORS headers anywhere → a JSON cross-origin fetch dies in preflight and never reaches the handler; GET has no side effects. Tested 1486-1534.
- **Token gate uniformity:** every `/api/*` route sits behind `token_gate` (312-327). Bootstrap is refused on data routes whenever *any* auth artifact exists — exists-based, so a corrupt password/key file fails closed (418-423; web_auth.rs:183-185). `/api/auth/*` reachable with either class by design; `/api/auth/lock` refuses bootstrap (818-821); `register/*` demands an unlocked context (614-619). Tests 2390-2452, 2527.
- **Path-prefix classification:** `is_auth_route` is a prefix test, but no data route lives under `/api/auth/`; dot-segment and percent-encoded paths match no route and fall through to the public shell (1047-1062) — there is no path that passes as "auth" yet reaches a data handler.
- **Bootstrap token:** 32 bytes from `getrandom`, hex, regenerated every launch, 0600 file, never in settings or any view (144-168; test 1768). Comparison is an XOR fold with no early exit (384-394).
- **Sessions:** server-minted 256-bit random (web_auth.rs:123-127, 784-791) — no client-supplied value is ever accepted as a session, so **no fixation vector**. TTL 8 h default, env-clamped to 1 min–24 h (622-627, 884-890). Revoked by Lock (self only, 809-814), by password set/remove and key removal (contributor.rs:2512; web_dashboard.rs:1186), dead on process exit. `session_valid` uses a `HashMap` get (not ct) — not exploitable: the lookup hashes the full fixed-length input before any byte compare.
- **Challenges:** 256-bit, 60 s TTL, **popped under the lock before signature verification** (web_dashboard.rs:776-782; web_auth.rs:710-725) — single-use and race-safe; a failed signature never revives it. Test 2270.
- **WebAuthn assertion verification:** per-credential `rpIdHash` compared constant-time against the *stored* rpId (747-752); UP flag required (753-755); `clientDataJSON` type must be `webauthn.get`, origin must be in the allow-list (761-772); DER ECDSA verified with `p256` over `authData ‖ SHA256(clientDataJSON)` (784-796; web_auth.rs:910-920). **No algorithm confusion:** the verifier is built only from the stored COSE key (897-905), which `cose_p256_from_bytes` admits only for `kty=EC2, alg=-7, crv=P-256, x[32], y[32]` (502-538) — nothing in the assertion request can select an algorithm. Uniform `401 {"ok":false,"error":"invalid credentials"}` for unknown credential id, wrong key, stale challenge, or lying origin — no enumeration oracle (728-739). CBOR reader: canonical-only, depth ≤ 8, ≤ 64 KiB, no floats/indefinite lengths (359-490). Attestation is deliberately unverified — the trust anchor is the window token + unlocked context, which is the correct model for a first-party RP with `attestation: "none"`. UV is not required (UP only) — acceptable for a surface whose only write is run/pause.
- **rpId derivation:** from the Host header *after* the host gate, port stripped, raw IPs refused (web_auth.rs:599-612; web_dashboard.rs:853-862, 929-937); stored per credential, so a key minted on `localhost` is dead on the ts.net origin and vice versa. The lock screen derives `rpId` from `location.hostname` (LockScreen.svelte:81), matching the server's rule.
- **Rate limiter:** keyed on `ConnectInfo` peer address, never on `X-Forwarded-For` or any client header (651-658) — the classic XFF-spoof bypass does not exist. Gate runs *before* Argon2 (662-671); `Retry-After` emitted; growing delay pure-function tested (873-882). (Bucket-sharing is WD-F4.)
- **Password storage:** Argon2id v0x13, 16-byte random salt, 32-byte output, 0600 JSON, params bounded on verify (web_auth.rs:190-268); ct compare (267); the hash appears in no settings view, log, or error; failure log names class + source only (web_dashboard.rs:684).
- **Settings-view scrub parity HTTP vs Tauri:** ONE builder — `settings_view` — serves both the `get_settings_view` command and `GET /api/settings-view` (contributor.rs:1868-1937; web_dashboard.rs:464-468). `api_key_present` is `read_llm_key(...).is_some()` (1366); `LocalModelCfg` has **no** key field at all (settings.rs:245-275); contract key → `public_key_configured` + 6-char tail of the *public* key (1914-1919); `webauthn_credentials` → `{label, created_at}` only (1906-1912); password → `web_dashboard_password_set` boolean (1905). `credential_id`/`pubkey_cose` never cross HTTP — `WebAuthnKeyOut` is a Tauri-command type only (web_dashboard.rs:1152-1175). Tests 1649, 2707.
- **Status payload:** same builder for webview and HTTP (contributor.rs:1951); phase/stats/slots/`client_id`/versions — nothing secret. `community_stats` is cached with a TTL and a single-flight guard (2617-2645), so 2 s polling never amplifies to the coordinator.
- **Run/pause:** the one write; the tray's own `web_run_pause` (web_dashboard.rs:571; contributor.rs:998-1028); phase-validated both directions, Start spawns the same `begin_run`, Pause only when Running, Stopping → 409 with a message. No state the tray cannot see — tray labels rebuild on every phase flip. Client double-click guarded by `runPending` + `disabled` (routes/+page.svelte:291-293, 619); server-side by the phase match (WD-F12 is the residual).
- **Frontend injection surface:** zero `{@html}`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function` in `gui/src` (grep clean) — every interpolation is Svelte-escaped. `app.html` has no inline script; CSP `script-src 'self'` is therefore live. `tauri.conf.json`'s webview CSP unchanged by the wd chain.
- **Token handling (frontend):** `?t=` lifted out of the address bar with `history.replaceState`, other params preserved (transport.js:67-81); tokens stored origin-scoped in `localStorage` and re-checked against `location.origin` on read (31-37); API calls use `Authorization: Bearer`, never the query string (117-128). Lock clears `status/view/community/leaseStarts/runResult` from the DOM before re-probing (routes/+page.svelte:323-331); a mid-poll 401 wipes the same state and re-classifies instead of flashing a banner (121-130).
- **Demo isolation:** `demo.js` contains no `fetch`/`invoke`/`XMLHttpRequest`/`WebSocket`/`sendBeacon` (grep clean). Web mode never degrades to demo on failure — it has an explicit `badtoken` state (170-203). The *entry* into demo from a token-less URL is WD-F1.
- **Read-only settings gate:** `SettingsDialog` renders `SettingsReadOnly` and nothing else for `mode='web'` (SettingsDialog.svelte:468-470); that view has no `<input>`/`<select>` of its own and no buttons; its only interactive child is `<RegisterKey />` (SettingsReadOnly.svelte:122), whose inputs are the registration token and key label (RegisterKey.svelte:123, 142) — the minimum the ceremony needs. `toggleDryRun` is a no-op in web mode (routes/+page.svelte:426); Quit and the dry-run checkbox are not rendered (622-624, 631-638).
- **Focus-gated polling (privacy):** `refresh()` returns before any `fetch` unless `webState === 'unlocked'` (94); the interval checks `pollAllowed()` at tick time (213-216); `visibilitychange`/`focus`/`blur` refresh immediately on regain (146-160). Hidden or unfocused → zero requests; the "paused (background)" pill is set from the same predicate (149). The only other `refresh()` callers are user-initiated (run/pause, lock, unlock, dialog `onChanged`).
- **Static serving:** `normalize_spa_path` refuses `..`, empty segments, backslashes, NUL (1033-1045; test 1753); assets come from Tauri's embedded resolver — the webview's own bundle, no second copy to drift; unknown `/api/*` paths serve the public shell, never data.
- **Registration window:** 256-bit, 10-min single slot, never persisted (web_auth.rs:619, 732-740); `start_key_registration`/`list_webauthn_keys`/`remove_webauthn_key` are Tauri commands with no HTTP twin (web_dashboard.rs:1140-1189); token validated constant-time (743-760); raw-IP hosts refused at both registration steps (857-862, 933-937). Tests 2455-2610.
- **Error hygiene:** auth failures never echo the attempted value — bodies are static strings (598-600), logs carry class + source only (684, 793); parse errors return serde's message, which never contains input bytes for these shapes.
- **Tauri capabilities:** `core:default` + opener scoped to `huggingface.co`/`github.com` (capabilities/default.json) — the dashboard adds no IPC permission and the dashboard page never touches the IPC bridge (CSP has no `ipc:` directive, pinned by test 1824).

---

## Triage table

| ID | Severity | Verdict |
|----|----------|---------|
| WD-F1 remote path renders demo / URL has no token | HIGH (functional) | **Must fix before release** — one line in `dashboard_url` + harness phase |
| WD-F2 WebAuthn fields serialize to `{}` | HIGH (functional) | **Must fix before release** — `bytesToB64url` + wrap 5 fields + harness bite |
| WD-F3 no min password length / 30 s backoff cap | MED | **Must fix before release** — `PW_MIN_LEN = 8`, `PW_GATE_MAX_MS = 300_000`, trim the attempt |
| WD-F4 limiter keyed on proxy address | MED | **Must fix before release** (cheap) — `limiter_source` with `Tailscale-User-Login` when `via_serve` |
| WD-F5 no `frame-ancestors`/`nosniff`/`no-store`/`Referrer-Policy` | MED | **Must fix before release** (cheap) — `security_headers` middleware + CSP extension |
| WD-F6 registration one-shot race + `Box::leak` | LOW | Fix with WD-F2 (same file) — `take_registration` before store, static conflict message |
| WD-F7 challenge-table flood evicts live challenge | LOW | Defer — fail-closed at CAP once key unlock is exercisable |
| WD-F8 session tokens via `?t=` | LOW | Defer — Bearer-only sessions |
| WD-F9 host/port unvalidated | LOW | Defer — `validate()` branch |
| WD-F10 `http://{host}` origin admitted | LOW | Defer — drop the push |
| WD-F11 token via clipboard | LOW | Defer — opener-scoped direct open, or document "set a password" |
| WD-F12 `begin_run` TOCTOU (pre-existing) | LOW | Defer — `starting` swap guard at next contributor.rs touch |
| WD-F13 shell renders while connecting/badtoken | LOW | Defer — three-way `webState` branch |
| WD-F14 funnel exposure undetected | LOW | Defer — refuse `Tailscale-Funnel-Request` |
| WD-F15 no idle session timeout | INFO | Defer — sliding expiry |
| Verified-clean probes | — | No action |
