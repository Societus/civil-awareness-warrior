# Web dashboard

The desktop app's window is one way to watch a run. If you'd rather not keep it open, the same app can serve the same dashboard as a plain web page: it runs a small HTTP listener on `127.0.0.1` (default port `8420`) that your browser opens like any other page — native zoom, native scrolling, no second process and no second run loop. On this machine it's reachable at `http://localhost:8420`; over [Tailscale](https://tailscale.com/) it's reachable from any of your devices, encrypted end to end.

This guide covers the two ways to open it (Walkthrough A: same machine; Walkthrough B: over tailscale), the two unlock methods, and the **Operator** bridge button.

## The trust split

The browser dashboard and the desktop window are the same program, but they are not the same trust level:

- **The desktop app is the only writer.** Settings, your volunteer registration, and all dashboard auth configuration change only in the app. Registering or unregistering your volunteer identity never happens over HTTP.
- **The browser can read and nudge.** It sees the same status page (phase, leases, activity log, community stats), gets a read-only copy of your settings, and can do exactly one operational thing: **Start/Pause** the run.
- **The listener is loopback-only**, hard-bound to `127.0.0.1:<port>`. There is no setting, environment variable, or API that can expose it directly; remote access is *your* `tailscale serve` in front of it.
- **Every API route is token-gated**, and every browser POST must carry a same-origin `Origin` header and a JSON body — a web page from anywhere else can't drive it. The one public surface is the lock screen itself: the page shell and the unlock ceremony (checking which methods exist, password attempts, security-key assertions) work from the bare URL with no token, because once a method is registered that ceremony *is* the gate. The ceremony keeps its full armor either way — single-use challenges, generic failures, rate limiting, and security-key assertions that reveal nothing without the physical key.

## Unlocking the dashboard

Two unlock methods, both optional, both set up from the desktop app:

- **Password** — Settings ▸ Web dashboard ▸ *Dashboard password* (minimum 8 characters). Stored only as an Argon2id hash in a `0600` file; never displayed, never logged, never sent anywhere.
- **Security key** — a FIDO2 hardware key (YubiKey and friends), registered once through your real browser's WebAuthn ceremony. See [Walkthrough A](#walkthrough-a--the-dashboard-on-this-machine).

Until you configure at least one method, the dashboard has no lock screen: the URL from the tray is all that guards it (more below). Once a method exists, every visit lands on the lock screen first, and a successful unlock mints a **browser session** that lasts 8 hours by default (tunable with `LH_WEB_SESSION_TTL_SECS`, 1 min–24 h). A session dies with the app, and is revoked the moment you press **Lock** or change any auth setting — setting or removing the password, adding or removing a key signs every browser session out.

### The raw URL is the bookmark, the token is first-run only

Once a password or security key is registered, the tray's **Web dashboard — copy URL** hands you the **raw URL** — no `?t=` query at all (`http://localhost:8420/`, or your ts.net hostname). Bookmark it; it never changes. The page opens straight onto the lock screen, and your key or password unlocks the full menu. That works because the key *is* the gate: the token added friction, not security, once a method existed. A stale token from before an app restart is simply anonymous — it lands on the same lock screen, never a dead end.

The bootstrap token (`?t=…`) still exists for exactly one situation: **first-run setup**. Until you configure the first method there is nothing to unlock with, so the tray URL carries the token to associate that browser (and the token still works later — it just lands on the lock screen like the raw URL does). Two properties make the token safe to copy around:

1. **The token only opens the door.** While no unlock method is configured, it grants access (so a brand-new setup is usable at all); the moment a password or security key exists, the same URL reaches the lock screen and nothing else. Whoever gets the token still needs your password or your physical key.
2. **It can never change anything about auth.** Registering a security key needs a *separate* one-time token that only the desktop dialog mints, and auth configuration is desktop-only. The bootstrap token is freshly random each app session, lives in a `0600` file, and dies when the app exits.

## Walkthrough A — the dashboard on this machine

1. **Enable it.** Desktop app ▸ Settings ▸ Web dashboard: tick *Enable web dashboard*, leave the port at `8420` unless it collides with something. If you want a password, set it in the same dialog. **Save**, then quit from the tray and relaunch — the enable applies on next launch.
2. **Open it.** Tray menu ▸ **Web dashboard — copy URL**, paste into your browser. No unlock method yet? You're straight in — set a password or register a key now (the dialog shows *unlock methods: none — the bootstrap token alone reaches the lock screen* until you do). With a password set, you'll land on the lock screen: unlock and continue.
3. **Register a security key (recommended).** In the desktop dialog, press **Register security key** — it shows a one-time token, valid for 10 minutes, that lives only in that dialog. In the *browser* dashboard, open Settings ▸ Register a security key, paste the token, and continue. Your browser prompts you to tap the key (plus its PIN, if it has one); the site identity shown in the prompt is `localhost`.
4. **Confirm the lock.** Press the 🔒 **Lock** button in the dashboard header, then unlock with the key (tap) or the password. From now on the tray copies the **raw URL** — bookmark it; it opens the lock screen on any start, survives app restarts, and your key or password does the rest.

One host detail: use the `http://localhost:8420` form for registration. The tray copies the `127.0.0.1` form (equally fine for *viewing*), but WebAuthn refuses an IP address as a site identity, so registration over `127.0.0.1` is rejected with a pointer to the localhost form.

## Walkthrough B — the dashboard from another device over tailscale

Doctrine first: **each host is its own site.** `tailscale serve` fronts the loopback listener with your machine's ts.net hostname and a real certificate, and the dashboard treats that hostname as a distinct site from `localhost` — on purpose. Security-key credentials are minted *per host* (the hostname becomes the WebAuthn rpId), so a key registered for `machine-your.tailnet.ts.net` works there and nowhere else. Register a key on each host you actually use.

1. **Set the Host field before registering anything.** Desktop ▸ Settings ▸ Web dashboard ▸ *Host*: enter your ts.net hostname (e.g. `machine-your.tailnet.ts.net`). This ordering matters — the host you're browsing from at registration time becomes the rpId the key is bound to. Empty means localhost only.
2. **Save, then quit from the tray and relaunch** (applies on next launch).
3. **Serve it**, root-mounted:

   ```sh
   tailscale serve --bg --https=8443 http://127.0.0.1:8420
   ```

   Tailscale provisions the certificate automatically. HTTPS serve is allowed on ports 443, 8443, and 10000 — if 443 already belongs to another local service on that machine, use 8443 (as above) or 10000.

   **Subpath mount (optional):** the dashboard can also live under a path prefix on a shared 443 host (e.g. `https://machine-your.tailnet.ts.net/caw` next to other services). Set **Settings ▸ Web dashboard ▸ serve base path** to `/caw` (leading `/`, no trailing `/`, letters/digits/`-_.~/` only), relaunch, and serve it:

   ```sh
   tailscale serve --bg --https=443 /caw=http://127.0.0.1:8420
   ```

   With the setting on, the served page rewrites its asset URLs, bootstrap imports, and API call paths to carry the mount, routes answer at both `/caw/…` and the bare `/…` forms, and the tray's copy-URL includes the mount. Unset (the default), the dashboard serves at the root exactly as before — the two spellings of step 3 above both still work.
4. **Open it from any tailnet device.** Once a key or password exists on that host, the tray's copy-URL item hands you the raw `https://machine-your.tailnet.ts.net/` form (append `:8443` if you served on a non-default port) — open it, get the lock screen, unlock. Follow step 3 of Walkthrough A to register a key — the prompt's site identity will be your ts.net hostname. (First-run, before any method exists, the copied URL carries the one-time `?t=…` token instead.)

Rate limiting keys on your tailscale identity rather than peer IP, so one busy device can't lock you out of your own password prompt. Everything else (token gate, origin checks, lock screen) behaves identically over the tunnel.

## Security keys and your PIN

If your key enforces credential-protection level 2 or higher, it will insist on its PIN *during registration* — the app always requests user verification on purpose, because a registration without it would silently mint a credential the unlock flow can never find again.

Lost the key? Remove it in the desktop dialog (Settings ▸ Web dashboard ▸ Security keys). Removing a key without the key present is the deliberate escape hatch: the credential stops unlocking the dashboard even though the physical key still holds it, and every browser session is signed out.

## The Operator bridge

If the operator console app runs on the same machine and is fully configured (its credentials, account id, and database ids are set), the browser dashboard's header grows an **Operator** button. The button appears *only* under those conditions — and only in the browser, never in the desktop window. No ghost button: if the console isn't there, the button isn't either.

What it does: the dashboard mints a **single-use, 60-second handoff code**, deposits it with the console over loopback, opens the console in a new tab on its sign-in page, and shows you the code inline. Paste the code there (the paste is deliberate — the console refuses cross-origin sign-in requests, so the code travels through you, the person already authenticated). Your CAW unlock vouches for the console session: **no second password, no second key tap**. The console session lasts 4 hours or until you sign out.

The operator web surface (v1) is read-mostly: a settings summary, staged-manifest stats, the working target set, live corpus-index stats, and the issuance log. Its one action, **Issue chunks**, runs the same issuance pipeline as the desktop console and always honors the configured dry-run state — flipping dry-run to live is a desktop-only action, so the web surface can never arm itself.

## Quick reference

| Thing | Value |
| --- | --- |
| Default port | `8420` (Settings ▸ Web dashboard) |
| Tray item | *Web dashboard — copy URL* (raw URL once a method is registered; `?t=` token form for first-run setup) |
| The bookmark | the raw URL — `http://localhost:8420/` or your ts.net host; it never changes |
| Unlock sessions | 8 h default, `LH_WEB_SESSION_TTL_SECS` to tune |
| Key registration window | 10 min, single-use, minted in the desktop dialog |
| Handoff codes | single-use, 60 s, paste into the console sign-in page |
| Browser may | view status, Start/Pause, read-only settings, unlock |
| Browser may never | change settings, register/unregister identity, change auth config |
