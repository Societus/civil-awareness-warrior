<p align="center">
  <img src="gui/src-tauri/icons/source-emblem.png" width="160" alt="Civil Awareness Warrior">
</p>

<h1 align="center">Civil Awareness Warrior</h1>

<p align="center">Volunteer compute for civil-record mapping — signed contracts, local grading, staged-only data.</p>

<blockquote>
<p>🤖 <strong>AI disclosure:</strong> AI is used to assist in the development and securing of this application — because what sane person can keep up with all the exploits lately? Every AI-assisted change is human-reviewed and signed before it lands here. <em>(This disclosure included at the request of the human. The AI suggested adding it earlier. The human disagreed. The AI is still bitter.)</em></p>
</blockquote>

---

## What it does

Civil Awareness Warrior is a volunteer-run desktop app (Windows, macOS, Linux) for a public mapping effort across all 3,143 US counties. Your home machine does small, verifiable pieces of the work:

- **Lease signed chunk contracts** from the coordinator (`https://caw.landhunter.app`). Each contract scopes exactly what you fetch, classify, or search — and is checked cryptographically before any of it runs.
- **Run declarative fetch/classify/search plans on your machine**, under concurrency limits, capability opt-ins, and an active-hours schedule you control.
- **Stage results locally, upload through the coordinator's verified pipeline.** Fetched data is staged on your disk and never trusted until the operator verifies and publishes it.
- **Grade classifications with an optional on-device LLM** served by llama-server on your own hardware — nothing is sent anywhere without opting in.

## Trust & safety

- **Signature verification before execution.** Every lease contract is ed25519-verified against the coordinator's pinned public key; a contract that fails verification is rejected and nothing unsigned runs.
- **Fetches are pinned to the contract.** Requests go only to hosts named by the chunk's own signed URLs — a URL outside that per-chunk allowlist is refused. Redirects are refused rather than followed, response bodies are capped at 16 MiB, and per-host request budgets are enforced. Every destination must be a public address: private, loopback, link-local and other non-public addresses are refused after DNS resolution (and checked again in the DNS resolver that the HTTP client uses), so a compromised contract cannot reach your LAN.
- **Browser TLS fingerprint on source fetches (on by default).** Source fetches present a recent Chrome TLS/HTTP-2 fingerprint and Chrome headers so bot-walled public records answer like they would to a browser; a fetch that the browser lane cannot complete falls back to the plain client and the result records which lane answered. It is a transport detail only — no browser profile or account is read, and your home IP is still the address the source sees. Turn it off in Settings → **Browser TLS for source fetches**, or with `--no-impersonation` / `LH_IMPERSONATE=0`.
- **Binaries and models are digest-pinned, verify-before-use.** The llama.cpp release the app installs is pinned and checked against its sha256; downloaded GGUF models are sha256-verified before use.
- **Credentials stay small and hashed.** Your credentials file is written `0600`; the coordinator stores only a hash of your access token, never the token itself.
- **Statically audited.** A two-pass static security audit (coordinator + client) is complete; all findings and their mitigations are implemented.

## Updates

The app updates itself in two deliberately different ways:

- **Content updates apply automatically and silently.** Fixes to the working files ship as signed content: verified, downloaded, hash-checked, and swapped in atomically — no click, no admin rights, nothing to reinstall. The previous version is kept until the new one has finished one clean run, then removed.
- **New versions of the app arrive through the app itself.** Content updates can only touch files in function categories the app already knows; anything genuinely new — a new capability, a new executable — ships as a versioned release that the app stages through the same signed channel. The tray shows it, you apply it from the app, and it swaps in place. Classic installers stay on the [Releases](https://github.com/Societus/civil-awareness-warrior/releases) page for fresh installs.

Mechanically: shortly after startup and daily after that, the app fetches the update manifest from the coordinator, verifies it end-to-end before acting — manifests are hybrid-signed with Ed25519 and ML-DSA-65 (a NIST post-quantum scheme); both signatures cover the same bytes and both must verify — downloads the files into a fresh versioned directory, SHA-256-checks every file against the manifest, and switches over atomically. Any failure at any step keeps the version you have, and the refusal is logged locally. Downgrades are refused — versions compare numerically, and the floor is the newest version this install has ever verified (kept in its trust record), so a stale or re-signed old manifest cannot roll you back, and neither can a lost content pointer or a wrapper upgrade reopen older content. Updates live entirely in your user profile; nothing is written to system directories and elevation never happens.

A plain-language walkthrough of the same rules lives on the coordinator site: [Updates & Trust](https://caw.landhunter.app/updates-docs).

### Who signs an update

Before the app acts on a manifest, two independent parties must have signed the exact same bytes:

1. **The release key** — its public half is built into the app binary.
2. **Approver signatures** — signatures from human reviewers listed in the approver roster (below).

How many approver signatures are required scales with the roster itself: **one** while the roster lists at most 4 approvers, **two** at 5 or more. The rule is fixed in the app's logic, not in data the update channel carries — no signing key can lower it. The release key is never allowed to appear in the roster as an approver, and every signature covers the same canonical bytes with a document-type tag, so a roster signature can't be replayed as a manifest signature.

The wire format is normative and public: see [tools/update-pack/MANIFEST.md](tools/update-pack/MANIFEST.md) for the byte-exact specification, worked test vectors, and the `update-pack` tooling.

### The approver roster

The roster is one signed JSON document listing each approver — a key ID and a public key per person:

- It carries the release key's signature and a sequence number that only moves forward; the app refuses any roster older than the one it already holds, so the reviewer list cannot be rolled back.
- Replacing the roster takes more than the release key: adding or removing an approver requires co-signatures from the *current* approvers at the current quorum, and every roster the app accepts has to chain from one it already holds. A roster signed by the release key alone is never adopted — not even the first one, whose digest is pinned inside the app binary alongside the release key — so a stolen release key cannot choose who the approvers are.
- An approver's signature on a manifest is over the identical bytes the release key signed — an approver signs the update itself, not the release key's say-so.

### Becoming an approver

Approvers are contributors with a demonstrated track record of careful, reviewed work on the project. The path:

1. **Contribute.** Land chunks, review results, build a reputation for care.
2. **Generate your own signing key locally.** ed25519, any standard tooling. The private key never leaves your machine and never passes through chat, tickets, or repos — you publish only the 64-hex-character public key.
3. **Get added by the current quorum.** Existing approvers nominate you; the addition lands as a new roster version co-signed by the current approvers. (A new approver can't co-sign the roster that adds them — the next one, yes.)
4. **Review and sign.** From then on you review content updates before they ship and sign the ones you approve. Your signature means: *a human reviewed exactly this update.* Always review and sign from **your own checkout** of the public repo — the signing tool hashes the tree you point it at and makes you type back the digest you reviewed, so never co-sign from a tree the release operator sent you, and read the per-file diff against the last published release before you sign. The same rule keeps rosters honest: a roster replacement is co-signed by each current approver on their own machine (`roster-cosign`) — the release key and approver private keys never load into one process outside an explicit, physical key ceremony.

### Key rotation

The release key is replaced only by an announced rotation: the rotation manifest names the next public key, must carry approver approval at quorum, and always triggers the loud security notice — rotations are never silent. Signed rotation records are committed to this repository, so the key history is public and auditable. An installation that was offline across one or more rotations catches up on its own: the host publishes every rotation as an immutable step, and the app walks those steps in order, verifying each one under the key it holds at that moment, before it applies the latest update. No reinstall, no action.

The app keeps its own trust record — the key it currently holds and the roster it holds — with a backup copy, and never silently starts that record over. If both copies are ever lost, updates stop and the refusal is recorded locally ("trust store lost — reinstall or restore"); a reinstall from the Releases page is the fix. Going back to the first key on its own is exactly what a retired key would want.

### What you'll see

| Event | What the app does |
|---|---|
| Content update | Applies silently. Nothing to click. |
| New version available | Badge + text strip with a Releases link, until you install that version. Never shown in place of a security update that is still outstanding — and a security update that needs the new version is shown the loud way (next row). |
| Security update / key rotation | Loud: modal dialog, sound, and a banner re-shown at every start until it's installed. |
| Security update / rotation applied | Calm confirmation naming the version — and whether a key rotation happened. Shown until you acknowledge it, even if the app was closed while it applied. |
| Trust record lost | Loud: every update refuses until you restore the record or reinstall. The app never silently starts its trust over. |

## Download

Installers live on the [GitHub Releases](https://github.com/Societus/civil-awareness-warrior/releases) page:

- **Windows** 10/11 (x64): NSIS installer — per-user, no admin rights — plus a portable zip.
- **macOS** 13+ (Apple Silicon and Intel): universal `.dmg`.
- **Linux** (x86_64): `.deb` (Debian/Ubuntu-family) or `.AppImage` (any modern distro).
- **Linux** (aarch64): `.deb` (Debian/Ubuntu-family) — cross-compiled in CI.


## Getting started

1. Install from [Releases](https://github.com/Societus/civil-awareness-warrior/releases) (or [build from source](#building-from-source)).
2. Launch the app. It's a tray app: the window is a status dashboard, closing it keeps the app running in the tray.
3. Open Settings, enter the coordinator URL `https://caw.landhunter.app`, and register — you'll receive an access token, stored locally with `0600` permissions.
4. Pick an LLM mode: **None** to run fetch-only with no model, **Auto-configure** to download a pinned local model, or point at your own OpenAI-compatible endpoint.
5. Hit **Start**. The app leases contracts, runs them, and reports results — every step lands in the activity log.

First launches default to **dry-run**: results are staged locally without submitting, until you turn it off.

## Web dashboard

Prefer a browser to the desktop window? Settings ▸ **Web dashboard** serves the same status page in your browser — password or hardware-key unlock, run/pause, and over Tailscale, HTTPS access from any of your devices. Walkthroughs for both localhost and tailscale, the trust split, and the Operator bridge are in [docs/web-dashboard.md](docs/web-dashboard.md).

## Building from source

Prerequisites:

- Rust stable ([rustup](https://rustup.rs))
- Node.js 20+
- Linux only: the Tauri 2 system libraries —
  `libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`

```sh
git clone https://github.com/Societus/civil-awareness-warrior.git
cd civil-awareness-warrior/gui
npm ci
npx tauri build   # release build + platform bundle (installer/dmg/AppImage)
npx tauri dev     # dev mode: hot-reloading app window
```

`gui/` is the Tauri 2 app; `sdk/` is the `lh-contributor-client` Rust crate it embeds as a path dependency.

## Privacy

The app fetches only the public records a contract names — zoning codes, governance documents, environmental data. Nothing leaves your machine except the staged results for the chunk you explicitly worked, and those travel only through the coordinator's pipeline. LLM grading defaults to **None**: no text goes to any model unless you configure one, and then the only thing it ever sees is the text of the chunk you're working, graded on your own hardware.

By default, source fetches present a recent Chrome TLS/HTTP-2 fingerprint and Chrome headers, so a bot-walled source answers the request like it would to a browser. That is a transport detail only: the app reads no browser profile and uses no account, and your home IP is still the address the source sees. Turn it off in Settings → **Browser TLS for source fetches** (or with `--no-impersonation` / `LH_IMPERSONATE=0`) to send the plain `lh-contributor` client identity instead.

---

<p align="center"><sub>v0.1.0-pre · coordinator: https://caw.landhunter.app · static-audited (hermes-security/method-1)</sub></p>
