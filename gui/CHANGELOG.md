# Changelog

Keep-a-Changelog style entries, SemVer versions. **The single source of
truth for the version is `src-tauri/tauri.conf.json`** — `npm run
sync-version` stamps `package.json` + `src-tauri/Cargo.toml` (every
`tauri build` runs it automatically; see README ▸ Versioning).

## [Unreleased]

- **Rebrand to Civil Awareness Warrior** (repo already renamed on GitHub
  to `Societus/civil-awareness-warrior`). New laurel-ring "CAW" emblem
  icons everywhere — desktop set, Windows Square/Store logos, iOS and
  Android — regenerated from `gui/src-tauri/icons/source-emblem.png`
  (the canonical source for future regenerations; artwork untouched).
  The superseded `gui/app-icon.svg` (old-brand icon source) is removed —
  it had no remaining references.
  Display surfaces now carry the new name: window title, tray tooltip,
  dashboard headline, installer short/long description, GitHub Release
  name and README.
- Rebrand naming decisions: `productName` is the display name
  "Civil Awareness Warrior"; `mainBinaryName` is pinned to
  `civil-awareness-warrior` so the executable (and the Windows portable
  zip) stays space-free; release artifacts are renamed to the kebab name
  by the workflow, since Tauri 2 derives bundle file names from
  `productName` verbatim (upstream tauri#13999) and GitHub upload would
  otherwise mangle spaces to dots. The autostart plugin's `app_name` is
  pinned to `civil-awareness-warrior` for the same stability reason.
- Deliberately unchanged internal identifiers: Cargo/npm package names,
  the `lh-contributor-client` SDK crate and repo paths, the bundle
  identifier `app.landhunter.contributor-gui` — so every platform's
  app-data dir (credentials, settings, downloaded models) survives the
  rename untouched. The SDK's HTTP User-Agent (`lh-contributor-gui/0.1.0
  …`) is a protocol identifier, not branding, and stays.
- Release signing/notarization (NSIS `signCommand`, macOS
  `signingIdentity` + notarytool) — blocked on operator signing
  credentials, not on code.
- Known pre-existing gap (flagged in card t_10daf382, deliberately not
  inherited): the sidecar Unix lifecycle **test** helpers (`libc::kill`,
  `Permissions::from_mode`) don't compile under a Windows *test* profile;
  the main Windows build profile is clean.

## [0.1.0] — first tagged release (card t_f9279e25; tag ritual below)

The full contributor train, packaged for the first time:

### Added

- Contributed-work **dashboard** (headline tiles, per-lease rows with
  elapsed timers, community totals, cross-session runtime).
- **Settings**: capabilities / concurrency / run-window schedule /
  identity (register, unregister).
- **Local Model lane**: None / Auto (sha256-pinned resumable GGUF
  download + resource-capped llama-server sidecar, orphan-proof
  lifecycle) / Custom OpenAI-compatible endpoint; API key in its own
  0600 file; classify capability follows the mode.
- Bundled models: default 2B-class `qwen2.5-1.5b-instruct-q4_k_m`
  (1,117,320,736 B, Apache-2.0) + opt-in `ornith-1.5-9b-q4_k_m`
  (5,780,090,816 B, MIT), with per-model download state.
- **"Can I AI?" hardware advisor**: click-only read-only RAM/VRAM probe
  (DXGI / sysfs / nvidia-smi / sysctl) + suggestion matrix; inconclusive
  probes never guess.
- **Launch-at-login autostart** (Settings ▸ System): per-user OS entry —
  HKCU Run value / XDG autostart .desktop / LaunchAgent plist — applied
  on save before settings.json, re-pointed at the running binary every
  startup (README ▸ Autostart).
- **Packaging**: Windows NSIS installer (per-user, no admin) + CI-built
  portable zip; macOS **universal** dmg (arm64+x86_64, minimum macOS
  13); Linux `.deb` + `.AppImage`.
- **Version strategy**: `tauri.conf.json` single source of truth,
  propagated by `scripts/sync-version.mjs` via `beforeBuildCommand`.
- **Release CI** (`.github/workflows/release.yml`): on `v*` tag push, a
  3-OS build matrix plus a release job that publishes every artifact to
  one GitHub Release; `workflow_dispatch` as a prerelease pipeline
  dry-run.

## Release checklist (operator — run this per release)

1. **One-time before the first release** — README ▸ *Releasing
   (operator)*: create the GitHub repos (this one + same-org
   `lh-contributor-client`), add the `LH_CONTRIBUTOR_CLIENT_TOKEN` secret
   only if the SDK repo is private, push `main`.
2. **Pick the version** — edit `src-tauri/tauri.conf.json → version`
   ONLY (e.g. `0.1.0`).
3. `npm run sync-version && npm run verify-version` — all three manifests
   must agree. Commit the bump unsigned, locally:
   `chore(release): v0.1.0`.
4. **Trust pins name the CURRENT key and roster** —
   `src-tauri/src/update/mod.rs`: `PINNED_RELEASE_KEY_HEX`,
   `PINNED_ROSTER_DIGEST_HEX`, `PINNED_ROSTER_SEQ`. A build cut after a key
   rotation or a roster change re-pins the newest (key, roster core digest,
   seq) together: a fresh installer must never ship still trusting a
   rotated-away key or an old approver set (`tools/update-pack/MANIFEST.md`
   §8.2, §9). Either pin empty keeps the update channel `not_configured`
   on every install of that build — and the Release workflow's guard now
   refuses to build such a release: `tools/update-pack/check_release_pins.sh`
   (also run by hand) fails on an empty or malformed pin, a TEST fixture key,
   or the chunk-contract key reused as the release key.
5. **A rotation or a roster change is published as a step** —
   `update-pack steps-emit` (MANIFEST.md §8.1 step 7, §8.2) verifies the
   whole history as a chain, writes `steps/<n>/{manifest,roster}.json` +
   `steps/index.json`, and refuses to replace a published step whose bytes
   differ. Publish the whole `steps/` directory with the rotation: clients
   that missed earlier rotations walk it to the newest key on their own.
6. **Gates green before tagging** (repo convention):
   `cargo test` in `src-tauri/` (249/251 as of UPD-L; 2 ignored),
   `cargo build`, `cargo check --target x86_64-pc-windows-gnu`, and at
   the repo root `npm run build` + `npm run check`. Optional but
   recommended locally: `npx tauri build --bundles deb,appimage`.
7. **Tag and push** (this is the operator's push — workers never push):
   `git tag -a v0.1.0 -m "v0.1.0"` then `git push origin main v0.1.0`.
   The tag push IS the release trigger.
8. **Watch the Actions tab** → `Release` workflow: linux / windows /
   macos-universal build legs, then the release job (runs only after all
   three legs pass). On a leg failure, fix or re-run just that leg.
9. **Verify the Release page carries all five artifact kinds**:
   `.deb`, `.AppImage` (+ `.zsync`), NSIS `*_x64-setup.exe`,
   `lh-contributor-gui-portable.zip`, and the universal `.dmg`. A tag
   push publishes a full (non-prerelease) release; a
   `workflow_dispatch` dry-run publishes a prerelease — delete the
   throwaway afterward.
10. **Smoke-test the volunteer path** on at least one machine per
   platform: install → first run → tray present → Settings dialog opens
   → a dry run starts → launch-at-login (if ticked) survives a logout/
   login cycle.
11. When signing credentials exist, add the signing hooks (README ▸
   Releasing) and retire the Gatekeeper/SmartScreen paragraph from
   *Installing*.
