# CAW update manifest + approver roster — format specification (v1 · v2)

**Status:** normative. Produced by `tools/update-pack/update_pack.py` (UPD-B). Consumed by the
wrapper's updater (UPD-C). Design context: `~/.hermes/plans/2026-12-04-caw-update-system.md`
§3 (update procedure), §6 (trust — approver signatures, key rotation).

**Rule of this document:** anything the wrapper verifies is defined *here*, byte-exactly. If the
tool and this document disagree, this document wins and the tool has a bug. The test runner
(`tests/run_update_pack.py`) pins every rule below, including two known-answer vectors (§3, §5.4)
that any independent implementation must reproduce.

Two **signed** documents travel the update channel, plus one unsigned index that only points at them:

| Document      | Purpose                                                            | Signed by                                   |
|---------------|--------------------------------------------------------------------|---------------------------------------------|
| **manifest**  | one update: version, files + hashes, categories, security, rotation | release key **and** approver quorum (§7)    |
| **roster**    | who the approvers are: key IDs + public keys, monotonic `seq`       | release key (optional approver co-signatures) |
| **steps index** | where each rotation / roster replacement sits on the chain (§8.2) | nobody — navigation data; every hop it names is verified under the client's own key |

Both are JSON objects made of a **core** plus a `signatures` envelope. The core is what gets
signed; the envelope carries the signatures over it.

**v2** (the `*/v2` schemas) adds a mandatory ML-DSA-65 (FIPS 204) signature beside the Ed25519 one, over the *same* signed string; see §12. v1 is unchanged and stays valid — a v1 document never gains a v2 member.

---

## 1. Terms and conventions

- **MUST / MUST NOT / SHOULD** carry their usual normative weight. "Refuse" = treat the document
  as untrusted: do not act on it, log, keep the current version (plan §3.4).
- *Fail closed.* Every check below is a conjunction. One failure = the document is refused, even
  if every other check passed.
- **Fail closed on the unexpected.** Unknown keys, wrong types, non-integer numbers, duplicate
  keys: all refused. A verifier that silently ignores a key it does not recognise is reading a
  different document from the one that was approved.
- Identifiers, hex strings and paths are **case-sensitive ASCII** unless stated otherwise.

---

## 2. Signature scheme (byte-exact)

The scheme is the one already proven for chunk contracts (`caw-issue-chunks.py` ⇄ the tracker's
`auth.ts`). One scheme across chunk contracts, manifests and rosters.

### 2.1 Signed string

```
signed_string = DOMAIN ":" canonical_json(core)
```

| Document | `DOMAIN`                      |
|----------|-------------------------------|
| manifest | `caw-update-manifest/v1`      |
| roster   | `caw-approver-roster/v1`      |
| manifest (v2) | `caw-update-manifest/v2` |
| roster (v2) | `caw-approver-roster/v2` |

- `core` = the document object with its `signatures` member removed. Nothing else is removed.
- The domain tag is a domain-separation prefix: a roster core can never be replayed as a manifest
  core (or as a chunk contract) because the signed bytes differ.
- The document's `schema` member MUST equal its `DOMAIN` (checked before anything else).

### 2.2 Canonical JSON

Applied recursively to `core`:

| Rule                    | Definition                                                                 |
|-------------------------|----------------------------------------------------------------------------|
| Whitespace              | None. Separators are `,` and `:` only.                                     |
| Object keys             | Sorted ascending by **UTF-16 code unit** (what JS `Object.keys().sort()` produces). Identical to byte order for the ASCII keys this format uses (§2.4). |
| Arrays                  | Order preserved; never sorted.                                             |
| Non-ASCII characters    | Emitted raw (UTF-8), never `\u`-escaped.                                    |
| `/`                     | Never escaped.                                                             |
| `"` `\`                 | Escaped as `\"` `\\`.                                                      |
| Control chars U+0000–001F | `\b \f \n \r \t` short forms; others `\u00xx` — **cannot occur** (forbidden, §2.4). |
| Numbers                 | JSON integers only (§2.4): decimal digits, no fraction, no exponent, no leading `-` (all values are ≥ 0). |
| Booleans                | `true` / `false`.                                                          |
| `null`                  | Never inside a core. Appears only in an unsigned envelope (`release: null`). |

Reference implementation (Python, `update_pack.py`): `canonical_json()`.

### 2.3 Payload, signature, keys

| Item          | Encoding                                                                                      |
|---------------|-----------------------------------------------------------------------------------------------|
| payload bytes | UTF-8 encoding of `signed_string`                                                             |
| signature     | ed25519 over the payload bytes (PureDSA, no hashing by the caller — `openssl pkeyutl -rawin`); **raw 64 bytes**, written as **128 lowercase hex** |
| public key    | ed25519 raw 32 bytes, written as **64 lowercase hex** — and it must *be* a key: not one of the eight small-order points, and canonically encoded (`y < p`). Under a small-order key a forged signature verifies for **any** message (`R = basepoint, S = 1` passes openssl's verifier under the identity point), so no signature check can catch it; both sides refuse the key itself wherever a document names one as a key — roster `approvers[].key`, `key_rotation.new_release_key`, `signatures.release.key` — and the wrapper verifies strictly (`verify_strict`: small-order `R`, non-canonical `S` refused). UPD-RT U5. |

Private keys are PEM files with mode `0600`. Only `openssl` ever reads them.

Every signature in a document — release key and approvers alike — is over the **identical**
`signed_string`. An approver's signature is a co-signature of the same core, not of the
release-key-signed envelope.

### 2.4 Cross-serializer constraints (why the rules exist)

The wrapper re-creates `signed_string` from the *parsed* document. Three stacks parse the same
file (Python at issue time, Rust in the wrapper, JS if a tool ever reads it), so the format
forbids every input on which their serializations would differ:

| Constraint                                    | Enforced by the format                      | Without it                                                                 |
|-----------------------------------------------|---------------------------------------------|---------------------------------------------------------------------------|
| Object keys are ASCII                         | fixed key set (§4.1, §5.1), all ASCII       | UTF-16 order ≠ byte order for keys mixing U+E000–FFFF with astral chars   |
| No `Cc` control characters in any string      | validator + path charset                    | hygiene: a control character in a signed path/identifier is a display-spoofing vector (reviewer sees one string, machine acts on another). Not a byte-agreement issue — all three stacks escape C0 identically and emit DEL/C1 raw |
| No lone surrogates                            | UTF-8 input                                 | not representable in UTF-8                                                |
| Numbers are integers in `[0, 2^53 − 1]`       | validator                                   | JS loses precision above 2^53; `5.0` renders as `5` in JS, `5.0` in Python |
| No duplicate keys                             | issuer refuses; verifiers SHOULD refuse     | parsers disagree on which value wins                                       |
| No unknown keys                               | validator                                   | a verifier that drops a key verifies a different document                  |

### 2.5 Canonical JSON in the wrapper (Rust)

**Reuse `sdk::crypto::canonical_json`** — the chunk-contract verifier's implementation. Do not
write a parallel one. For every document that satisfies §2.4 it produces exactly the bytes of
§2.2: `keys.sort()` on `String` is byte order (= UTF-16 order for ASCII keys); `write_json_string`
escapes `"`, `\`, `\b \f \n \r \t`, other C0 controls as lowercase `\u00xx`, and emits everything
else raw — identical to Python's `ensure_ascii=False`; integers print as decimal. *(Verified
Dec 4 2026 with a throwaway sdk integration test, bare-metal Linux x86_64: `canonical_json`
reproduces the §3 signed string byte-for-byte, `parse_public_key_hex` + ed25519-dalek verifies its
signature, and the float-folding case below behaves exactly as described.)*

**One divergence to design around.** `sdk::crypto::canonical_json` folds integer-valued floats
(`7.0`, `1e2` → `7`, `100`) to match `JSON.stringify`; the issuer's Python does not. Valid
documents never contain a float (§2.4), so issued documents are unaffected. But an attacker who
rewrites a signed `"size": 7` as `"size": 7.0` produces a document that canonicalises to the same
bytes in the wrapper and therefore **passes the signature check**. The wrapper's structural
validation MUST therefore require every number to be a JSON integer
(`serde_json::Number::is_u64()` and `≤ 2^53 − 1`) *before acting on the document* — type-check the
parsed document; do not rely on the signature to reject it. Add that exact case to the wrapper's
tests.

(`serde_json::to_string(&Value)` with the `preserve_order` feature off is byte-equivalent for
valid documents and does not fold floats — but a second implementation is worse than reuse.
`serde_json::Value` accepts duplicate keys, last wins; rejecting them is RECOMMENDED, not required
for safety, since the signature covers the parsed object.)

---

## 3. Worked vector (manifest)

Core:

```json
{"categories":["rules"],"files":[{"category":"rules","path":"rules/us-az/rules.json","sha256":"9d80fd5b8b1e66e0eb1a8f15644749bbdcb6304691b9d3de20aa4010cdac2bc1","size":7}],"issued_at":1764900000000,"schema":"caw-update-manifest/v1","security":false,"version":"0.1.10"}
```

Signed string (exactly these bytes, UTF-8; note key order `categories, files, issued_at, schema,
security, version` and, inside `files[0]`, `category, path, sha256, size`):

```
caw-update-manifest/v1:{"categories":["rules"],"files":[{"category":"rules","path":"rules/us-az/rules.json","sha256":"9d80fd5b8b1e66e0eb1a8f15644749bbdcb6304691b9d3de20aa4010cdac2bc1","size":7}],"issued_at":1764900000000,"schema":"caw-update-manifest/v1","security":false,"version":"0.1.10"}
```

| Item            | Value                                                                                                                           |
|-----------------|---------------------------------------------------------------------------------------------------------------------------------|
| public key      | `baf56e2890eaf440132e3e087cefdc71c89799ec1aae1608d920688a0a7f0418`                                                              |
| signature       | `4f79e41da19d1e84136a355bbd607eaf8b4941b9d2325ed8ce336844fac0ae6b0bf20bbf6e9b08a2ebe36cac1fa55425336261c8ecb0b8ba2aa5f7dc0ec69408` |
| sha256(payload) | `6131fac9e9ea25dcdeaaedac71732ebb1841b5aec9de35fc592458ac03a05db6` (the *core digest*, §10)                                      |

Produced with a throwaway TEST key (discarded). An implementation that reproduces the signed
string and accepts this signature has the scheme right.

---

## 4. Update manifest

### 4.1 Core members

| Member       | Type                | Required | Rules                                                                                                   |
|--------------|---------------------|----------|---------------------------------------------------------------------------------------------------------|
| `schema`     | string              | yes      | Exactly `caw-update-manifest/v1`.                                                                        |
| `version`    | string              | yes      | `MAJOR.MINOR.PATCH`: three decimal integers, no leading zeros (except `0`), nothing else. Compared as the integer triple (§10). |
| `issued_at`  | integer             | yes      | Unix **milliseconds**, `0..2^53−1`. Informational/audit only. There is deliberately **no expiry**: volunteers may be offline for weeks; ordering is by `version`, never by time. |
| `security`   | boolean             | yes      | `true` = security update → loud notice (plan §5). MUST be `true` when `key_rotation` is present.          |
| `categories` | array of identifiers| yes      | Sorted ascending, unique. MUST equal the sorted set of `files[].category`. MAY be empty only when `files` is empty (rotation-only or app-only manifest). MUST NOT contain `resolver` (plan §8). |
| `files`      | array of objects    | yes      | See 4.2. Sorted ascending by `path` (byte order). Paths unique and unique case-insensitively. MAY be empty only when `key_rotation` or `app` is present (§4.7). |
| `key_rotation` | object            | no       | See 4.3.                                                                                                |
| `app`        | object              | no       | See 4.7 — the signed app-release section (self-update): advertises a newer wrapper build and its per-platform artifacts. |

*Identifier* = `^[a-z0-9][a-z0-9_-]{0,31}$` (lowercase ASCII letter or digit, then lowercase letters,
digits, `_`, `-`; 1–32 chars). Used for category names and approver key IDs.

No other members are permitted.

### 4.2 `files[]` entry

Exactly four members:

| Member     | Type    | Rules                                                                                                   |
|------------|---------|---------------------------------------------------------------------------------------------------------|
| `path`     | string  | Relative, `/`-separated, **at least two segments**. See path rules below.                               |
| `category` | string  | An identifier. MUST equal the first path segment. MUST be in `categories`.                               |
| `sha256`   | string  | 64 lowercase hex — SHA-256 of the file's bytes.                                                         |
| `size`     | integer | File length in bytes, `0..2^53−1`.                                                                       |

**Path rules** (each violation = refuse the manifest):

- At least `<category>/<file>`; no leading `/`, no trailing `/`, no empty segment, no `\`.
- Total length ≤ 512; each segment matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` — so: no
  dotfiles, no `.` or `..`, no spaces, no non-ASCII (NFC/NFD drift between macOS and Linux),
  no control characters.
- No segment ends with `.` (Windows silently strips it).
- No segment whose stem (before the first `.`) is a Windows device name, case-insensitively:
  `con prn aux nul com1..com9 lpt1..lpt9`.
- Paths MUST be unique **case-insensitively** across the list (Windows/macOS filesystems).

Content layout on the build side mirrors this: `<content-dir>/<category>/<relative path>`. The
packer refuses symlinks (files and directories), special files, hidden files, and any file whose
category is outside the operator's allowlist.

### 4.3 `key_rotation` (optional)

Exactly one member:

| Member             | Type   | Rules                                                   |
|--------------------|--------|---------------------------------------------------------|
| `new_release_key`  | string | 64 lowercase hex — the NEXT release public key, a usable key (§2.3: never small-order, canonical). MUST differ from the key that signed this manifest. |

Presence forces `security: true` (rotation shows the loud notice, plan §6). Procedure and chain
semantics: §8.

### 4.4 `signatures` envelope

```json
"signatures": {
  "release":   null | { "key": "<64 hex>", "signature": "<128 hex>" },
  "approvers": [ { "key_id": "<identifier>", "key": "<64 hex>", "signature": "<128 hex>" }, ... ]
}
```

| Member              | Rules                                                                                                         |
|---------------------|---------------------------------------------------------------------------------------------------------------|
| `release`           | `null` in an unsigned manifest. Otherwise `key` = the raw public key that made `signature`. The verifier MUST check `key` equals the currently-held release key **and** that the signature verifies. |
| `approvers`         | Sorted ascending by `key_id`, unique `key_id`. Each entry: `key` = the raw public key that made `signature`; MUST equal the roster's key for `key_id`. May be empty (then quorum fails unless the roster is empty — which is itself invalid). |

Exactly these two members; no others.

### 4.5 File form

The tool writes the document pretty-printed (`indent=2`, keys sorted, trailing `\n`). **File
formatting is not significant and MUST NOT be relied upon**: a verifier canonicalises the parsed
core (§2.2). Re-serialising a manifest with any whitespace or key order leaves it valid.

### 4.6 Example (signed, one approver)

```json
{
  "categories": ["rules"],
  "files": [
    {
      "category": "rules",
      "path": "rules/us-az/rules.json",
      "sha256": "9d80fd5b8b1e66e0eb1a8f15644749bbdcb6304691b9d3de20aa4010cdac2bc1",
      "size": 7
    }
  ],
  "issued_at": 1764900000000,
  "key_rotation": { "new_release_key": "97364cbc50f2ee0eda63a6e8d0a1b04a3c42ba53ebd6e3960558dc5bb07ec01a" },
  "schema": "caw-update-manifest/v1",
  "security": true,
  "signatures": {
    "approvers": [
      {
        "key": "98fe8bd180e6cb61d855d48665e32b46deecd4869d0e0390efc596518a9fb932",
        "key_id": "alice",
        "signature": "<128 hex: alice's signature over the SAME signed string>"
      }
    ],
    "release": {
      "key": "baf56e2890eaf440132e3e087cefdc71c89799ec1aae1608d920688a0a7f0418",
      "signature": "<128 hex: release signature over the signed string>"
    }
  },
  "version": "0.1.10"
}
```

(Shows every member including an optional `key_rotation`; the signatures are elided here — the
verifiable vector is §3.)

---

### 4.7 `app` — the app-release section (optional, self-update)

The wrapper's own binary updates through this channel. The optional `app` member advertises a
newer wrapper build and its per-platform artifacts. Because it lives inside the signed canonical
core (§2.1), the release signature and approver quorum cover it exactly like content files — a
tampered artifact list fails verification like any other core edit.

Exactly two members, both required:

| Member      | Type             | Required | Rules                                                                                                   |
|-------------|------------------|----------|---------------------------------------------------------------------------------------------------------|
| `version`   | string           | yes      | `MAJOR.MINOR.PATCH`: three decimal integers, no leading zeros (except `0`), nothing else (§4.1). The advertised wrapper build, independent of the manifest's content `version`. |
| `artifacts` | array of objects | yes      | Non-empty. Sorted ascending by `target`, unique `target`. See below.                                     |

Each `artifacts[]` entry has exactly four members:

| Member   | Type    | Rules                                                                                                    |
|----------|---------|----------------------------------------------------------------------------------------------------------|
| `target` | string  | One of `windows-x86_64`, `linux-x86_64`, `linux-aarch64`, `macos-universal`. macOS is one universal bundle for both architectures; Windows ships x86_64 only. |
| `path`   | string  | The artifact's path under the host's app route `{base}/app/<version>/<path>`. The same portable, traversal-free path rules as §4.2, but a **single segment** is allowed — an artifact is one file. |
| `sha256` | string  | 64 lowercase hex — SHA-256 of the artifact's bytes.                                                       |
| `size`   | integer | Length in bytes, `1..=536870912` (512 MiB): an AppImage or `.dmg` can exceed the 64 MiB content-file cap. |

No other members are permitted in `app` or in an artifact entry.

**Wrapper behaviour** (the client side):

- A manifest whose `app.version` is newer than the running wrapper build **for this platform**: the
  artifact is downloaded from `{base}/app/<version>/<path>`, gated on `size` + `sha256` with the
  same rigor as content files, then staged as a **pending app update** (`update/app-update.json` +
  `update/app-update.bin` under the user data dir). It is **not** installed during the check.
- At the next start the pending build is applied where possible **without privileges or
  interaction**. Windows runs the NSIS installer silently (`/S`, current-user install, no
  elevation) and exits. A Linux AppImage install atomically replaces its own file — the old one
  kept beside it as `<name>.old` for rollback — launches the new file, and exits. A Linux `.deb`
  or a macOS `.dmg` cannot be applied silently, so the client falls back to the notice path: tell
  the user, keep the pending marker (a quiet notice stops after three starts; a `security` one
  stays loud until the build installs — plan §5).
- Any apply failure keeps the running build, logs, and retries at the next start, bounded by the
  attempt cap. The artifact's `sha256` is re-verified before the next start executes it.
- Notice semantics are the existing ones: `new_version` (badge) for a quiet build,
  `security_required` (loud, pending) when the staging manifest carries `security: true`.

**Issuance.** The `app` section is emitted on **v2** manifests only: `update_pack.py manifest-build
--v2 --app-version … --app-artifact TARGET=LOCAL_PATH` hashes the real artifact file on disk. The
verifier accepts the section in either schema generation — the signatures decide — but a v1
document carrying it would be refused by wrappers predating the section, so tooling never emits
one there. A manifest with an empty `files` list is legitimate when `app` (or `key_rotation`) is
present (§4.1): a wrapper-only release carries no content change.

---

## 5. Approver roster

### 5.1 Core members

| Member       | Type                | Required | Rules                                                                                                         |
|--------------|---------------------|----------|---------------------------------------------------------------------------------------------------------------|
| `schema`     | string              | yes      | Exactly `caw-approver-roster/v1`.                                                                               |
| `seq`        | integer             | yes      | `≥ 1`. Monotonic: the wrapper MUST refuse a roster whose `seq` is lower than the one it already holds (§8.2). |
| `issued_at`  | integer             | yes      | Unix milliseconds, `0..2^53−1`. Informational.                                                                 |
| `approvers`  | array of objects    | yes      | Non-empty. Sorted ascending by `key_id`. `key_id` unique; **`key` unique** (one key listed twice would inflate the quorum count). Each entry has exactly `key_id` (identifier) and `key` (64 lowercase hex, a usable key — §2.3). |

No other members are permitted.

### 5.2 `signatures` envelope

Same shape as §4.4: `release` (never `null` in a roster the wrapper accepts) and `approvers`
(optional approver **co-signatures** over the identical roster signed string — §8.3).

### 5.3 Structural rules (refuse the roster on any violation)

- All of §5.1; all of §2.4; no duplicate keys; no unknown keys.
- Every key named as a key — `approvers[].key`, `signatures.release.key` — MUST be a usable
  ed25519 key (§2.3): a small-order point or a non-canonical encoding refuses the roster
  structurally, before any signature is looked at (UPD-RT U5).
- `signatures.release.key` MUST equal the currently-held release key and the signature MUST verify.
  *A rotation therefore requires re-signing the roster under the new key (§8.1 step 4).*
- The currently-held release key MUST NOT appear among `approvers[].key`. One key must never be
  able to satisfy both signatures.
- If co-signatures are present (§8.3), each `key_id` MUST be a member of the roster that
  *governs the replacement* (the current one), its `key` MUST equal that roster's key, and its
  signature MUST verify — otherwise refuse.

### 5.4 Worked vector (roster)

Core:

```json
{"approvers":[{"key":"98fe8bd180e6cb61d855d48665e32b46deecd4869d0e0390efc596518a9fb932","key_id":"alice"},{"key":"6dac4730e9a73bdf1dcba97ac8d604e2889fd45ee434f40a15f49b0db7085d24","key_id":"bob"}],"issued_at":1764900000000,"schema":"caw-approver-roster/v1","seq":1}
```

Signed string (note: inside each approver object `key` sorts before `key_id`):

```
caw-approver-roster/v1:{"approvers":[{"key":"98fe8bd180e6cb61d855d48665e32b46deecd4869d0e0390efc596518a9fb932","key_id":"alice"},{"key":"6dac4730e9a73bdf1dcba97ac8d604e2889fd45ee434f40a15f49b0db7085d24","key_id":"bob"}],"issued_at":1764900000000,"schema":"caw-approver-roster/v1","seq":1}
```

| Item            | Value                                                                                                                           |
|-----------------|---------------------------------------------------------------------------------------------------------------------------------|
| public key      | `97364cbc50f2ee0eda63a6e8d0a1b04a3c42ba53ebd6e3960558dc5bb07ec01a`                                                              |
| signature       | `1643cbcdd36511662e01815e162a986bc57d2b90b6f8fdfbfe469137d93ee59330477ea73cb4b693933d1706791f79a6a51971eca84757f098887c1d78999b00` |
| sha256(payload) | `6108dbfbffa0d3e89a7005ce8f69cc8908dd3abb9d5ab0f87e154400ef19b4c3`                                                                |

---

## 6. Verification algorithm — manifest (normative)

Inputs: manifest document, roster document, `current_release_key` (the key the wrapper holds
now), optional `known_categories` (the wrapper's built-in set).

1. **Parse** strictly: UTF-8 JSON object; refuse duplicate keys (RECOMMENDED) and non-finite
   numbers (MUST).
2. **Structure** (§4.1–4.4, §4.7, §2.4). Any problem → refuse.
3. **Signed string** `S = "caw-update-manifest/v1:" + canonical_json(core)`.
4. **Rotation sanity.** If `key_rotation` is present and `new_release_key == current_release_key`
   → refuse (no-op rotation is never legitimate).
5. **Release signature.** `signatures.release` MUST be present, its `key` MUST equal
   `current_release_key` (and be a usable key, §2.3), and ed25519(`key`, UTF-8(`S`), `signature`)
   MUST verify — strictly in the wrapper (`verify_strict`). Else refuse.
6. **Roster.** Verify the roster (§5.3) under the same `current_release_key`: structure,
   release signature. Apply the wrapper's `seq` monotonicity rule (§8.2). Else refuse.
7. **Approver signatures.** For each `signatures.approvers[i]`: `key_id` MUST be in the roster,
   `key` MUST equal the roster's key for that `key_id`, and the signature MUST verify over
   UTF-8(`S`). Count **distinct** valid `key_id`s. Any entry that fails is a refusal, not a
   skip (the document contains an invalid signature record).
8. **Quorum** (§7): `valid_count ≥ required(len(roster.approvers))`. Else refuse.
9. **Categories.** Every `categories[i]` MUST be in `known_categories`; MUST NOT be `resolver` or any resolver-like name (`resolv*`), nor a private pipeline stem (`discovery`, `harvest`, `mint`, `roster`, `tier`) — plan §8: the manifest category list has no resolver category, ever.
   Unknown category = new function = new version: do not load, show notice (plan §3.5).
   **Notice precedence (wrapper, UPD-RT U4):** a `security` manifest that lands here is shown
   as the LOUD notice and persisted until that version is installed — it is the one update the
   wrapper cannot apply, so it is exactly when plan §5 must fire; a `key_rotation` riding it is
   not adopted on this path (nothing is loaded) and the log says so — the published chain
   adopts it on the next check (§8.2). A pending loud notice is never replaced by a quiet badge:
   the host serves only the latest manifest, so the next one in the train must not silence a
   security update that is still outstanding.
10. **Result.** All passed → the core is trusted. The wrapper records the manifest's `version`
    as its **high-water mark** before anything else (UPD-RT U6: the no-downgrade floor is
    `max(installed, built-in version, high-water)`, persisted in `trust.json`, never lowered —
    a refused download cannot take it back). If `key_rotation` is present: persist
    `new_release_key` as the release key **now** (after step 5 verified under the old key) and
    show the security notice. Continue with the plan's download step (§3.6): fetch every
    `files[i].path` (never following a redirect — a 3xx is an error, UPD-RT U11), verify `sha256`
    (MUST; `size` SHOULD be checked first as a cheap reject), then the atomic pointer switch (§3.7).

Reference implementation: `verify_manifest()` in `update_pack.py`; its report lines map 1:1 to
these steps.

---

## 7. Quorum

Fixed wrapper logic (plan §6, resolved decision Dec 4 2026). **Not** manifest data. The release
key cannot lower it.

```
n         = number of approvers in the (verified) roster
required  = 1  if n ≤ 4
            2  if n ≥ 5
valid     = distinct roster members with a verifying signature over S
accept    = valid ≥ required
```

| Roster size | 1 | 2 | 3 | 4 | 5 | 6 | … |
|-------------|---|---|---|---|---|---|---|
| Required    | 1 | 1 | 1 | 1 | 2 | 2 | 2 |

- Extra valid approver signatures beyond `required` are fine.
- The same approver listed twice counts once (and is refused as a duplicate anyway).
- A roster with zero approvers is structurally invalid (refused); it could never satisfy quorum.
- The release key's own signature never counts toward `valid`.

---

## 8. Key rotation, roster replacement, and the trust note

### 8.1 Rotation procedure (issuer)

1. Generate the new release key by hand (§9). Never through chat or this tool.
2. Build the rotation manifest: `manifest-build --rotate-to-key <new pub> [--content-dir …]`.
   `security` is forced to `true`. A rotation can ride with a content update or stand alone
   (`files: []`).
3. `sign` with the **current** release key (`--expect-key <current pub>` guards against the wrong
   key). The signer refuses a rotation that names its own key.
4. `co-sign` to quorum (approvers confirm the *core digest* printed by the dry run matches what
   they reviewed).
5. **Re-sign the roster under the new key**: `roster-sign --key <new key>`. The wrapper verifies
   the roster under the key it holds *now* (§5.3), so the published roster must carry the new
   key's signature from the moment the rotation is adopted. `seq` need not change for this.
   Keep `issued_at` as well (`roster-build --issued-at <the current roster's>`) unless the roster
   itself changed: the core digest covers `issued_at`, and only an unchanged core is still the
   anchor (§8.2) for a client whose first contact is this rotation.
6. Commit the rotation record (manifest + roster) to the repo — history stays auditable (plan §6).
7. **Publish the step bundle** (§8.2): `steps-emit --anchor-key <K1 pub> --anchor-roster <the
   roster the first build pins> --step <rotation manifest> <roster signed by the new key> [--step
   … for every later transition, oldest first] --out-dir <the host's steps/ directory>`. It
   verifies the whole history as a chain — each step under the key and roster the previous one
   established — before writing anything, copies the signed documents byte-exact, and refuses to
   replace a published step whose bytes differ. Publish the whole `steps/` directory together with
   the rotation manifest (as `manifest.json`) and the re-signed roster (as `roster.json`); then
   subsequent manifests signed with the new key. A client that missed earlier rotations walks
   `steps/` to the newest key on its own.

### 8.2 Chain semantics (wrapper) — step bundles

A client's **state** is the pair (release key, roster core digest) it holds. **Step 0 is the
anchor**: the pinned key with no roster adopted yet. Every trust transition after that — a key
rotation, or a roster replacement (§8.3) — is a **step**, published once as an immutable *step
bundle* and never changed.

- A client at K1 verifies rotation R1 (K1→K2) with K1, adopts K2, and from then on verifies the
  manifest **and** the roster with K2. R2 (K2→K3) verifies only under K2. A client that missed R1
  therefore cannot accept a K3-signed manifest directly — and does not need to: it **walks the
  chain**. When the latest `manifest.json` is signed by a key the client does not hold, the wrapper
  fetches `steps/index.json`, finds its own state in it, and takes the remaining steps in order
  (UPD-RT U3). Each hop is verified exactly as §6 says — under the key and roster the client holds
  *at that step*, with the step's manifest as the document and the step's roster as its roster —
  and what the hop establishes is adopted before the next is fetched. A hop is never content: only
  the latest manifest is applied.
- **Each hop is persisted as it verifies.** A walk that stops — network, crash, a refused step —
  leaves the client on a fully verified state further along the chain, and the next check resumes
  from there without re-fetching the steps behind it.
- **The index is navigation data, unsigned.** It can route a walk, never verify one: every hop it
  names is verified under the client's own key and roster, so a lying index costs a client a
  refusal, never a false acceptance. An index that violates its own shape (below) is refused like
  any other malformed document. A manifest signed by a key the client does not hold is refused
  in the signature's own words whether or not the chain could be walked.
- **Step rules**, on top of §6 — each a refusal: a hop must change the release key or the roster's
  core digest; no hop may be older than the one before it (the floor is the client's
  no-downgrade floor — installed version or high-water mark, whichever is newer — raised to
  each hop's); a rotation hop's roster MUST be signed by the **new** key (§8.1 step 5) —
  the client leaves the hop holding that roster *and* that key; and a client holding nothing can
  take a first step only if its roster is the anchor (the anchor rule below).
- Rotation manifests carry a `version` and are subject to the same **no-downgrade** rule as any
  manifest (plan §3.5). Serving an old rotation to a client that has already moved past its
  version is refused as a downgrade.
- When the newest publication is the last step's own manifest — the rotation itself, before any
  content follows under the new key — the walk ends on it and it is acted on like any trusted
  manifest. Otherwise the latest `manifest.json` is verified under the key now held, as usual.
- **Every roster change is a step.** A client's position is its (key, roster digest). A roster
  published only as `roster.json` puts every client that adopts it beside the chain, where no later
  rotation can reach it: the wrapper refuses ("the published chain does not pass through this
  client's state") and the client keeps what it holds. `steps-emit` refuses a history that would
  publish a replacement off-chain; publish replacements as their own step (§8.3).
- The binary pins the first key **and** the first roster — its `seq` and core digest, the
  *anchor*: `PINNED_RELEASE_KEY_HEX`, `PINNED_ROSTER_DIGEST_HEX`, `PINNED_ROSTER_SEQ` in
  `gui/src-tauri/src/update/mod.rs`. Storage holds the adopted key and the held roster (plan §6).
- **Anchor rule (UPD-RT U1).** A client that holds no roster accepts ONLY the anchor roster:
  `seq` and core digest must equal the pin, else refuse — the release signature alone establishes
  nothing, so a stolen release key cannot choose the approvers on a fresh install (and could
  before this rule). A replacement roster (`seq > 1`) therefore chains from a roster the client
  *holds*, never from nothing: the host must serve the anchor roster, with a manifest verified
  under it, to fresh installs. Step bundles (U3) are how one host does that once the live roster
  has moved on.
- **A lost store is not a fresh start (UPD-RT U1).** Adopting a roster writes a `baselined.json`
  marker beside `trust.json`. If that marker exists and neither `trust.json` nor
  `trust.json.bak` holds a roster, every check refuses ("trust store lost — reinstall or
  restore"); the binary pin is never a fallback for a client that may have rotated past it.
  Before the first baseline a corrupt store simply starts over — from the anchor. The backup
  is the store that was good immediately before the last save; it is restored automatically.
  Every state write is fsync-then-rename (file, then directory).
- **Re-pin per build.** A build cut after a rotation or a roster change re-pins the newest
  (key, roster digest, seq) and must never ship still naming a rotated-away key — release
  checklist (`gui/CHANGELOG.md`), §9 for where the digest comes from.
- A stolen release key alone cannot rotate: the rotation manifest still needs approver quorum.

**Step-bundle layout (host).** Under the update base:

| URL                              | document                                           |
|----------------------------------|----------------------------------------------------|
| `{base}/steps/index.json`        | the chain index (format below)                      |
| `{base}/steps/<n>/manifest.json` | step `n`'s manifest, byte-exact as signed            |
| `{base}/steps/<n>/roster.json`   | the roster step `n` establishes, byte-exact as signed |

- Step `n` (`n ≥ 1`, decimal, no padding) is the `n`-th trust transition after the anchor; its
  directory holds exactly those two files. A step bundle is **immutable**: once published its bytes
  never change. Only the index is rewritten, as steps are appended.
- A step's `manifest.json` is the manifest that carried the transition: the rotation
  (`key_rotation` present), or — for a roster replacement — a manifest with no rotation whose
  approver signatures are counted against the roster the step establishes. Its `roster.json` is the
  roster the step leaves the client holding: after a rotation, the current roster re-signed under
  the new key (§8.1 step 5); after a replacement, the new roster.
- A hop's manifest may carry files (a rotation can ride with a content update); the walk never
  fetches them. Only the latest manifest's files are downloaded, from `{base}/content/<version>/…`
  as for any update.
- `{base}/manifest.json` and `{base}/roster.json` keep their meaning: the latest publication, and
  the roster signed by the newest key. A client that already holds the newest key never consults
  `steps/`.

**`steps/index.json`** — a JSON object of exactly two members, written like every other tool output
(`indent=2`, keys sorted, trailing newline; formatting is not significant):

| member   | type             | rules                                                      |
|----------|------------------|------------------------------------------------------------|
| `schema` | string           | Exactly `caw-update-steps/v1`.                              |
| `steps`  | array of objects | The chain, oldest first. May be empty (nothing published yet). |

Each entry has exactly five members:

| member               | type    | rules                                                                                                                                          |
|----------------------|---------|------------------------------------------------------------------------------------------------------------------------------------------------|
| `n`                  | integer | The step number: `i + 1` for `steps[i]` — contiguous from 1 (step 0 is the anchor and is never listed).                                        |
| `from_release_key`   | string  | 64 lowercase hex — the release key a client must hold to verify step `n`. Equals step `n−1`'s `to_release_key` (the anchor key for `n = 1`).   |
| `from_roster_digest` | string  | 64 lowercase hex — core digest of the roster a client must hold to verify step `n`. Equals step `n−1`'s `to_roster_digest` (the anchor's for `n = 1`). |
| `to_release_key`     | string  | 64 lowercase hex — the key step `n` establishes: the rotation's `new_release_key`, else the key it was verified under.                         |
| `to_roster_digest`   | string  | 64 lowercase hex — core digest of the roster step `n` establishes.                                                                              |

Structural rules — the wrapper refuses the index on any violation, and `validate_steps_index` is
the same rule on the issuing side: all of §2.4 (JSON integers, no control characters, ASCII keys);
exact key sets everywhere; `from_*` / `to_*` lowercase hex; every entry a real transition (key and
roster digest are not both unchanged); the chain unbroken (`steps[i].from_* == steps[i−1].to_*`);
and **no state left twice** — no two entries share a `from_*` pair, so a client's position names
exactly one next step and a chain can never lead a client that has already been round a loop back
along it.

The `to_*` values are what the issuer's chain verifier saw in the *signed documents* —
`steps-emit` builds the index from what verified, never from what the history claims. At each hop
the wrapper checks that the verified documents lead exactly to the entry's `to_*` state, so an
index that disagrees with its own bundles is refused before anything is adopted.

Example (the wrapper's fixture `steps_index_two_rotations.json`: TEST keys, two rotations, roster
v1 re-signed at each — its core digest is the same before and after both):

```json
{
  "schema": "caw-update-steps/v1",
  "steps": [
    {
      "from_release_key": "bcdfdb7a3a54fa4374b2b5ee78395ce0236e88fb4f9fe7eda35c394763673d2e",
      "from_roster_digest": "2e2f72a953191833e52d9609d570b978e9b82361f479049422264d472c34356e",
      "n": 1,
      "to_release_key": "279775e85421c28c01e61513612a21b45fbc4d87a09f2c34faffef223aa1c8f7",
      "to_roster_digest": "2e2f72a953191833e52d9609d570b978e9b82361f479049422264d472c34356e"
    },
    {
      "from_release_key": "279775e85421c28c01e61513612a21b45fbc4d87a09f2c34faffef223aa1c8f7",
      "from_roster_digest": "2e2f72a953191833e52d9609d570b978e9b82361f479049422264d472c34356e",
      "n": 2,
      "to_release_key": "feb242b9f9d1659830be21da847a381bcf6a955f97986c38c408e6a1f0605578",
      "to_roster_digest": "2e2f72a953191833e52d9609d570b978e9b82361f479049422264d472c34356e"
    }
  ]
}
```

Step 1 is `steps/1/manifest.json` (R1, K1→K2) with `steps/1/roster.json` (roster v1 signed by K2);
step 2 is R2 (K2→K3) with roster v1 signed by K3. A client at the anchor takes both; a client
holding K2 takes only step 2; a client holding K3 stands at the final state and is never walked.

### 8.3 Roster replacement — trust note and the stronger policy

Plan §6 specifies that *the release key signs the roster*. Read literally, that means a stolen
release key alone can publish a new roster containing only an attacker-controlled approver key,
then satisfy both signatures by itself — defeating the two-key rule without a rotation. The
`seq` monotonicity rule (§5.1) stops *rollback* of the roster, not *replacement*.

This format therefore carries optional **approver co-signatures on the roster**
(`signatures.approvers`, §5.2), and the tool enforces the stronger policy when asked.
Co-signatures are attached **without key co-location** (UPD-RT U10): the release key
signs, then each current approver adds one co-signature on their own machine:

```
# operator (release key only — no approver key ever loads next to it):
roster-sign --roster v2.json --key <release> --current-roster v1.json

# each current approver, on their own machine (repeat per approver until
# the current roster's quorum is met; the last copy is the one to publish):
roster-cosign --roster v2.json --current-roster v1.json \
              --release-key <held release pub> --key <their private key> --yes
```

- `roster-cosign` verifies BOTH rosters under the release key the approver holds,
  refuses a `seq` that does not increase against the roster they hold, and refuses
  a co-signing key that is not a **current** approver (v1) — at v1's quorum.
  A new approver cannot co-sign the roster that adds them — they can co-sign the
  *next* one.
- `roster-sign --approver-key` (loading approver private keys into the same
  process as the release key) is refused unless `--keys-colocated` is passed
  explicitly — it exists only for a physical ceremony where every key is in the
  room; it is never a convenience.
- `verify-roster --current-roster v1.json` evaluates the result before publishing.
- **Publishing a replacement is a step** (§8.2). The new roster is emitted as a step bundle with a
  manifest signed to the NEW roster's quorum — the wrapper counts a step's approver signatures
  against the roster the step establishes — and the key does not change. Published only as
  `roster.json`, a replacement strands every client that adopts it off the chain (§8.2). A build
  re-pinned after the replacement pins the new roster's core digest and `seq` as its anchor.

**Decision for UPD-C (flagged by UPD-B):** the wrapper SHOULD require roster co-signatures at
the current roster's quorum for any roster with `seq > 1` (the first roster is established at
the key ceremony). This costs no format change; it is policy only. If the human prefers the
plan's literal rule, the wrapper ignores `signatures.approvers` on rosters — and the finding
above stands as an accepted risk. The red-team card (UPD-RT) should confirm either way.

**UPD-C took the stronger policy, and UPD-RT closed the gap it left (U1).** The first roster is
no longer "whatever the release key signed": the ceremony's roster is pinned in the wrapper
binary by `seq` and core digest (§8.2, §9), so the release key establishes *nothing* on a client
that holds no roster. Plan §6's "wrapper checks the roster signature, not a pinned hash — so
approvers can join without a wrapper change" still holds for every roster *after* the first;
only the anchor is pinned.

---

## 9. Key ceremony (manual — never through chat, never through `keygen`)

`keygen` makes **TEST keys only**: it refuses any output directory without a `test`/`tmp` path
component and writes a `.TEST-KEY` marker beside every key it creates. Real keys are generated
by hand, on the operator's machine, with `openssl` alone:

```sh
umask 077
openssl genpkey -algorithm ed25519 -out release.pem        # release key
openssl pkey -in release.pem -pubout -outform DER | tail -c 32 | xxd -p -c 32   # public key (64 hex)
```

- Keys live in `0600` PEM files; the tool refuses looser modes (`--allow-loose-key` exists for odd
  filesystems only).
- Public halves are public: the release public key is pinned in the wrapper binary; approver
  public keys go into the roster (`roster-build --approvers FILE`, `key_id <64-hex>` per line).
- Roster v1 is signed with `roster-sign --key release.pem --expect-key <release pub>`.
- **Approver co-sign is content-bound (UPD-RT U9).** `co-sign` refuses to sign unless the
  approver points it at `--content-dir` — their OWN checkout of the public repo, in which every
  manifest file must match its sha256 + size and no extra file may exist — and types back the
  core sha256 they reviewed as `--expect-digest`. `--previous-manifest` prints the per-file diff
  against the last published release. **Never co-sign from a tree the release operator sent
  you**: a digest handed over with a tree of their choosing is the exact attack the second key
  exists to catch. Check out the public repo yourself, review there, sign there.
- **Record roster v1's core digest** beside the key pin (UPD-RT U1). `roster-sign`'s dry run
  prints it (`core sha256 …`); it is `sha256("caw-approver-roster/v1:" + canonical core)`, the
  §5.4 recipe. In `gui/src-tauri/src/update/mod.rs`: `PINNED_ROSTER_DIGEST_HEX` = that digest,
  `PINNED_ROSTER_SEQ` = `1`. The wrapper accepts no first roster but this one (§8.2); a build
  with either pin empty keeps the channel disabled (`not_configured`). A later build that moves
  the anchor (after a rotation or roster change) re-pins all three together.
- Private keys never pass through chat, tools, logs or any repo (plan §10, human step).

---

## 10. Division of responsibility

| Concern                                                     | Owner        | Where it is defined            |
|-------------------------------------------------------------|--------------|--------------------------------|
| Canonical JSON, signed string, signature encoding           | this spec    | §2 — both sides implement; wrapper reuses `sdk::crypto::canonical_json` (§2.5) |
| Document structure + structural rules                       | this spec    | §4, §5 — both sides implement  |
| Release signature, roster check, approver signatures, quorum| this spec    | §6, §7 — both sides implement  |
| Core digest (`sha256(payload)`) for reviewer confirmation   | tool         | printed by build/sign dry runs |
| Category allowlist file, content hashing, path rules on disk| tool         | `manifest-build`               |
| Refusing `resolver`, unsafe paths, release key in roster, no-op rotation, rotation without `security` | tool | `update_pack.py` (and the spec rules, which the wrapper also enforces) |
| Small-order / non-canonical public keys refused as keys (§2.3, UPD-RT U5) | both | tool: `weak_key_problem` behind `normalize_hex64`, `validate_*`, `openssl_verify`; wrapper: `verify.rs::key_problem` + `verify_strict` |
| `version` ordering + no-downgrade — floor = max(installed, built-in, high-water mark) (UPD-RT U6) | **wrapper**  | plan §3.5; triple compare; `verify::Baseline`, `TrustStore::high_water`, `installed_version` never below the built-in |
| Roster `seq` monotonicity                                   | **wrapper**  | §5.1, §8.2                     |
| Roster anchor (first roster = pinned `seq` + core digest); lost-store refusal; `trust.json.bak` | **wrapper** | §8.2, §9 |
| Step bundles: index shape, one hop verified under the key + roster held at that step, resume from the last adopted hop | **wrapper** | §8.2 (`parse_steps_index`, `verify_chain_hop`, `walk_chain`) |
| Built-in known-category set; refusing unknown categories    | **wrapper**  | plan §3.5; §6 step 9           |
| Download + per-file `sha256`/`size` verification, atomic switch, delete-after-clean-run; redirects never followed (UPD-RT U11) | **wrapper** | plan §3.6–3.7 |
| App-release section (§4.7): artifact fetch + `size`/`sha256` gate, pending marker, apply-at-next-start (Windows NSIS silent / AppImage replace; `.deb`/`.dmg` fall back to the notice), attempt cap, re-verification before execution | **wrapper** | §4.7; `update/app_update.rs` |
| Serving app artifacts: `{base}/app/<version>/<path>` | host (UPD-F) | §4.7 |
| App-section issuance: hash the real artifact file, target/path/size rules, v2-only emission | tool | `build_app_section`, `manifest-build --app-version/--app-artifact` (§11) |
| Persisting the adopted release key, hop by hop        | **wrapper**  | §8.2                            |
| Publishing the chain: `steps/<n>/{manifest,roster}.json` + `steps/index.json`, immutable | host / `steps-emit` | §8.1 step 7, §8.2 |
| Notices (silent / badge / loud security modal); precedence — security + unknown category is loud, a pending loud notice is never downgraded (UPD-RT U4) | **wrapper**  | plan §5; `security` flag; §6 step 9 |
| Release gate: the pins are real (key non-empty, not a fixture/contract key; digest; seq ≥ 1) (UPD-RT U7) | `check_release_pins.sh` | run by `release.yml` version-guard; tested by the runner §9b |
| Where files are downloaded from (URL layout)                | host (UPD-F) | manifest is location-independent; files are identified by `path` |

---

## 11. Tool ↔ spec cross-reference

| Spec rule                                   | `update_pack.py`                                         | Test(s) in `tests/run_update_pack.py` |
|---------------------------------------------|---------------------------------------------------------|---------------------------------------|
| Canonical JSON, UTF-16 key order (§2.2)     | `canonical_json`, `_utf16_key`                          | §1 canonical vectors; cross-check vs `caw-issue-chunks.py` |
| Signed string, digest (§2.1)                | `signed_string`, `core_digest`                          | known-answer vectors (§2)             |
| ed25519 via openssl, hex encodings (§2.3)   | `openssl_sign`, `openssl_verify`, `derive_public_key_hex` | vectors; deterministic-equality cross-check |
| Key mode 0600 (§9)                          | `check_key_file`                                        | 0644 refused; `--allow-loose-key`     |
| Identifiers, versions, paths (§4.1–4.2)     | `IDENT_RE`, `parse_version`, `path_problems`             | manifest-build §4                     |
| Core/envelope structure (§4, §5)            | `validate_manifest_core/_document`, `validate_roster_core/_document` | tamper + structure checks |
| Content scan, allowlist, resolver guard     | `scan_content_dir`, `load_allowlist`                    | manifest-build §4                     |
| Quorum (§7)                                 | `required_approver_signatures`, `check_approver_signatures` | quorum vectors §7               |
| Verification algorithm (§6)                 | `verify_manifest`                                       | sign/verify §6, rotation chain §8     |
| Roster rules incl. release-key-not-approver (§5.3) | `verify_roster`, `_check_roster_release`         | roster §5                             |
| Rotation: no-op refused, security forced (§4.3, §8) | `add_release_signature`, `build_manifest_core` | rotation §8                     |
| Small-order / non-canonical keys refused — builders, validators, verify, CLI keys (§2.3) | `weak_key_problem`, `SMALL_ORDER_KEYS`, `normalize_hex64`, `openssl_verify` | weak keys §7b: the universal-signature vector, end to end |
| Release gate: real pins, fixture/contract key refused (UPD-RT U7) | `check_release_pins.sh` (run by `.github/workflows/release.yml`) | release gate §9b |
| Roster replacement policy (§8.3)            | `cmd_roster_sign --current-roster`, `verify_roster(current_roster=…)` | roster §5, CLI §9     |
| Roster co-signature without key co-location (UPD-RT U10): `roster-cosign` (one current approver, own machine, seq checked against `--current-roster`); `roster-sign --approver-key` refused without `--keys-colocated` | `cmd_roster_cosign`, `cmd_roster_sign` | hardening §9c |
| Approver co-sign bound to content (UPD-RT U9): `--content-dir` mandatory (hash + size of every file, no extra files), per-file diff vs `--previous-manifest`, typed `--expect-digest` | `cmd_cosign`, `content_mismatches`, `manifest_file_diff` | CLI §9, hardening §9c |
| Step-bundle index rules (§8.2)              | `validate_steps_index`                                  | step bundles §8b: index rules |
| Chain walk on the issuing side (§8.2)       | `verify_step_chain` (each step under the previous step's key + roster; step 1 = anchor roster) | step bundles §8b: chain |
| `steps-emit`: verify first, byte-exact copies, immutable steps (§8.1 step 7) | `cmd_steps_emit`, `atomic_write_bytes` | step bundles §8b: CLI |
| Dry-run default, `--yes`                    | `cmd_sign`, `cmd_cosign`, `cmd_roster_sign`, `cmd_keygen` | CLI §9                       |
| TEST keys only (§9)                         | `is_test_dir`, `cmd_keygen`                             | keygen §3, CLI §9                     |
| v2 hybrid signing (§12) | `sign_core_hybrid`, `openssl_sign_mldsa`, `openssl_verify_mldsa`, `add_release_signature(mldsa_key_path=…)` | v2 hybrid §12 |
| v2 member sets + PQC hex lengths (§12.3–12.4) | `validate_manifest_document`, `validate_roster_document`, `RELEASE_SIG_KEYS_V2`, `APPROVER_SIG_KEYS_V2`, `APPROVER_ENTRY_KEYS_V2`, `KEY_ROTATION_KEYS_V2` | v2 half-signed, generation mismatch |
| v2 rotation names both halves (§12.4) | `build_manifest_core`, `verify_manifest` | v2 rotation |
| App-release section (§4.7): structure, target/path/sha/size rules, v2-only emission | `validate_manifest_core` (`app` block), `app_artifact_path_problems`, `build_app_section`, `manifest-build --app-version/--app-artifact` | §9b: build/tamper/structure rules, CLI end-to-end |

Exit codes: `0` ok · `1` verification failure · `2` usage or safety abort.

---

## 12. v2 — hybrid post-quantum signatures (Ed25519 + ML-DSA-65)

**Status:** normative for `*/v2` documents. v1 (§2–§11) is unchanged and remains valid: every v1
rule below still governs v1 documents, and a v1 document never gains a v2 member. v2 is an
*addition* — a second, post-quantum signature beside the existing Ed25519 one — not a mutation of
v1 semantics. Chunk contracts stay Ed25519-only (deferred); this section covers the update channel
(manifest + roster) only.

### 12.1 Why

Ed25519 is quantum-broken (Shor). The update channel is the natural "easy PQC now" target: it is
small, versioned, and already has a pin/rotation ceremony. v2 keeps Ed25519 (so a compromised
classical CA is not the only failure mode) and adds ML-DSA-65 (FIPS 204), so an attacker must break
**both** schemes to forge. Verification requires **both** halves; a half-signed v2 document is
refused.

### 12.2 Domain tags

The v2 documents use their own domain tags, so a v2 core can never be replayed as a v1 core (the
signed bytes differ):

| Document        | `DOMAIN`                   |
|-----------------|----------------------------|
| manifest (v2)   | `caw-update-manifest/v2`   |
| roster (v2)     | `caw-approver-roster/v2`   |

The signed string is unchanged in shape: `signed_string = DOMAIN ":" canonical_json(core)` (§2.1),
with the v2 `DOMAIN` and the **identical** canonical JSON rules (§2.2). Both signatures cover the
**same** signed string.

### 12.3 Algorithm and sizes

ML-DSA-65 (FIPS 204), the NIST medium-strength tier. Fixed-size keys/signatures:

| Quantity                    | Bytes | Lowercase hex |
|-----------------------------|-------|---------------|
| ML-DSA-65 public key        | 1952  | **3904**      |
| ML-DSA-65 signature         | 3309  | **6618**      |

A v2 `pqc_key` MUST be exactly 3904 lowercase hex chars; a `pqc_signature` exactly 6618. The shape
check is algorithm-aware: v1 fields keep the 64-hex-key / 128-hex-signature rules, v2 PQC fields use
the sizes above. Mixing shapes (e.g. a 64-hex `pqc_key`) is refused.

### 12.4 Wire shape

The `signatures` envelope gains the PQC half; nothing is removed.

**Manifest release signature** (v2):

```json
{"key": "<64-hex ed25519>", "signature": "<128-hex ed25519>",
 "pqc_key": "<3904-hex ML-DSA-65>", "pqc_signature": "<6618-hex ML-DSA-65>"}
```

**Manifest approver signature** (v2): `{"key_id", "key", "signature", "pqc_key", "pqc_signature"}` —
the same five members, the approver's own two key pairs.

**Roster approver entry** (v2): `{"key_id", "key", "pqc_key"}` — the approver's ML-DSA-65 public key
is listed beside the Ed25519 one.

**Roster release signature** (v2): same four-member form as the manifest release signature.

**`key_rotation`** (v2, §4.3 extended): `{"new_release_key": "<64-hex>", "new_release_pqc_key":
"<3904-hex>"}`. A v2 rotation MUST name both halves; naming only the Ed25519 key is refused.

Exact member sets are enforced (`RELEASE_SIG_KEYS_V2`, `APPROVER_SIG_KEYS_V2`,
`APPROVER_ENTRY_KEYS_V2`, `KEY_ROTATION_KEYS_V2`): unknown or missing members are refused.

### 12.5 Verification rules (normative)

A v2 document verifies iff **all** of:

1. Structure: every v2 member set is exact (§12.4); PQC hex lengths are exact (§12.3).
2. Ed25519 half verifies under the bound key (as v1, §6).
3. **ML-DSA-65 half verifies under the anchored release key:** the envelope's `pqc_key` MUST equal
   the release ML-DSA key the client anchors (its adopted key, else the binary pin
   `PINNED_RELEASE_PQC_KEY_HEX`, §12.6), and the ML-DSA-65 signature MUST verify under it over the
   same signed string. For the **roster envelope only**, in the rotation window, the key the same
   update's `key_rotation.new_release_pqc_key` names is also accepted (§8.1 step 5: the issuer
   re-signs the roster under the new key as the rotation is published). The **manifest envelope
   itself never carries the next generation's key** — a manifest is signed by the retiring
   generation and its envelope must equal the current anchor. The `pqc_key` lives in the unsigned
   envelope, so it is never self-asserted: a build that pins no release ML-DSA key refuses every
   v2 document (v1 is unaffected).
4. **Generation consistency:** a v2 manifest pairs only with a v2 roster, and a v1 manifest only with
   a v1 roster. A v2/v1 mix is refused (the two generations pin different key material).
5. Everything v1 checks (quorum §7, rotation no-op refusal, allowlist, content hashes) still applies,
   now over the hybrid envelope.

A v2 document missing either half — or carrying a half whose signature does not verify — is refused,
structurally and at verification time. There is no "Ed25519-only v2": the ML-DSA half is mandatory.

### 12.6 Trust binding (what pins what)

- **The release PQC key is anchored like the Ed25519 one.** The client pins the Ed25519 release key
  (as v1) **and** the release ML-DSA-65 key (`PINNED_RELEASE_PQC_KEY_HEX`, beside
  `PINNED_RELEASE_KEY_HEX`). The release `pqc_key` lives in the unsigned envelope —
  `document_core` strips `signatures`, so no signature vouches for it — and is therefore never
  self-asserted: every v2 release signature verifies only under the anchored key. A rotation to a
  new release key must carry **both** the new Ed25519 and the new ML-DSA key (§12.4) inside the
  signed core, where the release signature and the approver quorum vouch for them; the client
  adopts the pair into its trust store, so the chain never leaves a generation without its PQ
  half — and never lets a forger choose one.
- **Roster approver PQC keys** are bound by the release-signed roster: an approver's `pqc_key` is
  trusted only because the release key signed the roster listing it.
- **`RosterAnchor` stays a SHA-256 digest** — no algorithm axis. The digest covers the canonical
  roster bytes, so it is unchanged by the addition of PQC members and remains PQ-safe (SHA-256 is not
  the broken primitive here; Ed25519 signatures are).

### 12.7 Migration

- **v1 stays valid.** Old wrappers verify v1 exactly as today. New wrappers accept **both** v1 and v2
  (a v2 document is accepted iff the hybrid check passes; a v1 document iff the v1 check passes). v1
  fixtures and vectors are unchanged.
- **Transitional window.** While a v1 roster is still held, a v2 replacement can be co-signed: the
  Ed25519 half binds the held roster, and the ML-DSA half verifies under the **anchored** release
  ML-DSA key (§12.6 — the v2 flip is coordinated with the release PQ key ceremony, so the pin
  names the key the issuer signs v2 documents with). Once the v2 roster is held, `pqc_key` binds
  strictly.
- **Serving.** The tracker serves `?from=<installed>`: clients below `0.2.0` get the v1 documents,
  clients at/above `0.2.0` get v2. The v2 flip is coordinated with the re-pin ceremony (a human step,
  §9); routing alone does not re-pin.

### 12.8 Implementation choices

- **Rust verification** uses the `ml-dsa` crate (RustCrypto, FIPS 204) — pure Rust, no C/asm,
  `default-features = false, features = ["alloc"]`. Verification only, so no `getrandom`/pkcs8 path
  is pulled in.
- **Issuing** uses openssl ≥ 3.5 ML-DSA-65 (`genpkey -algorithm ML-DSA-65`, `pkeyutl -rawin`); the
  host's openssl 4.1.1 provides it, so no in-repo Rust signing helper is needed.
- **Key handling is unchanged:** 0600 PEMs, openssl-only reading (§9). ML-DSA private keys are
  generated with `update_pack.py keygen --mldsa` (test) and the manual ceremony (§9) for real use.
- **Byte-exactness:** canonical JSON is identical across serializers (§2.2, §2.4); the v2 test
  fixtures and vectors in `tests/run_update_pack.py` and
  `gui/src-tauri/src/update/fixtures/` pin every v2 rule.
