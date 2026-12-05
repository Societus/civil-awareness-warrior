# Update verifier fixtures

Signed **update manifests** and **approver rosters** for the wrapper verifier's
unit tests (`gui/src-tauri/src/update/`). Every document was produced by the
issuer (`tools/update-pack/update_pack.py`, openssl ed25519), so `cargo test`
cross-checks the Rust verifier against the Python side of the scheme on every run.

| file                 | what it is                                                                 |
|----------------------|----------------------------------------------------------------------------|
| `manifest_*.json`    | update manifests — valid updates, plus every refusal case the tests pin   |
| `roster_*.json`      | approver rosters — the baseline (the pinned anchor), the mid-rotation re-sign, replacements, the release-key-only attacker roster (`_swapped`), a seq-poison, a **small-order** approver key (`_weak`, UPD-RT U5) |
| `steps_index_*.json` | rotation-chain indexes (UPD-RT U3, MANIFEST.md §8.2) — **unsigned** navigation data, each emitted by the issuer's own chain verifier (`verify_step_chain`) from the signed documents beside it; never written by hand |
| `keys.json`          | the TEST **public** keys (never private material)                          |
| `content.json`       | the exact bytes each manifest's files hash to (served by the in-memory host) |
| `gen_fixtures.py`    | regenerates everything above (run on purpose — every key and signature changes) |
| `reference_report.py`| prints the issuer-side verdict for every case, for writing Rust expectations |

Only public data lives here. The TEST keys are generated into the gitignored
`tests/.tmp/updc-fixtures/keys/` and are never committed (MANIFEST.md §9).

```
python3 gui/src-tauri/src/update/fixtures/gen_fixtures.py      # regenerate (changes every signature)
python3 gui/src-tauri/src/update/fixtures/reference_report.py  # issuer-side verdicts
```
