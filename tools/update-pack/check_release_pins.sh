#!/usr/bin/env bash
# =============================================================================
# check_release_pins.sh — UPD-RT U7: refuse a release whose update-channel
# pins are not real.
#
#   bash tools/update-pack/check_release_pins.sh [mod.rs] [settings.rs] [keys.json]
#
# Run by .github/workflows/release.yml (the version-guard job) and by hand
# before tagging. Exits 1 — with a workflow-command ::error:: line — unless
# gui/src-tauri/src/update/mod.rs declares, exactly once each:
#
#   PINNED_RELEASE_KEY_HEX    64 lowercase hex: not empty, not one of the TEST
#                             fixture keys (update/fixtures/keys.json), not the
#                             chunk-contract key (PUBLIC_KEY_HEX_DEFAULT in
#                             settings.rs — one key must never satisfy both
#                             signature roles)
#   PINNED_RELEASE_PQC_KEY_HEX
#                             3904 lowercase hex: not empty, not one of the
#                             TEST fixture keys. The release ML-DSA-65 key
#                             the v2 release signature's PQ half is anchored
#                             against (MANIFEST.md §12.5/§12.6); without it
#                             every v2 document refuses on every install.
#   PINNED_ROSTER_DIGEST_HEX  64 lowercase hex
#   PINNED_ROSTER_SEQ         a decimal integer >= 1
#
# This cannot tell whether the values are the RIGHT key and roster; only the
# ceremony checklist can (gui/CHANGELOG.md, tools/update-pack/MANIFEST.md §9).
# It refuses the ways a build ships a channel that is dead on arrival or
# trusts a key that was never meant for it.
# =============================================================================
set -euo pipefail

MOD="${1:-gui/src-tauri/src/update/mod.rs}"
SETTINGS="${2:-gui/src-tauri/src/settings.rs}"
FIXTURE_KEYS="${3:-gui/src-tauri/src/update/fixtures/keys.json}"

fail() {
    # stdout, like the sibling contract-key step: the runner reads `::error::`
    # workflow commands from the step's standard output.
    echo "::error::update-channel pins: $*"
    exit 1
}

# Fails unless `pub const NAME: &str = …;` is declared exactly once. Called at
# top level, never inside a `$(…)`: a failure there would be swallowed by the
# capture and `set -e` would end the script with no message at all.
declare_once() { # file const-name
    local count
    count="$(grep -cE "^pub const $2: &str =" "$1" || true)"
    if [ "$count" != "1" ]; then
        fail "$2 must be declared exactly once in $1 (found $count)"
    fi
}

# The string literal of a declaration checked by `declare_once`. Read across
# lines: rustfmt wraps a long declaration as `… &str =` + newline + `    "…";`.
const_str() { # file const-name
    tr '\n' ' ' < "$1" | sed -E 's/.*pub const '"$2"': &str = *"([^"]*)";.*/\1/'
}

if [ ! -f "$MOD" ]; then
    fail "$MOD not found (run from the repo root)"
fi

# --- the release key --------------------------------------------------------
declare_once "$MOD" PINNED_RELEASE_KEY_HEX
KEY="$(const_str "$MOD" PINNED_RELEASE_KEY_HEX)"
if [ -z "$KEY" ]; then
    fail "PINNED_RELEASE_KEY_HEX is empty — the update channel would be not_configured on every install of this build; run the key ceremony (MANIFEST.md §9) and pin the release key before releasing"
fi
if ! printf '%s' "$KEY" | grep -Eq '^[0-9a-f]{64}$'; then
    fail "PINNED_RELEASE_KEY_HEX must be 64 lowercase hex, got '$KEY'"
fi
if [ -f "$FIXTURE_KEYS" ] && grep -qi "\"$KEY\"" "$FIXTURE_KEYS"; then
    fail "PINNED_RELEASE_KEY_HEX is a TEST fixture key ($FIXTURE_KEYS) — a release must never trust the test keys"
fi
CONTRACT="$(tr '\n' ' ' < "$SETTINGS" | sed -E 's/.*pub const PUBLIC_KEY_HEX_DEFAULT: &str = *"([^"]*)";.*/\1/')"
if printf '%s' "$CONTRACT" | grep -Eq '^[0-9a-fA-F]{64}$' && [ "${CONTRACT,,}" = "$KEY" ]; then
    fail "PINNED_RELEASE_KEY_HEX equals the chunk-contract key PUBLIC_KEY_HEX_DEFAULT — one key must never satisfy both signature roles; the release key is its own key (MANIFEST.md §9)"
fi

# --- the release ML-DSA key (v2 hybrid, §12) ---------------------------------
declare_once "$MOD" PINNED_RELEASE_PQC_KEY_HEX
PQC="$(const_str "$MOD" PINNED_RELEASE_PQC_KEY_HEX)"
if [ -z "$PQC" ]; then
    fail "PINNED_RELEASE_PQC_KEY_HEX is empty — every v2 document would refuse on every install of this build (MANIFEST.md §12.5/§12.6: the release ML-DSA half must be anchored); run the release PQ key ceremony (§12.7, §9) and pin the release ML-DSA key before releasing"
fi
if ! printf '%s' "$PQC" | grep -Eq '^[0-9a-f]{3904}$'; then
    fail "PINNED_RELEASE_PQC_KEY_HEX must be 3904 lowercase hex (an ML-DSA-65 public key), got a string of length ${#PQC}"
fi
# The fixture ML-DSA keys live inside the signed v2 documents (envelope
# pqc_key members), not in keys.json (which holds only the 64-hex Ed25519
# fixtures) — so a PQ pin is checked against every fixture document.
FIXTURES="$(dirname "$FIXTURE_KEYS")"
if grep -rFq "\"$PQC\"" "$FIXTURES"/*.json; then
    fail "PINNED_RELEASE_PQC_KEY_HEX is a TEST fixture key (under $FIXTURES) — a release must never trust the test keys"
fi

# --- the roster anchor ------------------------------------------------------
declare_once "$MOD" PINNED_ROSTER_DIGEST_HEX
DIGEST="$(const_str "$MOD" PINNED_ROSTER_DIGEST_HEX)"
if [ -z "$DIGEST" ]; then
    fail "PINNED_ROSTER_DIGEST_HEX is empty — the wrapper accepts no first roster without it (UPD-RT U1); record roster v1's core digest beside the key (MANIFEST.md §9)"
fi
if ! printf '%s' "$DIGEST" | grep -Eq '^[0-9a-f]{64}$'; then
    fail "PINNED_ROSTER_DIGEST_HEX must be 64 lowercase hex, got '$DIGEST'"
fi
SEQ_COUNT="$(grep -cE '^pub const PINNED_ROSTER_SEQ: u64 = ' "$MOD" || true)"
if [ "$SEQ_COUNT" != "1" ]; then
    fail "PINNED_ROSTER_SEQ must be declared exactly once in $MOD (found $SEQ_COUNT)"
fi
SEQ="$(sed -nE 's/^pub const PINNED_ROSTER_SEQ: u64 = ([0-9]+);$/\1/p' "$MOD")"
if [ -z "$SEQ" ]; then
    fail "PINNED_ROSTER_SEQ must be a decimal integer literal, got '$(sed -nE 's/^pub const PINNED_ROSTER_SEQ: u64 = (.*);$/\1/p' "$MOD")'"
fi
if [ "$SEQ" -eq 0 ]; then
    fail "PINNED_ROSTER_SEQ must be >= 1 (roster v1 is seq 1), got 0"
fi

echo "update-channel pins: release key $KEY; release ML-DSA key ${PQC:0:16}…; roster digest $DIGEST at seq $SEQ — real values (whether they are the right ones is the release checklist's question)"
