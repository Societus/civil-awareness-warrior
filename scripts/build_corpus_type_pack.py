#!/usr/bin/env python3
# =============================================================================
# build_corpus_type_pack.py — ship a new corpus type as a CAW update pack
# =============================================================================
#
#   python3 scripts/build_corpus_type_pack.py DEFINITION_DIR --version X.Y.Z
#           --out-dir DIR [--release-key-file PEM] [--live]
#
# Dry run is the DEFAULT: validate + build + print the signed manifest that
# WOULD be produced, touching nothing outside --out-dir and never reading a
# key. `--live` signs via the real ceremony tool (tools/update-pack/
# update_pack.py — the same entry point tests/run_update_pack.py exercises)
# and refuses, with a named message, when key material is absent. This
# script never hand-rolls signing.
#
# DEFINITION_DIR layout (mirrors sdk/src/llm.rs content_template_from_dir,
# the slice-1 client lookup):
#   id               one line: the template id, e.g. `us_soil_order_v1`.
#                    This is BOTH the wire id (chunk payload
#                    `instruction_template_id`) AND the content-dir path
#                    segment (`rules/<id>/template.json`), so it must pass
#                    the loader's path-segment rule
#                    (gui/src-tauri/src/update/verify.rs path_problems:
#                    ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$, no trailing dot, no
#                    Windows-reserved stem).
#   template.json    the PromptTemplate file the client reads:
#                      {"id", "verdict_schema"?, "max_input_chars",
#                       "system"?, "user_template"}
#                    Validated exactly like content_template_from_dir:
#                    `id` must equal the contracted id, `user_template`
#                    non-empty, 1 <= max_input_chars <= 1_000_000.
#   validator_notes.md  OPTIONAL. Operator documentation. NOT packed.
#
# Pack layout (what the loader stages + switches into place):
#   <out-dir>/content/rules/<id>/template.json   (category "rules")
#   <out-dir>/manifest.json                      (release-signed in --live)
#
# The client's content_root (update/store.rs content_root → content/
# pointer v<X.Y.Z>/) is where the loader installs that tree, so
# `<content>/rules/<id>/template.json` is exactly the path
# template_for_in resolves.
# =============================================================================

import argparse
import json
import re
import stat
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "update-pack" / "update_pack.py"

MANIFEST_SCHEMA = "caw-update-manifest/v1"
ALLOWED_CATEGORIES = ["rules"]
# Mirrors sdk/src/llm.rs MAX_TEMPLATE_INPUT_CHARS.
MAX_TEMPLATE_INPUT_CHARS = 1_000_000
# Mirrors gui/src-tauri/src/update/verify.rs is_path_segment.
SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
WINDOWS_RESERVED_STEMS = frozenset(
    {"con", "prn", "aux", "nul",
     "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
     "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"}
)

REQUIRED_TEMPLATE_KEYS = {"id", "max_input_chars", "user_template"}
OPTIONAL_TEMPLATE_KEYS = {"verdict_schema", "system"}
ALL_TEMPLATE_KEYS = REQUIRED_TEMPLATE_KEYS | OPTIONAL_TEMPLATE_KEYS


class DefError(Exception):
    """Definition or pack invalid: the operator sees this verbatim."""


# ---------------------------------------------------------------------------
# Definition validation
# ---------------------------------------------------------------------------

def id_problems(cid):
    """Loader path-segment rule — the id IS a content path segment."""
    probs = []
    if not isinstance(cid, str) or not cid:
        probs.append("id must be a non-empty string")
        return probs
    if not SEGMENT_RE.match(cid):
        probs.append(
            f"id {cid!r} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ "
            "(it becomes the content path segment rules/<id>/template.json)"
        )
    elif cid.endswith("."):
        probs.append(f"id {cid!r} ends with '.' (Windows strips it)")
    else:
        stem = cid.split(".")[0]
        if stem.lower() in WINDOWS_RESERVED_STEMS:
            probs.append(f"id {cid!r} is a reserved Windows device name")
    return probs


def validate_template(cid, tpl):
    """Same checks as sdk/src/llm.rs content_template_from_dir, plus the
    exact-key shape (an unknown field would silently never be read)."""
    probs = []
    if not isinstance(tpl, dict):
        probs.append("template.json must be a JSON object")
        return probs
    extra = set(tpl) - ALL_TEMPLATE_KEYS
    if extra:
        probs.append(f"template.json has unknown key(s): {sorted(extra)}")
    for k in sorted(REQUIRED_TEMPLATE_KEYS - set(tpl)):
        probs.append(f"template.json missing required key {k!r}")
    if tpl.get("id") != cid:
        probs.append(
            f"template.json declares id {tpl.get('id')!r}, contract asked for {cid!r}"
        )
    ut = tpl.get("user_template")
    if not isinstance(ut, str) or not ut:
        probs.append("template.json user_template must be a non-empty string")
    mic = tpl.get("max_input_chars")
    if not isinstance(mic, int) or isinstance(mic, bool) or mic <= 0 or mic > MAX_TEMPLATE_INPUT_CHARS:
        probs.append(
            f"template.json max_input_chars {mic!r} outside 1..={MAX_TEMPLATE_INPUT_CHARS}"
        )
    for k in ("verdict_schema", "system"):
        if k in tpl and not isinstance(tpl[k], str):
            probs.append(f"template.json {k} must be a string when present")
    return probs


def load_definition(def_dir):
    def_dir = Path(def_dir)
    if not def_dir.is_dir():
        raise DefError(f"definition dir {def_dir} does not exist")
    id_file = def_dir / "id"
    tpl_file = def_dir / "template.json"
    if not id_file.is_file():
        raise DefError(f"{def_dir}: missing `id` file (one line: the template id)")
    if not tpl_file.is_file():
        raise DefError(f"{def_dir}: missing template.json")

    cid = id_file.read_text(encoding="utf-8").strip()
    probs = id_problems(cid)
    if probs:
        raise DefError(f"{def_dir}: invalid id:\n  " + "\n  ".join(probs))

    try:
        tpl = json.loads(tpl_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DefError(f"{def_dir}: template.json is not valid JSON: {exc}") from exc
    probs = validate_template(cid, tpl)
    if probs:
        raise DefError(f"{def_dir}: invalid template.json:\n  " + "\n  ".join(probs))
    return cid, tpl


# ---------------------------------------------------------------------------
# Pack build
# ---------------------------------------------------------------------------

def write_content_dir(out_dir, cid, tpl):
    """<out-dir>/content/rules/<id>/template.json — the tree the loader
    stages and switches into place under the client's content_root."""
    dest = Path(out_dir) / "content" / "rules" / cid / "template.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(tpl, indent=2) + "\n", encoding="utf-8")
    return dest


def content_dir_problems(content_root):
    """Pure-Python mirror of the loader's path rules, checked before the
    ceremony tool ever runs."""
    probs = []
    for path in sorted(p.relative_to(content_root).as_posix()
                       for p in content_root.rglob("*") if p.is_file()):
        if not path.startswith("rules/"):
            probs.append(f"{path}: outside the rules category")
            continue
        for seg in path.split("/"):
            if not SEGMENT_RE.match(seg):
                probs.append(f"{path}: segment {seg!r} fails the loader segment rule")
    return probs


def roundtrip_lookup(content_root, cid):
    """Re-read the packed template the way template_for_in /
    content_template_from_dir would: path join, JSON parse, same field
    checks. Returns the parsed template or raises DefError."""
    path = content_root / "rules" / cid / "template.json"
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DefError(f"content template {cid!r} unreadable at {path}: {exc}") from exc
    try:
        tpl = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DefError(f"content template {cid!r} at {path} is not valid template.json: {exc}") from exc
    probs = validate_template(cid, tpl)
    if probs:
        raise DefError("roundtrip lookup failed:\n  " + "\n  ".join(probs))
    return tpl


def run_ceremony(args):
    """The EXISTING ceremony entry point: `update_pack.py manifest-build`
    then `sign` — the same tool tests/run_update_pack.py drives."""
    return [sys.executable, str(TOOL)] + args


def build_manifest(out_dir, version):
    cmd = run_ceremony([
        "manifest-build",
        "--content-dir", str(Path(out_dir) / "content"),
        "--category", "rules",
        "--version", version,
        "--out", str(Path(out_dir) / "manifest.json"),
    ])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise DefError(f"ceremony manifest-build failed:\n{proc.stdout}{proc.stderr}")
    return json.loads((Path(out_dir) / "manifest.json").read_text(encoding="utf-8"))


def key_material_problems(key_file):
    """Named refusal conditions for --live. Non-empty string = refuse."""
    if key_file is None:
        return ("no release key material: pass --release-key-file pointing at "
                "the 0600 ed25519 PEM from the key ceremony "
                "(tools/update-pack/MANIFEST.md §9); refusing to sign — "
                "this tool never placeholder-signs")
    path = Path(key_file)
    if not path.is_file():
        return (f"release key file {path} does not exist: pass --release-key-file "
                "pointing at the 0600 ed25519 PEM from the key ceremony; "
                "refusing to sign — this tool never placeholder-signs")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        return (f"release key file {path} is mode {mode:o}, not owner-only (0600); "
                "the ceremony tool refuses loose keys — chmod 600 it first")
    return []


def sign_manifest(out_dir, key_file):
    cmd = run_ceremony([
        "sign",
        "--manifest", str(Path(out_dir) / "manifest.json"),
        "--key", str(key_file),
        "--out", str(Path(out_dir) / "manifest.json"),
        "--yes",
    ])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise DefError(f"ceremony sign failed:\n{proc.stdout}{proc.stderr}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="build_corpus_type_pack.py",
        description="Build (and optionally sign) a CAW update pack delivering a "
                    "new corpus type's prompt template. Dry run by default.")
    ap.add_argument("definition_dir", help="dir with `id` + template.json (see docstring)")
    ap.add_argument("--version", required=True, help="manifest version X.Y.Z")
    ap.add_argument("--out-dir", required=True, help="where the pack tree is written")
    ap.add_argument("--release-key-file", help="0600 ed25519 PEM for --live signing")
    ap.add_argument("--dry-run", action="store_true", dest="dry_run",
                    help="explicit dry run (the default; validate + build + print, no signing)")
    ap.add_argument("--live", action="store_true",
                    help="sign via the ceremony tool (default: dry run, no signing)")
    args = ap.parse_args(argv)

    try:
        cid, tpl = load_definition(args.definition_dir)

        content_root = Path(args.out_dir) / "content"
        write_content_dir(args.out_dir, cid, tpl)
        probs = content_dir_problems(content_root)
        if probs:
            raise DefError("content tree fails loader layout rules:\n  " + "\n  ".join(probs))

        # Roundtrip: resolve exactly as template_for_in would on the client.
        resolved = roundtrip_lookup(content_root, cid)
        print(f"roundtrip OK: rules/{cid}/template.json resolves "
              f"(max_input_chars={resolved['max_input_chars']}, "
              f"verdict_schema={resolved.get('verdict_schema')!r})")

        manifest = build_manifest(args.out_dir, args.version)
        print(json.dumps(manifest, indent=2, sort_keys=True))

        if not args.live:
            print("dry run: manifest printed above, NOT signed, NOT published. "
                  "Pass --live --release-key-file <0600 PEM> to sign via the ceremony tool.")
            return 0

        refusal = key_material_problems(args.release_key_file)
        if refusal:
            raise DefError(refusal)
        sign_manifest(args.out_dir, args.release_key_file)
        print(f"signed: {args.out_dir}/manifest.json (release signature via {TOOL}). "
              "Publish per MANIFEST.md §8 — approver co-sign + quorum still apply.")
        return 0
    except DefError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
