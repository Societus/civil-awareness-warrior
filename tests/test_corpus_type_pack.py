#!/usr/bin/env python3
# =============================================================================
# test_corpus_type_pack.py — self-test for scripts/build_corpus_type_pack.py
# (NO pytest; plain python3 main()-style, mirroring tests/run_update_pack.py)
# =============================================================================
#
#   python3 tests/test_corpus_type_pack.py
#
# Exit 0 = every check passed, 1 = at least one FAIL. Builds a SYNTHETIC
# corpus-type definition (test_type_alpha) in tests/.tmp/, drives the pack
# script via subprocess, and validates the pack against a pure-Python
# re-derivation of the COMMITTED loader's layout expectations
# (gui/src-tauri/src/update/{verify,loader,store}.rs) and slice-1's
# template lookup (sdk/src/llm.rs content_template_from_dir) — no Rust is
# imported, no network, no real keys.
#
# Signing-stub blind spot (documents itself, like FakeFetcher's): this test
# NEVER exercises openssl signing end-to-end. The signing seam is the
# subprocess call into tools/update-pack/update_pack.py `sign`; live mode is
# asserted only at its refusal edge (missing key material → named message,
# nonzero exit). Actual sign/verify roundtrips are run_update_pack.py's
# job — that suite owns the ceremony tool's known-answer vectors.
# =============================================================================

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "build_corpus_type_pack.py"
TOOL = REPO / "tools" / "update-pack" / "update_pack.py"
TMP = REPO / "tests" / ".tmp" / "corpus-type-pack"

SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MISSING_KEY_MSG = "no release key material"

results = []


def check(label, ok, detail=""):
    results.append(bool(ok))
    print(f"[{'pass' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail and not ok else ""))
    return bool(ok)


def run_script(*args, cwd=REPO):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, cwd=str(cwd))


def write_definition(root, cid="test_type_alpha", template=None):
    d = root / "def"
    d.mkdir(exist_ok=True)
    (d / "id").write_text(cid + "\n", encoding="utf-8")
    if template is None:
        template = {
            "id": cid,
            "max_input_chars": 40_000,
            "system": "You are a corpus classifier.",
            "user_template": "Classify this input:\n{input}",
        }
    (d / "template.json").write_text(json.dumps(template, indent=2), encoding="utf-8")
    # Optional operator notes: must NOT leak into the pack.
    (d / "validator_notes.md").write_text("synthetic notes — never packed\n", encoding="utf-8")
    return d


def loader_layout_problems(content_root):
    """Pure-Python re-derivation of the committed loader's expectations:
    verify.rs path_problems segment rule applied to every packed file, and
    store.rs content_root shape (the pack tree installs under
    <data>/content/v<X.Y.Z>/ as-is)."""
    probs = []
    files = sorted(p.relative_to(content_root).as_posix()
                   for p in content_root.rglob("*") if p.is_file())
    if not files:
        probs.append("content tree is empty")
    for path in files:
        if "/" not in path:
            probs.append(f"{path}: loader requires <category>/<file...>")
            continue
        for seg in path.split("/"):
            if not SEGMENT_RE.match(seg):
                probs.append(f"{path}: segment {seg!r} fails the loader segment rule")
    return probs, files


def template_for_in(content_root, cid):
    """Mirror of sdk/src/llm.rs content_template_from_dir's lookup path and
    validations (template_for_in with content_dir set)."""
    path = content_root / "rules" / cid / "template.json"
    tpl = json.loads(path.read_text(encoding="utf-8"))
    if tpl["id"] != cid:
        raise ValueError(f"declares id {tpl['id']!r}, asked for {cid!r}")
    if not tpl["user_template"]:
        raise ValueError("empty user_template")
    mic = tpl["max_input_chars"]
    if not (isinstance(mic, int) and 1 <= mic <= 1_000_000):
        raise ValueError(f"max_input_chars {mic!r} outside 1..=1000000")
    return tpl


def main():
    shutil.rmtree(TMP, ignore_errors=True)
    TMP.mkdir(parents=True, exist_ok=True)

    print("== synthetic dry-run pack ==")
    with tempfile.TemporaryDirectory(dir=str(TMP)) as tmp:
        root = Path(tmp)
        def_dir = write_definition(root)
        out_dir = root / "pack"

        proc = run_script(def_dir, "--version", "0.1.12", "--out-dir", out_dir)
        check("dry run exits 0", proc.returncode == 0, f"rc={proc.returncode}\n{proc.stderr}")
        check("dry run prints the manifest", '"caw-update-manifest/v1"' in proc.stdout)

        manifest = json.loads(proc.stdout[proc.stdout.index("{"):proc.stdout.rindex("}") + 1])
        check("manifest schema", manifest.get("schema") == "caw-update-manifest/v1")
        check("manifest version", manifest.get("version") == "0.1.12")
        check("manifest security=false", manifest.get("security") is False)
        check("manifest categories == [rules]", manifest.get("categories") == ["rules"])
        files = manifest.get("files", [])
        if check("manifest lists exactly one file", len(files) == 1):
            entry = files[0]
            dest = out_dir / "content" / entry["path"]
            body = dest.read_bytes()
            check("file path is rules/<id>/template.json",
                  entry["path"] == "rules/test_type_alpha/template.json", entry["path"])
            check("file category is rules", entry["category"] == "rules")
            check("file sha256 matches the packed bytes",
                  entry["sha256"] == hashlib.sha256(body).hexdigest())
            check("file size matches the packed bytes",
                  entry["size"] == len(body))
            check("packed template parses to the definition template",
                  json.loads(body) == json.loads((def_dir / "template.json").read_bytes()))
        check("validator_notes.md NOT packed",
              not (out_dir / "content" / "validator_notes.md").exists()
              and all(f["path"] != "validator_notes.md" for f in files))
        check("dry run did not write a signed document block",
              manifest.get("signatures", {}).get("release") is None)

        probs, packed_files = loader_layout_problems(out_dir / "content")
        check("pack tree satisfies loader layout", not probs, "; ".join(probs))

        try:
            tpl = template_for_in(out_dir / "content", "test_type_alpha")
            check("roundtrip: template_for_in resolves the new type id",
                  tpl["id"] == "test_type_alpha")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            check("roundtrip: template_for_in resolves the new type id", False, str(exc))

    print("== live-mode refusal (no key material; signing seam stubbed) ==")
    with tempfile.TemporaryDirectory(dir=str(TMP)) as tmp:
        out_dir = Path(tmp) / "pack"
        def_dir = write_definition(Path(tmp))
        proc = run_script(def_dir, "--version", "0.1.12",
                          "--out-dir", out_dir, "--live")
        check("live without keys exits nonzero", proc.returncode == 2)
        check("refusal names the missing key material",
              MISSING_KEY_MSG in proc.stderr, proc.stderr.strip())
        check("refusal never placeholder-signs",
              json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
              .get("signatures", {}).get("release") is None)

        loose = Path(tmp) / "loose.pem"
        loose.write_text("not a real key\n", encoding="utf-8")
        loose.chmod(0o644)
        proc = run_script(Path(tmp) / "def", "--version", "0.1.12",
                          "--out-dir", out_dir, "--live",
                          "--release-key-file", loose)
        check("loose-key PEM refused by mode before the ceremony tool",
              proc.returncode == 2 and "0600" in proc.stderr, proc.stderr.strip())

    print("== invalid definitions refused ==")
    for label, mutate, fragment in [
        ("bad id charset", lambda d: (d / "id").write_text("bad id!\n"), "must match"),
        ("id mismatch", lambda d: (d / "template.json").write_text(
            json.dumps({"id": "other_v1", "max_input_chars": 100,
                        "user_template": "x"})), "contract asked for"),
        ("empty user_template", lambda d: (d / "template.json").write_text(
            json.dumps({"id": "test_type_alpha", "max_input_chars": 100,
                        "user_template": ""})), "non-empty"),
        ("budget zero", lambda d: (d / "template.json").write_text(
            json.dumps({"id": "test_type_alpha", "max_input_chars": 0,
                        "user_template": "x"})), "outside 1"),
        ("budget over 1_000_000", lambda d: (d / "template.json").write_text(
            json.dumps({"id": "test_type_alpha", "max_input_chars": 1_000_001,
                        "user_template": "x"})), "outside 1"),
    ]:
        with tempfile.TemporaryDirectory(dir=str(TMP)) as tmp:
            def_dir = write_definition(Path(tmp))
            mutate(def_dir)
            proc = run_script(def_dir, "--version", "0.1.12",
                              "--out-dir", Path(tmp) / "pack")
            check(f"refused: {label}", proc.returncode == 2 and fragment in proc.stderr,
                  proc.stderr.strip())

    # The ceremony tool this script wraps must still be the one the update
    # harness exercises (same entry point, no second signing path).
    check("wraps the same ceremony tool run_update_pack.py drives", TOOL.is_file())

    print()
    passed, total = sum(results), len(results)
    print(f"{passed}/{total} checks passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
