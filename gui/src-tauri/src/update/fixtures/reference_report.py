#!/usr/bin/env python3
"""Cross-check the committed fixtures against the reference Python verifier.

Prints the reference verdict for every case the Rust tests assert on, so the
Rust expectations can be written from the issuer side's point of view:

    python3 gui/src-tauri/src/update/fixtures/reference_report.py
"""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parents[4] / "tools" / "update-pack" / "update_pack.py"  # fixtures → repo root

spec = importlib.util.spec_from_file_location("update_pack", str(TOOL))
if spec is None or spec.loader is None:
    raise RuntimeError(f"cannot load {TOOL}")
up = importlib.util.module_from_spec(spec)
spec.loader.exec_module(up)

keys = json.loads((HERE / "keys.json").read_text())
K1, K2 = keys["release"], keys["release2"]


def doc(name):
    return json.loads((HERE / name).read_text())


def show(label, ok, report):
    print(f"{label}: {'PASS' if ok else 'FAIL'}")
    for status, text in report:
        if status != "ok":
            print(f"    [{status}] {text}")


roster = doc("roster_v1_k1.json")
cases = [
    ("manifest_0.1.10.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.10_security.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.11_rotation.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.11_rotation.json", doc("roster_v1_k2.json"), K1, {"rules", "data"}),
    ("manifest_0.1.12_k2.json", doc("roster_v1_k2.json"), K2, {"rules", "data"}),
    ("manifest_0.1.12_k2.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_one_sig.json", doc("roster_v2_five.json"), K1, {"rules", "data"}),
    ("manifest_0.1.13_two_sigs.json", doc("roster_v2_five.json"), K1, {"rules", "data"}),
    ("manifest_0.1.13_outsider.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_forged_record.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_wrong_approver_key.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_unknown_category.json", roster, K1, {"rules", "data"}),
    # UPD-RT U4: the same as a security update (the wrapper shows it loud).
    ("manifest_0.1.13_unknown_category_security.json", roster, K1, {"rules", "data"}),
    # UPD-RT U6: an older signed manifest — verifies here; the wrapper's floor refuses it.
    ("manifest_0.1.9.json", roster, K1, {"rules", "data"}),
    # UPD-RT U5: the key itself is refused — before, this read "quorum met: 2 valid".
    ("manifest_0.1.13_weak_approver_sig.json", doc("roster_v1_weak.json"), K1, {"rules", "data"}),
    ("manifest_0.1.13_rotation_weak.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_resolver.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.8_downgrade.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_unsigned.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_tampered.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_unknown_member.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_uppercase_sig.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_noop_rotation.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_rotation_unloud.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_categories_mismatch.json", roster, K1, {"rules", "data"}),
    ("manifest_0.1.13_traversal.json", roster, K1, {"rules", "data"}),
    # Self-update app-release section (MANIFEST.md §4.7): v2 hybrid manifests.
    ("manifest_0.2.0_v2_app.json", doc("roster_v2hyb_k1.json"), K1, {"rules", "data"}),
    ("manifest_0.2.0_v2_app_security.json", doc("roster_v2hyb_k1.json"), K1, {"rules", "data"}),
    # Tampered app section: the signatures no longer cover the core.
    ("manifest_0.2.0_v2_app_tampered.json", doc("roster_v2hyb_k1.json"), K1, {"rules", "data"}),
]
for name, r, rk, allow in cases:
    ok, report, new_key = up.verify_manifest(doc(name), rk, r, allowlist=allow)
    show(f"verify {name} (roster seq {up.document_core(r)['seq']}, key {'K1' if rk == K1 else 'K2'})",
         ok, [x for x in report if x[0] == "FAIL"])

print()
rcases = [
    ("roster_v1_k1.json", K1, None),
    ("roster_v1_k2.json", K2, None),
    ("roster_v2_five.json", K1, roster),
    ("roster_v2_five_nocosig.json", K1, roster),
    ("roster_v2_five_newcomer.json", K1, roster),
    ("roster_v1_swapped.json", K1, roster),
    ("roster_v1_k1.json", K1, doc("roster_v2_five.json")),
    ("roster_v1_release_as_approver.json", K1, None),
    ("roster_v1_mallory.json", K1, None),
    ("roster_v1_weak.json", K1, None),
]
for name, rk, current in rcases:
    ok, report = up.verify_roster(doc(name), rk, current)
    show(f"verify-roster {name} (key {'K1' if rk == K1 else 'K2'}"
         + (f", current seq {up.document_core(current)['seq']})" if current else ")"),
         ok, [x for x in report if x[0] == "FAIL"])

# The float-folding hazard on a real fixture: rewrite a signed 7 as 7.0.
m = doc("manifest_0.1.10.json")
orig = up.signed_string(up.MANIFEST_SCHEMA, up.document_core(m))
m["files"][0]["size"] = 7.0
tampered = up.signed_string(up.MANIFEST_SCHEMA, up.document_core(m))
print()
print(f"float rewrite changes the PYTHON signed string: {orig != tampered}")
probs = up.validate_manifest_document(m)
print(f"python structural validation rejects the float: {bool(probs)} -> {probs[:1]}")

# The rotation chain (U3 step bundles, MANIFEST.md §8.2): every committed
# index must verify at the issuer from the documents beside it, and must
# satisfy the index's own structural rules — the wrapper applies the same.
print()
R1 = (doc("manifest_0.1.11_rotation.json"), doc("roster_v1_k2.json"))
R2 = (doc("manifest_0.1.13_rotation_k3.json"), doc("roster_v1_k3.json"))
chains = {
    "steps_index_one_rotation.json": [R1],
    "steps_index_two_rotations.json": [R1, R2],
    "steps_index_rotation_then_replacement.json":
        [R1, (doc("manifest_0.1.12_k2_v2.json"), doc("roster_v2_five_k2.json"))],
    "steps_index_rotation_content_two.json":
        [(doc("manifest_0.1.11_rotation_content.json"), doc("roster_v1_k2.json")), R2],
    # A rotation that rode a manifest needing a new wrapper (UPD-RT U4).
    "steps_index_rotation_unknown_category.json":
        [(doc("manifest_0.1.11_rotation_unknown_category.json"), doc("roster_v1_k2.json"))],
}
for name, chain in chains.items():
    ok, report, index = up.verify_step_chain(K1, roster, chain)
    same = index == doc(name)
    show(f"chain {name}", ok and same and not up.validate_steps_index(doc(name)),
         [x for x in report if x[0] == "FAIL"] + ([] if same else [("FAIL", "committed index differs")]))
