#!/usr/bin/env python3
"""Build nine edge cases for the AUDIT selective-disclosure corpus, v2 rules.

Usage:
    python3 -I make_edge_cases.py --out EDGE_DIR

EDGE_DIR must not exist or must be empty. The output uses the corpus layout
(keys/, cases/<scenario>/<view>/, expected.json, SHA256SUMS), so reader.py
can run on it directly.

All records and keys are synthetic. The two Ed25519 keys come from fixed
test seeds below and are for testing only. Nothing here reuses the corpus's
own signed files. Output is deterministic (Ed25519 signing is deterministic).

expected.json holds the verdict each case gets under the v2 rules.
expected-v1.json holds the verdict under v1, kept separate. rationale.json
cites the v2 rule each expectation turns on.
"""

import base64
import hashlib
import importlib.util
import json
import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("sd_reader", os.path.join(_here, "reader.py"))
sd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sd)

SEEDS = {
    "approver": hashlib.sha256(b"audit-sd-v2 edge cases: approver TEST KEY ONLY").digest(),
    "observer": hashlib.sha256(b"audit-sd-v2 edge cases: observer TEST KEY ONLY").digest(),
}
SIGNER = {"approval": "approver", "observation": "observer", "binding": "observer"}
SCENARIO = "edge"


def jbytes(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def pem(pub):
    der = sd.SPKI_PREFIX + pub
    return ("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n").encode()


def signed(item, obj):
    raw = jbytes(obj)
    return raw, sd.ed25519_sign(SEEDS[SIGNER[item]], raw)


def bound_set(approval, observation):
    a_raw, a_sig = signed("approval", approval)
    o_raw, o_sig = signed("observation", observation)
    b_raw, b_sig = signed("binding", {
        "kind": "binding",
        "approval_sha256": hashlib.sha256(a_raw).hexdigest(),
        "observation_sha256": hashlib.sha256(o_raw).hexdigest(),
    })
    return {
        "approval.json": a_raw, "approval.sig": a_sig,
        "observation.json": o_raw, "observation.sig": o_sig,
        "binding.json": b_raw, "binding.sig": b_sig,
    }


def without(files, *names):
    return {k: v for k, v in files.items() if k not in names}


def main(argv):
    if len(argv) != 3 or argv[1] != "--out":
        print(__doc__, file=sys.stderr)
        return 2
    out = argv[2]
    if os.path.exists(out) and os.listdir(out):
        print("refusing to write into non-empty %s" % out, file=sys.stderr)
        return 2

    # Base presentation: a synthetic deployment, value matches.
    base = bound_set(
        {"kind": "approval", "subject": "synthetic edge-case deployment", "approved_value": "release 3.1.0"},
        {"kind": "observation", "subject": "synthetic edge-case deployment", "observed_value": "release 3.1.0"},
    )
    # A second, unrelated scenario, used only as a source for case 7.
    other = bound_set(
        {"kind": "approval", "subject": "synthetic edge-case refund", "approved_value": "EUR 120.00"},
        {"kind": "observation", "subject": "synthetic edge-case refund", "observed_value": "EUR 120.00"},
    )
    context = b"Synthetic context unrelated to the audit question.\n"

    def flip_last(b):
        return b[:-1] + bytes([b[-1] ^ 0x01])

    cases = {}
    exp_v2, exp_v1, why = {}, {}, {}

    def sigs(a, o, b):
        return {"approval": a, "observation": o, "binding": b}

    # 1. A JSON file without its signature.
    cases["json-without-signature"] = without(base, "observation.sig")
    exp_v2["json-without-signature"] = {"binding": "unchecked", "signatures": sigs("valid", "incomplete", "valid"), "verdict": "invalid_evidence"}
    why["json-without-signature"] = "observation.json without observation.sig. v2: 'incomplete payload/signature pairs give invalid_evidence'."

    # 2. A signature without its JSON.
    cases["signature-without-json"] = without(base, "observation.json")
    exp_v2["signature-without-json"] = {"binding": "unchecked", "signatures": sigs("valid", "incomplete", "valid"), "verdict": "invalid_evidence"}
    why["signature-without-json"] = "observation.sig without observation.json. v2: 'incomplete payload/signature pairs give invalid_evidence'."

    # 3. A 65-byte signature.
    c = dict(base)
    c["binding.sig"] = base["binding.sig"] + b"\x00"
    cases["signature-65-bytes"] = c
    exp_v2["signature-65-bytes"] = {"binding": "unchecked", "signatures": sigs("valid", "valid", "invalid"), "verdict": "invalid_evidence"}
    why["signature-65-bytes"] = "binding.sig is the valid signature plus one byte. v2: each item has 'a detached 64-byte Ed25519 signature'; 'invalid signatures ... give invalid_evidence'."

    # 4. The approval withheld.
    cases["approval-withheld"] = without(base, "approval.json", "approval.sig")
    exp_v2["approval-withheld"] = {"binding": "missing_record", "missing_records": ["approval"], "signatures": sigs("missing", "valid", "valid"), "verdict": "indeterminate"}
    why["approval-withheld"] = ("Valid observation and binding; the approval the binding names is absent. v2: 'A missing binding or missing referenced record leaves the verdict indeterminate when the supplied evidence is valid'. "
                                "The README names no binding status for a missing referenced record; this reader reports 'missing_record' and lists the absent record.")

    # 5. Everything withheld but the context file.
    cases["context-only"] = {"context.txt": context}
    exp_v2["context-only"] = {"binding": "missing", "signatures": sigs("missing", "missing", "missing"), "verdict": "indeterminate"}
    why["context-only"] = "Only context.txt. v2: 'A missing binding or missing referenced record leaves the verdict indeterminate when the supplied evidence is valid' (nothing supplied is invalid)."

    # 6. A binding withheld while another item carries a bad signature.
    c = without(base, "binding.json", "binding.sig")
    c["approval.sig"] = flip_last(base["approval.sig"])
    cases["binding-withheld-bad-signature"] = c
    exp_v2["binding-withheld-bad-signature"] = {"binding": "missing", "signatures": sigs("invalid", "valid", "missing"), "verdict": "invalid_evidence"}
    why["binding-withheld-bad-signature"] = ("Binding absent; approval.sig has one altered byte. v2: 'Invalid signatures ... give invalid_evidence'; 'indeterminate' for a missing binding applies only 'when the supplied evidence is valid'. "
                                             "The README does not say whether the binding status is 'missing' or 'unchecked' here; this reader reports 'missing' because no binding was supplied.")

    # 7. A binding taken from another scenario.
    c = dict(base)
    c["binding.json"] = other["binding.json"]
    c["binding.sig"] = other["binding.sig"]
    cases["binding-from-other-scenario"] = c
    exp_v2["binding-from-other-scenario"] = {
        "binding": "unrelated",
        "mismatches": {
            "approval": {"supplied_sha256": hashlib.sha256(base["approval.json"]).hexdigest(), "target_sha256": hashlib.sha256(other["approval.json"]).hexdigest()},
            "observation": {"supplied_sha256": hashlib.sha256(base["observation.json"]).hexdigest(), "target_sha256": hashlib.sha256(other["observation.json"]).hexdigest()},
        },
        "signatures": sigs("valid", "valid", "valid"),
        "verdict": "indeterminate",
    }
    why["binding-from-other-scenario"] = ("Authentic observer binding for the refund scenario presented with the deployment pair; both digests differ. v2: 'An authentic binding that names a different record leaves the verdict indeterminate for the supplied pair', "
                                          "with target_sha256 and supplied_sha256 shown per mismatch. v1 gave invalid_evidence for an unrelated binding (v2 README: the unrelated-binding verdicts 'change from invalid_evidence to indeterminate').")

    # 8. The observation and its signature presented as the approval.
    c = dict(base)
    c["approval.json"] = base["observation.json"]
    c["approval.sig"] = base["observation.sig"]
    cases["observation-as-approval"] = c
    exp_v2["observation-as-approval"] = {"binding": "unchecked", "signatures": sigs("invalid", "valid", "valid"), "verdict": "invalid_evidence"}
    why["observation-as-approval"] = ("approval.json/.sig are the observation's bytes and observer signature. Checked against the preconfigured approver key the signature fails. v2: 'Invalid signatures ... give invalid_evidence'. "
                                      "(Its kind is also 'observation', which the record format checks would reject.)")

    # 9. An unrelated file added.
    c = dict(base)
    c["receipt.json"] = jbytes({"kind": "receipt", "note": "unrelated synthetic file"})
    cases["unrelated-file-added"] = c
    exp_v2["unrelated-file-added"] = {"binding": "verified", "signatures": sigs("valid", "valid", "valid"), "verdict": "matches_approval"}
    why["unrelated-file-added"] = ("Full valid set plus an extra file. The evidence comparison 'uses only the signed records and the preconfigured keys'; an extra file is ignored, as context.txt is in 'full'. "
                                   "Digests match, subjects agree, values are equal: matches_approval.")

    # v1 expectations, kept separate. Per the v2 README, only the
    # unrelated-binding class changed between v1 and v2; the README also
    # notes v1's ASCII wording, which none of these cases exercises.
    for k, v in exp_v2.items():
        exp_v1[k] = {"verdict": v["verdict"]}
    exp_v1["binding-from-other-scenario"] = {"verdict": "invalid_evidence"}

    os.makedirs(os.path.join(out, "keys"), exist_ok=True)
    written = {}

    def put(rel, data):
        path = os.path.join(out, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        written[rel] = data

    for role, seed in SEEDS.items():
        put("keys/%s.pem" % role, pem(sd.ed25519_public_from_seed(seed)))
    for name, files in cases.items():
        for fn, data in files.items():
            put("cases/%s/%s/%s" % (SCENARIO, name, fn), data)

    def pretty(obj):
        return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")

    put("expected.json", pretty({SCENARIO + "/" + k: v for k, v in exp_v2.items()}))
    put("expected-v1.json", pretty({SCENARIO + "/" + k: v for k, v in exp_v1.items()}))
    put("rationale.json", pretty({SCENARIO + "/" + k: v for k, v in why.items()}))
    lines = "".join("%s  ./%s\n" % (hashlib.sha256(d).hexdigest(), r) for r, d in sorted(written.items()))
    put("SHA256SUMS", lines.encode())
    print("wrote %d cases, %d files to %s" % (len(cases), len(written), out), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
