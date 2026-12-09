#!/usr/bin/env python3
"""Independent reader for the AUDIT selective-disclosure corpus, revision 2.

Written clean-room from the byte and verdict rules in the corpus README
(interop/audit-selective-disclosure-v2, archive README.md, commit 0e1a498).
The corpus's own readers were not read or run.

Standard library only. Ed25519 verification follows RFC 8032, section 5.1.7.

Usage:
    python3 -I reader.py CORPUS_DIR --out REPORT.json

CORPUS_DIR holds keys/approver.pem, keys/observer.pem and
cases/<scenario>/<view>/. If CORPUS_DIR/expected.json exists, the results
are compared with it. Exit status: 0 if every case agrees (or there is
nothing to compare), 1 if any case disagrees, 2 on a usage or setup error.
"""

import base64
import hashlib
import json
import os
import re
import sys

# --------------------------------------------------------------------------
# Ed25519 (RFC 8032), verification and signing. Not constant-time; this is a
# test reader for synthetic data and test keys only.
# --------------------------------------------------------------------------

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x):
    return pow(x, P - 2, P)


def _add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(p1, p2):
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_GY = 4 * _inv(5) % P
_GX = _recover_x(_GY, 0)
G = (_GX, _GY, 1, _GX * _GY % P)


def _compress(pt):
    x, y, z, _ = pt
    zi = _inv(z)
    x, y = x * zi % P, y * zi % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _h(m):
    return int.from_bytes(hashlib.sha512(m).digest(), "little")


def ed25519_public_from_seed(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _compress(_mul(a, G))


def ed25519_sign(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _compress(_mul(a, G))
    r = _h(h[32:] + msg) % L
    rs = _compress(_mul(r, G))
    s = (r + _h(rs + pub + msg) * a) % L
    return rs + int.to_bytes(s, 32, "little")


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    a = _decompress(pub)
    if a is None:
        return False
    r = _decompress(sig[:32])
    if r is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    k = _h(sig[:32] + pub + msg) % L
    return _equal(_mul(s, G), _add(r, _mul(k, a)))


# --------------------------------------------------------------------------
# Keys: SubjectPublicKeyInfo PEM for Ed25519 (OID 1.3.101.112).
# --------------------------------------------------------------------------

SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def load_public_key(path):
    with open(path, "rb") as f:
        text = f.read().decode("ascii")
    m = re.search(
        r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", text, re.S
    )
    if not m:
        raise ValueError("no PUBLIC KEY block in %s" % path)
    der = base64.b64decode("".join(m.group(1).split()), validate=True)
    if len(der) != 44 or not der.startswith(SPKI_PREFIX):
        raise ValueError("not an Ed25519 SubjectPublicKeyInfo: %s" % path)
    return der[12:]


# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------

ITEMS = ("approval", "observation", "binding")
SIGNER = {"approval": "approver", "observation": "observer", "binding": "observer"}
FIELDS = {
    "approval": {"kind", "subject", "approved_value"},
    "observation": {"kind", "subject", "observed_value"},
    "binding": {"kind", "approval_sha256", "observation_sha256"},
}
HEX64 = re.compile(r"[0-9a-f]{64}\Z")


class Malformed(Exception):
    pass


def _no_dupes(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise Malformed("duplicate field %r" % k)
        obj[k] = v
    return obj


def _no_constants(name):
    raise Malformed("non-standard JSON constant %s" % name)


def parse_record(item, raw):
    """Decode and check one record. Raises Malformed."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raise Malformed("byte order mark")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise Malformed("invalid UTF-8: %s" % e)
    try:
        obj = json.loads(
            text, object_pairs_hook=_no_dupes, parse_constant=_no_constants
        )
    except ValueError as e:
        raise Malformed("invalid JSON: %s" % e)
    if not isinstance(obj, dict):
        raise Malformed("not a JSON object")
    if set(obj) != FIELDS[item]:
        raise Malformed("fields %s, expected %s" % (sorted(obj), sorted(FIELDS[item])))
    for k, v in obj.items():
        if not isinstance(v, str):
            raise Malformed("field %r is not a string" % k)
    if obj["kind"] != item:
        raise Malformed("kind %r, expected %r" % (obj["kind"], item))
    if item == "binding":
        for k in ("approval_sha256", "observation_sha256"):
            if not HEX64.match(obj[k]):
                raise Malformed("%s is not a lowercase SHA-256 hex digest" % k)
    return obj


def _read(path):
    if os.path.isfile(path):
        with open(path, "rb") as f:
            return f.read()
    return None


def evaluate(case_dir, keys):
    """Apply the v2 byte and verdict rules to one case directory."""
    notes = []
    result = _evaluate(case_dir, keys, notes)
    if notes:
        result["notes"] = notes
    return result


def _evaluate(case_dir, keys, notes):
    raw, sig, status = {}, {}, {}
    for item in ITEMS:
        raw[item] = _read(os.path.join(case_dir, item + ".json"))
        sig[item] = _read(os.path.join(case_dir, item + ".sig"))
        if raw[item] is None and sig[item] is None:
            status[item] = "missing"
        elif raw[item] is None or sig[item] is None:
            status[item] = "incomplete"
            notes.append(
                "%s: %s without %s"
                % (
                    item,
                    "JSON" if sig[item] is None else "signature",
                    "signature" if sig[item] is None else "JSON",
                )
            )
        elif ed25519_verify(keys[SIGNER[item]], raw[item], sig[item]):
            status[item] = "valid"
        else:
            status[item] = "invalid"
            if len(sig[item]) != 64:
                notes.append("%s: signature is %d bytes, not 64" % (item, len(sig[item])))

    result = {"signatures": dict(status)}

    def invalid(reason):
        notes.append(reason)
        result["binding"] = "missing" if status["binding"] == "missing" else "unchecked"
        result["verdict"] = "invalid_evidence"
        return result

    # Rule: invalid signatures and incomplete payload/signature pairs.
    bad = [i for i in ITEMS if status[i] in ("invalid", "incomplete")]
    if bad:
        return invalid("evidence error in: " + ", ".join(bad))

    # Rule: malformed supplied records (decoding and record format checks).
    rec = {}
    for item in ITEMS:
        if status[item] == "valid":
            try:
                rec[item] = parse_record(item, raw[item])
            except Malformed as e:
                return invalid("%s malformed: %s" % (item, e))

    # Rule: a missing binding leaves the verdict indeterminate.
    if "binding" not in rec:
        result["binding"] = "missing"
        result["verdict"] = "indeterminate"
        return result

    # Rule: an authentic binding naming a different record leaves the
    # verdict indeterminate; show target_sha256 and supplied_sha256.
    b = rec["binding"]
    mismatches, absent = {}, []
    for item in ("approval", "observation"):
        target = b[item + "_sha256"]
        if item not in rec:
            absent.append(item)
            continue
        supplied = hashlib.sha256(raw[item]).hexdigest()
        if supplied != target:
            mismatches[item] = {"supplied_sha256": supplied, "target_sha256": target}
    if mismatches:
        result["binding"] = "unrelated"
        result["mismatches"] = mismatches
        result["verdict"] = "indeterminate"
        return result
    # Rule: a missing referenced record leaves the verdict indeterminate.
    # The README names no binding status for this; see README of this run.
    if absent:
        result["binding"] = "missing_record"
        result["missing_records"] = absent
        result["verdict"] = "indeterminate"
        return result

    # Rule: digests match, so the bound records must agree on the subject.
    if rec["approval"]["subject"] != rec["observation"]["subject"]:
        return invalid("bound records disagree on subject")

    result["binding"] = "verified"
    if rec["approval"]["approved_value"] == rec["observation"]["observed_value"]:
        result["verdict"] = "matches_approval"
    else:
        result["verdict"] = "differs_from_approval"
    return result


RELIES_ON = (
    "Signatures are checked against the corpus's preconfigured test keys: "
    "keys/approver.pem for the approval, keys/observer.pem for the "
    "observation and the binding. The link between an approval and an "
    "observation rests solely on the observer's signed binding: this reader "
    "relies on the observer's assertion that its observation concerns the "
    "approval named by digest, and on the approver only for the approved "
    "value. It does not establish real-world authority, the truth of the "
    "observation, completeness, access control or unlinkability."
)


def main(argv):
    args = list(argv[1:])
    out = None
    if "--out" in args:
        i = args.index("--out")
        if i + 1 >= len(args):
            print("--out needs a path", file=sys.stderr)
            return 2
        out = args[i + 1]
        del args[i : i + 2]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    root = args[0]
    try:
        keys = {
            "approver": load_public_key(os.path.join(root, "keys", "approver.pem")),
            "observer": load_public_key(os.path.join(root, "keys", "observer.pem")),
        }
    except (OSError, ValueError) as e:
        print("key error: %s" % e, file=sys.stderr)
        return 2

    cases_root = os.path.join(root, "cases")
    results = {}
    for scenario in sorted(os.listdir(cases_root)):
        sdir = os.path.join(cases_root, scenario)
        if not os.path.isdir(sdir):
            continue
        for view in sorted(os.listdir(sdir)):
            cdir = os.path.join(sdir, view)
            if os.path.isdir(cdir):
                results[scenario + "/" + view] = evaluate(cdir, keys)

    report = {
        "reader": "stafordtituss-reader, clean-room from the v2 corpus rules",
        "rules": "Laurent-Lemonnier/standard@0e1a498b83d3d4314c90669b5ec0ac106e6efa42 "
        "interop/audit-selective-disclosure-v2 archive README.md",
        "corpus": os.path.basename(os.path.normpath(root)),
        "relies_on": RELIES_ON,
        "keys_sha256": {
            k: hashlib.sha256(open(os.path.join(root, "keys", k + ".pem"), "rb").read()).hexdigest()
            for k in ("approver", "observer")
        },
        "results": results,
    }

    rc = 0
    exp_path = os.path.join(root, "expected.json")
    if os.path.isfile(exp_path):
        with open(exp_path, "rb") as f:
            exp_raw = f.read()
        expected = json.loads(exp_raw.decode("utf-8"))
        agree, disagree = [], []
        for case in sorted(set(expected) | set(results)):
            got = results.get(case)
            want = expected.get(case)
            # Compare only the fields the expected report pins; "notes" is
            # this reader's own commentary.
            got_cmp = None if got is None else {k: v for k, v in got.items() if k != "notes"}
            if got_cmp == want:
                agree.append(case)
            else:
                disagree.append({"case": case, "expected": want, "reader": got_cmp})
        report["comparison"] = {
            "expected_sha256": hashlib.sha256(exp_raw).hexdigest(),
            "cases": len(set(expected) | set(results)),
            "agree": len(agree),
            "disagree": disagree,
        }
        rc = 1 if disagree else 0

    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    c = report.get("comparison")
    if c:
        print(
            "%s: %d cases, %d agree, %d disagree"
            % (report["corpus"], c["cases"], c["agree"], len(c["disagree"])),
            file=sys.stderr,
        )
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
