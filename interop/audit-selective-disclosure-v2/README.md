# AUDIT selective-disclosure vectors, revision 2

This synthetic corpus accompanies the discussion of AUDIT Deliverable 2. It
compares what an auditor can establish when unrelated context is withheld, a
binding for the presented pair is unavailable, or a valid binding supports a
mismatched value. It has no production records, credentials, or identifiers.

The expected report and the manifest are visible beside the archive. The
archive includes the fixture documentation, test keys, signed bytes, and two
readers developed within iSoluce. The readers agree on 20 cases. Revision 2
awaits a replay by a reader written from the rules by a separate team.

## Offline replay

Fetch the files from the same commit, decode the archive, and verify its
SHA-256 before extraction.

```sh
base64 -d audit-selective-disclosure-v2.zip.b64 > audit-selective-disclosure-v2.zip
printf '%s\n' '02dbe5e5df158925d51680a21bb7108a68b72d2b1efa6625b5f335cb0a3e903c  audit-selective-disclosure-v2.zip' | sha256sum -c
unzip audit-selective-disclosure-v2.zip -d replay
cd replay
sha256sum -c SHA256SUMS
python3 verify-python.txt .
node --input-type=module - . < verify-node.txt
```

The Python reader needs `cryptography`. The Node reader uses built-in modules.
The README inside the archive states the byte and verdict rules for a separate
implementation. It also describes the role of the observer's authority and
the limits of the fixture.
