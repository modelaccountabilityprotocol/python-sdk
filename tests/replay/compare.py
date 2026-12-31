"""Compare two replays of MAP-Action preview records (files written by ``replay_plugin``).

    python compare.py BASELINE CURRENT            exit 0 when every test wrote the same records
    python compare.py BASELINE CURRENT --update   write CURRENT, normalized, as the new BASELINE

Records are compared field by field after removing the fields in ``PER_RUN``, which change on every run whatever
the code does. Everything else must be equal, key for key. A test that is in one file and not the other counts as
a difference, so a new test that writes preview records needs ``--update`` (and a reason in the commit).
"""
from __future__ import annotations

import json
import sys

# Fields that change from run to run: the hash chain (it covers PER_RUN fields of earlier records), the signing
# key's id (a fresh key per run), OpenTelemetry trace ids (random), and mandate_ref (some test mandates embed a
# freshly generated delegation key, so their hash changes).
PER_RUN = ("record_hash", "prev_hash", "chain.authenticate.kid", "trace", "mandate_ref")


def normalize(line_json: str) -> str:
    r = json.loads(line_json)
    r.pop("record_hash", None)
    r.pop("prev_hash", None)
    r.pop("trace", None)
    r.pop("mandate_ref", None)
    a = (r.get("chain") or {}).get("authenticate")
    if a:
        a.pop("kid", None)
    return json.dumps(r, sort_keys=True, ensure_ascii=False)


def load(path: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                test, rec = line.rstrip("\n").split("\t", 1)
                out.setdefault(test, []).append(normalize(rec))
    return out


def compare(baseline: str, current: str) -> tuple[int, int, list[str]]:
    b, c = load(baseline), load(current)
    bad = sorted({k for k in b if b[k] != c.get(k)} | {k for k in c if k not in b})
    return sum(map(len, b.values())), sum(map(len, c.values())), bad


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    if "--update" in argv:
        recs = load(argv[1])
        with open(argv[0], "w", encoding="utf-8") as f:
            for test in sorted(recs):
                for r in recs[test]:
                    f.write(f"{test}\t{r}\n")
        print(f"baseline {argv[0]}: {sum(map(len, recs.values()))} records from {len(recs)} tests")
        return 0
    nb, nc, bad = compare(argv[0], argv[1])
    print(f"{nb} records before, {nc} after, {len(bad)} tests differ")
    for k in bad[:20]:
        print("  ", k)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
