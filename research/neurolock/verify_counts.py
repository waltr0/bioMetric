"""Verify the local result tables using only the Python standard library."""

import csv
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def rows(name: str) -> list[dict[str, str]]:
    with (HERE / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def check(condition: bool) -> None:
    if not condition:
        raise ValueError("Unexpected study data. Check the tables against the source.")


for entry in (HERE / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
    digest, name = entry.split("  ")
    data = (HERE / name).read_bytes().replace(b"\r\n", b"\n")
    check(hashlib.sha256(data).hexdigest() == digest)

folds = rows("folds.csv")
check(len(folds) == 27 and all(int(r["targets"]) == 17 for r in folds))
for method, expected in (("frozen", 7.16), ("refresh", 6.25), ("gated", 6.08)):
    subset = [r for r in folds if r["method"] == method]
    check({(r["seed"], r["fold"]) for r in subset} ==
          {(s, f) for s in ("11", "43", "79") for f in ("0", "1", "2")})
    check(round(sum(float(r["eer"]) for r in subset) / 9, 2) == expected)
gated = [r for r in folds if r["method"] == "gated"]
check(round(sum(float(r["frr"]) for r in gated) / 9, 2) == 28.45)
check(all(float(r["default8_owner"]) == 100 for r in gated))
print("51 typists | 7.16% frozen | 6.25% refresh | 6.08% gated | 100% lockouts at 8 s")
