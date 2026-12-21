"""Report production Rust line coverage from an LLVM LCOV export. Python 3.9+."""
import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def product_lines():
    # Only two entire source modules are test programs. Inline test modules
    # follow production code. Never skip a later production function silently.
    result = {}
    for file in sorted((ROOT / "src").rglob("*.rs")):
        name = str(file.relative_to(ROOT))
        if name in {"src/preview.rs", "src/desktop_tests.rs"}:
            continue
        text = file.read_text()
        production, _, tests = text.partition("\n#[cfg(test)]")
        if re.search(r"^(?:pub(?:\(.+\))? )?(?:async )?(?:fn|impl|struct|enum|trait) ", tests, re.M):
            raise ValueError(f"production code follows tests in {name}")
        result[name] = production.splitlines()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lcov", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args()
    sources = product_lines()
    hits = defaultdict(dict)
    for section in args.lcov.read_text().split("end_of_record"):
        origin = re.search(r"^SF:(.+)$", section, re.M)
        if not origin:
            continue
        path = (ROOT / origin[1]).resolve()
        if not path.is_relative_to(ROOT):
            continue
        name = str(path.relative_to(ROOT))
        if name not in sources:
            continue
        for number, count in re.findall(r"^DA:(\d+),(\d+)", section, re.M):
            line = int(number)
            if line <= len(sources[name]):
                hits[name][line] = max(hits[name].get(line, 0), int(count))
    missing = sources.keys() - hits.keys()
    if missing:
        raise ValueError(f"no coverage record for {sorted(missing)}")
    detail = {f: [sum(v > 0 for v in h.values()), len(h)] for f, h in sorted(hits.items())}
    covered, total = map(sum, zip(*detail.values()))
    args.output.mkdir(exist_ok=True, parents=True)
    report = dict(lines=total, hits=covered, by_file=detail)
    (args.output / "coverage.json").write_text(json.dumps(report, indent=2) + "\n")
    with (args.output / "uncovered.csv").open("w", newline="") as fp:
        writer = csv.writer(fp)
        writer.writerow(["file", "line", "code"])
        for file in sorted(hits):
            for n, count in sorted(hits[file].items()):
                if not count:
                    writer.writerow([file, n, sources[file][n-1].strip()])
    print(f"{covered}/{total} production lines ({covered/total:.3%})")
    for name,(shown, size) in detail.items():
        if shown < size:
            print(f"{name}  {size-shown} missed")
    if args.require_complete and covered != total:
        raise SystemExit("some production lines did not run")


if __name__ == "__main__":
    main()
