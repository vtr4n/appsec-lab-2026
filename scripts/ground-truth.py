#!/usr/bin/env python3
"""Measure how many of Juice Shop's intended code-level bugs each tool found.

  ground-truth.py SRC_DIR REPORT_DIR [--slack 2]

Juice Shop marks the vulnerable lines of its code challenges with comments like
  // vuln-code-snippet vuln-line loginAdminChallenge
Each marked line is a known true positive. A tool "hits" a marked line when it
reports a finding in the same file within --slack lines. Findings far from any
marked line are not necessarily false positives (the markers cover only the
coding challenges), so this measures recall, not precision.
Run with `python3 -I`.
"""
import argparse
import json
import pathlib
import re
import sys

MARK = re.compile(r"vuln-code-snippet\s+vuln-line\s+(.+?)\s*(?:\*/|-->|$)")
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "data/static/codefixes",
             "lib/codingChallenges.ts", "test"}  # the marker parser itself; tests


def marked_lines(src):
    truth = []
    for p in src.rglob("*"):
        rel = p.relative_to(src).as_posix()
        if not p.is_file() or any(rel == d or rel.startswith(d + "/") for d in SKIP_DIRS):
            continue
        if p.suffix not in {".ts", ".js", ".html", ".yml", ".yaml", ".json", ".sol"}:
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            m = MARK.search(line)
            if m:
                truth.append({"file": rel, "line": n, "challenges": m.group(1).split()})
    return truth


def tool_hits(report_dir, src):
    hits = {}
    for path in sorted(pathlib.Path(report_dir).glob("*.sarif")):
        doc = json.loads(path.read_text())
        for run in doc.get("runs", []):
            tool = ((run.get("tool") or {}).get("driver") or {}).get("name", path.stem)
            locs = hits.setdefault(tool, [])
            for res in run.get("results", []) or []:
                for loc in res.get("locations") or []:
                    phys = loc.get("physicalLocation") or {}
                    uri = (phys.get("artifactLocation") or {}).get("uri", "")
                    line = (phys.get("region") or {}).get("startLine")
                    if not uri or not line:
                        continue
                    uri = re.sub(r"^file://", "", uri)
                    try:
                        uri = pathlib.Path(uri).resolve().relative_to(src.resolve()).as_posix() \
                            if uri.startswith("/") else uri
                    except ValueError:
                        pass
                    uri = re.sub(r"^(\./)?(targets/juice-shop-src/)?", "", uri)
                    locs.append((uri, line, res.get("ruleId", "")))
    return hits


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("src"); ap.add_argument("report_dir")
    ap.add_argument("--slack", type=int, default=2)
    a = ap.parse_args()
    src = pathlib.Path(a.src)
    truth = marked_lines(src)
    if not truth:
        print("No vuln-code-snippet markers found: is SRC_DIR a Juice Shop checkout?", file=sys.stderr)
        sys.exit(2)
    hits = tool_hits(a.report_dir, src)

    out = ["# Ground truth: Juice Shop code challenges", "",
           f"{len(truth)} marked vulnerable lines. A hit is a finding in the same file within {a.slack} lines.", "",
           "| Tool | Hits | Recall |", "|---|---|---|"]
    found_by = {i: [] for i in range(len(truth))}
    for tool, locs in sorted(hits.items()):
        n = 0
        for i, t in enumerate(truth):
            if any(u == t["file"] and abs(l - t["line"]) <= a.slack for u, l, _ in locs):
                n += 1
                found_by[i].append(tool)
        out.append(f"| {tool} | {n}/{len(truth)} | {100 * n / len(truth):.0f}% |")
    anyhit = sum(1 for v in found_by.values() if v)
    out += ["", f"**All tools together: {anyhit}/{len(truth)} ({100 * anyhit / len(truth):.0f}%)**", "",
            "## Missed by every tool", "", "| File | Line | Challenges |", "|---|---|---|"]
    for i, t in enumerate(truth):
        if not found_by[i]:
            out.append(f"| `{t['file']}` | {t['line']} | {', '.join(t['challenges'])} |")
    text = "\n".join(out) + "\n"
    pathlib.Path(a.report_dir, "ground-truth.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
