#!/usr/bin/env python3
"""Security gate over SARIF reports.

  gate.py check    REPORT_DIR BASELINE [--fail-on high]
  gate.py accept   REPORT_DIR BASELINE --reason "..." [--owner NAME] [--days 90]
                   [--tool TOOL] [--rule RULE] [--min-severity low]

`check` reads every *.sarif file in REPORT_DIR, gives each finding a stable
fingerprint, and splits findings into accepted (listed in BASELINE and not
expired) and new. It exits 1 if any new finding is at or above --fail-on, or if
an accepted exception has expired. It also writes REPORT_DIR/summary.md.

`accept` adds the current findings (optionally filtered) to BASELINE with a
reason, owner and expiry date, so every exception is a documented decision.
Run with `python3 -I`.
"""
import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import sys
import urllib.parse

SEVERITIES = ["info", "low", "medium", "high", "critical"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
# Tools whose findings are always treated as high, whatever level they report.
ALWAYS_HIGH = {"gitleaks"}
# Tools whose SARIF level carries no severity information: Checkov reports every
# failed check as "error" unless it has a (paid) Prisma Cloud API key.
LEVEL_OVERRIDE = {"checkov": "medium"}
GATE_FAILED = 3  # exit code for blocking findings or expired exceptions
ROOT = None  # set from --root: the scanned source tree
CWD = None   # set from --cwd: where the scanners ran (default: here)


def normalize_uri(uri):
    """Make a file location relative to the scanned tree, whatever style the
    tool used (relative to cwd, absolute, file://, or '/' meaning the root)."""
    import os
    import re
    if re.match(r"^[a-z][a-z0-9+.-]*://", uri) and not uri.startswith("file://"):
        # A URL (DAST). Error pages can leak server paths into URLs; replace the
        # machine-specific part so fingerprints match across machines and CI.
        return re.sub(r"/[^?#]*?/targets/[^/?#]+/", "/<target>/", uri, count=1)
    uri = re.sub(r"^file://", "", uri)
    # Anything under targets/<name>/ is relative to that target, wherever the
    # lab lives (this machine, a CI runner): drop the machine-specific prefix.
    m = re.search(r"(?:^|/)targets/[^/]+/(.+)$", uri)
    if m:
        return m.group(1)
    if ROOT is None or not uri:
        return uri
    p = pathlib.Path(uri)
    candidates = [p] if p.is_absolute() else [(CWD or pathlib.Path.cwd()) / p, ROOT / p]
    for c in candidates:
        try:
            return pathlib.Path(os.path.normpath(c)).relative_to(ROOT).as_posix()
        except ValueError:
            pass
    if p.is_absolute() and not p.exists():
        return uri.lstrip("/")  # e.g. grype reports "/package-lock.json"
    return uri


def normalize_rule(rule_id):
    """Semgrep prefixes local rule ids with their config path (which contains
    the home directory); keep only the rule's own id."""
    import re
    return re.sub(r"^.*?\brules\.semgrep\.", "", rule_id)


def severity(tool, rule, result):
    if tool.lower() in ALWAYS_HIGH:
        return "high"
    if tool.lower() in LEVEL_OVERRIDE:
        return LEVEL_OVERRIDE[tool.lower()]
    props = (rule or {}).get("properties", {}) or {}
    score = props.get("security-severity")
    if score is not None:
        try:
            s = float(score)
            if s >= 9.0:
                return "critical"
            if s >= 7.0:
                return "high"
            if s >= 4.0:
                return "medium"
            if s > 0:
                return "low"
            return "info"
        except ValueError:
            pass
    level = result.get("level") or ((rule or {}).get("defaultConfiguration") or {}).get("level") or "warning"
    return {"error": "high", "warning": "medium", "note": "low", "none": "info"}.get(level, "medium")


def location(result):
    locs = result.get("locations") or []
    if not locs:
        return "", None, ""
    phys = locs[0].get("physicalLocation", {}) or {}
    uri = normalize_uri((phys.get("artifactLocation") or {}).get("uri", ""))
    region = phys.get("region") or {}
    snippet = ((region.get("snippet") or {}).get("text") or "").strip()
    return uri, region.get("startLine"), snippet


# Package identity in dependency scanners' messages. Their locations are not
# enough: every Grype/OSV finding points at package-lock.json line 1 and every
# Trivy OS finding at the image, so without the package the same CVE in two
# packages (or two versions of one) would collapse into one fingerprint.
PACKAGE_PATTERNS = [
    re.compile(r"Package: (\S+)\s*\n\s*Installed Version: (\S+)"),   # Trivy
    re.compile(r"package: ([^,\s]+), version (\S+)"),                  # Grype
    re.compile(r"Package '([^']+)'"),                                   # OSV (name@version)
]


def package_of(message):
    for pat in PACKAGE_PATTERNS:
        m = pat.search(message)
        if m:
            return "@".join(g for g in m.groups() if g)
    return ""


def zap_location(uri, rule_id):
    """ZAP reports each alert on a sample of URLs that changes between crawls.
    Passive rules (ids below 20000: headers, CORS, disclosure) describe the
    site, so they are identified by host; active rules (injection and so on)
    by host and path, without the query string."""
    u = urllib.parse.urlsplit(uri)
    site = f"{u.scheme}://{u.netloc}"
    try:
        passive = int(rule_id) < 20000
    except ValueError:
        passive = False
    return site if passive else site + (u.path or "/")


def identify(tool, rule_id, res):
    """Return (fingerprint, display location) for one SARIF result."""
    uri, line, snippet = location(res)
    msg = ((res.get("message") or {}).get("text") or "")
    if tool == "ZAP":
        loc = zap_location(uri, rule_id)
        return hashlib.sha256(f"{tool}|{rule_id}|{loc}".encode()).hexdigest()[:16], loc
    # Anchor: the flagged code when the tool gives it (survives lines moving),
    # else the package for dependency findings, else the line number.
    # A redacted snippet (gitleaks --redact) is the same for every secret.
    norm = " ".join(snippet.split())
    pkg = package_of(msg)
    if norm and norm != "REDACTED":
        anchor = norm
    elif pkg:
        anchor = "pkg:" + pkg
    else:
        # Line plus column: two secrets on one line are two findings.
        locs = res.get("locations") or [{}]
        col = ((locs[0].get("physicalLocation") or {}).get("region") or {}).get("startColumn")
        anchor = f"{line}:{col}" if col and col != 1 else str(line)
    fp = hashlib.sha256(f"{tool}|{rule_id}|{uri}|{anchor}".encode()).hexdigest()[:16]
    shown = f"{uri}:{line}" if line else uri
    if pkg:
        shown += f" ({pkg})"
    return fp, shown


def iter_results(report_dir):
    """Yield (path, doc, run, result, finding) for every result in REPORT_DIR."""
    for path in sorted(pathlib.Path(report_dir).glob("*.sarif")):
        try:
            doc = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as e:
            print(f"warning: cannot read {path}: {e}", file=sys.stderr)
            continue
        for run in doc.get("runs", []):
            driver = (run.get("tool") or {}).get("driver") or {}
            tool = driver.get("name", path.stem)
            rules = {r.get("id"): r for r in driver.get("rules", []) or []}
            for res in run.get("results", []) or []:
                raw_rule_id = res.get("ruleId") or ""
                rule = rules.get(raw_rule_id)
                rule_id = normalize_rule(raw_rule_id)
                if rule is None and isinstance(res.get("ruleIndex"), int):
                    lst = driver.get("rules", []) or []
                    if res["ruleIndex"] < len(lst):
                        rule = lst[res["ruleIndex"]]
                fp, shown = identify(tool, rule_id, res)
                msg = ((res.get("message") or {}).get("text") or "").strip()
                yield path, doc, run, res, {
                    "id": fp, "tool": tool, "rule": rule_id, "location": shown,
                    "severity": severity(tool, rule, res), "message": msg.splitlines()[0][:160] if msg else "",
                }


def findings(report_dir):
    # The same finding reported twice counts once.
    uniq = {}
    for *_, f in iter_results(report_dir):
        uniq.setdefault(f["id"], f)
    return list(uniq.values())


def cmd_stamp(args):
    """Write copies of the reports into OUT_DIR in which every result carries
    the gate's fingerprint as its SARIF fingerprint ("appsecLab/v1") and
    repeated findings are dropped. DefectDojo's SARIF importer matches on that
    fingerprint, so DefectDojo and the gate agree on what "the same finding"
    is, and rewording in a scanner's database no longer opens a new finding."""
    out = pathlib.Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    docs, seen, kept, dropped = {}, set(), 0, 0
    keep = {}
    for path, doc, run, res, f in iter_results(args.report_dir):
        docs[path] = doc
        if f["id"] in seen:
            dropped += 1
            continue
        seen.add(f["id"])
        res["fingerprints"] = {"appsecLab/v1": f["id"]}
        # Show the same clean path in DefectDojo for local and CI imports
        # (not /home/runner/work/.../targets/juice-shop-src/...).
        art = ((res.get("locations") or [{}])[0].get("physicalLocation") or {}).get("artifactLocation")
        if art and art.get("uri") and not re.match(r"^https?://", art["uri"]):
            art["uri"] = normalize_uri(art["uri"]).lstrip("/")
            art.pop("uriBaseId", None)
        res.pop("partialFingerprints", None)
        keep.setdefault(id(run), []).append(res)
        kept += 1
    for path, doc in docs.items():
        for run in doc.get("runs", []):
            run["results"] = keep.get(id(run), [])
        (out / path.name).write_text(json.dumps(doc))
    print(f"Stamped {kept} findings into {out} ({dropped} repeats dropped)")
    return 0


def load_baseline(path):
    p = pathlib.Path(path)
    if not p.exists():
        return {"accepted": []}
    return json.loads(p.read_text())


def cmd_check(args):
    today = dt.date.today()
    found = findings(args.report_dir)
    base = load_baseline(args.baseline)
    accepted = {}
    expired = []
    for e in base.get("accepted", []):
        exp = e.get("expires")
        if exp and dt.date.fromisoformat(exp) < today:
            expired.append(e)
        else:
            accepted[e["id"]] = e

    new = [f for f in found if f["id"] not in accepted]
    known = [f for f in found if f["id"] in accepted]
    found_ids = {f["id"] for f in found}
    # Only tools that ran this time can tell us a finding is gone: a DAST-only
    # job must not report every accepted static finding as fixed.
    ran = {f["tool"] for f in found} | {
        ((r.get("tool") or {}).get("driver") or {}).get("name")
        for p in pathlib.Path(args.report_dir).glob("*.sarif")
        for r in json.loads(p.read_text()).get("runs", [])}
    fixed = [e for e in accepted.values() if e["id"] not in found_ids and e["tool"] in ran]
    threshold = RANK[args.fail_on]
    blocking = [f for f in new if RANK[f["severity"]] >= threshold]

    # Summary per tool and severity
    tools = sorted({f["tool"] for f in found})
    lines = ["# Security gate summary", "",
             f"Date: {today.isoformat()} · fail on: **{args.fail_on}** and above", "",
             "| Tool | " + " | ".join(SEVERITIES[::-1]) + " | new | accepted |",
             "|---|" + "---|" * (len(SEVERITIES) + 2)]
    for t in tools:
        ft = [f for f in found if f["tool"] == t]
        counts = [sum(1 for f in ft if f["severity"] == s) for s in SEVERITIES[::-1]]
        lines.append(f"| {t} | " + " | ".join(map(str, counts))
                     + f" | {sum(1 for f in ft if f['id'] not in accepted)}"
                     + f" | {sum(1 for f in ft if f['id'] in accepted)} |")
    lines += ["", f"**Blocking (new, {args.fail_on}+): {len(blocking)}** · "
              f"new below threshold: {len(new) - len(blocking)} · accepted: {len(known)} · "
              f"accepted but no longer found (fixed?): {len(fixed)} · expired exceptions: {len(expired)}", ""]
    if blocking:
        lines += ["## Blocking findings", "", "| Severity | Tool | Rule | Location | Id |", "|---|---|---|---|---|"]
        for f in sorted(blocking, key=lambda f: (-RANK[f["severity"]], f["tool"], f["location"])):
            lines.append(f"| {f['severity']} | {f['tool']} | {f['rule']} | `{f['location']}` | `{f['id']}` |")
        lines.append("")
    if expired:
        lines += ["## Expired exceptions", ""]
        lines += [f"- `{e['id']}` {e['tool']} {e['rule']} `{e['location']}` (expired {e['expires']}, owner {e.get('owner', '?')})" for e in expired]
        lines.append("")
    if fixed:
        lines += ["## Accepted findings no longer reported", "",
                  "Remove these from the baseline once you confirm the fix:", ""]
        lines += [f"- `{e['id']}` {e['tool']} {e['rule']} `{e['location']}`" for e in fixed]
        lines.append("")

    summary = "\n".join(lines)
    pathlib.Path(args.report_dir, "summary.md").write_text(summary)
    print(summary)
    if not found and not list(pathlib.Path(args.report_dir).glob("*.sarif")):
        print("No SARIF reports found: run the scans first.", file=sys.stderr)
        return 2
    # 3, not 1: callers (report-only CI) must tell "the gate found blocking
    # findings" from "something crashed", which exits 1
    return GATE_FAILED if (blocking or expired) else 0


def cmd_accept(args):
    found = findings(args.report_dir)
    base = load_baseline(args.baseline)
    have = {e["id"] for e in base.get("accepted", [])}
    expires = (dt.date.today() + dt.timedelta(days=args.days)).isoformat() if args.days else None
    added = 0
    for f in found:
        if f["id"] in have:
            continue
        if args.tool and f["tool"].lower() != args.tool.lower():
            continue
        if args.rule and f["rule"] != args.rule:
            continue
        if RANK[f["severity"]] < RANK[args.min_severity]:
            continue
        entry = {k: f[k] for k in ("id", "tool", "rule", "location", "severity")}
        entry.update({"reason": args.reason, "owner": args.owner, "accepted": dt.date.today().isoformat()})
        if expires:
            entry["expires"] = expires
        base.setdefault("accepted", []).append(entry)
        added += 1
    base["accepted"].sort(key=lambda e: (e["tool"], e["rule"], e["location"]))
    pathlib.Path(args.baseline).write_text(json.dumps(base, indent=2) + "\n")
    print(f"Accepted {added} finding(s) into {args.baseline}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("report_dir"); c.add_argument("baseline")
    c.add_argument("--fail-on", choices=SEVERITIES, default="high")
    c.add_argument("--root", help="scanned source tree, to make file paths relative")
    c.add_argument("--cwd", help="directory the scanners ran in, when it is not this one "
                     "(reports made elsewhere, e.g. /home/runner/work/<repo>/<repo> in CI)")
    a = sub.add_parser("accept")
    a.add_argument("report_dir"); a.add_argument("baseline")
    a.add_argument("--reason", required=True)
    a.add_argument("--owner", default="appsec")
    a.add_argument("--days", type=int, default=90, help="expiry in days (0 = never)")
    a.add_argument("--tool"); a.add_argument("--rule")
    a.add_argument("--min-severity", choices=SEVERITIES, default="info")
    a.add_argument("--root", help="scanned source tree, to make file paths relative")
    a.add_argument("--cwd", help="directory the scanners ran in, when it is not this one "
                     "(reports made elsewhere, e.g. /home/runner/work/<repo>/<repo> in CI)")
    st = sub.add_parser("stamp")
    st.add_argument("report_dir"); st.add_argument("out_dir")
    st.add_argument("--root", help="scanned source tree, to make file paths relative")
    st.add_argument("--cwd", help="directory the scanners ran in, when it is not this one "
                     "(reports made elsewhere, e.g. /home/runner/work/<repo>/<repo> in CI)")
    args = ap.parse_args()
    global ROOT, CWD
    if args.root:
        ROOT = pathlib.Path(args.root).resolve()
    if getattr(args, "cwd", None):
        CWD = pathlib.Path(args.cwd)
    sys.exit({"check": cmd_check, "accept": cmd_accept, "stamp": cmd_stamp}[args.cmd](args))


if __name__ == "__main__":
    main()
