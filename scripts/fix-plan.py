#!/usr/bin/env python3
"""Which dependency updates would fix which known vulnerabilities.

  fix-plan.py SRC_DIR REPORT_DIR [--reuse]

--reuse renders the report again from REPORT_DIR/fix-plan.json (the saved
osv-scanner output) without running the analysis.

For each npm project in the scanned source (the root and frontend/), runs
osv-scanner's guided remediation twice:

  in-place  newer versions within the ranges package.json already allows
            (lockfile only: what Renovate's lockfile maintenance would bring)
  relax     upgrades of direct dependencies, ranked by how many
            vulnerabilities each fixes, including vulnerable transitive
            packages that only a parent upgrade removes

and writes REPORT_DIR/fix-plan.md and fix-plan.json. Each change shows how
many of the gate's findings (Grype's report) it would close. Nothing is
applied to the target: `osv-scanner fix` rewrites the files it is given, so
it only ever sees copies of package.json and package-lock.json in an empty
directory (not the project's .npmrc, which could point npm at another
registry). It resolves versions with `npm install --package-lock-only
--ignore-scripts`: nothing is installed and no package script runs.

Each upgrade is matched to the Juice Shop fork's Renovate Dependency
Dashboard (scripts/renovate_dashboard.py): which box to tick for it, whether
a pull request is already open, or whether the fork's current branch already
has it (the lab's pinned source can lag behind). A "Ready to approve" line
lists the boxes to tick. Reading only: nothing is ticked.

Production dependencies only, unless FIXPLAN_DEV=1. Run with `python3 -I`.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

src, reports = sys.argv[1], sys.argv[2]
REUSE = "--reuse" in sys.argv[3:]
LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "scripts"))
import renovate_dashboard as rd  # noqa: E402
OSV = os.path.join(LAB, "bin", "osv-scanner")
DEV = os.environ.get("FIXPLAN_DEV") == "1"


def progress(msg, end="\n"):
    print(msg, end=end, file=sys.stderr, flush=True)


def run_fix(project, strategy, name):
    """osv-scanner fix on a copy of PROJECT's manifest and lockfile."""
    started = time.monotonic()
    progress(f"  {name}: {strategy}…", end=" ")
    with tempfile.TemporaryDirectory() as tmp:
        for f in ("package.json", "package-lock.json"):
            shutil.copy(os.path.join(project, f), tmp)
        cmd = [OSV, "fix", "-M", "package.json", "-L", "package-lock.json",
               f"--strategy={strategy}", "--format", "json"] + ([] if DEV else ["--ignore-dev"])
        r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
        if r.returncode != 0 or not r.stdout.strip():
            progress("failed")
            raise RuntimeError(f"osv-scanner fix ({strategy}) on {project}: {r.stderr.strip()[-300:]}")
        out = json.loads(r.stdout)
    fixed = {v["id"] for p in out.get("patches") or [] for v in p.get("fixed") or []}
    secs = int(time.monotonic() - started)
    progress(f"{len(out.get('patches') or [])} changes fixing {len(fixed)} vulnerabilities "
             f"({secs // 60} min {secs % 60} s)" if secs >= 60 else
             f"{len(out.get('patches') or [])} changes fixing {len(fixed)} vulnerabilities ({secs} s)")
    return out


def gate_findings():
    """{advisory id: number of Grype findings} from the last scan."""
    counts = {}
    path = os.path.join(reports, "grype.sarif")
    if os.path.exists(path):
        for run in json.load(open(path)).get("runs", []):
            for res in run.get("results", []):
                m = re.match(r"(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d+)", res.get("ruleId", ""))
                if m:
                    counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    return counts


def direct_deps(project):
    """{name: version} of PROJECT's direct dependencies: named in package.json,
    at the version installed at the top level (node_modules/<name>); nested
    copies of the same package are transitive."""
    pj = json.load(open(os.path.join(project, "package.json")))
    lock = json.load(open(os.path.join(project, "package-lock.json"))).get("packages") or {}
    names = {n for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
             for n in (pj.get(k) or {})}
    return {n: (lock.get(f"node_modules/{n}") or {}).get("version") for n in names}


def fork_context():
    """The fork's repository and branch (tools/target-src), its dashboard
    entries and a reader for its current package.json files; None offline."""
    text = open(os.path.join(LAB, "tools", "target-src")).read()
    repo = re.search(r"JUICE_SHOP_SRC_REPO=https://github.com/(\S+?)(?:\.git)?$", text, re.M).group(1)
    branch = re.search(r"# renovate: .* branch=(\S+)", text).group(1)
    token = os.environ.get("GITHUB_TOKEN")
    token_file = os.environ.get("GITHUB_TOKEN_FILE", os.path.expanduser("~/.config/appsec-lab/github-token"))
    if not token and os.path.exists(token_file):
        token = open(token_file).read().strip()
    try:
        issue = rd.find_dashboard(repo, token)
        entries = rd.parse(issue["body"]) if issue else []
        cache = {}

        def installed(rel):
            """{name: version} at the top level of the fork's lockfile, now."""
            if rel not in cache:
                url = f"https://raw.githubusercontent.com/{repo}/{branch}/{rel + '/' if rel else ''}package-lock.json"
                with urllib.request.urlopen(url, timeout=60) as r:
                    lock = json.load(r).get("packages") or {}
                cache[rel] = {k[len("node_modules/"):]: v.get("version") for k, v in lock.items()
                              if k.startswith("node_modules/") and "/node_modules/" not in k}
            return cache[rel]
        return {"repo": repo, "branch": branch, "issue": issue, "entries": entries, "installed": installed}
    except Exception as e:  # network, rate limit...
        progress(f"  (Renovate dashboard not available: {e})")
        return None


def renovate_status(update, rel, fork):
    """(cell text, branch to approve or None) for one plan update."""
    if fork is None:
        return "dashboard not available", None
    # What the fork installs now (its lockfile), not its package.json range:
    # "^21.0.0" may well be 21.3.4 already
    try:
        now = fork["installed"](rel).get(update["name"])
    except Exception:
        now = None
    if now and rd.version_tuple(now) >= rd.version_tuple(update["versionTo"]):
        lock = f"https://github.com/{fork['repo']}/blob/{fork['branch']}/{rel + '/' if rel else ''}package-lock.json"
        return f"already in the fork ([{fork['branch']}]({lock}) installs {now})", None
    entry = rd.match(update, fork["entries"])
    if not entry:
        return "no matching dashboard entry", None
    todo = entry["branch"] if entry["action"] == "approve-branch" and not entry["ticked"] and not entry["pr"] else None
    url = fork["issue"]["html_url"] if fork.get("issue") else None
    return rd.describe(entry, fork["repo"], url), todo


def advisory_link(i):
    """Markdown link to an advisory's page (GitHub for GHSA, OSV otherwise)."""
    url = f"https://github.com/advisories/{i}" if i.startswith("GHSA-") else f"https://osv.dev/vulnerability/{i}"
    return f"[{i}]({url})"


def ids(patch):
    return sorted({v["id"] for v in patch.get("fixed") or []})


def main():
    gate = gate_findings()
    fork = fork_context()
    saved = json.load(open(os.path.join(reports, "fix-plan.json"))) if REUSE else {}
    plan, md = {}, ["# Fix plan", "",
                    "Which dependency updates would fix the known vulnerabilities (osv-scanner guided remediation"
                    f"; {'all' if DEV else 'production'} dependencies). Nothing is applied: this is advice for"
                    " which Renovate updates to approve, or what to change by hand.", ""]
    for rel in ("", "frontend"):
        project = os.path.join(src, rel)
        if not os.path.exists(os.path.join(project, "package-lock.json")):
            continue
        name = rel or "root"
        if REUSE:
            if name not in saved:
                continue
            inplace, relax = saved[name]["in_place"], saved[name]["relax"]
        else:
            inplace, relax = run_fix(project, "in-place", name), run_fix(project, "relax", name)
        direct = direct_deps(project)
        vulns = {v["id"]: v for v in relax.get("vulnerabilities") or []}
        fixed_any = set()
        md += [f"## {name} (`{rel + '/' if rel else ''}package.json`)", "",
               f"{len(vulns)} known vulnerabilities.", ""]

        # in-place: one patch per package, all within the existing ranges
        ip_ids = sorted({i for p in inplace.get("patches") or [] for i in ids(p)})
        ups = [u for p in inplace.get("patches") or [] for u in p.get("packageUpdates") or []]
        fixed_any |= set(ip_ids)
        md += ["### Within the current ranges (lockfile only)", "",
               f"{len(ups)} package updates fix {len(ip_ids)} vulnerabilities, "
               f"{sum(gate.get(i, 0) for i in ip_ids)} gate findings. Renovate's lockfile maintenance would "
               "bring these (and every other in-range update).", ""]
        if ups:
            # "Direct" from package.json: osv-scanner's own "transitive" flag is
            # set for direct dependencies too when only the lockfile changes
            md += ["| Package | From | To | Dependency |", "|---|---|---|---|"]
            md += [f"| {u['name']} | {u['versionFrom']} | {u['versionTo']} | {'direct' if direct.get(u['name']) == u['versionFrom'] else 'transitive'} |"
                   for u in sorted(ups, key=lambda u: u["name"])]
            md += [""]

        # relax: direct dependency upgrades, ranked
        md += ["### Upgrades of direct dependencies, ranked", ""]
        if relax.get("patches"):
            md += ["| Change | Fixes | Gate findings | Renovate | Advisories |", "|---|---|---|---|---|"]
        else:
            md += ["No changes."]
        to_approve = []
        for p in relax.get("patches") or []:
            fx = ids(p)
            fixed_any |= set(fx)
            updates = p.get("packageUpdates") or []
            changes = ", ".join(f"`{u['name']}` {u['versionFrom']} → {u['versionTo']}"
                                for u in updates) or "re-resolve the lockfile (no `package.json` change)"
            if updates:
                cells = []
                for u in updates:
                    cell, todo = renovate_status(u, rel, fork)
                    cells.append(cell if len(updates) == 1 else f"{u['name']}: {cell}")
                    if todo and todo not in [t for t, _ in to_approve]:
                        to_approve.append((todo, len(fx)))
                renovate = "<br>".join(cells)
            else:
                lfm = [e for e in (fork or {}).get("entries", []) if "lock-file-maintenance" in e["branch"]]
                renovate = (rd.describe(lfm[0], fork["repo"], fork["issue"]["html_url"] if fork.get("issue") else None)
                            if lfm else "lockfile maintenance is not enabled")
            md += [f"| {changes} | {len(fx)} | {sum(gate.get(i, 0) for i in fx)} | {renovate} | "
                   f"{' '.join(advisory_link(i) for i in fx[:6])}{' …' if len(fx) > 6 else ''} |"]
        md += [""]
        if fork and fork.get("issue"):
            md += [f"Ready to approve on the [Dependency Dashboard]({fork['issue']['html_url']}): "
                   + (", ".join(f"`{b}` ({n} fix{'es' if n != 1 else ''})" for b, n in to_approve) if to_approve else "nothing"), ""]

        rest = sorted(set(vulns) - fixed_any)
        pk = lambda i: ", ".join(sorted({f"{p['name']} {p['version']}" for p in vulns[i].get("packages") or []}))
        md += ["### Not fixed by any update", "",
               f"{len(rest)} vulnerabilities: no fixed version is reachable through an update (needs an `overrides`"
               " entry, a replacement, or a risk decision).", ""]
        md += [f"- {advisory_link(i)}: {pk(i)}" for i in rest] + [""]
        plan[name] = {"vulnerabilities": len(vulns), "in_place": inplace, "relax": relax, "not_fixed": rest}

    json.dump(plan, open(os.path.join(reports, "fix-plan.json"), "w"), indent=1)
    open(os.path.join(reports, "fix-plan.md"), "w").write("\n".join(md))
    print("\n".join(md))


if __name__ == "__main__":
    main()
