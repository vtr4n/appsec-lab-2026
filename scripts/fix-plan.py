#!/usr/bin/env python3
"""Which dependency updates would fix which known vulnerabilities.

  fix-plan.py SRC_DIR REPORT_DIR [--reuse | --apply]

--reuse renders the report again from REPORT_DIR/fix-plan.json (the saved
osv-scanner output) without running the analysis.

--apply works out only the targeted lockfile update (no relax) and writes
the verified lockfile into SRC_DIR, for each project where it fixes
something, introduces nothing and leaves package.json alone. The pull
request text goes to REPORT_DIR/fix-pr.md and a summary to fix-apply.json.
npm never runs in SRC_DIR: the lockfile is the one checked on a copy.

For each npm project in the scanned source (the root and frontend/), runs
osv-scanner's guided remediation twice:

  in-place  newer versions within the ranges package.json already allows
            (lockfile only: what Renovate's lockfile maintenance would bring)
  relax     upgrades of direct dependencies, ranked by how many
            vulnerabilities each fixes, including vulnerable transitive
            packages that only a parent upgrade removes

then works out a targeted lockfile update: re-resolve a copy of the whole
lockfile with npm, find which of the changed packages lie on a path to a
vulnerable one, and run `npm update` on just those (plus the in-place
packages) on another copy. The result is scanned again, so the report says
what the command really fixes, how many lockfile entries it changes against
a full re-resolve, and anything it would introduce. The command is then
minimised: each parent package is left out in turn (in parallel), and kept
out if the fixes stay the same.

npm only takes releases older than FIXPLAN_BEFORE_DAYS days (default 3,
0 for none; npm --before): a just-published malicious version is usually
pulled within that time.

All of this runs in parallel (both projects, every step). Downgrades that
osv-scanner proposes in-place (it counts what an older version fixes, not
what it reintroduces) are listed apart and left out of the counts.

Writes REPORT_DIR/fix-plan.md and fix-plan.json. Each change shows how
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

Development dependencies are included and labelled "dev"; FIXPLAN_DEV=0
limits the plan to production dependencies. Run with `python3 -I`.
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
from concurrent.futures import ThreadPoolExecutor

src, reports = sys.argv[1], sys.argv[2]
REUSE = "--reuse" in sys.argv[3:]
LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "scripts"))
import renovate_dashboard as rd  # noqa: E402
OSV = os.path.join(LAB, "bin", "osv-scanner")
DEV = os.environ.get("FIXPLAN_DEV", "1") != "0"
APPLY = "--apply" in sys.argv[3:]
BEFORE_DAYS = int(os.environ.get("FIXPLAN_BEFORE_DAYS", "3"))
BEFORE = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - BEFORE_DAYS * 86400))
          if BEFORE_DAYS > 0 else None)
NPM_FLAGS = ["--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"] \
    + ([f"--before={BEFORE}"] if BEFORE else [])


def progress(msg, end="\n"):
    print(msg, end=end, file=sys.stderr, flush=True)


def run_fix(project, strategy, name):
    """osv-scanner fix on a copy of PROJECT's manifest and lockfile."""
    started = time.monotonic()
    progress(f"  {name}: {strategy} started")
    with tempfile.TemporaryDirectory() as tmp:
        for f in ("package.json", "package-lock.json"):
            shutil.copy(os.path.join(project, f), tmp)
        cmd = [OSV, "fix", "-M", "package.json", "-L", "package-lock.json",
               f"--strategy={strategy}", "--format", "json"] + ([] if DEV else ["--ignore-dev"])
        r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
        if r.returncode != 0 or not r.stdout.strip():
            progress(f"  {name}: {strategy} failed")
            raise RuntimeError(f"osv-scanner fix ({strategy}) on {project}: {r.stderr.strip()[-300:]}")
        out = json.loads(r.stdout)
    fixed = {v["id"] for p in out.get("patches") or [] for v in p.get("fixed") or []}
    progress(f"  {name}: {strategy}: {len(out.get('patches') or [])} changes fixing {len(fixed)} "
             f"vulnerabilities ({took(started)})")
    return out


def took(started):
    secs = int(time.monotonic() - started)
    return f"{secs // 60} min {secs % 60} s" if secs >= 60 else f"{secs} s"


def is_downgrade(u):
    return rd.version_tuple(u["versionTo"]) < rd.version_tuple(u["versionFrom"])


# --- Targeted lockfile update -------------------------------------------------

def lock_packages(path):
    return json.load(open(path)).get("packages") or {}


def pkg_name(path):
    """node_modules/a/node_modules/@s/b -> @s/b"""
    return path.rsplit("node_modules/", 1)[-1]


def parents_of(pkgs):
    """{path: {paths that depend on it}}, resolved as Node does: a dependency
    of P is the nearest node_modules/<name> from P up to the root."""
    up = {}
    for path, e in pkgs.items():
        deps = {**(e.get("dependencies") or {}), **(e.get("optionalDependencies") or {}),
                **(e.get("peerDependencies") or {}), **(e.get("devDependencies") or {})}  # dev: the root's
        for d in deps:
            base = path
            while True:
                cand = f"{base}/node_modules/{d}" if base else f"node_modules/{d}"
                if cand in pkgs:
                    up.setdefault(cand, set()).add(path)
                    break
                if not base:
                    break
                i = base.rfind("node_modules/")
                base = base[:i].rstrip("/") if i > 0 else ""
    return up


def scan(lockfile):
    """{advisory id: {(name, version)}} from osv-scanner on one lockfile."""
    r = subprocess.run([OSV, "scan", "source", "-L", lockfile, "--format", "json"],
                       capture_output=True, text=True)
    if r.returncode not in (0, 1) or not r.stdout.strip():
        raise RuntimeError(f"osv-scanner scan {lockfile}: {r.stderr.strip()[-300:]}")
    found = {}
    for res in json.loads(r.stdout).get("results") or []:
        for p in res.get("packages") or []:
            for v in p.get("vulnerabilities") or []:
                found.setdefault(v["id"], set()).add((p["package"]["name"], p["package"]["version"]))
    return found


def dev_only(pkgs, name, version):
    """Is every installed copy of NAME@VERSION a development dependency?"""
    copies = [e for k, e in pkgs.items() if k and pkg_name(k) == name and e.get("version") == version]
    return bool(copies) and all(e.get("dev") for e in copies)


def keep(found, pkgs):
    """FOUND without vulnerabilities only in development dependencies, unless DEV."""
    if DEV:
        return found
    return {i: s for i, s in found.items() if not all(dev_only(pkgs, n, v) for n, v in s)}


def npm(args, cwd):
    r = subprocess.run(["npm", *args, *NPM_FLAGS], cwd=cwd, capture_output=True, text=True, timeout=1800)
    if r.returncode != 0:
        raise RuntimeError(f"npm {' '.join(args[:3])}: {r.stderr.strip()[-300:]}")


def changed_entries(a, b):
    """Lockfile entries added, removed or at another version."""
    return sum(1 for k in set(a) | set(b) if k and (a.get(k) or {}).get("version") != (b.get(k) or {}).get("version"))


def try_update(project, names):
    """`npm update NAMES` on a copy of PROJECT: (lockfile packages, scan,
    package.json after, lockfile text)."""
    with tempfile.TemporaryDirectory() as tmp:
        for f in ("package.json", "package-lock.json"):
            shutil.copy(os.path.join(project, f), tmp)
        if names:
            npm(["update", *sorted(names)], tmp)
        path = os.path.join(tmp, "package-lock.json")
        pkgs = lock_packages(path)
        return pkgs, keep(scan(path), pkgs), json.load(open(os.path.join(tmp, "package.json"))), open(path).read()


def targeted(project, name, inplace):
    """The smallest `npm update` found that fixes what in-place and a full
    re-resolve fix, verified by scanning its result."""
    started = time.monotonic()
    progress(f"  {name}: targeted update started")
    cur_path = os.path.join(project, "package-lock.json")
    cur = lock_packages(cur_path)
    before = keep(scan(cur_path), cur)
    pj_before = json.load(open(os.path.join(project, "package.json")))
    with tempfile.TemporaryDirectory() as full_dir:
        # 1. Re-resolve everything (what Renovate's lockfile maintenance does)
        shutil.copy(os.path.join(project, "package.json"), full_dir)
        npm(["install"], full_dir)
        full_path = os.path.join(full_dir, "package-lock.json")
        full = lock_packages(full_path)
        resolved = keep(scan(full_path), full)
    # 2. What to fix: in-place updates (no downgrades) and what re-resolving fixes
    ip_names = {u["name"] for p in inplace.get("patches") or [] for u in p.get("packageUpdates") or []
                if not is_downgrade(u)}
    ip_ids = {i for p in inplace.get("patches") or []
              if not any(is_downgrade(u) for u in p.get("packageUpdates") or [])
              for i in ids(p)}
    goal = (set(before) - set(resolved)) | (ip_ids & set(before))
    # 3. Packages on a path from the root to a vulnerable copy that re-resolving changes
    vulnerable = {(n, v) for i in goal for n, v in before[i]}
    up = parents_of(cur)
    todo = [k for k, e in cur.items() if k and (pkg_name(k), e.get("version")) in vulnerable]
    seen = set(todo)
    while todo:
        for parent in up.get(todo.pop(), ()):
            if parent and parent not in seen:
                seen.add(parent)
                todo.append(parent)
    versions = lambda pk, n: {e.get("version") for k, e in pk.items() if k and pkg_name(k) == n}
    must = ip_names | {n for n, _ in vulnerable}
    parents = {pkg_name(k) for k in seen if versions(cur, pkg_name(k)) != versions(full, pkg_name(k))} - must
    names = must | parents
    if not goal:
        tgt, after, pj_after, text = cur, before, pj_before, open(cur_path).read()
    else:
        # 4. Apply on a copy and verify
        tgt, after, pj_after, text = try_update(project, names)
        fixed = set(before) - set(after)
        # 5. Minimise: leave each parent out in turn; keep it out if the fixes stay
        def without(n):
            try:
                _, a, _, _ = try_update(project, names - {n})
                return n if fixed <= set(before) - set(a) and not set(a) - set(before) else None
            except Exception:
                return None
        with ThreadPoolExecutor(max_workers=4) as pool:
            drop = {n for n in pool.map(without, sorted(parents)) if n}
        if drop:
            trial = try_update(project, names - drop)
            if fixed <= set(before) - set(trial[1]) and not set(trial[1]) - set(before):
                names -= drop
                tgt, after, pj_after, text = trial
            else:  # parents that are only optional together: fall back to one at a time
                for n in sorted(drop):
                    trial = try_update(project, names - {n})
                    if fixed <= set(before) - set(trial[1]) and not set(trial[1]) - set(before):
                        names -= {n}
                        tgt, after, pj_after, text = trial
    ranges = sorted(f"{n}: {pj_before[k][n]} → {(pj_after.get(k) or {}).get(n)}"
                    for k in ("dependencies", "devDependencies", "optionalDependencies")
                    for n in (pj_before.get(k) or {}) if (pj_after.get(k) or {}).get(n) != pj_before[k][n])
    out = {
        "names": sorted(names),
        "goal": sorted(goal),
        "fixed": sorted(set(before) - set(after)),
        "fixed_packages": {i: sorted(f"{n} {v}" for n, v in before[i]) for i in set(before) - set(after)},
        "introduced": sorted(set(after) - set(before)),
        "missed": sorted(goal - (set(before) - set(after))),
        "changed": changed_entries(cur, tgt),
        "changed_full": changed_entries(cur, full),
        "full_fixed": sorted(set(before) - set(resolved)),
        "ranges": ranges,
        "before": BEFORE,
        "_lockfile": text,
    }
    progress(f"  {name}: targeted update: {len(out['names'])} packages fix {len(out['fixed'])} "
             f"vulnerabilities, {out['changed']} lockfile entries ({took(started)})")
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
    """The application's repository and branch (tools/app), its dashboard
    entries and a reader for its current package.json files; None offline."""
    conf = dict(re.findall(r"^([A-Z_]+)=(\S+)", open(os.path.join(LAB, "tools", "app")).read(), re.M))
    repo, branch = conf["APP_REPO"], conf["APP_BRANCH"]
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


def apply(projects):
    """Targeted update only, written into the checkout; pull request text."""
    def one(rel, project):
        name = rel or "root"
        return name, targeted(project, name, run_fix(project, "in-place", name))
    with ThreadPoolExecutor(max_workers=len(projects)) as pool:
        done = dict(pool.map(lambda a: one(*a), projects))
    summary, body = {}, []
    for rel, project in projects:
        name, t = rel or "root", done[rel or "root"]
        where = f"`{rel}/package-lock.json`" if rel else "`package-lock.json`"
        if not t["fixed"]:
            summary[name] = {"applied": False, "reason": "nothing to fix within the current ranges"}
            continue
        if t["introduced"] or t["ranges"]:
            reason = ("it would introduce " + ", ".join(t["introduced"])) if t["introduced"] else \
                     ("npm would change package.json: " + "; ".join(t["ranges"]))
            summary[name] = {"applied": False, "reason": reason}
            body += [f"### {where}: not changed", "", f"Skipped: {reason}.", ""]
            continue
        open(os.path.join(project, "package-lock.json"), "w").write(t["_lockfile"])
        summary[name] = {"applied": True, "fixed": t["fixed"], "changed": t["changed"], "names": t["names"]}
        cd = f"cd {rel} && " if rel else ""
        body += [f"### {where}", "",
                 f"Fixes {len(t['fixed'])} known vulnerabilities and changes {t['changed']} lockfile entries "
                 f"(re-resolving the whole lockfile would change {t['changed_full']}). Produced with:", "",
                 "```sh",
                 f"{cd}npm update {' '.join(t['names'])} --package-lock-only --ignore-scripts"
                 + (f" --before={t['before']}" if t.get("before") else ""),
                 "```", "",
                 "| Advisory | Package |", "|---|---|"]
        body += [f"| {advisory_link(i)} | {', '.join(t['fixed_packages'][i])} |" for i in t["fixed"]] + [""]
        if t["missed"]:
            body += ["Only a full re-resolve fixes: " + " ".join(advisory_link(i) for i in t["missed"]), ""]
    applied = [n for n, v in summary.items() if v.get("applied")]
    head = ["Lockfile-only updates that fix known vulnerabilities, within the ranges `package.json` "
            "already allows: no `package.json` change, nothing installed, no package script run. "
            "Each lockfile was produced on a copy and scanned again with osv-scanner: it fixes what is "
            "listed and introduces no known vulnerability."
            + (f" Only releases published before {BEFORE[:10]} were used." if BEFORE else ""), "",
            "Generated by the AppSec lab's fix plan (`./lab fixplan --apply`). Review and merge as any "
            "dependency update: the tests and the AppSec scan run on this pull request.", ""]
    open(os.path.join(reports, "fix-pr.md"), "w").write("\n".join(head + body))
    json.dump(summary, open(os.path.join(reports, "fix-apply.json"), "w"), indent=1)
    print(f"Applied to: {', '.join(applied) or 'nothing'}")
    for n, v in summary.items():
        if not v.get("applied"):
            print(f"  {n}: {v['reason']}")


def main():
    projects = [(rel, os.path.join(src, rel)) for rel in ("", "frontend")
                if os.path.exists(os.path.join(src, rel, "package-lock.json"))]
    if APPLY:
        return apply(projects)
    gate = gate_findings()
    fork = fork_context()
    saved = json.load(open(os.path.join(reports, "fix-plan.json"))) if REUSE else {}
    results = {}
    if not REUSE:
        def pipeline(project, name):
            inplace = run_fix(project, "in-place", name)
            try:
                return inplace, targeted(project, name, inplace)
            except Exception as e:  # npm or network: the rest of the plan still stands
                progress(f"  {name}: targeted update failed: {e}")
                return inplace, {"error": str(e)}
        with ThreadPoolExecutor(max_workers=2 * len(projects)) as pool:
            jobs = {rel or "root": (pool.submit(pipeline, project, rel or "root"),
                                    pool.submit(run_fix, project, "relax", rel or "root"))
                    for rel, project in projects}
            for name, (pipe, relax) in jobs.items():
                inplace, tgt = pipe.result()
                results[name] = (inplace, relax.result(), tgt)
    plan, md = {}, ["# Fix plan", "",
                    "Which dependency updates would fix the known vulnerabilities (osv-scanner guided remediation"
                    f"; {'all' if DEV else 'production'} dependencies). Nothing is applied: this is advice for"
                    " which Renovate updates to approve, or what to change by hand.", ""]
    for rel, project in projects:
        name = rel or "root"
        if REUSE:
            if name not in saved:
                continue
            inplace, relax, tgt = saved[name]["in_place"], saved[name]["relax"], saved[name].get("targeted") or {}
        else:
            inplace, relax, tgt = results[name]
        direct = direct_deps(project)
        pj = json.load(open(os.path.join(project, "package.json")))
        lock = lock_packages(os.path.join(project, "package-lock.json"))
        scope = lambda n, v: "dev" if dev_only(lock, n, v) else "production"
        vulns = {v["id"]: v for v in relax.get("vulnerabilities") or []}
        fixed_any = set()
        md += [f"## {name} (`{rel + '/' if rel else ''}package.json`)", "",
               f"{len(vulns)} known vulnerabilities.", ""]

        # in-place: one patch per package, all within the existing ranges.
        # A downgrade "fixes" the advisories of the newer version only: apart.
        patches = inplace.get("patches") or []
        down = [p for p in patches if any(is_downgrade(u) for u in p.get("packageUpdates") or [])]
        patches = [p for p in patches if p not in down]
        ip_ids = sorted({i for p in patches for i in ids(p)})
        ups = [u for p in patches for u in p.get("packageUpdates") or []]
        fixed_any |= set(ip_ids)
        md += ["### Within the current ranges (lockfile only)", "",
               f"{len(ups)} package updates fix {len(ip_ids)} vulnerabilities, "
               f"{sum(gate.get(i, 0) for i in ip_ids)} gate findings. Renovate's lockfile maintenance would "
               "bring these (and every other in-range update).", ""]
        if ups:
            # "Direct" from package.json: osv-scanner's own "transitive" flag is
            # set for direct dependencies too when only the lockfile changes
            md += ["| Package | From | To | Dependency | Scope |", "|---|---|---|---|---|"]
            md += [f"| {u['name']} | {u['versionFrom']} | {u['versionTo']} | {'direct' if direct.get(u['name']) == u['versionFrom'] else 'transitive'} | {scope(u['name'], u['versionFrom'])} |"
                   for u in sorted(ups, key=lambda u: u["name"])]
            md += [""]
        if down:
            md += ["Left out, downgrades: osv-scanner counts the advisories of the newer version that an older "
                   "one avoids, not those the older version reintroduces.", ""]
            md += [f"- {u['name']} {u['versionFrom']} → {u['versionTo']}: avoids "
                   f"{' '.join(advisory_link(i) for i in ids(p))}"
                   for p in down for u in p.get("packageUpdates") or []] + [""]

        # targeted lockfile update: the fixes of in-place and of a full re-resolve, in one command
        md += ["### Targeted lockfile update", ""]
        cd = f"cd {rel} && " if rel else ""
        if tgt.get("error"):
            md += [f"Not available this run: {tgt['error']}", ""]
        elif not tgt:
            md += ["Not available (plan saved before this step existed).", ""]
        elif not tgt["goal"]:
            md += ["Nothing to fix within the current ranges.", ""]
        else:
            fixed_any |= set(tgt["fixed"])
            md += [f"`{cd}npm update {' '.join(tgt['names'])} --package-lock-only --ignore-scripts"
                   + (f" --before={tgt['before']}" if tgt.get("before") else "") + "`", "",
                   f"Fixes {len(tgt['fixed'])} vulnerabilities ({sum(gate.get(i, 0) for i in tgt['fixed'])} gate "
                   f"findings), checked by scanning the result, and changes {tgt['changed']} lockfile entries. "
                   f"Re-resolving the whole lockfile (Renovate's lockfile maintenance) fixes "
                   f"{len(tgt['full_fixed'])} and changes {tgt['changed_full']}."
                   + (f" Both only use releases published before {tgt['before'][:10]} (npm `--before`)." if tgt.get("before") else ""), ""]
            if tgt["missed"]:
                md += [f"Not reached by the command (a full re-resolve fixes them): "
                       f"{' '.join(advisory_link(i) for i in tgt['missed'])}", ""]
            if tgt["introduced"]:
                md += [f"**Introduces** {' '.join(advisory_link(i) for i in tgt['introduced'])}: review before applying.", ""]
            if tgt["ranges"]:
                md += ["It also raises these `package.json` ranges (npm update saves the versions it installs): "
                       + "; ".join(tgt["ranges"]), ""]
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
                                + (" (dev)" if u["name"] in (pj.get("devDependencies") or {}) else "")
                                + (" (**downgrade**)" if is_downgrade(u) else "")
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
        pk = lambda i: ", ".join(sorted({f"{p['name']} {p['version']}"
                                         + (" (dev)" if scope(p["name"], p["version"]) == "dev" else "")
                                         for p in vulns[i].get("packages") or []}))
        md += ["### Not fixed by any update", "",
               f"{len(rest)} vulnerabilities: no fixed version is reachable through an update (needs an `overrides`"
               " entry, a replacement, or a risk decision).", ""]
        md += [f"- {advisory_link(i)}: {pk(i)}" for i in rest] + [""]
        plan[name] = {"vulnerabilities": len(vulns), "in_place": inplace, "relax": relax, "targeted": tgt,
                      "not_fixed": rest}

    for v in plan.values():
        (v.get("targeted") or {}).pop("_lockfile", None)
    json.dump(plan, open(os.path.join(reports, "fix-plan.json"), "w"), indent=1)
    open(os.path.join(reports, "fix-plan.md"), "w").write("\n".join(md))
    print("\n".join(md))


if __name__ == "__main__":
    main()
