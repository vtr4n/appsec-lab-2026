"""Match fix-plan changes to the updates on a Renovate Dependency Dashboard.

Used by fix-plan.py. The dashboard is the "Dependency Dashboard" issue that
renovate[bot] keeps open in the repository it manages: one line per update,

  - [ ] <!-- approve-branch=renovate/sqlite3-6.x -->Update dependency sqlite3 to v6
  - [ ] <!-- approve-branch=renovate/pdfkit-0.x -->Update dependency pdfkit to ^0.21.0 (`pdfkit`, `@types/pdfkit`)

under a heading that gives its state (Pending Approval, Open, Awaiting
Schedule...). Reading only: nothing is ticked here.
"""
import json
import re
import urllib.request

ENTRY = re.compile(r"^ - \[(?P<ticked>[ xX])\] <!-- (?P<action>[\w-]+)=(?P<branch>[^ ]+) -->(?P<text>.*)$")
TARGET = re.compile(r"\bto (?:v)?(?P<target>[\^~]?\d[\w.+-]*)")


def github_get(path, token=None):
    req = urllib.request.Request(f"https://api.github.com/{path}",
                                 headers={"Accept": "application/vnd.github+json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def find_dashboard(repo, token=None):
    """The open Dependency Dashboard issue of REPO ("owner/name"), or None."""
    for issue in github_get(f"repos/{repo}/issues?state=open&creator=renovate%5Bbot%5D&per_page=50", token):
        if "pull_request" not in issue and issue["title"].strip() == "Dependency Dashboard":
            return issue
    return None


def parse(body):
    """Entries of a dashboard body: section, ticked, action, branch, title,
    packages, target, pull request number."""
    entries, section = [], ""
    for line in (body or "").splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        m = ENTRY.match(line)
        if not m:
            continue
        text = m["text"]
        pr = re.search(r"\]\(\.\./pull/(\d+)\)", text)
        title = re.sub(r"^\[(.*?)\]\(\.\./pull/\d+\)", r"\1", text).strip()
        listed = re.findall(r"`([^`]+)`", title[title.rfind("("):]) if title.endswith(")") else []
        named = re.match(r"(?:Update|Pin|Replace) dependency (\S+)", title)
        packages = set(listed) | ({named.group(1)} if named else set())
        target = TARGET.search(title)
        entries.append({"section": section, "ticked": m["ticked"] != " ", "action": m["action"],
                        "branch": m["branch"], "title": title, "packages": packages,
                        "target": target.group("target") if target else None,
                        "pr": int(pr.group(1)) if pr else None})
    return entries


def version_tuple(v):
    """'^6.0.1' -> (6, 0, 1); 'v6' -> (6,); '0.21.0' -> (0, 21, 0)."""
    nums = re.findall(r"\d+", (v or "").lstrip("^~v").split("-")[0])
    return tuple(int(n) for n in nums[:3])


def covers(entry_target, needed):
    """Does an update to ENTRY_TARGET reach version NEEDED (the plan's minimum)?

    Renovate writes targets as a bare major ("v6": the newest 6.x), a range
    ("^0.15.0", "~1.2.0": the newest release the range allows) or a version
    ("1.12.1"). A range covers the fix when the fix is in the line it allows
    (caret: same major, or same minor for 0.x; tilde: same minor) or a newer
    line; a version must be at least the fix."""
    e, n = version_tuple(entry_target), version_tuple(needed)
    if not e or not n:
        return False
    target = (entry_target or "").lstrip("v")
    if len(e) == 1:                                   # "v6": newest 6.x
        return e[0] >= n[0]
    if target.startswith("^"):
        width = 2 if e[0] == 0 else 1                 # 0.x: the minor is breaking
        return e[:width] >= n[:width]
    if target.startswith("~"):
        return e[:2] >= n[:2]
    return e >= n


def match(update, entries):
    """The best dashboard entry for one plan update {name, versionFrom,
    versionTo}: the smallest target that reaches the fix, or None."""
    fitting = [e for e in entries if update["name"] in e["packages"] and e["target"]
               and covers(e["target"], update["versionTo"])]
    return min(fitting, key=lambda e: version_tuple(e["target"])) if fitting else None


def describe(entry, repo=None, dashboard_url=None):
    """How to act on a matched entry, as Markdown with links when REPO and
    DASHBOARD_URL are given (a dashboard checkbox cannot be linked on its own,
    so "tick" links to the dashboard)."""
    branch = f"`{entry['branch']}`"
    if entry["pr"]:
        pr = f"pull request #{entry['pr']}"
        return f"open: [{pr}](https://github.com/{repo}/pull/{entry['pr']})" if repo else f"open: {pr}"
    if entry["action"] == "approve-branch":
        tick = f"[tick {branch}]({dashboard_url})" if dashboard_url else f"tick {branch}"
        return f"waiting for approval: {tick}" + (" (ticked)" if entry["ticked"] else "")
    if entry["action"] == "unschedule-branch":
        where = f"[dashboard]({dashboard_url})" if dashboard_url else "dashboard"
        return f"awaiting schedule: {branch} (tick on the {where} to create now)"
    return f"{entry['section'].lower()}: {branch}"
