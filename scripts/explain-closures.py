#!/usr/bin/env python3
"""Explain why DefectDojo closed findings, and record it on each finding.

DefectDojo only knows that a finding was "not seen in the latest scan". For
the static tests, the lab knows more: which Juice Shop fork commit each scan
used (tools/target-src at the lab commit recorded with the import). Between
the previous scan's commit A and this scan's commit B, git says what happened:

  dependency fixed    the package left the lockfile at that version, and the
                      same advisory was not re-reported at the new version
  re-identified       same advisory, reported again at the new version
  dependency removed  the package left the lockfile entirely
  file removed        the finding's file no longer exists
  code changed        the file changed (a fix or a moved bug: review)
  source unchanged    A == B: a scanner or advisory database change (review)
  unknown             none of the above (review)

The fork commit that caused it is found on the first-parent history A..B,
and its pull request from the merge commit's subject.

Image tests (image-<name>-grype/-trivy) are explained from the two images
instead: the gate image at each lab commit (images/images.txt), their
packages (a Syft SBOM per image, cached by digest) and the source commit each
was built from (the org.opencontainers.image.revision label):

  relocated           same rule and package@version created by the same
                      import (the finding only moved, e.g. a renamed image)
  re-identified       same rule and package, at another version
  not affected (VEX)  the package version is still there and vex/openvex.json
                      covers the vulnerability
  fixed by upgrade    the version left the image; npm packages are traced to
                      the fork's pull request, OS packages to the base image
  package removed     the package is no longer in the image Notes are added with
scripts/dojo-remediate.sh, which skips notes that are already there.

  explain-closures.py [--engagement "CI static"] [--import-id ID]... [--dry-run]

Without --import-id: the latest import of every test in the engagement.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(LAB, "scripts"))
from gate import package_of  # noqa: E402

FORK_CACHE = os.path.join(LAB, "downloads", "juice-shop-fork.git")
UPSTREAM = "https://github.com/juice-shop/juice-shop.git"
# Tests that do not scan the source (images, DAST): the fork pin says nothing
SKIP_TEST = re.compile(r"^zap")
IMAGE_TEST = re.compile(r"^image-(.+)-(grype|trivy)$")
SBOM_CACHE = os.path.join(LAB, "downloads", "sbom")


# --- DefectDojo -------------------------------------------------------------

def env():
    vals = {}
    with open(os.path.join(LAB, "defectdojo", ".env")) as f:
        for line in f:
            if "=" in line and not line.startswith("#"):
                k, v = line.rstrip("\n").split("=", 1)
                vals[k] = v
    return vals


class Dojo:
    def __init__(self):
        e = env()
        self.api = f"http://127.0.0.1:{e['DD_PORT']}/api/v2"
        data = urllib.parse.urlencode({"username": e["DD_ADMIN_USER"], "password": e["DD_ADMIN_PASSWORD"]}).encode()
        with urllib.request.urlopen(f"{self.api}/api-token-auth/", data) as r:
            self.token = json.load(r)["token"]

    def get(self, path, **params):
        url = f"{self.api}/{path}" + ("?" + urllib.parse.urlencode(params) if params else "")
        req = urllib.request.Request(url, headers={"Authorization": f"Token {self.token}"})
        with urllib.request.urlopen(req) as r:
            return json.load(r)


# --- git ----------------------------------------------------------------------

def git(*args, cwd=None, check=True):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


def lab_file_at(sha, path):
    """A file of the lab repository at a commit, or None."""
    r = subprocess.run(["git", "show", f"{sha}:{path}"], cwd=LAB, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def assignments(text):
    return dict(re.findall(r"^([A-Z_]+)=(\S+)", text or "", re.M))


def is_lab_commit(sha):
    return subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=LAB,
                          stderr=subprocess.DEVNULL).returncode == 0


def commit_label(sha):
    """Where an import's commit comes from, for the notes."""
    return f"lab commit {sha[:7]}" if is_lab_commit(sha) else f"scanned by the application's CI at {sha[:7]}"


def scan_context(sha):
    """The scan-context.json of an application CI run at commit SHA, from the
    artifacts import-ci downloaded (downloads/ci/*/), or None."""
    import glob
    for path in glob.glob(os.path.join(LAB, "downloads", "ci", "*", "scan-context.json")):
        try:
            ctx = json.load(open(path))
        except ValueError:
            continue
        if ctx.get("commit") == sha:
            return ctx
    return None


def source_commit(lab_sha):
    """The Juice Shop commit the static scans used, for an import made at
    LAB_SHA: when the application scans itself (its own CI, the reusable
    workflow), the import's commit is the application's commit; for the lab's
    own scans, the fork pin in tools/target-src at that lab commit, or (before
    the fork) the upstream release tag."""
    if not is_lab_commit(lab_sha):
        return lab_sha
    pin = assignments(lab_file_at(lab_sha, "tools/target-src"))
    if "JUICE_SHOP_SRC_REF" in pin:
        return pin["JUICE_SHOP_SRC_REF"]
    version = assignments(lab_file_at(lab_sha, "tools/versions")).get("JUICE_SHOP_VERSION")
    if not version:
        return None
    # An annotated tag is listed twice: the tag object, and "^{}" for the commit
    refs = dict(reversed(line.split()) for line in git("ls-remote", UPSTREAM, f"refs/tags/v{version}*").splitlines())
    return refs.get(f"refs/tags/v{version}^{{}}") or refs.get(f"refs/tags/v{version}")


def app():
    """tools/app: the application's repository, branch and image."""
    return assignments(open(os.path.join(LAB, "tools", "app")).read())


def fork_repo():
    """A blobless bare clone of the fork, fetched up to date."""
    url = "https://github.com/" + app()["APP_REPO"] + ".git"
    if not os.path.isdir(FORK_CACHE):
        git("clone", "--quiet", "--bare", "--filter=blob:none", url, FORK_CACHE)
    git("fetch", "--quiet", "--filter=blob:none", url, "+refs/heads/*:refs/heads/*", cwd=FORK_CACHE)
    return FORK_CACHE


class Source:
    """Questions about the fork's history between two commits."""

    def __init__(self, repo, a, b):
        self.repo, self.a, self.b = repo, a, b
        # First-parent history: one entry per merged pull request or direct commit
        self.commits = git("rev-list", "--first-parent", "--reverse", f"{a}..{b}", cwd=repo).split()
        self._locks = {}

    def exists(self, sha, path):
        return subprocess.run(["git", "cat-file", "-e", f"{sha}:{path}"], cwd=self.repo,
                              stderr=subprocess.DEVNULL).returncode == 0

    def versions(self, sha, lockfile, pkg):
        """All versions of pkg in a lockfile (top level and nested)."""
        key = (sha, lockfile)
        if key not in self._locks:
            r = subprocess.run(["git", "show", f"{sha}:{lockfile}"], cwd=self.repo, capture_output=True, text=True)
            self._locks[key] = json.loads(r.stdout).get("packages", {}) if r.returncode == 0 else {}
        return {v.get("version") for k, v in self._locks[key].items()
                if k == f"node_modules/{pkg}" or k.endswith(f"/node_modules/{pkg}")}

    def first_commit(self, changed):
        """The first commit C on A..B for which changed(parent, C) holds."""
        for c in self.commits:
            if changed(f"{c}^1", c):
                return c
        return None

    def describe(self, sha):
        """(pull request number or None, title) of a first-parent commit."""
        subject, _, body = git("log", "-1", "--format=%s%n%b", sha, cwd=self.repo).partition("\n")
        m = re.match(r"Merge pull request #(\d+)", subject)
        if m:
            return int(m.group(1)), (body.strip().splitlines() or [subject])[0]
        m = re.search(r"\(#(\d+)\)$", subject)
        return (int(m.group(1)) if m else None), subject


# --- classification -------------------------------------------------------------

def split_pkg(spec):
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3')"""
    name, _, version = spec.rpartition("@")
    return (name, version) if name else (spec, "")


def classify(f, src, reported_again):
    """(kind, note, fork commit or None) for one closed finding."""
    path = f.get("file_path") or ""
    pkg = package_of(f.get("description") or "")
    if src.a == src.b:
        return ("source unchanged", "Closed although the scanned Juice Shop source did not change: "
                "a scanner or advisory database change. Review before trusting it.", None)

    if pkg and path.endswith("package-lock.json"):
        name, old = split_pkg(pkg)
        new = src.versions(src.b, path, name)
        commit = src.first_commit(lambda p, c: old in src.versions(p, path, name) and old not in src.versions(c, path, name))
        if not new:
            return ("dependency removed", f"Fixed by removal: {name} {old} is no longer in {path}.", commit)
        now = ", ".join(sorted(v for v in new if v))
        if reported_again(f, name):
            return ("re-identified", f"Not fixed: {name} moved from {old} to {now}, and the same advisory "
                    f"is reported again at the new version (findings are identified by package@version).", commit)
        return ("dependency fixed", f"Fixed by upgrading {name} {old} -> {now} in {path}.", commit)

    if path:
        if not src.exists(src.b, path):
            commit = src.first_commit(lambda p, c: src.exists(p, path) and not src.exists(c, path))
            return ("file removed", f"Not fixed: {path} was removed, so the finding has nothing to point at.", commit)
        commit = src.first_commit(lambda p, c: subprocess.run(
            ["git", "diff", "--quiet", p, c, "--", path], cwd=src.repo).returncode == 1)
        if commit:
            return ("code changed", f"{path} changed: a fix or a moved bug. Review the change.", commit)

    return ("unknown", "Closed, reason not found in the source history. Review.", None)


# --- images -----------------------------------------------------------------------

def image_ref_at(lab_sha, name):
    """The reference of image NAME scanned for an import made at LAB_SHA: the
    image recorded in the application CI run's scan-context.json, or (for the
    lab's own scans) images/images.txt at that lab commit."""
    if not is_lab_commit(lab_sha):
        ctx = scan_context(lab_sha)
        return (ctx or {}).get("image") or None
    for line in (lab_file_at(lab_sha, "images/images.txt") or "").splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) >= 2 and cols[0] == name:
            return cols[1]
    return None


class Image:
    """An image's packages (name -> versions) and labels, from a Syft SBOM."""

    def __init__(self, ref):
        self.ref = ref
        self.digest = ref.split("@")[-1]
        os.makedirs(SBOM_CACHE, exist_ok=True)
        path = os.path.join(SBOM_CACHE, self.digest + ".json")
        if not os.path.exists(path):
            r = subprocess.run([os.path.join(LAB, "bin", "syft"), f"registry:{ref}", "--platform", "linux/amd64",
                                "-q", "-o", "json"], capture_output=True, text=True)
            if r.returncode:
                raise RuntimeError(f"syft {ref}: {r.stderr.strip()[:200]}")
            with open(path + ".tmp", "w") as out:
                out.write(r.stdout)
            os.replace(path + ".tmp", path)
        doc = json.load(open(path))
        self.packages, self.types = {}, {}
        for a in doc.get("artifacts", []):
            self.packages.setdefault(a["name"], set()).add(a.get("version"))
            self.types[a["name"]] = a.get("type")
        self.labels = (doc.get("source", {}).get("metadata", {}) or {}).get("labels") or {}
        self.revision = self.labels.get("org.opencontainers.image.revision")

    def short(self):
        return f"{self.ref.split('@')[0]}@{self.digest[7:19]}"


def vex_statements(lab_sha):
    """{CVE: (package purl, impact statement)} from vex/openvex.json at a lab commit."""
    try:
        doc = json.loads(lab_file_at(lab_sha, "vex/openvex.json") or "{}")
    except ValueError:
        return {}
    out = {}
    for st in doc.get("statements", []):
        if st.get("status") != "not_affected":
            continue
        for prod in st.get("products", []):
            for sub in prod.get("subcomponents", []) or [{}]:
                out.setdefault(st["vulnerability"]["name"], []).append(sub.get("@id", ""))
    return out


def classify_image(f, old, new, src, created, vex):
    """(kind, note, fork commit or None) for one closed image finding."""
    rule = f.get("vuln_id_from_tool") or f.get("title")
    name, version = split_pkg(package_of(f.get("description") or ""))
    if not name:
        return ("unknown", "Closed, no package found in the finding. Review.", None)

    same = [n for n in created if (n.get("vuln_id_from_tool") or n.get("title")) == rule]
    for n in same:
        n_name, n_version = split_pkg(package_of(n.get("description") or ""))
        if n_name == name and n_version == version:
            return ("relocated", f"Not fixed: the same finding ({name} {version}) was reported again under another "
                    "location in this import (the finding's location changed, e.g. a renamed image).", None)
    for n in same:
        n_name, n_version = split_pkg(package_of(n.get("description") or ""))
        if n_name == name:
            return ("re-identified", f"Not fixed: {name} moved from {version} to {n_version}, and the same "
                    "vulnerability is reported again at the new version (findings are identified by "
                    "package@version).", None)

    now = new.packages.get(name)
    if now and version in now:
        cve = re.search(r"(CVE-\d{4}-\d+|GHSA-[0-9a-z-]{14})", rule or "")
        if cve and any(name in purl for purl in vex.get(cve.group(1), [])):
            return ("not affected (VEX)", f"Not affected: {name} {version} is still in the image, and "
                    f"vex/openvex.json marks {cve.group(1)} not_affected for it (see the statement's evidence).", None)
        return ("image unchanged", f"{name} {version} is still in the image: closed by a scanner or advisory "
                "database change. Review before trusting it.", None)

    commit, kind_os = None, (old.types.get(name) or new.types.get(name)) in ("deb", "apk", "rpm")
    if src and not kind_os:
        lock = "package-lock.json"
        commit = src.first_commit(lambda p, c: version in src.versions(p, lock, name)
                                  and version not in src.versions(c, lock, name))
    cause = "the image's base (OS package)" if kind_os else "the application's dependencies"
    if not now:
        return ("package removed", f"Fixed by removal: {name} {version} is no longer in the image ({cause}).", commit)
    return ("fixed by upgrade", f"Fixed by upgrading {name} {version} -> {', '.join(sorted(v for v in now if v))} "
            f"in the image ({cause}).", commit)


# --- main -------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--engagement", default="CI static")
    ap.add_argument("--product", default=os.environ.get("DD_PRODUCT", "OWASP Juice Shop"))
    ap.add_argument("--import-id", type=int, action="append", help="explain these imports (default: latest per test)")
    ap.add_argument("--dry-run", action="store_true", help="print the notes, do not add them")
    args = ap.parse_args()

    dd = Dojo()
    git("fetch", "--quiet", "origin", cwd=LAB, check=False)   # CI commits recorded with imports
    prod = dd.get("products/", name=args.product)["results"]
    eng = dd.get("engagements/", name=args.engagement, product=prod[0]["id"])["results"] if prod else []
    if not eng:
        sys.exit(f"No engagement '{args.engagement}' in '{args.product}'")
    tests = {t["id"]: t for t in dd.get("tests/", engagement=eng[0]["id"], limit=100)["results"]}

    if args.import_id:
        imports = [dd.get(f"test_imports/{i}/") for i in args.import_id]
    else:
        imports = [r["results"][0] for t in tests
                   if (r := dd.get("test_imports/", test=t, o="-created", limit=1))["results"]]

    repo = fork_repo()
    total = 0
    for imp in imports:
        test = tests.get(imp["test"]) or dd.get(f"tests/{imp['test']}/")
        title = test.get("title") or ""
        closed = [a["finding"] for a in imp["test_import_finding_action_set"] if a["action"] == "C"]
        if not closed:
            continue
        if SKIP_TEST.match(title):
            print(f"{title}: {len(closed)} closed, DAST: skipped")
            continue
        history = dd.get("test_imports/", test=imp["test"], o="-created", limit=50)["results"]
        earlier = [h for h in history if h["created"] < imp["created"]][:1]
        if not earlier or not imp.get("commit_hash") or not earlier[0].get("commit_hash"):
            print(f"{title}: {len(closed)} closed, no earlier import with a commit to compare: skipped")
            continue
        lab_a, lab_b = earlier[0]["commit_hash"].removesuffix("-dirty"), imp["commit_hash"].removesuffix("-dirty")
        # Findings this import created, to recognise an advisory reported again
        created = [dd.get(f"findings/{a_['finding']}/") for a_ in imp["test_import_finding_action_set"] if a_["action"] == "N"]

        image_test = IMAGE_TEST.match(title)
        if image_test:
            refs = [image_ref_at(lab_a, image_test.group(1)), image_ref_at(lab_b, image_test.group(1))]
            if not all(refs):
                print(f"{title}: cannot tell which images were scanned: skipped")
                continue
            old, new = Image(refs[0]), Image(refs[1])
            a, b = old.revision, new.revision
            src = None
            if a and b and all(subprocess.run(["git", "cat-file", "-e", f"{x}^{{commit}}"], cwd=repo,
                                              stderr=subprocess.DEVNULL).returncode == 0 for x in (a, b)):
                src = Source(repo, a, b)
            vex = vex_statements(lab_b)
            scanned = f"Image {old.short()} -> {new.short()} ({commit_label(lab_b)})."
            print(f"== {title}: {len(closed)} closed, {scanned}"
                  + (f" Built from {a[:7]} -> {b[:7]}." if src else " Source of the old image not in the fork's history."))

            def explain(f):
                return classify_image(f, old, new, src, created, vex)
        else:
            a, b = source_commit(lab_a), source_commit(lab_b)
            if not a or not b:
                print(f"{title}: cannot tell which source commits were scanned: skipped")
                continue
            src = Source(repo, a, b)
            scanned = f"Scanned source {a[:7]} -> {b[:7]} ({commit_label(lab_b)})."
            print(f"== {title}: {len(closed)} closed, source {a[:7]} -> {b[:7]} ({len(src.commits)} commits)")

            def reported_again(f, name):
                rule = f.get("vuln_id_from_tool") or f.get("title")
                return any((n.get("vuln_id_from_tool") or n.get("title")) == rule
                           and split_pkg(package_of(n.get("description") or ""))[0] == name for n in created)

            def explain(f):
                return classify(f, src, reported_again)

        groups = {}
        for fid in closed:
            f = dd.get(f"findings/{fid}/")
            kind, note, commit = explain(f)
            pr, pr_title = src.describe(commit) if commit else (None, "")
            if commit:
                note += f" Change: {'pull request #%d' % pr if pr else 'commit ' + commit[:7]}" \
                        f" in the Juice Shop fork ({pr_title})."
            note += " " + scanned
            groups.setdefault((note, pr, commit), []).append(fid)
            print(f"  #{fid} {kind}: {f['title'][:70]}")

        for (note, pr, commit), ids in groups.items():
            total += len(ids)
            if args.dry_run:
                print(f"  -> {', '.join('#%d' % i for i in ids)}: {note}")
                continue
            cmd = [os.path.join(LAB, "scripts", "dojo-remediate.sh"), *map(str, ids), "--note", note]
            if pr:
                cmd += ["--pr", str(pr)]
            if commit:
                cmd += ["--commit", commit]
            fork = app()["APP_REPO"]
            r = subprocess.run(cmd, env={**os.environ, "GITHUB_REPO": fork, "NOTE_PREFIX": "Closure"},
                               capture_output=True, text=True)
            print(f"  noted {len(ids)} finding(s)" if r.returncode == 0 else f"  FAILED: {r.stderr.strip()}")
    print(f"{total} closed finding(s) explained" + (" (dry run)" if args.dry_run else ""))


if __name__ == "__main__":
    main()
