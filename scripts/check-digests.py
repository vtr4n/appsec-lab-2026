#!/usr/bin/env python3
"""Report which pinned images in images/images.txt have a newer digest.

  check-digests.py IMAGES_TXT [--summary FILE]

Each image is pinned as registry/repo:tag@sha256:digest. This asks each
registry (anonymous pull token, OCI distribution API) for the digest the tag
points to now and prints a markdown table: "current" or "moved". A moved tag
means the image was rebuilt, usually with security fixes, and the pin should be
reviewed and updated. With --summary the table is also appended to FILE (for
$GITHUB_STEP_SUMMARY). In GitHub Actions each moved tag also becomes a warning
annotation. Never fails the run: moving tags are information, not a gate.
Run with `python3 -I`.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
UA = "appsec-lab-digest-check"


def parse_ref(ref):
    m = re.match(r"^(?P<reg>[^/]+)/(?P<repo>[^:@]+):(?P<tag>[^@]+)@(?P<digest>sha256:[0-9a-f]{64})$", ref)
    if not m:
        raise ValueError(f"not registry/repo:tag@sha256:digest: {ref}")
    reg = m["reg"]
    if reg == "docker.io":
        reg = "registry-1.docker.io"
    return reg, m["repo"], m["tag"], m["digest"]


def head(url, token=None):
    req = urllib.request.Request(url, method="HEAD", headers={"Accept": ACCEPT, "User-Agent": UA})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    return urllib.request.urlopen(req, timeout=30)


def token_for(challenge):
    params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = params.pop("realm")
    url = realm + "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=30) as r:
        data = json.load(r)
    return data.get("token") or data.get("access_token")


def current_digest(reg, repo, tag):
    url = f"https://{reg}/v2/{repo}/manifests/{tag}"
    try:
        r = head(url)
    except urllib.error.HTTPError as e:
        if e.code != 401 or "Bearer" not in (e.headers.get("WWW-Authenticate") or ""):
            raise
        r = head(url, token_for(e.headers["WWW-Authenticate"]))
    digest = r.headers.get("Docker-Content-Digest")
    if not digest:
        raise RuntimeError("registry returned no Docker-Content-Digest header")
    return digest


def main():
    args = sys.argv[1:]
    summary = None
    if "--summary" in args:
        i = args.index("--summary")
        summary = args[i + 1]
        del args[i:i + 2]
    rows, moved = [], 0
    for line in open(args[0]):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name, ref, _role = (c.strip() for c in line.split("|"))
        if "@sha256:" not in ref:
            # Deliberately unpinned (follows a tag, e.g. the application's
            # branch image): nothing to compare, say so
            rows.append(f"| {name} | `{ref.split('/', 1)[-1]}` | unpinned | - | follows the tag |")
            continue
        reg, repo, tag, pinned = parse_ref(ref)
        try:
            now = current_digest(reg, repo, tag)
            status = "current" if now == pinned else "**moved**"
        except Exception as e:  # report, keep going
            now, status = "", f"error: {e}"
        if status == "**moved**":
            moved += 1
            if os.environ.get("GITHUB_ACTIONS") == "true":
                print(f"::warning title=Image tag moved::{name} ({repo}:{tag}) now points to {now}; pinned {pinned}")
        rows.append(f"| {name} | `{repo}:{tag}` | `{pinned[7:19]}` | `{now[7:19] if now else '-'}` | {status} |")
    text = "\n".join([
        "## Pinned image digests", "",
        "| Image | Tag | Pinned | Tag now | Status |", "|---|---|---|---|---|", *rows, "",
        f"{moved} of {sum(1 for r in rows if 'unpinned' not in r)} pinned tags have moved since they were pinned." + (
            " Review the new image (./lab image NAME after updating images/images.txt) before re-pinning."
            if moved else ""), ""])
    print(text)
    if summary:
        with open(summary, "a") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
