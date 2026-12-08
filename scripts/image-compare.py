#!/usr/bin/env python3
"""Compare image scan results side by side.

  image-compare.py IMAGES_TXT REPORT_DIR

Reads REPORT_DIR/<name>.trivy.json and <name>.grype.json for every image in
IMAGES_TXT and writes REPORT_DIR/comparison.md: vulnerabilities by severity,
how many have a fix available, and how many come from the OS packages versus
the application's own (language) packages. Run with `python3 -I`.
"""
import json
import pathlib
import sys

SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def images(path):
    for line in open(path):
        line = line.split("#", 1)[0].strip()
        if line:
            name, ref, role = (c.strip() for c in line.split("|"))
            yield name, ref, role


def trivy_stats(p):
    doc = json.loads(p.read_text())
    meta = doc.get("Metadata") or {}
    osinfo = meta.get("OS") or {}
    seen = {}
    for r in doc.get("Results") or []:
        cls = r.get("Class", "")
        for v in r.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            seen[key] = (v.get("Severity", "UNKNOWN"), bool(v.get("FixedVersion")), cls)
    sev = {s: 0 for s in SEV}
    for s, _, _ in seen.values():
        sev[s if s in sev else "UNKNOWN"] += 1
    return {
        "os": f"{osinfo.get('Family', '?')} {osinfo.get('Name', '')}".strip(),
        "eosl": bool(osinfo.get("EOSL")),
        "size": meta.get("Size"),
        "total": len(seen), "sev": sev,
        "fixable": sum(1 for _, f, _ in seen.values() if f),
        "os_pkgs": sum(1 for *_, c in seen.values() if c == "os-pkgs"),
        "lang_pkgs": sum(1 for *_, c in seen.values() if c == "lang-pkgs"),
    }


def grype_stats(p):
    doc = json.loads(p.read_text())
    seen = {}
    for m in doc.get("matches") or []:
        v, a = m.get("vulnerability") or {}, m.get("artifact") or {}
        seen[(v.get("id"), a.get("name"), a.get("version"))] = (
            (v.get("severity") or "Unknown").upper(), (v.get("fix") or {}).get("state") == "fixed")
    sev = {s: 0 for s in SEV}
    for s, _ in seen.values():
        sev[s if s in sev else "UNKNOWN"] += 1  # grype's "Negligible" counts as unknown
    return {"total": len(seen), "sev": sev, "fixable": sum(1 for _, f in seen.values() if f)}


def mb(n):
    return f"{n / 1e6:.0f} MB" if n else "?"


def main():
    imgs, rdir = sys.argv[1], pathlib.Path(sys.argv[2])
    rows_t, rows_g = [], []
    for name, ref, role in images(imgs):
        t, g = rdir / f"{name}.trivy.json", rdir / f"{name}.grype.json"
        if t.exists():
            s = trivy_stats(t)
            rows_t.append(f"| {name} | {role} | {s['os']}{' (end of life)' if s['eosl'] else ''} | {mb(s['size'])} | "
                          + " | ".join(str(s['sev'][x]) for x in SEV[:4])
                          + f" | **{s['total']}** | {s['fixable']} | {s['os_pkgs']} | {s['lang_pkgs']} |")
        if g.exists():
            s = grype_stats(g)
            rows_g.append(f"| {name} | " + " | ".join(str(s['sev'][x]) for x in SEV[:4])
                          + f" | **{s['total']}** | {s['fixable']} |")
    out = ["# Image comparison", "",
           "Unique vulnerability, package and version combinations. \"Fixable\" means a fixed",
           "version exists. OS = distribution packages, app = language packages (npm).", "",
           "## Trivy", "",
           "| Image | Role | OS | Size | Critical | High | Medium | Low | Total | Fixable | OS | App |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|", *rows_t, "",
           "## Grype", "",
           "| Image | Critical | High | Medium | Low | Total | Fixable |",
           "|---|---|---|---|---|---|---|", *rows_g, "",
           "The two scanners use different databases and matching rules, so their totals differ.", ""]
    text = "\n".join(out)
    (rdir / "comparison.md").write_text(text)
    print(text)


if __name__ == "__main__":
    main()
