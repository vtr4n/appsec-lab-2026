# AppSec lab

A local security pipeline: the scanners an application security team runs in CI,
pointed at a deliberately vulnerable app (OWASP Juice Shop), plus a gate that
decides what blocks a build and a baseline that records every accepted risk.

Nothing is installed system-wide. Tools live in `bin/` and `tools/`, pinned in
`tools/versions` and checked against SHA-256 hashes before use.

## Quick start

```sh
./lab install     # scanners (about 600 MB with ZAP)
./lab target      # the application's source (tools/app: the fork's branch head)
./lab static      # secrets, SAST, SCA, IaC, then the gate (about 2 minutes)
./lab dast        # ZAP against the Juice Shop image, run with Podman or Docker (about 15 minutes)
./lab truth       # how many of Juice Shop's known bugs were found
```

Reports land in `reports/` as SARIF, with a readable `reports/summary.md`.
Open SARIF files with the VS Code "SARIF Viewer" extension, or upload them to
GitHub code scanning or DefectDojo.

## What runs

| Stage | Tool | Looks at |
|---|---|---|
| Secrets | gitleaks | every file in the source tree; staged changes in the pre-commit hook |
| SAST | Semgrep (registry `p/default` + `rules/semgrep/`) | TypeScript/JavaScript source |
| SBOM | Syft | lockfiles, as CycloneDX |
| SCA | Grype (from the SBOM), OSV-Scanner (from lockfiles) | known CVEs in dependencies |
| IaC / config | Checkov, Trivy config | Dockerfile, GitHub Actions, Terraform, Kubernetes, OpenAPI |
| DAST | ZAP Automation Framework (`zap/plan.yaml`) | the running app: spider, AJAX spider, passive and active scan |
| Images | Trivy, Grype (from the registry, no Docker needed) | images in `images/images.txt`, with the application's VEX (`vex/openvex.json` in its source) |
| Gate | `scripts/gate.py` | all SARIF reports against `.security-baseline.json` |

Grype and OSV-Scanner overlap on purpose: comparing two databases on the same
lockfile shows how much SCA results depend on the tool. Cross-tool
de-duplication is what a findings platform such as DefectDojo adds.

## The gate and the baseline

`./lab gate` fingerprints every finding (tool, rule, file, and the flagged code
or line) and fails when a finding at `FAIL_ON` severity (default `high`) or above
is not in `.security-baseline.json`, or when an accepted exception has expired.

Accepting risk is an explicit, recorded decision:

```sh
# accept everything currently found, with a reason and a 90-day expiry
./lab accept --reason "Juice Shop is intentionally vulnerable; pre-existing" --owner me
# accept one rule only, never expiring
./lab accept --tool grype --rule CVE-2024-0000 --reason "not reachable: dev dependency" --days 0
```

After that, `./lab gate` only fails on **new** problems. Accepted findings that
are no longer reported are listed as "fixed?", to be removed from the baseline.

What counts as "the same finding" (the fingerprint):

- code findings: tool, rule, file and the flagged code (survives lines moving);
  without a usable snippet (gitleaks redacts them), the line and column;
- dependency findings: tool, rule, file or image and `package@version`, read
  from the scanner's message (Grype, OSV and Trivy point every finding at the
  lockfile or image, so the package is what tells two findings apart);
- ZAP: passive rules (ids below 20000: headers, CORS, disclosure) by rule and
  host, because ZAP reports them on a sample of URLs that changes from crawl
  to crawl; active rules (injection and so on) by rule, host and path;
- paths are cut to below `targets/<name>/`, so local runs and CI runners agree.

Severity comes from each rule's `security-severity` score when present, else
from the SARIF level. Two exceptions: gitleaks findings are always high, and
Checkov findings are medium (Checkov marks every failed check as `error` unless
it has a paid Prisma Cloud key).

## Container images

`./lab image` scans the images listed in `images/images.txt` straight from
their registries (Trivy with `--image-src remote`, Grype with `registry:`), so
no Docker or Podman is needed. Every image is pinned by digest. It writes
`reports/images/comparison.md`; `./lab digests` reports which pinned tags
have moved to a newer image since they were pinned. Only images with role `gate` feed the
gate, and `./lab static` scans just those. The gate image is Juice Shop **built from the
fork** (`ghcr.io/vtr4n/juice-shop`, see [Dependency updates](#dependency-updates-renovate));
until 2026-12-09 it was the official `bkimminich/juice-shop` image.

First comparison (2026-12-08, Trivy; unique vulnerability/package pairs):

| Image | OS | Size | Critical | High | Total | From npm |
|---|---|---|---|---|---|---|
| juice-shop (official) | Debian 13 distroless | 359 MB | 10 | 53 | 172 | 115 |
| node:24 | Debian 12 | 1163 MB | 22 | 744 | 5159 | 28 |
| node:24-slim | Debian 12 | 236 MB | 1 | 44 | 275 | 28 |
| node:24-alpine | Alpine 3.25 | 175 MB | 0 | 22 | 28 | 28 |
| distroless nodejs24-debian13 | Debian 13 | 156 MB | 0 | 0 | 44 | 0 |
| Chainguard node | Wolfi | 182 MB | 0 | 0 | 0 | 0 |

What it shows:

- Base image choice changes the count by two orders of magnitude (5159 to 44).
- The 28 npm findings in the Node images come from the bundled npm CLI, which a
  runtime image does not need; distroless ships no npm.
- Scanners disagree: Grype reports 22 findings in the Chainguard image (old
  `tar` inside the bundled npm) that Trivy skips, because Trivy trusts the OS
  package that owns those files.
- Most of Juice Shop's own findings are its (intentionally) vulnerable npm
  dependencies, not the base image.

Building the image ourselves (2026-12-09, Grype, same database for both):

| Image | Total | Critical | High | OS layer | App layer |
|---|---|---|---|---|---|
| official `juice-shop:v20.5.0` | 173 | 10 | 70 | 61 | 112 |
| built from the fork | 120 | 5 | 46 | 48 | 72 |

The app layer carries the fork's dependency fixes; the OS layer is lower
because a rebuild picks up the current distroless base, while the official
image keeps the base it was built on.

### VEX

The VEX document lives with the application, in the fork (`vex/openvex.json`,
next to its gate baseline), and both scanners read it: in the fork's CI scans,
and in the lab's image scans (`./lab image` uses the fetched source's copy).
It marks 23 `tar` 7.5.22 advisories as `not_affected`: tar only runs when the
image is built (node-gyp, sqlite3's source build), and a module-load trace of
the running application never loads it. It also marks the
OpenSSL CVEs still reported in the image's `libssl3t64` package (2 at version
3.5.10-1~deb13u1, both "won't fix" in Debian) as `not_affected`
(`vulnerable_code_not_in_execute_path`). The evidence, checked on the image
built from the fork: `readelf -d` on `/nodejs/bin/node` shows it links no
libssl or libcrypto (Node 24.23.0 bundles OpenSSL 3.5.9), the only native
module (sqlite3) does not link it either, and the image has no shell. The
bundled copy in Node is tracked through Node.js security releases instead.

Scope: the statements name the image **repository**
(`pkg:oci/juice-shop?repository_url=ghcr.io/vtr4n/juice-shop`), not a digest,
so they survive rebuilds, and the **exact libssl3t64 version**, so a base
image with another libssl brings the findings back for review. Both scanners
honour that: a VEX naming another repository suppresses nothing (checked).
The official image's VEX had 15 statements; the newer libssl fixed 13.

A VEX statement is a claim others may rely on: write one only with evidence,
scope it tightly, and revisit it when the image changes.

## DefectDojo (local)

A local DefectDojo collects every report over time: duplicate handling, status
per finding, notes, risk acceptance, and reimports that close what is fixed.
It runs on this machine only; CI results are pulled in, nothing is pushed to it.

```sh
sudo zypper install podman docker-compose   # once; rootless Podman, no Docker daemon
./lab dojo up        # first start pulls ~1.5 GB and runs migrations
./lab import-ci      # latest static and DAST reports from GitHub Actions
./lab import-ci --local   # or the local reports/ directory
./lab dojo login     # where the admin password is
./lab dojo down      # stop (data is kept); ./lab dojo destroy deletes it
```

- Version pinned in `tools/versions`; the upstream compose file is checked
  against a pinned SHA-256. `defectdojo/compose.override.yml` binds the UI to
  `127.0.0.1:8091` (8080 is Open Suite's, 8099 ZAP's), drops the TLS port and
  pins the images.
- `./lab dojo setup` writes `defectdojo/.env` (mode 600, git-ignored) with
  generated secrets, replacing the upstream defaults, which are public. The
  admin password is set from it, so it is never printed to the logs.
- docker-compose talks to Podman through the user's `podman.socket`.
- Every volume is mounted with `:z` (shared SELinux label). Without it, a
  recreated container gets a new SELinux label and cannot touch files the old
  one wrote: deleting a finding's attachment failed with "Permission denied",
  and PostgreSQL's data would be unreadable after an upgrade.
- `./lab import-ci` needs a fine-grained GitHub token for this repository only,
  with "Actions: Read", in `~/.config/appsec-lab/github-token` (mode 600):
  downloading artifacts needs authentication even for a public repository.
- Before importing, `gate.py stamp` writes the gate's fingerprint into every
  SARIF result (`fingerprints: {"appsecLab/v1": ...}`) and drops repeats.
  Every report is imported as "SARIF", so DefectDojo's per-scanner matching
  settings cannot tell the tools apart; with the stamp it matches on the same
  identity as the gate, and a reworded CVE or a new ZAP sample URL no longer
  closes one finding and opens another. `defectdojo/compose.override.yml`
  sets DefectDojo to match SARIF on that fingerprint only
  (`DD_DEDUPLICATION_ALGORITHM_PER_PARSER`): its default also accepts a hash
  match, which ignores the column, so two secrets on one line were merged.
  The stamped copy also carries the path relative to the target, so local and
  CI imports show the same paths.
- `./lab import-ci --run RUN_ID` imports one CI run, with that run's commit
  and branch; replaying the runs in order rebuilds an engagement's history.
- `./lab autoimport on` installs a systemd user timer that runs
  `./lab import-ci --if-new` every 30 minutes (`status` shows the next run and
  the journal, `off` removes it). `--if-new` imports only artifacts from a run
  newer than the one last imported (`downloads/ci/last-imported`; every CI
  import records its run, so after a `--run` replay the latest comes back) and
  does nothing while DefectDojo is down. The timer runs while you are logged
  in; a lock keeps it from overlapping a manual import. Polling keeps
  DefectDojo private: nothing on GitHub needs to reach this machine.
- Each report becomes one test (named after the file) in the engagements
  "CI static" and "CI DAST" of the product "OWASP Juice Shop". Reimports add
  new findings, close those no longer reported and keep the rest's history.

Each import sends its context: commit, branch, CI run (with link) and the
Juice Shop version, shown per row in a test's Import History. Local imports
send the lab's own commit, with "-dirty" if there are uncommitted changes.

To record how findings were fixed, on the findings themselves:

```sh
./lab dojo remediate 899 900 --pr 1 --commit b66fc63 \
  --patch patches/juice-shop-src/0001-search-sqli-bound-parameters.patch \
  --note "What was changed and how it was verified"
```

This adds a note (with pull request and commit links), attaches the patches
(as `.patch.txt`: DefectDojo does not accept `.patch`) and adds the pull
request to References. Notes and files survive reimports; running it again
adds nothing twice.

`./lab import-ci` also explains, by itself, why the static tests' findings
closed (`scripts/explain-closures.py`). DefectDojo records which findings
each import closed and which commit it came from: the fork's commit for the
fork's own CI scans (with the image from the run's `scan-context.json`), or
for the lab's older scans the fork commit pinned in `tools/target-src` at
that lab commit. Git history between the previous scan and this one says
what happened:

| Closure | Detected by | Note |
|---|---|---|
| dependency fixed | the package left the lockfile at that version, advisory not reported again | "Fixed by upgrading handlebars 4.7.9 -> 4.7.10 … pull request #6" |
| re-identified | same advisory reported again at the new version | "Not fixed: … reported again at the new version" |
| file removed | the file no longer exists | "Not fixed: … was removed" |
| code changed | the file changed | "… changed: a fix or a moved bug. Review" |
| source unchanged | same source commit as before | "… a scanner or advisory database change. Review" |

The fork commit responsible is found on the first-parent history, with its
pull request. The image tests are explained from the two images instead: the
gate image at each lab commit, their packages (a Syft SBOM per image, cached
in `downloads/sbom/`) and the commit each was built from (the
`org.opencontainers.image.revision` label):

| Closure (images) | Detected by |
|---|---|
| relocated | same rule and package@version created by the same import (the finding moved, e.g. a renamed image) |
| re-identified | same rule and package at another version |
| not affected (VEX) | the package version is still there and `vex/openvex.json` covers it |
| fixed by upgrade / package removed | the version (or package) left the image; npm packages traced to the fork pull request, OS packages to the base image |

When the gate image moved from the official image to ours, its 131 closures
were 80 fixes and 3 removals (each with the fork pull request), 42 relocated
Trivy OS findings, 4 VEX decisions and 2 re-identified.

A closure is not a fix: these notes say which is which. `--dry-run` prints
the notes without adding them.

The gate and DefectDojo do different jobs: the gate decides whether a build
passes, with exceptions reviewed in git; DefectDojo is where findings are
triaged and tracked over time.

## Fixing a finding

Fixes to Juice Shop are merged in the fork: its CI scans the merge (source
and the image it publishes) and `./lab import-ci` brings the result into
DefectDojo, with a note on each closed finding. Before the fork existed,
fixes lived here as patches applied by `./lab target`
(`patches/juice-shop-src/`, and patches plus whole packages for the prebuilt
release DAST used to run); they were removed on 2026-12-09, once the fork
carried every fix.

The workflow the patches followed, as done for the first fix (the search SQL
injection, `0001-search-sqli-bound-parameters.patch`):

1. Record the state: `./lab static`, `./lab import-ci --local`.
2. Fix the code in `targets/`, check it by hand (`./lab serve`, curl).
3. Rescan: the gate lists the findings as "accepted but no longer found";
   a reimport marks them mitigated in DefectDojo.
4. Save the fix as patches, remove the fixed findings from
   `.security-baseline.json`, and open a pull request. Without the patch the
   gate now fails, so the bug cannot quietly come back.
5. After the merge, `./lab import-ci` closes the findings in "CI static", and
   `./lab dojo remediate` records the fix, PR and evidence on each of them.

The search SQL injection fix closed three findings: two Semgrep rules
(including the lab's own `lab.sql-query-template-literal`) and ZAP's SQL
injection alert. Juice Shop's union payload returns 0 rows after the fix.

The second fix, `0002-upgrade-sanitize-html-2`, is a dependency upgrade:
`sanitize-html` 1.4.2 -> 2.18.2. The old version stored Juice Shop's
feedback payload `<<script>Foo</script>iframe src="javascript:alert(...)">`
as a live `<iframe>`; 2.18.2 stores it as escaped text, and harmless
formatting still passes. It closed 28 dependency findings (lodash 2.4.2 and
sanitize-html 1.4.2 in Grype and OSV) and added none. Parts of it:

- the source: `package.json`, the regenerated lockfile (only the
  sanitize-html tree changes) and Juice Shop's two tests that asserted the
  bypass, now asserting it is neutralized;
- the release: the package swapped in from `modules/sanitize-html/`, and its
  `package.json` patched too, because Juice Shop refuses to start when
  installed packages do not match it;
- the baseline: the 28 fixed findings removed. Two test passwords in
  `test/api/feedback.test.ts` moved up four lines, so their line-based
  fingerprints (gitleaks redacts the secret) were re-accepted with that reason.

The same packages in the official Juice Shop image stayed flagged, as the
lab scanned that image without building it, until the lab switched to the
image built from the fork.

DAST note: ZAP reports some issues (missing CSP header, CORS) on a sample of
URLs that changes between crawls, so DefectDojo closes and reopens a few of
those findings on every DAST import. That is crawl noise, not fixes.

## Dependency updates (Renovate)

[`renovate.json5`](renovate.json5) has Renovate open pull requests for the
lab's own pins; each one runs through the gate like any other change, and
nothing is merged automatically.

| What | How |
|---|---|
| GitHub Actions | pinned to commit SHAs, one grouped pull request |
| Scanners in `tools/versions` | one weekly "scanners" pull request; run `./lab update-hashes` on its branch to refresh the SHA-256s from the published checksums |
| Comparison images in `images/images.txt` | digest refresh, monthly, tags kept |
| DefectDojo | only after approval on the Dependency Dashboard issue: back up the database and test the import locally |

Routine updates wait 7 days after a release (`minimumReleaseAge`), so a
hijacked or broken release is usually pulled before it reaches the lab.
Security fixes (from osv.dev) skip the wait and the schedule.

Juice Shop's own dependencies (handlebars, lodash...) are not in this
repository, so Renovate cannot update them here. They are updated in a fork,
[`vtr4n/juice-shop`](https://github.com/vtr4n/juice-shop) (branch
`renovate-lab`, from v20.5.0), which has its own Renovate config and a CI
running Juice Shop's tests: the application team's repository, in real life.

The fork scans itself (see [Scanning in the application's own
CI](#scanning-in-the-applications-own-ci)): each merge on `renovate-lab` is
built (`image.yml`: `ghcr.io/vtr4n/juice-shop:renovate-lab`, with a signed
build provenance attestation, rebuilt only when something in the image
changed) and scanned, and `./lab import-ci` imports that scan:

```
fork: Renovate pull request → fork CI (tests, appsec scan) → merge on renovate-lab
      → build if needed → appsec scan of the source and the published image
lab:  ./lab import-ci → the fixed findings close in DefectDojo, explained
```

The lab no longer pins the fork (`tools/app` names its repository, branch
and image): `./lab target` fetches the branch's head for local tools, and
DAST and the image comparison use the image currently published as
`:renovate-lab`. Until 2026-12-09 the lab pinned a fork commit
(`tools/target-src`) and Renovate moved it, which took up to an hour after
each merge.

### Fix plan

Renovate's security updates only cover direct dependencies, and most fixable
findings are in transitive ones (`tar` through `sqlite3`, `crypto-js` through
`pdfkit`...). `./lab fixplan` runs osv-scanner's guided remediation on the
scanned source (root and `frontend/`) and writes `reports/fix-plan.md`:

- updates within the current ranges (lockfile only: what Renovate's lockfile
  maintenance would bring), each with the vulnerabilities it fixes. Downgrades
  osv-scanner proposes here are listed apart and not counted: it counts what
  the older version avoids, not what it reintroduces (tar 7.5.22 → 7.5.21);
- a targeted lockfile update: one `npm update <packages> --package-lock-only`
  command that brings the fixes above plus those only a full re-resolve of
  the lockfile reaches (a parent's newer in-range release that requires a
  fixed child), without updating everything else. The packages are those on
  a path to a vulnerable copy that a full re-resolve changes; the command is
  run on a copy and its result scanned, so the report gives what it really
  fixes, how many lockfile entries it changes against a full re-resolve, any
  advisory it would introduce, and any `package.json` range npm raises. The
  command is then minimised: each parent package is left out in turn (in
  parallel) and stays out if the fixes are the same. npm only takes releases
  at least 3 days old (`FIXPLAN_BEFORE_DAYS`, npm `--before`): a malicious
  version is usually pulled within that time;
- upgrades of direct dependencies ranked by how many vulnerabilities, and
  how many of the gate's findings, each one fixes: which Renovate updates
  are worth approving first;
- what no update fixes (needs an override, a replacement or a decision).

Each upgrade is matched to the fork's Renovate Dependency Dashboard
(`scripts/renovate_dashboard.py`): the box to tick, an open pull request, or
"already in the fork" when the fork's current lockfile has the fix (the fork
may have moved since the plan's scan). A "Ready to approve" line lists the boxes to
tick, e.g. `renovate/sqlite3-6.x` (14 fixes). It only reads the dashboard.

It is advice, not a gate, and applies nothing: `osv-scanner fix` rewrites the
files it is given, so it only sees copies of `package.json` and
`package-lock.json` in an empty directory (not the project's `.npmrc`), and
resolves with `npm install --package-lock-only --ignore-scripts`. The steps
run in parallel; the osv-scanner "relax" runs take the most time (about 3
minutes for the root on a GitHub runner, 2 for `frontend/`), and the whole
plan takes about an hour of CPU, so CI runs it weekly and on demand (summary
on the run's page). `--reuse` on `scripts/fix-plan.py` re-renders the report
from the saved `fix-plan.json`. Development dependencies are included and
labelled "dev" (cross-spawn, a dev-only critical, was invisible otherwise);
`FIXPLAN_DEV=0` limits the plan to production dependencies.

### Lockfile fix pull requests

`./lab fixplan --apply` works out only the targeted lockfile update (about a
minute, no "relax" step) and writes the verified lockfiles into
`TARGET_SRC`, for each project where it fixes something, introduces nothing
and leaves `package.json` alone. npm never runs in the checkout itself: the
lockfile written is the one produced and scanned on a copy. The pull
request text (each advisory fixed, with its package) goes to
`reports/fix-pr.md`.

The reusable workflow `.github/workflows/appsec-fix.yml` does this in the
application's own repository and opens or updates one standing pull request
on the branch `appsec/lockfile-fixes`; the application's tests and AppSec
scan run on it, and a person merges it. Each run starts again from the base
branch: it pushes only when the result differs (so CI does not rerun for
nothing), and closes the pull request when nothing is left to fix. The
Juice Shop fork calls it weekly and on demand.

Pushing uses a GitHub App installed on the application's repository only,
with Contents and Pull requests write: a pull request opened with the
workflow's own `GITHUB_TOKEN` would not start the application's CI. The
App's token is created after npm and the scanners have run. To set it up:
GitHub → Settings → Developer settings → GitHub Apps → New GitHub App, no
webhook, repository permissions Contents and Pull requests "Read and write",
"Only on this account"; install it on the application's repository only;
generate a private key; in the application's repository store the App's
client ID as the variable `APPSEC_FIX_CLIENT_ID` and the key as the secret
`APPSEC_FIX_PRIVATE_KEY`.

## Scanning in the application's own CI

`.github/workflows/appsec-scan.yml` is a reusable workflow: an application
repository calls it, pinned to a lab commit, to run the same pipeline (secrets,
SAST, SCA, IaC, image, gate) on its own code, with the lab's pinned tools and
rules. Tool and rule changes then reach the application as normal Renovate
pull requests (the `uses: ...@<sha>` reference).

```yaml
jobs:
  appsec:
    uses: vtr4n/appsec-lab-2026/.github/workflows/appsec-scan.yml@<sha>
    permissions:
      contents: read
      security-events: write
    with:
      image: ghcr.io/owner/app:tag@sha256:...   # optional, a registry reference
      vex: vex/openvex.json                     # optional, in the application's repository
```

- The gate reads the application's own baseline (`baseline`, default
  `.security-baseline.json`): exceptions live and are reviewed with the code.
- `blocking: false` (the default) reports without failing the run, to try the
  gate before it can block merges.
- No `vex` input means no VEX: the lab's own document is for Juice Shop.
- The reports, plus `scan-context.json` (repository, commit, lab commit, gate
  result), are kept as an artifact for the DefectDojo import.
- The job runs on its own runner: an image the caller built but did not push
  is not available to it.

The Juice Shop fork calls it on pull requests (source) and after each push to
`renovate-lab` (source and the image just published, by digest), and
`./lab import-ci` imports those runs into DefectDojo's "CI static" engagement:
a fix merged in the fork reaches DefectDojo after one CI run. DAST still runs in the lab. "CI static" has one source at
a time (`--repo vtr4n/appsec-lab-2026` imports the lab's own static scans
instead): importing both would close and reopen findings on every import.

The gate's fingerprints depend on file paths, which scanners write relative
to their working directory, to the scanned tree, or absolute. Reports made in
CI are stamped with CI's paths (`gate.py --root <workspace>/src --cwd
<workspace>`, from the run's `scan-context.json`), so the fingerprints are
the ones CI computed: the switch from the lab's scans to the fork's kept every
finding's identity, and only real changes closed or opened findings.

`./lab image --gate` takes the same settings locally: `GATE_IMAGE` (a reference,
`docker:<local image>` or `none`), `GATE_IMAGE_NAME` and `VEX_FILE`.
`appsec-scan-selftest.yml` runs the workflow on this repository when it changes.

## Custom Semgrep rules

`rules/semgrep/` has three rules, each with a test file (`./lab test-rules`):

- `lab.sql-query-template-literal`: raw SQL built with template literals or string concatenation.
- `lab.url-allowlist-substring-match`: allowlists checked with `includes()`/`startsWith()`
  (open redirect / SSRF). It is the only rule that finds Juice Shop's redirect bug.
- `lab.request-data-to-code-execution`: taint from `req.*` into `eval`, `Function` and `vm`.

## Ground truth

Juice Shop marks the vulnerable lines of its coding challenges with
`vuln-code-snippet vuln-line` comments. `./lab truth` counts how many of those
lines each tool flagged. That is recall on known bugs, not precision; most of
what is missed is business logic and access control, which pattern-based tools
cannot see. See `reports/ground-truth.md`.

## Manual testing

`./lab serve` runs the Juice Shop image on `127.0.0.1:3000` for Open Suite, Burp or a browser
(Podman, or Docker if installed; `CONTAINER_CLI` chooses).

## Safety

- Juice Shop runs as a container published on 127.0.0.1 only
  (`-p 127.0.0.1:3000:3000`), so it is never reachable from the network.
- ZAP listens on 127.0.0.1:8099 (`ZAP_PORT`), not 8080, which Open Suite uses,
  and its heap is capped at 2 GB (`ZAP_MEM`).
- Semgrep runs with `--metrics=off`.

## Pre-commit hook

`./lab hooks /path/to/repo` installs a hook that runs gitleaks on the staged
changes and the custom Semgrep rules on staged JS/TS files.

## Other targets

Every scan takes `TARGET_SRC`, for example `TARGET_SRC=~/code/myapp ./lab static`.
`./lab truth` only makes sense for Juice Shop.

## CI

Two GitHub Actions workflows call the same `./lab` commands as a local run:

- `.github/workflows/appsec.yml` (static): every push and pull request, weekly
  on Mondays (new CVEs appear even when the code does not change), and on
  demand. Runs the Semgrep rule tests, `./lab static` and the gate.
- `.github/workflows/appsec-dast.yml` (DAST): weekly and on demand, because it
  takes about 10 minutes. Starts Juice Shop inside the job and runs the ZAP plan.
- `.github/workflows/appsec-images.yml` (image report): weekly, on demand and
  when `images/` or `vex/` change. Scans all images in `images/images.txt`,
  writes the comparison table to the run page, and reports pinned digests whose
  tags have moved (`./lab digests`; a moved tag also shows as a warning). It
  does not gate: the Juice Shop image is gated by the static workflow.

Both write the gate summary to the run page, keep `reports/` as an artifact for
30 days and, in a public repository, upload the SARIF files to code scanning
(Security tab). Alerts for Juice Shop files show without a code view, because
the target is fetched at run time rather than stored in the repository.

The tool cache key includes `tools/versions`, so changing a pinned version
reinstalls (and re-verifies) that tool.

### Expected surprises

- Semgrep's registry rules and the Grype/OSV/Trivy databases change over time.
  A CI run can therefore report findings that were not there locally: that is
  the pipeline working. Triage them, then fix or `./lab accept` with a reason.
- The baseline's exceptions expire after 90 days by default (2027-03-08 for the
  initial set); after that the gate fails until each one is reviewed again.
