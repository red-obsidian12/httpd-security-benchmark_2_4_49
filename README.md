# Apache httpd Security Benchmark — How Fast Does Software Rot?

An empirical study of known vulnerabilities across 18 Apache HTTP Server Docker image tags, comparing Debian and Alpine, Syft SBOMs, Trivy and Grype findings, inferred remediation intervals and source-level patch behavior.

**Foundations of Cybersecurity — University of Pavia**



## Repository structure

```text
scripts/                 Python analysis and download scripts
scripts/patch\_lab/       Combined and per-version local C labs
results/                 Processed scan tables, figures and lab output
raw/                     Scanner JSON and NVD cache (ignored)
sources/                 Downloaded Apache source trees (ignored)
tags.json                Historical Docker Hub metadata snapshot
requirements.txt         Python dependencies
```

## 1\. Setup

Install Python 3.10+, Git, [Syft](https://github.com/anchore/syft), [Grype](https://github.com/anchore/grype), and [Trivy](https://github.com/aquasecurity/trivy). Put their executables on PATH. The scanners read registry images without a Docker daemon. For the C lab, use Bash and GCC on Linux, macOS or WSL.

Run all commands from the repository root unless stated otherwise.

Linux/macOS/WSL:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Windows PowerShell (no activation required):

```powershell
python -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt
```

For the remaining Python commands on Windows, replace `python` with `.\\.venv\\Scripts\\python.exe`. Check installations:

```bash
syft version
grype version
trivy --version
git --version
```

## 2\. Scan images

Quick scan of one tag:

```bash
python scripts/scan.py 2.4.49
```

Full benchmark (all 18 tags, sequential by default):

```bash
python scripts/scan.py
```

Optional parallelism: `python scripts/scan.py --workers 3`. The default platform for new scans is `linux/amd64`. Existing structurally valid JSON reports are reused. For a fresh experiment, first archive and move the old `raw/` directory; do not mix old and new reports. `--force` overwrites reports; `--raw-dir` can isolate a separate scan, but analysis reads `raw/`. A nonzero exit indicates failure. Internet access is required for downloads and database updates.

The default tags are Debian and Alpine variants of 2.4.49, 2.4.50, 2.4.54, 2.4.57, 2.4.59, 2.4.62, 2.4.65, 2.4.67 and 2.4.69.

## 3\. Analyze and plot

```bash
python scripts/analyze.py
python scripts/charts.py
```

Analysis requires all 54 scanner reports under `raw/`. It produces `summary.csv`, `findings.csv` and figures 01, 02, 03, 05 and 06. Findings are deduplicated by image tag, scanner, vulnerability ID and package name; this intentionally collapses multiple versions/locations of the same named package. Trivy/Grype agreement counts distinct CVE IDs. Figure 01 and fixability counts exclude `linux-libc-dev`; figure 06 includes it and uses a symmetric log scale. Only Grype binary matches named `httpd` are used for Apache-specific NVD analysis. Scanner matches do not establish exploitability.

## 4\. Download Apache sources and estimate remediation intervals

```bash
python scripts/fetch\_httpd.py
python scripts/fetch\_nvd.py
python scripts/time\_to\_fix.py sources/httpd-src
```

The source downloader clones the Apache GitHub mirror and creates three detached worktrees:

```text
sources/httpd-src/       Git history and tags
sources/httpd-2.4.49/    Source tree
sources/httpd-2.4.50/    Source tree
sources/httpd-2.4.51/    Source tree
```

NVD responses are cached under `raw/nvd/`. An optional `NVD\_API\_KEY` environment variable speeds requests. Never commit a key. The last command generates `httpd\_cves.csv`, `httpd\_cwe\_counts.csv` and figure 04. These three outputs are not included in the corrected snapshot until the Git-dependent stage is rerun. Inferred fix versions and introduction dates use NVD CPE bounds and Git tag dates; they are estimates, not verified vendor advisory dates. The original script includes a manual date correction for 2.4.55 and a monotonic-date heuristic. Unmapped fixes are unresolved, not automatically false positives. A negative disclosure-to-fix interval means the inferred release predates NVD publication; it is not patch development time.

## 5\. Patch lab (Bash, GCC)

```bash
python scripts/fetch\_httpd.py
bash scripts/patch\_lab/build.sh > results/patch\_lab\_output.txt
bash scripts/patch\_lab/test\_2.4.49/test.sh
bash scripts/patch\_lab/test\_2.4.50/test.sh
bash scripts/patch\_lab/test\_2.4.51/test.sh
```

On Windows use WSL for this section (set up Python and Git inside WSL). The combined lab reads each downloaded `server/util.c`; individual labs simulate two URL-decoding modes. The harness is a simplified function-level test, not a full HTTP server or proof of remote exploitability. Historical vulnerable releases must not be deployed. See the individual lab READMEs for details.

## 6\. Reproducibility and data

The supplied raw scanner snapshot was collected on 19 November 2026 (all 18 Trivy report timestamps); the earlier 5 November results are a separate historical dataset. The corrected scan tables and five scan figures were regenerated from the November 19 raw data. `results/scan\_metadata.csv` records observed tool versions and Trivy image digests where available. `tags.json` is a historical metadata snapshot, not proof of the scanned image's build date or digest. The previous lab output was regenerated using the three supplied local `util.c` files; their identity with upstream tags has not been independently checked.

Raw reports are not tracked in Git. Preserve the original archive privately, review personal paths and credentials before publication, and attach a sanitized archive to a GitHub Release if exact replication is needed. Extract it into the repository so that `raw/trivy\_\*.json`, `raw/grype\_\*.json`, `raw/sbom\_\*.json` and `raw/nvd/` exist. Rerunning live scans can produce different results because tags and databases change. Record image digests, platform, scanner/database versions and upstream commit hashes for future runs.

## References

* [Apache source](https://github.com/apache/httpd)
* [Apache security advisories](https://httpd.apache.org/security/vulnerabilities_24.html)
* [Docker Official Image: httpd](https://hub.docker.com/_/httpd)
* [National Vulnerability Database](https://nvd.nist.gov/)

Apache httpd is third-party software under its own license. This project is intended for educational security research.

