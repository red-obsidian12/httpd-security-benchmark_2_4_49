#!/usr/bin/env python3
"""Turn raw Trivy/Grype/Syft JSON into tidy CSVs for the httpd study."""
import json, os, csv, collections
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from scan import TAGS

BASE = os.path.join(os.path.dirname(__file__), "..")
RAW, OUT = f"{BASE}/raw", f"{BASE}/results"
os.makedirs(OUT, exist_ok=True)

def scanned_tags():
    """Only tags with all three scanner reports are included in this run."""
    required = ("trivy", "grype", "sbom")
    return [tag for tag in TAGS
            if all((Path(RAW) / f"{kind}_{tag}.json").is_file() for kind in required)]


def load_tag_dates(tags):
    """Fetch only the analyzed tags from Docker Hub and write minimal tags.json.

    If Docker Hub is unavailable, an existing tags.json may be used as a
    clearly signaled offline fallback, but only for matching analyzed tags.
    """
    path = Path(BASE) / "tags.json"
    cached = {}
    if path.is_file():
        try:
            entries = json.loads(path.read_text(encoding="utf-8"))
            cached = {entry["name"]: entry for entry in entries
                      if isinstance(entry, dict) and "name" in entry}
        except (OSError, ValueError, TypeError):
            print("Warning: existing tags.json cannot be read; fetching fresh metadata")

    def fetch_tag(tag):
        url = f"https://hub.docker.com/v2/repositories/library/httpd/tags/{tag}/"
        try:
            req = Request(url, headers={"User-Agent": "httpd-sbom-study/1.0", "Accept": "application/json"})
            with urlopen(req, timeout=8) as response:
                info = json.load(response)
            if info.get("name") != tag or not info.get("last_updated"):
                raise ValueError("missing name or last_updated")
            entry = {"name": tag, "last_updated": info["last_updated"]}
        except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
            previous = cached.get(tag)
            if previous and previous.get("last_updated"):
                print(f"Warning: Docker Hub unavailable for {tag} ({exc}); using cached last_updated")
                entry = {"name": tag, "last_updated": previous["last_updated"]}
            else:
                print(f"Warning: no Docker Hub date for {tag} ({exc}); leaving image_date blank")
                entry = {"name": tag, "last_updated": ""}
        return entry

    with ThreadPoolExecutor(max_workers=6) as pool:
        entries = list(pool.map(fetch_tag, tags))

    path.write_text(json.dumps(entries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Generated tags.json with {len(entries)} analyzed tags")
    return {entry["name"]: entry["last_updated"][:10] for entry in entries}

SEV = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "OTHER"]


def norm(s):
    s = (s or "").upper()
    return s if s in SEV[:4] else "OTHER"   # UNKNOWN / Negligible -> OTHER


def vkey(tag):
    v = tag.split("-")[0]
    return (int(v.split(".")[2]), tag.endswith("alpine"))


tags = scanned_tags()
if not tags:
    raise SystemExit("No complete scan sets in raw/. Run e.g. python scripts/scan.py 2.4.69 first.")
partial = [tag for tag in TAGS if tag not in tags and
           any((Path(RAW) / f"{kind}_{tag}.json").exists() for kind in ("trivy", "grype", "sbom"))]
if partial:
    print("Warning: skipping tags with incomplete reports: " + ", ".join(partial))
dates = load_tag_dates(tags)
summary, findings = [], []
for tag in tags:
    try:
        t = json.load(open(f"{RAW}/trivy_{tag}.json"))
        g = json.load(open(f"{RAW}/grype_{tag}.json"))
        s = json.load(open(f"{RAW}/sbom_{tag}.json"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Invalid reports for {tag}: {exc}")
    tv = {}
    for r in t.get("Results", []):
        for v in r.get("Vulnerabilities") or []:
            tv[(v["VulnerabilityID"], v["PkgName"])] = v
            findings.append(dict(tag=tag, tool="trivy", id=v["VulnerabilityID"], pkg=v["PkgName"],
                                 version=v.get("InstalledVersion"), fixed=v.get("FixedVersion") or "",
                                 severity=norm(v.get("Severity")), cwe=";".join(v.get("CweIDs") or []),
                                 kind="app" if v["PkgName"] == "httpd" else "os"))
    gv = {}
    for m in g["matches"]:
        v, a = m["vulnerability"], m["artifact"]
        # grype may report a GHSA/DSA id with the CVE in relatedVulnerabilities
        vid = v["id"]
        if not vid.startswith("CVE"):
            rel = [r["id"] for r in m.get("relatedVulnerabilities", []) if r["id"].startswith("CVE")]
            vid = rel[0] if rel else vid
        gv[(vid, a["name"])] = m
        findings.append(dict(tag=tag, tool="grype", id=vid, pkg=a["name"], version=a["version"],
                             fixed=";".join(v.get("fix", {}).get("versions", [])),
                             severity=norm(v.get("severity")), cwe="",
                             kind="app" if a["type"] == "binary" and a["name"] == "httpd" else "os"))
    tc = collections.Counter(norm(v.get("Severity")) for v in tv.values())
    gc = collections.Counter(norm(m["vulnerability"].get("severity")) for m in gv.values())
    tids, gids = {k[0] for k in tv if k[0].startswith("CVE-")}, {k[0] for k in gv if k[0].startswith("CVE-")}
    os_info = t["Metadata"].get("OS", {})
    row = dict(tag=tag, httpd=tag.split("-")[0], variant="alpine" if "alpine" in tag else "debian",
               image_date=dates.get(tag, ""), scan_date=t.get("CreatedAt", "")[:10], os=f'{os_info.get("Family")} {os_info.get("Name")}',
               sbom_components=len(s.get("components", [])),
               sbom_packages=sum(1 for c in s.get("components", []) if c.get("type") == "library"),
               sbom_apps=";".join(c["name"] for c in s.get("components", []) if c.get("type") == "application"),
               trivy_total=len(tv), grype_total=len(gv),
               cve_both=len(tids & gids), cve_only_trivy=len(tids - gids), cve_only_grype=len(gids - tids),
               trivy_httpd_app=sum(1 for k in tv if k[1] == "httpd"),
               grype_httpd_app=sum(1 for m in gv.values() if m["artifact"]["type"] == "binary" and m["artifact"]["name"] == "httpd"),
               # kernel headers package: Trivy lists every kernel CVE for it, Grype ignores it
               trivy_kernel_headers=sum(1 for k in tv if k[1] == "linux-libc-dev"),
               # Trivy "Status": fixed = a patched package exists; affected / will_not_fix /
               # fix_deferred = no fix available from the distribution yet
               trivy_fixable=sum(1 for k, v in tv.items() if k[1] != "linux-libc-dev" and v.get("Status") == "fixed"),
               trivy_no_fix=sum(1 for k, v in tv.items() if k[1] != "linux-libc-dev" and v.get("Status") != "fixed"))
    for sv in SEV:
        row[f"trivy_{sv.lower()}"] = tc.get(sv, 0)
        row[f"grype_{sv.lower()}"] = gc.get(sv, 0)
    summary.append(row)

findings = list({(r["tag"], r["tool"], r["id"], r["pkg"]): r for r in findings}.values())
for name, rows in (("summary.csv", summary), ("findings.csv", findings)):
    with open(f"{OUT}/{name}", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
print(f"{len(summary)} images, {len(findings)} findings")
