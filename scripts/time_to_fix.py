#!/usr/bin/env python3
"""Time-to-fix and CWE view of the CVEs found in httpd itself.

Joins: Grype findings (which CVE affects which image) + NVD (publish date, CWE, CVSS,
affected version ranges) + release dates of each httpd version from the git tags of apache/httpd.
Usage: python3 time_to_fix.py /path/to/httpd-git-clone
"""
import json, os, subprocess, sys, collections
from datetime import date
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker

BASE = os.path.join(os.path.dirname(__file__), "..")
RES, NVD = f"{BASE}/results", f"{BASE}/raw/nvd"
if len(sys.argv) != 2:
    raise SystemExit("Usage: python scripts/time_to_fix.py sources/httpd-src")
SRC = sys.argv[1]


def vnum(v):
    try:
        return int(str(v).split(".")[2]) if str(v).startswith("2.4.") else None
    except Exception:
        return None


# release date of every 2.4.x tag
tags = subprocess.run(["git", "-C", SRC, "for-each-ref", "--format=%(refname:short) %(creatordate:short)",
                       "refs/tags"], capture_output=True, text=True, check=True).stdout.split("\n")
release = {t.split()[0]: date.fromisoformat(t.split()[1]) for t in tags if vnum(t.split(" ")[0]) is not None}
# Two tags in the GitHub mirror were re-created long after the release:
#  2.4.55 is dated 2024-04-03 but was released on 2023-01-17 (GA announcement, ApacheLounge, 18 Jan 2023);
#  2.4.28 is dated 2019-01-17; as a guard a release can never be later than any newer release.
release["2.4.55"] = date(2023, 1, 17)
ordered = sorted(release, key=vnum)
for i, v in enumerate(ordered):
    release[v] = min([release[v]] + [release[w] for w in ordered[i + 1:]])


def next_release(v):
    later = [t for t in ordered if vnum(t) > vnum(v)]
    return later[0] if later else ""


def nvd_range(c):
    """(first vulnerable 2.4.x release, first fixed 2.4.x release) from the NVD CPE configuration."""
    starts, fixes = [], []
    for cfg in c.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable") or ":apache:http_server:" not in m["criteria"]:
                    continue
                exact = m["criteria"].split(":")[5]
                if vnum(m.get("versionEndExcluding")):
                    fixes.append(m["versionEndExcluding"])
                elif vnum(m.get("versionEndIncluding")):
                    fixes.append(next_release(m["versionEndIncluding"]))
                elif vnum(exact):
                    fixes.append(next_release(exact)); starts.append(exact)
                if vnum(m.get("versionStartIncluding")):
                    starts.append(m["versionStartIncluding"])
                elif vnum(m.get("versionStartExcluding")):
                    starts.append(next_release(m["versionStartExcluding"]))
                elif m.get("versionEndExcluding") or m.get("versionEndIncluding"):
                    starts.append("2.4.0")  # open range: every 2.4.x before the fix
    starts, fixes = [x for x in starts if vnum(x) is not None], [x for x in fixes if vnum(x)]
    return (min(starts, key=vnum) if starts else ""), (max(fixes, key=vnum) if fixes else "")


f = pd.read_csv(f"{RES}/findings.csv", low_memory=False)
app = f[((f.kind == "app") & (f.pkg == "httpd") & (f.tool == "grype")) & f.id.str.startswith("CVE")]
rows = []
for cve, g in app.groupby("id"):
    p = f"{NVD}/{cve}.json"
    if not os.path.exists(p) or not json.load(open(p)).get("vulnerabilities"):
        raise SystemExit(f"Missing or empty NVD record: {cve}")
    c = json.load(open(p))["vulnerabilities"][0]["cve"]
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w["description"]})
    score = sev = vector = ""
    for k in ("cvssMetricV31", "cvssMetricV30"):
        if c.get("metrics", {}).get(k):
            m = c["metrics"][k][0]["cvssData"]
            score, sev, vector = m["baseScore"], m["baseSeverity"], m["vectorString"]
            break
    start, fix = nvd_range(c)
    pub = date.fromisoformat(c["published"][:10])
    fix_date, start_date = release.get(fix), release.get(start)
    affected = sorted(g.tag.str.split("-").str[0].unique(), key=vnum)
    rows.append(dict(cve=cve, published=pub, cwe=";".join(cwes), cvss=score, severity=sev, vector=vector,
                     first_vulnerable=start, first_vulnerable_release=start_date or "",
                     fixed_in=fix, fix_release=fix_date or "",
                     disclosure_to_fix_days=(fix_date - pub).days if fix_date else "",
                     latent_years=round((fix_date - start_date).days / 365.25, 1) if fix_date and start_date else "",
                     in_kev=bool(c.get("cisaExploitAdd")),
                     oldest_scanned_affected=affected[0], newest_scanned_affected=affected[-1],
                     images_affected=g.tag.nunique()))

df = pd.DataFrame(rows).sort_values("published")
df.to_csv(f"{RES}/httpd_cves.csv", index=False)
real = df[(df.fixed_in != "") & (df.fix_release != "")]
print(len(df), "httpd CVEs with NVD data;", len(df) - len(real), "without a mapped fix release (unresolved)")

# CWE ranking (real CVEs only, NVD-CWE-* placeholders dropped)
cw = collections.Counter(x for s in real.cwe for x in s.split(";") if x.startswith("CWE-"))
pd.DataFrame(cw.most_common(), columns=["cwe", "cves"]).to_csv(f"{RES}/httpd_cwe_counts.csv", index=False)
print("top CWEs:", cw.most_common(10))

d = real.copy()
d["severity"] = d.severity.where(d.severity.isin(["CRITICAL", "HIGH", "MEDIUM", "LOW"]), "OTHER")
d["disclosure_to_fix_days"] = d.disclosure_to_fix_days.astype(int)
print("disclosure->fix: median", d.disclosure_to_fix_days.median(), "days; fixed on or before disclosure:",
      f"{(d.disclosure_to_fix_days <= 0).mean():.0%}", "; max", d.disclosure_to_fix_days.max())
lat = d[d.latent_years != ""].copy(); lat["latent_years"] = lat.latent_years.astype(float)
print("latent years: median", lat.latent_years.median(), "; share >= 5y", f"{(lat.latent_years >= 5).mean():.0%}",
      "; n", len(lat), "; KEV:", list(d[d.in_kev].cve))

# Chart: how many httpd CVEs did each release fix? (stacked by severity)
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})
fig, ax = plt.subplots(figsize=(10, 5))
rel = sorted(d.fixed_in.unique(), key=vnum)
labels = [f"{v}\n{release[v]:%b %Y}" for v in rel]
bottom = [0] * len(rel)
for sev, cl in (("CRITICAL", "#b3261e"), ("HIGH", "#e8833a"), ("MEDIUM", "#f2c14e"), ("LOW", "#9cc5a1"), ("OTHER", "#9aa0a6")):
    vals = [int(((d.fixed_in == v) & (d.severity == sev)).sum()) for v in rel]
    ax.bar(labels, vals, bottom=bottom, color=cl, label=sev.capitalize())
    bottom = [a + b for a, b in zip(bottom, vals)]
for x, t in zip(labels, bottom):
    ax.text(x, t + .3, str(t), ha="center", fontsize=9, color="#333")
ax.set_ylabel("httpd CVEs fixed"); ax.yaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
ax.set_title("httpd CVEs fixed by each release (CVEs present in our 18 images)")
ax.tick_params(axis="x", labelsize=8)
ax.legend(frameon=False, ncol=4, loc="upper left")
fig.tight_layout(); fig.savefig(f"{RES}/04_fixes_per_release.png", dpi=160)
print("chart written")
