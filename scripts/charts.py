#!/usr/bin/env python3
"""Charts for the httpd study (reads results/summary.csv)."""
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BASE = os.path.join(os.path.dirname(__file__), "..")
OUT = f"{BASE}/results"
df = pd.read_csv(f"{OUT}/summary.csv")
df["minor"] = df["httpd"].str.split(".").str[2].astype(int)
df = df.sort_values(["minor", "variant"])
plt.rcParams.update({"font.size": 11, "axes.spines.top": False, "axes.spines.right": False})
BLUE, ORANGE, GREY = "#2a6fdb", "#e8833a", "#9aa0a6"

# 1. total CVEs per version, debian vs alpine, both tools
fig, ax = plt.subplots(figsize=(10, 5))
for variant, color in (("debian", BLUE), ("alpine", ORANGE)):
    d = df[df.variant == variant]
    ax.plot(d.httpd, d.trivy_total - d.trivy_kernel_headers, "o-", color=color, label=f"{variant} (Trivy)")
    ax.plot(d.httpd, d.grype_total, "s--", color=color, alpha=.6, label=f"{variant} (Grype)")
k = df[(df.variant == "debian") & (df.trivy_kernel_headers > 0)]
for _, r in k.iterrows():
    ax.annotate(f"+{r.trivy_kernel_headers:,} kernel-header CVEs\nhidden (Trivy only)", (r.httpd, r.trivy_total - r.trivy_kernel_headers),
                xytext=(50, -110), textcoords="offset points", ha="left", fontsize=9, color="#555",
                arrowprops=dict(arrowstyle="-", color="#999"))
ax.set_title("Known vulnerabilities in each httpd image (" + ", ".join(sorted(df.scan_date.dropna().unique())) + ")")
ax.set_xlabel("httpd image version"); ax.set_ylabel("Vulnerability findings")
ax.legend(frameon=False); fig.tight_layout(); fig.savefig(f"{OUT}/01_cves_per_version.png", dpi=160)

# 2. severity breakdown (Grype, debian)
fig, ax = plt.subplots(figsize=(10, 5))
d = df[df.variant == "debian"]
bottom = None
for sev, color in (("critical", "#b3261e"), ("high", "#e8833a"), ("medium", "#f2c14e"), ("low", "#9cc5a1"), ("other", GREY)):
    vals = d[f"grype_{sev}"].values
    ax.bar(d.httpd, vals, bottom=bottom, color=color, label=sev.capitalize())
    bottom = vals if bottom is None else bottom + vals
ax.set_title("Severity of findings in httpd (Debian-based), Grype")
ax.set_xlabel("httpd image version"); ax.set_ylabel("Findings")
ax.legend(frameon=False); fig.tight_layout(); fig.savefig(f"{OUT}/02_severity_debian.png", dpi=160)

# 3. what each tool sees: OS packages vs the httpd binary itself
fig, ax = plt.subplots(figsize=(10, 5))
d = df[df.variant == "debian"]
ax.bar(d.httpd, d.grype_httpd_app, color=BLUE, label="Grype: CVEs in httpd itself")
ax.plot(d.httpd, d.trivy_httpd_app, "x", color="#b3261e", markersize=10, label="Trivy: CVEs in httpd itself")
ax.set_title("CVEs in the httpd binary (compiled from source, not an OS package)")
ax.set_xlabel("httpd image version"); ax.set_ylabel("CVEs affecting httpd")
ax.legend(frameon=False); fig.tight_layout(); fig.savefig(f"{OUT}/03_httpd_binary_blindspot.png", dpi=160)

# 5. can you actually fix it? Trivy status, Debian images (kernel headers excluded)
fig, ax = plt.subplots(figsize=(10, 5))
d = df[df.variant == "debian"]
ax.bar(d.httpd, d.trivy_fixable, color=BLUE, label="Fix available (update the package)")
ax.bar(d.httpd, d.trivy_no_fix, bottom=d.trivy_fixable, color=GREY, label="No fix from Debian yet")
for x, a, b in zip(d.httpd, d.trivy_fixable, d.trivy_no_fix):
    ax.text(x, a + b + 10, f"{a / (a + b):.0%}" if a + b else "n/a", ha="center", fontsize=9, color="#333")
ax.set_title("Debian-based httpd images: how many findings can be fixed? (Trivy, % = fixable)")
ax.set_xlabel("httpd image version"); ax.set_ylabel("Findings")
ax.legend(frameon=False, loc="upper left"); fig.tight_layout(); fig.savefig(f"{OUT}/05_fixable_debian.png", dpi=160)

# 6. do the two tools agree? unique CVE ids per image
fig, ax = plt.subplots(figsize=(10, 5))
d = df[df.variant == "debian"]
ax.bar(d.httpd, d.cve_both, color="#5f6b7a", label="Found by both")
ax.bar(d.httpd, d.cve_only_grype, bottom=d.cve_both, color=BLUE, label="Only Grype")
ax.bar(d.httpd, d.cve_only_trivy, bottom=d.cve_both + d.cve_only_grype, color=ORANGE, label="Only Trivy")
ax.set_title("Trivy vs Grype on the same Debian-based images (unique CVE IDs)")
ax.set_xlabel("httpd image version"); ax.set_ylabel("Unique CVE IDs")
ax.set_yscale("symlog", linthresh=100)
ax.legend(frameon=False, loc="upper left"); fig.tight_layout(); fig.savefig(f"{OUT}/06_tool_agreement.png", dpi=160)
print("charts written")
