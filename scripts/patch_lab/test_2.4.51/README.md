# Apache httpd 2.4.51 — local patch lab

This lab extracts `ap_normalize_path()` from the 2.4.51 source tree downloaded by `scripts/fetch_httpd.py`. It runs a standalone C harness with two simulated URL-decoding modes (`legacy` and `keep-unreserved`), not two Apache releases. No server is launched.

From the repository root, in Bash (Linux/macOS/WSL):

```bash
python3 scripts/fetch_httpd.py
bash scripts/patch_lab/test_2.4.51/build.sh
bash scripts/patch_lab/test_2.4.51/test.sh
```

The build script accepts an optional absolute path to a local `util.c`; it does not verify the version of that override. Generated files go in `out/` and are ignored by Git. The smoke tests check extraction, execution of both modes, a normal path and rejection of plain above-root traversal. They do not prove absence of vulnerabilities. The URL-decoding stage and filesystem semantics are simplified; the extractor assumes an unindented closing brace.
