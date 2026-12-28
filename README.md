# Metadata Analyzer

Metadata and hidden-content analyzer built with Flask.

## Hidden-content checks

Uploaded files and archive members are inspected in memory; ZIP and Office
entries are never extracted to disk. Results include a SHA-256 digest for every
file and findings with a `severity` and plain-English `explanation`. The
overall level is `High risk`, `Suspicious`, `No warning signs found`, or
`Unable to assess` when analysis could not be completed.

Within the archive inspection limits, ZIP and Office results list every entry
with its path and compressed and uncompressed sizes. Inspection stops before
reading entry contents if an archive has more than 5,000 entries or declares
more than 1 GiB of uncompressed content. Otherwise, checks flag suspicious
paths, hidden dot-prefixed entries, executables and scripts, nested archives,
and per-entry compression ratios over 1000:1. Office checks also look for VBA
projects, external relationships, embedded objects, and hidden Excel sheets.
PDF checks use pypdf to inspect JavaScript, launch and open actions, and
embedded files. PDF, JPEG, PNG, GIF, and ZIP files are checked for bytes
appended after their recognized end marker. Dataset profiling is capped at
100,000 rows, 1,000 columns, and 1,000,000 cells; image analysis is capped at
40 million pixels.

## Website checks

The URL field fetches public HTTP(S) pages without sending cookies or
credentials. The checker validates DNS results before each request and redirect,
blocks private, loopback, link-local, and known cloud-metadata addresses, follows
at most five redirects, reads at most 2 MiB, and applies a ten-second request
deadline. It parses HTML without executing it and reports page metadata,
security headers, cookie attributes, external resource domains, and risky forms
or inline scripts. Missing security headers are Low-severity advice and do not
by themselves increase the risk level. Blocked local/private addresses and
fetch failures are reported as `Unable to assess`; blocked addresses use the
message `Blocked: this address points to your own computer or network`. The
checker only reports where the page loads resources from; it cannot see where
the site's server later sends data.

## Reports and request safeguards

The browser form renders a results page with the overall level first, followed
by findings and analysis details. API clients that request JSON receive the
same report structure. Reports include a limits notice. Uploads are capped at
20 MiB; each request has a 30-second deadline, and analyzer work runs in a
separate process with a 25-second timeout so a stuck parser can be stopped.
Requests are rate limited to 10 per IP address per minute in each application
process. Deployments with multiple workers should enforce a shared rate limit
at the reverse proxy or gateway as well.

## Package purposes

- **Flask 3.1.2**: web application framework and HTTP upload handling.
- **Werkzeug 3.1.9**: request-size error handling and in-memory upload streams.
- **pytest 8.4.2**: test runner used for route and lifecycle coverage.
- **Pillow 12.1.0**: reads image dimensions and EXIF metadata without executing image content.
- **pypdf 6.6.0**: safely parses PDF structure and metadata.
- **defusedxml 0.7.1**: safely parses Office core-property XML and blocks unsafe XML expansion.
- **openpyxl 3.1.5**: reads Excel workbooks in read-only mode without evaluating macros or formulas.

## Install and run locally

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
$env:FLASK_APP = "app"
$env:METADATA_ANALYZER_SECRET_KEY = "replace-with-a-random-local-secret"
python -m flask run
```

Debug mode is off by default. To enable it only for local development:

```powershell
$env:METADATA_ANALYZER_DEBUG = "true"
python -m flask run --debug
```

## Run tests

```powershell
.\.venv\Scripts\python.exe scripts\run_tests.py
```

The end-to-end fixtures live under `tests/samples/`. To regenerate them after
editing `tests/build_samples.py`, run `.\.venv\Scripts\python.exe -m tests.build_samples`.
