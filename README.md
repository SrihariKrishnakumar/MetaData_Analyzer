# Metadata Analyzer

Metadata and hidden-content analyzer built with Flask.

## Hidden-content checks

Uploaded files are analyzed in memory; ZIP and Office entries are never extracted
to disk. Results include a SHA-256 digest and findings with a `severity` and
plain-English `explanation`. The overall risk level reflects the most severe
finding.

Within the archive inspection limits, ZIP and Office results list every entry
with its path and compressed and uncompressed sizes. Inspection stops before
reading entry contents if an archive has more than 5,000 entries or declares
more than 1 GiB of uncompressed content. Otherwise, checks flag suspicious
paths, hidden dot-prefixed entries, executables and scripts, nested archives,
and per-entry compression ratios over 1000:1. Office checks also look for VBA
projects, external relationships, embedded objects, and hidden Excel sheets.
PDF checks use pypdf to inspect JavaScript, launch and open actions, and
embedded files. PDF, JPEG, PNG, GIF, and ZIP files are checked for bytes
appended after their recognized end marker.

## Website checks

The URL field fetches public HTTP(S) pages without sending cookies or
credentials. The checker validates DNS results before each request and redirect,
blocks private, loopback, link-local, and known cloud-metadata addresses, follows
at most five redirects, reads at most 2 MiB, and applies a ten-second request
deadline. It parses HTML without executing it and reports page metadata,
security headers, cookie attributes, external resource domains, and risky forms
or inline scripts. Network failures are reported as `Unable to assess`, rather
than as suspicious content. It only reports where the page loads resources
from; it cannot see where the site's server later sends data.

## Package purposes

- **Flask 3.1.2**: web application framework and HTTP upload handling.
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
python -m pytest -v
```
