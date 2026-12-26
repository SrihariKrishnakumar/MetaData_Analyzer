# Metadata Analyzer

Metadata and hidden-content analyzer built with Flask.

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
