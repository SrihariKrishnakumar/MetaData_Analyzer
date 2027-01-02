<div align="center">
 
<img src="banner.svg" alt="Metadata Analyzer banner" width="100%">
 
<br>
 
![Flask](https://img.shields.io/badge/Flask-3.1.2-000000?style=for-the-badge&logo=flask)
![pytest](https://img.shields.io/badge/pytest-8.4.2-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white)
![Upload limit](https://img.shields.io/badge/Uploads-20_MiB-6f42c1?style=for-the-badge)
![Debug](https://img.shields.io/badge/Debug-off_by_default-2ea44f?style=for-the-badge)
 
**A Flask app that analyzes metadata and hidden content, then explains its findings in plain English.**
 
[✨ Features](#-what-it-does) • [🚀 Quick start](#-quick-start) • [🔬 File checks](#-file-checks) • [🌐 Website checks](#-website-checks) • [🛡️ Safeguards](#️-built-in-safeguards)
 
</div>
 
---
 
## ✨ What it does
 
| 📁 Inspect files | 🌐 Inspect websites | 📋 Explain results |
|:---:|:---:|:---:|
| Finds hidden content in uploads and archives | Checks public pages without executing them | Gives each finding a severity and explanation |
 
```mermaid
flowchart LR
    A([📤 Upload a file]) --> C{🔍 Analyzer}
    B([🔗 Enter a URL]) --> C
    C --> D[📋 Report]
    D --> E[Overall level]
    D --> F[Findings]
    D --> G[Analysis details]
```
 
### 🚦 Risk levels
 
| Level | Meaning |
|---|---|
| 🔴 **High risk** | The report's high-risk rating |
| 🟠 **Suspicious** | The report's suspicious rating |
| 🟢 **No warning signs found** | The checks raised no warning signs |
| ⚪ **Unable to assess** | Analysis could not be completed |
 
> [!IMPORTANT]
> "No warning signs found" is not a guarantee of safety. Every report includes a notice about its limits.
 
---
 
## 🚀 Quick start
 
**Windows PowerShell**
 
**1. Create and activate a virtual environment**
 
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```
 
**2. Install dependencies**
 
```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```
 
**3. Run the app**
 
```powershell
$env:FLASK_APP = "app"
$env:METADATA_ANALYZER_SECRET_KEY = "replace-with-a-random-local-secret"
python -m flask run
```
 
<details>
<summary>🐞 <b>Debug mode</b> (local development only)</summary>
 
<br>
 
Debug mode is off by default.
 
```powershell
$env:METADATA_ANALYZER_DEBUG = "true"
python -m flask run --debug
```
 
</details>
 
---
 
## 🔬 File checks
 
Every file gets a **SHA-256 digest**. ZIP and Office entries are inspected in memory and **never extracted to disk**.
 
| File type | What gets checked |
|---|---|
| 🗜️ **ZIP and Office** | Entry paths and sizes, suspicious paths, dot-prefixed entries, executables, scripts, nested archives, compression ratios over 1000:1 |
| 📊 **Office extras** | VBA projects, external relationships, embedded objects, hidden Excel sheets |
| 📕 **PDF** | JavaScript, launch and open actions, embedded files |
| 🧩 **PDF, JPEG, PNG, GIF, ZIP** | Bytes appended after the recognized end marker |
 
<details>
<summary>📏 <b>Analysis limits</b></summary>
 
<br>
 
| Item | Limit |
|---|---|
| Archive entries | 5,000 |
| Declared uncompressed archive size | 1 GiB |
| Dataset rows | 100,000 |
| Dataset columns | 1,000 |
| Dataset cells | 1,000,000 |
| Image size | 40 million pixels |
 
Every entry is listed when an archive is within the inspection limits. If it exceeds the entry or size limit, inspection stops before reading entry contents.
 
</details>
 
---
 
## 🌐 Website checks
 
Enter a public HTTP(S) URL. No cookies or credentials are sent, and HTML is parsed **without being executed**.
 
**The report covers:**
 
- 🏷️ Page metadata
- 🔐 Security headers and cookie attributes
- 🔗 External resource domains
- ⚠️ Risky forms and inline scripts
 
**Fetch protections:**
 
| Protection | Behavior |
|---|---|
| 🧭 DNS validation | Runs before each request and redirect |
| 🚫 Blocked addresses | Private, loopback, link-local and known cloud-metadata |
| ↪️ Redirects | At most 5 |
| 📦 Page size | Reads at most 2 MiB |
| ⏱️ Deadline | 10 seconds per request |
 
Blocked addresses and fetch failures are reported as **Unable to assess**. A blocked local or private address shows:
 
```text
Blocked: this address points to your own computer or network
```
 
> [!NOTE]
> Missing security headers are Low-severity advice and do not by themselves raise the risk level.
 
> [!WARNING]
> The checker reports where a page loads resources from. It cannot see where the site's server later sends data.
 
---
 
## 🛡️ Built-in safeguards
 
| Safeguard | Setting |
|---|---|
| 📤 Upload size | 20 MiB maximum |
| ⏳ Request deadline | 30 seconds |
| 🧱 Analyzer isolation | Separate process with a 25-second timeout |
| 🚥 Rate limit | 10 requests per IP per minute, per application process |
 
> [!TIP]
> Running multiple workers? Also enforce a shared rate limit at your reverse proxy or gateway.
 
**Using it as an API?** Clients that request JSON receive the same report structure as the browser page.
 
---
 
## 📦 Built with
 
| Package | Version | Purpose |
|---|---|---|
| **Flask** | 3.1.2 | Web framework and upload handling |
| **Werkzeug** | 3.1.9 | Request-size errors and in-memory upload streams |
| **Pillow** | 12.1.0 | Image dimensions and EXIF metadata |
| **pypdf** | 6.6.0 | PDF structure and metadata parsing |
| **defusedxml** | 0.7.1 | Safe Office core-property XML parsing |
| **openpyxl** | 3.1.5 | Read-only Excel reading, without evaluating macros or formulas |
| **pytest** | 8.4.2 | Route and lifecycle tests |
 
---
 
## 🧪 Run tests
 
```powershell
.\.venv\Scripts\python.exe scripts\run_tests.py
```
 
End-to-end fixtures live in `tests/samples/`. After editing `tests/build_samples.py`, regenerate them:
 
```powershell
.\.venv\Scripts\python.exe -m tests.build_samples
```
 
---
 
<div align="center">
 
🔍 **Look beneath the surface before you trust a file.**
 
</div>
 
