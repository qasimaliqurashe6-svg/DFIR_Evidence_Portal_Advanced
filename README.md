# NIST CFReDS Digital Forensics Investigation System — v3.0.0

An academic, local-first digital-forensics case and evidence workflow portal. The project retains the original React + TypeScript frontend, FastAPI backend, SQLite database, and optional Sleuth Kit / ExifTool / YARA utilities.

**Selected semester scenario:** Data Leakage (record the exact CFReDS case/image name and source URL used by your group before starting the examination).

> **Important:** This is an academic/local forensic workflow tool, not a validated forensic suite. It does not replace Autopsy, FTK Imager, a hardware write blocker, or examiner judgment.

## 1. What is included

### Module 1 — Evidence acquisition and registration
- Case registration with scenario, CFReDS case reference, source URL, and examiner timezone.
- Evidence ID generated for each uploaded item.
- Original filename, file size, description, classification, acquisition notes, source URL, examiner and UTC acquisition time.
- Separate stored master evidence file and working copy.
- The master is marked read-only where the operating system supports it; analysis tools use the working copy when available.

### Module 2 — Cryptographic verification
- MD5, SHA-1 and SHA-256 calculated in streaming chunks during upload.
- Recalculation against the stored master and working copy.
- Enter official CFReDS values manually, or import a JSON/CSV file.
- Automatic comparison with individual match/mismatch results and a combined PASS/FAIL-style result.
- Ground-truth source URL and comparison result retained with the evidence record and PDF report.

Example JSON ground-truth file:

```json
{
  "md5": "32-character-hex-value",
  "sha1": "40-character-hex-value",
  "sha256": "64-character-hex-value"
}
```

CSV files should have headers named `md5`, `sha1`, and/or `sha256`. Use the exact official values published for the selected CFReDS item; do not use a hash from a different image or download.

### Module 3 — Chain of custody and activity logging
- Evidence acquisition, integrity verification, analysis, recovery, metadata extraction, YARA scans, imported artifacts, and manually recorded examiner activities create custody/audit entries.
- UTC timestamps are recorded; examiner timezone is captured in activity notes.
- Custody records are linked using the previous record hash and a SHA-256 record hash.
- A verification endpoint checks the sequence and record hashes.

### Module 4 — Advanced forensic investigation
- Existing Sleuth Kit workflows: `mmls`, `fsstat`, `fls`, `icat` for partition inspection, filesystem listings, deleted-entry review, timeline generation and file recovery.
- Existing ExifTool metadata extraction and YARA scan support.
- Initial Chrome/Chromium `History` and Firefox `places.sqlite` parser for history and available download records.
- EML/MBOX email header extraction and basic email-address / URL indicator extraction.
- Text/CSV/JSON communication exports are retained with a preview; this is not a parser for every chat application or proprietary messaging protocol.

### Autopsy and FTK Imager workflow
Autopsy and FTK Imager remain separate forensic applications. Perform the examination in the relevant application, preserve its native case/export files, then use **Evidence Workflow → Autopsy / FTK Imager examination import** to attach an export/report and record its tool name, export type, reference and SHA-256. The portal does not directly launch, control, or embed the Autopsy or FTK analysis engines.

Suggested external-tool procedure:

1. **Autopsy:** Create a new case with your group/case identifier, add the verified working image as a data source, select relevant ingest modules (for example, Recent Activity and web/browser artifacts when available), run ingest, review deleted files and browser artifacts, and export relevant results/reports. Record Autopsy version and ingest-module choices.
2. **FTK Imager:** Add the verified working image as an evidence item, inspect the image/partition tree, review file listings and available metadata, and use its export/report options for relevant items. Record the FTK Imager version and evidence reference.
3. Capture screenshots showing the case identifier, selected evidence, relevant artifact/result and tool context. Do not crop away information needed to understand what the screenshot proves.
4. Import the resulting report/export and screenshot into the portal, record the native case reference, and explain the examiner's interpretation in Findings. Preserve the native Autopsy/FTK case data separately.

### Module 5 — Timeline and findings
- File-system bodyfile timeline from Sleuth Kit.
- Examiner activity and custody history.
- Findings linked to case and evidence IDs.
- Screenshots attached to the case.
- Browser and communication parser outputs retained as imported artifact records.

### Module 6 — Final investigation report
The PDF report includes case details, CFReDS registration context, evidence inventory and hashes, ground-truth comparisons, examination summary, imported artifact/external tool references, findings, chain-of-custody records, screenshots, examiner name and limitations.

## 2. Requirements

- Windows 10/11 (64-bit)
- Python 3.10 or newer
- Node.js 20 or newer and npm
- Optional: The Sleuth Kit (`mmls`, `fsstat`, `fls`, `icat`)
- Optional: ExifTool
- Optional: YARA

## 3. Start on Windows

### First-time security setup

Open PowerShell in the project folder and set a unique administrator password and a persistent random token secret **before the first backend launch**:

```powershell
$env:DFIR_ADMIN_PASSWORD="Use-A-Unique-Long-Password-Here"
$env:DFIR_TOKEN_SECRET="Paste-A-Random-Secret-At-Least-32-Characters-Long"
$env:DFIR_MAX_UPLOAD_BYTES="21474836480"
```

Keep these values private. The variables must be set in the terminal that starts the backend. If you do not set `DFIR_ADMIN_PASSWORD` on first run, the backend generates a random password and writes it to `backend/data/INITIAL_ADMIN_CREDENTIALS.txt`. Read that file to sign in. If you do not set `DFIR_TOKEN_SECRET`, a random temporary secret is generated on each backend start, so existing sessions will need to sign in again after a restart. For stable sessions, configure your own persistent secret.

### Backend

```powershell
cd backend
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

API health: http://127.0.0.1:8000/api/health  
Interactive API documentation: http://127.0.0.1:8000/docs

### Frontend

Open a second PowerShell terminal in the project folder:

```powershell
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173

You can also use `START_ALL.bat` after the first-time security variables have been configured in the environment.

## 4. Suggested semester workflow

1. Confirm that your group is allowed to use the Data Leakage case. Check the class registration spreadsheet first; this portal does not read or update the class Google Sheet.
2. Open the NIST CFReDS portal and select the exact Data Leakage case/image. Record the official case title, item filename, source URL, image size, and published hash values.
3. Create or select the Data Leakage investigation case. In **Evidence Workflow**, save the exact CFReDS case reference and source URL.
4. Download the official evidence image from CFReDS. Preserve the original download and do not modify it.
5. Upload the image in **Evidence** with its source URL, classification, examiner timezone, and acquisition details. The portal creates a master and working copy and calculates all three hashes.
6. Compare the portal hashes against the official CFReDS ground-truth values in **Evidence Workflow**. Save the comparison result.
7. Record each examiner interaction and tool action in the activity log / chain of custody.
8. Use FTK Imager or Autopsy to examine the verified image. Keep their native case files and record tool versions, case identifiers and methods.
9. Import the relevant Autopsy/FTK reports or exports into the evidence workflow. Attach screenshots in Reports.
10. Use Sleuth Kit / supported parsers for file-system, deleted-entry, browser and communication artifact examination where the image and artifact formats are supported.
11. Correlate timeline events, record only evidence-supported findings, and distinguish observations from interpretation.
12. Verify the custody chain and generate the PDF report. Review it and add any required manual interpretation or course-specific details before submission.

## 5. Important technical and forensic limitations

- Uploading an existing image is not physical-media acquisition. The portal does not itself acquire a disk through a hardware write blocker.
- A separate master and working copy are created, but a filesystem read-only flag is not equivalent to a hardware write blocker or immutable/WORM evidence storage. Protect the evidence folder and maintain an independent backup.
- MD5 and SHA-1 are provided for compatibility with published forensic reference values; SHA-256 should also be retained. Hash equality supports integrity checking but does not prove the content's origin or meaning.
- Ground-truth comparison uses official values supplied or imported by the examiner. Confirm the source and ensure the value belongs to the exact selected CFReDS evidence item.
- The chain is hash-linked and chronological, but the SQLite database is not digitally signed, externally timestamped, or write-once. A privileged local operator could alter the database and recompute records.
- Examiner timezone is recorded as a note; source-system clock skew and timezone interpretation still require manual analysis.
- Browser parser support is limited to common Chrome/Chromium and Firefox SQLite schemas. Browser WAL files, profile context, timestamp conversion, extensions, and other browser versions may require additional handling.
- EML/MBOX support focuses on message headers and basic indicators. The plain-text path is only a preview; this is not a full parser for chat applications, encrypted messages, or every communication format.
- Autopsy and FTK Imager are external tools. Imports attach and hash reports/exports; they do not prove that the external examination was performed correctly. Keep the native case and document tool versions and examiner actions.
- Sleuth Kit output varies with image type, partition layout, filesystem and tool version. Review every partition and command exit status. Some formats, including some E01 workflows, may need additional support in the installed tool build.
- Automated file-extension, hidden-name, browser, email and YARA indicators are investigative leads, not proof of unauthorized data leakage or the identity/intent of a person.
- SQLite and evidence files are stored locally and are not encrypted by this application. Protect the Windows account and disk. The API is bound to localhost; do not expose it publicly without production-grade authentication, TLS, CSRF protections and deployment hardening.
- The initial administrator password and token secret must be changed/configured before use. Do not share the generated credential file or secrets.
- The class Google Sheet is a separate group-registration step and is not integrated into this app.

## 6. Data locations

- SQLite database: `backend/data/dfir.sqlite3`
- Master evidence: `backend/data/evidence/`
- Working copies: `backend/data/working/`
- Recovered files: `backend/data/recovered/`
- Imported browser/communication/external-tool artifacts: `backend/data/imports/`
- Screenshots: `backend/data/screenshots/`
- Generated PDF reports: `backend/data/`
- First-run admin credentials (when no password environment variable is set): `backend/data/INITIAL_ADMIN_CREDENTIALS.txt`

Back up the database and evidence folders together. Do not edit or rename stored evidence files manually.

## 7. Testing

With the backend virtual environment active:

```powershell
python smoke_test.py
```

The smoke test creates a small arbitrary test file. It is not a valid forensic image and does not validate a real NIST CFReDS case. A full semester validation must be performed using the exact CFReDS evidence selected by the group and independently checked in Autopsy / FTK Imager.


## 8. v2.2.1 audit fixes

- Forensic analysis, recovery, metadata extraction and YARA scanning now refuse to run if the working copy is missing; they never fall back to the master evidence file.
- Integrity verification now fails if the working copy is missing or does not match the master.
- Chain-of-custody append operations are serialized in SQLite to prevent concurrent actions from creating competing next records. An empty custody chain is reported as invalid.
- Recovered-file downloads validate the evidence ID and constrain resolved paths to the evidence-specific recovery directory.
- Browser SQLite connections are closed on parser error paths before temporary files are removed (important on Windows).
- Uploaded client filenames have Windows and POSIX path components stripped.
- MD5 and SHA-1 are created with `usedforsecurity=False`, since they are retained for forensic compatibility checks rather than security decisions.
- Evidence files are not deleted by error cleanup after their database record has committed.

See `AUDIT_REPORT.md` for tested items and remaining limitations.


## 9. Version 3.0 integrated forensic workspace additions

- **Forensic Explorer:** read-only recursive filesystem listing from the verified working copy using Sleuth Kit `fls`; optional partition start-sector offset and deleted-entry view.
- **Image Information:** working-copy size, SHA-256, first 64 bytes in hex/ASCII, and detected tool availability. Header bytes are descriptive, not definitive format validation.
- **Keyword Search:** bounded raw-image byte search for UTF-8/ASCII and UTF-16LE strings, returning byte offsets and context hex. A hit is not file-level attribution; correlate with filesystem metadata and extracted content.
- **Timeline Analysis:** displays saved Sleuth Kit bodyfile events from the latest disk analysis.
- **Versioned API:** reports version 3.0.0.

These additions extend the existing TSK-based workflows; they do not embed or reproduce proprietary FTK Imager code or the complete Autopsy ingest framework. The portal remains an academic tool and requires examiner validation. The current raw keyword search is intentionally capped at 512 MB by default (1–2048 MB configurable per request).

## 10. Upgrade from v2.2.1

1. Stop the backend and frontend.
2. Back up the entire `backend/data/` directory (database, master evidence, working copies, imports, screenshots and recovered files).
3. Extract v3.0.0 to a new folder; do not overwrite your only v2.2.1 copy.
4. Copy the backed-up `backend/data/` directory into the v3.0.0 `backend/` directory only after preserving a separate backup.
5. Reinstall dependencies and start the backend. Existing SQLite tables are retained; v3 adds API routes and does not require destructive database reset.
6. Verify `/api/health` reports version `3.0.0`, sign in, then verify a test evidence item before continuing an active case.

Never use a real case image as the first upgrade test. Use a duplicate or a known test image and verify the master/working-copy hashes.
