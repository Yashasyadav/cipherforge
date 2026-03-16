# CipherForge Project Documentation

## 1. Project Overview
CipherForge is an AI-assisted secure sanitization platform for files, folders, and storage targets. It combines secure overwrite methods, pre-wipe AI risk analysis, high-risk approval controls, audit logging, and certificate generation into one desktop application.

The current goal of the project is to prevent accidental destruction of sensitive content by analyzing data before wiping begins, while still preserving enterprise-style wipe verification after the operation completes.

## 2. Core Objectives
- Securely wipe files and folders using recognized overwrite methods.
- Support device wipe workflows where available.
- Analyze content before wipe to detect sensitive or suspicious data.
- Block high-risk wipes until authorized approval is provided.
- Generate formal audit certificates and verification data after successful sanitization.

## 3. Key Features
- File shredder workflow with multiple wipe algorithms.
- Folder wipe support.
- Device wipe support.
- AI pre-wipe scan pipeline.
- Sensitive text extraction and classification.
- Image scanning support through YOLOv8.
- Risk scoring with LOW, MEDIUM, and HIGH outcomes.
- High-risk authorization dialog with username/password approval.
- PDF audit certificate generation.
- JSON verification proof generation.
- Operation log console in the GUI.
- Android wipe panel integration.

## 4. Current Wipe Methods
CipherForge currently supports these overwrite methods:
- Gutmann 32-pass overwrite.
- DoD 5220.22-M 3-pass overwrite.
- NIST 800-88 style overwrite.

These methods are executed before final deletion to reduce recoverability of the target data.

## 5. High-Level Workflow
Current file and folder wipe workflow:
1. User selects a file or folder.
2. AI pre-wipe scan starts.
3. Filesystem scan identifies candidate files.
4. Text is extracted from supported documents.
5. Text is classified for sensitive or suspicious content.
6. Images are scanned when supported.
7. Risk evaluator combines all findings.
8. If the result is HIGH risk, user authorization is required.
9. If approved, the wipe engine starts.
10. After successful completion, certificate and JSON proof can be generated.

## 6. Project Structure
Main relevant folders:
- `cipherforge/ai/` - AI scanning and risk modules.
- `cipherforge/core/` - wipe engines and secure deletion logic.
- `cipherforge/ui/` - GUI and user workflows.
- `cipherforge/certificates/` - certificate and verification generation.
- `cipherforge/system/` - privilege checks, drive and filesystem helpers.
- `cipherforge/utils/` - encryption, hashing, and logging helpers.

Primary entry points:
- `main.py`
- `cipherforge/main.py`

## 7. AI Pipeline Architecture
The AI pipeline runs before the wipe engine and is modular.

Modules in `cipherforge/ai/`:
- `filesystem_scanner.py`
- `text_extractor.py`
- `text_classifier.py`
- `image_scanner.py`
- `risk_evaluator.py`

### 7.1 filesystem_scanner.py
Purpose:
- recursively scans directories
- returns files with metadata
- blocks protected system locations
- handles permission failures safely

Typical output format:

```python
[
    {
        "path": "D:/Chiperforge/test_ai/sample.txt",
        "type": "txt",
        "size": "34B",
    }
]
```

### 7.2 text_extractor.py
Purpose:
- extracts readable text from supported files before AI analysis

Supported formats:
- `.txt`
- `.pdf`
- `.docx`

Libraries used:
- `pdfminer.six`
- `python-docx`

Safety behavior:
- 5MB file size limit
- decoding fallback for text files
- error handling for unsupported or unreadable files

### 7.3 text_classifier.py
Purpose:
- analyzes extracted text for sensitive and suspicious content

Technology used:
- spaCy
- Presidio Analyzer
- regex-based detectors
- keyword-based suspicious-content signals

Currently detects:
- emails
- phone numbers
- names
- addresses
- ID numbers
- bank account patterns
- credit cards
- auth secrets
- private keys
- crypto wallet strings
- malicious command indicators

Examples of suspicious patterns now covered:
- `password = ...`
- `client_secret = ...`
- `Bearer ...`
- private key blocks
- `powershell -enc`
- `mimikatz`
- `mshta`
- `rundll32`
- `credential dump`
- ransomware or exfiltration references

### 7.4 image_scanner.py
Purpose:
- scans images for sensitive visual objects before wipe

Technology used:
- YOLOv8 through `ultralytics`

Target object categories:
- ID cards
- documents
- credit cards
- screens
- phones

Important note:
- the code supports offline local model loading
- image accuracy depends on the YOLO `.pt` model supplied
- custom training has not yet been completed for this project

### 7.5 risk_evaluator.py
Purpose:
- combines text and image findings
- generates a single risk score
- returns a final recommendation before wipe

Risk levels:
- `0-3` = `LOW`
- `4-7` = `MEDIUM`
- `8+` = `HIGH`

Recommendations:
- `LOW` -> allow wipe to proceed
- `MEDIUM` -> ask user to review findings before wipe
- `HIGH` -> block wipe until user authorization

## 8. High-Risk Authorization
When the AI pipeline returns HIGH risk, CipherForge blocks the wipe and shows an approval dialog.

Current approval behavior:
- approver username required
- approver password required
- wipe continues only if credentials are correct
- wipe remains blocked on invalid credentials or cancel

Current default demo credentials:
- Username: `admin`
- Password: `cipherforge`

These can be overridden before app startup using environment variables.

PowerShell example:

```powershell
$env:CIPHERFORGE_APPROVER_USERNAME = "youruser"
$env:CIPHERFORGE_APPROVER_PASSWORD = "yourpass"
python main.py
```

## 9. Certificate System
After a successful wipe, CipherForge can generate:
- PDF audit certificate
- JSON verification proof

The current certificate layout has been upgraded to a more formal audit style and now includes:
- certificate summary
- operation details
- wipe method
- target information
- pre-wipe AI review summary
- approval details for high-risk wipes
- cryptographic verification appendix
- QR-based verification support
- wrapped long hashes for better readability

## 10. Main Functional Areas

### 10.1 GUI
Main GUI file:
- `cipherforge/ui/main_window.py`

Responsibilities:
- app startup
- user interaction
- progress and logging
- AI pre-wipe orchestration
- authorization dialog
- certificate download actions

### 10.2 Wipe Engine
Primary wipe logic:
- `cipherforge/core/secure_delete.py`

Responsibilities:
- overwrite passes
- file and folder deletion
- post-delete verification
- free-space sanitization
- system trace cleanup

### 10.3 Certificate Generator
Certificate logic:
- `cipherforge/certificates/certificate_generator.py`

Responsibilities:
- build audit payload
- build verification payload
- generate PDF certificate
- save verification JSON
- generate QR-based proof payload

## 11. Dependencies
Current `requirements.txt` contains:
- `customtkinter`
- `cryptography`
- `reportlab`
- `segno`
- `psutil`
- `pillow`
- `pytesseract`
- `pdfminer.six`
- `python-docx`
- `pandas`
- `spacy`
- `presidio-analyzer`
- `presidio-anonymizer`
- `opencv-python`
- `ultralytics`

## 12. What Does Not Need Training
These parts do not require AI model training:
- filesystem scanner
- text extractor
- risk evaluator
- certificate generator
- wipe engine logic
- GUI flow and approval logic

## 13. What Uses Pretrained Components
The text-analysis pipeline works now without custom model training because it uses:
- spaCy `en_core_web_sm`
- Presidio Analyzer recognizers
- regex rules
- heuristic keyword signals

This means text scanning is immediately usable without building a custom dataset.

## 14. What May Still Need Training
The image scanner may need a custom YOLO model for strong production accuracy on:
- ID cards
- official documents
- payment cards
- mobile devices
- screens

The code is ready for a local model, but actual accuracy depends on the `.pt` weights supplied.

## 15. Current Working Status
Working now:
- GUI launches successfully
- secure wipe flow runs
- AI pre-wipe scan runs before wipe
- sensitive text detection works
- HIGH-risk authorization dialog works
- PDF audit certificate generation works
- JSON verification proof generation works

Environment-dependent behavior:
- image detection quality depends on available YOLO model
- some wipe integrations are OS-specific
- bootable/live-environment wipe support still needs Linux-native hardening

## 16. How To Run Locally
From project root on Windows:

```powershell
venv\Scripts\activate
python main.py
```

## 17. How To Test Sensitive Detection
Create a test file containing sensitive or suspicious content.

Example HIGH-risk content:

```text
password = SuperSecret123
client_secret = prod-secret-token-9988

-----BEGIN PRIVATE KEY-----
ABCDEF1234567890ABCDEF1234567890
-----END PRIVATE KEY-----

powershell -enc SQBmACgA
mimikatz credential dump
```

Expected result:
- AI pre-wipe scan returns HIGH risk
- authorization dialog appears
- wipe does not continue until valid credentials are entered

## 18. Bootable Conversion Concept
CipherForge itself is not directly bootable as a Python folder. A boot menu can boot an operating system, not a raw project directory.

The correct bootable approach is:
1. Prepare a bootable Linux live OS, usually Ubuntu.
2. Add CipherForge into that OS image.
3. Install dependencies inside the live image.
4. Configure CipherForge to auto-start.
5. Build a custom ISO.
6. Write the ISO to USB and boot from it.

Recommended tools for that workflow:
- Ubuntu 24.04 live ISO
- Cubic for ISO customization
- Rufus for USB writing on Windows

## 19. Important Technical Limitation For Bootable Mode
If CipherForge is run from Ubuntu live boot:
- Windows-only tools may not be available
- some wipe helpers may need Linux-native replacements
- a production-grade offline disk wipe appliance needs additional Linux-native wipe logic

This is especially important for true offline internal-disk wipe scenarios.

## 20. Recommended Next Development Tasks
Suggested future upgrades:
1. Add Linux-native wipe mode.
2. Protect the currently booted USB from accidental wipe.
3. Improve offline disk discovery and filtering.
4. Add a dedicated boot-mode UI for internal-drive wipe workflows.
5. Train or integrate stronger YOLO weights for image detection.
6. Replace demo credentials with real user management.
7. Add stronger certificate signing and validation workflow.
8. Add exportable enterprise logs and operation reports.

## 21. Project Summary
CipherForge is currently an AI-assisted secure deletion platform with:
- pre-wipe risk detection
- overwrite-based sanitization
- high-risk access control
- audit certificate generation
- a clear future path toward a bootable wipe appliance

At its current stage, the project is strong for local desktop execution and controlled sanitization workflows, while future work is still needed for a hardened offline bootable production appliance.
