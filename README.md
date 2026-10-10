# Privacy-First File Security Gateway

[![CI / DevSecOps Pipeline](https://github.com/example/file-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/example/file-security-gateway/actions)
[![Security Policy](https://img.shields.io/badge/Security-Policy-blue.svg)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue.svg)](https://www.python.org/)
[![Coverage: 85%+](https://img.shields.io/badge/Coverage-85%25%2B-brightgreen.svg)](#security-testing--verification)

> **A production-grade, security-hardened file scanning gateway demonstrating fail-closed architecture, zero-trust file ingestion, container isolation, and automated DevSecOps engineering.**

Designed specifically as a cybersecurity engineering portfolio project targeting **Application Security (AppSec)**, **Product Security (ProdSec)**, and **DevSecOps** roles.

---

## 1. Executive Summary & Portfolio Value

In modern distributed applications, file upload mechanisms represent one of the most critical attack surfaces for remote code execution, storage exhaustion, and malware distribution. Many naive implementations blindly trust user-supplied `Content-Type` headers, stage arbitrary payload sizes into heap memory, or fail open when downstream scanners crash.

The **Privacy-First File Security Gateway** addresses these vulnerabilities through defense-in-depth:
- **Local-First & Privacy-First:** Scans files entirely on-premise using an isolated containerized ClamAV engine; payloads are never transmitted to external third-party cloud services.
- **Fail-Closed Paradigm:** Scanner outages, network timeouts, or unhandled engine crashes strictly transition file verdicts to `ERROR`—**never** `CLEAN`.
- **Zero-Trust Upload Pipeline:** Enforces streaming bounded writes (protecting RAM), content-based magic-byte MIME detection, double-extension rejection, and UUIDv4 disk namespaces (neutralizing path traversal).
- **Container Hardening:** Non-root execution (`UID 10001`), read-only root filesystems, dropped Linux capabilities (`cap_drop: ALL`), and network-isolated engine daemon communication.

---

## 2. Architecture & Data Flow

```
+-----------------------------------------------------------------------------------+
| UNTRUSTED EXTERNAL CLIENT                                                         |
| (Developer / Web Ingress / Automation)                                            |
+-----------------------------------------------------------------------------------+
                                   |
                          HTTPS POST /scans
                          Header: X-API-Key: fsg_...
                                   v
+-----------------------------------------------------------------------------------+
| TRUST BOUNDARY 1: INGRESS API (FastAPI)                                           |
| - Constant-time SHA-256 API Key verification (hmac.compare_digest)                |
| - Bounded 64KB chunk streaming into ephemeral temp file (Max 25MB threshold)     |
| - Header Content-Type stripped; True MIME derived via magic byte analysis         |
| - Client filename sanitized via Unicode NFKC; Storage Key = Random UUIDv4         |
+-----------------------------------------------------------------------------------+
                                   |
                     Internal Docker Bridge (backend_net)
                                   v
+-----------------------------------------------------------------------------------+
| TRUST BOUNDARY 2: SCANNER ENGINE (ClamAV Container)                               |
| - ClamAV daemon running unprivileged (Port 3310 has NO host port exposure)         |
| - INSTREAM protocol with strict 15s connection & read timeout                     |
| - Fail-Closed: Any timeout or disconnect -> State = ERROR                         |
+-----------------------------------------------------------------------------------+
                                   |
                        Atomic Move (shutil.move)
                                   v
+-----------------------------------------------------------------------------------+
| TRUST BOUNDARY 3: QUARANTINE VAULT                                                |
| - Malicious / Suspicious files atomically moved to data/quarantine/<uuid>         |
| - Locked file permissions (0600 - Owner Read/Write only, non-executable)          |
| - Zero static web serving; completely inaccessible via HTTP routes                |
+-----------------------------------------------------------------------------------+
```

---

## 3. Threat Model Summary (15 Core Vectors)

| Threat Vector | Attacker Capability | Mitigation Implemented | Verification Method |
|---|---|---|---|
| **Oversized Upload / DoS** | Client uploads 10GB payload | 64KB rolling stream aborts at 25MB threshold; disk quota checks | Automated 413 Payload Too Large test |
| **Malicious Payloads** | Client uploads malware / trojan | ClamAV INSTREAM inspection + atomic quarantine | Automated EICAR & test signature fixture |
| **Path Traversal** | Filenames with `../../etc/passwd` | Names sanitized via Unicode NFKC; stored as random UUIDs | Path traversal security test |
| **MIME Spoofing** | `.exe` disguised as `photo.png` | `puremagic` magic-byte verification against strict allowlist | Mime mismatch 422 security test |
| **Double Extension Tricks** | Filename `document.pdf.exe` | Suffix array validation rejecting executable extensions | Disallowed extension 422 test |
| **Archive Decompression Bombs** | Compressed `42.zip` recursive bomb | No automated extraction; zip header inspected for ratio < 100 | Zip bomb ratio detection test |
| **Scanner Timeout / Outage** | ClamAV crashes or socket hangs | **Fail-Closed:** Timeout yields `ERROR`, never `CLEAN` | Simulated socket drop & hang test |
| **Insecure Direct Object (IDOR)**| Tenant A tries reading Tenant B scan | Tenant ownership strictly enforced on all queries (`WHERE id = :id AND principal_id = :user`) | Multi-tenant cross-user access test |
| **API Key Leakage** | Plaintext keys intercepted | Stored strictly as SHA-256 hashes; masked in logs | Regex secret masking log test |
| **Log Injection** | Malicious CRLF in filename metadata | Strict JSON logging escaping newlines and control characters | Structured JSON formatting test |
| **Storage / Disk Flooding** | Attacker floods uploads | Configurable storage quota + automated retention purge | Retention cleanup lifecycle test |
| **Race Conditions** | Concurrent upload bursts | Bounded worker semaphore + isolated transactional sessions | Concurrent flood test (6 simultaneous) |
| **Engine Exploit CVEs** | Crafted files targeting ClamAV | ClamAV isolated in non-root container with dropped capabilities | Hardened Docker Compose config |
| **Supply Chain Compromise** | Outdated or backdoored packages | Bandit security linting, Trivy image scan, CycloneDX SBOM | CI DevSecOps pipeline gates |

*For complete threat actor analysis, attack surfaces, and residual risks, see [`docs/threat-model.md`](docs/threat-model.md).*

---

## 4. Quickstart: One-Command Startup

### Prerequisites
- Docker & Docker Compose **OR** Python 3.12+

### 4.1 Running via Docker Compose (Recommended)
```bash
# 1. Clone repository
git clone https://github.com/example/file-security-gateway.git
cd file-security-gateway

# 2. Configure environment
cp .env.example .env

# 3. Start the hardened multi-container architecture
docker compose up -d

# 4. Check services status and health
curl http://localhost:8000/health/live
curl http://localhost:8000/health/ready
```

### 4.2 Running Locally with Virtual Environment
```bash
# 1. Create and activate Python virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -e ".[dev]"

# 3. Apply database migrations
alembic upgrade head

# 4. Provision a development API key
python scripts/generate_api_key.py --principal dev-user --name "Dev Key"

# 5. Start the API gateway
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

---

## 5. API Usage Demonstration

### Step 1: Provision an API Key
```bash
python scripts/generate_api_key.py --principal secops-team --name "Production Key"
```
*Output:*
```text
Key ID:       7f3a9e22-8b41-4d1a-9411-cf0d9a6c11b0
Principal:    secops-team
Plaintext Key: fsg_bB5f9qZ1... (Save this!)
```

### Step 2: Upload a Harmless File (Clean Result)
```bash
echo "Hello, this is a clean audit document." > clean_doc.txt

curl -X POST http://localhost:8000/api/v1/scans \
  -H "X-API-Key: fsg_bB5f9qZ1..." \
  -F "file=@clean_doc.txt"
```
*Response (201 Created):*
```json
{
  "id": "e2c7a6f2-b89e-4c77-94f1-6cf1b4129b8a",
  "status": "QUEUED",
  "sanitized_filename": "clean_doc.txt",
  "file_size_bytes": 41,
  "mime_type": "text/plain",
  "sha256_hash": "a4d7a8d56b060d4b9b69b5e3240ec888636a09074b1e55047b198c69786cf846",
  "created_at": "2026-10-10T22:20:00Z"
}
```

### Step 3: Retrieve Scan Report
```bash
curl http://localhost:8000/api/v1/scans/e2c7a6f2-b89e-4c77-94f1-6cf1b4129b8a \
  -H "X-API-Key: fsg_bB5f9qZ1..."
```
*Response (200 OK):*
```json
{
  "id": "e2c7a6f2-b89e-4c77-94f1-6cf1b4129b8a",
  "principal_id": "secops-team",
  "status": "CLEAN",
  "sanitized_filename": "clean_doc.txt",
  "file_size_bytes": 41,
  "mime_type": "text/plain",
  "sha256_hash": "a4d7a8d56b060d4b9b69b5e3240ec888636a09074b1e55047b198c69786cf846",
  "scanner_engine": "ClamAV Daemon",
  "detection_name": null,
  "scan_duration_ms": 14,
  "is_quarantined": false,
  "created_at": "2026-10-10T22:20:00Z",
  "updated_at": "2026-10-10T22:20:01Z"
}
```

### Step 4: Test Malware Detection & Quarantine (EICAR Fixture)
```bash
# Upload safe EICAR test string
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > test_eicar.txt

curl -X POST http://localhost:8000/api/v1/scans \
  -H "X-API-Key: fsg_bB5f9qZ1..." \
  -F "file=@test_eicar.txt"
```
*Polling result:*
```json
{
  "id": "c1a93b44-933e-4b68-8094-1b15e47854f9",
  "status": "MALICIOUS",
  "sanitized_filename": "test_eicar.txt",
  "scanner_engine": "ClamAV Daemon",
  "detection_name": "Win.Test.EICAR_HDB-1",
  "is_quarantined": true
}
```
*Security Action:* File is atomically migrated into the Quarantine Vault (`data/quarantine/<uuid>`) with `0o600` non-executable permissions.

---

## 6. Security Testing & Verification

The project includes unit, integration, and security test suites verifying fail-closed contracts, IDOR defenses, and MIME spoofing resistance.

```bash
# Run complete test suite
pytest -v

# Run with test coverage analysis (85%+ enforced)
pytest --cov=app --cov-report=term-missing

# Run Ruff linter and formatting validation
ruff check .
ruff format --check .

# Run Bandit Static Application Security Testing (SAST)
bandit -r app -ll -c pyproject.toml
```

### Test Suite Summary:
- **Unit Tests (`tests/unit/`):** State machine lifecycle, filename sanitization, rolling hash streamer, zip bomb expansion detection.
- **Integration Tests (`tests/integration/`):** Mock ClamAV TCP socket protocol, pagination, healthcheck readiness, Prometheus exposition.
- **Security Tests (`tests/security/`):**
  - `test_auth_idor.py`: Cross-user scan isolation & key revocation.
  - `test_fail_closed.py`: Proves engine crash/timeout never yields `CLEAN`.
  - `test_mime_spoofing.py`: Executable disguised as PNG rejection.
  - `test_upload_security.py`: Path traversal stripped, 413 payload limits.
  - `test_quarantine.py`: Atomic vault isolation & non-executable permissions.
  - `test_abuse_controls.py`: Concurrent upload race-condition defense.

---

## 7. Operational Observability

- **Liveness Endpoint:** `GET /health/live` (Checks API process status)
- **Readiness Endpoint:** `GET /health/ready` (Validates DB and ClamAV TCP socket; returns 503 if scanner is offline)
- **Prometheus Metrics:** `GET /metrics`
  - `fsg_uploads_total{status="accepted|rejected"}`
  - `fsg_rejected_uploads_total{reason="..."}`
  - `fsg_scans_total{verdict="clean|malicious|suspicious|error"}`
  - `fsg_scan_duration_seconds` (Histogram)
  - `fsg_quarantined_files_total`
  - `fsg_scanner_errors_total{type="timeout|network_error"}`

---

## 8. Honest Security Claims & Known Limitations

1. **Antivirus Scope:** ClamAV operates via signature and heuristic matching. A `CLEAN` verdict signifies only that no known threat signature was matched. It **does not prove** the file is safe or free of zero-day exploits.
2. **Encrypted Files:** Password-protected archives and encrypted PDFs cannot be parsed without keys and are marked `SUSPICIOUS` or `REJECTED`.
3. **No Automatic Extraction:** Decompression bombs (`zip-bombs`) are mitigated by prohibiting automatic extraction in initial ingestion.
4. **Physical Media Remnants:** File deletion calls `unlink()`. On SSD hardware with Flash Translation Layers, wear leveling may retain physical remnants until hardware TRIM cycles run.

---

## 9. Documentation Index

- [`docs/architecture.md`](docs/architecture.md) — Trust boundaries, component isolation, state machine.
- [`docs/threat-model.md`](docs/threat-model.md) — Complete 15-vector STRIDE threat model.
- [`docs/security-controls.md`](docs/security-controls.md) — Exhaustive specification of implemented controls.
- [`docs/incident-response.md`](docs/incident-response.md) — Security operations playbook.
- [`docs/deployment.md`](docs/deployment.md) — Hardened container deployment guidelines.
- [`SECURITY.md`](SECURITY.md) — Vulnerability reporting policy.
