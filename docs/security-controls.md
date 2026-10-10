# Security Controls Specification

This document details the layered defensive controls implemented in the **Privacy-First File Security Gateway**.

---

## 1. Authentication & Access Control

| Control | Implementation Mechanism | Purpose & Defense |
|---|---|---|
| **API Key Hashing** | SHA-256 (`app/auth/crypto.py`) | Plaintext keys are never stored in databases, logs, or persistent memory. |
| **Constant-Time Verification** | `hmac.compare_digest` | Eliminates side-channel timing attacks during key comparison. |
| **Role-Based Authorization** | `is_admin` boolean flag (`ApiKey` model) | Isolates administrative endpoints (key provisioning, audit log retrieval) from standard callers. |
| **IDOR Protection** | Tenant-bound queries (`ScanRecord.principal_id == current_key.principal_id`) | Prevents Insecure Direct Object References; users cannot view, scan, or delete other users' files. |
| **Key Revocation** | `revoked_at` timestamp & `is_active` check | Allows instant key revocation during suspected credential compromise. |

---

## 2. Input Validation & Upload Hardening

| Control | Implementation Mechanism | Purpose & Defense |
|---|---|---|
| **Bounded Streaming Staging** | 64KB rolling buffer in `StorageManager` | Files are written directly to disk without holding large payloads in RAM, mitigating memory exhaustion DoS. |
| **Max Payload Limit** | Hard size threshold (25MB default) | Streaming halts and file is unlinked immediately if byte count exceeds limit (HTTP 413). |
| **Content-Based MIME Detection** | `puremagic` magic-byte inspection (`ValidationService`) | Client-supplied `Content-Type` header is completely disregarded; true format is determined by byte signatures. |
| **Extension-to-MIME Consistency** | Bidirectional allowlist mapping (`EXTENSION_MIME_MAP`) | Rejects polyglots and masked executables (e.g. `.exe` disguised as `.png` or `.pdf`). |
| **Double Extension Protection** | Suffix enumeration regex | Rejects deceptive files containing dangerous suffixes (e.g. `invoice.pdf.exe`). |
| **Filename Neutralization** | Unicode NFKC normalization + `os.path.basename` | Strips directory traversal characters (`..`, `/`, `\`), null bytes (`\0`), and terminal control escape sequences. |
| **UUIDv4 Storage Addressing** | Cryptographic random tokens (`uuid.uuid4()`) | Files on disk are stored strictly by random UUIDs; user-supplied filenames never interact with the VFS. |

---

## 3. Malware Inspection & Engine Isolation

| Control | Implementation Mechanism | Purpose & Defense |
|---|---|---|
| **Containerized ClamAV Engine** | Isolated Docker service (`fsg_clamav`) | Antivirus engine runs in a separate process space, decoupled from web application code. |
| **Internal-Only TCP Protocol** | `backend_net` Docker bridge | Port 3310 has no host port bindings and cannot be reached by external clients or host processes. |
| **Fail-Closed Contract** | State machine enforcement (`ScanState.ERROR`) | If ClamAV times out, drops connection, crashes, or returns an unexpected string, the verdict is **strictly ERROR, NEVER CLEAN**. |
| **Quarantine Vault Migration** | Atomic `shutil.move` to `data/quarantine` | Malicious and suspicious files are immediately isolated with `0o600` permissions (non-executable). |
| **Archive Bomb Protection** | Uncompressed ratio analysis & entry limits | Protects against decompression bombs (`42.zip`) by rejecting high-ratio archives without extracting. |

---

## 4. Container & Infrastructure Hardening

| Control | Implementation Mechanism | Purpose & Defense |
|---|---|---|
| **Non-Root Execution** | `USER 10001:10001` (`appuser`) | Application processes run without root privileges. |
| **Capability Dropping** | `cap_drop: [ALL]` | Drops all unnecessary Linux kernel capabilities. |
| **Privilege Escalation Block** | `no-new-privileges:true` | Prevents setuid binaries inside the container from gaining elevated privileges. |
| **Read-Only Root Filesystem** | `read_only: true` in Compose | Prevents attackers from writing or modifying container binaries/libraries. |
| **Hardened Tmpfs Mounts** | `noexec,nosuid,nodev` on `/tmp` and `/run` | Code cannot be executed from temporary directories. |

---

## 5. Observability & DevSecOps

| Control | Implementation Mechanism | Purpose & Defense |
|---|---|---|
| **Structured JSON Logging** | `StructuredJsonFormatter` (`app/core/logging.py`) | Formats logs as JSON; redacts API keys and masks headers; replaces CRLF characters. |
| **Prometheus Metrics** | Bounded label counters (`/metrics`) | Tracks upload volumes, rejection reasons, scan outcomes, and scanner latency without logging PII. |
| **Automated SAST** | Ruff + Bandit in CI | Enforces strict code quality and security linting gates on every pull request. |
| **Container & Supply Chain Scans** | Trivy + CycloneDX SBOM in CI | Scans container images for CVEs and exports standard bill of materials. |
