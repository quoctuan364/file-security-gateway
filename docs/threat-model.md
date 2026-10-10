# Threat Model: File Security Gateway

This threat model outlines the attack surface, threat actors, mitigations, and residual risks for the Privacy-First File Security Gateway.

## 1. System Overview & Trust Boundaries

The system operates under the zero-trust principle: **All uploaded file payloads and client-provided metadata are hostile.**

```
+-----------------------------------------------------------------------------------+
| UNTRUSTED EXTERNAL ZONE                                                           |
| [ Client / Attacker ]                                                             |
+-----------------------------------------------------------------------------------+
                                   |
                          TLS / HTTPS Request
                          (API Key Header)
                                   v
+-----------------------------------------------------------------------------------+
| INGRESS & API PERIMETER (Trust Boundary 1)                                        |
| - Header & Authentication Validation (Constant-time SHA-256)                       |
| - Streaming File Receiver (Max size limit enforcement: 25MB)                      |
| - Content-Type header stripped; True MIME derived from magic bytes                |
| - Storage Identifier generated as Cryptographic UUIDv4                            |
+-----------------------------------------------------------------------------------+
                                   |
                  Isolated Internal Bridge / Filesystem
                                   v
+-----------------------------------------------------------------------------------+
| CORE PROCESSING & STORAGE (Trust Boundary 2)                                      |
| - Ephemeral Storage: Strict file permissions (0600), isolated tmpfs               |
| - Quarantine Vault: Non-executable directory, locked access                       |
| - Audit & Metadata DB: Parameterized queries, decoupled from raw content         |
+-----------------------------------------------------------------------------------+
                                   |
                        Private Internal Docker Network
                        (TCP 3310 - ClamAV Daemon)
                                   v
+-----------------------------------------------------------------------------------+
| ISOLATED ENGINE ZONE (Trust Boundary 3)                                           |
| - ClamAV engine running in unprivileged container (Non-root, cap_drop ALL)        |
| - No host filesystem mount sharing raw executables                                |
| - TCP streaming protocol (INSTREAM) with strict connection & read timeouts        |
+-----------------------------------------------------------------------------------+
```

---

## 2. Threat Analysis Matrix (15 Critical Vectors)

| ID | Threat Vector | Attacker Capability | Attack Surface | Potential Impact | Implemented Mitigation | Verification Method | Residual Risk |
|---|---|---|---|---|---|---|---|
| **T01** | **Oversized Upload & Resource Exhaustion** | Unauthenticated or low-tier authenticated client | `POST /api/v1/scans` streaming endpoint | DoS via API server memory exhaustion or disk filling | Strict request chunk streaming with rolling byte-counter; immediate hard abort if size exceeds limit; global storage quota check before write. | Unit & integration tests sending payload > 25MB, confirming connection drop and 413 response without memory spike. | Distributed slowloris or concurrent bounded uploads filling network bandwidth before gateway. |
| **T02** | **Malicious File Content (Malware, Polyglots, Exploits)** | Authenticated user uploading crafted malicious binary / script | File ingestion pipeline & backend services | Host compromise, remote code execution, lateral movement | Multi-engine antivirus inspection (ClamAV daemon via INSTREAM), zero static execution/rendering, files stored in non-executable mode (`0600`). | EICAR antivirus test fixture upload asserting detection and quarantine. | Zero-day malware without existing ClamAV signatures; encrypted payloads. |
| **T03** | **Path Traversal & Filename Manipulation** | Malicious client supplying dangerous filenames (`../../etc/passwd`, Unicode normalization homoglyphs, null bytes) | Filename metadata processing & disk storage | Arbitrary file overwrite, reading sensitive files, directory traversal | Client filenames completely discarded for storage. Server generates random UUIDv4 keys. Filenames sanitized via Unicode NFKC normalization and regex whitelist before audit storage. | Security test suite sending traversal sequences (`../../`, `..\..\`, `%2e%2e%2f`), verifying physical isolation on disk. | Unsanitized filenames if downstream consumers bypass gateway sanitization. |
| **T04** | **MIME Type Spoofing** | Attacker submitting `.exe` or shell script with `Content-Type: image/png` or `.png` extension | MIME detection and allowlist validation | Bypassing file type restrictions; downstream exploitation | Gateway completely ignores client-provided `Content-Type`. Inspects actual magic bytes using `puremagic` / libmagic; checks extension against strict allowlist. | Security test with executable magic bytes disguised with `.pdf` extension; asserted rejection with 422 Unprocessable Entity. | Highly polyglot files valid in two distinct formats. |
| **T05** | **Symlink & Overwrite Attacks** | Attacker crafting symlink files or attempting to overwrite existing scans | Storage manager directory writes | Arbitrary file write / disclosure on gateway host | File writes use `O_CREAT | O_EXCL` flags (or safe atomic writers); symlinks explicitly rejected; UUID namespaces prevent collisions. | Security test validating symlink rejection and collision isolation. | Vulnerabilities inside host OS VFS kernel layer. |
| **T06** | **Archive Bombs & Decompression Abuse** | Attacker uploading highly compressed recursive archives (`42.zip`, nested zips) | Archive handling components | CPU/RAM exhaustion, disk explosion during decompression | No automatic archive decompression in initial release. Archives scanned as raw stream or rejected depending on strict allowlist policy. Documented decompression ban. | Security test uploading zip fixtures verifying no automatic extraction occurs. | Archives containing embedded malware undetected without decompression. |
| **T07** | **Scanner Outages & Engine Timeouts** | Network disruption, ClamAV crash, or scanner freeze | ClamAV TCP communication socket | Incomplete scans, potential security bypass | Strict fail-closed policy: Scanner connection timeouts (15s), unexpected socket EOF, or error responses immediately force scan state to `ERROR`, never `CLEAN`. | Integration test simulating ClamAV socket freeze and drop; asserting fail-closed `ERROR` status. | Temporary service disruption for clients while scanner restarts. |
| **T08** | **Database & Storage Exhaustion** | Flooding uploads to fill DB rows or disk volume | DB connection pool & storage filesystem | System crash, DB write lockouts | Configurable global storage quota (`MAX_STORAGE_QUOTA_BYTES`); automated retention cleanup background workers; DB connection pooling with bounded timeouts. | Quota tests asserting rejection once threshold is reached; automated retention tests verifying timely deletion. | File retention window allows short-term burst usage up to quota limit. |
| **T09** | **Authentication Bypass** | Unauthenticated attacker forging headers or replaying requests | All API routes except `/health/*` | Unauthorized scan submission and retrieval | Strict API key authentication using cryptographically secure tokens (`fsg_...`), stored as SHA-256 digests; constant-time verification (`hmac.compare_digest`). | Security test suite verifying 401 Unauthorized across all protected routes with invalid/missing keys. | Compromise of client machine hosting legitimate API key. |
| **T10** | **Insecure Direct Object Reference (IDOR)** | Authenticated User A attempting to view/delete User B's scans (`GET /scans/{id_b}`) | Scan access endpoints | Privacy leak, unauthorized file deletion | Scan records explicitly bind to `principal_id`. All retrieval and deletion queries enforce `WHERE id = :scan_id AND principal_id = :current_user_id`. | Multi-tenant test fixture creating scans under Tenant A and attempting retrieval by Tenant B; asserting 404 / 403. | Compromised credentials of the actual owner. |
| **T11** | **API Key Leakage & Exposure** | Key stored in plaintext in DB or printed in logs/errors | Database dumps, log streams, error traces | Principal impersonation | Keys never stored in plaintext (only SHA-256 hash). Response schemas redact key; structured logging masks credentials and headers. | Log inspection test ensuring no Authorization/X-API-Key headers appear in stdout or JSON logs. | Exposure during initial key generation if stdout is intercepted on client terminal. |
| **T12** | **Log Injection (CRLF / Formatting)** | Attacker submitting filenames with `\r\n` or ANSI escape sequences | Log emission pipelines | Log spoofing, SIEM poisoning, terminal manipulation | Structured JSON logging with strict serialization. All log fields escaped and sanitized; raw filenames sanitized before logging. | Security test logging malicious strings with newline and format characters, verifying single escaped JSON record. | Bugs in third-party log forwarders. |
| **T13** | **Race Conditions & Duplicate Processing** | Rapid concurrent upload of identical files or simultaneous deletes | Async queue and storage manager | Double-free, state machine corruption | Atomic state transitions with optimistic locking / explicit state checks; idempotency keys and storage transaction wrappers. | Concurrent upload test submitting simultaneous requests; verifying clean queue scheduling. | Distributed lock contention under extreme load. |
| **T14** | **Malicious Content Targeting Scanner Engine** | Attacker submitting malicious input exploiting ClamAV engine CVEs | ClamAV parser & unpackers | Scanner container escape or remote execution inside scanner | Container hardening: ClamAV container runs non-root, read-only rootfs where possible, `cap_drop: [ALL]`, no access to host Docker socket, network isolated. | Container configuration verification; Trivy image scanning. | Vulnerability inside ClamAV parser allowing container breakout (mitigated by Linux namespaces & dropped caps). |
| **T15** | **Supply Chain & Container Compromise** | Malicious PyPI packages or outdated vulnerable base images | Dependencies & Docker base images | Backdoor in gateway runtime | Pinned dependencies in `pyproject.toml`; automated Bandit security linting; Trivy scanning; CycloneDX SBOM generation. | Automated CI pipeline with Trivy & Bandit fail gates. | Zero-day vulnerability in vetted third-party dependencies before CVE publication. |

---

## 3. Residual Risk & Architectural Limitations

1. **Detection Guarantee:** Antivirus scanning (ClamAV) is signature- and heuristic-based. A `CLEAN` verdict signifies only that no known signature was triggered. It **does not prove** that the file is safe.
2. **Encrypted Files:** Password-protected archives and encrypted PDFs cannot be inspected without keys and are marked `SUSPICIOUS` or `REJECTED`.
3. **Decompression Ban:** To protect against decompression bombs (`zip-bombs`), automatic archive extraction is disabled by design.
