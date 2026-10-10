# System Architecture: File Security Gateway

## 1. High-Level Architecture Diagram

```mermaid
flowchart TD
    subgraph Untrusted_External_Zone [Untrusted External Zone]
        Client[HTTP Client / Developer CLI]
    end

    subgraph Trust_Boundary_1 [Trust Boundary 1: API Gateway]
        API[FastAPI Gateway Service]
        Auth[Auth & API Key Validator]
        Validator[Content & Magic-Byte Validator]
        Metrics[Prometheus Metrics /metrics]
    end

    subgraph Trust_Boundary_2 [Trust Boundary 2: Storage & Persistence]
        StorageMgr[Storage Manager]
        TempStore[(Ephemeral Storage - 0600)]
        Quarantine[(Quarantine Vault - 0600 Locked)]
        DB[(Metadata DB - SQLite/PostgreSQL)]
    end

    subgraph Trust_Boundary_3 [Trust Boundary 3: Scanner Isolation Zone]
        QueueWorker[Bounded Async Scan Worker]
        ClamAV[ClamAV Engine Container - Port 3310]
    end

    Client -->|1. POST /scans (X-API-Key)| API
    API --> Auth
    Auth -->|Validate Key Hash| DB
    API -->|Stream chunks <= 25MB| StorageMgr
    StorageMgr --> TempStore
    API -->|Validate true MIME & Ext| Validator
    API -->|Create Scan Record| DB
    API -->|Enqueue Scan Job| QueueWorker

    QueueWorker -->|Read Temp Stream| StorageMgr
    QueueWorker -->|TCP INSTREAM Protocol| ClamAV
    ClamAV -->|Scan Result: Clean / Virus / Error| QueueWorker

    QueueWorker -->|If Malicious: Atomic Move| Quarantine
    QueueWorker -->|Update Status & Metrics| DB
    QueueWorker -->|If Clean: Delete on Retention| TempStore
```

---

## 2. Scan Lifecycle & Finite State Machine

The gateway enforces strict, immutable state transitions. Illegal transitions raise `InvalidStateTransitionError` and immediately abort processing.

### States:
- `RECEIVED`: File upload started, payload streamed into ephemeral temporary buffer.
- `VALIDATING`: Validating content size, magic bytes, extension whitelist, and storage quota.
- `QUEUED`: Validation passed; scan task scheduled in bounded worker queue.
- `SCANNING`: Scanner daemon (ClamAV) actively analyzing payload via TCP stream.
- `CLEAN`: Scanner finished with no signature matches detected.
- `MALICIOUS`: Antivirus signature matched; threat name recorded; file moved to Quarantine.
- `SUSPICIOUS`: File anomaly detected (e.g. encrypted archive, malformed container, heuristics alert); file moved to Quarantine.
- `REJECTED`: File failed initial upload validation (mime spoof, oversized, disallowed extension).
- `ERROR`: Scan process failed (scanner timeout, connection drop, disk error). **Fail-closed contract strictly applied.**

### State Transition Matrix:

| From State | Allowed Target States | Disallowed Transitions (Examples) |
|---|---|---|
| `RECEIVED` | `VALIDATING`, `REJECTED`, `ERROR` | `SCANNING`, `CLEAN`, `MALICIOUS` |
| `VALIDATING` | `QUEUED`, `REJECTED`, `ERROR` | `CLEAN`, `MALICIOUS`, `SCANNING` |
| `QUEUED` | `SCANNING`, `ERROR` | `CLEAN`, `MALICIOUS`, `VALIDATING` |
| `SCANNING` | `CLEAN`, `MALICIOUS`, `SUSPICIOUS`, `ERROR` | `RECEIVED`, `QUEUED`, `REJECTED` |
| `CLEAN` | None (Terminal) | Any |
| `MALICIOUS` | None (Terminal) | Any |
| `SUSPICIOUS` | None (Terminal) | Any |
| `REJECTED` | None (Terminal) | Any |
| `ERROR` | None (Terminal) | Any |

```mermaid
stateDiagram-v2
    [*] --> RECEIVED
    RECEIVED --> VALIDATING
    RECEIVED --> REJECTED: Size / Format Failure
    RECEIVED --> ERROR: Disk / IO Failure

    VALIDATING --> QUEUED: Validation Success
    VALIDATING --> REJECTED: Mime Spoof / Bad Ext
    VALIDATING --> ERROR: Inspection Error

    QUEUED --> SCANNING: Worker Picked
    QUEUED --> ERROR: Worker Queue Timeout

    SCANNING --> CLEAN: ClamAV: OK
    SCANNING --> MALICIOUS: ClamAV: FOUND
    SCANNING --> SUSPICIOUS: Anomaly / Heuristic
    SCANNING --> ERROR: Scanner Timeout / EOF / Crash

    CLEAN --> [*]
    MALICIOUS --> [*]
    SUSPICIOUS --> [*]
    REJECTED --> [*]
    ERROR --> [*]
```

---

## 3. Data Flow & Fail-Closed Guarantee

1. **Ingress Streaming:** Files are written to temporary disk storage in bounded chunks (`64KB`) to avoid allocating large heap memory. If byte limit (`MAX_FILE_SIZE_BYTES`) is exceeded, write aborts immediately and the temp file is unlinked.
2. **Identification & Isolation:** Files are named using random UUIDv4 identifiers. Original filenames are never used for filesystem paths, preventing directory traversal and file overwrite attacks.
3. **Fail-Closed Contract:**
   - If the scanner connection fails, times out, or returns unexpected bytes, the final state is `ERROR`.
   - The API will **never** report a file as `CLEAN` unless the scanner explicitly returned a verified `OK` packet.
4. **Quarantine Isolation:**
   - Malicious or suspicious files are atomically moved (`os.replace`) to the dedicated Quarantine Vault.
   - Permissions are locked to `0o600` (read/write only by the gateway process user, non-executable).
   - Quarantine files are strictly not served by any static file handler or HTTP GET route.
