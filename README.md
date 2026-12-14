# File Security Gateway

[![CI](https://github.com/quoctuan364/file-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/quoctuan364/file-security-gateway/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Self-hosted file upload scanning gateway built with FastAPI and ClamAV. Uploaded files are streamed in 64 KB chunks, validated by magic bytes, scanned locally over ClamAV's `INSTREAM` protocol, and isolated into a quarantine directory if flagged.

If ClamAV times out or disconnects, the scan transitions to `ERROR` rather than `CLEAN` (fail-closed).

## How it works

```text
Client (POST /api/v1/scans + X-API-Key)
  │
  ▼
FastAPI Gateway (UID 10001, read-only rootfs)
  ├─ SHA-256 constant-time API key check
  ├─ 64 KB chunked upload (25 MB max) + magic-byte check (puremagic)
  ├─ Filename NFKC sanitization + random UUIDv4 storage key
  └─ Zip header compression-ratio check (no auto-extraction)
  │
  ▼  Internal Docker network (backend_net, no host port)
ClamAV Daemon (:3310, INSTREAM, 15s timeout)
  ├─ CLEAN      -> stored under data/storage/<uuid>
  ├─ MALICIOUS  -> moved atomically to data/quarantine/<uuid> (0600)
  └─ ERROR      -> fail-closed on timeout / engine failure
```

## Main safeguards

- **Upload validation:** Ignores client `Content-Type` headers, verifies file signatures with `puremagic`, blocks double executable extensions (e.g. `report.pdf.exe`), and rejects high-ratio zip bombs without extracting archives.
- **Tenant isolation:** API keys are stored as SHA-256 hashes and verified with `hmac.compare_digest`. Every scan query scopes results by `principal_id` to prevent cross-tenant IDOR.
- **Container isolation (`compose.yaml`):** Both containers run with `cap_drop: ALL` and `no-new-privileges`. The API container uses a read-only filesystem (`UID 10001`), and ClamAV is attached only to an internal bridge network with no exposed host ports.
- **Observability:** Structured JSON logs with `X-Request-ID`, liveness/readiness probes (`/health/live`, `/health/ready`), and Prometheus metrics at `/metrics`.

## Running locally

### With Docker Compose (API + ClamAV)

```bash
git clone https://github.com/quoctuan364/file-security-gateway.git
cd file-security-gateway
cp .env.example .env
docker compose up -d
```

Check service health (ClamAV takes ~30–60s on first start to load signatures):

```bash
curl http://localhost:8000/health/live
curl http://localhost:8000/health/ready
```

### Without Docker (local dev / testing)

Requires Python 3.12+.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
alembic upgrade head
python scripts/generate_api_key.py --principal dev-user --name "local"
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## Example requests

Upload a file:

```bash
curl -X POST http://localhost:8000/api/v1/scans \
  -H "X-API-Key: <your-key>" \
  -F "file=@sample.txt"
```

Check scan verdict:

```bash
curl http://localhost:8000/api/v1/scans/<scan-id> \
  -H "X-API-Key: <your-key>"
```

To verify malware quarantine safely, upload the standard EICAR test string (`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`). The scan returns `status: "MALICIOUS"` and moves the file to `data/quarantine/<uuid>` with `0600` permissions.

## Tests & static checks

```bash
pytest --cov=app --cov-report=term-missing
ruff check . && ruff format --check .
bandit -r app -ll -c pyproject.toml
```

Tests are split into `tests/unit/`, `tests/integration/` (mock ClamAV TCP protocol), and `tests/security/` (fail-closed behavior, IDOR, MIME spoofing, path traversal, quarantine permissions, concurrent upload limits).

## Limitations

- ClamAV relies on signature and heuristic detection; a `CLEAN` verdict only means no known signature matched.
- Password-protected archives and encrypted PDFs cannot be inspected and are rejected/flagged.
- Local deletion uses standard `unlink()`; it does not perform secure block-level wiping on SSDs.

## Docs

- [`docs/architecture.md`](docs/architecture.md)
- [`docs/threat-model.md`](docs/threat-model.md)
- [`docs/security-controls.md`](docs/security-controls.md)
- [`docs/incident-response.md`](docs/incident-response.md)
- [`docs/deployment.md`](docs/deployment.md)
- [`SECURITY.md`](SECURITY.md)
