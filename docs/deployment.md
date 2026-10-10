# Hardened Deployment Guide: File Security Gateway

This guide covers production deployment recommendations, container isolation parameters, and host-level trust assumptions.

---

## 1. Prerequisites & Environment Setup

- Docker 24.0+ & Docker Compose v2+
- Linux host running Ubuntu 22.04 LTS or Debian 12 (recommended for production)
- Minimum 2 vCPU, 4GB RAM (ClamAV signature database requires ~1.5GB RAM)

### 1.1 Preparing Environment Variables

Create `.env` based on `.env.example`:
```bash
cp .env.example .env
```
Ensure you configure production values:
- `ENVIRONMENT=production`
- `DEBUG=false`
- `DATABASE_URL`: Configure PostgreSQL in production:
  `postgresql+psycopg://db_user:strong_password@db_host:5432/gateway`

---

## 2. Docker Compose Production Profile

To start the hardened multi-container architecture:
```bash
docker compose up -d
```

### 2.1 Verifying Container Hardening

Run container inspection commands to confirm hardening flags are active:
```bash
# Verify non-root execution (UID 10001)
docker exec fsg_api id
# Output: uid=10001(appuser) gid=10001(appgroup) groups=10001(appgroup)

# Verify read-only root filesystem
docker exec fsg_api touch /test_write.txt
# Output: touch: cannot touch '/test_write.txt': Read-only file system

# Verify ClamAV port isolation (should be unreachable from host)
nc -zv 127.0.0.1 3310
# Output: Connection refused (expected: port only binds inside backend_net)
```

---

## 3. Storage & Persistence Security

1. **Volume Encryption:** Use LUKS or AWS EBS encryption for the underlying volume hosting `gateway_data` and `data/quarantine`.
2. **Mount Options:** Mount the data volume with `noexec,nosuid,nodev` where practical.
3. **Quarantine Vault:** Files in `data/quarantine` are restricted to `0o600` permissions (accessible solely by the container UID 10001). Never expose this directory via Nginx or static file servers.

---

## 4. Data Lifecycle & Cron Retention Cleanup

Set up a daily cron job on the host or orchestration scheduler to run the retention purge:
```bash
# Add to crontab
0 2 * * * docker compose exec -T api python scripts/run_retention_cleanup.py
```
This automatically deletes files exceeding `CLEAN_FILE_RETENTION_HOURS` (24h) and `QUARANTINE_RETENTION_HOURS` (7 days).

---

## 5. Host-Level Trust Assumptions & Limitations

1. **Container Escape Defense:** While capabilities are dropped (`cap_drop: [ALL]`) and `no-new-privileges` is set, Docker does not provide total hardware-level isolation. For multi-tenant hosting, consider gVisor (`runsc`) or Kata Containers.
2. **SSD Secure Erasure:** Standard `unlink()` marks inodes as free. On SSDs with Wear Leveling, physical sectors may retain byte remnants until TRIM/garbage collection occurs.
