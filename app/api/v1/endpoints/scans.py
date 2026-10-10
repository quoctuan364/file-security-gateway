"""API endpoints for file scanning lifecycle (Submit, Retrieve, List, Delete)."""

import asyncio

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Query,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_api_key
from app.core.config import settings
from app.core.errors import FileSizeExceededError, FileValidationError, StorageQuotaExceededError
from app.core.logging import logger
from app.core.state_machine import ScanState
from app.database import get_db
from app.models.api_key import ApiKey
from app.models.audit import AuditEvent
from app.models.scan import ScanRecord
from app.schemas.scan import (
    ScanCreateResponse,
    ScanDetailResponse,
    ScanListResponse,
)
from app.services.scan_service import ScanService
from app.services.validation_service import ValidationService
from app.storage.manager import StorageManager
from app.workers.queue import scan_worker

router = APIRouter(prefix="/scans", tags=["Scans"])


@router.post(
    "",
    response_model=ScanCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a file and create a malware scan job",
)
async def create_scan(
    file: UploadFile = File(..., description="Target file payload to scan"),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    current_key: ApiKey = Depends(get_current_api_key),
    db: Session = Depends(get_db),
):
    storage = StorageManager()
    sanitized_filename = ValidationService.sanitize_filename(file.filename)
    storage_key = storage.generate_storage_key()

    # 1. Stream upload into isolated temp storage with rolling size verification
    temp_path = None
    try:
        temp_path, bytes_written, sha256_hash = storage.stream_to_temp_file(
            file.file,
            max_bytes=settings.MAX_FILE_SIZE_BYTES,
        )
    except FileSizeExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except StorageQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.error("Failed to stage uploaded file: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to stream file payload safely",
        ) from exc

    # 2. Validate file (Extension whitelist, magic bytes detection, archive safety)
    try:
        detected_mime = ValidationService.validate_file(temp_path, sanitized_filename)
    except FileValidationError as exc:
        # Clean up temp file immediately on validation failure
        if temp_path and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass

        audit = AuditEvent(
            principal_id=current_key.principal_id,
            action="UPLOAD_REJECTED",
            details=f"File '{sanitized_filename}' rejected: {exc.reason} ({exc.message})",
        )
        db.add(audit)
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{exc.reason}: {exc.message}",
        ) from exc

    # 3. Promote temporary file to main storage vault
    committed_path = storage.commit_to_storage(temp_path, storage_key)

    # 4. Create database scan record with QUEUED status
    scan_record = ScanRecord(
        principal_id=current_key.principal_id,
        status=ScanState.QUEUED.value,
        sanitized_filename=sanitized_filename,
        storage_key=storage_key,
        storage_path=str(committed_path),
        file_size_bytes=bytes_written,
        mime_type=detected_mime,
        sha256_hash=sha256_hash,
    )
    db.add(scan_record)

    # Audit event
    audit = AuditEvent(
        principal_id=current_key.principal_id,
        action="SCAN_SUBMITTED",
        resource_id=scan_record.id,
        details=f"Queued scan for '{sanitized_filename}' ({bytes_written} bytes, {detected_mime})",
    )
    db.add(audit)
    db.commit()
    db.refresh(scan_record)

    logger.info(
        "Scan job queued",
        extra={
            "scan_id": scan_record.id,
            "principal_id": current_key.principal_id,
            "file_size": bytes_written,
        },
    )

    # 5. Enqueue scan execution into bounded concurrency worker
    asyncio.create_task(scan_worker.enqueue_and_scan(scan_record.id))

    return scan_record


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Retrieve scan status and result report",
)
def get_scan(
    scan_id: str,
    current_key: ApiKey = Depends(get_current_api_key),
    db: Session = Depends(get_db),
):
    service = ScanService(db)
    # Enforce IDOR protection: only owner or administrator can retrieve
    owner_filter = None if current_key.is_admin else current_key.principal_id
    scan = service.get_scan(scan_id, principal_id=owner_filter)

    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found",
        )
    return scan


@router.get(
    "",
    response_model=ScanListResponse,
    summary="List authenticated principal's scans",
)
def list_scans(
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(20, ge=1, le=100, description="Max number of records to return"),
    current_key: ApiKey = Depends(get_current_api_key),
    db: Session = Depends(get_db),
):
    service = ScanService(db)
    owner_filter = None if current_key.is_admin else current_key.principal_id
    items, total = service.list_scans(principal_id=owner_filter, skip=skip, limit=limit)

    return ScanListResponse(
        items=[ScanDetailResponse.model_validate(item) for item in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.delete(
    "/{scan_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a scan record and remove stored file payload",
)
def delete_scan(
    scan_id: str,
    current_key: ApiKey = Depends(get_current_api_key),
    db: Session = Depends(get_db),
):
    service = ScanService(db)
    owner_filter = current_key.principal_id
    # Admin can delete any scan by finding it first
    if current_key.is_admin:
        record = service.get_scan(scan_id)
        if not record:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
        owner_filter = record.principal_id

    success = service.delete_scan(scan_id, principal_id=owner_filter)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan with ID '{scan_id}' not found or unauthorized",
        )
    return None
