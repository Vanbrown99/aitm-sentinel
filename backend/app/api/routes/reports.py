from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import analyst_or_admin, any_user
from app.core.limiter import limiter
from app.db.session import get_db
from app.models import Report, User
from app.schemas.common import Page
from app.schemas.platform import ReportOut, ReportRequest
from app.services import report_service

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.post("/generate", response_model=ReportOut, status_code=201)
@limiter.limit("20/hour")
def generate(request: Request, payload: ReportRequest, db: Session = Depends(get_db), user: User = Depends(analyst_or_admin)):
    """Create a report file from stored detections. Simulated and real records are labelled separately."""
    return report_service.generate(db, payload.report_type, payload.days, payload.include_simulated, user.id)


@router.get("", response_model=Page[ReportOut])
def list_reports(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(any_user),
):
    total = db.scalar(select(func.count()).select_from(Report)) or 0
    items = db.scalars(select(Report).order_by(Report.id.desc()).limit(limit).offset(offset)).all()
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/{report_id}/download")
def download(report_id: int, db: Session = Depends(get_db), _: User = Depends(any_user)):
    report = db.get(Report, report_id)
    path = report_service.resolve_file(report) if report else None
    if report is None or path is None:
        raise HTTPException(404, "Report not found")
    extension = path.suffix.lstrip(".")
    return FileResponse(path, media_type=report_service.MEDIA.get(extension, "application/octet-stream"),
                        filename=f"aitm-sentinel-{report.report_type}-{report.id}.{extension}")
