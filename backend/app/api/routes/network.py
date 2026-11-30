import logging
import os
import tempfile
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import analyst_or_admin, any_user
from app.core.config import get_settings
from app.core.limiter import limiter
from app.db.session import get_db
from app.models import User
from app.network.pcap import PcapError, analyze_pcap
from app.schemas.network import NetworkOverview, PcapIngestResponse
from app.services import network_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/network", tags=["Network analysis"])

# classic pcap (both byte orders, micro/nanosecond) and pcapng
PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"}


@router.post("/pcap", response_model=PcapIngestResponse)
@limiter.limit("10/hour")
def upload_pcap(
    request: Request,
    file: UploadFile = File(description="A .pcap or .pcapng capture of traffic you are authorised to analyse"),
    simulated: bool = Form(default=True, description="Mark events as simulated (lab data). Set false only for real, authorised captures."),
    analyze: bool = Form(default=True),
    latency_source: Literal["auto", "tcp_rtt", "response_delay"] = Form(default="auto"),
    db: Session = Depends(get_db),
    _: User = Depends(analyst_or_admin),
):
    """Offline analysis of a capture file. Only handshake METADATA (DNS, TLS, timing) is extracted and stored;
    payloads are never kept and nothing is decrypted. The uploaded file is deleted immediately afterwards."""
    limit = get_settings().max_pcap_mb * 1024 * 1024
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit + 1024 * 1024:
        raise HTTPException(413, f"File too large (limit {get_settings().max_pcap_mb} MB)")

    handle, path = tempfile.mkstemp(suffix=".pcap", prefix="aitm-upload-")
    try:
        size, first = 0, True
        with os.fdopen(handle, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                if first:
                    if chunk[:4] not in PCAP_MAGIC:
                        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Not a pcap/pcapng file")
                    first = False
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"File too large (limit {get_settings().max_pcap_mb} MB)")
                out.write(chunk)
        if size == 0:
            raise HTTPException(422, "Empty file")
        try:
            analysis = analyze_pcap(path, latency_source)
        except PcapError as exc:
            raise HTTPException(422, str(exc)) from None
        return network_service.ingest_analysis(db, analysis, simulated, analyze)
    finally:
        try:
            os.unlink(path)
        except OSError:
            logger.warning("Could not delete temporary upload")


@router.get("/overview", response_model=NetworkOverview)
def overview(db: Session = Depends(get_db), _: User = Depends(any_user)):
    """Aggregates over stored network events (protocols, TLS versions, latency, top destinations)."""
    return network_service.get_overview(db)
