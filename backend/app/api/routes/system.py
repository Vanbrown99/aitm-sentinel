from fastapi import APIRouter, Depends

from app.api.deps import admin_only
from app.core.config import get_settings
from app.models import User
from app.services import detection_service

router = APIRouter(prefix="/api/system", tags=["System"])


@router.get("/settings")
def system_settings(_: User = Depends(admin_only)):
    """Read-only, NON-SECRET runtime configuration. Secret keys and the database URL are never exposed."""
    s = get_settings()
    config = detection_service.get_detection_config()
    return {
        "environment": s.app_env,
        "database_dialect": s.database_url.split(":", 1)[0].split("+", 1)[0],
        "access_token_minutes": s.access_token_expire_minutes,
        "cors_origins": s.cors_origin_list,
        "rate_limiting": s.rate_limit_enabled,
        "max_pcap_mb": s.max_pcap_mb,
        "lab_enabled": s.lab_enabled,
        "live_capture_interfaces_configured": len([i for i in s.network_capture_interfaces.split(",") if i.strip()]),
        "detection": {
            "weights": config.weights, "level_thresholds": config.level_thresholds, "alert_min_level": config.alert_min_level,
            "allowlisted_domains": len(config.allowlisted_domains), "expected_auth_hosts": len(config.expected_auth_hosts),
            "weights_note": "Illustrative starting values, not scientifically validated. Change them with a JSON file (DETECTION_CONFIG_PATH).",
        },
    }
