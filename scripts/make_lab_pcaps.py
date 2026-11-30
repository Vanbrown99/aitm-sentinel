"""Regenerate the synthetic lab PCAPs in lab/pcaps (certificates and sequence numbers change on each run)."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.lab.pcap_factory import write_all  # noqa: E402

for entry in write_all(ROOT / "lab" / "pcaps"):
    print(f"{entry['file']:34} [{entry['label']}]")
