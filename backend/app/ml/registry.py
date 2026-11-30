"""Model version storage.

Layout:  <models_dir>/<version>/{random_forest.joblib, isolation_forest.joblib, metadata.json, evaluation.json, dataset.csv}
         <models_dir>/active.json   ->  {"version": "<version>"}

Security note: joblib files are pickles; loading an attacker-supplied pickle runs code. Models are therefore
only read from the configured directory, version names are validated, and each file's SHA-256 (recorded at
training time) is verified before loading. This detects corruption and accidental swaps; it cannot protect
against someone who can write both the model and its metadata, so keep the directory write-protected.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

VERSION_RE = re.compile(r"^v\d{8}T\d{6}Z-s\d{1,10}$")
ARTIFACTS = {"random_forest": "random_forest.joblib", "isolation_forest": "isolation_forest.joblib"}


class ModelError(Exception):
    pass


@dataclass
class LoadedModels:
    version: str
    metadata: dict[str, Any]
    random_forest: Any
    isolation_forest: Any


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _version_dir(models_dir: Path, version: str) -> Path:
    if not VERSION_RE.match(version):
        raise ModelError("Invalid model version name")
    return models_dir / version


def _write_json(path: Path, data: Any) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def save_version(models_dir: Path, version: str, random_forest: Any, isolation_forest: Any,
                 metadata: dict, report: dict) -> Path:
    target = _version_dir(models_dir, version)
    target.mkdir(parents=True, exist_ok=False)
    joblib.dump(random_forest, target / ARTIFACTS["random_forest"])
    joblib.dump(isolation_forest, target / ARTIFACTS["isolation_forest"])
    metadata = {**metadata, "version": version,
                "sha256": {name: _sha256(target / file) for name, file in ARTIFACTS.items()},
                "file_size_mb": {name: round((target / file).stat().st_size / 1e6, 3) for name, file in ARTIFACTS.items()}}
    _write_json(target / "metadata.json", metadata)
    _write_json(target / "evaluation.json", {**report, "model_file_size_mb": metadata["file_size_mb"]})
    return target


def read_metadata(models_dir: Path, version: str) -> dict:
    path = _version_dir(models_dir, version) / "metadata.json"
    if not path.is_file():
        raise ModelError("Model version not found")
    return json.loads(path.read_text(encoding="utf-8"))


def read_evaluation(models_dir: Path, version: str) -> dict:
    path = _version_dir(models_dir, version) / "evaluation.json"
    if not path.is_file():
        raise ModelError("Evaluation not found")
    return json.loads(path.read_text(encoding="utf-8"))


def load_version(models_dir: Path, version: str) -> LoadedModels:
    metadata = read_metadata(models_dir, version)
    target = _version_dir(models_dir, version)
    for name, file in ARTIFACTS.items():
        if _sha256(target / file) != metadata["sha256"][name]:
            raise ModelError(f"Integrity check failed for {file}")
    return LoadedModels(
        version, metadata,
        joblib.load(target / ARTIFACTS["random_forest"]), joblib.load(target / ARTIFACTS["isolation_forest"]),
    )


def read_active(models_dir: Path) -> str | None:
    path = models_dir / "active.json"
    if not path.is_file():
        return None
    try:
        version = json.loads(path.read_text(encoding="utf-8")).get("version")
    except (ValueError, OSError):
        return None
    return version if isinstance(version, str) and VERSION_RE.match(version) else None


def set_active(models_dir: Path, version: str) -> None:
    read_metadata(models_dir, version)  # must exist
    models_dir.mkdir(parents=True, exist_ok=True)
    _write_json(models_dir / "active.json", {"version": version})


def list_versions(models_dir: Path) -> list[dict]:
    if not models_dir.is_dir():
        return []
    active = read_active(models_dir)
    versions = []
    for child in sorted(models_dir.iterdir(), reverse=True):
        if child.is_dir() and VERSION_RE.match(child.name) and (child / "metadata.json").is_file():
            meta = json.loads((child / "metadata.json").read_text(encoding="utf-8"))
            versions.append({
                "version": child.name, "created_at": meta.get("created_at"), "seed": meta.get("seed"),
                "samples_per_family": meta.get("samples_per_family"), "active": child.name == active,
                "is_synthetic": meta.get("is_synthetic", True),
            })
    return versions
