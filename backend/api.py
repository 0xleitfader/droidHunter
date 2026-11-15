import json
import os
import shutil
import subprocess
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from backend.scanner.aurora import (
    AuroraDownloadError,
    download_apk,
    list_top_charts,
    resolve_package_name,
)
from backend.scanner.config import APKS_DIR, BASE_DIR, DATA_DIR, JOBS_DIR, RESULTS_DIR
from backend.scanner.results_parser import collect_output_files
from backend.scanner.storage import JobStore

APP_VERSION = "0.1.0"

RUNNER_PATH = BASE_DIR / "backend" / "runner.py"
DB_PATH = DATA_DIR / "jobs" / "jobs.db"
ERROR_LOG_PATH = BASE_DIR / "error.log"


class CreateJobRequest(BaseModel):
    package_name: Optional[str] = Field(None, description="Android package name")
    apk_path: Optional[str] = Field(None, description="Local APK path on server")
    apk_dir: Optional[str] = Field(None, description="Directory containing APK files")
    adb_scan: bool = False
    adb_serial: Optional[str] = Field(None, description="ADB device serial")
    aurora_random: bool = False
    random_count: Optional[int] = Field(
        None, ge=1, le=1000, description="Number of random Aurora apps to scan"
    )
    random_attempts: Optional[int] = Field(
        None, ge=1, le=50, description="Attempts per random selection"
    )
    random_terms_file: Optional[str] = Field(
        None, description="Wordlist for random search terms"
    )
    random_continuous: bool = False
    random_source: Optional[str] = Field(
        None, description="Random source: auto, charts, search"
    )
    random_chart: Optional[str] = Field(None, description="Top chart name")
    random_chart_type: Optional[str] = Field(
        None, description="Top chart type (APPLICATION or GAME)"
    )
    random_chart_limit: Optional[int] = Field(
        None, ge=1, le=1000, description="Top chart package limit"
    )
    random_search_timeout: Optional[float] = Field(
        None, gt=0, le=300, description="Random search timeout seconds"
    )
    project_id: Optional[str] = Field(
        None, description="Firebase project ID(s), comma-separated"
    )
    project_id_file: Optional[str] = Field(
        None, description="File containing Firebase project IDs"
    )
    dns_file: Optional[str] = Field(
        None, description="DNS file to parse for Firebase project IDs"
    )
    resume_path: Optional[str] = Field(
        None, description="Resume from previous results directory/file"
    )
    aurora_mode: str = Field(
        "anonymous", description="anonymous or local (aurora accepted as alias)"
    )
    dispenser_url: Optional[str] = None
    device_props: Optional[str] = None
    locale: Optional[str] = None
    auth_enabled: bool = False
    auth_email: Optional[str] = None
    auth_password: Optional[str] = None
    write_enabled: bool = False
    fast_extract: bool = False
    use_jadx: bool = False
    jadx_auto_install: bool = False
    jadx_timeout_minutes: Optional[int] = Field(None, ge=1, le=1440)
    extract_signatures: bool = False
    secrets_scan: bool = True
    scan_rate: float = Field(1.0, gt=0, le=100)
    read_config: bool = True
    fuzz_collections: bool = False
    fuzz_wordlist: Optional[str] = None
    proxy_url: Optional[str] = None
    resume_auth_file: Optional[str] = None
    api_key: Optional[str] = None
    app_id: Optional[str] = None
    processes: Optional[int] = Field(None, ge=1, le=64)
    timeout_minutes: Optional[int] = Field(None, ge=1, le=1440)
    keep_apk: bool = False
    search_query: Optional[str] = Field(None, description="Keyword search query")
    search_limit: Optional[int] = Field(
        None, ge=1, le=50, description="Number of search results to scan"
    )


class TopChartsRequest(BaseModel):
    chart: Optional[str] = Field("TOP_SELLING_FREE", description="Top chart name")
    chart_type: Optional[str] = Field("APPLICATION", description="Top chart type")
    chart_limit: Optional[int] = Field(
        10, ge=1, le=1000, description="Number of packages to return"
    )
    dispenser_url: Optional[str] = None
    device_props: Optional[str] = None
    locale: Optional[str] = None


class JobResponse(BaseModel):
    id: str
    created_at: str
    status: str
    package_name: Optional[str]
    apk_path: Optional[str]
    aurora_mode: Optional[str]
    auth_enabled: bool
    write_enabled: bool
    secrets_scan: Optional[bool] = None
    scan_rate: float
    output_root: Optional[str]
    error: Optional[str]
    summary: Dict[str, Any]
    files: List[Dict[str, Any]]
    progress: Optional[float] = None
    progress_stage: Optional[str] = None
    progress_mode: Optional[str] = None
    progress_status: Optional[str] = None
    progress_item: Optional[str] = None
    progress_message: Optional[str] = None
    progress_error: Optional[str] = None
    progress_updated_at: Optional[str] = None
    keep_apk: Optional[bool] = None
    scan_source: Optional[str] = None


def _allowed_origins() -> List[str]:
    configured = os.environ.get("DROIDHUNTER_CORS_ORIGINS", "")
    if configured.strip():
        return [
            origin.strip().rstrip("/")
            for origin in configured.split(",")
            if origin.strip()
        ]
    return ["http://localhost:3000", "http://127.0.0.1:3000"]


app = FastAPI(title="droidHunter", version=APP_VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins(),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

store = JobStore(DB_PATH)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_within(path: Path, root: Path) -> bool:
    resolved_path = path.resolve()
    resolved_root = root.resolve()
    return resolved_path == resolved_root or resolved_root in resolved_path.parents


def _log_error(message: str) -> None:
    timestamp = datetime.now(timezone.utc).isoformat()
    try:
        if ERROR_LOG_PATH.exists() and ERROR_LOG_PATH.stat().st_size > 10 * 1024 * 1024:
            rotated = ERROR_LOG_PATH.with_suffix(".log.1")
            if rotated.exists():
                rotated.unlink()
            ERROR_LOG_PATH.rename(rotated)
        with ERROR_LOG_PATH.open("a", encoding="utf-8") as handle:
            handle.write(f"[{timestamp}] {message}\n")
    except Exception:
        pass


def _write_progress_error(output_root: Path, error: str) -> None:
    progress_path = output_root / "progress.json"
    try:
        if progress_path.exists():
            data = json.loads(progress_path.read_text(encoding="utf-8"))
        else:
            data = {}
        data["error"] = error
        data["message"] = f"Scan failed: {error}"
        data["status"] = "failed"
        data["updated_at"] = datetime.now(timezone.utc).isoformat()
        progress_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def _resolve_package_name(query: Optional[str]) -> Optional[str]:
    if not query:
        return query
    try:
        return resolve_package_name(query)
    except AuroraDownloadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _validate_request(payload: CreateJobRequest) -> None:
    mode_raw = (payload.aurora_mode or "").strip()
    mode = mode_raw.lower()
    if mode == "aurora":
        mode = "anonymous"
    payload.aurora_mode = mode
    if payload.aurora_random:
        if (
            payload.package_name
            or payload.search_query
            or payload.apk_path
            or payload.apk_dir
            or payload.project_id
            or payload.project_id_file
            or payload.dns_file
            or payload.resume_path
            or payload.adb_scan
        ):
            raise HTTPException(
                status_code=400,
                detail="aurora_random must be used alone without other target inputs.",
            )
    project_mode = bool(
        payload.project_id
        or payload.project_id_file
        or payload.dns_file
        or payload.resume_path
        or payload.apk_dir
        or payload.adb_scan
        or payload.aurora_random
    )
    input_flags = {
        "apk_path": bool(payload.apk_path),
        "apk_dir": bool(payload.apk_dir),
        "adb_scan": bool(payload.adb_scan),
        "aurora_random": bool(payload.aurora_random),
        "search_query": bool(payload.search_query),
        "project_id": bool(payload.project_id),
        "project_id_file": bool(payload.project_id_file),
        "dns_file": bool(payload.dns_file),
        "resume_path": bool(payload.resume_path),
    }
    if not project_mode:
        input_flags["package_name"] = bool(payload.package_name)
    provided_inputs = [key for key, enabled in input_flags.items() if enabled]
    if not provided_inputs:
        raise HTTPException(
            status_code=400,
            detail="Provide package_name, search_query, apk_path, apk_dir, adb_scan, aurora_random, project_id, project_id_file, dns_file, or resume_path.",
        )
    if len(provided_inputs) > 1:
        raise HTTPException(
            status_code=400,
            detail=f"Provide only one input type. Got: {', '.join(provided_inputs)}.",
        )

    if not project_mode:
        if mode not in {"local", "anonymous"}:
            raise HTTPException(
                status_code=400,
                detail="aurora_mode must be local or anonymous (aurora is accepted as an alias).",
            )
        if mode == "local" and not payload.apk_path:
            raise HTTPException(
                status_code=400, detail="aurora_mode=local requires apk_path."
            )
        if mode == "anonymous" and not (payload.package_name or payload.search_query):
            raise HTTPException(
                status_code=400,
                detail="aurora_mode=anonymous requires package_name or search_query.",
            )
    if payload.aurora_random and mode == "local":
        raise HTTPException(
            status_code=400, detail="aurora_random requires aurora_mode=anonymous."
        )
    if payload.search_query and mode == "local":
        raise HTTPException(
            status_code=400, detail="search_query requires aurora_mode=anonymous."
        )

    if payload.project_id_file:
        path = Path(payload.project_id_file).expanduser()
        if not path.exists():
            raise HTTPException(
                status_code=400, detail="project_id_file does not exist."
            )
    if payload.apk_dir:
        path = Path(payload.apk_dir).expanduser()
        if not path.exists() or not path.is_dir():
            raise HTTPException(
                status_code=400, detail="apk_dir does not exist or is not a directory."
            )
    if payload.dns_file:
        path = Path(payload.dns_file).expanduser()
        if not path.exists():
            raise HTTPException(status_code=400, detail="dns_file does not exist.")
    if payload.resume_path:
        path = Path(payload.resume_path).expanduser()
        if not path.exists():
            raise HTTPException(status_code=400, detail="resume_path does not exist.")
    if payload.resume_auth_file:
        path = Path(payload.resume_auth_file).expanduser()
        if not path.exists():
            raise HTTPException(
                status_code=400, detail="resume_auth_file does not exist."
            )
    if payload.fuzz_wordlist:
        path = Path(payload.fuzz_wordlist).expanduser()
        if not path.exists():
            raise HTTPException(status_code=400, detail="fuzz_wordlist does not exist.")
    if payload.random_terms_file:
        path = Path(payload.random_terms_file).expanduser()
        if not path.exists():
            raise HTTPException(
                status_code=400, detail="random_terms_file does not exist."
            )
    if payload.aurora_random:
        if payload.random_count is not None and payload.random_count <= 0:
            raise HTTPException(
                status_code=400, detail="random_count must be greater than 0."
            )
        if payload.random_attempts is not None and payload.random_attempts <= 0:
            raise HTTPException(
                status_code=400, detail="random_attempts must be greater than 0."
            )
        if payload.random_chart_limit is not None and payload.random_chart_limit <= 0:
            raise HTTPException(
                status_code=400, detail="random_chart_limit must be greater than 0."
            )
        if (
            payload.random_search_timeout is not None
            and payload.random_search_timeout <= 0
        ):
            raise HTTPException(
                status_code=400, detail="random_search_timeout must be greater than 0."
            )
    if payload.search_limit is not None and payload.search_limit <= 0:
        raise HTTPException(
            status_code=400, detail="search_limit must be greater than 0."
        )
    if payload.auth_enabled and (not payload.auth_email or not payload.auth_password):
        raise HTTPException(
            status_code=400,
            detail="auth_email and auth_password required for auth_enabled.",
        )
    for field_name, value in (
        ("dispenser_url", payload.dispenser_url),
        ("proxy_url", payload.proxy_url),
    ):
        if value and urlparse(value).scheme.lower() not in {"http", "https"}:
            raise HTTPException(
                status_code=400, detail=f"{field_name} must use http or https."
            )


def _prepare_apk(job_id: str, payload: CreateJobRequest) -> Path:
    destination = APKS_DIR / f"{job_id}.apk"
    if payload.apk_path:
        source = Path(payload.apk_path).expanduser().resolve()
        if not source.exists() or not source.is_file():
            raise HTTPException(
                status_code=400, detail="apk_path does not exist or is not a file."
            )
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        return destination

    resolved_package = _resolve_package_name(payload.package_name)
    payload.package_name = resolved_package
    try:
        mode = payload.aurora_mode
        return download_apk(
            package_name=resolved_package,
            destination=destination,
            mode=mode,
            dispenser_url=payload.dispenser_url,
            device_props=Path(payload.device_props).expanduser()
            if payload.device_props
            else None,
            locale=payload.locale,
        )
    except AuroraDownloadError as exc:
        message = str(exc)
        if "AppNotFound" in message:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Package not found on Google Play: {resolved_package}. "
                    "Check the package name or search by app name."
                ),
            ) from exc
        raise HTTPException(status_code=400, detail=message) from exc


def _cleanup_apk(job_id: str) -> None:
    job = store.get_job(job_id)
    if not job:
        return
    if job.get("keep_apk"):
        return
    apks_root = APKS_DIR.resolve()
    paths: List[Path] = [APKS_DIR / f"{job_id}.apk"]
    if job.get("apk_path"):
        paths.append(Path(str(job["apk_path"])))
    try:
        for path in paths:
            resolved = path.resolve()
            if _is_within(resolved, apks_root) and resolved.is_file():
                resolved.unlink()
        for directory in (APKS_DIR / f"{job_id}_files", APKS_DIR / f"{job_id}_device"):
            resolved = directory.resolve()
            if _is_within(resolved, apks_root) and resolved.is_dir():
                shutil.rmtree(resolved)
    except Exception as exc:
        _log_error(f"Failed to delete APK for job {job_id}: {exc}")
        return
    store.update_job(job_id, apk_path=None)


def _attach_progress(job: Dict[str, Any]) -> Dict[str, Any]:
    output_root = job.get("output_root")
    if not output_root:
        return job
    output_path = Path(str(output_root)).resolve()
    if not _is_within(output_path, RESULTS_DIR):
        return job
    progress_path = output_path / "progress.json"
    if not progress_path.exists():
        return job
    try:
        data = json.loads(progress_path.read_text(encoding="utf-8"))
    except Exception:
        return job
    job["progress"] = data.get("percent")
    job["progress_stage"] = data.get("stage")
    job["progress_mode"] = data.get("mode")
    job["progress_status"] = data.get("status")
    job["progress_item"] = data.get("current_package")
    job["progress_message"] = data.get("message")
    job["progress_error"] = data.get("error")
    job["progress_updated_at"] = data.get("updated_at")
    return job


def _get_job_output_root(job: Dict[str, Any]) -> Path:
    output_root = job.get("output_root")
    if not output_root:
        raise HTTPException(status_code=400, detail="Job has no results directory.")

    output_path = Path(str(output_root)).expanduser().resolve()
    if not _is_within(output_path, RESULTS_DIR) or output_path == RESULTS_DIR.resolve():
        raise HTTPException(
            status_code=403,
            detail="Results directory is outside the managed results root.",
        )
    if not output_path.exists() or not output_path.is_dir():
        raise HTTPException(status_code=404, detail="Results directory not found")
    return output_path


def _can_restore_apk(job: Dict[str, Any]) -> bool:
    return job.get("scan_source") == "aurora" and bool(job.get("package_name"))


def _stop_job(job_id: str) -> None:
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    job_with_progress = _attach_progress(dict(job))
    base_status = job_with_progress.get("status") or "running"
    progress_status = job_with_progress.get("progress_status") or base_status
    effective_status = (
        base_status
        if base_status in {"failed", "completed", "stopped"}
        else progress_status
    )
    if effective_status != "running":
        raise HTTPException(
            status_code=409, detail=f"Job is already {effective_status}."
        )
    output_root = job.get("output_root")
    if not output_root:
        raise HTTPException(status_code=400, detail="Job has no output directory.")
    output_path = Path(str(output_root)).resolve()
    if not _is_within(output_path, RESULTS_DIR) or output_path == RESULTS_DIR.resolve():
        raise HTTPException(
            status_code=403,
            detail="Job output directory is outside the managed results root.",
        )
    stop_path = output_path / "stop.txt"
    stop_path.parent.mkdir(parents=True, exist_ok=True)
    stop_path.write_text("stop", encoding="utf-8")


def _delete_job_assets(job: Dict[str, Any]) -> None:
    apk_paths: List[Path] = []
    if job.get("apk_path"):
        apk_paths.append(Path(str(job["apk_path"])))
    apk_paths.append(APKS_DIR / f"{job['id']}.apk")
    apks_root = APKS_DIR.resolve()
    for apk_path in apk_paths:
        try:
            resolved = apk_path.resolve()
            if _is_within(resolved, apks_root) and resolved.is_file():
                resolved.unlink()
        except Exception as exc:
            _log_error(f"Failed to delete APK for job {job['id']}: {exc}")
    for directory in (
        APKS_DIR / f"{job['id']}_files",
        APKS_DIR / f"{job['id']}_device",
    ):
        try:
            resolved = directory.resolve()
            if _is_within(resolved, apks_root) and resolved.is_dir():
                shutil.rmtree(resolved)
        except Exception as exc:
            _log_error(f"Failed to delete APK directory for job {job['id']}: {exc}")

    output_root = job.get("output_root")
    if output_root:
        try:
            out_path = Path(str(output_root)).resolve()
            results_root = RESULTS_DIR.resolve()
            if out_path.exists() and out_path.is_dir():
                if out_path.parent == results_root and out_path.name == str(job["id"]):
                    shutil.rmtree(out_path)
                else:
                    _log_error(
                        f"Refused to delete results for job {job['id']}: "
                        f"path {out_path} is outside results directory {results_root}"
                    )
        except Exception as exc:
            _log_error(f"Failed to delete results for job {job['id']}: {exc}")

    config_path = JOBS_DIR / f"{job['id']}.json"
    try:
        if config_path.exists():
            config_path.unlink()
    except Exception as exc:
        _log_error(f"Failed to delete config for job {job['id']}: {exc}")


def _write_config(
    job_id: str,
    payload: CreateJobRequest,
    apk_path: Optional[Path],
    output_root: Path,
    *,
    apk_dir_override: Optional[str] = None,
) -> Path:
    deep_scan = bool(payload.aurora_random)
    default_wordlist = (
        BASE_DIR
        / "OpenFirebase"
        / "openfirebase"
        / "wordlist"
        / "firestore-collections.txt"
    )
    fuzz_wordlist = payload.fuzz_wordlist
    if deep_scan and not fuzz_wordlist and default_wordlist.exists():
        fuzz_wordlist = str(default_wordlist)

    config = {
        "job_id": job_id,
        "apk_path": str(apk_path) if apk_path else None,
        "apk_dir": apk_dir_override
        if apk_dir_override is not None
        else payload.apk_dir,
        "output_root": str(output_root),
        "modes": ["unauth", "auth"] if payload.auth_enabled else ["unauth"],
        "write_enabled": payload.write_enabled,
        "fast_extract": False if deep_scan else payload.fast_extract,
        "use_jadx": True if deep_scan else payload.use_jadx,
        "jadx_auto_install": payload.jadx_auto_install,
        "jadx_timeout_seconds": (payload.jadx_timeout_minutes or 0) * 60
        if payload.jadx_timeout_minutes
        else None,
        "extract_signatures": True if deep_scan else payload.extract_signatures,
        "secrets_scan": True if deep_scan else payload.secrets_scan,
        "scan_rate": payload.scan_rate,
        "processes": payload.processes,
        "timeout_minutes": payload.timeout_minutes,
        "auth_email": payload.auth_email,
        "auth_password": payload.auth_password,
        "read_config": True if deep_scan else payload.read_config,
        "fuzz_collections": True if deep_scan else payload.fuzz_collections,
        "fuzz_wordlist": fuzz_wordlist,
        "proxy_url": payload.proxy_url,
        "resume_auth_file": payload.resume_auth_file,
        "resume_path": payload.resume_path,
        "aurora_random": payload.aurora_random,
        "adb_scan": payload.adb_scan,
        "adb_serial": payload.adb_serial,
        "random_count": payload.random_count,
        "random_attempts": payload.random_attempts,
        "random_terms_file": payload.random_terms_file,
        "random_continuous": payload.random_continuous,
        "random_source": payload.random_source,
        "random_chart": payload.random_chart,
        "random_chart_type": payload.random_chart_type,
        "random_chart_limit": payload.random_chart_limit,
        "random_search_timeout": payload.random_search_timeout,
        "project_ids": payload.project_id,
        "project_id_file": payload.project_id_file,
        "dns_file": payload.dns_file,
        "api_key": payload.api_key,
        "app_id": payload.app_id,
        "package_name": payload.package_name,
        "search_query": payload.search_query,
        "search_limit": payload.search_limit,
        "dispenser_url": payload.dispenser_url,
        "device_props": payload.device_props,
        "locale": payload.locale,
        "stop_file": str(output_root / "stop.txt"),
    }
    JOBS_DIR.mkdir(parents=True, exist_ok=True)
    config_path = JOBS_DIR / f"{job_id}.json"
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    config_path.chmod(0o600)
    return config_path


def _summarize_result_data(
    result_data: Dict[str, Any], output_root: Path
) -> tuple:
    """Derive (status, error, summary, files) from a runner's result.json."""
    status = result_data.get("status") or "completed"
    error = result_data.get("error") if status == "failed" else None
    summary: Dict[str, Any] = {}
    files: List[Dict[str, Any]] = []
    for run in result_data.get("runs", []) or []:
        mode = run.get("mode")
        summary[mode] = run.get("summary") or []
        for file_item in run.get("files", []) or []:
            files.append(
                {
                    "mode": mode,
                    "name": file_item.get("name"),
                    "path": file_item.get("path"),
                }
            )
    if not files and output_root.exists():
        for mode_dir in output_root.iterdir():
            if mode_dir.is_dir():
                for file_item in collect_output_files(mode_dir):
                    files.append(
                        {
                            "mode": mode_dir.name,
                            "name": file_item["name"],
                            "path": file_item["path"],
                        }
                    )
    return status, error, summary, files


STALE_RUNNING_SECONDS = 180


def _progress_is_fresh(output_root: Path) -> bool:
    progress_path = output_root / "progress.json"
    if not progress_path.exists():
        return False
    try:
        data = json.loads(progress_path.read_text(encoding="utf-8"))
        updated = data.get("updated_at")
        if not updated:
            return False
        dt = datetime.fromisoformat(updated)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (
            datetime.now(timezone.utc) - dt
        ).total_seconds() < STALE_RUNNING_SECONDS
    except Exception:
        return False


def _reconcile_running_jobs() -> None:
    """Resolve jobs left as 'running' by a previous API process.

    A runner's completion is recorded by an in-process monitor thread that does
    not survive an API restart, so such jobs would otherwise stay 'running'
    forever. A stale automated job would then block every new automated scan and
    could not be deleted. On startup, finish such jobs from their result.json, or
    mark them interrupted when no runner is still writing progress.
    """
    for job in store.list_jobs():
        if job.get("status") != "running":
            continue
        job_id = job["id"]
        output_root_str = job.get("output_root")
        output_root = (
            Path(str(output_root_str)).resolve() if output_root_str else None
        )
        if output_root and not _is_within(output_root, RESULTS_DIR):
            output_root = None

        result_path = output_root / "result.json" if output_root else None
        if result_path and result_path.exists():
            try:
                result_data = json.loads(result_path.read_text(encoding="utf-8"))
            except Exception:
                result_data = {
                    "status": "failed",
                    "error": "Failed to parse result.json.",
                }
            status, error, summary, files = _summarize_result_data(
                result_data, output_root
            )
            store.update_job(
                job_id, status=status, error=error, summary=summary, files=files
            )
            if status in ("completed", "failed", "stopped"):
                _cleanup_apk(job_id)
            continue

        # No result.json: keep it running only if a runner is still writing
        # progress; otherwise mark it interrupted so the feature is not blocked.
        if output_root and _progress_is_fresh(output_root):
            continue
        message = "Scan was interrupted because the API restarted while it was running."
        store.update_job(job_id, status="failed", error=message)
        if output_root:
            _write_progress_error(output_root, message)
        _cleanup_apk(job_id)


def _spawn_runner(job_id: str, config_path: Path, output_root: Path) -> None:
    def _monitor(process: subprocess.Popen) -> None:
        exit_code = process.wait()
        result_path = output_root / "result.json"

        if result_path.exists():
            try:
                result_data = json.loads(result_path.read_text(encoding="utf-8"))
            except Exception as exc:
                _log_error(f"Job {job_id} failed to parse result.json: {exc}")
                result_data = None
            if result_data is None:
                status, error = "failed", "Failed to parse result.json."
                _, _, summary, files = _summarize_result_data({}, output_root)
            else:
                status, error, summary, files = _summarize_result_data(
                    result_data, output_root
                )
        else:
            status = "failed"
            error = f"Runner exited with code {exit_code} without writing result.json."
            _, _, summary, files = _summarize_result_data({}, output_root)

        if status == "failed":
            _log_error(f"Job {job_id} failed: {error or 'Unknown error'}")
            _write_progress_error(output_root, error or "Unknown error")

        store.update_job(
            job_id, status=status, error=error, summary=summary, files=files
        )
        if status in ("completed", "failed", "stopped"):
            _cleanup_apk(job_id)
        try:
            config_path.unlink(missing_ok=True)
        except Exception as exc:
            _log_error(f"Failed to remove config for job {job_id}: {exc}")

    output_root.mkdir(parents=True, exist_ok=True)
    process = subprocess.Popen(
        [sys.executable, str(RUNNER_PATH), "--config", str(config_path)],
        cwd=str(BASE_DIR),
    )
    thread = threading.Thread(target=_monitor, args=(process,), daemon=True)
    thread.start()


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "version": APP_VERSION}


@app.get("/jobs", response_model=List[JobResponse])
def list_jobs() -> List[Dict[str, Any]]:
    return [_attach_progress(job) for job in store.list_jobs()]


@app.get("/jobs/{job_id}", response_model=JobResponse)
def get_job(job_id: str) -> Dict[str, Any]:
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    return _attach_progress(job)


@app.delete("/jobs/{job_id}")
def delete_job(job_id: str) -> Dict[str, Any]:
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    job_with_progress = _attach_progress(dict(job))
    base_status = job_with_progress.get("status") or "running"
    progress_status = job_with_progress.get("progress_status") or base_status
    effective_status = (
        base_status
        if base_status in {"failed", "completed", "stopped"}
        else progress_status
    )
    if effective_status == "running":
        raise HTTPException(status_code=400, detail="Stop the scan before deleting it.")
    _delete_job_assets(job_with_progress)
    store.delete_job(job_id)
    return {"status": "deleted"}


@app.get("/apks")
def list_apks() -> List[Dict[str, Any]]:
    APKS_DIR.mkdir(parents=True, exist_ok=True)
    jobs_by_id = {job["id"]: job for job in store.list_jobs()}
    items: List[Dict[str, Any]] = []
    apk_paths = [
        path
        for path in APKS_DIR.glob("*.apk")
        if not path.is_symlink() and _is_within(path, APKS_DIR) and path.is_file()
    ]
    for path in sorted(apk_paths, key=lambda p: p.stat().st_mtime, reverse=True):
        stat = path.stat()
        job = jobs_by_id.get(path.stem, {})
        items.append(
            {
                "name": path.name,
                "path": str(path),
                "job_id": path.stem,
                "size": stat.st_size,
                "modified_at": datetime.fromtimestamp(
                    stat.st_mtime, tz=timezone.utc
                ).isoformat(),
                "package_name": job.get("package_name"),
                "aurora_mode": job.get("aurora_mode"),
            }
        )
    return items


@app.get("/apks/{job_id}/download")
def download_apk_file(job_id: str) -> FileResponse:
    if not store.get_job(job_id):
        raise HTTPException(status_code=404, detail="APK not found")
    apk_path = APKS_DIR / f"{job_id}.apk"
    if (
        apk_path.is_symlink()
        or not _is_within(apk_path, APKS_DIR)
        or not apk_path.is_file()
    ):
        raise HTTPException(status_code=404, detail="APK not found")
    return FileResponse(str(apk_path), filename=apk_path.name)


@app.post("/downloads", response_model=JobResponse)
def create_download(payload: CreateJobRequest) -> Dict[str, Any]:
    _validate_request(payload)
    if (
        payload.project_id
        or payload.project_id_file
        or payload.dns_file
        or payload.resume_path
        or payload.apk_dir
        or payload.adb_scan
        or payload.aurora_random
        or payload.search_query
    ):
        raise HTTPException(
            status_code=400,
            detail="downloads endpoint only supports package_name or apk_path.",
        )
    job_id = str(uuid.uuid4())

    apk_path = _prepare_apk(job_id, payload)
    job = {
        "id": job_id,
        "created_at": _now_iso(),
        "status": "downloaded",
        "package_name": payload.package_name,
        "apk_path": str(apk_path),
        "aurora_mode": payload.aurora_mode,
        "dispenser_url": payload.dispenser_url,
        "device_props": payload.device_props,
        "locale": payload.locale,
        "keep_apk": bool(payload.keep_apk),
        "scan_source": "aurora" if payload.package_name else "local",
        "auth_enabled": payload.auth_enabled,
        "write_enabled": payload.write_enabled,
        "secrets_scan": payload.secrets_scan,
        "scan_rate": payload.scan_rate,
        "output_root": None,
        "error": None,
        "summary": {},
        "files": [],
    }
    store.create_job(job)
    return job


@app.post("/jobs", response_model=JobResponse)
def create_job(payload: CreateJobRequest) -> Dict[str, Any]:
    _validate_request(payload)
    if payload.aurora_random:
        for job in store.list_jobs():
            if (
                job.get("scan_source") == "aurora_random"
                and job.get("status") == "running"
            ):
                raise HTTPException(
                    status_code=400,
                    detail="An automated scan is already running. Stop it before starting a new one.",
                )
    job_id = str(uuid.uuid4())
    apk_path = None
    project_mode = (
        payload.project_id
        or payload.project_id_file
        or payload.dns_file
        or payload.resume_path
        or payload.apk_dir
        or payload.adb_scan
        or payload.aurora_random
    )
    device_apk_dir = None
    if payload.adb_scan:
        device_apk_dir = str(APKS_DIR / f"{job_id}_device")
    if not project_mode and (payload.package_name or payload.apk_path):
        apk_path = _prepare_apk(job_id, payload)
    output_root = RESULTS_DIR / job_id
    config_path = _write_config(
        job_id, payload, apk_path, output_root, apk_dir_override=device_apk_dir
    )

    if payload.aurora_random:
        scan_source = "aurora_random"
    elif payload.search_query:
        scan_source = "search"
    elif payload.adb_scan:
        scan_source = "device"
    elif payload.apk_dir:
        scan_source = "apk_dir"
    elif (
        payload.project_id
        or payload.project_id_file
        or payload.dns_file
        or payload.resume_path
    ):
        scan_source = "project"
    elif payload.apk_path and not payload.package_name:
        scan_source = "local"
    elif payload.package_name:
        scan_source = "aurora"
    else:
        scan_source = "unknown"

    display_name = payload.package_name or payload.search_query
    job = {
        "id": job_id,
        "created_at": _now_iso(),
        "status": "running",
        "package_name": display_name,
        "apk_path": str(apk_path) if apk_path else None,
        "aurora_mode": payload.aurora_mode,
        "dispenser_url": payload.dispenser_url,
        "device_props": payload.device_props,
        "locale": payload.locale,
        "keep_apk": bool(payload.keep_apk),
        "scan_source": scan_source,
        "auth_enabled": payload.auth_enabled,
        "write_enabled": payload.write_enabled,
        "secrets_scan": payload.secrets_scan,
        "scan_rate": payload.scan_rate,
        "output_root": str(output_root),
        "error": None,
        "summary": {},
        "files": [],
    }
    store.create_job(job)
    try:
        _spawn_runner(job_id, config_path, output_root)
    except Exception as exc:
        store.update_job(
            job_id, status="failed", error=f"Failed to start runner: {exc}"
        )
        _log_error(f"Failed to start runner for job {job_id}: {exc}")
        _write_progress_error(output_root, f"Failed to start runner: {exc}")
        config_path.unlink(missing_ok=True)
        _cleanup_apk(job_id)
        job["status"] = "failed"
        job["error"] = f"Failed to start runner: {exc}"
    return job


@app.post("/jobs/{job_id}/apk/restore")
def restore_apk(job_id: str) -> Dict[str, Any]:
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if not _can_restore_apk(job):
        raise HTTPException(
            status_code=400,
            detail="APK re-download is only available for direct Aurora package scans.",
        )
    store.update_job(job_id, keep_apk=True)
    apk_path = job.get("apk_path")
    if apk_path:
        path = Path(str(apk_path))
        if path.exists():
            return {"status": "exists", "download_url": f"/apks/{job_id}/download"}

    package_name = job.get("package_name")
    if not package_name:
        raise HTTPException(
            status_code=400, detail="APK is not available for re-download."
        )
    destination = APKS_DIR / f"{job_id}.apk"
    try:
        download_apk(
            package_name=package_name,
            destination=destination,
            mode=job.get("aurora_mode") or "anonymous",
            dispenser_url=job.get("dispenser_url"),
            device_props=Path(job["device_props"]).expanduser()
            if job.get("device_props")
            else None,
            locale=job.get("locale"),
        )
    except AuroraDownloadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store.update_job(job_id, apk_path=str(destination), keep_apk=True)
    return {"status": "downloaded", "download_url": f"/apks/{job_id}/download"}


@app.post("/jobs/{job_id}/stop")
def stop_job(job_id: str) -> Dict[str, Any]:
    _stop_job(job_id)
    return {"status": "stopping"}


@app.get("/jobs/{job_id}/files")
def download_file(
    job_id: str, path: str = Query(..., description="Absolute file path")
) -> FileResponse:
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    output_root = _get_job_output_root(job)
    file_path = Path(path).expanduser().resolve()
    if output_root not in file_path.parents:
        raise HTTPException(
            status_code=403, detail="File outside job results directory"
        )
    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(str(file_path), filename=file_path.name)


def _load_random_batch_entries(output_root: Path) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    if not output_root.exists():
        return entries

    for mode_dir in sorted([p for p in output_root.iterdir() if p.is_dir()]):
        results_roots = sorted(
            [
                p
                for p in mode_dir.iterdir()
                if p.is_dir() and p.name.endswith("_results")
            ],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if not results_roots:
            results_roots = [mode_dir]

        for results_root in results_roots:
            scan_path = results_root / "scan.json"
            if scan_path.exists():
                try:
                    data = json.loads(scan_path.read_text(encoding="utf-8"))
                    batch = data.get("batch") or []
                    if isinstance(batch, list) and batch:
                        for item in batch:
                            if not isinstance(item, dict):
                                continue
                            results_dir = item.get("results_dir") or ""
                            package_name = item.get("package_name")
                            if not package_name and results_dir:
                                package_name = Path(str(results_dir)).name
                            if not package_name:
                                package_name = results_root.name
                            entries.append(
                                {
                                    "package_name": package_name,
                                    "summary": item.get("summary") or [],
                                    "results_dir": results_dir,
                                    "mode": mode_dir.name,
                                }
                            )
                        continue
                except Exception as exc:
                    _log_error(f"Failed to parse {scan_path}: {exc}")

            for sub_dir in sorted([p for p in results_root.iterdir() if p.is_dir()]):
                if sub_dir.name == "downloads":
                    continue
                summary_path = sub_dir / "summary.json"
                summary = []
                if summary_path.exists():
                    try:
                        summary = json.loads(summary_path.read_text(encoding="utf-8"))
                    except Exception as exc:
                        _log_error(f"Failed to parse {summary_path}: {exc}")
                        summary = []
                entries.append(
                    {
                        "package_name": sub_dir.name,
                        "summary": summary,
                        "results_dir": str(sub_dir),
                        "mode": mode_dir.name,
                    }
                )

    return entries


@app.get("/jobs/{job_id}/batch")
def get_job_batch(job_id: str) -> List[Dict[str, Any]]:
    job = store.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    if job.get("scan_source") not in {"aurora_random", "search"}:
        return []
    output_root = Path(job.get("output_root") or "").resolve()
    if not output_root.exists():
        return []
    return _load_random_batch_entries(output_root)


@app.post("/aurora/top-charts")
def get_top_charts(payload: TopChartsRequest) -> Dict[str, Any]:
    limit = payload.chart_limit or 10
    if limit <= 0:
        raise HTTPException(
            status_code=400, detail="chart_limit must be greater than 0."
        )
    try:
        packages = list_top_charts(
            chart=str(payload.chart or "TOP_SELLING_FREE"),
            chart_type=str(payload.chart_type or "APPLICATION"),
            limit=limit,
            dispenser_url=payload.dispenser_url,
            device_props=Path(payload.device_props).expanduser()
            if payload.device_props
            else None,
            locale=payload.locale,
        )
    except AuroraDownloadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"packages": packages[:limit]}


# Resolve jobs left 'running' by a previous API process before serving requests.
_reconcile_running_jobs()
