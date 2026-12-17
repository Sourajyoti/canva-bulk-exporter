#!/usr/bin/env python3
"""
Canva Bulk Exporter — Interactive Web UI & OAuth 2.0 PKCE Desktop Tool

Scan any Canva folder (and all nested subfolders), preview every detected design,
batch-assign export formats (PNG, PDF, JPG, PPTX, MP4, GIF) per item or in bulk,
and download everything with mirrored folder structure and live progress tracking.

Requirements:
    pip install requests

Setup (one-time in Canva Developer Portal):
    1. Create a private integration at https://www.canva.com/developers/
    2. Add Redirect URL:  http://127.0.0.1:3001/oauth/redirect
    3. Enable Scopes:     folder:read, design:meta:read, design:content:read
    4. Copy your Client ID and Client Secret into the app UI and click "Sign in with Canva".

Usage:
    python export_canva_folder_png.py
    python export_canva_folder_png.py --port 3001 --no-browser
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import requests

API_BASE_URL = "https://api.canva.com/rest/v1"
OAUTH_AUTHORIZE_URL = "https://www.canva.com/api/oauth/authorize"
OAUTH_TOKEN_URL = "https://api.canva.com/rest/v1/oauth/token"
REQUIRED_SCOPES = "folder:read design:meta:read design:content:read"

DEFAULT_PORT = 3001
DEFAULT_TIMEOUT = 30
MAX_RETRIES = 5
CONFIG_PATH = Path.home() / ".canva_bulk_exporter.json"


# ---------------------------------------------------------------------------
# Data Models & Helpers
# ---------------------------------------------------------------------------


class CanvaAPIError(RuntimeError):
    """Raised when the Canva Connect API returns an unrecoverable error."""


@dataclass
class DesignItem:
    design_id: str
    title: str
    folder_path: str  # POSIX-style relative folder path, e.g. "." or "Campaign/Social"
    thumbnail_url: str | None = None
    updated_at: int | None = None
    page_count: int | None = None


@dataclass
class ExportJobState:
    running: bool = False
    cancel_requested: bool = False
    total: int = 0
    completed: int = 0
    failed: int = 0
    saved_files: int = 0
    workers: int = 3
    output_dir: str = ""
    item_statuses: dict[str, dict[str, str]] = field(default_factory=dict)
    logs: list[str] = field(default_factory=list)


def sanitize_filename(name: str, max_length: int = 120) -> str:
    """Make a Canva title or folder name safe for Windows, macOS, and Linux paths."""
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip().strip(".")
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned[:max_length].rstrip(" .") or "untitled"


def generate_pkce_pair() -> tuple[str, str]:
    """Generate (code_verifier, code_challenge) for OAuth 2.0 PKCE S256."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def open_local_folder(path: Path) -> None:
    """Open a local directory in the OS file manager."""
    resolved = path.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    system = platform.system()
    if system == "Windows":
        os.startfile(str(resolved))  # type: ignore[attr-defined]
    elif system == "Darwin":
        subprocess.Popen(["open", str(resolved)])
    else:
        subprocess.Popen(["xdg-open", str(resolved)])


def pick_local_folder_dialog(initial_dir: str) -> str | None:
    """Open a native OS folder picker using tkinter if installed."""
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        selected = filedialog.askdirectory(initialdir=initial_dir or str(Path.home()))
        root.destroy()
        return selected or None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Token Store & Canva Connect API Client
# ---------------------------------------------------------------------------


class AuthConfigStore:
    """Persists OAuth client credentials and tokens locally."""

    def __init__(self, path: Path = CONFIG_PATH) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        if self.path.exists():
            try:
                return json.loads(self.path.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def save(self) -> None:
        with self._lock:
            self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

    def update(self, **kwargs: Any) -> None:
        with self._lock:
            self.data.update(kwargs)
        self.save()

    def clear_tokens(self) -> None:
        with self._lock:
            for key in ("access_token", "refresh_token", "expires_at"):
                self.data.pop(key, None)
        self.save()


class CanvaClient:
    """Thread-safe Canva Connect REST API client with automatic OAuth token refresh."""

    def __init__(self, store: AuthConfigStore, redirect_uri: str) -> None:
        self.store = store
        self.redirect_uri = redirect_uri
        self._token_lock = threading.Lock()
        self._local = threading.local()

    @property
    def session(self) -> requests.Session:
        sess = getattr(self._local, "session", None)
        if sess is None:
            sess = requests.Session()
            sess.headers.update({"Accept": "application/json"})
            self._local.session = sess
        return sess

    @property
    def is_authenticated(self) -> bool:
        return bool(self.store.data.get("access_token"))

    def exchange_auth_code(self, code: str, code_verifier: str) -> dict[str, Any]:
        client_id = (self.store.data.get("client_id") or "").strip()
        client_secret = (self.store.data.get("client_secret") or "").strip()
        if not client_id or not client_secret:
            raise CanvaAPIError("Client ID and Client Secret are required.")

        resp = requests.post(
            OAUTH_TOKEN_URL,
            auth=(client_id, client_secret),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": code_verifier,
                "redirect_uri": self.redirect_uri,
            },
            timeout=DEFAULT_TIMEOUT,
        )
        if not resp.ok:
            raise CanvaAPIError(f"Token exchange failed (HTTP {resp.status_code}): {resp.text}")

        payload = resp.json()
        expires_in = int(payload.get("expires_in", 14400))
        self.store.update(
            access_token=payload["access_token"],
            refresh_token=payload.get("refresh_token"),
            expires_at=int(time.time()) + expires_in,
        )
        return payload

    def _ensure_valid_token(self) -> str:
        with self._token_lock:
            token = self.store.data.get("access_token")
            if not token:
                raise CanvaAPIError("Not signed in to Canva.")

            expires_at = self.store.data.get("expires_at")
            refresh_token = self.store.data.get("refresh_token")
            client_id = (self.store.data.get("client_id") or "").strip()
            client_secret = (self.store.data.get("client_secret") or "").strip()

            # Refresh proactively 120 seconds before expiry
            if (
                expires_at
                and refresh_token
                and client_id
                and client_secret
                and time.time() >= (float(expires_at) - 120)
            ):
                resp = requests.post(
                    OAUTH_TOKEN_URL,
                    auth=(client_id, client_secret),
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": refresh_token,
                    },
                    timeout=DEFAULT_TIMEOUT,
                )
                if not resp.ok:
                    raise CanvaAPIError(
                        f"Token refresh failed (HTTP {resp.status_code}). Please sign in again."
                    )
                payload = resp.json()
                expires_in = int(payload.get("expires_in", 14400))
                self.store.update(
                    access_token=payload["access_token"],
                    refresh_token=payload.get("refresh_token") or refresh_token,
                    expires_at=int(time.time()) + expires_in,
                )
                token = payload["access_token"]

            return token

    def _request(
        self,
        method: str,
        endpoint: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{API_BASE_URL}{endpoint}"
        backoff = 1.5

        for attempt in range(1, MAX_RETRIES + 1):
            token = self._ensure_valid_token()
            response = self.session.request(
                method,
                url,
                headers={"Authorization": f"Bearer {token}"},
                params=params,
                json=json_body,
                timeout=DEFAULT_TIMEOUT,
            )

            if response.status_code == 429 or 500 <= response.status_code < 600:
                if attempt == MAX_RETRIES:
                    raise CanvaAPIError(
                        f"{method} {endpoint} failed after {MAX_RETRIES} retries "
                        f"(HTTP {response.status_code}): {response.text}"
                    )
                retry_after = response.headers.get("Retry-After")
                delay = float(retry_after) if retry_after and retry_after.isdigit() else backoff
                time.sleep(delay)
                backoff *= 2
                continue

            if not response.ok:
                raise CanvaAPIError(
                    f"{method} {endpoint} failed (HTTP {response.status_code}): {response.text}"
                )

            return response.json()

        raise CanvaAPIError(f"{method} {endpoint} failed unexpectedly.")

    def list_top_level_folders(self) -> list[dict[str, str]]:
        """List folders directly under 'root' for easy dropdown selection."""
        folders: list[dict[str, str]] = [{"id": "root", "name": "Projects (root)"}]
        continuation: str | None = None

        while True:
            params: dict[str, Any] = {"limit": 100, "item_types": "folder"}
            if continuation:
                params["continuation"] = continuation
            data = self._request("GET", "/folders/root/items", params=params)
            for item in data.get("items", []):
                if item.get("type") == "folder" and "folder" in item:
                    f = item["folder"]
                    folders.append({"id": f["id"], "name": f.get("name") or f["id"]})
            continuation = data.get("continuation")
            if not continuation:
                break

        return folders

    def scan_folder(
        self,
        folder_id: str,
        *,
        recursive: bool = True,
        relative_path: str = ".",
        progress_cb: Any = None,
    ) -> list[DesignItem]:
        """Recursively collect all designs in a folder and its subfolders."""
        designs: list[DesignItem] = []
        subfolders: list[tuple[str, str]] = []
        continuation: str | None = None
        item_types = "design,folder" if recursive else "design"

        while True:
            params: dict[str, Any] = {"limit": 100, "item_types": item_types}
            if continuation:
                params["continuation"] = continuation

            data = self._request("GET", f"/folders/{folder_id}/items", params=params)
            for item in data.get("items", []):
                item_type = item.get("type")
                if item_type == "design" and "design" in item:
                    d = item["design"]
                    thumb = d.get("thumbnail") or {}
                    designs.append(
                        DesignItem(
                            design_id=d["id"],
                            title=d.get("title") or d["id"],
                            folder_path=relative_path,
                            thumbnail_url=thumb.get("url"),
                            updated_at=d.get("updated_at"),
                            page_count=d.get("page_count"),
                        )
                    )
                elif recursive and item_type == "folder" and "folder" in item:
                    f = item["folder"]
                    subfolders.append((f["id"], f.get("name") or f["id"]))

            if progress_cb:
                progress_cb(len(designs), relative_path)

            continuation = data.get("continuation")
            if not continuation:
                break

        for sub_id, sub_name in subfolders:
            safe_sub = sanitize_filename(sub_name)
            next_rel = safe_sub if relative_path == "." else f"{relative_path}/{safe_sub}"
            designs.extend(
                self.scan_folder(
                    sub_id,
                    recursive=True,
                    relative_path=next_rel,
                    progress_cb=progress_cb,
                )
            )

        return designs

    def create_export_job(
        self,
        design_id: str,
        export_format: str,
        settings: dict[str, Any],
    ) -> str:
        """Start an asynchronous Canva export job for PNG, PDF, JPG, PPTX, MP4, or GIF."""
        fmt_type = export_format.lower()
        export_quality = settings.get("export_quality", "pro")
        fmt: dict[str, Any] = {"type": fmt_type}

        if fmt_type == "png":
            fmt["export_quality"] = export_quality
            fmt["lossless"] = bool(settings.get("png_lossless", True))
            fmt["as_single_image"] = bool(settings.get("png_single_image", False))
            if not settings.get("png_native_size", False):
                width = settings.get("png_width")
                if width:
                    fmt["width"] = int(width)
            if settings.get("png_transparent", False):
                fmt["transparent_background"] = True

        elif fmt_type == "pdf":
            fmt["export_quality"] = export_quality
            pdf_size = settings.get("pdf_size", "auto")
            if pdf_size and pdf_size != "auto":
                fmt["size"] = pdf_size

        elif fmt_type == "jpg":
            fmt["export_quality"] = export_quality
            fmt["quality"] = max(1, min(100, int(settings.get("jpg_quality", 95))))
            if not settings.get("png_native_size", False):
                width = settings.get("png_width")
                if width:
                    fmt["width"] = int(width)

        elif fmt_type == "mp4":
            fmt["export_quality"] = export_quality
            fmt["quality"] = settings.get("mp4_quality", "horizontal_1080p")

        elif fmt_type == "gif":
            fmt["export_quality"] = export_quality

        elif fmt_type == "pptx":
            pass  # No extra format options needed

        else:
            raise CanvaAPIError(f"Unsupported export format: {export_format}")

        data = self._request(
            "POST",
            "/exports",
            json_body={"design_id": design_id, "format": fmt},
        )
        return data["job"]["id"]

    def wait_for_export(
        self,
        export_id: str,
        *,
        poll_interval: float = 2.0,
        poll_timeout: float = 300.0,
        cancel_check: Any = None,
    ) -> list[str]:
        """Poll an export job until completion and return download URLs."""
        deadline = time.monotonic() + poll_timeout
        while time.monotonic() < deadline:
            if cancel_check and cancel_check():
                raise CanvaAPIError("Export cancelled by user.")

            data = self._request("GET", f"/exports/{export_id}")
            job = data.get("job", {})
            status = job.get("status")

            if status == "success":
                return job.get("urls", [])
            if status == "failed":
                err = job.get("error", {})
                code = err.get("code", "unknown_error")
                msg = err.get("message", "Export job failed.")
                raise CanvaAPIError(f"{code}: {msg}")

            time.sleep(poll_interval)

        raise CanvaAPIError(f"Export job {export_id} timed out after {poll_timeout:.0f}s.")

    def download_file(self, url: str, destination: Path) -> None:
        """Stream an exported file from Canva's temporary download URL to disk."""
        destination.parent.mkdir(parents=True, exist_ok=True)
        with requests.get(url, stream=True, timeout=120) as resp:
            resp.raise_for_status()
            tmp_path = destination.with_suffix(destination.suffix + ".part")
            with tmp_path.open("wb") as fh:
                for chunk in resp.iter_content(chunk_size=1024 * 64):
                    if chunk:
                        fh.write(chunk)
            tmp_path.replace(destination)


# ---------------------------------------------------------------------------
# Application State & Background Worker
# ---------------------------------------------------------------------------


class AppState:
    def __init__(self, port: int) -> None:
        self.port = port
        self.redirect_uri = f"http://127.0.0.1:{port}/oauth/redirect"
        self.store = AuthConfigStore()
        self.client = CanvaClient(self.store, self.redirect_uri)
        self.lock = threading.Lock()

        # Pending OAuth PKCE state
        self.oauth_state: str | None = None
        self.oauth_verifier: str | None = None

        # Scan state
        self.scanning: bool = False
        self.scan_message: str = ""
        self.scanned_designs: list[DesignItem] = []

        # Export state
        self.export = ExportJobState(output_dir=str((Path.cwd() / "canva_exports").resolve()))

    def append_log(self, message: str) -> None:
        timestamp = time.strftime("%H:%M:%S")
        with self.lock:
            self.export.logs.append(f"[{timestamp}] {message}")
            if len(self.export.logs) > 300:
                self.export.logs = self.export.logs[-300:]

    def start_export(self, items: list[dict[str, Any]], settings: dict[str, Any]) -> None:
        workers = max(1, min(8, int(settings.get("workers", 3))))
        with self.lock:
            if self.export.running:
                raise RuntimeError("An export is already running.")
            output_dir = Path(settings.get("output_dir") or "./canva_exports").expanduser()
            self.export = ExportJobState(
                running=True,
                cancel_requested=False,
                total=len(items),
                completed=0,
                failed=0,
                saved_files=0,
                workers=workers,
                output_dir=str(output_dir.resolve()),
                item_statuses={
                    item["design_id"]: {"status": "queued", "detail": "Waiting for worker..."}
                    for item in items
                },
                logs=[],
            )

        thread = threading.Thread(
            target=self._run_export_worker,
            args=(items, settings, output_dir, workers),
            daemon=True,
        )
        thread.start()

    def _export_single_item(
        self,
        item: dict[str, Any],
        target_dir: Path,
        stem: str,
        fmt: str,
        settings: dict[str, Any],
        skip_existing: bool,
    ) -> None:
        design_id = item["design_id"]
        title = item.get("title") or design_id

        if self.export.cancel_requested:
            with self.lock:
                self.export.item_statuses[design_id] = {
                    "status": "failed",
                    "detail": "Cancelled",
                }
            return

        single_path = target_dir / f"{stem}.{fmt}"
        if skip_existing and single_path.exists():
            with self.lock:
                self.export.completed += 1
                self.export.item_statuses[design_id] = {
                    "status": "done",
                    "detail": "Skipped (already exists)",
                }
            self.append_log(f"Skipped existing: {single_path.name}")
            return

        with self.lock:
            self.export.item_statuses[design_id] = {
                "status": "exporting",
                "detail": f"Requesting {fmt.upper()}...",
            }

        try:
            job_id = self.client.create_export_job(design_id, fmt, settings)
            with self.lock:
                self.export.item_statuses[design_id] = {
                    "status": "exporting",
                    "detail": f"Rendering {fmt.upper()}...",
                }

            urls = self.client.wait_for_export(
                job_id,
                cancel_check=lambda: self.export.cancel_requested,
            )
            if not urls:
                raise CanvaAPIError("Export succeeded but returned no download URLs.")

            with self.lock:
                self.export.item_statuses[design_id] = {
                    "status": "downloading",
                    "detail": f"Downloading {len(urls)} file(s)...",
                }

            saved_for_design = 0
            for page_num, url in enumerate(urls, start=1):
                if self.export.cancel_requested:
                    raise CanvaAPIError("Export cancelled by user.")

                if len(urls) == 1:
                    out_path = single_path
                else:
                    out_path = target_dir / f"{stem}_page_{page_num:02d}.{fmt}"

                if skip_existing and out_path.exists():
                    continue

                self.client.download_file(url, out_path)
                saved_for_design += 1
                with self.lock:
                    self.export.saved_files += 1

            with self.lock:
                self.export.completed += 1
                self.export.item_statuses[design_id] = {
                    "status": "done",
                    "detail": f"Saved {saved_for_design} {fmt.upper()} file(s)",
                }
            self.append_log(f"Exported '{title}' as {fmt.upper()} ({saved_for_design} file(s))")

        except Exception as exc:
            with self.lock:
                self.export.failed += 1
                self.export.item_statuses[design_id] = {
                    "status": "failed",
                    "detail": str(exc),
                }
            self.append_log(f"FAILED '{title}' ({fmt.upper()}): {exc}")

    def _run_export_worker(
        self,
        items: list[dict[str, Any]],
        settings: dict[str, Any],
        output_dir: Path,
        workers: int,
    ) -> None:
        mirror_folders = bool(settings.get("mirror_folders", True))
        skip_existing = bool(settings.get("skip_existing", False))
        used_stems: set[tuple[str, str, str]] = set()

        # Pre-compute collision-free paths before launching parallel threads
        planned: list[tuple[dict[str, Any], Path, str, str]] = []
        for item in items:
            design_id = item["design_id"]
            title = item.get("title") or design_id
            folder_path = item.get("folder_path") or "."
            fmt = (item.get("format") or "png").lower()
            target_dir = (
                output_dir / Path(folder_path)
                if mirror_folders and folder_path != "."
                else output_dir
            )
            base_stem = sanitize_filename(title)
            stem_key = (str(target_dir), base_stem.lower(), fmt)
            stem = f"{base_stem}_{design_id}" if stem_key in used_stems else base_stem
            used_stems.add((str(target_dir), stem.lower(), fmt))
            planned.append((item, target_dir, stem, fmt))

        self.append_log(
            f"Starting parallel export of {len(planned)} design(s) using {workers} worker(s) -> {output_dir.resolve()}"
        )

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(
                    self._export_single_item,
                    item,
                    target_dir,
                    stem,
                    fmt,
                    settings,
                    skip_existing,
                )
                for item, target_dir, stem, fmt in planned
            ]
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception as exc:
                    self.append_log(f"Unexpected worker error: {exc}")

        with self.lock:
            self.export.running = False
        self.append_log(
            f"Finished. Completed: {self.export.completed}, "
            f"Failed: {self.export.failed}, Files saved: {self.export.saved_files}"
        )


# ---------------------------------------------------------------------------
# Embedded Single-Page Web UI (Modern, Responsive, Zero External Build Tools)
# ---------------------------------------------------------------------------

UI_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Canva Bulk Exporter</title>
<style>
  :root {
    --bg: #0f1117;
    --surface: #171a23;
    --surface-2: #1f2432;
    --border: #2c3347;
    --text: #eef1f7;
    --muted: #98a2b8;
    --accent: #7c5cff;
    --accent-hover: #6a47f5;
    --teal: #00c4cc;
    --green: #22c55e;
    --amber: #f59e0b;
    --red: #ef4444;
    --radius: 12px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }
  .app {
    max-width: 1360px;
    margin: 0 auto;
    padding: 24px 20px 64px;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
    margin-bottom: 22px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .logo {
    width: 40px;
    height: 40px;
    border-radius: 11px;
    background: linear-gradient(135deg, var(--teal), var(--accent));
    display: grid;
    place-items: center;
    font-weight: 800;
    font-size: 18px;
    color: #fff;
  }
  h1 { margin: 0; font-size: 21px; font-weight: 700; }
  .subtitle { color: var(--muted); font-size: 13px; margin-top: 2px; }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 7px 13px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 600;
    background: var(--surface-2);
    border: 1px solid var(--border);
  }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--red); }
  .dot.ok { background: var(--green); }

  .grid-top {
    display: grid;
    grid-template-columns: 1.05fr 1fr;
    gap: 16px;
    margin-bottom: 16px;
  }
  @media (max-width: 960px) { .grid-top { grid-template-columns: 1fr; } }

  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 18px 20px;
  }
  .card h2 {
    margin: 0 0 12px;
    font-size: 15px;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: end; }
  .field { display: flex; flex-direction: column; gap: 5px; flex: 1; min-width: 150px; }
  label { font-size: 12px; color: var(--muted); font-weight: 600; }
  input[type="text"], input[type="password"], input[type="number"], select {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 9px 11px;
    font-size: 13px;
    outline: none;
  }
  input:focus, select:focus { border-color: var(--accent); }
  button {
    border: none;
    border-radius: 8px;
    padding: 9px 14px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    transition: background .15s, border-color .15s, opacity .15s;
  }
  button:hover:not(:disabled) { border-color: #4b5575; background: #262c3d; }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn-primary {
    background: var(--accent);
    border-color: var(--accent);
    color: #fff;
  }
  .btn-primary:hover:not(:disabled) { background: var(--accent-hover); border-color: var(--accent-hover); }
  .btn-teal {
    background: #0d9488;
    border-color: #0d9488;
    color: #fff;
  }
  .btn-teal:hover:not(:disabled) { background: #0f766e; border-color: #0f766e; }
  .btn-danger {
    background: rgba(239, 68, 68, 0.16);
    border-color: rgba(239, 68, 68, 0.45);
    color: #fca5a5;
  }
  .btn-sm { padding: 6px 10px; font-size: 12px; }
  .hint {
    font-size: 12px;
    color: var(--muted);
    margin-top: 8px;
  }
  code {
    background: var(--surface-2);
    padding: 2px 6px;
    border-radius: 5px;
    font-size: 12px;
    color: #c4b5fd;
  }
  .checks {
    display: flex;
    gap: 16px;
    flex-wrap: wrap;
    margin-top: 12px;
    font-size: 13px;
  }
  .checks label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--text);
    font-weight: 500;
    cursor: pointer;
  }

  .toolbar {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 12px;
  }
  .toolbar-group { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
  .table-wrap {
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 10px;
    max-height: 460px;
    overflow-y: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  thead th {
    position: sticky;
    top: 0;
    background: #1b2030;
    text-align: left;
    padding: 10px 12px;
    font-size: 12px;
    color: var(--muted);
    border-bottom: 1px solid var(--border);
    z-index: 2;
  }
  tbody td {
    padding: 9px 12px;
    border-bottom: 1px solid rgba(44, 51, 71, 0.55);
    vertical-align: middle;
  }
  tbody tr:hover { background: rgba(124, 92, 255, 0.06); }
  .thumb {
    width: 44px;
    height: 32px;
    border-radius: 6px;
    object-fit: cover;
    background: var(--surface-2);
    border: 1px solid var(--border);
    display: block;
  }
  .folder-tag {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    background: var(--surface-2);
    color: #a5b4fc;
    font-size: 12px;
  }
  .status-badge {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
  }
  .st-idle { background: var(--surface-2); color: var(--muted); }
  .st-queued { background: rgba(245, 158, 11, 0.16); color: #fcd34d; }
  .st-exporting, .st-downloading { background: rgba(124, 92, 255, 0.2); color: #c4b5fd; }
  .st-done { background: rgba(34, 197, 94, 0.18); color: #86efac; }
  .st-failed { background: rgba(239, 68, 68, 0.18); color: #fca5a5; }

  .progress-bar-bg {
    width: 100%;
    height: 10px;
    background: var(--surface-2);
    border-radius: 999px;
    overflow: hidden;
    margin: 10px 0;
  }
  .progress-bar-fill {
    height: 100%;
    width: 0%;
    background: linear-gradient(90deg, var(--teal), var(--accent));
    transition: width 0.25s ease;
  }
  .log-box {
    background: #0b0d12;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    color: #cbd5e1;
    max-height: 150px;
    overflow-y: auto;
    white-space: pre-wrap;
  }
  .settings-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 10px;
    margin-bottom: 10px;
  }
  .empty {
    text-align: center;
    padding: 36px 16px;
    color: var(--muted);
  }
  details summary {
    cursor: pointer;
    color: var(--muted);
    font-size: 12px;
    margin-top: 10px;
    user-select: none;
  }
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="brand">
      <div class="logo">C</div>
      <div>
        <h1>Canva Bulk Exporter</h1>
        <div class="subtitle">Scan folders &amp; subfolders, pick formats per design, and batch export at Pro quality</div>
      </div>
    </div>
    <div style="display:flex; gap:10px; align-items:center;">
      <span class="pill"><span id="authDot" class="dot"></span><span id="authLabel">Not signed in</span></span>
      <button id="signOutBtn" class="btn-sm btn-danger" style="display:none;" onclick="signOut()">Sign Out</button>
    </div>
  </header>

  <div class="grid-top">
    <!-- 1. Authentication Card -->
    <div class="card">
      <h2>1. Connect Canva Account</h2>
      <div class="row">
        <div class="field">
          <label>Client ID</label>
          <input id="clientId" type="text" placeholder="OC-..." />
        </div>
        <div class="field">
          <label>Client Secret</label>
          <input id="clientSecret" type="password" placeholder="cnvca..." />
        </div>
        <button class="btn-primary" onclick="startOAuth()">Sign in with Canva</button>
      </div>
      <div class="hint">
        Redirect URL for your Canva Developer Portal app: <code id="redirectUri">http://127.0.0.1:3001/oauth/redirect</code><br />
        Required scopes: <code>folder:read</code> <code>design:meta:read</code> <code>design:content:read</code>
      </div>
      <details>
        <summary>Or paste an existing OAuth access token directly</summary>
        <div class="row" style="margin-top:8px;">
          <div class="field">
            <input id="manualToken" type="password" placeholder="Paste Bearer access token..." />
          </div>
          <button class="btn-sm" onclick="saveManualToken()">Use Token</button>
        </div>
      </details>
    </div>

    <!-- 2. Scan Folder Card -->
    <div class="card">
      <h2>2. Scan Folder &amp; Subfolders</h2>
      <div class="row">
        <div class="field">
          <label>Quick-Pick Top Folder</label>
          <select id="folderDropdown" onchange="onFolderPick()">
            <option value="root">Projects (root)</option>
          </select>
        </div>
        <button class="btn-sm" onclick="loadFolders()" id="refreshFoldersBtn">Load Folders</button>
      </div>
      <div class="row" style="margin-top:10px;">
        <div class="field">
          <label>Or Enter Folder ID</label>
          <input id="folderId" type="text" value="root" placeholder="FAF... or root" />
        </div>
        <button class="btn-teal" id="scanBtn" onclick="scanFolder()">Scan Folder</button>
      </div>
      <div class="checks">
        <label><input type="checkbox" id="recursiveCheck" checked /> Include all nested subfolders</label>
      </div>
      <div class="hint" id="scanStatus">Sign in, choose a folder, and click Scan Folder.</div>
    </div>
  </div>

  <!-- 3. Detected Designs & Batch Format Selection -->
  <div class="card" style="margin-bottom:16px;">
    <h2>
      <span>3. Detected Designs <span id="designCount" style="color:var(--muted); font-weight:500;">(0)</span></span>
      <span id="selectionSummary" style="font-size:12px; color:var(--muted); font-weight:500;">0 selected</span>
    </h2>

    <div class="toolbar">
      <div class="toolbar-group">
        <input id="searchInput" type="text" placeholder="Filter by title or subfolder..." oninput="renderTable()" style="width:230px;" />
        <select id="subfolderFilter" onchange="renderTable()">
          <option value="__ALL__">All subfolders</option>
        </select>
        <button class="btn-sm" onclick="selectVisible(true)">Select Visible</button>
        <button class="btn-sm" onclick="selectVisible(false)">Deselect Visible</button>
      </div>

      <div class="toolbar-group">
        <label style="margin:0;">Batch set selected to:</label>
        <select id="batchFormat">
          <option value="png">PNG (High-Res)</option>
          <option value="pdf">PDF</option>
          <option value="jpg">JPG</option>
          <option value="pptx">PPTX (PowerPoint)</option>
          <option value="mp4">MP4 (Video)</option>
          <option value="gif">GIF</option>
        </select>
        <button class="btn-sm btn-primary" onclick="applyBatchFormat()">Apply to Selected</button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th style="width:36px;"><input type="checkbox" id="masterCheck" onchange="selectVisible(this.checked)" /></th>
            <th style="width:60px;">Preview</th>
            <th>Design Title</th>
            <th>Subfolder</th>
            <th style="width:155px;">Export Format</th>
            <th style="width:210px;">Status</th>
          </tr>
        </thead>
        <tbody id="designsBody">
          <tr><td colspan="6" class="empty">No designs scanned yet. Connect your Canva account and scan a folder above.</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <!-- 4. Export Settings & Run -->
  <div class="card">
    <h2>4. Export Settings &amp; Download</h2>
    <div class="settings-grid">
      <div class="field" style="grid-column: span 2;">
        <label>Output Directory</label>
        <div style="display:flex; gap:8px;">
          <input id="outputDir" type="text" style="flex:1;" />
          <button type="button" onclick="pickFolder()">Browse...</button>
        </div>
      </div>
      <div class="field">
        <label>Export Quality</label>
        <select id="exportQuality">
          <option value="pro" selected>Pro (High-Res / Paid)</option>
          <option value="regular">Regular (Free Plan)</option>
        </select>
      </div>
      <div class="field">
        <label>PNG / JPG Target Width (px)</label>
        <input id="pngWidth" type="number" value="3840" min="100" max="10000" step="100" />
      </div>
      <div class="field">
        <label>JPG Quality (1–100)</label>
        <input id="jpgQuality" type="number" value="95" min="1" max="100" />
      </div>
      <div class="field">
        <label>PDF Paper Size</label>
        <select id="pdfSize">
          <option value="auto" selected>Auto (Design Size)</option>
          <option value="a4">A4</option>
          <option value="a3">A3</option>
          <option value="letter">US Letter</option>
          <option value="legal">US Legal</option>
        </select>
      </div>
      <div class="field">
        <label>MP4 Resolution</label>
        <select id="mp4Quality">
          <option value="horizontal_4k">4K Horizontal (2160p)</option>
          <option value="horizontal_1080p" selected>1080p Horizontal</option>
          <option value="vertical_1080p">1080p Vertical</option>
          <option value="vertical_4k">4K Vertical</option>
        </select>
      </div>
      <div class="field">
        <label>Parallel Workers (1–8)</label>
        <select id="workerCount">
          <option value="1">1 (Sequential)</option>
          <option value="2">2 Workers</option>
          <option value="3" selected>3 Workers (Recommended)</option>
          <option value="4">4 Workers</option>
          <option value="6">6 Workers</option>
          <option value="8">8 Workers (Fastest)</option>
        </select>
      </div>
    </div>

    <div class="checks" style="margin-bottom:16px;">
      <label><input type="checkbox" id="pngLossless" checked /> Lossless PNG</label>
      <label><input type="checkbox" id="pngTransparent" /> Transparent PNG background</label>
      <label><input type="checkbox" id="pngNativeSize" /> Use native design dimensions</label>
      <label><input type="checkbox" id="pngSingleImage" /> Merge multi-page PNG into 1 image</label>
      <label><input type="checkbox" id="mirrorFolders" checked /> Mirror Canva subfolder structure</label>
      <label><input type="checkbox" id="skipExisting" /> Skip already downloaded files</label>
    </div>

    <div class="row" style="align-items:center; justify-content:space-between;">
      <div style="display:flex; gap:10px; align-items:center;">
        <button class="btn-primary" id="exportBtn" onclick="startExport()">Export Selected (0)</button>
        <button class="btn-danger" id="cancelBtn" style="display:none;" onclick="cancelExport()">Cancel</button>
        <button onclick="openOutputFolder()">Open Output Folder</button>
      </div>
      <div id="progressText" style="font-size:13px; color:var(--muted);">Idle</div>
    </div>

    <div class="progress-bar-bg"><div id="progressFill" class="progress-bar-fill"></div></div>
    <div id="logBox" class="log-box">Ready.</div>
  </div>
</div>

<script>
const FORMATS = [
  { value: 'png', label: 'PNG (High-Res)' },
  { value: 'pdf', label: 'PDF' },
  { value: 'jpg', label: 'JPG' },
  { value: 'pptx', label: 'PPTX' },
  { value: 'mp4', label: 'MP4' },
  { value: 'gif', label: 'GIF' },
];

let designs = [];
let selectedIds = new Set();
let formatMap = {};       // design_id -> format string
let itemStatuses = {};    // design_id -> { status, detail }
let pollTimer = null;

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function init() {
  try {
    const state = await api('/api/state');
    document.getElementById('redirectUri').textContent = state.redirect_uri;
    if (state.client_id) document.getElementById('clientId').value = state.client_id;
    if (state.has_client_secret) document.getElementById('clientSecret').placeholder = '•••••••• (saved)';
    document.getElementById('outputDir').value = state.export.output_dir || './canva_exports';
    updateAuthUI(state.authenticated);
    if (state.designs && state.designs.length) {
      loadDesignsIntoUI(state.designs);
    }
    updateExportUI(state.export);
    if (state.authenticated) loadFolders();
  } catch (err) {
    console.error(err);
  }
}

function updateAuthUI(authenticated) {
  const dot = document.getElementById('authDot');
  const label = document.getElementById('authLabel');
  const signOutBtn = document.getElementById('signOutBtn');
  dot.className = authenticated ? 'dot ok' : 'dot';
  label.textContent = authenticated ? 'Connected to Canva' : 'Not signed in';
  signOutBtn.style.display = authenticated ? 'inline-block' : 'none';
}

async function startOAuth() {
  const client_id = document.getElementById('clientId').value.trim();
  const client_secret = document.getElementById('clientSecret').value.trim();
  try {
    const res = await api('/api/auth/start', {
      method: 'POST',
      body: JSON.stringify({ client_id, client_secret }),
    });
    window.open(res.auth_url, '_blank');
    document.getElementById('scanStatus').textContent = 'Complete sign-in in the Canva tab, then return here...';
    const check = setInterval(async () => {
      const s = await api('/api/state');
      if (s.authenticated) {
        clearInterval(check);
        updateAuthUI(true);
        document.getElementById('scanStatus').textContent = 'Signed in! Loading your folders...';
        loadFolders();
      }
    }, 1500);
  } catch (err) {
    alert(err.message);
  }
}

async function saveManualToken() {
  const token = document.getElementById('manualToken').value.trim();
  if (!token) return alert('Please paste an access token.');
  try {
    await api('/api/auth/token', {
      method: 'POST',
      body: JSON.stringify({ access_token: token }),
    });
    document.getElementById('manualToken').value = '';
    updateAuthUI(true);
    loadFolders();
  } catch (err) {
    alert(err.message);
  }
}

async function signOut() {
  await api('/api/auth/logout', { method: 'POST' });
  updateAuthUI(false);
}

async function loadFolders() {
  try {
    const res = await api('/api/folders');
    const dd = document.getElementById('folderDropdown');
    dd.innerHTML = '';
    for (const f of res.folders) {
      const opt = document.createElement('option');
      opt.value = f.id;
      opt.textContent = `${f.name} (${f.id})`;
      dd.appendChild(opt);
    }
  } catch (err) {
    document.getElementById('scanStatus').textContent = `Could not load folders: ${err.message}`;
  }
}

function onFolderPick() {
  document.getElementById('folderId').value = document.getElementById('folderDropdown').value;
}

async function scanFolder() {
  const folder_id = document.getElementById('folderId').value.trim() || 'root';
  const recursive = document.getElementById('recursiveCheck').checked;
  const btn = document.getElementById('scanBtn');
  btn.disabled = true;
  btn.textContent = 'Scanning...';
  document.getElementById('scanStatus').textContent = 'Scanning folder and subfolders...';

  try {
    const res = await api('/api/scan', {
      method: 'POST',
      body: JSON.stringify({ folder_id, recursive }),
    });
    loadDesignsIntoUI(res.designs);
    document.getElementById('scanStatus').textContent =
      `Found ${res.designs.length} design(s) in '${folder_id}'.`;
  } catch (err) {
    document.getElementById('scanStatus').textContent = `Scan failed: ${err.message}`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Scan Folder';
  }
}

function loadDesignsIntoUI(list) {
  designs = list;
  selectedIds = new Set(list.map(d => d.design_id));
  formatMap = {};
  for (const d of list) {
    formatMap[d.design_id] = 'png';
  }

  const folders = Array.from(new Set(list.map(d => d.folder_path))).sort();
  const sel = document.getElementById('subfolderFilter');
  sel.innerHTML = '<option value="__ALL__">All subfolders</option>';
  for (const f of folders) {
    const opt = document.createElement('option');
    opt.value = f;
    opt.textContent = f === '.' ? '/ (root of scanned folder)' : f;
    sel.appendChild(opt);
  }
  renderTable();
}

function getVisibleDesigns() {
  const q = document.getElementById('searchInput').value.trim().toLowerCase();
  const sf = document.getElementById('subfolderFilter').value;
  return designs.filter(d => {
    if (sf !== '__ALL__' && d.folder_path !== sf) return false;
    if (q && !d.title.toLowerCase().includes(q) && !d.folder_path.toLowerCase().includes(q)) return false;
    return true;
  });
}

function renderTable() {
  const tbody = document.getElementById('designsBody');
  const visible = getVisibleDesigns();
  document.getElementById('designCount').textContent = `(${designs.length})`;
  updateSelectionSummary();

  if (!visible.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty">${
      designs.length ? 'No designs match your filter.' : 'No designs scanned yet.'
    }</td></tr>`;
    return;
  }

  tbody.innerHTML = visible.map(d => {
    const checked = selectedIds.has(d.design_id) ? 'checked' : '';
    const fmt = formatMap[d.design_id] || 'png';
    const st = itemStatuses[d.design_id] || { status: 'idle', detail: 'Ready' };
    const optionsHtml = FORMATS.map(f =>
      `<option value="${f.value}" ${f.value === fmt ? 'selected' : ''}>${f.label}</option>`
    ).join('');
    const thumbHtml = d.thumbnail_url
      ? `<img class="thumb" src="${escapeHtml(d.thumbnail_url)}" alt="" loading="lazy" />`
      : `<div class="thumb"></div>`;
    const folderLabel = d.folder_path === '.' ? '/' : d.folder_path;

    return `<tr>
      <td><input type="checkbox" ${checked} onchange="toggleSelect('${d.design_id}', this.checked)" /></td>
      <td>${thumbHtml}</td>
      <td>
        <div style="font-weight:600;">${escapeHtml(d.title)}</div>
        <div style="font-size:11px; color:var(--muted);">${escapeHtml(d.design_id)}</div>
      </td>
      <td><span class="folder-tag">${escapeHtml(folderLabel)}</span></td>
      <td>
        <select onchange="setFormat('${d.design_id}', this.value)">${optionsHtml}</select>
      </td>
      <td>
        <span class="status-badge st-${st.status}">${escapeHtml(st.status.toUpperCase())}</span>
        <div style="font-size:11px; color:var(--muted); margin-top:2px;">${escapeHtml(st.detail || '')}</div>
      </td>
    </tr>`;
  }).join('');
}

function toggleSelect(id, checked) {
  if (checked) selectedIds.add(id);
  else selectedIds.delete(id);
  updateSelectionSummary();
}

function selectVisible(checked) {
  for (const d of getVisibleDesigns()) {
    if (checked) selectedIds.add(d.design_id);
    else selectedIds.delete(d.design_id);
  }
  document.getElementById('masterCheck').checked = checked;
  renderTable();
}

function setFormat(id, fmt) {
  formatMap[id] = fmt;
  updateSelectionSummary();
}

function applyBatchFormat() {
  const fmt = document.getElementById('batchFormat').value;
  for (const id of selectedIds) {
    formatMap[id] = fmt;
  }
  renderTable();
}

function updateSelectionSummary() {
  const counts = {};
  for (const id of selectedIds) {
    const f = (formatMap[id] || 'png').toUpperCase();
    counts[f] = (counts[f] || 0) + 1;
  }
  const breakdown = Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(', ');
  document.getElementById('selectionSummary').textContent =
    selectedIds.size ? `${selectedIds.size} selected (${breakdown})` : '0 selected';
  document.getElementById('exportBtn').textContent = `Export Selected (${selectedIds.size})`;
}

async function pickFolder() {
  try {
    const res = await api('/api/pick-folder', {
      method: 'POST',
      body: JSON.stringify({ initial_dir: document.getElementById('outputDir').value }),
    });
    if (res.path) document.getElementById('outputDir').value = res.path;
  } catch (err) {
    alert(err.message);
  }
}

async function openOutputFolder() {
  try {
    await api('/api/open-folder', {
      method: 'POST',
      body: JSON.stringify({ path: document.getElementById('outputDir').value }),
    });
  } catch (err) {
    alert(err.message);
  }
}

async function startExport() {
  if (!selectedIds.size) return alert('Select at least one design to export.');

  const items = designs
    .filter(d => selectedIds.has(d.design_id))
    .map(d => ({
      design_id: d.design_id,
      title: d.title,
      folder_path: d.folder_path,
      format: formatMap[d.design_id] || 'png',
    }));

  const settings = {
    output_dir: document.getElementById('outputDir').value.trim() || './canva_exports',
    export_quality: document.getElementById('exportQuality').value,
    png_width: parseInt(document.getElementById('pngWidth').value, 10) || 3840,
    jpg_quality: parseInt(document.getElementById('jpgQuality').value, 10) || 95,
    pdf_size: document.getElementById('pdfSize').value,
    mp4_quality: document.getElementById('mp4Quality').value,
    workers: parseInt(document.getElementById('workerCount').value, 10) || 3,
    png_lossless: document.getElementById('pngLossless').checked,
    png_transparent: document.getElementById('pngTransparent').checked,
    png_native_size: document.getElementById('pngNativeSize').checked,
    png_single_image: document.getElementById('pngSingleImage').checked,
    mirror_folders: document.getElementById('mirrorFolders').checked,
    skip_existing: document.getElementById('skipExisting').checked,
  };

  try {
    await api('/api/export/start', {
      method: 'POST',
      body: JSON.stringify({ items, settings }),
    });
    startPollingExport();
  } catch (err) {
    alert(err.message);
  }
}

async function cancelExport() {
  await api('/api/export/cancel', { method: 'POST' });
}

function startPollingExport() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    try {
      const state = await api('/api/state');
      updateExportUI(state.export);
      if (!state.export.running) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    } catch (err) {
      console.error(err);
    }
  }, 1200);
}

function updateExportUI(exp) {
  if (!exp) return;
  itemStatuses = exp.item_statuses || {};
  renderTable();

  const processed = (exp.completed || 0) + (exp.failed || 0);
  const total = exp.total || 0;
  const pct = total ? Math.round((processed / total) * 100) : 0;

  document.getElementById('progressFill').style.width = `${pct}%`;
  document.getElementById('progressText').textContent = exp.running
    ? `Exporting ${processed}/${total} (${pct}%) with ${exp.workers || 3} worker(s) — ${exp.saved_files} file(s) saved`
    : total
      ? `Done: ${exp.completed} succeeded, ${exp.failed} failed — ${exp.saved_files} file(s) saved`
      : 'Idle';

  document.getElementById('exportBtn').disabled = !!exp.running;
  document.getElementById('cancelBtn').style.display = exp.running ? 'inline-block' : 'none';

  const logBox = document.getElementById('logBox');
  logBox.textContent = (exp.logs && exp.logs.length) ? exp.logs.join('\n') : 'Ready.';
  logBox.scrollTop = logBox.scrollHeight;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

init();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Local HTTP Server & API Routes
# ---------------------------------------------------------------------------


def make_handler(state: AppState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return  # Keep terminal output clean

        def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html: str, status: int = 200) -> None:
            raw = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if not length:
                return {}
            body = self.rfile.read(length)
            return json.loads(body.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)

            if parsed.path == "/":
                self._send_html(UI_HTML)
                return

            if parsed.path == "/oauth/redirect":
                self._handle_oauth_callback(parsed.query)
                return

            if parsed.path == "/api/state":
                with state.lock:
                    export_dict = asdict(state.export)
                    designs_list = [asdict(d) for d in state.scanned_designs]
                self._send_json(
                    {
                        "authenticated": state.client.is_authenticated,
                        "client_id": state.store.data.get("client_id", ""),
                        "has_client_secret": bool(state.store.data.get("client_secret")),
                        "redirect_uri": state.redirect_uri,
                        "designs": designs_list,
                        "export": export_dict,
                    }
                )
                return

            if parsed.path == "/api/folders":
                try:
                    folders = state.client.list_top_level_folders()
                    self._send_json({"folders": folders})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json({"error": f"Invalid JSON: {exc}"}, status=400)
                return

            if parsed.path == "/api/auth/start":
                client_id = (body.get("client_id") or state.store.data.get("client_id") or "").strip()
                client_secret = (
                    body.get("client_secret") or state.store.data.get("client_secret") or ""
                ).strip()
                if not client_id or not client_secret:
                    self._send_json(
                        {"error": "Please enter both your Canva Client ID and Client Secret."},
                        status=400,
                    )
                    return

                state.store.update(client_id=client_id, client_secret=client_secret)
                verifier, challenge = generate_pkce_pair()
                oauth_state = secrets.token_urlsafe(24)
                with state.lock:
                    state.oauth_verifier = verifier
                    state.oauth_state = oauth_state

                query = urllib.parse.urlencode(
                    {
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "scope": REQUIRED_SCOPES,
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": state.redirect_uri,
                        "state": oauth_state,
                    }
                )
                self._send_json({"auth_url": f"{OAUTH_AUTHORIZE_URL}?{query}"})
                return

            if parsed.path == "/api/auth/token":
                token = (body.get("access_token") or "").strip()
                if not token:
                    self._send_json({"error": "Access token is required."}, status=400)
                    return
                state.store.update(access_token=token, refresh_token=None, expires_at=None)
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/auth/logout":
                state.store.clear_tokens()
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/scan":
                folder_id = (body.get("folder_id") or "root").strip()
                recursive = bool(body.get("recursive", True))
                try:
                    designs = state.client.scan_folder(folder_id, recursive=recursive)
                    with state.lock:
                        state.scanned_designs = designs
                    self._send_json({"designs": [asdict(d) for d in designs]})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/export/start":
                items = body.get("items") or []
                settings = body.get("settings") or {}
                if not items:
                    self._send_json({"error": "No designs selected."}, status=400)
                    return
                try:
                    state.start_export(items, settings)
                    self._send_json({"ok": True})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/export/cancel":
                with state.lock:
                    state.export.cancel_requested = True
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/pick-folder":
                selected = pick_local_folder_dialog(body.get("initial_dir") or "")
                self._send_json({"path": selected})
                return

            if parsed.path == "/api/open-folder":
                try:
                    target = Path(body.get("path") or "./canva_exports").expanduser()
                    open_local_folder(target)
                    self._send_json({"ok": True})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def _handle_oauth_callback(self, query_string: str) -> None:
            params = urllib.parse.parse_qs(query_string)
            error = params.get("error", [None])[0]
            if error:
                desc = params.get("error_description", [error])[0]
                self._send_html(
                    f"<h2>Canva Sign-In Failed</h2><p>{desc}</p><p>You can close this tab.</p>",
                    status=400,
                )
                return

            code = params.get("code", [None])[0]
            returned_state = params.get("state", [None])[0]
            with state.lock:
                expected_state = state.oauth_state
                verifier = state.oauth_verifier

            if not code or not verifier or returned_state != expected_state:
                self._send_html(
                    "<h2>Invalid OAuth state</h2><p>Please return to the app and try signing in again.</p>",
                    status=400,
                )
                return

            try:
                state.client.exchange_auth_code(code, verifier)
            except Exception as exc:
                self._send_html(
                    f"<h2>Token Exchange Error</h2><pre>{exc}</pre>",
                    status=500,
                )
                return

            self._send_html(
                """<!DOCTYPE html>
                <html><body style="font-family:sans-serif;background:#0f1117;color:#eef1f7;padding:40px;text-align:center;">
                <h2>Connected to Canva!</h2>
                <p>You can close this tab and return to the Canva Bulk Exporter window.</p>
                <script>setTimeout(() => window.close(), 1200);</script>
                </body></html>"""
            )

    return Handler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Launch the interactive Canva Bulk Exporter web UI."
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Local port for the UI and OAuth redirect (default: {DEFAULT_PORT}).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Start the local server without automatically opening a browser tab.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    state = AppState(port=args.port)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(state))
    url = f"http://127.0.0.1:{args.port}"

    print(f"Canva Bulk Exporter running at {url}")
    print(f"OAuth Redirect URL: {state.redirect_uri}")
    print("Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        server.server_close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())