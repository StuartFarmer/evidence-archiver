"""Internet Archive Save Page Now (SPN2): submit and poll, stdlib only.

Receipts follow the existing convention from case/raw metadata.json:
wayback.<url> = {submitted, status, detail, snapshot, snapshot_timestamp, verified}
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from .config import USER_AGENT

SPN_SUBMIT_URL = "https://web.archive.org/save"
SPN_STATUS_URL = "https://web.archive.org/save/status/"


def _request(url: str, access: str, secret: str, data: Optional[bytes] = None) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Accept": "application/json",
            "Authorization": f"LOW {access}:{secret}",
            "User-Agent": USER_AGENT,
            **({"Content-Type": "application/x-www-form-urlencoded"} if data else {}),
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def submit(url: str, access: str, secret: str) -> dict[str, Any]:
    body = urllib.parse.urlencode({"url": url, "capture_all": "1"}).encode("ascii")
    return _request(SPN_SUBMIT_URL, access, secret, data=body)


def job_status(job_id: str, access: str, secret: str) -> dict[str, Any]:
    return _request(SPN_STATUS_URL + urllib.parse.quote(job_id), access, secret)


def receipt_from_submit(submitted_at: str, response: dict[str, Any]) -> dict[str, Any]:
    job_id = response.get("job_id")
    if job_id:
        return {
            "submitted": submitted_at,
            "status": "PENDING",
            "detail": f"job_id={job_id}",
            "snapshot": None,
            "snapshot_timestamp": None,
            "verified": False,
        }
    return {
        "submitted": submitted_at,
        "status": "ERROR",
        "detail": str(response.get("message") or response),
        "snapshot": None,
        "snapshot_timestamp": None,
        "verified": False,
    }


def receipt_error(submitted_at: str, detail: str) -> dict[str, Any]:
    return {
        "submitted": submitted_at,
        "status": "ERROR",
        "detail": detail,
        "snapshot": None,
        "snapshot_timestamp": None,
        "verified": False,
    }


def receipt_skipped(detail: str) -> dict[str, Any]:
    return {
        "submitted": None,
        "status": "SKIPPED",
        "detail": detail,
        "snapshot": None,
        "snapshot_timestamp": None,
        "verified": False,
    }


def update_receipt(receipt: dict[str, Any], status_response: dict[str, Any]) -> dict[str, Any]:
    """Fold a /save/status response into an existing receipt."""
    updated = dict(receipt)
    state = str(status_response.get("status", "")).lower()
    if state == "success":
        ts = status_response.get("timestamp")
        original = status_response.get("original_url")
        updated["status"] = "ARCHIVED"
        updated["snapshot_timestamp"] = ts
        if ts and original:
            updated["snapshot"] = f"https://web.archive.org/web/{ts}/{original}"
            updated["verified"] = True
        updated["detail"] = receipt.get("detail", "")
    elif state == "error":
        updated["status"] = "ERROR"
        updated["detail"] = str(
            status_response.get("message")
            or status_response.get("status_ext")
            or "SPN reported error"
        )
    return updated


def extract_job_id(receipt: dict[str, Any]) -> Optional[str]:
    detail = receipt.get("detail") or ""
    if detail.startswith("job_id="):
        return detail[len("job_id="):]
    return None
