"""
Panel kontrol web untuk mesin deteksi web ilegal (BersihNet).

Jalankan `python main_runner.py` -> server lokal terbuka di browser:
pilih model LLM, tekan "Jalankan pemindaian penuh". Engine berjalan sebagai
subprocess terpisah sehingga bisa dihentikan tanpa mematikan panel.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import threading
import urllib.request
import webbrowser
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse

BASE_DIR = Path(__file__).resolve().parent
DB_FILE = BASE_DIR / "hackathon_state.db"
VALID_JSON = BASE_DIR / "valid_results.json"
LOG_FILE = BASE_DIR / "engine_run.log"
ENV_FILE = BASE_DIR / ".env"
RUN_CONFIG = BASE_DIR / "run_config.json"
TARGETS_FILE = BASE_DIR / "targets.txt"
EVIDENCE_DIR = BASE_DIR / "evidence_screenshots"
ARTIFACTS = {
    "triage_dashboard.html",
    "valid_results.json",
    "valid_findings_summary.csv",
    "source_statistics.csv",
    "engine_run.log",
}

# Kategori pelanggaran, selaras dengan laporan riset (A-E).
CATEGORIES = [
    ("A_JUDOL", "Domain judol", "Situs judi/slot/togel langsung"),
    ("B_MIRROR", "Mirror & link alternatif", "Shortlink, bio-link, halaman jembatan"),
    ("C_FREE_HOST", "Hosting gratis", "pages.dev, vercel.app, netlify, blogspot"),
    ("D_INJECTED_SITE", "Situs sah tersusupi", ".go.id, .ac.id, .sch.id, jurnal OJS"),
    ("E_PHISHING", "Phishing / scam / pinjol", "Penipuan, kupon palsu, pinjol ilegal"),
]
VERDICT_TO_CATEGORY = {
    "JUDOL": "A_JUDOL",
    "MIRROR": "B_MIRROR",
    "FREE_HOST": "C_FREE_HOST",
    "INJECTED_SITE": "D_INJECTED_SITE",
    "PHISHING": "E_PHISHING",
    "SCAM_PINJOL": "E_PHISHING",
}

app = FastAPI(title="BersihNet Control Panel")

_proc: subprocess.Popen | None = None
_started_at: str | None = None
_log_lock = threading.Lock()


# ---------------------------------------------------------------- helpers
def _env_values() -> dict[str, str]:
    values: dict[str, str] = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip('"').strip("'")
    for key in ("OPENAI_BASE_URL", "OPENAI_API_KEY", "LLM_MODEL_NAME", "LLM_FALLBACK_MODELS"):
        if os.getenv(key):
            values[key] = os.environ[key]
    return values


def _write_env(base_url: str, api_key: str, model: str, fallback: str = "") -> None:
    current = _env_values()
    current.update(
        {
            "OPENAI_BASE_URL": base_url,
            "OPENAI_API_KEY": api_key,
            "LLM_MODEL_NAME": model,
        }
    )
    if fallback:
        current["LLM_FALLBACK_MODELS"] = fallback
    lines = [f"{key}={value}" for key, value in current.items() if value]
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _is_running() -> bool:
    return _proc is not None and _proc.poll() is None


def _kill_process() -> None:
    global _proc
    if _proc is None:
        return
    if _proc.poll() is None:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(_proc.pid)],
                capture_output=True,
                check=False,
            )
        else:
            _proc.terminate()
            try:
                _proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                _proc.kill()
    _proc = None


def _queue_counts() -> dict[str, int]:
    if not DB_FILE.exists():
        return {}
    try:
        conn = sqlite3.connect(f"file:{DB_FILE}?mode=ro", uri=True, timeout=3)
        rows = conn.execute("SELECT status, COUNT(*) FROM urls GROUP BY status").fetchall()
        conn.close()
        return {status: count for status, count in rows}
    except sqlite3.Error:
        return {}


def _norm(url: str) -> str:
    from urllib.parse import urlparse, urlunparse

    if not url:
        return ""
    parsed = urlparse(url if url.startswith("http") else f"https://{url}")
    return urlunparse(
        ("https", parsed.netloc.lower().removeprefix("www."), parsed.path.rstrip("/"), "", "", "")
    )


def _valid_entries() -> list[dict]:
    if not VALID_JSON.exists():
        return []
    try:
        data = json.loads(VALID_JSON.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else data.get("results", [])
    except Exception:
        return []


def _log_lines() -> list[str]:
    if not LOG_FILE.exists():
        return []
    try:
        with _log_lock:
            return LOG_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []


FREE_HOST_SUFFIXES = (
    ".blogspot.com", ".wordpress.com", ".sites.google.com", ".pages.dev", ".vercel.app",
    ".netlify.app", ".github.io", ".wixsite.com", ".weebly.com", ".web.app", ".ampproject.org",
)
SHORTLINK_HOSTS = {
    "t2m.io", "lnkshort.net", "t.ly", "bit.ly", "tinyurl.com", "cutt.ly", "rebrand.ly",
    "shorturl.at", "is.gd", "v.gd", "rb.gy", "s.id", "heylink.me", "linktr.ee", "lynk.id",
    "biolinky.co", "taplink.cc", "linkr.bio", "campsite.bio",
}
GOV_EDU_SUFFIXES = (".go.id", ".ac.id", ".sch.id", ".desa.id", ".or.id")


def _category_from_url(url: str) -> str:
    """Tebak kategori dari bentuk URL saat entri lama belum punya kategori dari model."""
    from urllib.parse import urlparse

    host = urlparse(url if url.startswith("http") else f"https://{url}").netloc.lower()
    host = host.removeprefix("www.")
    if any(host.endswith(suffix) for suffix in FREE_HOST_SUFFIXES):
        return "C_FREE_HOST"
    if host in SHORTLINK_HOSTS:
        return "B_MIRROR"
    if any(host.endswith(suffix) for suffix in GOV_EDU_SUFFIXES):
        return "D_INJECTED_SITE"
    return ""


def _category_of(entry: dict) -> str:
    ai = entry.get("llm_analysis") or {}
    category = str(ai.get("category") or entry.get("category") or "").upper()
    if category in {key for key, _, _ in CATEGORIES}:
        return category
    by_verdict = VERDICT_TO_CATEGORY.get(str(ai.get("verdict") or "").upper(), "")
    if by_verdict in {"B_MIRROR", "E_PHISHING", "D_INJECTED_SITE"}:
        return by_verdict
    guessed = _category_from_url(entry.get("final_landing_url") or entry.get("initial_url", ""))
    if guessed:
        return guessed
    return by_verdict or "A_JUDOL"


# ---------------------------------------------------------------- API
@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse(PAGE)


@app.get("/api/state")
def state() -> JSONResponse:
    env = _env_values()
    key = env.get("OPENAI_API_KEY", "")
    queue = _queue_counts()
    entries = _valid_entries()
    shots = len(list(EVIDENCE_DIR.glob("*.jpg"))) if EVIDENCE_DIR.exists() else 0
    category_counts = {key: 0 for key, _, _ in CATEGORIES}
    for entry in entries:
        category_counts[_category_of(entry)] = category_counts.get(_category_of(entry), 0) + 1
    return JSONResponse(
        {
            "running": _is_running(),
            "pid": _proc.pid if _is_running() else None,
            "started_at": _started_at,
            "queue": queue,
            "total": sum(queue.values()),
            "valid_count": len(entries),
            "screenshots": shots,
            "categories": category_counts,
            "config": {
                "base_url": env.get("OPENAI_BASE_URL", ""),
                "has_key": bool(key),
                "key_hint": f"{key[:7]}…{key[-4:]}" if len(key) > 14 else "",
                "model": env.get("LLM_MODEL_NAME", ""),
                "fallback": env.get("LLM_FALLBACK_MODELS", ""),
            },
            "artifacts": {name: (BASE_DIR / name).exists() for name in ARTIFACTS},
        }
    )


def _source_map() -> dict[str, str]:
    if not DB_FILE.exists():
        return {}
    try:
        conn = sqlite3.connect(f"file:{DB_FILE}?mode=ro", uri=True, timeout=3)
        rows = conn.execute("SELECT norm_url, source FROM urls").fetchall()
        conn.close()
        return {norm: src for norm, src in rows}
    except sqlite3.Error:
        return {}


@app.get("/api/results")
def results() -> JSONResponse:
    items = []
    sources = _source_map()
    for entry in reversed(_valid_entries()):
        ai = entry.get("llm_analysis") or {}
        shot = entry.get("screenshot_path") or ""
        items.append(
            {
                "timestamp": entry.get("timestamp", ""),
                "url": entry.get("final_landing_url") or entry.get("initial_url", ""),
                "initial_url": entry.get("initial_url", ""),
                "source": entry.get("source")
                or sources.get(_norm(entry.get("initial_url", "")), ""),
                "verdict": str(ai.get("verdict", "")).upper(),
                "category": _category_of(entry),
                "confidence": ai.get("confidence_score", 0),
                "note": ai.get("committee_report_note", ""),
                "artifacts": ai.get("payment_or_cs_artifacts") or [],
                "mirrors": ai.get("mirror_domains") or [],
                "age_days": entry.get("domain_age_days"),
                "alive": (entry.get("revalidation") or {}).get("alive"),
                "forensics": (entry.get("forensics") or {}).get("summary", ""),
                "hidden_links": len((entry.get("forensics") or {}).get("hidden_links") or []),
                "obfuscation": (entry.get("forensics") or {}).get("obfuscation_score"),
                "screenshot": f"/evidence/{Path(shot).name}" if shot else None,
            }
        )
    return JSONResponse({"items": items[:120], "total": len(items)})


REASON_LABELS = [
    ("SUDAH_DIBLOKIR_TRUSTPOSITIF", "Sudah diblokir TrustPositif"),
    ("DNS_NXDOMAIN", "Domain mati (DNS tidak ada)"),
    ("CLOUDFLARE_TURNSTILE", "Tertahan Cloudflare / Turnstile"),
    ("SCREENSHOT_FAILED_OR_BLANK", "Screenshot blank/gagal"),
    ("BLANK_PAGE_NO_JUDOL_CONTENT", "Halaman kosong, tidak ada konten ilegal"),
    ("HTTP_", "HTTP gagal / ISP blokir"),
    ("AI_REJECT_", "Model menilai bukan pelanggaran"),
    ("QUALITY_GATE", "Gagal quality gate"),
    ("LLM_REFUSAL", "Model menolak (bisa di-retry)"),
    ("LLM_ERROR", "Error API model"),
    ("NOT_SUBMITTABLE_URL", "URL tidak valid untuk submit"),
    ("BIO_HUB_ERROR", "Gagal baca bio-link hub"),
    ("DOM_ERROR", "Gagal render halaman"),
    ("SHORTLINK_ERROR", "Gagal buka shortlink"),
]


def _reason_label(reason: str | None) -> str:
    if not reason:
        return "—"
    for prefix, label in REASON_LABELS:
        if reason.startswith(prefix):
            return label
    return reason.split(":")[0][:60]


@app.get("/api/queue")
def queue(status: str = "", q: str = "", limit: int = 200) -> JSONResponse:
    """Daftar URL per status beserta alasan penolakan, untuk ditelusuri dari panel."""
    if not DB_FILE.exists():
        return JSONResponse({"items": [], "total": 0, "reasons": [], "statuses": []})
    try:
        conn = sqlite3.connect(f"file:{DB_FILE}?mode=ro", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        columns = {row[1] for row in conn.execute("PRAGMA table_info(urls)")}
        title_col = "IFNULL(title_hint,'')" if "title_hint" in columns else "''"
        where, params = [], []
        if status and status.upper() != "ALL":
            where.append("status = ?")
            params.append(status.upper())
        if q:
            where.append(f"(norm_url LIKE ? OR raw_url LIKE ? OR {title_col} LIKE ?)")
            params.extend([f"%{q}%"] * 3)
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        total = conn.execute(f"SELECT COUNT(*) FROM urls {clause}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT norm_url, raw_url, source, status, reject_reason, {title_col} AS title_hint, updated_at "
            f"FROM urls {clause} ORDER BY updated_at DESC LIMIT ?",
            [*params, max(1, min(limit, 1000))],
        ).fetchall()
        statuses = [
            {"status": r[0], "count": r[1]}
            for r in conn.execute("SELECT status, COUNT(*) FROM urls GROUP BY status ORDER BY 2 DESC")
        ]
        reasons = []
        if status and status.upper() in {
            "REJECTED",
            "DEAD",
            "CHALLENGE_BLOCKED",
            "LLM_REFUSAL",
            "LLM_ERROR",
            "BLOCKED_TP",
        }:
            merged: dict[str, dict] = {}
            for reason, count in conn.execute(
                "SELECT IFNULL(reject_reason,'—') AS r, COUNT(*) FROM urls "
                f"{clause} GROUP BY r ORDER BY 2 DESC",
                params,
            ):
                label = _reason_label(reason)
                bucket = merged.setdefault(
                    label, {"label": label, "count": 0, "prefix": reason.split("_")[0]}
                )
                bucket["count"] += count
            reasons = sorted(merged.values(), key=lambda item: item["count"], reverse=True)[:12]
        conn.close()
    except sqlite3.Error as exc:
        return JSONResponse(
            {"items": [], "total": 0, "reasons": [], "statuses": [], "error": str(exc)}
        )

    return JSONResponse(
        {
            "items": [
                {
                    "url": row["norm_url"],
                    "raw_url": row["raw_url"],
                    "source": row["source"],
                    "status": row["status"],
                    "reason": row["reject_reason"] or "",
                    "reason_label": _reason_label(row["reject_reason"]),
                    "title_hint": row["title_hint"] or "",
                    "updated_at": row["updated_at"],
                }
                for row in rows
            ],
            "total": total,
            "reasons": reasons,
            "statuses": statuses,
        }
    )


@app.get("/api/logs")
def logs(offset: int = 0) -> JSONResponse:
    all_lines = _log_lines()
    if offset <= 0:
        start = max(0, len(all_lines) - 400)
        return JSONResponse(
            {"lines": all_lines[start:], "offset": len(all_lines), "total": len(all_lines)}
        )
    chunk = all_lines[offset:]
    return JSONResponse(
        {"lines": chunk, "offset": offset + len(chunk), "total": len(all_lines)}
    )


@app.post("/api/models")
async def models(request: Request) -> JSONResponse:
    payload = await request.json()
    base_url = (payload.get("base_url") or "").rstrip("/")
    api_key = payload.get("api_key") or ""
    if not base_url:
        return JSONResponse({"models": [], "error": "base_url kosong"})

    def _fetch() -> list[str]:
        req = urllib.request.Request(
            f"{base_url}/models",
            headers={"Authorization": f"Bearer {api_key}"} if api_key else {},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        rows = data.get("data") if isinstance(data, dict) else data
        return sorted(
            {str(row.get("id")) for row in (rows or []) if isinstance(row, dict) and row.get("id")}
        )

    try:
        import asyncio

        ids = await asyncio.to_thread(_fetch)
        return JSONResponse({"models": ids})
    except Exception as exc:
        return JSONResponse({"models": [], "error": f"{type(exc).__name__}: {exc}"})


@app.post("/api/start")
async def start(request: Request) -> JSONResponse:
    global _proc, _started_at
    if _is_running():
        return JSONResponse({"ok": False, "error": "Mesin masih berjalan."}, status_code=409)

    payload = await request.json()
    base_url = (payload.get("base_url") or "").strip().rstrip("/")
    api_key = (payload.get("api_key") or "").strip()
    model = (payload.get("model") or "").strip()
    if not base_url or not model:
        return JSONResponse(
            {"ok": False, "error": "Base URL dan model wajib diisi."}, status_code=400
        )
    fallback = (payload.get("fallback_models") or "").strip()
    if not api_key:
        api_key = _env_values().get("OPENAI_API_KEY", "")
    if not api_key:
        return JSONResponse({"ok": False, "error": "API key wajib diisi."}, status_code=400)

    targets = (payload.get("targets") or "").strip()
    if targets:
        existing = TARGETS_FILE.read_text(encoding="utf-8") if TARGETS_FILE.exists() else ""
        merged = [line.strip() for line in existing.splitlines() if line.strip()]
        for line in targets.replace(",", "\n").splitlines():
            line = line.strip()
            if line and line not in merged:
                merged.append(line)
        TARGETS_FILE.write_text("\n".join(merged) + "\n", encoding="utf-8")

    options = {
        "keep_paths": bool(payload.get("keep_paths", True)),
        "trustpositif": bool(payload.get("trustpositif", True)),
        "revalidate": bool(payload.get("revalidate", True)),
        "cloak_probe": bool(payload.get("cloak_probe", True)),
        "deep_crawl": True,
        "max_checks": int(payload.get("max_checks") or 0),
    }
    config = {
        "base_url": base_url,
        "api_key": api_key,
        "model": model,
        "OPENAI_BASE_URL": base_url,
        "OPENAI_API_KEY": api_key,
        "LLM_MODEL_NAME": model,
        "concurrency": int(payload.get("concurrency") or 6),
        "sources": payload.get("sources") or {},
        "options": options,
    }
    _write_env(base_url, api_key, model, fallback)
    RUN_CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")

    env = dict(os.environ)
    env.update(
        {
            "OPENAI_BASE_URL": base_url,
            "OPENAI_API_KEY": api_key,
            "LLM_MODEL_NAME": model,
            "LLM_FALLBACK_MODELS": fallback,
            "PYTHONIOENCODING": "utf-8",
        }
    )
    if payload.get("reset_refusals"):
        env["RETRY_LLM_REFUSALS"] = "1"

    with _log_lock:
        with LOG_FILE.open("a", encoding="utf-8") as log:
            log.write(
                f"\n\n===== RUN {datetime.now().isoformat(timespec='seconds')} | "
                f"model={model} | max_checks={options['max_checks']} =====\n"
            )
            log.flush()
            _proc = subprocess.Popen(
                [sys.executable, "-u", "main_runner.py", "--engine", str(RUN_CONFIG)],
                cwd=str(BASE_DIR),
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
            )
    _started_at = datetime.now().isoformat(timespec="seconds")
    return JSONResponse({"ok": True, "pid": _proc.pid})


@app.post("/api/stop")
def stop() -> JSONResponse:
    global _started_at
    if not _is_running():
        return JSONResponse({"ok": True, "stopped": False})
    _kill_process()
    _started_at = None
    with _log_lock:
        with LOG_FILE.open("a", encoding="utf-8") as log:
            log.write("\n[UI] Mesin dihentikan oleh pengguna.\n")
    return JSONResponse({"ok": True, "stopped": True})


@app.post("/api/requeue")
async def requeue(request: Request) -> JSONResponse:
    """Kembalikan URL yang ditolak ke antrean agar diproses ulang dengan aturan terbaru."""
    payload = await request.json()
    statuses = payload.get("statuses") or ["REJECTED"]
    reason_like = (payload.get("reason_like") or "").strip()
    if not DB_FILE.exists():
        return JSONResponse({"ok": True, "count": 0})
    placeholders = ",".join("?" for _ in statuses)
    sql = (
        f"UPDATE urls SET status='PENDING', reject_reason=NULL, updated_at=? "
        f"WHERE status IN ({placeholders})"
    )
    params: list = [datetime.now().isoformat(), *statuses]
    if reason_like:
        sql += " AND IFNULL(reject_reason,'') LIKE ?"
        params.append(f"{reason_like}%")
    conn = sqlite3.connect(str(DB_FILE), timeout=10)
    cur = conn.execute(sql, params)
    conn.commit()
    count = cur.rowcount
    conn.close()
    return JSONResponse({"ok": True, "count": count})


@app.get("/api/trustpositif")
def trustpositif_status() -> JSONResponse:
    path = BASE_DIR / "trustpositif.txt"
    count = 0
    if path.exists():
        try:
            with path.open(encoding="utf-8", errors="ignore") as handle:
                count = sum(1 for line in handle if "." in line and not line.startswith("#"))
        except OSError:
            count = 0
    return JSONResponse(
        {"loaded": count, "file": path.name, "url_env": bool(os.getenv("TRUSTPOSITIF_URL"))}
    )


@app.post("/api/reset-refusals")
def reset_refusals() -> JSONResponse:
    if not DB_FILE.exists():
        return JSONResponse({"ok": True, "count": 0})
    conn = sqlite3.connect(str(DB_FILE), timeout=10)
    cur = conn.execute(
        "UPDATE urls SET status='PENDING', reject_reason=NULL, updated_at=? "
        "WHERE status IN ('LLM_REFUSAL','LLM_ERROR')",
        (datetime.now().isoformat(),),
    )
    conn.commit()
    conn.close()
    return JSONResponse({"ok": True, "count": cur.rowcount})


@app.get("/artifact/{name}")
def artifact(name: str):
    if name not in ARTIFACTS:
        return PlainTextResponse("not found", status_code=404)
    path = BASE_DIR / name
    if not path.exists():
        return PlainTextResponse("belum ada", status_code=404)
    media = "text/html" if name.endswith(".html") else "text/plain"
    return FileResponse(path, media_type=media)


@app.get("/evidence/{name}")
def evidence(name: str):
    path = EVIDENCE_DIR / Path(name).name
    if not path.exists():
        return PlainTextResponse("not found", status_code=404)
    return FileResponse(path, media_type="image/jpeg")


# ---------------------------------------------------------------- UI
PAGE = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BersihNet — Pemindai Web Ilegal</title>
<style>
  :root{
    color-scheme: light;
    --bg:#F3F5F8; --surface:#FFFFFF; --surface-2:#F7F9FB; --surface-3:#EEF2F6;
    --border:#DFE4EA; --border-strong:#C3CBD6;
    --fg:#111827; --fg-2:#374151; --muted:#5A6572;
    --accent:#0D7A46; --accent-hover:#0A6338; --accent-soft:#E7F5EE;
    --danger:#B42318; --danger-soft:#FDECEA;
    --warn:#96610C; --warn-soft:#FDF4E3;
    --info:#1D4ED8; --info-soft:#E8EFFD;
    --cat-a:#B42318; --cat-b:#6D28D9; --cat-c:#0369A1; --cat-d:#96610C; --cat-e:#0F766E;
    --radius:10px; --radius-lg:14px;
    --shadow-sm:0 1px 2px rgba(16,24,40,.05);
    --shadow:0 1px 3px rgba(16,24,40,.08), 0 8px 24px -12px rgba(16,24,40,.12);
    --sans:"Fira Sans",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
    --mono:"Fira Code",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    --ring:0 0 0 3px rgba(13,122,70,.22);
  }
  *{box-sizing:border-box}
  html,body{margin:0;background:var(--bg);color:var(--fg);font-family:var(--sans);font-size:14px;line-height:1.5}
  a{color:var(--info);text-decoration:none}
  a:hover{text-decoration:underline}
  button{font-family:inherit}
  :focus-visible{outline:2px solid var(--accent);outline-offset:2px}

  /* ---------- app bar ---------- */
  .appbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:14px;
    padding:12px 24px;background:rgba(255,255,255,.92);backdrop-filter:saturate(1.4) blur(8px);
    border-bottom:1px solid var(--border)}
  .brand{display:flex;align-items:center;gap:11px;min-width:0}
  .brand-mark{width:36px;height:36px;border-radius:10px;background:var(--accent);display:grid;place-items:center;flex:none}
  .brand-mark svg{width:21px;height:21px;color:#fff}
  .brand-name{font-weight:700;letter-spacing:-.01em;font-size:16px;line-height:1.15}
  .brand-sub{font-size:11.5px;color:var(--muted);line-height:1.2}
  .status-pill{display:inline-flex;align-items:center;gap:7px;padding:5px 11px;border-radius:999px;
    border:1px solid var(--border);background:var(--surface);font-size:12px;font-weight:500;color:var(--fg-2)}
  .dot{width:8px;height:8px;border-radius:50%;background:#9AA5B1;flex:none}
  .dot.on{background:var(--accent);animation:pulse 1.8s ease-in-out infinite}
  @keyframes pulse{0%,100%{box-shadow:0 0 0 0 rgba(13,122,70,.35)}50%{box-shadow:0 0 0 5px rgba(13,122,70,0)}}
  @media (prefers-reduced-motion: reduce){.dot.on{animation:none}}
  .spacer{flex:1}
  .appbar .meta{font-family:var(--mono);font-size:12px;color:var(--muted);white-space:nowrap}
  @media (max-width:560px){
    .appbar{padding:10px 14px;gap:9px;flex-wrap:wrap}
    .brand-sub{display:none}
    main{padding:14px 14px 40px;gap:14px}
    .btn-primary{min-height:48px;font-size:14px}
    .finding{grid-template-columns:1fr}
    .shot{width:100%;height:120px}
  }

  /* ---------- layout ---------- */
  main{display:grid;grid-template-columns:352px minmax(0,1fr);gap:20px;
    padding:20px 24px 48px;max-width:1560px;margin:0 auto;align-items:start}
  @media (max-width:1080px){main{grid-template-columns:1fr}}
  .col{display:grid;grid-template-columns:minmax(0,1fr);gap:16px;min-width:0}
  .card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius-lg);
    box-shadow:var(--shadow-sm);padding:16px;min-width:0}
  .card-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px}
  .card h2{margin:0;font-size:12.5px;text-transform:uppercase;letter-spacing:.075em;color:var(--muted);font-weight:600}
  .card .hint{font-size:12px;color:var(--muted);margin:0}
  .stack{display:grid;gap:13px}

  /* ---------- primary action ---------- */
  .runbar{display:grid;gap:10px}
  .btn{display:inline-flex;align-items:center;justify-content:center;gap:9px;cursor:pointer;
    border-radius:var(--radius);border:1px solid var(--border-strong);background:var(--surface);
    color:var(--fg);padding:9px 14px;font-size:13.5px;font-weight:550;min-height:40px;
    transition:background .16s,border-color .16s,box-shadow .16s,transform .06s}
  .btn:hover:not(:disabled){background:var(--surface-3);border-color:#AEB8C4}
  .btn:active:not(:disabled){transform:translateY(1px)}
  .btn:disabled{opacity:.5;cursor:not-allowed}
  .btn svg{width:16px;height:16px;flex:none}
  .btn-primary{background:var(--accent);border-color:var(--accent);color:#fff;min-height:52px;
    font-size:15px;font-weight:600;letter-spacing:.01em;box-shadow:var(--shadow);
    flex-direction:column;gap:2px;padding:10px 16px}
  .btn-primary:hover:not(:disabled){background:var(--accent-hover);border-color:var(--accent-hover)}
  .btn-primary .row{display:flex;align-items:center;gap:9px}
  .btn-primary small{font-size:11.5px;font-weight:400;opacity:.85;letter-spacing:0}
  .btn-row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
  .progress{display:grid;gap:6px}
  .progress-line{height:5px;border-radius:999px;background:var(--surface-3);overflow:hidden}
  .progress-line span{display:block;height:100%;background:var(--accent);width:0;transition:width .4s ease}
  .progress-note{display:flex;justify-content:space-between;font-size:11.5px;color:var(--muted);
    font-family:var(--mono)}
  .alert{display:none;gap:8px;font-size:12.5px;color:var(--danger);background:var(--danger-soft);
    border:1px solid #F5C6C0;border-radius:8px;padding:8px 10px}
  .alert.show{display:flex}
  .alert.ok{color:var(--accent-hover);background:var(--accent-soft);border-color:#BFE5D2}

  /* ---------- form ---------- */
  label{display:block;font-size:12px;font-weight:550;color:var(--fg-2);margin:0 0 5px}
  input[type=text],input[type=password],input[type=number],select,textarea{
    width:100%;background:var(--surface);border:1px solid var(--border-strong);color:var(--fg);
    border-radius:8px;padding:8px 10px;font-family:var(--mono);font-size:12.5px;min-height:38px}
  input:hover,select:hover,textarea:hover{border-color:#AEB8C4}
  input:focus,select:focus,textarea:focus{outline:none;border-color:var(--accent);box-shadow:var(--ring)}
  textarea{resize:vertical;min-height:62px;font-family:var(--sans);font-size:13px}
  .field{display:grid;gap:0}
  .field + .field{margin-top:11px}
  .inline{display:flex;gap:8px}
  .inline > *{min-width:0}
  .linkbtn{background:none;border:none;color:var(--info);font-size:12px;cursor:pointer;padding:6px 2px;min-height:32px}
  .linkbtn:hover{text-decoration:underline}
  .checks{display:grid;gap:2px;margin-top:2px}
  .check{display:flex;align-items:center;gap:9px;font-size:13px;color:var(--fg-2);
    padding:6px 4px;border-radius:6px;cursor:pointer}
  .check:hover{background:var(--surface-2)}
  .check input{width:16px;height:16px;accent-color:var(--accent);margin:0;flex:none}
  .check small{color:var(--muted);font-size:11px}
  .kv{display:flex;justify-content:space-between;gap:10px;font-size:12px;color:var(--muted);
    padding:5px 0;border-top:1px solid var(--surface-3)}
  .kv:first-of-type{border-top:none}
  .kv b{color:var(--fg);font-family:var(--mono);font-weight:500;text-align:right}
  .artifacts{display:flex;flex-wrap:wrap;gap:7px}
  .artifacts a{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--border-strong);
    border-radius:8px;padding:7px 10px;font-size:12.5px;color:var(--fg-2);background:var(--surface);min-height:36px}
  .artifacts a:hover{border-color:var(--accent);color:var(--accent-hover);text-decoration:none;background:var(--accent-soft)}
  .artifacts a svg{width:14px;height:14px;color:var(--muted)}

  /* ---------- metrics ---------- */
  .metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;min-width:0}
  @media (max-width:900px){.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
  .metric{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);
    padding:13px 14px;box-shadow:var(--shadow-sm);display:grid;gap:2px;text-align:left;
    cursor:pointer;width:100%;min-width:0;overflow:hidden;transition:border-color .16s,box-shadow .16s,background .16s}
  .metric:hover{border-color:var(--border-strong);box-shadow:var(--shadow)}
  .metric[aria-pressed="true"]{border-color:var(--accent);background:var(--accent-soft)}
  .metric .k{font-size:11.5px;color:var(--muted);font-weight:550;display:flex;align-items:center;
    gap:6px;flex-wrap:wrap;overflow-wrap:anywhere}
  .metric .v{font-family:var(--mono);font-size:26px;font-weight:600;line-height:1.15;letter-spacing:-.02em}
  .metric .u{font-size:11.5px;color:var(--muted);overflow-wrap:anywhere}
  .metric.good .v{color:var(--accent)}
  .metric.warn .v{color:var(--warn)}
  .metric.bad .v{color:var(--danger)}

  /* ---------- coverage ---------- */
  .coverage{display:grid;gap:9px}
  .cov{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 10px;align-items:center;
    width:100%;background:none;border:1px solid transparent;border-radius:8px;padding:7px 8px;
    cursor:pointer;text-align:left;transition:background .16s,border-color .16s}
  .cov:hover{background:var(--surface-2);border-color:var(--border)}
  .cov[aria-pressed="true"]{background:var(--surface-3);border-color:var(--border-strong)}
  .cov-name{font-size:12.5px;font-weight:550;display:flex;align-items:center;gap:7px}
  .cov-count{font-family:var(--mono);font-size:12.5px;color:var(--fg-2);font-weight:600}
  .cov-desc{grid-column:1 / -1;font-size:11px;color:var(--muted)}
  .cov-bar{grid-column:1 / -1;height:4px;border-radius:999px;background:var(--surface-3);overflow:hidden}
  .cov-bar span{display:block;height:100%;width:0;background:var(--c,#9AA5B1);transition:width .4s ease}
  .swatch{width:8px;height:8px;border-radius:2px;background:var(--c,#9AA5B1);flex:none}

  /* ---------- findings ---------- */
  .findings{display:grid;gap:10px;max-height:520px;overflow:auto;padding-right:4px}
  .finding{display:grid;grid-template-columns:132px minmax(0,1fr);gap:13px;
    border:1px solid var(--border);border-radius:var(--radius);background:var(--surface-2);
    padding:10px;transition:border-color .16s,background .16s}
  .finding:hover{border-color:var(--border-strong);background:var(--surface)}
  @media (max-width:600px){.finding{grid-template-columns:84px minmax(0,1fr)}}
  .shot{width:132px;height:88px;object-fit:cover;object-position:top;border-radius:7px;
    border:1px solid var(--border);background:var(--surface-3);display:block}
  @media (max-width:600px){.shot{width:84px;height:64px}}
  .finding-main{min-width:0;display:grid;gap:5px;align-content:start}
  .finding-url{font-family:var(--mono);font-size:12.5px;color:var(--fg);word-break:break-all;font-weight:500}
  .finding-meta{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
  .badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;
    font-size:11px;font-weight:600;border:1px solid transparent;white-space:nowrap}
  .badge .swatch{width:6px;height:6px;border-radius:50%}
  .tag{display:inline-flex;align-items:center;gap:4px;padding:2px 7px;border-radius:6px;
    font-size:11px;color:var(--muted);background:var(--surface-3);border:1px solid var(--border)}
  .finding-note{font-size:12px;color:var(--muted);display:-webkit-box;-webkit-line-clamp:2;
    -webkit-box-orient:vertical;overflow:hidden}
  .finding details{margin-top:2px}
  .finding summary{cursor:pointer;font-size:11.5px;color:var(--info);list-style:none;display:inline-flex;
    align-items:center;gap:4px;padding:3px 0}
  .finding summary::-webkit-details-marker{display:none}
  .finding details p{margin:6px 0 0;font-size:12px;color:var(--fg-2);line-height:1.55}
  .finding details .kv{font-size:11.5px}

  /* ---------- queue ---------- */
  .segmented{display:inline-flex;background:var(--surface-3);border:1px solid var(--border);
    border-radius:9px;padding:3px;gap:2px;flex-wrap:wrap}
  .seg{border:none;background:none;border-radius:6px;padding:6px 11px;font-size:12.5px;
    color:var(--muted);cursor:pointer;font-weight:550;min-height:32px}
  .seg:hover{color:var(--fg)}
  .seg[aria-selected="true"]{background:var(--surface);color:var(--fg);box-shadow:var(--shadow-sm)}
  .seg b{font-family:var(--mono);font-weight:600;margin-left:5px;color:var(--fg-2)}
  .toolbar{display:flex;gap:9px;flex-wrap:wrap;align-items:center;margin-bottom:11px}
  .toolbar input{max-width:250px;font-family:var(--sans);font-size:13px}
  .chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:11px}
  .chip{cursor:pointer;border:1px solid var(--border);background:var(--surface);color:var(--fg-2);
    border-radius:999px;padding:4px 11px;font-size:11.5px;min-height:28px;transition:all .16s}
  .chip:hover{border-color:var(--border-strong);background:var(--surface-2)}
  .chip[aria-pressed="true"]{background:var(--fg);border-color:var(--fg);color:#fff}
  .chip b{font-family:var(--mono);margin-left:5px}
  .table-wrap{max-height:430px;overflow:auto;border:1px solid var(--border);border-radius:var(--radius)}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  thead th{position:sticky;top:0;z-index:1;text-align:left;background:var(--surface-2);
    color:var(--muted);font-size:10.5px;text-transform:uppercase;letter-spacing:.07em;font-weight:600;
    padding:9px 11px;border-bottom:1px solid var(--border);white-space:nowrap}
  tbody td{padding:9px 11px;border-bottom:1px solid var(--surface-3);vertical-align:top}
  tbody tr:hover td{background:var(--surface-2)}
  tbody tr:last-child td{border-bottom:none}
  .url{font-family:var(--mono);font-size:12px;color:var(--fg);word-break:break-all;display:block}
  .sub{color:var(--muted);font-size:11.5px;display:block;margin-top:2px;max-width:420px}
  .status-tag{display:inline-block;padding:2px 8px;border-radius:6px;font-size:10.5px;font-weight:650;
    letter-spacing:.03em;border:1px solid transparent;white-space:nowrap}
  .st-VALID{background:var(--accent-soft);color:var(--accent-hover);border-color:#BFE5D2}
  .st-REJECTED{background:var(--danger-soft);color:var(--danger);border-color:#F5C6C0}
  .st-PENDING{background:var(--warn-soft);color:var(--warn);border-color:#EFD9A8}
  .st-DEAD,.st-CHALLENGE_BLOCKED{background:var(--surface-3);color:var(--muted);border-color:var(--border)}
  .st-PROCESSING{background:var(--info-soft);color:var(--info);border-color:#C7D7FB}
  .empty{padding:26px 12px;text-align:center;color:var(--muted);font-size:13px}

  /* ---------- console ---------- */
  .console{background:#FBFCFD;border:1px solid var(--border);border-radius:var(--radius);
    padding:11px 13px;height:250px;overflow:auto;font-family:var(--mono);font-size:11.75px;
    line-height:1.6;color:#2F3A47;white-space:pre-wrap;word-break:break-word}
  .console .l-err{color:var(--danger)}
  .console .l-ok{color:var(--accent-hover)}
  .console .l-warn{color:var(--warn)}
  .console .l-dim{color:var(--muted)}

  .footer{grid-column:1 / -1;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;
    color:var(--muted);font-size:11.5px;padding-top:6px;border-top:1px solid var(--border)}
  .sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;
    clip:rect(0,0,0,0);white-space:nowrap;border:0}
</style>
</head>
<body>

<header class="appbar">
  <div class="brand">
    <div class="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
           stroke-linecap="round" stroke-linejoin="round">
        <circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/><path d="M8.6 11h4.8"/>
      </svg>
    </div>
    <div>
      <div class="brand-name">BersihNet</div>
      <div class="brand-sub">Pemindai &amp; verifikasi web ilegal Indonesia</div>
    </div>
  </div>
  <span class="status-pill" role="status" aria-live="polite">
    <span id="statusDot" class="dot"></span><span id="statusText">Siap</span>
  </span>
  <div class="spacer"></div>
  <span class="meta" id="elapsed" hidden>00:00</span>
  <span class="meta" id="clock"></span>
</header>

<main>
  <!-- ================= LEFT: control ================= -->
  <div class="col">
    <section class="card" aria-labelledby="run-h">
      <div class="card-head">
        <h2 id="run-h">Jalankan pemindaian</h2>
        <span class="hint" id="sourceSummary">semua sumber</span>
      </div>

      <div class="runbar">
        <button class="btn btn-primary" id="fullRun" type="button">
          <span class="row">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                 stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M7 4.5v15l12-7.5-12-7.5z"/>
            </svg>
            Jalankan pemindaian penuh
          </span>
          <small>cari → verifikasi → bukti, semua kategori</small>
        </button>
        <div class="btn-row">
          <button class="btn" id="warmup" type="button">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
                 stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M13 2L4.5 13.5H11l-1 8.5L19 10h-6.5L13 2z"/>
            </svg>
            Uji cepat 5 URL
          </button>
          <button class="btn" id="stop" type="button" disabled>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"
                 stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <rect x="6" y="6" width="12" height="12" rx="1.6"/>
            </svg>
            Hentikan
          </button>
        </div>
        <div class="progress">
          <div class="progress-line"><span id="progressBar"></span></div>
          <div class="progress-note"><span id="progressLabel">menunggu dijalankan</span><span id="progressPct">0%</span></div>
        </div>
        <div class="alert" id="alert" role="alert"></div>
      </div>
    </section>

    <section class="card" aria-labelledby="model-h">
      <div class="card-head">
        <h2 id="model-h">Model bahasa</h2>
        <button class="linkbtn" id="loadModels" type="button">Muat daftar</button>
      </div>
      <div class="field">
        <label for="baseUrl">Base URL API</label>
        <input type="text" id="baseUrl" placeholder="https://api.nusagate.com/v1" autocomplete="off" spellcheck="false">
      </div>
      <div class="field">
        <label for="apiKey">API key</label>
        <div class="inline">
          <input type="password" id="apiKey" placeholder="nsk_… / sk-…" autocomplete="off">
          <button class="btn" id="toggleKey" type="button" style="min-width:64px">Lihat</button>
        </div>
      </div>
      <div class="field">
        <label for="modelSelect">Model utama</label>
        <select id="modelSelect"><option value="">— pilih model —</option></select>
      </div>
      <div class="field">
        <label for="modelManual">Atau tulis manual</label>
        <input type="text" id="modelManual" placeholder="deepseek-v4.1-flash" autocomplete="off" spellcheck="false">
      </div>
      <div class="field">
        <label for="fallbackModels">Model cadangan <span style="font-weight:400;color:var(--muted)">(pisah koma, opsional)</span></label>
        <input type="text" id="fallbackModels" placeholder="deepseek-v4.1-flash" autocomplete="off" spellcheck="false">
      </div>
      <p class="hint" id="modelHint" style="margin-top:9px">Daftar model diambil dari <code>/models</code> milik Base URL.</p>
    </section>

    <section class="card" aria-labelledby="scope-h">
      <div class="card-head"><h2 id="scope-h">Cakupan &amp; sumber</h2></div>
      <div class="checks">
        <label class="check"><input type="checkbox" id="srcUrlscan" checked>
          <span>urlscan.io <small>hasil pindai publik</small></span></label>
        <label class="check"><input type="checkbox" id="srcSearch" checked>
          <span>Bing / DuckDuckGo / Yandex <small>dork HTML</small></span></label>
        <label class="check"><input type="checkbox" id="srcCrt" checked>
          <span>crt.sh <small>certificate transparency</small></span></label>
        <label class="check"><input type="checkbox" id="srcCse">
          <span>Google CSE <small>butuh API key</small></span></label>
        <label class="check"><input type="checkbox" id="srcTargets" checked>
          <span>targets.txt <small>daftar manual</small></span></label>
      </div>
      <div style="height:10px"></div>
      <div class="checks">
        <label class="check"><input type="checkbox" id="optPaths" checked>
          <span>Simpan path URL <small>host+path seperti validator</small></span></label>
        <label class="check"><input type="checkbox" id="optTp" checked>
          <span>Saring TrustPositif <small>lewati yang sudah diblokir</small></span></label>
        <label class="check"><input type="checkbox" id="optCloak" checked>
          <span>Probe cloaking <small>bandingkan Googlebot</small></span></label>
        <label class="check"><input type="checkbox" id="optReval" checked>
          <span>Revalidasi berkala <small>tandai temuan yang mati</small></span></label>
        <label class="check"><input type="checkbox" id="optReset">
          <span>Ulangi penolakan model <small>reset LLM_REFUSAL</small></span></label>
      </div>
      <div class="field" style="margin-top:12px">
        <label for="concurrency">Tab paralel</label>
        <input type="number" id="concurrency" value="6" min="1" max="16">
      </div>
      <div class="field">
        <label for="maxChecks">Batas URL <span style="font-weight:400;color:var(--muted)">(0 = tanpa batas)</span></label>
        <input type="number" id="maxChecks" value="0" min="0">
      </div>
      <div class="field">
        <label for="targets">Target manual <span style="font-weight:400;color:var(--muted)">(satu per baris)</span></label>
        <textarea id="targets" placeholder="https://contoh-situs.com&#10;domain-lain.xyz"></textarea>
      </div>
    </section>

    <section class="card" aria-labelledby="art-h">
      <div class="card-head"><h2 id="art-h">Berkas hasil</h2></div>
      <div class="artifacts">
        <a href="/artifact/triage_dashboard.html" target="_blank" rel="noopener">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M4 5h16v14H4z"/><path d="M4 10h16"/></svg>
          Dashboard</a>
        <a href="/artifact/valid_findings_summary.csv" target="_blank" rel="noopener">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/></svg>
          CSV temuan</a>
        <a href="/artifact/source_statistics.csv" target="_blank" rel="noopener">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M4 20V9"/><path d="M10 20V4"/><path d="M16 20v-7"/><path d="M22 20H2"/></svg>
          CSV sumber</a>
        <a href="/artifact/valid_results.json" target="_blank" rel="noopener">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M8 4H6a2 2 0 00-2 2v12a2 2 0 002 2h2"/><path d="M16 4h2a2 2 0 012 2v12a2 2 0 01-2 2h-2"/></svg>
          JSON</a>
      </div>
      <div class="kv" style="margin-top:12px"><span>Berkas tersedia</span><b id="artifactCount">0/5</b></div>
      <div class="kv"><span>TrustPositif</span><b id="tpStatus">—</b></div>
      <button class="btn" id="resetBtn" type="button" style="width:100%;margin-top:12px">
        Kembalikan URL yang ditolak model
      </button>
    </section>
  </div>

  <!-- ================= RIGHT: hasil ================= -->
  <div class="col">
    <div class="metrics">
      <button class="metric good" id="mValid" type="button" aria-pressed="false">
        <span class="k">Temuan valid</span><span class="v" id="statValid">0</span>
        <span class="u">siap dilaporkan</span>
      </button>
      <button class="metric warn" id="mPending" type="button" aria-pressed="false">
        <span class="k">Antrean</span><span class="v" id="statPending">0</span>
        <span class="u">menunggu diperiksa</span>
      </button>
      <button class="metric bad" id="mRejected" type="button" aria-pressed="false">
        <span class="k">Ditolak</span><span class="v" id="statRej">0</span>
        <span class="u">lihat alasannya</span>
      </button>
      <button class="metric" id="mDead" type="button" aria-pressed="false">
        <span class="k">Mati / diblokir</span><span class="v" id="statDead">0</span>
        <span class="u">DNS, Cloudflare, TrustPositif</span>
      </button>
    </div>

    <section class="card" aria-labelledby="cov-h">
      <div class="card-head">
        <h2 id="cov-h">Sebaran kategori</h2>
        <span class="hint">klik untuk memfilter temuan</span>
      </div>
      <div class="coverage" id="coverage"></div>
    </section>

    <section class="card" aria-labelledby="find-h">
      <div class="card-head">
        <h2 id="find-h">Temuan</h2>
        <span class="hint" id="findCount">0 entri</span>
      </div>
      <div class="findings" id="findings"><div class="empty">Belum ada temuan. Jalankan pemindaian penuh.</div></div>
    </section>

    <section class="card" aria-labelledby="queue-h">
      <div class="card-head">
        <h2 id="queue-h">Antrean &amp; alasan penolakan</h2>
        <button class="linkbtn" id="qReload" type="button">Muat ulang</button>
      </div>
      <div class="segmented" id="qSeg" role="tablist" aria-label="Status antrean"></div>
      <div class="toolbar" style="margin-top:11px">
        <input type="text" id="qSearch" placeholder="Cari domain atau judul…" aria-label="Cari di antrean">
        <button class="btn" id="qRetry" type="button" style="min-height:36px">Retry status ini</button>
        <span class="hint" id="qCount"></span>
      </div>
      <div class="chips" id="reasonChips"></div>
      <div class="table-wrap">
        <table>
          <caption class="sr-only">Daftar URL pada antrean beserta status dan alasan penolakan</caption>
          <thead><tr><th scope="col">URL</th><th scope="col">Sumber</th><th scope="col">Status</th><th scope="col">Alasan</th></tr></thead>
          <tbody id="qBody"><tr><td colspan="4" class="empty">Belum dimuat.</td></tr></tbody>
        </table>
      </div>
    </section>

    <section class="card" aria-labelledby="log-h">
      <div class="card-head">
        <h2 id="log-h">Log mesin</h2>
        <span class="hint">400 baris terakhir</span>
      </div>
      <div class="console" id="console" role="log" aria-live="off"></div>
    </section>
  </div>

  <footer class="footer">
    <span>BersihNet · OSINT pasif, hanya halaman publik. Tidak ada peretasan atau pengambilalihan akun.</span>
    <span id="footMeta">—</span>
  </footer>
</main>

<script>
const $ = (id) => document.getElementById(id);
const CATS = [
  {key:"A_JUDOL", label:"Domain judol", color:"var(--cat-a)"},
  {key:"B_MIRROR", label:"Mirror & link alternatif", color:"var(--cat-b)"},
  {key:"C_FREE_HOST", label:"Hosting gratis", color:"var(--cat-c)"},
  {key:"D_INJECTED_SITE", label:"Situs sah tersusupi", color:"var(--cat-d)"},
  {key:"E_PHISHING", label:"Phishing / scam / pinjol", color:"var(--cat-e)"}
];
const STATUS_TABS = ["VALID","PENDING","REJECTED","DEAD","CHALLENGE_BLOCKED","LLM_ERROR","ALL"];
const STATUS_LABEL = {VALID:"Valid",PENDING:"Pending",REJECTED:"Ditolak",DEAD:"Mati",
  CHALLENGE_BLOCKED:"Terblokir",LLM_ERROR:"Error model",ALL:"Semua"};

let logOffset = 0;
let booted = false;
let qStatus = "REJECTED";
let qQuery = "";
let qReason = "";
let catFilter = "";
let startedAt = null;
let lastState = null;

function esc(s){
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
async function api(path, opts){ const r = await fetch(path, opts); return r.json(); }
function catMeta(key){ return CATS.find(c => c.key === key) || {key, label:key, color:"var(--muted)"}; }

function setAlert(msg, ok){
  const el = $("alert");
  if(!msg){ el.className = "alert"; el.textContent = ""; return; }
  el.className = "alert show" + (ok ? " ok" : "");
  el.textContent = msg;
}

function setRunning(running){
  $("statusDot").className = "dot" + (running ? " on" : "");
  $("statusText").textContent = running ? "Berjalan" : "Siap";
  $("fullRun").disabled = running;
  $("warmup").disabled = running;
  $("stop").disabled = !running;
  $("elapsed").hidden = !running;
}

function renderCoverage(counts){
  const max = Math.max(1, ...CATS.map(c => counts[c.key] || 0));
  $("coverage").innerHTML = CATS.map(c => {
    const n = counts[c.key] || 0;
    const pct = Math.round((n / max) * 100);
    return `<button class="cov" type="button" data-cat="${c.key}" aria-pressed="${catFilter === c.key}" style="--c:${c.color}">
      <span class="cov-name"><span class="swatch" aria-hidden="true"></span>${esc(c.label)}</span>
      <span class="cov-count">${n}</span>
      <span class="cov-desc">${esc(DESC[c.key] || "")}</span>
      <span class="cov-bar"><span style="width:${pct}%"></span></span>
    </button>`;
  }).join("");
}
const DESC = {
  A_JUDOL:"Situs judi, slot, togel langsung",
  B_MIRROR:"Shortlink, bio-link, halaman jembatan",
  C_FREE_HOST:"pages.dev, vercel.app, netlify, blogspot",
  D_INJECTED_SITE:".go.id, .ac.id, .sch.id, jurnal OJS",
  E_PHISHING:"Penipuan, kupon palsu, pinjol ilegal"
};

async function refreshState(){
  try{
    const s = await api("/api/state");
    lastState = s;
    setRunning(s.running);
    startedAt = s.running ? (s.started_at ? new Date(s.started_at) : startedAt) : null;

    $("statValid").textContent = s.valid_count;
    $("statPending").textContent = s.queue.PENDING || 0;
    $("statRej").textContent = s.queue.REJECTED || 0;
    $("statDead").textContent = (s.queue.DEAD||0) + (s.queue.CHALLENGE_BLOCKED||0) + (s.queue.BLOCKED_TP||0);
    $("artifactCount").textContent = Object.values(s.artifacts).filter(Boolean).length + "/" +
      Object.keys(s.artifacts).length;
    $("footMeta").textContent = `${s.total} URL di antrean · ${s.screenshots} bukti gambar`;
    renderCoverage(s.categories || {});

    const active = ["mValid","mPending","mRejected","mDead"].find(id => {
      const map = {mValid:"VALID", mPending:"PENDING", mRejected:"REJECTED", mDead:"DEAD"};
      return map[id] === qStatus;
    });
    ["mValid","mPending","mRejected","mDead"].forEach(id => $(id).setAttribute("aria-pressed", String(id === active)));

    if(!booted){
      booted = true;
      $("baseUrl").value = s.config.base_url || "";
      $("modelManual").value = s.config.model || "";
      $("fallbackModels").value = s.config.fallback || "";
      if(s.config.model){
        const opt = document.createElement("option");
        opt.value = s.config.model; opt.textContent = s.config.model + " · tersimpan";
        $("modelSelect").appendChild(opt);
        $("modelSelect").value = s.config.model;
      }
      if(s.config.has_key) $("apiKey").placeholder = "tersimpan: " + s.config.key_hint;
      const tp = await api("/api/trustpositif");
      $("tpStatus").textContent = tp.loaded ? tp.loaded + " domain" : "belum ada daftar";
    }

    // progress = porsi antrean yang sudah diperiksa (punya status akhir)
    const done = (s.queue.VALID||0) + (s.queue.REJECTED||0) + (s.queue.DEAD||0) +
                 (s.queue.CHALLENGE_BLOCKED||0) + (s.queue.BLOCKED_TP||0) + (s.queue.LLM_ERROR||0);
    const total = done + (s.queue.PENDING||0) + (s.queue.PROCESSING||0);
    const pct = total ? Math.min(100, Math.round(done / total * 100)) : 0;
    $("progressBar").style.width = pct + "%";
    $("progressPct").textContent = pct + "%";
    $("progressLabel").textContent = s.running
      ? `memeriksa ${s.queue.PROCESSING || 0} URL · ${done} selesai`
      : (total ? `terakhir: ${done} dari ${total} URL diperiksa` : "menunggu dijalankan");

    if(startedAt){
      const secs = Math.max(0, Math.floor((Date.now() - startedAt.getTime()) / 1000));
      $("elapsed").textContent = String(Math.floor(secs/60)).padStart(2,"0") + ":" +
        String(secs%60).padStart(2,"0");
    }
  }catch(e){}
}

async function refreshResults(){
  try{
    const d = await api("/api/results");
    $("findCount").textContent = d.total + " entri";
    const items = catFilter ? d.items.filter(it => it.category === catFilter) : d.items;
    const box = $("findings");
    if(!items.length){
      box.innerHTML = `<div class="empty">${catFilter
        ? "Tidak ada temuan pada kategori ini."
        : "Belum ada temuan. Jalankan pemindaian penuh."}</div>`;
      return;
    }
    box.innerHTML = items.map(it => {
      const c = catMeta(it.category);
      const conf = Math.round((it.confidence || 0) * 100);
      const arts = (it.artifacts || []).slice(0, 3).join(" · ");
      const mirrors = (it.mirrors || []).length;
      return `<article class="finding">
        ${it.screenshot
          ? `<img class="shot" src="${esc(it.screenshot)}" alt="Tangkapan layar ${esc(it.url)}" loading="lazy">`
          : `<div class="shot" aria-hidden="true"></div>`}
        <div class="finding-main">
          <div class="finding-url">${esc(it.url)}</div>
          <div class="finding-meta">
            <span class="badge" style="color:${c.color};background:color-mix(in srgb, ${c.color} 10%, #fff);border-color:color-mix(in srgb, ${c.color} 28%, #fff)">
              <span class="swatch" style="background:${c.color}" aria-hidden="true"></span>${esc(c.label)}
            </span>
            <span class="tag">${conf}% yakin</span>
            ${it.source ? `<span class="tag">${esc(it.source)}</span>` : ""}
            ${it.hidden_links ? `<span class="tag">${it.hidden_links} tautan tersembunyi</span>` : ""}
            ${it.alive === false ? `<span class="tag" style="color:var(--danger)">mati saat revalidasi</span>` : ""}
          </div>
          ${arts ? `<div class="finding-note">${esc(arts)}</div>` : ""}
          <details>
            <summary>Detail bukti</summary>
            <p>${esc(it.note || "Tidak ada catatan teknis.")}</p>
            ${it.initial_url && it.initial_url !== it.url ? `<div class="kv"><span>URL awal</span><b>${esc(it.initial_url)}</b></div>` : ""}
            <div class="kv"><span>Verdict</span><b>${esc(it.verdict)}</b></div>
            ${it.forensics ? `<div class="kv"><span>Bukti tersembunyi</span><b>${esc(it.forensics)}</b></div>` : ""}
            ${mirrors ? `<div class="kv"><span>Mirror terdeteksi</span><b>${mirrors}</b></div>` : ""}
            ${it.age_days ? `<div class="kv"><span>Umur domain</span><b>${it.age_days} hari</b></div>` : ""}
            <div class="kv"><span>Waktu temuan</span><b>${esc((it.timestamp || "").replace("T", " ").slice(0, 19))}</b></div>
          </details>
        </div>
      </article>`;
    }).join("");
  }catch(e){}
}

function renderSeg(){
  const counts = (lastState && lastState.queue) || {};
  $("qSeg").innerHTML = STATUS_TABS.map(st => {
    const n = st === "ALL" ? (lastState ? lastState.total : 0) : (counts[st] || 0);
    return `<button class="seg" role="tab" data-status="${st}"
      aria-selected="${qStatus === st}">${STATUS_LABEL[st]}<b>${n}</b></button>`;
  }).join("");
}

async function loadQueue(){
  const params = new URLSearchParams({status: qStatus, q: qQuery, limit: "300"});
  const d = await api("/api/queue?" + params.toString());
  $("qCount").textContent = d.total + " baris" +
    (d.items.length < d.total ? ` · menampilkan ${d.items.length}` : "");
  renderSeg();

  const chips = $("reasonChips");
  if((d.reasons||[]).length){
    chips.innerHTML = `<button class="chip" data-reason="" aria-pressed="${!qReason}">Semua alasan</button>` +
      d.reasons.map(r => `<button class="chip" data-reason="${esc(r.prefix)}"
        aria-pressed="${qReason === r.prefix}">${esc(r.label)}<b>${r.count}</b></button>`).join("");
  } else { chips.innerHTML = ""; }

  let items = d.items || [];
  if(qReason) items = items.filter(it => (it.reason || "").startsWith(qReason));

  const body = $("qBody");
  if(!items.length){
    body.innerHTML = '<tr><td colspan="4" class="empty">Tidak ada baris untuk filter ini.</td></tr>';
    return;
  }
  body.innerHTML = items.map(it => `
    <tr>
      <td><span class="url">${esc(it.url)}</span>
          ${it.title_hint ? `<span class="sub">${esc(it.title_hint)}</span>` : ""}</td>
      <td><span class="tag">${esc(it.source || "-")}</span></td>
      <td><span class="status-tag st-${esc(it.status)}">${esc(it.status)}</span></td>
      <td>${esc(it.reason_label)}
          ${it.reason && it.reason !== it.reason_label ? `<span class="sub">${esc(it.reason)}</span>` : ""}</td>
    </tr>`).join("");
}

async function refreshLogs(){
  try{
    const d = await api("/api/logs?offset=" + logOffset);
    if(d.lines && d.lines.length){
      const c = $("console");
      const atBottom = c.scrollTop + c.clientHeight >= c.scrollHeight - 30;
      for(const line of d.lines){
        const div = document.createElement("div");
        const low = line.toLowerCase();
        if(low.includes("error") || low.includes("traceback") || low.includes("gagal")) div.className = "l-err";
        else if(low.includes("valid +1") || low.includes("selesai")) div.className = "l-ok";
        else if(low.includes("retry") || low.includes("refusal") || low.includes("cloak")) div.className = "l-warn";
        else if(line.startsWith("=") || line.startsWith("---")) div.className = "l-dim";
        div.textContent = line;
        c.appendChild(div);
      }
      while(c.childNodes.length > 700) c.removeChild(c.firstChild);
      if(atBottom) c.scrollTop = c.scrollHeight;
      logOffset = d.offset;
    }
  }catch(e){}
}

async function loadModels(){
  const base_url = $("baseUrl").value.trim();
  const api_key = $("apiKey").value.trim();
  $("modelHint").textContent = "Mengambil daftar model…";
  const d = await api("/api/models", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({base_url, api_key})});
  const sel = $("modelSelect");
  const current = $("modelManual").value.trim();
  sel.innerHTML = '<option value="">— pilih model —</option>';
  (d.models||[]).forEach(id => {
    const o = document.createElement("option");
    o.value = id; o.textContent = id; sel.appendChild(o);
  });
  if(current) sel.value = current;
  $("modelHint").textContent = (d.models && d.models.length)
    ? d.models.length + " model tersedia."
    : "Gagal ambil model: " + (d.error || "kosong");
}

function payloadFor(mode){
  const running = lastState && lastState.running;
  if(running) return null;
  const model = $("modelManual").value.trim() || $("modelSelect").value;
  if(!model){ setAlert("Pilih model dulu — klik “Muat daftar” lalu pilih dari dropdown."); return null; }
  const sources = {
    urlscan: $("srcUrlscan").checked, search: $("srcSearch").checked,
    crt_sh: $("srcCrt").checked, google_cse: $("srcCse").checked,
    targets: $("srcTargets").checked
  };
  if(mode === "warmup"){
    return {
      base_url: $("baseUrl").value.trim(), api_key: $("apiKey").value.trim(),
      model, fallback_models: $("fallbackModels").value.trim(),
      concurrency: 4, max_checks: 5, targets: $("targets").value,
      sources: {urlscan:true, search:false, crt_sh:false, google_cse:false, targets:true},
      keep_paths: $("optPaths").checked, trustpositif: $("optTp").checked,
      cloak_probe: $("optCloak").checked, revalidate: false,
      reset_refusals: $("optReset").checked
    };
  }
  return {
    base_url: $("baseUrl").value.trim(), api_key: $("apiKey").value.trim(),
    model, fallback_models: $("fallbackModels").value.trim(),
    concurrency: parseInt($("concurrency").value || "6", 10),
    max_checks: parseInt($("maxChecks").value || "0", 10),
    targets: $("targets").value, sources,
    keep_paths: $("optPaths").checked, trustpositif: $("optTp").checked,
    cloak_probe: $("optCloak").checked, revalidate: $("optReval").checked,
    reset_refusals: $("optReset").checked
  };
}

async function startEngine(mode){
  setAlert("");
  const body = payloadFor(mode);
  if(!body) return;
  $("fullRun").disabled = true;
  $("warmup").disabled = true;
  $("progressLabel").textContent = "menyiapkan mesin…";
  const d = await api("/api/start", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify(body)});
  if(!d.ok){
    $("fullRun").disabled = false; $("warmup").disabled = false;
    setAlert(d.error || "Gagal menjalankan mesin.");
    return;
  }
  $("console").innerHTML = "";
  logOffset = 0;
  startedAt = new Date();
  setAlert(mode === "warmup"
    ? "Uji cepat berjalan: 5 URL pertama."
    : "Pemindaian penuh berjalan. Hasil muncul otomatis di panel kanan.", true);
  refreshState(); refreshLogs();
}

async function stopEngine(){
  await api("/api/stop", {method:"POST"});
  setAlert("Mesin dihentikan.", true);
  refreshState();
}

/* ---------- events ---------- */
$("fullRun").addEventListener("click", () => startEngine("full"));
$("warmup").addEventListener("click", () => startEngine("warmup"));
$("stop").addEventListener("click", stopEngine);
$("loadModels").addEventListener("click", loadModels);
$("qReload").addEventListener("click", loadQueue);
$("toggleKey").addEventListener("click", () => {
  const k = $("apiKey");
  k.type = k.type === "password" ? "text" : "password";
  $("toggleKey").textContent = k.type === "password" ? "Lihat" : "Sembunyi";
});
$("modelSelect").addEventListener("change", e => {
  if(e.target.value) $("modelManual").value = e.target.value;
});
$("qSearch").addEventListener("input", e => {
  qQuery = e.target.value.trim();
  clearTimeout(window.__qT);
  window.__qT = setTimeout(loadQueue, 350);
});
$("reasonChips").addEventListener("click", e => {
  const chip = e.target.closest(".chip");
  if(!chip) return;
  qReason = chip.dataset.reason || "";
  loadQueue();
});
$("coverage").addEventListener("click", e => {
  const btn = e.target.closest(".cov");
  if(!btn) return;
  catFilter = (catFilter === btn.dataset.cat) ? "" : btn.dataset.cat;
  renderCoverage((lastState && lastState.categories) || {});
  refreshResults();
});
$("qSeg").addEventListener("click", e => {
  const seg = e.target.closest(".seg");
  if(!seg) return;
  qStatus = seg.dataset.status;
  qReason = "";
  renderSeg();
  refreshState();
  loadQueue();
});
[["mValid","VALID"],["mPending","PENDING"],["mRejected","REJECTED"],["mDead","DEAD"]].forEach(([id, st]) => {
  $(id).addEventListener("click", () => {
    qStatus = qStatus === st ? "ALL" : st;
    qReason = "";
    renderSeg(); refreshState(); loadQueue();
    $("queue-h").scrollIntoView({behavior:"smooth", block:"start"});
  });
});
$("resetBtn").addEventListener("click", async () => {
  const d = await api("/api/reset-refusals", {method:"POST"});
  setAlert(d.count + " URL dikembalikan ke antrean.", true);
  refreshState(); loadQueue();
});
$("qRetry").addEventListener("click", async () => {
  if(qStatus === "ALL"){ setAlert("Pilih satu status dulu, lalu tekan Retry."); return; }
  const body = {statuses: [qStatus]};
  if(qStatus === "REJECTED" && qReason) body.reason_like = qReason;
  const d = await api("/api/requeue", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify(body)});
  setAlert(d.count + " URL dikembalikan ke antrean.", true);
  refreshState(); loadQueue();
});

setInterval(refreshState, 2000);
setInterval(refreshResults, 4000);
setInterval(refreshLogs, 1500);
setInterval(loadQueue, 7000);
setInterval(() => {
  $("clock").textContent = new Date().toLocaleTimeString("id-ID", {hour:"2-digit", minute:"2-digit"});
}, 1000);
refreshState(); refreshResults(); refreshLogs(); loadQueue();
</script>
</body>
</html>
"""


def serve() -> None:
    import uvicorn

    host = os.getenv("UI_HOST", "127.0.0.1")
    port = int(os.getenv("UI_PORT", "8787"))
    url = f"http://{host}:{port}/"
    print(f"=== PANEL KONTROL: {url} (Ctrl+C untuk berhenti) ===")
    threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    try:
        uvicorn.run(app, host=host, port=port, log_level="warning")
    finally:
        _kill_process()
