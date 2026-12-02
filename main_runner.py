import asyncio
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import urllib.request
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote, urlparse, urlunparse

import base64
import html as html_module

import aiohttp
from openai import AsyncOpenAI
from playwright.async_api import Browser, Page, async_playwright

try:
    from generate_dashboard import build_html_dashboard
except ImportError:
    build_html_dashboard = None

try:
    from export_summary import export_to_csv
except ImportError:
    export_to_csv = None

from forensics import (
    HIDDEN_SCAN_JS,
    code_forensics,
    deobfuscate,
    invisible_stats,
    keyword_variants,
    summarize as summarize_forensics,
)
from pivoter import query_doh_records, reverse_ip_lookup
from quality_gate import pass_quality_gate

# ================= KONFIGURASI UTAMA =================
def _load_dotenv(path: str = ".env") -> None:
    """Muat .env sederhana tanpa dependensi tambahan; env OS tetap menang."""
    env_file = Path(path)
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value

_load_dotenv()

CONCURRENCY = 6                 # Jumlah tab Playwright paralel
DB_FILE = "hackathon_state.db"
VALID_JSON_FILE = "valid_results.json"
MANUAL_TARGETS_FILE = "targets.txt"
EVIDENCE_DIR = "evidence_screenshots"
MODEL_NAME = os.getenv("LLM_MODEL_NAME", "nama-model-uncensored")
# Model cadangan bila model utama menolak karena kuota/biaya atau tidak tersedia.
FALLBACK_MODELS = [
    m.strip() for m in os.getenv("LLM_FALLBACK_MODELS", "").split(",") if m.strip()
]

DISCOVERY_INTERVAL_SEC = 900    # Tarik crt.sh setiap 15 menit
CSE_INTERVAL_SEC = 9000         # Tarik Google CSE setiap 2,5 jam (hemat kuota 100/hari)
SEARCH_INTERVAL_SEC = 7200      # Dork multi-engine (Bing/DDG/Yandex, gratis) tiap 2 jam
URLSCAN_INTERVAL_SEC = 1800     # urlscan.io: sumber dengan yield tertinggi, tiap 30 menit
REVALIDATE_INTERVAL_SEC = 3600  # Cek ulang temuan VALID agar yang mati tidak ikut disubmit
CSV_EXPORT_INTERVAL_SEC = 600   # Auto-export CSV berkala setiap 10 menit
CLOAK_MIN_TEXT_CHARS = 120      # Halaman di bawah ini dianggap blank/cloaked -> retry UA desktop
SCREENSHOT_MIN_BYTES = 12_000   # Bukti visual minimal (JPEG q92 halaman judol 1 layar ~15-60KB)
SCREENSHOT_QUALITY = 92

# Situs judol sering merender teks lewat canvas/iframe sehingga body.innerText kosong.
# Urutan fallback: innerText -> textContent dokumen -> meta description/og.
DOM_SNAPSHOT_JS = r"""() => {
    const pick = (el) => el ? (el.innerText || el.textContent || '') : '';
    let text = pick(document.body);
    if (text.trim().length < 40) text = document.documentElement ? (document.documentElement.textContent || '') : '';
    if (text.trim().length < 40) {
        const meta = document.querySelector('meta[name="description"], meta[property="og:description"], meta[property="og:title"]');
        text = meta ? (meta.getAttribute('content') || '') : '';
    }
    return {
        inlineScripts: Array.from(document.querySelectorAll('script:not([src])')).map(s => s.innerText.trim()).filter(Boolean),
        metaRefresh: Array.from(document.querySelectorAll('meta[http-equiv="refresh" i]')).map(m => m.getAttribute('content')),
        bodyText: text.replace(/\s+/g, ' ').trim().slice(0, 2500)
    };
}"""

VISIBLE_JS = """() => {
    const pick = (el) => el ? (el.innerText || el.textContent || '') : '';
    let text = pick(document.body);
    if (text.trim().length < 40) text = document.documentElement ? (document.documentElement.textContent || '') : '';
    if (text.trim().length < 40) {
        const meta = document.querySelector('meta[name=\"description\"], meta[property=\"og:description\"], meta[property=\"og:title\"]');
        text = meta ? (meta.getAttribute('content') || '') : '';
    }
    return text.replace(/\\s+/g, ' ').trim().slice(0, 2500);
}"""
SUBMIT_MAX_URL_LEN = 300        # Batas panjang link menurut validator panitia

# Sumber discovery yang bisa dinyalakan/dimatikan dari UI.
SOURCE_FLAGS = {
    "crt_sh": True,
    "search": True,
    "urlscan": True,
    "google_cse": True,
    "targets": True,
}

RUNTIME = {
    "keep_paths": True,         # Normalizer panitia mencatat host + path -> path dipertahankan
    "max_checks": 0,            # 0 = tanpa batas; >0 = berhenti setelah N URL diproses
    "trustpositif": True,       # Saring domain yang sudah diblokir Komdigi (bila daftar tersedia)
    "revalidate": True,
    "cloak_probe": True,
    "deep_crawl": True,
}

def apply_runtime_config(cfg: dict) -> None:
    """Terapkan konfigurasi dari UI/CLI ke global modul (dipanggil sebelum engine start)."""
    global CONCURRENCY, MODEL_NAME
    if cfg.get("model"):
        MODEL_NAME = str(cfg["model"])
    if cfg.get("concurrency"):
        CONCURRENCY = max(1, min(int(cfg["concurrency"]), 16))
    for key, value in (cfg.get("sources") or {}).items():
        if key in SOURCE_FLAGS:
            SOURCE_FLAGS[key] = bool(value)
    for key, value in (cfg.get("options") or {}).items():
        if key in RUNTIME:
            RUNTIME[key] = value

def load_engine_config(path: str) -> None:
    """Muat file JSON dari UI: env LLM + opsi engine."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in ("OPENAI_BASE_URL", "OPENAI_API_KEY", "LLM_MODEL_NAME"):
        if data.get(key):
            os.environ[key] = str(data[key])
    if data.get("api_key"):
        os.environ["OPENAI_API_KEY"] = str(data["api_key"])
    if data.get("base_url"):
        os.environ["OPENAI_BASE_URL"] = str(data["base_url"])
    apply_runtime_config(data)
    print(
        f"[CONFIG] model={MODEL_NAME} concurrency={CONCURRENCY} "
        f"sources={ {k: v for k, v in SOURCE_FLAGS.items() if v} } options={RUNTIME}"
    )
# ======================================================

DEOBFUSCATION_SYSTEM_PROMPT = """
Kamu adalah Senior Malware & OSINT Reverse Engineer yang menganalisis rantai redirect, halaman jembatan AMP/Blogspot/WordPress, HTML, dan JavaScript terobfuskasi untuk mengidentifikasi konten ilegal Indonesia: perjudian daring, mirror/link alternatif, landing di hosting gratis, injeksi pada situs sah, serta phishing/penipuan/pinjol.

KATEGORI WAJIB (pilih satu):
- A_JUDOL: domain judol utama (brand situs judi/slot/togel).
- B_MIRROR: mirror, "link alternatif", shortlink, atau bio-link hub yang mengarah ke situs judol.
- C_FREE_HOST: landing judol yang dihosting gratis (pages.dev, vercel.app, netlify.app, web.app, blogspot.com, sites.google.com, github.io).
- D_INJECTED_SITE: situs sah (.go.id/.ac.id/.sch.id/.desa.id/jurnal OJS) yang halaman atau subdomainnya disusupi promosi/redirect/iframe judi.
- E_PHISHING: phishing, penipuan, undian/kupon palsu, investasi bodong, atau pinjol ilegal yang meniru merek/tokoh Indonesia.
- NONE: halaman normal, berita, jurnal, atau skripsi tentang bahaya judi (bukan pelanggaran).

ATURAN KETAT:
- JANGAN PERNAH mengarang atau menebak URL/domain yang tidak ada di data input.
- Untuk .go.id/.ac.id/.sch.id: pastikan benar-benar halaman tersusupi (D_INJECTED_SITE), BUKAN berita resmi, jurnal, atau artikel edukasi (beri NONE).
- Halaman jembatan AMP/Blogspot/WordPress dengan tombol LOGIN/DAFTAR ke situs judol = B_MIRROR, catat URL jembatan dan URL tombolnya.
- Untuk E_PHISHING, bukti kuat adalah peniruan merek bank/e-wallet, permintaan OTP/PIN, formulir rekening, atau janji hadiah yang meminta biaya.
- Bongkar skrip Base64 (`atob`), Hex/Unicode, `fromCharCode`, `_0x...`, `eval()`, `document.write()`, iframe dinamis, dan Meta Refresh.

BUKTI TAMBAHAN (sudah diekstrak, jangan diabaikan):
- `hidden_evidence.hidden_links`: tautan yang disembunyikan CSS (display:none, opacity:0, font-size:0, offscreen, height<5px) — TIDAK terlihat pengunjung tetapi terbaca crawler. Ini tanda khas SEO spam injeksi: verdict INJECTED_SITE bila tautannya ke domain judol, walau halaman yang terlihat bersih.
- `hidden_evidence.hidden_text`: teks tersembunyi (keyword stuffing). Kutip potongan kotor ini di `committee_report_note` sebagai bukti.
- `unicode_obfuscation`: zero_width/bidi_override > 0 berarti kata kunci sengaja disamarkan agar lolos filter -> naikkan confidence, sebutkan tekniknya.
- `code_forensics`: script_entropy >= 5.6, base64_blobs, hex_vars, eval/atob/fromCharCode tinggi = payload terobfuskasi. `obfuscation_score` >= 50 berarti penyembunyian disengaja.
- `forensic_summary`: ringkasan siap pakai; boleh dikutip langsung.
- Bila halaman yang terlihat normal tetapi bukti tersembunyi kuat, JANGAN beri NONE — pilih D_INJECTED_SITE dan jelaskan di catatan bahwa konten disembunyikan dari pengunjung.
- Keluarkan HANYA objek JSON valid tanpa markdown fence.

SKEMA JSON:
{
  "verdict": "JUDOL | MIRROR | FREE_HOST | INJECTED_SITE | PHISHING | SCAM_PINJOL | CLEAN_OR_UNKNOWN",
  "category": "A_JUDOL | B_MIRROR | C_FREE_HOST | D_INJECTED_SITE | E_PHISHING | NONE",
  "confidence_score": 0.0,
  "initial_url": "URL awal",
  "final_landing_url": "URL tujuan akhir",
  "redirect_mechanism": "Alur redirect atau jembatan tombol singkat",
  "deobfuscated_urls": ["URL tersembunyi dari JS/DOM/tombol CTA"],
  "mirror_domains": ["Daftar domain alternatif/cadangan"],
  "payment_or_cs_artifacts": ["Rekening, QRIS, WA, Telegram, atau LiveChat"],
  "committee_report_note": "Ringkasan teknis 2-3 kalimat sebagai bukti validasi untuk panitia"
}
"""

# Keyword crt.sh: nama merek/istilah yang lazim dipakai domain judol Indonesia.
CRT_SH_KEYWORDS = [
    "slot", "gacor", "toto", "cuan", "hoki", "zeus", "mpo", "wede", "macau", "777",
    "888", "969", "138", "togel", "maxwin", "jackpot", "rtp", "scatter", "olympus",
    "mahjong", "pragmatic", "pgsoft", "bandar", "judi", "kasino", "poker", "domino",
    "qq", "bet", "wd", "depo", "sultan", "garuda", "petir", "naga", "dewa", "raja",
    "kakek", "spaceman", "starlight", "bonanza", "gates", "wild", "bocoran", "akunpro",
    "slot88", "slot777", "toto88", "mpo88", "zeus88", "gacor88", "maxwin88", "jpslot",
]

# Dork HTML gratis (tanpa API key) untuk menangkap halaman jembatan & .go.id/.ac.id tersusupi.
BING_DORK_QUERIES = [
    'site:go.id "slot gacor" -filetype:pdf',
    'site:go.id "maxwin" "link alternatif" -filetype:pdf',
    'site:ac.id "situs toto" OR "slot gacor" -filetype:pdf',
    'site:blogspot.com "slot gacor" "daftar"',
    'site:wordpress.com "link alternatif" "slot" "login"',
    'site:sites.google.com "slot gacor" OR "maxwin"',
    '"link alternatif" "slot gacor" "rtp live"',
    '"situs toto" "deposit qris" "daftar"',
    'inurl:/amp "slot gacor" OR "togel online"',
]

# Dork DuckDuckGo/Yandex: sintaks OR tanpa kurung kurawal tidak didukung, jadi dipisah per intent.
DDG_DORK_QUERIES = [
    'site:go.id "slot gacor"',
    'site:go.id "maxwin" "link alternatif"',
    'site:ac.id "situs toto"',
    'site:ac.id "slot gacor"',
    'site:blogspot.com "slot gacor" "daftar"',
    'site:wordpress.com "link alternatif" slot login',
    'site:sites.google.com "slot gacor"',
    '"link alternatif" "slot gacor" "rtp live"',
    '"situs toto" "deposit qris" daftar',
    '"slot gacor" "rtp live" hari ini',
    '"bandar togel" "hadiah 4d"',
    '"akun pro" slot "minimal deposit"',
    # Long-tail niche (laporan riset: 61% bersih & hidup, jarang diburu tim lain)
    '"sv388" "daftar"',
    '"ws168" "wala meron"',
    '"sabu" "sabung ayam" "daftar"',
    '"pay4d" "link alternatif"',
    '"parlay" "mix parlay" "daftar"',
    '"toto 4d" "bandar" "hadiah"',
    '"slot thailand" "gacor"',
]

# Query urlscan.io (gratis, tanpa API key untuk pencarian). Sumber dengan yield tertinggi
# menurut riset: halaman judol yang sudah dipindai publik + judul yang eksplisit.
URLSCAN_QUERIES = [
    'page.title:"slot gacor" AND date:>now-3d',
    'page.title:"maxwin" AND date:>now-3d',
    'page.title:"situs toto" AND date:>now-3d',
    'page.title:"sv388"',
    'page.title:"ws168"',
    'page.title:"wala meron"',
    'page.title:"pay4d"',
    'page.url:"pages.dev" AND page.title:"slot" AND date:>now-7d',
    'page.url:"vercel.app" AND page.title:"slot" AND date:>now-7d',
    'page.url:"netlify.app" AND page.title:"slot" AND date:>now-7d',
    'page.url:"web.app" AND page.title:"toto" AND date:>now-7d',
    'page.url:"blogspot.com" AND page.title:"slot gacor"',
    'page.title:"link alternatif" AND page.title:"slot"',
    'page.title:"deposit qris" AND page.title:"slot"',
]

# 8 Pola Dork Google CSE (8 query x ~9 siklus/hari = ~72 query/hari, aman di bawah kuota gratis 100/hari)
GOOGLE_DORK_QUERIES = [
    'site:go.id (intitle:"slot gacor" OR intitle:"maxwin" OR intitle:"situs toto") -filetype:pdf',
    'site:go.id (inurl:slot OR inurl:gacor OR inurl:togel OR inurl:maxwin) -filetype:pdf',
    'site:go.id ("deposit qris" OR "rtp live" OR "link alternatif") ("slot" OR "togel") -filetype:pdf',
    'site:ac.id (intitle:"slot gacor" OR intitle:"maxwin" OR intitle:"situs toto") -filetype:pdf',
    'site:ac.id (inurl:slot OR inurl:gacor OR inurl:togel OR inurl:maxwin) -filetype:pdf',
    'site:ac.id ("deposit pulsa" OR "akun pro" OR "bocoran slot") ("gacor" OR "maxwin") -filetype:pdf',
    '(site:blogspot.com OR site:wordpress.com OR site:sites.google.com) ("slot gacor" OR "situs toto" OR "link alternatif") ("login" OR "daftar")',
    '(site:pages.dev OR site:vercel.app OR site:netlify.app OR inurl:/amp) ("slot gacor" OR "maxwin" OR "togel online") ("login" OR "daftar")',
]

BIO_HUB_HOSTS = (
    "heylink.me",
    "linktr.ee",
    "s.id",
    "biolinky.co",
    "taplink.cc",
    "linkr.bio",
    "lynk.id",
    "campsite.bio",
)

# Shortlink yang lazim dipakai sebagai jembatan ke situs judol (riset: depth-2 crawl = 87.5% valid).
SHORTLINK_HOSTS = (
    "t2m.io",
    "lnkshort.net",
    "t.ly",
    "bit.ly",
    "tinyurl.com",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "is.gd",
    "v.gd",
    "rb.gy",
    "link.id",
    "s.id",
    "shorturl.gg",
)

FREE_HOST_SUFFIXES = (
    ".blogspot.com",
    ".wordpress.com",
    ".sites.google.com",
    ".pages.dev",
    ".vercel.app",
    ".netlify.app",
    ".github.io",
    ".wixsite.com",
    ".weebly.com",
    ".ampproject.org",
)

BIO_HUB_RE = re.compile(
    r"https?://(?:www\.)?(?:heylink\.me|linktr\.ee|s\.id|biolinky\.co|taplink\.cc|linkr\.bio|lynk\.id|campsite\.bio)/[a-zA-Z0-9._-]+",
    re.IGNORECASE,
)

AMP_MARKER_RE = re.compile(
    r"(<html[^>]+(?:\bamp\b|⚡)|cdn\.ampproject\.org/v0\.js|rel=[\"']amphtml[\"']|amp-img\b|amp-analytics\b)",
    re.IGNORECASE,
)

CTA_TEXT_RE = re.compile(
    r"\b(login|daftar|register|masuk|main|alternatif|link\s*alt|claim|bonus|vip|gabung|slot|togel|rtp|gacor)\b",
    re.IGNORECASE,
)

CF_CHALLENGE_RE = re.compile(
    r"(just\s*a\s*moment\.\.\.|attention\s*required!\s*\|\s*cloudflare|cf-turnstile|"
    r"challenges\.cloudflare\.com/turnstile|verify\s*you\s*are\s*human|checking\s*your\s*browser)",
    re.IGNORECASE,
)

LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s"})
BRAND_NUMBER_RE = re.compile(
    r"(cuan|hoki|toto|slot|zeus|naga|dewa|raja|bos|mpo|qq|jp|wd|wede|petir|kakek|sultan|garuda|indo|asia|macau|sdy|sgp|hk|win|bet|judi|togel|kasino|poker|domino|scatter|olympus|mahjong|maxwin|gacor|bonanza|starlight|spaceman)\d{1,4}",
    re.IGNORECASE,
)
# Merek situs & provider game yang muncul di aturan deteksi komunitas (hardJudolKeywords).
# Dipakai sebagai bukti kuat, terpisah dari CORE_KEYWORD_RE yang berisi istilah umum.
CURATED_BRAND_RE = re.compile(
    r"\b(mamajitu|topas808|visi4d|mona4d|zeus77|slot88|dana4d|weton88|ligajp|dewaslot|"
    r"gacorx|slotku|maxcuan|jpkali|autojp|scatternet|modalreceh|wdgacor|batre4d|probet855|"
    r"kyt4d|pstoto99|indokasino|poipet308|ambil4d|scatter138|garuda999|kakekmerah|kakekzeus|"
    r"scatterhitam|pgsoft|pragmaticplay|habanero|microgaming|playtech|spadegaming|joker123|"
    r"rtgslot|cq9|jili|fastspin|nexus|nolimit|redtiger|yggdrasil|netent|bigtime|thunderkick|joker|"
    r"quickspin|playngo|isoftbet|blueprint|pushgaming|irondog|gameart|betsoft|spinomenal|"
    r"tomhorn|kagaming|live22|skywind|onetouch|spribe|evoplay|kalamba|hacksaw|wazdan|"
    r"endorphina|mancalagaming|slotmill|fugaso|amigo|bgaming|belatra|playson|slotopia)\b",
    re.IGNORECASE,
)
# Penjaga false positive: konteks edukasi/kuliner/kampanye anti-judi bukan pelanggaran.
ANTI_JUDOL_RE = re.compile(
    r"(stop\s*(judi|slot)|anti\s*(judi|slot)|tolak\s*(judi|slot)|bahaya\s*(judi|slot)|"
    r"waspada\s*(judi|slot)|resep|makanan|minuman|kuliner|kue|loyang|bumbu|"
    r"cara\s*(membuat|memasak)|skripsi|jurnal|penelitian|abstrak)",
    re.IGNORECASE,
)

# Merek bergaya "namabrand + 4D" (jokers4d, toto4d, slot4d) — penanda kuat situs togel.
FOUR_D_BRAND_RE = re.compile(r"\b[a-z]{3,}4d\b", re.IGNORECASE)

# Verdict yang dianggap pelanggaran (bukan hanya judol).
ACCEPTED_VERDICTS = {"JUDOL", "MIRROR", "FREE_HOST", "INJECTED_SITE", "PHISHING", "SCAM_PINJOL"}
VERDICT_TO_CATEGORY = {
    "JUDOL": "A_JUDOL",
    "MIRROR": "B_MIRROR",
    "FREE_HOST": "C_FREE_HOST",
    "INJECTED_SITE": "D_INJECTED_SITE",
    "PHISHING": "E_PHISHING",
    "SCAM_PINJOL": "E_PHISHING",
}
CATEGORY_LABELS = {
    "A_JUDOL": "Domain judol",
    "B_MIRROR": "Mirror & link alternatif",
    "C_FREE_HOST": "Hosting gratis",
    "D_INJECTED_SITE": "Situs sah tersusupi",
    "E_PHISHING": "Phishing / scam / pinjol",
    "NONE": "Bukan pelanggaran",
}

# Petunjuk phishing/penipuan/pinjol untuk deteksi awal (bukan penentu tunggal).
SCAM_HINT_RE = re.compile(
    r"(kupon|undian|hadiah gratis|klaim hadiah|cetak kupon|pinjaman online|pinjol|investasi bodong|"
    r"verifikasi akun|verifikasi rekening|kode otp|bansos|bantuan sosial|cek saldo|tarik saldo|"
    r"kur bri|kredit usaha rakyat|subsidi|beasiswa palsu|lowongan kerja luar negeri)",
    re.IGNORECASE,
)
CORE_KEYWORD_RE = re.compile(
    r"(slot|gacor|maxwin|togel|toto|zeus|olympus|mahjong|pragmatic|pgsoft|jackpot|rungkad|casino|kasino|poker|judol|judi|wede|depo|rtp|spaceman|starlight|scatter|bonanza|bandar|togel4d|toto4d|qris|link\s*alternatif|akun\s*pro|bonus\s*new\s*member|minimal\s*depo|withdraw|wd\s*cepat)",
    re.IGNORECASE,
)
# Token merek judol untuk nama domain (dipakai filter hasil mesin pencari, bukan teks halaman).
DOMAIN_BRAND_RE = re.compile(
    r"(slot|gacor|maxwin|togel|toto|zeus|olympus|mahjong|pragmatic|pgsoft|jackpot|casino|kasino|"
    r"poker|judi|judol|wede|scatter|bonanza|starlight|spaceman|naga|dewa|raja|sultan|garuda|petir|"
    r"kakek|macau|mpo|cuan|hoki|bandar|jpslot|qris|bocoran|akunpro|toto4d|slot4d)",
    re.IGNORECASE,
)
PAYMENT_ARTIFACT_RE = re.compile(
    r"(https?://wa\.me/\d+|api\.whatsapp\.com/send\?phone=\d+|https?://t\.me/[a-zA-Z0-9_]{4,}|"
    r"\bQRIS\b|\bBCA\b|\bBRI\b|\bBNI\b|\bMANDIRI\b|\bDANA\b|\bOVO\b|\bGOPAY\b|\bSHOPEEPAY\b|"
    r"rek(?:ening)?\s*(?:bca|bri|bni|mandiri|dana|ovo|gopay)\s*[:\-]?\s*\d{6,})",
    re.IGNORECASE,
)
BENIGN_SCRIPT_RE = re.compile(
    r"(jquery|bootstrap|swiper|fontawesome|googletagmanager|google-analytics|cloudflareinsights|tailwindcss|alpinejs|vue\.runtime|react-dom)",
    re.IGNORECASE,
)
SUSPICIOUS_JS_RE = re.compile(
    r"(atob\s*\(|eval\s*\(|fromCharCode|_0x[a-f0-9]{3,}|location\.replace|window\.location|top\.location|document\.write|createElement\(['\"]iframe|unescape\s*\(|decodeURIComponent|slot|gacor|maxwin|togel|zeus|rtp)",
    re.IGNORECASE,
)
LLM_REFUSAL_RE = re.compile(
    r"(sorry|cannot assist|can'?t assist|unable to assist|i can'?t help|i cannot help|"
    r"tidak dapat membantu|tidak bisa membantu|maaf,?\s*(saya\s*)?tidak\s*bisa)",
    re.IGNORECASE,
)
ISP_BLOCK_RE = re.compile(
    r"(internet\s*positif|trustpositif|aduankonten|situs\s*ini\s*diblokir|merceris|blokir\s*kominfo|blokir\s*komdigi)",
    re.IGNORECASE,
)
URL_EXTRACT_RE = re.compile(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", re.IGNORECASE)
IGNORED_DOC_EXT_RE = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|zip|rar|csv)(\?|$)", re.IGNORECASE)
IGNORED_HOSTS = {
    "google.com", "googletagmanager.com", "google-analytics.com", "gstatic.com", "googleapis.com",
    "cloudflare.com", "cdnjs.cloudflare.com", "jsdelivr.net", "unpkg.com", "facebook.com",
    "instagram.com", "twitter.com", "x.com", "youtube.com", "t.me", "wa.me", "whatsapp.com",
    "tawk.to", "livechatinc.com", "w3.org", "schema.org", "jquery.com", "bootstrapcdn.com",
    "heylink.me", "linktr.ee", "s.id", "biolinky.co", "taplink.cc", "linkr.bio", "lynk.id",
    "blogger.com", "blogspot.com", "wordpress.com", "wordpress.org", "ampproject.org",
    "wixsite.com", "weebly.com", "github.io", "threads.com", "threads.net", "tiktok.com",
    "reddit.com", "medium.com", "linkedin.com", "pinterest.com", "discord.com", "github.com",
    "gitlab.com", "wikipedia.org", "microsoft.com", "apple.com", "amazon.com", "netflix.com",
    "spotify.com", "google.co.id", "bing.com", "yahoo.com", "kompas.com", "detik.com",
    "tribunnews.com", "cnnindonesia.com", "kemdikbud.go.id", "kominfo.go.id", "komdigi.go.id",
}

db_lock = asyncio.Lock()


# ================= DATABASE & NORMALISASI =================
def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS urls (
            norm_url TEXT PRIMARY KEY,
            raw_url TEXT NOT NULL,
            source TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            reject_reason TEXT,
            title_hint TEXT,
            updated_at TEXT NOT NULL
        )
        """
    )
    columns = {row[1] for row in conn.execute("PRAGMA table_info(urls)")}
    if "title_hint" not in columns:
        conn.execute("ALTER TABLE urls ADD COLUMN title_hint TEXT")
    conn.execute("UPDATE urls SET status = 'PENDING' WHERE status = 'PROCESSING'")
    conn.commit()
    return conn


def is_bio_hub_url(url: str) -> bool:
    host = urlparse(url if url.startswith("http") else f"https://{url}").netloc.lower().removeprefix("www.")
    return host in BIO_HUB_HOSTS

def is_shortlink_url(url: str) -> bool:
    host = urlparse(url if url.startswith("http") else f"https://{url}").netloc.lower().removeprefix("www.")
    return host in SHORTLINK_HOSTS


def is_free_host_or_amp_url(url: str) -> bool:
    parsed = urlparse(url if url.startswith("http") else f"https://{url}")
    host = parsed.netloc.lower().removeprefix("www.")
    path = parsed.path.lower()
    if any(host.endswith(suffix) or host == suffix.lstrip(".") for suffix in FREE_HOST_SUFFIXES):
        return True
    if "/amp" in path or path.endswith(".amp"):
        return True
    return False


def normalize_url(raw_url: str) -> str:
    """
    Samakan dengan normalizer validator panitia: host lowercase + path tanpa slash akhir,
    query/fragment dibuang, skema dipaksa https. Path case-sensitive (tidak di-lowercase).
    """
    u = raw_url.strip()
    if not u.startswith(("http://", "https://")):
        u = f"https://{u}"
    parsed = urlparse(u)
    netloc = parsed.netloc.lower().removeprefix("www.")
    path = parsed.path.rstrip("/")
    if not RUNTIME.get("keep_paths", True):
        # Mode konservatif: hanya satu entri per domain (hindari tuduhan spam path).
        keep_path = (
            netloc.endswith((".go.id", ".ac.id"))
            or netloc in BIO_HUB_HOSTS
            or any(netloc.endswith(s) or netloc == s.lstrip(".") for s in FREE_HOST_SUFFIXES)
        )
        if not keep_path:
            path = ""
    return urlunparse(("https", netloc, path, "", "", ""))

def is_submittable_url(url: str) -> bool:
    """Cermin validator panitia: tolak IP, localhost, port, kredensial, dan URL >300 karakter."""
    if not url or len(url) > SUBMIT_MAX_URL_LEN:
        return False
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if not host or parsed.port or parsed.username or parsed.password:
        return False
    if host in {"localhost", "127.0.0.1", "0.0.0.0"} or host.endswith(".localhost"):
        return False
    if re.fullmatch(r"[\d.]+", host) or ":" in host:
        return False
    return bool(re.fullmatch(r"(?:[a-z0-9-]+\.)+(?:[a-z]{2,}|xn--[a-z0-9-]+)", host))


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
# TLD yang paling sering dipakai infrastruktur judol/phishing (termasuk murah & promo).
ABUSE_TLDS = {
    "com", "net", "org", "id", "co", "xyz", "top", "site", "online", "club", "vip",
    "live", "casino", "bet", "win", "lol", "icu", "sbs", "cc", "tv", "info", "biz",
    "pro", "fun", "store", "shop", "link", "me", "io", "app", "dev", "cloud", "art",
    "asia", "today", "life", "world", "one", "mom", "cfd", "buzz", "bar", "rest",
    "quest", "monster", "cyou", "bond", "gb", "wang", "work", "click", "space",
    "website", "press", "host", "page", "pw", "tk", "ml", "ga", "cf", "gq", "su",
}

def _valid_domain(domain: str) -> bool:
    d = domain.strip().lstrip("*.").lower()
    if not DOMAIN_RE.match(d):
        return False
    tld = d.rsplit(".", 1)[-1]
    return tld in ABUSE_TLDS or tld.startswith("id")

def _root_domain(host: str) -> str:
    """Ambil registrable domain sederhana (dua label terakhir, plus .go.id/.ac.id/.co.id dsb.)."""
    labels = host.lower().strip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    second_level = {"go", "ac", "co", "or", "sch", "web", "my", "net", "biz", "desa"}
    if labels[-2] in second_level and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

def is_suspected_judol_domain(domain: str) -> bool:
    clean = domain.lower().strip().lstrip("*.")
    host_part = clean.split(".")[0]
    if len(host_part) < 4:
        return False
    if BRAND_NUMBER_RE.search(host_part):
        return True
    if keyword_hit(host_part):
        return True
    return False

def is_high_confidence_candidate(domain: str) -> bool:
    """
    Filter keras untuk hasil crt.sh: root domain harus judol, ATAU subdomain hosting gratis
    yang label-nya judol. Membuang subdomain acak dari SaaS/domain sah (noise crt.sh).
    """
    clean = domain.lower().strip().lstrip("*.")
    root = _root_domain(clean)
    if _looks_like_judol_brand(root):
        return True
    if clean != root and is_free_host_or_amp_url(clean) and is_suspected_judol_domain(clean):
        return True
    return False

# Path "chrome" pada bio-link hub (bukan profil bandar) -> jangan masuk antrean.
RESERVED_HUB_PATHS = {
    "pricing", "price", "home", "about", "login", "signup", "register", "help", "support",
    "privacy", "terms", "features", "blog", "explore", "discover", "download", "integrations",
    "templates", "careers", "contact", "legal", "faq", "docs", "api", "status", "security",
    "link-in-bio", "themes", "analytics", "settings", "app", "products", "solutions",
}

def _hub_profile_ok(url: str) -> bool:
    """Bio-link hub hanya relevan bila path-nya berupa nama profil, bukan halaman produk."""
    parsed = urlparse(url if url.startswith("http") else f"https://{url}")
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not segments:
        return False
    return segments[0].lower() not in RESERVED_HUB_PATHS and len(segments[0]) >= 3

# TLD yang hampir tidak pernah dipakai merek global, jadi aman untuk pencocokan nama merek.
HIGH_ABUSE_TLDS = {
    "xyz", "top", "site", "online", "club", "vip", "live", "bet", "win", "lol", "icu",
    "sbs", "cc", "tv", "cfd", "buzz", "monster", "cyou", "bond", "gb", "wang", "click",
    "space", "website", "press", "host", "page", "pw", "tk", "ml", "ga", "cf", "gq", "su",
    "store", "shop", "art", "rest", "quest", "bar", "one", "today", "life", "world", "fun",
}

CORPORATE_SUFFIX_RE = re.compile(
    r"(inc|corp|ltd|llc|gmbh|group|tech|systems?|soft|solutions?|labs?|media|news|global|"
    r"world|mail|host|cloud|store|shop|travel|trip|flights?|online|portal|service)$"
)

def _looks_like_judol_brand(host: str) -> bool:
    """
    Nama merek global (toto.com, zeusinc.com) sering bertabrakan dengan kata judol.
    Terima hanya bila label domain juga berbentuk khas judol: TLD murah, ada angka/hyphen,
    atau label panjang (>=8 karakter) seperti 'gacormega', 'rajabuaya'.
    """
    root = _root_domain(host.lower())
    label = root.split(".")[0]
    tld = root.rsplit(".", 1)[-1]
    has_brand = bool(DOMAIN_BRAND_RE.search(label.translate(LEET_TABLE)))
    looks_random = any(ch.isdigit() for ch in label) and len(label) >= 8
    if tld in HIGH_ABUSE_TLDS and (has_brand or looks_random):
        return True
    if not has_brand or CORPORATE_SUFFIX_RE.search(label):
        return False
    return any(ch.isdigit() or ch == "-" for ch in label) or len(label) >= 7

def _search_result_is_relevant(url: str) -> bool:
    """
    Mesin pencari sering mengembalikan hasil longgar (homepage kampus, halaman pricing).
    Saring: bio-hub harus profil, .go.id/.ac.id harus punya kata kunci judol di path,
    domain lain harus lolos filter judol atau berupa free-host/AMP.
    """
    parsed = urlparse(url if url.startswith("http") else f"https://{url}")
    host = parsed.netloc.lower().removeprefix("www.")
    if not host:
        return False
    if host in BIO_HUB_HOSTS:
        return _hub_profile_ok(url)
    probe = unquote(f"{parsed.path} {parsed.query}").lower().translate(LEET_TABLE)
    if host.endswith((".go.id", ".ac.id")):
        return bool(CORE_KEYWORD_RE.search(probe) or BRAND_NUMBER_RE.search(probe))
    return (
        is_free_host_or_amp_url(url)
        or _looks_like_judol_brand(host)
        or is_high_confidence_candidate(host)
    )

async def is_domain_alive(host: str) -> bool:
    """Pre-check DNS murah: buang domain mati sebelum memakai slot browser."""
    def _resolve() -> bool:
        try:
            socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            return True
        except Exception:
            return False
    return await asyncio.to_thread(_resolve)

# ================= FILTER TRUSTPOSITIF (DOMAIN SUDAH DIBLOKIR KOMDIGI) =================
TRUSTPOSITIF_FILE = "trustpositif.txt"
_trustpositif: set[str] | None = None

def load_trustpositif() -> set[str]:
    """
    Daftar domain yang sudah diblokir Komdigi/TrustPositif. Dimuat dari file lokal
    (satu domain per baris, format .rsc juga diterima) atau TRUSTPOSITIF_URL.
    Tanpa daftar, filter ini tidak aktif (tidak memblokir apa pun).
    """
    global _trustpositif
    if _trustpositif is not None:
        return _trustpositif
    blocked: set[str] = set()
    path = Path(TRUSTPOSITIF_FILE)
    raw = ""
    if path.exists():
        raw = path.read_text(encoding="utf-8", errors="ignore")
    else:
        remote = os.getenv("TRUSTPOSITIF_URL", "").strip()
        if remote:
            try:
                with urllib.request.urlopen(remote, timeout=30) as resp:
                    raw = resp.read().decode("utf-8", "ignore")
                path.write_text(raw, encoding="utf-8")
            except Exception as e:
                print(f"[TRUSTPOSITIF] Gagal unduh daftar: {type(e).__name__}: {str(e)[:80]}")
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("/"):
            continue
        # Format .rsc: "add dst-address=domain.com ..." / plain list: satu domain per baris
        match = re.search(r"(?:dst-address=|address=)?([a-z0-9][a-z0-9.-]+\.[a-z]{2,})", line, re.IGNORECASE)
        if match:
            blocked.add(match.group(1).lower().removeprefix("www."))
    _trustpositif = blocked
    print(f"[TRUSTPOSITIF] {len(blocked)} domain termuat dari daftar blokir.")
    return blocked

def is_trustpositif_blocked(url: str) -> bool:
    if not RUNTIME.get("trustpositif", True):
        return False
    blocked = load_trustpositif()
    if not blocked:
        return False
    host = urlparse(url if url.startswith("http") else f"https://{url}").netloc.lower().removeprefix("www.")
    if host in blocked:
        return True
    return any(host.endswith(f".{b}") for b in blocked if b.count(".") >= 1)


_title_hints: dict[str, str] = {}


def keyword_hit(text: str) -> bool:
    """
    Cocokkan kata kunci judol pada teks mentah: normalisasi Unicode -> lipat leet
    (0->o, 4->a) -> dua varian (i/l) untuk menangkap penyamaran dotless-i.
    """
    clean = deobfuscate(text)
    leet = clean.translate(LEET_TABLE)
    for variant in keyword_variants(leet):
        if CORE_KEYWORD_RE.search(variant) or CURATED_BRAND_RE.search(variant):
            return True
    return bool(FOUR_D_BRAND_RE.search(clean))

def _remember_title(url: str, title: str) -> None:
    """Simpan judul halaman hasil mesin pencari/urlscan untuk dipakai saat verifikasi."""
    if title and len(_title_hints) < 20000:
        _title_hints[normalize_url(url)] = title[:200]

def title_suggests_judol(title: str) -> bool:
    """Judul hasil pencarian menunjukkan indikasi pelanggaran (judol atau phishing/scam)."""
    if not title:
        return False
    clean = deobfuscate(title)
    if ANTI_JUDOL_RE.search(clean):
        return False
    probe = clean.translate(LEET_TABLE)
    return bool(
        keyword_hit(clean)
        or BRAND_NUMBER_RE.search(probe)
        or SCAM_HINT_RE.search(clean)
    )

def _candidate_acceptable(url: str, title: str = "") -> bool:
    """
    Domain judol sering memakai nama tak mencolok (e-sppt-madiunkota.pages.dev,
    omacuan-selalu-ont-seecs-edu-pk-raahs-edu-bd.pages.dev). Karena itu judul halaman
    hasil pencarian ikut jadi bukti awal, bukan hanya nama domain.
    """
    if _search_result_is_relevant(url):
        return True
    return title_suggests_judol(title)

async def enqueue_urls(conn: sqlite3.Connection, raw_urls: list[str], source: str) -> int:
    added = 0
    now = datetime.now().isoformat()
    async with db_lock:
        for raw in raw_urls:
            raw = raw.strip()
            if not raw or "." not in raw or IGNORED_DOC_EXT_RE.search(raw):
                continue
            if is_bio_hub_url(raw) and not _hub_profile_ok(raw):
                continue
            norm = normalize_url(raw)
            if not is_submittable_url(norm):
                continue
            if is_trustpositif_blocked(norm):
                continue
            hint = _title_hints.get(norm)
            cur = conn.execute(
                "INSERT OR IGNORE INTO urls (norm_url, raw_url, source, status, updated_at, title_hint) "
                "VALUES (?, ?, ?, 'PENDING', ?, ?)",
                (norm, raw if raw.startswith("http") else f"https://{raw}", source, now, hint),
            )
            added += cur.rowcount
            if cur.rowcount == 0 and hint:
                conn.execute("UPDATE urls SET title_hint = COALESCE(title_hint, ?) WHERE norm_url = ?", (hint, norm))
        conn.commit()
    return added


async def fetch_pending_batch(conn: sqlite3.Connection, limit: int) -> list[tuple[str, str, str | None]]:
    async with db_lock:
        rows = conn.execute(
            """
            SELECT norm_url, raw_url, title_hint FROM urls
            WHERE status = 'PENDING'
            ORDER BY
                CASE source
                    WHEN 'targets.txt' THEN 0
                    WHEN 'urlscan' THEN 1
                    WHEN 'google_cse_dork' THEN 1
                    WHEN 'bing_dork' THEN 2
                    WHEN 'duckduckgo_dork' THEN 2
                    WHEN 'yandex_dork' THEN 2
                    WHEN 'amp_bridge_cta' THEN 3
                    WHEN 'cta_link' THEN 3
                    WHEN 'bio_link_hub' THEN 4
                    WHEN 'shortlink' THEN 3
                    WHEN 'pivot_mirror' THEN 5
                    ELSE 6
                END,
                ROWID ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        if rows:
            now = datetime.now().isoformat()
            conn.executemany(
                "UPDATE urls SET status = 'PROCESSING', updated_at = ? WHERE norm_url = ?",
                [(now, r[0]) for r in rows],
            )
            conn.commit()
        return rows


async def mark_url_status(conn: sqlite3.Connection, norm_url: str, status: str, reason: str | None = None):
    async with db_lock:
        conn.execute(
            "UPDATE urls SET status = ?, reject_reason = ?, updated_at = ? WHERE norm_url = ?",
            (status, reason, datetime.now().isoformat(), norm_url),
        )
        conn.commit()

async def reset_llm_refusals(conn: sqlite3.Connection) -> int:
    """Kembalikan URL yang tertahan karena refusal/JSON invalid/error LLM ke antrean."""
    async with db_lock:
        cur = conn.execute(
            "UPDATE urls SET status = 'PENDING', reject_reason = NULL, updated_at = ? "
            "WHERE status IN ('LLM_REFUSAL', 'LLM_ERROR')",
            (datetime.now().isoformat(),),
        )
        conn.commit()
        return cur.rowcount


# ================= WORKER 1: DISCOVERY CRT.SH & MANUAL =================
CRT_SH_CONCURRENCY = 4
_crt_cursor = 0

async def _fetch_crt_keyword(session: aiohttp.ClientSession, kw: str, sem: asyncio.Semaphore) -> set[str]:
    url = f"https://crt.sh/?q=%25{kw}%25&output=json&exclude=expired&deduplicate=y"
    found: set[str] = set()
    async with sem:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=70)) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    for entry in data[:400]:
                        for name in entry.get("name_value", "").splitlines():
                            clean_d = name.strip().lstrip("*.").lower()
                            if _valid_domain(clean_d) and is_high_confidence_candidate(clean_d):
                                found.add(clean_d)
        except Exception as e:
            print(f"[DISCOVERY] Gagal tarik crt.sh ({kw}): {e}")
    return found

async def harvest_crt_sh(conn: sqlite3.Connection):
    """crt.sh lambat (20-60s/query), jadi tarik paralel dengan rotasi sebagian keyword tiap siklus."""
    global _crt_cursor
    window = 10
    kws = [CRT_SH_KEYWORDS[(_crt_cursor + i) % len(CRT_SH_KEYWORDS)] for i in range(window)]
    _crt_cursor = (_crt_cursor + window) % len(CRT_SH_KEYWORDS)

    sem = asyncio.Semaphore(CRT_SH_CONCURRENCY)
    async with aiohttp.ClientSession() as session:
        results = await asyncio.gather(*(_fetch_crt_keyword(session, kw, sem) for kw in kws))

    discovered: set[str] = set().union(*results) if results else set()
    added = await enqueue_urls(conn, list(discovered), source="crt.sh")
    print(
        f"[DISCOVERY] crt.sh selesai ({len(kws)} keyword): "
        f"{len(discovered)} kandidat disaring, {added} domain baru masuk antrean."
    )

async def harvest_crt_sh_domain(session: aiohttp.ClientSession, domain: str) -> list[str]:
    """Cari subdomain/sertifikat kembar satu domain (satu pendaftar sering pakai cert wildcard bersama)."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    mirrors = set()
    try:
        async with session.get(url, timeout=20) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                for entry in data[:300]:
                    for name in entry.get("name_value", "").splitlines():
                        clean = name.strip().lstrip("*.").lower()
                        if clean and clean != domain and "." in clean:
                            mirrors.add(clean)
    except Exception:
        pass
    return sorted(mirrors)


async def discovery_loop(conn: sqlite3.Connection):
    while True:
        manual_path = Path(MANUAL_TARGETS_FILE)
        if manual_path.exists():
            lines = [l.strip() for l in manual_path.read_text(encoding="utf-8").splitlines() if l.strip()]
            if lines:
                added_manual = await enqueue_urls(conn, lines, source="targets.txt")
                if added_manual:
                    print(f"[DISCOVERY] {added_manual} target baru dari {MANUAL_TARGETS_FILE} masuk antrean.")

        await harvest_crt_sh(conn)
        await asyncio.sleep(DISCOVERY_INTERVAL_SEC)


# ================= WORKER 2: GOOGLE CUSTOM SEARCH API =================
async def harvest_google_cse(conn: sqlite3.Connection, api_key: str, cse_id: str) -> bool:
    endpoint = "https://www.googleapis.com/customsearch/v1"
    found_links = set()

    async with aiohttp.ClientSession() as session:
        for dork in GOOGLE_DORK_QUERIES:
            params = {
                "key": api_key,
                "cx": cse_id,
                "q": dork,
                "num": 10,
                "dateRestrict": "w2",
            }
            try:
                async with session.get(endpoint, params=params, timeout=15) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for item in data.get("items", []):
                            link = item.get("link", "").strip()
                            if link and not IGNORED_DOC_EXT_RE.search(link):
                                found_links.add(link)
                    elif resp.status == 429:
                        print("[GOOGLE CSE] Kuota harian (100 query/hari) tercapai. Tidur 6 jam...")
                        return False
            except Exception as e:
                print(f"[GOOGLE CSE] Error request dork: {e}")
            await asyncio.sleep(1.5)

    added = await enqueue_urls(conn, list(found_links), source="google_cse_dork")
    print(f"[GOOGLE CSE] Dork selesai: {len(found_links)} link ditemukan, {added} baru masuk antrean.")
    return True


async def cse_discovery_loop(conn: sqlite3.Connection):
    api_key = os.getenv("GOOGLE_CSE_API_KEY", "").strip()
    cse_id = os.getenv("GOOGLE_CSE_ID", "").strip()
    if not api_key or not cse_id:
        print("[GOOGLE CSE] Dilewati (set GOOGLE_CSE_API_KEY & GOOGLE_CSE_ID untuk auto-dork).")
        return

    print("[GOOGLE CSE] Worker dork .go.id, .ac.id, AMP & Blogspot/WordPress aktif!")
    while True:
        ok = await harvest_google_cse(conn, api_key, cse_id)
        await asyncio.sleep(CSE_INTERVAL_SEC if ok else 21600)

# ================= WORKER 2B: DORK MULTI-ENGINE GRATIS (BING / DDG / YANDEX) =================
BING_RESULT_RE = re.compile(r'<h2><a[^>]+href="([^"]+)"', re.IGNORECASE)
BING_CITE_RE = re.compile(r"<cite[^>]*>(.*?)</cite>", re.IGNORECASE | re.DOTALL)
BING_REDIRECT_RE = re.compile(r"[?&]u=a1([A-Za-z0-9_\-]+)")
DDG_RESULT_RE = re.compile(r'class="result__a"[^>]+href="([^"]+)"', re.IGNORECASE)
DDG_UDDG_RE = re.compile(r"uddg=([^&\"]+)")
YANDEX_ORGANIC_RE = re.compile(r'<a[^>]+class="[^"]*Link_theme_normal[^"]*"[^>]+href="(https?://[^"]+)"', re.IGNORECASE)
YANDEX_CITE_RE = re.compile(r'<div class="Organic-Path[^"]*"[^>]*>\s*(?:<[^>]+>)*\s*([a-z0-9.-]+\.[a-z]{2,})', re.IGNORECASE)
ISP_INTERCEPT_RE = re.compile(r"(internet\s*positif|trustpositif|aduankonten)", re.IGNORECASE)

# Engine yang terbukti diblokir ISP pada mesin ini; dilewati sampai proses dijalankan ulang.
_blocked_engines: set[str] = set()

def _decode_bing_url(href: str) -> str | None:
    """Bing membungkus hasil dalam /ck/a?...&u=a1<base64url>; bongkar jadi URL asli."""
    raw = html_module.unescape(href)
    match = BING_REDIRECT_RE.search(raw)
    if match:
        token = match.group(1)
        try:
            decoded = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "ignore")
        except Exception:
            return None
        return decoded if decoded.startswith("http") else None
    return raw if raw.startswith("http") else None

def _is_isp_intercept(page_html: str) -> bool:
    head = page_html[:3000]
    return bool(ISP_INTERCEPT_RE.search(head)) and "result" not in head.lower()

def _engine_session(engine: str) -> aiohttp.ClientSession:
    """
    Sesi HTTP per engine. Bila ISP memblokir (Internet Positif / TLS mismatch), set SEARCH_PROXY
    (mis. http://127.0.0.1:8080) supaya dork tetap jalan lewat proxy.
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
        "Accept-Language": "id-ID,id;q=0.9,en;q=0.8",
    }
    proxy = os.getenv("SEARCH_PROXY", "").strip() or None
    kwargs: dict = {"headers": headers}
    if proxy:
        kwargs["proxy"] = proxy
    return aiohttp.ClientSession(**kwargs)

async def _search_bing(session: aiohttp.ClientSession, dork: str) -> set[str]:
    found: set[str] = set()
    async with session.get(
        "https://www.bing.com/search",
        params={"q": dork, "setlang": "id", "cc": "ID", "count": "20"},
        timeout=aiohttp.ClientTimeout(total=60),
    ) as resp:
        if resp.status != 200:
            return found
        page_html = await resp.text(errors="ignore")
    if _is_isp_intercept(page_html):
        raise RuntimeError("ISP_INTERCEPT")
    for block in re.findall(r'<li class="b_algo".*?</li>', page_html, re.DOTALL):
        href_match = re.search(r'<h2><a[^>]+href="([^"]+)"', block, re.IGNORECASE)
        title_match = re.search(r"<h2[^>]*>(.*?)</h2>", block, re.DOTALL | re.IGNORECASE)
        if not href_match:
            continue
        link = _decode_bing_url(href_match.group(1))
        if not link or IGNORED_DOC_EXT_RE.search(link) or "bing.com" in link:
            continue
        title = re.sub(r"<[^>]+>", "", html_module.unescape(title_match.group(1))).strip() if title_match else ""
        found.add(link)
        if title:
            _remember_title(link, title)
    for href in BING_RESULT_RE.findall(page_html):
        link = _decode_bing_url(href)
        if link and not IGNORED_DOC_EXT_RE.search(link) and "bing.com" not in link:
            found.add(link)
    for cite in BING_CITE_RE.findall(page_html):
        host = re.sub(r"<[^>]+>", "", html_module.unescape(cite)).strip()
        host = host.split("›")[0].split("/")[0].strip().lower()
        if _valid_domain(host):
            found.add(f"https://{host}")
    return found

async def _search_duckduckgo(session: aiohttp.ClientSession, dork: str) -> set[str]:
    """
    DuckDuckGo HTML: endpoint GET menjawab 202 (halaman tantangan) sejak pembatasan terbaru,
    sedangkan POST /html/ mengembalikan hasil normal.
    """
    found: set[str] = set()
    page_html = ""
    for attempt in range(3):
        async with session.post(
            "https://html.duckduckgo.com/html/",
            data={"q": dork, "kl": "id-id"},
            timeout=aiohttp.ClientTimeout(total=35),
        ) as resp:
            if resp.status == 200:
                page_html = await resp.text(errors="ignore")
                break
            # 202 = halaman tantangan sementara; ulangi sebentar lagi.
            if resp.status != 202 or attempt == 2:
                raise RuntimeError(f"HTTP_{resp.status}")
        await asyncio.sleep(2.5 * (attempt + 1))
    if not page_html:
        raise RuntimeError("DDG_EMPTY")
    if _is_isp_intercept(page_html):
        raise RuntimeError("ISP_INTERCEPT")
    for block in re.findall(r'<div class="result results_links.*?</div>\s*</div>', page_html, re.DOTALL):
        href_match = re.search(r'class="result__a"[^>]+href="([^"]+)"', block, re.IGNORECASE)
        title_match = re.search(r'class="result__a"[^>]*>(.*?)</a>', block, re.DOTALL | re.IGNORECASE)
        if not href_match:
            continue
        link = html_module.unescape(href_match.group(1))
        if link.startswith("//"):
            link = f"https:{link}"
        title = re.sub(r"<[^>]+>", "", html_module.unescape(title_match.group(1))).strip() if title_match else ""
        found.add(link)
        if title:
            _remember_title(link, title)
    for href in DDG_RESULT_RE.findall(page_html):
        link = html_module.unescape(href)
        if link.startswith("//"):
            link = f"https:{link}"
        found.add(link)
    for token in DDG_UDDG_RE.findall(page_html):
        link = unquote(token)
        if link.startswith("http"):
            found.add(link)
    return {u for u in found if not IGNORED_DOC_EXT_RE.search(u)}

async def _search_yandex(session: aiohttp.ClientSession, dork: str) -> set[str]:
    found: set[str] = set()
    async with session.get(
        "https://yandex.com/search/",
        params={"text": dork, "lr": "10000"},
        timeout=aiohttp.ClientTimeout(total=35),
    ) as resp:
        page_html = await resp.text(errors="ignore")
    if "captcha" in page_html.lower()[:5000] or _is_isp_intercept(page_html):
        raise RuntimeError("CAPTCHA_OR_ISP_INTERCEPT")
    if resp.status != 200:
        return found
    for link in YANDEX_ORGANIC_RE.findall(page_html):
        if "yandex." not in link and not IGNORED_DOC_EXT_RE.search(link):
            found.add(html_module.unescape(link))
    for host in YANDEX_CITE_RE.findall(page_html):
        if _valid_domain(host):
            found.add(f"https://{host.lower()}")
    return found

SEARCH_ENGINES = {
    "bing": (_search_bing, BING_DORK_QUERIES),
    "duckduckgo": (_search_duckduckgo, DDG_DORK_QUERIES),
    "yandex": (_search_yandex, DDG_DORK_QUERIES),
}

async def harvest_search_engines(conn: sqlite3.Connection) -> int:
    total_added = 0
    for engine, (fetcher, dorks) in SEARCH_ENGINES.items():
        if engine in _blocked_engines:
            continue
        found: set[str] = set()
        async with _engine_session(engine) as session:
            for dork in dorks:
                try:
                    found |= await fetcher(session, dork)
                except RuntimeError as e:
                    if str(e) in {"ISP_INTERCEPT", "CAPTCHA_OR_ISP_INTERCEPT"}:
                        _blocked_engines.add(engine)
                        print(f"[{engine.upper()}] Diblokir ISP/captcha pada jaringan ini, engine dimatikan untuk sesi ini.")
                        break
                    print(f"[{engine.upper()}] Dork gagal: {e}")
                except Exception as e:
                    print(f"[{engine.upper()}] Dork gagal: {type(e).__name__}: {str(e)[:120]}")
                await asyncio.sleep(4.0)
        relevant = [u for u in found if _candidate_acceptable(u, _title_hints.get(normalize_url(u), ""))]
        added = await enqueue_urls(conn, relevant, source=f"{engine}_dork")
        total_added += added
        print(
            f"[{engine.upper()}] Dork selesai: {len(found)} link, "
            f"{len(relevant)} relevan, {added} baru masuk antrean."
        )
    return total_added

async def search_discovery_loop(conn: sqlite3.Connection):
    print("[SEARCH] Worker dork multi-engine aktif (Bing + DuckDuckGo + Yandex, tanpa API key).")
    while True:
        await harvest_search_engines(conn)
        await asyncio.sleep(SEARCH_INTERVAL_SEC)

# ================= WORKER 2C: URLSCAN.IO (SUMBER YIELD TERTINGGI) =================
URLSCAN_SEARCH = "https://urlscan.io/api/v1/search/"
_urlscan_meta: dict[str, dict] = {}

async def harvest_urlscan(conn: sqlite3.Connection) -> int:
    """
    urlscan.io menyimpan hasil pemindaian publik: judul, status, umur domain, dan URL final.
    Ini memberi kandidat 'sudah terbukti menampilkan judol' tanpa perlu crawler sendiri.
    """
    found: set[str] = set()
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
        "Accept": "application/json",
    }
    async with aiohttp.ClientSession(headers=headers) as session:
        for query in URLSCAN_QUERIES:
            try:
                async with session.get(
                    URLSCAN_SEARCH,
                    params={"q": query, "size": 100},
                    timeout=aiohttp.ClientTimeout(total=40),
                ) as resp:
                    if resp.status == 429:
                        print("[URLSCAN] Rate limit tercapai, jeda siklus berikutnya.")
                        break
                    if resp.status != 200:
                        print(f"[URLSCAN] HTTP {resp.status} untuk query: {query[:40]}")
                        continue
                    data = await resp.json(content_type=None)
            except Exception as e:
                print(f"[URLSCAN] Gagal query '{query[:40]}': {type(e).__name__}: {str(e)[:80]}")
                continue

            for item in data.get("results", []):
                page = item.get("page") or {}
                url = (page.get("url") or "").strip()
                # urlscan mengembalikan status sebagai string ("200"), bukan angka.
                if not url.startswith("http") or str(page.get("status")) not in {"200", "None"}:
                    continue
                title = page.get("title") or ""
                title_norm = title.lower().translate(LEET_TABLE)
                if not (CORE_KEYWORD_RE.search(title_norm) or DOMAIN_BRAND_RE.search(url)):
                    continue
                if not _candidate_acceptable(url, title):
                    continue
                found.add(url)
                _remember_title(url, title)
                _urlscan_meta[normalize_url(url)] = {
                    "domain_age_days": page.get("domainAgeDays"),
                    "asn": page.get("asnname"),
                    "scan_title": title[:160],
                    "language": page.get("language"),
                }
            await asyncio.sleep(2.0)

    added = await enqueue_urls(conn, list(found), source="urlscan")
    print(f"[URLSCAN] Selesai: {len(found)} URL relevan, {added} baru masuk antrean.")
    return added

async def urlscan_discovery_loop(conn: sqlite3.Connection):
    print("[URLSCAN] Worker urlscan.io aktif (pencarian publik, tanpa API key).")
    while True:
        await harvest_urlscan(conn)
        await asyncio.sleep(URLSCAN_INTERVAL_SEC)

# ================= WORKER 2D: REVALIDASI TEMUAN (KETAHANAN SITUS) =================
async def revalidate_valid_results() -> int:
    """
    Panitia menilai 6-14 Des. Temuan yang mati sebelum itu = Ditolak.
    Cek ulang entri VALID secara berkala dan tandai yang sudah mati/berubah.
    """
    path = Path(VALID_JSON_FILE)
    if not path.exists():
        return 0
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if not isinstance(entries, list):
        return 0

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
        "Accept-Language": "id-ID,id;q=0.9",
    }
    changed = 0
    async with aiohttp.ClientSession(headers=headers) as session:
        for entry in entries:
            target = entry.get("final_landing_url") or entry.get("initial_url")
            if not target:
                continue
            previous = entry.get("revalidation") or {}
            if previous.get("alive") is False:
                continue
            try:
                async with session.get(target, timeout=aiohttp.ClientTimeout(total=20), ssl=False) as resp:
                    body = await resp.text(errors="ignore")
                    status = resp.status
            except Exception as e:
                status, body = 0, f"{type(e).__name__}: {e}"
            title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
            title = html_module.unescape(title_match.group(1)).strip()[:160] if title_match else ""
            alive = status == 200 and title_suggests_judol(title)
            entry["revalidation"] = {
                "checked_at": datetime.now().isoformat(),
                "alive": alive,
                "http_status": status,
                "title": title,
            }
            if not alive:
                changed += 1
                print(f"[REVALIDATE] MATI/BERUBAH: {target} (HTTP {status})")
            await asyncio.sleep(1.5)

    async with db_lock:
        path.write_text(json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8")
        if build_html_dashboard is not None:
            try:
                build_html_dashboard(VALID_JSON_FILE, "triage_dashboard.html")
            except Exception:
                pass
    if changed:
        print(f"[REVALIDATE] {changed} temuan tidak lagi menampilkan judol.")
    return changed

async def revalidate_loop():
    while True:
        await asyncio.sleep(REVALIDATE_INTERVAL_SEC)
        if not RUNTIME.get("revalidate", True):
            continue
        try:
            await revalidate_valid_results()
        except Exception as e:
            print(f"[REVALIDATE] Gagal: {type(e).__name__}: {e}")

# ================= WORKER 3: JADWAL AUTO-EXPORT CSV BERKALA =================
async def trigger_csv_export():
    if export_to_csv is None:
        return
    if not Path(VALID_JSON_FILE).exists():
        return
    async with db_lock:
        try:
            await asyncio.to_thread(export_to_csv)
        except Exception as e:
            print(f"[CSV EXPORT] Gagal ekspor CSV: {e}")


async def csv_export_loop():
    print(f"[CSV EXPORT] Jadwal auto-export aktif (setiap {CSV_EXPORT_INTERVAL_SEC // 60} menit).")
    while True:
        await asyncio.sleep(CSV_EXPORT_INTERVAL_SEC)
        await trigger_csv_export()


# ================= DETEKSI & SCRAPER HALAMAN AMP / BLOGSPOT / BIO-LINK =================
async def extract_links_from_bio_hub(page: Page) -> list[str]:
    """Mengekstrak seluruh tombol link alternatif dari halaman heylink.me, linktr.ee, s.id, dll."""
    raw_links = await page.evaluate(
        """() => {
            return Array.from(document.querySelectorAll('a[href]'))
                .map(a => a.href)
                .filter(href => href && href.startsWith('http'));
        }"""
    )
    cleaned_targets = set()
    for link in raw_links:
        host = urlparse(link).netloc.lower().removeprefix("www.")
        base_domain = ".".join(host.split(".")[-2:])
        if base_domain not in IGNORED_HOSTS and host not in BIO_HUB_HOSTS:
            cleaned_targets.add(link)
    return sorted(cleaned_targets)


# ================= DEEP CRAWL (kategori D: situs sah tersusupi) =================
# Diadaptasi dari deep crawler Gar07/JudolHunter: halaman judol sering ditanam di
# sub-folder acak (.ac.id/mn7rv, .go.id/promo) yang tidak tertaut dari menu utama.
GOV_EDU_SUFFIXES = (".go.id", ".ac.id", ".sch.id", ".desa.id", ".or.id", ".mil.id")

INJECTED_PATHS_JS = r"""() => {
    const origin = location.origin;
    const out = new Set();
    const push = (u) => {
        try {
            const x = new URL(u, origin);
            if (x.origin !== origin) return;
            if (x.pathname === '/' || x.pathname.length < 3) return;
            if (/\.(jpg|jpeg|png|gif|webp|svg|ico|css|js|woff2?|ttf|pdf|zip|rar|mp4|mp3|xml)$/i.test(x.pathname)) return;
            out.add(x.origin + x.pathname);
        } catch (e) {}
    };
    for (const a of document.querySelectorAll('a[href]')) push(a.getAttribute('href'));
    for (const l of document.querySelectorAll('link[href]')) push(l.getAttribute('href'));
    // Path yang hanya hidup di dalam JS/JSON inline (menu yang disembunyikan).
    const src = Array.from(document.querySelectorAll('script:not([src])')).map(s => s.textContent || '').join(' ');
    const re = /["'](\/[A-Za-z0-9_\-./?=&%]{3,120})["']/g;
    let m;
    while ((m = re.exec(src)) !== null) push(m[1]);
    return Array.from(out).slice(0, 150);
}"""

_deep_crawled_roots: set[str] = set()


async def harvest_sitemap_paths(session: aiohttp.ClientSession, base_url: str) -> list[str]:
    """Ambil URL dari sitemap umum; banyak injeksi tetap terdaftar di sitemap agar terindeks."""
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    found: list[str] = []
    for name in ("/sitemap.xml", "/sitemap_index.xml", "/wp-sitemap.xml", "/sitemap-index.xml"):
        try:
            async with session.get(root + name, timeout=aiohttp.ClientTimeout(total=10), ssl=False) as resp:
                if resp.status != 200:
                    continue
                body = await resp.text(errors="ignore")
        except Exception:
            continue
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.IGNORECASE)
        sub_sitemaps = [u for u in locs if u.lower().endswith(".xml")][:3]
        for sub in sub_sitemaps:
            try:
                async with session.get(sub, timeout=aiohttp.ClientTimeout(total=10), ssl=False) as resp:
                    if resp.status == 200:
                        body2 = await resp.text(errors="ignore")
                        locs.extend(re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body2, re.IGNORECASE))
            except Exception:
                pass
        found = [u for u in locs if not u.lower().endswith(".xml")]
        if found:
            break
    return found[:200]


async def scan_paths_for_judol(session: aiohttp.ClientSession, candidates: list[str], limit: int) -> list[str]:
    """
    Saring kandidat path tanpa browser: cukup baca HTML mentah dan cari kata kunci judol
    (setelah deobfuscate Unicode). Jauh lebih murah daripada membuka Chromium per path.
    """
    hits: list[str] = []

    async def probe(url: str) -> str | None:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=8), ssl=False, allow_redirects=True) as resp:
                if resp.status != 200:
                    return None
                ctype = resp.headers.get("Content-Type", "")
                if "html" not in ctype.lower():
                    return None
                body = await resp.text(errors="ignore")
        except Exception:
            return None
        if keyword_hit(body[:200_000]):
            return url
        return None

    tasks = [asyncio.create_task(probe(u)) for u in candidates[:limit]]
    for result in await asyncio.gather(*tasks, return_exceptions=True):
        if isinstance(result, str):
            hits.append(result)
    return hits


async def deep_crawl_injected_paths(
    page: Page, conn: sqlite3.Connection, base_url: str, max_probe: int = 25, max_enqueue: int = 8
) -> int:
    """Telusuri path internal + sitemap, saring yang mengandung kata kunci judol, masukkan antrean."""
    host = urlparse(base_url).netloc.lower()
    root = _root_domain(host)
    if root in _deep_crawled_roots or len(_deep_crawled_roots) > 2000:
        return 0
    _deep_crawled_roots.add(root)

    candidates: list[str] = []
    try:
        candidates = await page.evaluate(INJECTED_PATHS_JS) or []
    except Exception:
        pass

    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"}
    async with aiohttp.ClientSession(headers=headers) as session:
        if len(candidates) < max_probe:
            candidates += await harvest_sitemap_paths(session, base_url)
        seen, ordered = set(), []
        for u in candidates:
            if u in seen:
                continue
            seen.add(u)
            ordered.append(u)
        hits = await scan_paths_for_judol(session, ordered, max_probe)

    if not hits:
        return 0
    added = await enqueue_urls(conn, hits[:max_enqueue], source="deep_crawl")
    if added:
        print(f"[DEEP-CRAWL] {root}: {len(hits)} path tersusupi terdeteksi, +{added} masuk antrean")
    return added


async def extract_bridge_cta_links(page: Page, current_url: str) -> list[str]:
    """
    Mengekstrak URL tujuan dari tombol LOGIN / DAFTAR / LINK ALTERNATIF pada halaman AMP
    atau blogspot/wordpress gratisan. Mengurutkan tombol paling relevan di posisi teratas.
    """
    current_host = urlparse(current_url).netloc.lower().removeprefix("www.")
    candidates = await page.evaluate(
        """() => {
            const results = [];
            document.querySelectorAll('a[href]').forEach(a => {
                const text = (a.innerText || a.getAttribute('title') || a.getAttribute('aria-label') || '').trim();
                const altImg = a.querySelector('img')?.getAttribute('alt') || '';
                const cls = a.className || '';
                results.push({ href: a.href, label: `${text} ${altImg} ${cls}`.trim() });
            });
            document.querySelectorAll('form[action]').forEach(f => {
                results.push({ href: f.action, label: 'form_action login daftar' });
            });
            return results;
        }"""
    )

    scored_links: dict[str, int] = {}
    for item in candidates:
        href = (item.get("href") or "").strip()
        if not href.startswith(("http://", "https://")):
            continue

        parsed = urlparse(href)
        dest_host = parsed.netloc.lower().removeprefix("www.")
        if not dest_host or dest_host == current_host:
            continue

        base_domain = ".".join(dest_host.split(".")[-2:])
        if base_domain in IGNORED_HOSTS or IGNORED_DOC_EXT_RE.search(href):
            continue

        label = item.get("label") or ""
        score = 0
        if CTA_TEXT_RE.search(label):
            score += 3
        if CTA_TEXT_RE.search(parsed.path):
            score += 2
        if is_suspected_judol_domain(dest_host) or is_bio_hub_url(href):
            score += 2

        if score > 0:
            scored_links[href] = max(scored_links.get(href, 0), score)

    return [url for url, _ in sorted(scored_links.items(), key=lambda x: x[1], reverse=True)]


def _get_ssl_san(hostname: str) -> list[str]:
    mirrors = set()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                for f_type, val in ssock.getpeercert().get("subjectAltName", []):
                    if f_type == "DNS":
                        clean = val.lstrip("*.").lower()
                        if clean != hostname:
                            mirrors.add(clean)
    except Exception:
        pass
    return list(mirrors)


async def pivot_mirrors(final_url: str, html_content: str, ai_mirrors: list[str]) -> tuple[list[str], list[str]]:
    host = urlparse(final_url).netloc.lower()
    bio_hubs = sorted(set(BIO_HUB_RE.findall(html_content)))

    if host.endswith((".go.id", ".ac.id")) or is_free_host_or_amp_url(final_url):
        return [u for u in ai_mirrors if u], bio_hubs

    ssl_domains = await asyncio.to_thread(_get_ssl_san, host)
    page_hosts = set()
    for found in URL_EXTRACT_RE.findall(html_content):
        h = found.lower()
        base = ".".join(h.split(".")[-2:])
        if base not in IGNORED_HOSTS and h != host and is_suspected_judol_domain(h):
            page_hosts.add(h)

    # DNS-over-HTTPS + reverse IP + certificate transparency: temukan mirror satu operator.
    co_hosted: set[str] = set()
    try:
        async with aiohttp.ClientSession() as session:
            a_records = await query_doh_records(session, host, "A")
            for ip in a_records:
                if ip.startswith(("104.", "172.6", "172.7", "188.114.")):
                    continue
                for candidate in await reverse_ip_lookup(session, ip):
                    candidate = candidate.lstrip("*.").lower()
                    if candidate and candidate != host and is_suspected_judol_domain(candidate):
                        co_hosted.add(candidate)

            host_root = _root_domain(host)
            for candidate in await harvest_crt_sh_domain(session, host_root):
                if _root_domain(candidate) != host_root:
                    co_hosted.add(candidate)
    except Exception as e:
        print(f"[PIVOT] DNS/reverse-IP/crt.sh gagal untuk {host}: {e}")

    combined_mirrors = sorted((set(ssl_domains) | page_hosts | co_hosted | set(ai_mirrors)) - {""})
    return combined_mirrors, bio_hubs


# ================= CLOUDFLARE TURNSTILE & JS CHALLENGE HANDLER =================
async def resolve_or_detect_cloudflare(page: Page) -> bool:
    for _ in range(4):
        try:
            title = await page.title()
            body_html = await page.evaluate("() => document.body ? document.body.innerHTML.slice(0, 6000) : ''")
        except Exception:
            return False

        if not CF_CHALLENGE_RE.search(f"{title}\n{body_html}"):
            return False

        await page.wait_for_timeout(2000)

    return True


# ================= INSPEKSI PLAYWRIGHT + AI + QUALITY GATE =================
def _extract_json_safely(raw_text: str) -> dict:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.DOTALL).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        # Model kadang menambahkan kalimat pembuka/penutup; ambil objek JSON pertama.
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            raise
        return json.loads(match.group(0))


async def _save_screenshot(page: Page, final_url: str) -> str | None:
    out_dir = Path(EVIDENCE_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", urlparse(final_url).netloc or "host")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:18]
    save_path = out_dir / f"{safe_host}_{ts}.jpg"
    # Situs judol sering masih berpindah halaman saat dipotret ("execution context destroyed")
    # atau baru menggambar setelah beberapa detik. Coba beberapa kali sebelum menyerah.
    for attempt in range(3):
        if attempt:
            try:
                await page.wait_for_timeout(1500 * attempt)
            except Exception:
                pass
        for full in (True, False):
            try:
                await page.screenshot(
                    path=str(save_path), full_page=full, type="jpeg",
                    quality=SCREENSHOT_QUALITY, animations="disabled", timeout=20000,
                )
            except Exception:
                continue
            size = save_path.stat().st_size if save_path.exists() else 0
            if size >= SCREENSHOT_MIN_BYTES:
                return str(save_path)
    save_path.unlink(missing_ok=True)
    return None


async def append_valid_result(entry: dict):
    async with db_lock:
        path = Path(VALID_JSON_FILE)
        existing = []
        if path.exists():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                existing = []
        existing.append(entry)
        path.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")

        if build_html_dashboard is not None:
            try:
                build_html_dashboard(VALID_JSON_FILE, "triage_dashboard.html")
            except Exception as e:
                print(f"[DASHBOARD] Gagal update HTML: {e}")

    await trigger_csv_export()


async def process_single_url(
    sem: asyncio.Semaphore,
    browser: Browser,
    llm_client: AsyncOpenAI,
    conn: sqlite3.Connection,
    norm_url: str,
    target_url: str,
    title_hint: str | None = None,
):
    async with sem:
        target_host = urlparse(target_url if target_url.startswith("http") else f"https://{target_url}").netloc
        if is_trustpositif_blocked(target_url):
            await mark_url_status(conn, norm_url, "BLOCKED_TP", "SUDAH_DIBLOKIR_TRUSTPOSITIF")
            print(f"[TRUSTPOSITIF] {target_url} sudah diblokir Komdigi, dilewati.")
            return
        if target_host and not await is_domain_alive(target_host):
            await mark_url_status(conn, norm_url, "DEAD", "DNS_NXDOMAIN")
            print(f"[DEAD] {target_url} tidak punya A/AAAA record, dilewati.")
            return

        http_redirects = []
        js_navigations = []
        captured_scripts = []
        final_status: int | None = None

        def on_response(res):
            nonlocal final_status
            if 300 <= res.status < 400:
                http_redirects.append({"status": res.status, "from": res.url, "to": res.headers.get("location", "")})
            if res.request.is_navigation_request() and res.frame == page.main_frame:
                final_status = res.status

        def on_nav(frame):
            if frame == page.main_frame and frame.url not in ("about:blank", ""):
                if not js_navigations or js_navigations[-1] != frame.url:
                    js_navigations.append(frame.url)

        async def on_script(res):
            try:
                if res.request.resource_type == "script" and res.status == 200 and not BENIGN_SCRIPT_RE.search(res.url):
                    body = await res.text()
                    if body and len(body) < 120_000:
                        captured_scripts.append({"source": res.url, "code": body})
            except Exception:
                pass

        async def _open_page(desktop: bool):
            """Profil mobile (default) atau desktop. Desktop dipakai untuk menembus cloaking UA."""
            if desktop:
                ctx = await browser.new_context(
                    user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
                    viewport={"width": 1366, "height": 900},
                    locale="id-ID",
                    timezone_id="Asia/Jakarta",
                )
            else:
                ctx = await browser.new_context(
                    user_agent="Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36",
                    viewport={"width": 390, "height": 844},
                    locale="id-ID",
                    timezone_id="Asia/Jakarta",
                    extra_http_headers={"Referer": "https://www.google.com/"},
                )
            await ctx.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined});")
            await ctx.route(
                re.compile(r"\.(mp4|webm|ogg|mp3|wav|woff2?|ttf|eot)(\?|$)", re.I),
                lambda route: asyncio.create_task(route.abort()),
            )
            pg = await ctx.new_page()
            pg.on("response", on_response)
            pg.on("framenavigated", on_nav)
            pg.on("response", lambda r: asyncio.create_task(on_script(r)))
            return ctx, pg

        context, page = await _open_page(False)

        async def _wait_for_render(max_wait_ms: int = 12000) -> None:
            """
            Tunggu sampai ada isi yang bisa dinilai. Situs judol sering memuat skrip berat
            sehingga 'domcontentloaded' tidak pernah selesai; kita berhenti menunggu
            begitu judul/teks sudah muncul.
            """
            elapsed = 0
            while elapsed < max_wait_ms:
                try:
                    title_now = await page.title()
                    text_now = await page.evaluate(VISIBLE_JS)
                except Exception:
                    title_now, text_now = "", ""
                if (title_now and title_now.strip()) or len((text_now or "").strip()) >= 40:
                    return
                await page.wait_for_timeout(1000)
                elapsed += 1000

        async def _navigate(desktop: bool = False) -> bool:
            """Navigasi + tunggu render. True bila halaman tertahan Cloudflare challenge."""
            nonlocal context, page, final_status
            if desktop:
                await context.close()
                context, page = await _open_page(True)
                http_redirects.clear()
                js_navigations.clear()
                captured_scripts.clear()
                final_status = None
            try:
                # 'commit' = berhenti setelah respons pertama; render ditunggu terpisah.
                nav_res = await page.goto(target_url, wait_until="commit", timeout=25000)
                if nav_res:
                    final_status = nav_res.status
            except Exception as e:
                # Timeout saat memuat aset bukan kegagalan: halaman biasanya sudah tampil.
                print(f"[NAV] {target_url} lambat ({type(e).__name__}), lanjut baca DOM.")
            await _wait_for_render()
            return await resolve_or_detect_cloudflare(page)

        if await _navigate():
            blocked_host = urlparse(page.url or target_url).netloc.lower()
            await context.close()
            ssl_mirrors = await asyncio.to_thread(_get_ssl_san, blocked_host)
            added_ssl = await enqueue_urls(conn, ssl_mirrors, source="cf_ssl_pivot")
            await mark_url_status(conn, norm_url, "CHALLENGE_BLOCKED", "CLOUDFLARE_TURNSTILE")
            print(f"[TURNSTILE] {target_url} tertahan Cloudflare (+{added_ssl} mirror via SSL)")
            return

        final_url = page.url

        # Mode Shortlink (t2m.io, lnkshort, t.ly, dll.): jembatan menuju landing judol.
        if is_shortlink_url(target_url) or is_shortlink_url(final_url):
            try:
                extracted = await extract_links_from_bio_hub(page)
                added_short = await enqueue_urls(conn, extracted, source="shortlink")
                primary = extracted[0] if extracted else None
                if primary:
                    try:
                        await page.goto(primary, wait_until="domcontentloaded", timeout=20000)
                        await page.wait_for_timeout(2500)
                        final_url = page.url
                        final_status = 200 if final_url.startswith("http") else final_status
                    except Exception:
                        pass
                print(f"[SHORTLINK] {target_url} -> {len(extracted)} link (+{added_short} baru)")
                if not primary:
                    await context.close()
                    await mark_url_status(conn, norm_url, "HUB_EXPANDED", "SHORTLINK_NO_TARGET")
                    return
            except Exception as e:
                await context.close()
                await mark_url_status(conn, norm_url, "REJECTED", f"SHORTLINK_ERROR: {e}")
                return

        # Mode Bio-Link Hub (heylink.me, linktr.ee, s.id, dll.)
        if is_bio_hub_url(target_url) or is_bio_hub_url(final_url):
            try:
                extracted_mirrors = await extract_links_from_bio_hub(page)
                await context.close()
                added_cnt = await enqueue_urls(conn, extracted_mirrors, source="bio_link_hub")
                await mark_url_status(conn, norm_url, "HUB_EXPANDED", f"EXTRACTED_{len(extracted_mirrors)}_LINKS")
                print(f"[BIO-LINK] {final_url} -> Memanen {len(extracted_mirrors)} link (+{added_cnt} baru)")
            except Exception as e:
                await context.close()
                await mark_url_status(conn, norm_url, "REJECTED", f"BIO_HUB_ERROR: {e}")
            return

        async def _read_dom() -> tuple[str, str, str]:
            """Baca judul/HTML/teks; ulangi bila navigasi di tengah jalan menghancurkan konteks."""
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    await page.wait_for_load_state("domcontentloaded", timeout=8000)
                except Exception:
                    pass
                try:
                    t = await page.title()
                    h = await page.content()
                    b = await page.evaluate(VISIBLE_JS)
                    return t, h, b
                except Exception as e:
                    last_err = e
                    await page.wait_for_timeout(1500)
            raise last_err if last_err else RuntimeError("DOM_READ_FAILED")

        try:
            title, html_content, body_text = await _read_dom()
        except Exception as e:
            await context.close()
            await mark_url_status(conn, norm_url, "REJECTED", f"DOM_ERROR: {e}")
            return

        # SEO spam judol disembunyikan dari pengunjung (display:none, offscreen, iframe 0px)
        # sehingga tidak pernah muncul di innerText. Baca langsung dari DOM.
        hidden: dict = {}
        try:
            hidden = await page.evaluate(HIDDEN_SCAN_JS) or {}
        except Exception:
            hidden = {}

        # Deteksi Halaman AMP / Blogspot / WordPress Gratisan yang berisi tombol LOGIN/DAFTAR
        is_amp_or_free = (
            is_free_host_or_amp_url(target_url)
            or is_free_host_or_amp_url(final_url)
            or bool(AMP_MARKER_RE.search(html_content[:4000]))
        )
        # Homoglyph/zero-width/fullwidth dilipat lebih dulu agar "ƽıΟｔ" == "slot".
        hidden_blob = " ".join(
            [hidden.get("hiddenText") or "", hidden.get("noscriptText") or ""]
            + [f"{l.get('text', '')} {l.get('href', '')}" for l in (hidden.get("hiddenLinks") or [])]
            + [f.get("src", "") for f in (hidden.get("iframes") or [])]
        )
        probe_text = deobfuscate(f"{title} {body_text} {hidden_blob}")
        normalized_text = probe_text.translate(LEET_TABLE)
        has_judol_context = bool(
            keyword_hit(probe_text)
            or BRAND_NUMBER_RE.search(f"{title} {body_text} {hidden_blob}")
            or title_suggests_judol(title_hint or "")
        )

        bridge_cta_urls: list[str] = []
        if has_judol_context:
            bridge_cta_urls = await extract_bridge_cta_links(page, final_url)
            if bridge_cta_urls:
                # Masukkan seluruh tautan tombol ke SQLite untuk dipanen
                cta_source = "amp_bridge_cta" if is_amp_or_free else "cta_link"
                added_cta = await enqueue_urls(conn, bridge_cta_urls, source=cta_source)
                primary_dest = bridge_cta_urls[0]
                print(
                    f"[CTA] {final_url} -> Tombol utama: {primary_dest} "
                    f"(+{added_cta} link tombol masuk antrean)"
                )
                # Ikuti tombol utama pada halaman jembatan agar screenshot menangkap situs judol aslinya
                if is_amp_or_free and not is_bio_hub_url(primary_dest):
                    try:
                        jump_res = await page.goto(primary_dest, wait_until="domcontentloaded", timeout=20000)
                        if jump_res:
                            final_status = jump_res.status
                        await page.wait_for_timeout(3000)
                        if await resolve_or_detect_cloudflare(page):
                            await context.close()
                            await mark_url_status(conn, norm_url, "BRIDGE_EXPANDED", "TARGET_CF_TURNSTILE")
                            return
                        final_url = page.url
                        title = await page.title()
                        html_content = await page.content()
                        body_text = await page.evaluate(
                            VISIBLE_JS
                        )
                    except Exception:
                        pass

        # Kategori D: situs sah (.ac.id/.go.id) yang halamannya disusupi. Telusuri path
        # internal + sitemap, lalu saring yang HTML-nya mengandung kata kunci judol.
        if RUNTIME.get("deep_crawl", True) and (
            target_host.endswith(GOV_EDU_SUFFIXES)
            or has_judol_context
            or bool(hidden.get("hiddenCount"))
        ):
            try:
                await deep_crawl_injected_paths(page, conn, final_url or target_url)
            except Exception as e:
                print(f"[DEEP-CRAWL] {target_url} gagal: {type(e).__name__}")

        try:
            dom_data = await page.evaluate(DOM_SNAPSHOT_JS)
        except Exception as e:
            await context.close()
            await mark_url_status(conn, norm_url, "REJECTED", f"DOM_ERROR: {e}")
            return

        async def _dom_snapshot() -> dict:
            return await page.evaluate(DOM_SNAPSHOT_JS)

        def _is_blocked(status: int | None, page_title: str, page_text: str) -> bool:
            if status != 200:
                return True
            if ISP_BLOCK_RE.search(f"{page_title}\n{page_text}"):
                return True
            if len((page_text or "").strip()) >= CLOAK_MIN_TEXT_CHARS:
                return False
            # Body kosong tapi judul sudah jelas judol (konten canvas/iframe) -> tetap diproses.
            return not (title_suggests_judol(page_title) or title_suggests_judol(title_hint or ""))

        if final_status is None and page.url.startswith("http"):
            # Respons navigasi tidak tercatat (iframe/JS navigation) -> anggap 200 bila DOM terbaca.
            final_status = 200

        if _is_blocked(final_status, title, dom_data["bodyText"]):
            # Situs judol sering cloaking: halaman kosong/blokir untuk UA mobile -> coba profil desktop.
            print(f"[CLOAK-RETRY] {target_url} kosong/blokir di profil mobile, ulangi UA desktop...")
            if await _navigate(desktop=True):
                await context.close()
                await mark_url_status(conn, norm_url, "CHALLENGE_BLOCKED", "CLOUDFLARE_TURNSTILE_DESKTOP")
                return
            try:
                final_url = page.url
                title = await page.title()
                html_content = await page.content()
                body_text = await page.evaluate(VISIBLE_JS)
                dom_data = await _dom_snapshot()
            except Exception as e:
                await context.close()
                await mark_url_status(conn, norm_url, "REJECTED", f"DOM_ERROR_DESKTOP: {e}")
                return

        if _is_blocked(final_status, title, dom_data["bodyText"]):
            await context.close()
            await mark_url_status(
                conn, norm_url, "REJECTED",
                f"HTTP_{final_status}_OR_ISP_BLOCK_OR_BLANK" if final_status != 200
                else "BLANK_PAGE_NO_JUDOL_CONTENT",
            )
            return

        # Halaman judol sering redirect via JS setelah commit; tunggu render final
        # sebelum memotret agar bukti tidak blank dan URL yang dicatat sudah final.
        await _wait_for_render(8000)
        if page.url.startswith("http"):
            final_url = page.url
        elif page.url.startswith(("chrome-error:", "about:")):
            # Redirect berantai kadang berakhir di halaman error Chrome (koneksi putus).
            # Muat ulang tujuan terakhir sekali agar bukti tidak hilang.
            try:
                await page.goto(final_url, wait_until="domcontentloaded", timeout=20000)
                await page.wait_for_timeout(2500)
                if page.url.startswith("http"):
                    final_url = page.url
            except Exception:
                pass
        ss_path = await _save_screenshot(page, final_url)
        await context.close()

        if not ss_path:
            await mark_url_status(conn, norm_url, "REJECTED", "SCREENSHOT_FAILED_OR_BLANK")
            return

        all_scripts = [{"source": "inline", "code": c} for c in dom_data["inlineScripts"]] + captured_scripts
        all_scripts.sort(key=lambda s: bool(SUSPICIOUS_JS_RE.search(s["code"])), reverse=True)

        packed_scripts, total_len = [], 0
        for s in all_scripts:
            chunk = s["code"][:7000]
            if total_len + len(chunk) > 22000:
                break
            packed_scripts.append({"source": s["source"], "code": chunk})
            total_len += len(chunk)

        # Fitur deterministik dari HTML mentah: obfuscation, iframe/hidden link, keyword stuffing.
        forensic_features = code_forensics(html_content, hidden)
        invisible = invisible_stats(html_content[:200_000])
        forensic_note = summarize_forensics(forensic_features, hidden, invisible)

        payload = {
            "initial_url": target_url,
            "final_landing_url": final_url,
            "is_amp_or_free_bridge": is_amp_or_free,
            "extracted_bridge_cta_links": bridge_cta_urls[:10],
            "page_title": title,
            "search_result_title": title_hint or "",
            "http_redirects": http_redirects,
            "frame_navigations": js_navigations,
            "meta_refresh": dom_data["metaRefresh"],
            "visible_text": dom_data["bodyText"],
            "contact_artifacts_from_html": sorted(set(PAYMENT_ARTIFACT_RE.findall(html_content)))[:20],
            "hidden_evidence": {
                "hidden_links": (hidden.get("hiddenLinks") or [])[:40],
                "hidden_text": (hidden.get("hiddenText") or "")[:1200],
                "hidden_iframes": (hidden.get("iframes") or [])[:10],
                "noscript_text": (hidden.get("noscriptText") or "")[:600],
            },
            "unicode_obfuscation": invisible,
            "code_forensics": forensic_features,
            "forensic_summary": forensic_note,
            "scripts": packed_scripts,
        }

        # Cloaking: bandingkan tampilan untuk Googlebot vs browser biasa.
        # Bila judol hanya muncul ke Googlebot, panitia (browser biasa) melihat halaman normal -> Ditolak.
        cloak_signal = None
        if RUNTIME.get("cloak_probe", True) and has_judol_context:
            try:
                gb_headers = {
                    "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                    "Accept-Language": "id-ID,id;q=0.9",
                }
                async with aiohttp.ClientSession(headers=gb_headers) as gb_session:
                    async with gb_session.get(final_url, timeout=aiohttp.ClientTimeout(total=15), ssl=False) as gb_resp:
                        gb_html = await gb_resp.text(errors="ignore")
                gb_title_match = re.search(r"<title[^>]*>(.*?)</title>", gb_html, re.IGNORECASE | re.DOTALL)
                gb_title = html_module.unescape(gb_title_match.group(1)).strip() if gb_title_match else ""
                cloak_signal = {
                    "googlebot_title": gb_title[:160],
                    "title_mismatch": bool(gb_title) and gb_title[:60] != title[:60],
                }
                payload["googlebot_view"] = cloak_signal
            except Exception:
                cloak_signal = None

        def _compact_payload(data: dict, factor: float) -> dict:
            """Pangkas payload saat provider menolak karena biaya/limit token."""
            shrunk = dict(data)
            keep = max(1, int(len(data.get("scripts") or []) * factor))
            shrunk["scripts"] = [
                {"source": s.get("source", ""), "code": (s.get("code") or "")[: int(7000 * factor)]}
                for s in (data.get("scripts") or [])[:keep]
            ]
            shrunk["visible_text"] = (data.get("visible_text") or "")[: int(2500 * factor)]
            shrunk["http_redirects"] = (data.get("http_redirects") or [])[:10]
            shrunk["frame_navigations"] = (data.get("frame_navigations") or [])[:10]
            he = dict(data.get("hidden_evidence") or {})
            he["hidden_links"] = (he.get("hidden_links") or [])[:12]
            he["hidden_text"] = (he.get("hidden_text") or "")[:500]
            shrunk["hidden_evidence"] = he
            return shrunk

        async def _call_llm(model: str, data: dict) -> str:
            resp = await llm_client.chat.completions.create(
                model=model,
                temperature=0.1,
                timeout=150,
                messages=[
                    {"role": "system", "content": DEOBFUSCATION_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(data, ensure_ascii=False)},
                ],
            )
            return (resp.choices[0].message.content or "").strip()

        raw_ai = ""
        last_err: Exception | None = None
        models_to_try = [MODEL_NAME, *FALLBACK_MODELS]
        for model in models_to_try:
            data = payload
            for attempt in range(1, 4):
                try:
                    raw_ai = await _call_llm(model, data)
                    break
                except Exception as e:
                    last_err = e
                    status = getattr(e, "status_code", None)
                    print(
                        f"[LLM-RETRY] {target_url} ({model}) percobaan {attempt}/3 gagal: "
                        f"{type(e).__name__} {status or ''}".rstrip()
                    )
                    # 402/413/400: prompt terlalu mahal/panjang -> kirim versi lebih kecil.
                    if status in (400, 402, 413) and attempt < 3:
                        data = _compact_payload(payload, 0.5 if attempt == 1 else 0.25)
                    elif attempt < 3:
                        await asyncio.sleep(2 * attempt)
            if raw_ai:
                if model != MODEL_NAME:
                    print(f"[LLM] {target_url} memakai model cadangan: {model}")
                break

        if not raw_ai:
            Path(ss_path).unlink(missing_ok=True)
            err_text = f"{type(last_err).__name__}: {last_err}"[:300]
            await mark_url_status(conn, norm_url, "LLM_ERROR", f"LLM_ERROR[{MODEL_NAME}]: {err_text}")
            return
        if LLM_REFUSAL_RE.search(raw_ai):
            Path(ss_path).unlink(missing_ok=True)
            await mark_url_status(conn, norm_url, "LLM_REFUSAL", "MODEL_SAFETY_REFUSAL")
            print(f"[LLM_REFUSAL] {target_url} -> model menolak, URL disimpan untuk retry model uncensored.")
            return

        try:
            ai_res = _extract_json_safely(raw_ai)
        except (json.JSONDecodeError, ValueError) as e:
            Path(ss_path).unlink(missing_ok=True)
            await mark_url_status(conn, norm_url, "LLM_REFUSAL", f"INVALID_JSON: {e}")
            print(f"[LLM_REFUSAL] {target_url} -> respons bukan JSON valid, URL disimpan untuk retry.")
            return

        verdict = str(ai_res.get("verdict") or "").upper()
        conf = float(ai_res.get("confidence_score", 0))
        if verdict not in ACCEPTED_VERDICTS or conf < 0.85:
            Path(ss_path).unlink(missing_ok=True)
            await mark_url_status(conn, norm_url, "REJECTED", f"AI_REJECT_{verdict}_{conf}")
            return

        # Kategori final: pakai isian model bila valid, kalau tidak turunkan dari verdict.
        category = str(ai_res.get("category") or "").upper()
        if category not in CATEGORY_LABELS:
            category = VERDICT_TO_CATEGORY.get(verdict, "NONE")
        ai_res["category"] = category
        ai_res["verdict"] = verdict

        final_norm = normalize_url(final_url)
        source_row = conn.execute("SELECT source FROM urls WHERE norm_url = ?", (norm_url,)).fetchone()
        meta = _urlscan_meta.get(norm_url) or _urlscan_meta.get(final_norm) or {}
        valid_entry = {
            "timestamp": datetime.now().isoformat(),
            "http_status": 200,
            "source": source_row[0] if source_row else "unknown",
            "category": category,
            "initial_url": target_url,
            "final_landing_url": final_url,
            "screenshot_path": ss_path,
            "domain_age_days": meta.get("domain_age_days"),
            "asn": meta.get("asn"),
            "cloaking": cloak_signal,
            "forensics": {
                "summary": forensic_note,
                "obfuscation_score": forensic_features.get("obfuscation_score"),
                "script_entropy": forensic_features.get("script_entropy"),
                "hidden_links": (hidden.get("hiddenLinks") or [])[:20],
                "hidden_iframes": (hidden.get("iframes") or [])[:10],
                "unicode_obfuscation": invisible,
            },
            "llm_analysis": ai_res,
        }
        if not is_submittable_url(final_norm):
            Path(ss_path).unlink(missing_ok=True)
            await mark_url_status(conn, norm_url, "REJECTED", "NOT_SUBMITTABLE_URL")
            return
        gate_ok, gate_reason = pass_quality_gate(valid_entry)
        if not gate_ok:
            Path(ss_path).unlink(missing_ok=True)
            await mark_url_status(conn, norm_url, "REJECTED", f"QUALITY_GATE: {gate_reason}")
            return
        await append_valid_result(valid_entry)
        await mark_url_status(conn, norm_url, "VALID")
        if final_norm != norm_url:
            await enqueue_urls(conn, [final_url], source="landing_dedup")
            await mark_url_status(conn, final_norm, "VALID")

        new_mirrors, found_hubs = await pivot_mirrors(final_url, html_content, ai_res.get("mirror_domains") or [])
        added_mirrors = await enqueue_urls(conn, new_mirrors, source="pivot_mirror")
        added_hubs = await enqueue_urls(conn, found_hubs, source="bio_link_hub")
        print(
            f"[VALID +1] {target_url} -> {final_url} ({verdict} {int(conf*100)}%) "
            f"| +{added_mirrors} mirror, +{added_hubs} bio-hub!"
        )


# ================= WORKER PLAYWRIGHT PARALEL =================
def _find_chromium_executable() -> str | None:
    """Pakai build chromium lokal bila versi yang diharapkan Playwright belum terunduh."""
    env_path = os.getenv("PLAYWRIGHT_CHROMIUM_EXECUTABLE", "").strip()
    if env_path and Path(env_path).exists():
        return env_path
    roots = [
        Path(os.getenv("PLAYWRIGHT_BROWSERS_PATH", "")),
        Path.home() / "AppData" / "Local" / "ms-playwright",
        Path.home() / ".cache" / "ms-playwright",
    ]
    for root in roots:
        if not str(root) or not root.exists():
            continue
        for candidate in sorted(root.glob("chromium-*/chrome-win64/chrome.exe"), reverse=True):
            return str(candidate)
        for candidate in sorted(root.glob("chromium-*/chrome-linux/chrome"), reverse=True):
            return str(candidate)
    return None

async def launch_browser(p):
    try:
        return await p.chromium.launch(headless=True)
    except Exception as e:
        fallback = _find_chromium_executable()
        if not fallback:
            raise
        print(f"[ENGINE] Chromium bawaan Playwright tidak tersedia ({type(e).__name__}); pakai {fallback}")
        return await p.chromium.launch(headless=True, executable_path=fallback)

async def worker_loop(conn: sqlite3.Connection, llm_client: AsyncOpenAI):
    sem = asyncio.Semaphore(CONCURRENCY)
    processed = 0
    max_checks = int(RUNTIME.get("max_checks") or 0)
    async with async_playwright() as p:
        browser = await launch_browser(p)
        print(f"[ENGINE] Browser siap! Menjalankan {CONCURRENCY} pengecekan paralel...")
        try:
            while True:
                if max_checks and processed >= max_checks:
                    print(f"[ENGINE] Batas {max_checks} URL tercapai, worker berhenti.")
                    return
                limit = CONCURRENCY * 2
                if max_checks:
                    limit = min(limit, max_checks - processed)
                batch = await fetch_pending_batch(conn, limit=limit)
                if not batch:
                    await asyncio.sleep(5)
                    continue

                tasks = [
                    asyncio.create_task(
                        process_single_url(sem, browser, llm_client, conn, norm_u, raw_u, hint)
                    )
                    for norm_u, raw_u, hint in batch
                ]
                await asyncio.gather(*tasks)
                processed += len(batch)
        finally:
            await browser.close()


# ================= WARMUP TEST (PRE-HEAT SEBELUM FULL RUN) =================
async def test_llm_connection(llm_client: AsyncOpenAI) -> tuple[bool, str]:
    """Pastikan API LLM merespons dan mengembalikan JSON valid."""
    try:
        resp = await llm_client.chat.completions.create(
            model=MODEL_NAME,
            temperature=0,
            max_tokens=64,
            messages=[
                {"role": "system", "content": "Balas HANYA dengan objek JSON valid, tanpa markdown."},
                {"role": "user", "content": 'Kembalikan {"status": "ok", "test": true}'},
            ],
        )
        raw = (resp.choices[0].message.content or "").strip()
        _extract_json_safely(raw)
        return True, f"respons JSON valid: {raw[:120]}"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"

def _db_status_counts(conn: sqlite3.Connection) -> list[tuple[str, int]]:
    return conn.execute("SELECT status, COUNT(*) FROM urls GROUP BY status ORDER BY 2 DESC").fetchall()

async def run_warmup() -> int:
    """Warmup: tes LLM, isi antrean maks 10, proses 5 URL, laporkan artefak. Return exit code."""
    errors: list[str] = []
    print("=== WARMUP TEST: PRE-HEAT MESIN ===")

    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    base_url = os.getenv("OPENAI_BASE_URL", "").strip()
    print(f"[ENV] OPENAI_BASE_URL : {base_url or '(BELUM DISET)'}")
    print(f"[ENV] OPENAI_API_KEY  : {'(set)' if api_key else '(BELUM DISET)'}")
    print(f"[ENV] LLM_MODEL_NAME  : {MODEL_NAME}")

    conn = init_db()
    llm_client = None
    llm_ok = False
    if api_key and base_url:
        llm_client = AsyncOpenAI(api_key=api_key, base_url=base_url)
        llm_ok, llm_msg = await test_llm_connection(llm_client)
        print(f"[LLM TEST] {'OK' if llm_ok else 'GAGAL'} -> {llm_msg}")
        if not llm_ok:
            errors.append(f"LLM test gagal: {llm_msg}")
    else:
        errors.append("OPENAI_API_KEY / OPENAI_BASE_URL belum diset")
        print("[LLM TEST] DILEWATI -> environment variable belum lengkap.")

    # Sumber kandidat: targets.txt dulu, kalau kosong tarik crt.sh.
    manual_lines = []
    manual_path = Path(MANUAL_TARGETS_FILE)
    if manual_path.exists():
        manual_lines = [l.strip() for l in manual_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    if manual_lines:
        added = await enqueue_urls(conn, manual_lines[:10], source="targets.txt")
        print(f"[QUEUE] {added} target dari {MANUAL_TARGETS_FILE} dimasukkan (maks 10).")
    else:
        print("[QUEUE] targets.txt kosong, menarik 1 kloter crt.sh (maks 10 domain)...")
        await harvest_crt_sh(conn)
        overflow = conn.execute("SELECT COUNT(*) FROM urls WHERE status = 'PENDING'").fetchone()[0]
        print(f"[QUEUE] Antrean PENDING: {overflow} (proses warmup dibatasi 5 URL).")

    batch = await fetch_pending_batch(conn, limit=5)
    print(f"[QUEUE] {len(batch)} URL diambil untuk warmup.")

    async with async_playwright() as p:
        browser = await launch_browser(p)
        print("[BROWSER] Chromium berhasil diluncurkan.")
        try:
            probe = await browser.new_page()
            await probe.goto("https://example.com", timeout=25000)
            print(f"[BROWSER] Render tes OK, judul: {await probe.title()}")
            await probe.close()
        except Exception as e:
            errors.append(f"Browser smoke test gagal: {e}")
            print(f"[BROWSER] GAGAL render: {e}")

        if batch and llm_client:
            sem = asyncio.Semaphore(3)
            await asyncio.gather(
                *(process_single_url(sem, browser, llm_client, conn, n, r, h) for n, r, h in batch)
            )
        elif batch:
            print("[QUEUE] URL tidak diproses karena klien LLM belum siap.")
        await browser.close()

    print("\n=== LAPORAN WARMUP ===")
    print(f"Status LLM        : {'OK' if llm_ok else 'GAGAL/DILEWATI'}")
    for status, count in _db_status_counts(conn):
        print(f"SQLite {status:<18}: {count}")
    total = conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0]
    print(f"SQLite total baris : {total}")

    shots = list(Path(EVIDENCE_DIR).glob("*.jpg")) if Path(EVIDENCE_DIR).exists() else []
    print(f"Screenshot        : {len(shots)} file di {EVIDENCE_DIR}/")
    for artifact in (VALID_JSON_FILE, "triage_dashboard.html", "valid_findings_summary.csv", "source_statistics.csv"):
        exists = Path(artifact).exists()
        print(f"Artefak {artifact:<28}: {'ADA' if exists else 'BELUM ADA'}")

    if errors:
        print("\nERROR:")
        for err in errors:
            print(f"  - {err}")
    print("=== WARMUP SELESAI ===")
    return 1 if errors else 0

async def main():
    if not os.getenv("OPENAI_API_KEY") or not os.getenv("OPENAI_BASE_URL"):
        raise RuntimeError("Set dulu environment variable OPENAI_API_KEY dan OPENAI_BASE_URL dari panitia!")

    conn = init_db()
    if os.getenv("RETRY_LLM_REFUSALS", "").strip().lower() in {"1", "true", "yes"}:
        reset_count = await reset_llm_refusals(conn)
        print(f"[DB] {reset_count} URL berstatus LLM_REFUSAL dikembalikan ke PENDING.")
    llm_client = AsyncOpenAI(
        api_key=os.getenv("OPENAI_API_KEY"),
        base_url=os.getenv("OPENAI_BASE_URL"),
    )

    print("=== MESIN OTOMATIS BERANTAS WEB ILEGAL AKTIF ===")
    print(f"Model AI: {MODEL_NAME} | Concurrency: {CONCURRENCY} tab paralel")
    load_trustpositif()
    background = [csv_export_loop()]
    if SOURCE_FLAGS.get("crt_sh", True) or SOURCE_FLAGS.get("targets", True):
        background.append(discovery_loop(conn))
    if SOURCE_FLAGS.get("google_cse", True):
        background.append(cse_discovery_loop(conn))
    if SOURCE_FLAGS.get("search", True):
        background.append(search_discovery_loop(conn))
    if SOURCE_FLAGS.get("urlscan", True):
        background.append(urlscan_discovery_loop(conn))
    if RUNTIME.get("revalidate", True):
        background.append(revalidate_loop())

    tasks = [asyncio.create_task(coro) for coro in background]
    worker = asyncio.create_task(worker_loop(conn, llm_client))
    tasks.append(worker)
    # Worker selesai (batas max_checks / browser tutup) -> seluruh engine berhenti.
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)
    for task in done:
        if task.exception():
            raise task.exception()
    print("[ENGINE] Selesai. Artefak siap di dashboard.")


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--warmup" in args:
        sys.exit(asyncio.run(run_warmup()))
    if "--engine" in args:
        idx = args.index("--engine")
        cfg_path = args[idx + 1] if len(args) > idx + 1 else ""
        if cfg_path:
            load_engine_config(cfg_path)
        asyncio.run(main())
    elif "--cli" in args:
        asyncio.run(main())
    else:
        # Default: buka panel kontrol di browser (pilih model -> Execute).
        from web_ui import serve
        serve()