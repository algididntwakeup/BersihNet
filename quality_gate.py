import json
from pathlib import Path
from urllib.parse import urlparse, urlunparse


def normalize_url(raw_url: str) -> str:
    """
    Sama dengan normalizer validator panitia: host lowercase + path tanpa slash akhir,
    query/fragment dibuang. Path dipertahankan karena panitia mencatat host + path
    (a.situs.com, situs.com/x dihitung sebagai link berbeda).
    """
    parsed = urlparse(raw_url.strip())
    scheme = "https"
    netloc = parsed.netloc.lower().removeprefix("www.")
    path = parsed.path.rstrip("/")
    return urlunparse((scheme, netloc, path, "", "", ""))


def pass_quality_gate(
    result: dict,
    submitted_history_file: str = "submitted_urls.json",
    min_confidence: float = 0.85,
    min_screenshot_bytes: int = 12_000,
) -> tuple[bool, str]:
    """
    Memastikan entri memenuhi 100% syarat teknis panitia sebelum masuk antrean submit.
    Mengembalikan (True, 'OK') jika layak submit, atau (False, alasan) jika ditolak gate.
    """
    # 1. Wajib HTTP 200 OK
    if result.get("http_status") != 200:
        return False, f"Status HTTP bukan 200 ({result.get('http_status')})"

    # 2. Cek bukti screenshot fisik & ukuran minimal (hindari blank/CAPTCHA screen)
    ss_path = result.get("screenshot_path")
    if not ss_path or not Path(ss_path).exists():
        return False, "File screenshot bukti tidak ditemukan"
    if Path(ss_path).stat().st_size < min_screenshot_bytes:
        return False, f"Ukuran screenshot terlalu kecil (<{min_screenshot_bytes // 1000}KB, indikasi blank/CAPTCHA)"

    # 3. Cek hasil analisis AI
    ai = result.get("llm_analysis") or {}
    if str(ai.get("verdict") or "").upper() not in {
        "JUDOL", "MIRROR", "FREE_HOST", "INJECTED_SITE", "PHISHING", "SCAM_PINJOL"
    }:
        return False, f"Verdict bukan target ilegal ({ai.get('verdict')})"
    if float(ai.get("confidence_score", 0)) < min_confidence:
        return False, f"Confidence score terlalu rendah ({ai.get('confidence_score')})"

    # 4. Wajib punya bukti artefak atau ringkasan teknis yang jelas
    artifacts = ai.get("payment_or_cs_artifacts") or []
    mirrors = ai.get("mirror_domains") or []
    note = (ai.get("committee_report_note") or "").strip()
    # Kategori D: bukti utamanya tautan/teks yang disembunyikan CSS, bukan rekening.
    forensics = result.get("forensics") or {}
    hidden_links = forensics.get("hidden_links") or []
    hidden_evidence = bool(hidden_links) or bool(forensics.get("hidden_iframes"))
    if not note or (len(artifacts) == 0 and len(mirrors) == 0 and not hidden_evidence):
        return False, "Artefak pembayaran/CS/mirror kosong, bukti kurang kuat"

    # 5. Cek duplikasi terhadap riwayat entri yang sudah pernah disubmit
    history_path = Path(submitted_history_file)
    submitted_set = set()
    if history_path.exists():
        submitted_set = set(json.loads(history_path.read_text(encoding="utf-8")))

    norm_initial = normalize_url(result.get("initial_url", ""))
    norm_final = normalize_url(result.get("final_landing_url", ""))

    if norm_initial in submitted_set or norm_final in submitted_set:
        return False, "Duplikat: domain sudah pernah tercatat sebelumnya"

    # Catat ke riwayat agar tidak terproses ulang
    submitted_set.update([norm_initial, norm_final])
    history_path.write_text(json.dumps(sorted(submitted_set), indent=2), encoding="utf-8")

    return True, "READY_TO_SUBMIT"