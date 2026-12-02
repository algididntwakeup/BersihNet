import csv
import json
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urlunparse

DB_FILE = "hackathon_state.db"

# Label kategori sesuai laporan riset (A-E).
CATEGORY_NAMES = {
    "A_JUDOL": "A. Domain judol utama",
    "B_MIRROR": "B. Mirror & link alternatif",
    "C_FREE_HOST": "C. Hosting gratis",
    "D_INJECTED_SITE": "D. Situs sah tersusupi",
    "E_PHISHING": "E. Phishing / scam / pinjol",
    "NONE": "Bukan pelanggaran",
}
VERDICT_CATEGORY = {
    "JUDOL": "A_JUDOL",
    "MIRROR": "B_MIRROR",
    "FREE_HOST": "C_FREE_HOST",
    "INJECTED_SITE": "D_INJECTED_SITE",
    "PHISHING": "E_PHISHING",
    "SCAM_PINJOL": "E_PHISHING",
}
VALID_JSON_FILE = "valid_results.json"
OUT_FINDINGS_CSV = "valid_findings_summary.csv"
OUT_STATS_CSV = "source_statistics.csv"


def normalize_url(raw_url: str) -> str:
    """Menyamakan format URL dengan skema normalisasi di main_runner.py."""
    u = raw_url.strip()
    if not u:
        return ""
    if not u.startswith(("http://", "https://")):
        u = f"https://{u}"
    parsed = urlparse(u)
    netloc = parsed.netloc.lower().removeprefix("www.")
    path = parsed.path.rstrip("/")
    return urlunparse(("https", netloc, path, "", "", ""))


def load_sqlite_metadata(db_path: str) -> tuple[dict[str, dict], list[dict]]:
    """
    Mengambil peta sumber (source) per norm_url serta menghitung statistik
    agregat langsung dari tabel urls di SQLite.
    """
    path = Path(db_path)
    if not path.exists():
        print(f"[WARN] Database {db_path} tidak ditemukan. Statistik sumber akan memakai fallback.")
        return {}, []

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row

    url_meta_map: dict[str, dict] = {}
    rows = conn.execute(
        "SELECT norm_url, raw_url, source, status, reject_reason, updated_at FROM urls"
    ).fetchall()

    source_breakdown: dict[str, Counter] = defaultdict(Counter)
    reject_reasons = Counter()

    for r in rows:
        norm = r["norm_url"]
        src = r["source"] or "unknown"
        st = r["status"] or "UNKNOWN"

        url_meta_map[norm] = {
            "source": src,
            "status": st,
            "updated_at": r["updated_at"],
        }
        source_breakdown[src][st] += 1
        source_breakdown[src]["TOTAL"] += 1

        if st == "REJECTED" and r["reject_reason"]:
            # Kelompokkan alasan penolakan utama
            reason_prefix = r["reject_reason"].split(":")[0].strip()
            reject_reasons[reason_prefix] += 1

    conn.close()

    stats_rows = []
    for src, counts in sorted(source_breakdown.items(), key=lambda x: x[1]["VALID"], reverse=True):
        total = counts["TOTAL"]
        valid = counts["VALID"]
        rejected = counts["REJECTED"]
        pending = counts["PENDING"] + counts["PROCESSING"]
        evaluated = valid + rejected
        win_rate = round((valid / evaluated) * 100, 2) if evaluated > 0 else 0.0

        stats_rows.append(
            {
                "Sumber_Temuan": src,
                "Total_Antrean": total,
                "Valid": valid,
                "Ditolak_Gate": rejected,
                "Menunggu_Cek": pending,
                "Rasio_Valid_Persen": win_rate,
            }
        )

    if reject_reasons:
        print("\n--- TOP 5 ALASAN PENOLAKAN OTOMATIS (QUALITY GATE) ---")
        for reason, cnt in reject_reasons.most_common(5):
            print(f"  • {reason:<32}: {cnt} URL")

    return url_meta_map, stats_rows


def export_to_csv():
    json_path = Path(VALID_JSON_FILE)
    if not json_path.exists():
        raise FileNotFoundError(
            f"File {VALID_JSON_FILE} belum ditemukan. Pastikan main_runner.py sudah menemukan minimal 1 entri Valid."
        )

    raw_entries = json.loads(json_path.read_text(encoding="utf-8"))
    if isinstance(raw_entries, dict):
        raw_entries = raw_entries.get("results", [])

    url_meta_map, sqlite_stats = load_sqlite_metadata(DB_FILE)

    exported_rows = []
    seen_landings = set()
    json_source_counter = Counter()
    verdict_counter = Counter()
    category_counter = Counter()

    for item in raw_entries:
        initial_url = str(item.get("initial_url", "")).strip()
        final_url = str(item.get("final_landing_url", initial_url)).strip()
        norm_init = normalize_url(initial_url)
        norm_final = normalize_url(final_url)

        # Hindari duplikasi baris jika ada entri ganda di JSON
        dedup_key = norm_final or norm_init
        if dedup_key in seen_landings:
            continue
        seen_landings.add(dedup_key)

        # Cari asal sumber temuan dari SQLite (cek initial_url dulu, lalu final_url)
        meta = url_meta_map.get(norm_init) or url_meta_map.get(norm_final) or {}
        source_name = meta.get("source", "manual_or_legacy")

        ai = item.get("llm_analysis") or {}
        verdict = str(ai.get("verdict", "JUDOL")).upper()
        category = str(ai.get("category") or item.get("category") or "").upper()
        if category not in CATEGORY_NAMES:
            category = VERDICT_CATEGORY.get(verdict, "")
        category_label = CATEGORY_NAMES.get(category, verdict)
        conf_pct = round(float(ai.get("confidence_score", 0)) * 100, 1)
        redirect_mech = str(ai.get("redirect_mechanism", "-")).replace("\n", " ").strip()
        artifacts = " | ".join(ai.get("payment_or_cs_artifacts") or [])
        mirrors = " | ".join(ai.get("mirror_domains") or [])
        note = str(ai.get("committee_report_note", "")).replace("\n", " ").strip()
        ss_path = str(item.get("screenshot_path", ""))

        json_source_counter[source_name] += 1
        verdict_counter[verdict] += 1
        category_counter[category_label] += 1

        exported_rows.append(
            {
                "No": len(exported_rows) + 1,
                "Waktu_Temuan": item.get("timestamp", meta.get("updated_at", "")),
                "Sumber_Temuan": source_name,
                "Kategori_Riset": category_label,
                "Kategori_Verdict": verdict,
                "Confidence_Persen": conf_pct,
                "URL_Awal": initial_url,
                "URL_Landing_Akhir": final_url,
                "HTTP_Status": item.get("http_status", 200),
                "Mekanisme_Redirect": redirect_mech,
                "Artefak_Pembayaran_CS": artifacts or "-",
                "Domain_Mirror_Terdeteksi": mirrors or "-",
                "Path_Screenshot": ss_path,
                "Catatan_Laporan_Panitia": note,
            }
        )

    # 1. Tulis CSV Detail Temuan Valid (UTF-8 BOM agar Excel langsung memisahkan kolom dengan rapi)
    if exported_rows:
        with open(OUT_FINDINGS_CSV, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=list(exported_rows[0].keys()))
            writer.writeheader()
            writer.writerows(exported_rows)

    # 2. Tulis CSV Statistik Sumber Temuan
    if not sqlite_stats:
        sqlite_stats = [
            {
                "Sumber_Temuan": src,
                "Total_Antrean": cnt,
                "Valid": cnt,
                "Ditolak_Gate": 0,
                "Menunggu_Cek": 0,
                "Rasio_Valid_Persen": 100.0,
            }
            for src, cnt in json_source_counter.most_common()
        ]

    with open(OUT_STATS_CSV, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(sqlite_stats[0].keys()))
        writer.writeheader()
        writer.writerows(sqlite_stats)

    # Cetak Ringkasan Statistik ke Terminal
    print("\n========================================================")
    print(f"RINGKASAN EKSPOR TEMUAN VALID ({datetime.now().strftime('%d %b %Y %H:%M WIB')})")
    print("========================================================")
    print(f"Total Entri Valid Siap Submit : {len(exported_rows)} entri")
    print("\nSebaran Kategori Pelanggaran:")
    if category_counter:
        print("\nSebaran Kategori Riset (A-E):")
        for label, cnt in category_counter.most_common():
            print(f"  • {label:<30}: {cnt} entri")

    for v, cnt in verdict_counter.most_common():
        print(f"  • {v:<18}: {cnt} entri")

    print("\nStatistik Performa Per Sumber Temuan:")
    print(f"  {'Sumber':<20} | {'Total':>6} | {'Valid':>6} | {'Ditolak':>7} | {'Pending':>7} | {'Win Rate':>8}")
    print("  " + "-" * 68)
    for row in sqlite_stats:
        print(
            f"  {row['Sumber_Temuan']:<20} | {row['Total_Antrean']:>6} | {row['Valid']:>6} | "
            f"{row['Ditolak_Gate']:>7} | {row['Menunggu_Cek']:>7} | {row['Rasio_Valid_Persen']:>7.1f}%"
        )

    print("\nFile CSV berhasil dibuat:")
    print(f"  1. {Path(OUT_FINDINGS_CSV).resolve()}")
    print(f"  2. {Path(OUT_STATS_CSV).resolve()}")


if __name__ == "__main__":
    export_to_csv()