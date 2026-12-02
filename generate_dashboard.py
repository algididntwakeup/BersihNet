import html
import json
import webbrowser
from datetime import datetime
from pathlib import Path


def format_committee_report(item: dict) -> str:
    """Menyusun teks laporan siap paste sesuai standar bukti panitia."""
    ai = item.get("llm_analysis") or {}
    verdict = ai.get("verdict", "JUDOL")
    category = ai.get("category", "")
    initial_url = item.get("initial_url", "-")
    final_url = item.get("final_landing_url", initial_url)
    http_status = item.get("http_status", 200)
    note = (ai.get("committee_report_note") or "").strip()

    artifacts = ai.get("payment_or_cs_artifacts") or []
    mirrors = ai.get("mirror_domains") or []

    extra_details = []
    if artifacts:
        extra_details.append(f"Artefak pembayaran/CS: {', '.join(artifacts[:5])}")
    if mirrors:
        extra_details.append(f"Domain mirror: {', '.join(mirrors[:5])}")

    detail_suffix = f" ({'; '.join(extra_details)})" if extra_details else ""

    return (
        f"Kategori      : {verdict}\n"
        f"URL Awal      : {initial_url}\n"
        f"URL Landing   : {final_url} (HTTP {http_status} OK)\n"
        f"Bukti Teknis  : {note}{detail_suffix}"
    )


def build_html_dashboard(
    json_path: str = "valid_results.json",
    output_html: str = "triage_dashboard.html",
) -> Path:
    source_file = Path(json_path)
    if not source_file.exists():
        raise FileNotFoundError(f"File {json_path} belum ditemukan. Jalankan checker.py terlebih dahulu.")

    raw_data = json.loads(source_file.read_text(encoding="utf-8"))
    # Mendukung format list langsung maupun dict {"results": [...]}
    entries = raw_data if isinstance(raw_data, list) else raw_data.get("results", [])

    cards_html = []
    for idx, item in enumerate(entries):
        ai = item.get("llm_analysis") or {}
        verdict = html.escape(str(ai.get("verdict", "JUDOL")))
        confidence = int(float(ai.get("confidence_score", 0)) * 100)
        initial_url = str(item.get("initial_url", ""))
        final_url = str(item.get("final_landing_url", initial_url))
        http_status = html.escape(str(item.get("http_status", 200)))

        raw_ss = str(item.get("screenshot_path") or "")
        # Ubah backslash Windows menjadi forward slash agar valid di tag <img>
        web_ss_path = html.escape(raw_ss.replace("\\", "/"))
        abs_ss_path = html.escape(str(Path(raw_ss).resolve())) if raw_ss else ""

        report_text = html.escape(format_committee_report(item))
        safe_final_url = html.escape(final_url)
        safe_initial_url = html.escape(initial_url)
        card_id = f"entry-{idx}-{abs(hash(final_url)) % 100000}"

        initial_btn_html = ""
        if initial_url and initial_url != final_url:
            initial_btn_html = f"""
            <button class="btn btn-secondary" onclick="copyFromEl('init-url-{idx}', 'URL Awal tersalin!')">
                Copy URL Awal
            </button>
            <input type="hidden" id="init-url-{idx}" value="{safe_initial_url}">
            """

        cards_html.append(
            f"""
            <div class="card" id="{card_id}" data-key="{safe_final_url}">
                <div class="card-media">
                    <a href="{web_ss_path}" target="_blank" title="Klik untuk buka screenshot penuh">
                        <img src="{web_ss_path}" alt="Bukti {safe_final_url}" loading="lazy">
                    </a>
                    <span class="badge badge-{verdict.lower()}">{verdict} • {confidence}%</span>
                    <span class="status-pill">HTTP {http_status}</span>
                </div>

                <div class="card-body">
                    <div class="card-header-row">
                        <label class="done-toggle">
                            <input type="checkbox" class="submit-check" onchange="toggleDone('{safe_final_url}', this)">
                            <span>Sudah Disubmit ke Portal</span>
                        </label>
                    </div>

                    <div class="field-group">
                        <label>URL Landing Utama</label>
                        <div class="input-row">
                            <input type="text" id="url-{idx}" value="{safe_final_url}" readonly>
                            <button class="btn btn-primary" onclick="copyFromEl('url-{idx}', 'URL Landing tersalin!')">
                                Copy URL
                            </button>
                            {initial_btn_html}
                        </div>
                    </div>

                    <div class="field-group">
                        <label>Path File Screenshot (Paste di dialog upload file)</label>
                        <div class="input-row">
                            <input type="text" id="ss-{idx}" value="{abs_ss_path}" readonly>
                            <button class="btn btn-secondary" onclick="copyFromEl('ss-{idx}', 'Path screenshot tersalin!')">
                                Copy Path Gambar
                            </button>
                        </div>
                    </div>

                    <div class="field-group">
                        <label>Catatan Laporan Siap Paste</label>
                        <textarea id="note-{idx}" rows="4" readonly>{report_text}</textarea>
                        <div class="action-bar">
                            <button class="btn btn-accent" onclick="copyFromEl('note-{idx}', 'Catatan laporan tersalin!')">
                                Copy Catatan Laporan
                            </button>
                            <a class="btn btn-ghost" href="{safe_final_url}" target="_blank" rel="noopener noreferrer">
                                Buka Situs ↗
                            </a>
                        </div>
                    </div>
                </div>
            </div>
            """
        )

    generated_time = datetime.now().strftime("%d %b %Y %H:%M:%S WIB")
    all_cards = "\n".join(cards_html) if cards_html else "<p class='empty'>Belum ada entri valid di valid_results.json.</p>"

    page_html = f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Rapid Submit Triage — Hackathon Berantas Web Ilegal</title>
<style>
  :root {{
    --bg: #0f1115;
    --card: #181b22;
    --border: #2a2f3a;
    --text: #e6e8ee;
    --muted: #9aa1b2;
    --primary: #2563eb;
    --accent: #f97316;
    --success: #16a34a;
  }}
  * {{ box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }}
  body {{ margin: 0; background: var(--bg); color: var(--text); padding: 20px; }}
  .topbar {{
    position: sticky; top: 0; z-index: 50; background: rgba(15,17,21,0.95);
    backdrop-filter: blur(8px); border-bottom: 1px solid var(--border);
    padding: 14px 20px; margin: -20px -20px 24px -20px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
  }}
  .topbar h1 {{ margin: 0; font-size: 18px; }}
  .topbar small {{ color: var(--muted); display: block; margin-top: 2px; }}
  .stats {{ display: flex; gap: 14px; align-items: center; font-size: 14px; }}
  .stat-box {{ background: var(--card); border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(560px, 1fr)); gap: 20px; }}
  .card {{
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    overflow: hidden; display: flex; flex-direction: column; transition: opacity 0.2s;
  }}
  .card.is-done {{ opacity: 0.45; border-color: var(--success); }}
  body.hide-done .card.is-done {{ display: none; }}
  .card-media {{ position: relative; height: 260px; background: #090a0d; border-bottom: 1px solid var(--border); overflow: hidden; }}
  .card-media img {{ width: 100%; height: 100%; object-fit: cover; object-position: top center; display: block; }}
  .badge {{
    position: absolute; top: 10px; left: 10px; padding: 4px 10px; border-radius: 6px;
    font-size: 12px; font-weight: 700; background: #dc2626; color: #fff;
  }}
  .badge-injected_site {{ background: #d97706; }}
  .badge-phishing {{ background: #7c3aed; }}
  .status-pill {{
    position: absolute; top: 10px; right: 10px; padding: 4px 8px; border-radius: 6px;
    font-size: 11px; font-weight: 600; background: rgba(22,163,74,0.9); color: #fff;
  }}
  .card-body {{ padding: 16px; display: flex; flex-direction: column; gap: 12px; }}
  .card-header-row {{ display: flex; justify-content: space-between; align-items: center; }}
  .done-toggle {{ display: flex; align-items: center; gap: 8px; cursor: pointer; font-weight: 600; font-size: 14px; color: #4ade80; }}
  .done-toggle input {{ width: 18px; height: 18px; accent-color: var(--success); cursor: pointer; }}
  .field-group label {{ display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }}
  .input-row {{ display: flex; gap: 8px; }}
  input[type="text"], textarea {{
    width: 100%; background: #0f1115; border: 1px solid var(--border); color: var(--text);
    border-radius: 8px; padding: 8px 10px; font-size: 13px; font-family: ui-monospace, monospace;
  }}
  textarea {{ resize: vertical; line-height: 1.4; }}
  .action-bar {{ display: flex; justify-content: space-between; align-items: center; margin-top: 8px; gap: 8px; }}
  .btn {{
    border: none; border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 600;
    cursor: pointer; white-space: nowrap; text-decoration: none; display: inline-flex; align-items: center;
  }}
  .btn-primary {{ background: var(--primary); color: #fff; }}
  .btn-accent {{ background: var(--accent); color: #fff; flex: 1; justify-content: center; }}
  .btn-secondary {{ background: #2b313e; color: var(--text); }}
  .btn-ghost {{ background: transparent; border: 1px solid var(--border); color: var(--muted); }}
  .btn:hover {{ filter: brightness(1.12); }}
  #toast {{
    position: fixed; bottom: 24px; right: 24px; background: var(--success); color: #fff;
    padding: 10px 18px; border-radius: 8px; font-weight: 600; font-size: 14px;
    opacity: 0; transform: translateY(10px); transition: all 0.2s; pointer-events: none; z-index: 100;
  }}
  #toast.show {{ opacity: 1; transform: translateY(0); }}
</style>
</head>
<body>

<div class="topbar">
  <div>
    <h1>Rapid Submit Dashboard — Web Ilegal</h1>
    <small>Diperbarui: {generated_time} • Klik gambar untuk preview full-page</small>
  </div>
  <div class="stats">
    <div class="stat-box">Total: <strong id="total-count">{len(entries)}</strong></div>
    <div class="stat-box">Sudah Submit: <strong id="done-count">0</strong></div>
    <label class="stat-box" style="cursor:pointer;">
      <input type="checkbox" id="filter-hide-done" onchange="document.body.classList.toggle('hide-done', this.checked)">
      Sembunyikan yang sudah submit
    </label>
  </div>
</div>

<div class="grid">
  {all_cards}
</div>

<div id="toast">Tersalin!</div>

<script>
  const STORAGE_KEY = 'hackathon_submitted_urls_v1';

  function getSubmittedSet() {{
    try {{
      return new Set(JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]'));
    }} catch {{
      return new Set();
    }}
  }}

  function saveSubmittedSet(setObj) {{
    localStorage.setItem(STORAGE_KEY, JSON.stringify([...setObj]));
  }}

  function showToast(msg) {{
    const toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.classList.add('show');
    clearTimeout(window._toastTimer);
    window._toastTimer = setTimeout(() => toast.classList.remove('show'), 1800);
  }}

  function copyFromEl(elementId, message) {{
    const el = document.getElementById(elementId);
    if (!el) return;
    navigator.clipboard.writeText(el.value).then(() => showToast(message));
  }}

  function refreshState() {{
    const submitted = getSubmittedSet();
    let doneCount = 0;
    document.querySelectorAll('.card').forEach(card => {{
      const urlKey = card.getAttribute('data-key');
      const checkbox = card.querySelector('.submit-check');
      const isDone = submitted.has(urlKey);
      checkbox.checked = isDone;
      card.classList.toggle('is-done', isDone);
      if (isDone) doneCount++;
    }});
    document.getElementById('done-count').textContent = doneCount;
  }}

  function toggleDone(urlKey, checkbox) {{
    const submitted = getSubmittedSet();
    if (checkbox.checked) {{
      submitted.add(urlKey);
    }} else {{
      submitted.delete(urlKey);
    }}
    saveSubmittedSet(submitted);
    refreshState();
  }}

  refreshState();
</script>
</body>
</html>
"""

    out_path = Path(output_html)
    out_path.write_text(page_html, encoding="utf-8")
    return out_path.resolve()


if __name__ == "__main__":
    html_file = build_html_dashboard()
    print(f"[OK] Dashboard dibuat di: {html_file}")
    webbrowser.open(html_file.as_uri())