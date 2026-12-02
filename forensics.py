"""
forensics.py — Analisis forensik HTML/teks untuk menaikkan akurasi deteksi.

Tiga teknik diadaptasi dari proyek publik yang sudah terbukti:
1. Skeleton folding Unicode (INFOKOM-KI/yara_check_homoglyph, UTS#39) — kata yang
   disamarkan dengan homoglyph/zero-width/fullwidth dikembalikan ke ASCII supaya
   pencocokan kata kunci tidak bisa diakali: "ƽıΟｔ" -> "slot", "𝗌𝗅𝗈𝗍" -> "slot".
2. Deteksi tautan tersembunyi CSS (edouardproust/blackhat-seo-scanner) — SEO spam judol
   disembunyikan dari pengunjung tetapi terbaca crawler; innerText TIDAK melihatnya.
3. Ekstraksi fitur kode (Gar07/JudolHunter) — Shannon entropy, panjang string terpanjang,
   rasio base64/hex, dan pola obfuscation sebagai sinyal deterministik tanpa biaya LLM.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter

# ---------------------------------------------------------------------------
# 1. Deobfuscation Unicode
# ---------------------------------------------------------------------------

# Karakter tak terlihat yang dipakai menyisipkan kata kunci agar lolos filter string.
INVISIBLE_CHARS = {
    0x00AD,  # soft hyphen
    0x034F,  # combining grapheme joiner
    0x061C,  # arabic letter mark
    0x115F, 0x1160, 0x3164, 0xFFA0,
    0x17B4, 0x17B5,
    0x180B, 0x180C, 0x180D, 0x180E,
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,  # zero-width + LRM/RLM
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,  # bidi override (Trojan Source)
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,
    0xFEFF,  # BOM / zero-width no-break space
    0xFFF9, 0xFFFA, 0xFFFB,
}
BIDI_OVERRIDE_CHARS = {0x202A, 0x202B, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}

# Huruf non-Latin yang secara visual identik dengan huruf Latin.
# NFKC sudah menangani fullwidth (ｓｌｏｔ) dan Mathematical Alphanumeric (𝗌𝗅𝗈𝗍),
# tetapi TIDAK menyentuh Cyrillic/Greek/Armenian, jadi tabel ini melengkapinya.
CONFUSABLES = {
    # Cyrillic kecil
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i",
    "ј": "j", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "ғ": "f",
    "г": "r", "ԍ": "g", "п": "n", "ь": "b", "ԍ": "g",
    "ց": "g", "օ": "o", "ս": "u", "ո": "n", "ց": "g",
    # Cyrillic besar
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o",
    "Р": "p", "С": "c", "Т": "t", "У": "y", "Х": "x", "Ѕ": "s", "І": "i",
    "Ј": "j", "Һ": "h", "Ԛ": "q", "Ԝ": "w",
    # Greek kecil
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "ϲ": "c", "ς": "c",
    "ϳ": "j", "ɡ": "g",
    # Greek besar
    "Α": "a", "Β": "b", "Ε": "e", "Ζ": "z", "Η": "h", "Ι": "i", "Κ": "k",
    "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x",
    # Latin extended / simbol mirip huruf
    "ı": "i", "ɑ": "a", "ʋ": "u", "ƽ": "s", "ƍ": "g", "ɯ": "w", "×": "x",
    "ĸ": "k", "ɴ": "n", "ʀ": "r", "ᴠ": "v", "ᴡ": "w", "ᴢ": "z", "ᴏ": "o",
    "ⅼ": "l", "ℓ": "l", "ℊ": "g", "ⅰ": "i", "Ⅰ": "i", "Ⅴ": "v", "Ⅹ": "x",
    "０": "0", "１": "1", "２": "2", "３": "3", "４": "4",
    "５": "5", "６": "6", "７": "7", "８": "8", "９": "9",
}
_CONFUSABLE_TABLE = str.maketrans(CONFUSABLES)


def invisible_stats(text: str) -> dict:
    """Hitung karakter tak terlihat; dipakai sebagai bukti niat menyamarkan."""
    zero_width = bidi = 0
    for ch in text:
        cp = ord(ch)
        if cp in BIDI_OVERRIDE_CHARS:
            bidi += 1
        elif cp in INVISIBLE_CHARS or unicodedata.category(ch) in ("Cf", "Cc"):
            zero_width += 1
    return {"zero_width": zero_width, "bidi_override": bidi}


def deobfuscate(text: str) -> str:
    """
    Normalisasi teks agar kata kunci tetap terbaca walau disamarkan:
    NFKC -> buang karakter tak terlihat -> buang combining mark -> petakan homoglyph.
    Hasil selalu huruf kecil ASCII-ish sehingga aman untuk regex kata kunci.
    """
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if ord(ch) not in INVISIBLE_CHARS)
    # Buang diakritik (j\u0301udi -> judi) tapi pertahankan huruf dasar.
    text = "".join(ch for ch in unicodedata.normalize("NFD", text)
                   if unicodedata.category(ch) not in ("Mn", "Mc", "Me"))
    text = unicodedata.normalize("NFC", text)
    text = text.translate(_CONFUSABLE_TABLE)
    return text.lower()


def keyword_variants(text: str) -> tuple[str, str]:
    """
    Dua bentuk teks untuk pencocokan kata kunci. Penyamaran populer memakai
    dotless-i (ı) sebagai pengganti huruf 'l' ("ƽıΟｔ" = "slot"), sehingga
    varian kedua menukar i->l. Bersifat aditif: hanya menambah recall.
    """
    return text, text.replace("i", "l")


def is_disguised_word(token: str) -> bool:
    """True bila token mencampur huruf Latin dengan glyph non-ASCII (indikasi penyamaran)."""
    has_ascii = any("a" <= c.lower() <= "z" for c in token)
    has_foreign = any(ord(c) > 0x7F and c.isalpha() for c in token)
    return has_ascii and has_foreign


# ---------------------------------------------------------------------------
# 2. Deteksi elemen tersembunyi (CSS cloaking / SEO spam injection)
# ---------------------------------------------------------------------------

# Class/id yang lazim dipakai UI sah untuk menyembunyikan elemen; jangan dianggap injeksi.
_LEGIT_HIDDEN_RE = re.compile(
    r"(cookie|consent|gdpr|modal|popup|lightbox|dropdown|offcanvas|off-canvas|drawer|"
    r"accordion|collapse|tab-pane|carousel|swiper|slick|tooltip|toast|alert|banner|"
    r"nav|menu|search|lang|translate|skip-link|sr-only|screen-reader|visually-hidden|"
    r"preloader|loader|spinner|hidden-xs|hidden-sm|d-none|no-js|fallback)",
    re.IGNORECASE,
)

HIDDEN_SCAN_JS = r"""() => {
    const LEGIT = /(cookie|consent|gdpr|modal|popup|lightbox|dropdown|offcanvas|off-canvas|drawer|accordion|collapse|tab-pane|carousel|swiper|slick|tooltip|toast|alert|banner|nav|menu|search|lang|translate|skip-link|sr-only|screen-reader|visually-hidden|preloader|loader|spinner|hidden-xs|hidden-sm|d-none|no-js|fallback)/i;

    const sig = (el) => {
        const idc = ((el.id || '') + ' ' + (typeof el.className === 'string' ? el.className : '')).trim();
        return idc;
    };

    const hideReason = (el) => {
        let n = el;
        for (let i = 0; i < 6 && n && n.nodeType === 1; i++, n = n.parentElement) {
            if (LEGIT.test(sig(n))) return null;               // UI sah, lewati
            if (n.hasAttribute('hidden')) return 'hidden-attr';
            const st = (n.getAttribute('style') || '').toLowerCase().replace(/\s+/g, '');
            if (!st) continue;
            if (st.includes('display:none')) return 'display:none';
            if (st.includes('visibility:hidden')) return 'visibility:hidden';
            if (/opacity:0(?![.\d])/.test(st)) return 'opacity:0';
            if (st.includes('font-size:0')) return 'font-size:0';
            const h = st.match(/height:([\d.]+)px/);
            if (h && parseFloat(h[1]) < 5 && st.includes('overflow:hidden')) return 'height<5px+overflow:hidden';
            const l = st.match(/left:(-?\d{4,})px/);
            const t = st.match(/top:(-?\d{4,})px/);
            if ((l && Math.abs(parseFloat(l[1])) > 3000) || (t && Math.abs(parseFloat(t[1])) > 3000)) return 'offscreen';
        }
        return null;
    };

    const hiddenLinks = [];
    const seen = new Set();
    for (const a of document.querySelectorAll('a[href]')) {
        const href = a.getAttribute('href') || '';
        if (!/^https?:\/\//i.test(href) && !href.startsWith('//')) continue;
        const reason = hideReason(a);
        if (!reason) continue;
        const key = href + '|' + reason;
        if (seen.has(key)) continue;
        seen.add(key);
        hiddenLinks.push({ href: href.slice(0, 300), text: (a.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 120), reason });
        if (hiddenLinks.length >= 60) break;
    }

    // Teks tersembunyi yang panjang = ciri keyword stuffing untuk crawler.
    let hiddenText = '';
    const hiddenCount = hiddenLinks.length;
    for (const el of document.querySelectorAll('div,span,p,section,article,ul,li,table,td')) {
        const txt = (el.textContent || '').replace(/\s+/g, ' ').trim();
        if (txt.length < 80) continue;
        const reason = hideReason(el);
        if (!reason) continue;
        hiddenText += ' [' + reason + '] ' + txt.slice(0, 400);
        if (hiddenText.length > 1500) break;
    }

    const iframes = [];
    for (const f of document.querySelectorAll('iframe')) {
        const st = (f.getAttribute('style') || '').toLowerCase().replace(/\s+/g, '');
        const w = f.getAttribute('width') || '';
        const h = f.getAttribute('height') || '';
        let reason = null;
        if (f.hasAttribute('hidden') || st.includes('display:none')) reason = 'display:none';
        else if (w === '0' || h === '0' || w === '1' || h === '1') reason = 'size-0';
        else if (/position:absolute/.test(st) && /left:-?\d{4,}px/.test(st)) reason = 'offscreen';
        if (reason) iframes.push({ src: (f.getAttribute('src') || '').slice(0, 300), reason });
        if (iframes.length >= 15) break;
    }

    let noscriptText = '';
    for (const n of document.querySelectorAll('noscript')) {
        noscriptText += (n.textContent || '').replace(/\s+/g, ' ').trim() + ' ';
        if (noscriptText.length > 800) break;
    }

    return {
        hiddenLinks,
        hiddenText: hiddenText.slice(0, 1500),
        hiddenCount,
        iframes,
        noscriptText: noscriptText.slice(0, 800),
    };
}"""


# ---------------------------------------------------------------------------
# 3. Ekstraksi fitur kode (entropy / obfuscation)
# ---------------------------------------------------------------------------

_SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.S | re.I)
_LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){6,}")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=]{20,}")
_META_KW_RE = re.compile(
    r"<meta[^>]+name=[\"']keywords[\"'][^>]+content=[\"']([^\"']{0,2000})[\"']", re.I
)


def _entropy(data: str) -> float:
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counter.values())


def code_forensics(html: str, hidden: dict | None = None) -> dict:
    """
    Fitur deterministik dari HTML: entropy skrip, indikator obfuscation, iframe
    tersembunyi, dan keyword stuffing di meta keywords. Tidak memanggil LLM.
    """
    hidden = hidden or {}
    inline = " ".join(s for s in _SCRIPT_RE.findall(html) if s.strip())[:200_000]
    longest = max((len(m) for m in _LONG_TOKEN_RE.findall(inline)), default=0)
    meta_kw = _META_KW_RE.search(html)
    meta_kw_text = (meta_kw.group(1) if meta_kw else "").strip()

    feats = {
        "inline_script_chars": len(inline),
        "script_entropy": round(_entropy(inline), 3),
        "longest_token_len": longest,
        "base64_blobs": len(_LONG_B64_RE.findall(inline)),
        "hex_escapes": len(_HEX_ESCAPE_RE.findall(inline)),
        "unicode_escapes": len(_UNICODE_ESCAPE_RE.findall(inline)),
        "eval_calls": len(re.findall(r"\beval\s*\(", inline)),
        "atob_calls": len(re.findall(r"\batob\s*\(", inline)),
        "from_char_code": len(re.findall(r"fromCharCode", inline)),
        "hex_vars": len(re.findall(r"\b_0x[0-9a-f]{2,}", inline)),
        "document_write": len(re.findall(r"document\.write", inline)),
        "iframe_count": len(re.findall(r"<iframe\b", html, re.I)),
        "hidden_links": int(hidden.get("hiddenCount") or 0),
        "hidden_iframes": len(hidden.get("iframes") or []),
        "hidden_text_chars": len(hidden.get("hiddenText") or ""),
        "meta_keywords_chars": len(meta_kw_text),
    }

    score = 0
    score += min(30, feats["base64_blobs"] * 10)
    score += min(20, feats["hex_escapes"] * 5 + feats["unicode_escapes"] * 5)
    score += min(15, (feats["eval_calls"] + feats["atob_calls"] + feats["from_char_code"]) * 4)
    score += min(15, feats["hex_vars"] // 5)
    score += min(20, feats["hidden_links"] * 4)
    score += min(10, feats["hidden_iframes"] * 5)
    if feats["script_entropy"] >= 5.6 and feats["inline_script_chars"] > 2000:
        score += 10
    if feats["longest_token_len"] >= 400:
        score += 10
    if feats["meta_keywords_chars"] >= 600:
        score += 10
    feats["obfuscation_score"] = min(100, score)
    return feats


def summarize(forensics: dict, hidden: dict | None = None, invisible: dict | None = None) -> str:
    """Ringkasan satu baris berbahasa Indonesia untuk payload LLM dan log."""
    hidden = hidden or {}
    invisible = invisible or {}
    parts = []
    if hidden.get("hiddenCount"):
        reasons = Counter(l["reason"] for l in (hidden.get("hiddenLinks") or []))
        detail = ", ".join(f"{r}={c}" for r, c in reasons.most_common())
        parts.append(f"{hidden['hiddenCount']} tautan disembunyikan CSS ({detail})")
    if hidden.get("hiddenText"):
        parts.append(f"{len(hidden['hiddenText'])} karakter teks tersembunyi")
    if hidden.get("iframes"):
        parts.append(f"{len(hidden['iframes'])} iframe tersembunyi")
    if invisible.get("zero_width"):
        parts.append(f"{invisible['zero_width']} karakter zero-width")
    if invisible.get("bidi_override"):
        parts.append(f"{invisible['bidi_override']} karakter bidi-override")
    if forensics.get("obfuscation_score"):
        parts.append(f"skor obfuscation {forensics['obfuscation_score']}/100")
    return "; ".join(parts) if parts else "tidak ada indikasi penyembunyian"
