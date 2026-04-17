"""
scoring_engine.py v3.1 (Anti-False Positive & Zero-Link Logic)
======================
Perbaikan:
- Jika tidak ada domain_info (karena tidak ada URL), jangan berikan denda IP.
- Menambahkan 'Zero-Link Override': Jika sebuah teks dicurigai AI sebagai phishing,
  namun TIDAK ADA tautan (URL) sama sekali di dalamnya, skor AI didiskon tajam 
  karena risiko phishing (pencurian kredensial) secara teknis sangat rendah.
"""

from urllib.parse import urlparse

# ──────────────────────────────────────────────────────────────
# Konstanta
# ──────────────────────────────────────────────────────────────
DANGEROUS_EXTENSIONS = ['.apk', '.exe', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.msi', '.jar', '.dmg']
MACRO_EXTENSIONS = ['.xlsm', '.docm', '.xlsb', '.pptm', '.xltm', '.dotm', '.xlam', '.ppam']

WEIGHTS = {
    "dmarc_fail":        {"score": 20, "label": "DMARC gagal / tidak ada",        "category": "S_A"},
    "spf_fail":          {"score": 15, "label": "SPF gagal / tidak ada",           "category": "S_A"},
    "dkim_fail":         {"score": 10, "label": "DKIM gagal / tidak ada",          "category": "S_A"},
    "domain_mismatch":   {"score": 15, "label": "Domain From ≠ Return-Path",       "category": "S_A"},
    "punycode":          {"score": 25, "label": "Homograph / Punycode (kritis)",   "category": "S_B"},
    "cyrillic":          {"score": 25, "label": "Karakter Cyrillic (kritis)",      "category": "S_B"},
    "dangerous_ext":     {"score": 30, "label": "File payload berbahaya",          "category": "S_B"},
    "macro_ext":         {"score": 20, "label": "Dokumen bermakro",                "category": "S_B"},
    "shortlink":         {"score": 10, "label": "URL shortener terdeteksi",        "category": "S_B"},
    "encoded_auth_fail": {"score":  8, "label": "URL encoding + autentikasi gagal","category": "S_B"},
    "very_new_domain":   {"score": 20, "label": "Domain sangat baru (< 30 hari)", "category": "S_C"},
    "new_domain":        {"score": 10, "label": "Domain baru (30–90 hari)",        "category": "S_C"},
    "ip_not_found":      {"score":  5, "label": "IP server tidak ditemukan",       "category": "S_C"},
    "virustotal_hit":    {"score": 15, "label": "Terdeteksi di VirusTotal",        "category": "S_C"},
    "cross_domain_redirect": {"score": 10, "label": "Redirect lintas domain",     "category": "S_D"},
    "url_unreachable":        {"score":  5, "label": "URL tidak dapat dijangkau",  "category": "S_D"},
}

CAPS = {"S_A": 50, "S_B": 35, "S_C": 25, "S_D": 15, "S_E": 35}

def _get_netloc(url: str) -> str:
    try:
        return urlparse(url).netloc or url.split("/")[0]
    except Exception:
        return ""

def _flag(key: str, detail: str = "") -> dict:
    w = WEIGHTS[key]
    return {
        "key":      key,
        "category": w["category"],
        "label":    w["label"] + (f" — {detail}" if detail else ""),
        "weight":   w["score"],
    }

def _score_auth(spoof: dict) -> tuple[int, list]:
    flags, s = [], 0
    if spoof.get("dmarc_fail"):
        s += WEIGHTS["dmarc_fail"]["score"]
        flags.append(_flag("dmarc_fail"))
    if spoof.get("spf_fail"):
        s += WEIGHTS["spf_fail"]["score"]
        flags.append(_flag("spf_fail"))
    if spoof.get("dkim_fail"):
        s += WEIGHTS["dkim_fail"]["score"]
        flags.append(_flag("dkim_fail"))
    if spoof.get("domain_mismatch") and spoof.get("dmarc_status") != "pass":
        s += WEIGHTS["domain_mismatch"]["score"]
        flags.append(_flag("domain_mismatch", f"{spoof.get('root_from', '-')} ≠ {spoof.get('root_return', '-')}"))
    return min(s, CAPS["S_A"]), flags

def _score_urls(url_list: list, spoof: dict) -> tuple[int, list]:
    flags, s, seen = [], 0, set()
    auth_fail = spoof.get("spf_fail") or spoof.get("dkim_fail")

    for item in url_list:
        url    = item.get("url", "").lower()
        domain = item.get("domain", "").lower()

        if item.get("punycode") and "punycode" not in seen:
            seen.add("punycode")
            s += WEIGHTS["punycode"]["score"]
            flags.append(_flag("punycode", item.get("punycode_decoded", domain)))

        if item.get("cyrillic") and "cyrillic" not in seen:
            seen.add("cyrillic")
            s += WEIGHTS["cyrillic"]["score"]
            flags.append(_flag("cyrillic", item.get("cyrillic_chars", "")))

        if "dangerous_ext" not in seen:
            ext = next((e for e in DANGEROUS_EXTENSIONS if url.endswith(e) or f"{e}?" in url), None)
            if ext:
                seen.add("dangerous_ext")
                s += WEIGHTS["dangerous_ext"]["score"]
                flags.append(_flag("dangerous_ext", ext))

        if "macro_ext" not in seen:
            mac = next((e for e in MACRO_EXTENSIONS if url.endswith(e) or f"{e}?" in url), None)
            if mac:
                seen.add("macro_ext")
                s += WEIGHTS["macro_ext"]["score"]
                flags.append(_flag("macro_ext", mac))

        if item.get("shortlink") and "shortlink" not in seen:
            seen.add("shortlink")
            s += WEIGHTS["shortlink"]["score"]
            flags.append(_flag("shortlink", item.get("shortener_used", "")))

        if item.get("encoded") and auth_fail and "encoded_auth_fail" not in seen:
            seen.add("encoded_auth_fail")
            s += WEIGHTS["encoded_auth_fail"]["score"]
            flags.append(_flag("encoded_auth_fail"))

    return min(s, CAPS["S_B"]), flags

def _score_domain(domain_info: dict) -> tuple[int, list]:
    # FIX: Jika tidak ada URL/Domain yang diperiksa, jangan berikan penalti.
    if not domain_info:
        return 0, []

    flags, s = [], 0
    age = domain_info.get("domain_age")
    if age not in ("-", None, ""):
        try:
            age_int = int(age)
            if age_int < 30:
                s += WEIGHTS["very_new_domain"]["score"]
                flags.append(_flag("very_new_domain", f"{age_int} hari"))
            elif age_int < 90:
                s += WEIGHTS["new_domain"]["score"]
                flags.append(_flag("new_domain", f"{age_int} hari"))
        except (ValueError, TypeError):
            pass

    if domain_info.get("ip_address") in ("Tidak Ditemukan", None, "", "N/A"):
        s += WEIGHTS["ip_not_found"]["score"]
        flags.append(_flag("ip_not_found"))

    vt       = domain_info.get("virustotal_positives", 0) or 0
    vt_total = domain_info.get("virustotal_total", 72) or 72
    if vt > 0:
        vt_w = min(round(vt / vt_total * WEIGHTS["virustotal_hit"]["score"]), 15)
        s += vt_w
        flags.append({**_flag("virustotal_hit", f"{vt}/{vt_total} engine"), "weight": vt_w})

    return min(s, CAPS["S_C"]), flags

def _score_redirect(chain: list) -> tuple[int, list]:
    if not chain:
        return 0, []
    flags, s = [], 0
    fd = _get_netloc(chain[0].get("url", ""))
    ld = _get_netloc(chain[-1].get("url", ""))
    if fd and ld and fd != ld:
        s += WEIGHTS["cross_domain_redirect"]["score"]
        flags.append(_flag("cross_domain_redirect", f"{fd} → {ld}"))

    seen_unreachable = False
    for r in chain:
        status = str(r.get("status", "")).lower()
        if ("error" in status or "unreachable" in status or "timeout" in status) and not seen_unreachable:
            seen_unreachable = True
            s += WEIGHTS["url_unreachable"]["score"]
            flags.append(_flag("url_unreachable"))

    return min(s, CAPS["S_D"]), flags

def _score_content(phishing_prob: float, is_trusted_sender: bool, no_urls: bool) -> tuple[int, list]:
    """
    Menghitung skor berdasarkan Naive Bayes dengan perlindungan Anti-False Positive.
    """
    flags = []
    MAX_SE = CAPS["S_E"]
    
    if phishing_prob < 0.60:
        return 0, []
        
    score = round(phishing_prob * MAX_SE)
    score = min(score, MAX_SE)

    # 1. OVERRIDE SENDER RESMI
    if is_trusted_sender:
        score = round(score * 0.2)
        if score == 0: return 0, []
        flags.append({
            "key":      "naive_bayes_hit",
            "category": "S_E",
            "label":    f"Gaya bahasa penipuan (Diabaikan: Pengirim Tervalidasi - NB: {phishing_prob * 100:.1f}%)",
            "weight":   score,
        })
    # 2. OVERRIDE ZERO-LINK (Teks biasa tanpa Tautan)
    elif no_urls:
        # Jika tidak ada link, probabilitas ini adalah phishing sangat rendah (kemungkinan hanya struk/info).
        score = round(score * 0.3)
        if score == 0: return 0, []
        flags.append({
            "key":      "naive_bayes_hit",
            "category": "S_E",
            "label":    f"Pola AI mencurigakan namun TANPA TAUTAN (Risiko rendah - NB: {phishing_prob * 100:.1f}%)",
            "weight":   score,
        })
    # 3. PENILAIAN NORMAL
    else:
        flags.append({
            "key":      "naive_bayes_hit",
            "category": "S_E",
            "label":    f"Gaya bahasa penipuan terdeteksi (NB: {phishing_prob * 100:.1f}%)",
            "weight":   score,
        })
        
    return score, flags

def calculate_score(spoof_analysis: dict, url_analysis: list, domain_info: dict, redirect_chain: list, phishing_probability: float = 0.0, is_raw_email: bool = True) -> dict:
    
    # Syarat Trusted Sender (Hanya berlaku untuk Raw Email .eml/.txt dengan header utuh)
    is_trusted_sender = (
        is_raw_email and
        not spoof_analysis.get("spf_fail") and
        not spoof_analysis.get("dkim_fail") and
        not spoof_analysis.get("dmarc_fail") and
        not spoof_analysis.get("domain_mismatch") and
        spoof_analysis.get("spf_status") == "pass"
    )

    # Cek apakah tidak ada URL sama sekali
    no_urls = len(url_analysis) == 0

    s_a, f_a = _score_auth(spoof_analysis)
    s_b, f_b = _score_urls(url_analysis, spoof_analysis)
    s_c, f_c = _score_domain(domain_info)
    s_d, f_d = _score_redirect(redirect_chain)
    
    # Kirim parameter baru ke sistem skoring teks
    s_e, f_e = _score_content(phishing_probability, is_trusted_sender, no_urls)

    if not is_raw_email:
        s_a, f_a = 0, []

    total = min(s_a + s_b + s_c + s_d + s_e, 100)

    # Sistem Status
    if total <= 30:
        status, warna = "AMAN", "green"
    elif total <= 65:
        status, warna = "MENCURIGAKAN", "orange"
    else:
        status, warna = "BERBAHAYA", "red"

    breakdown = {
        "S_A": {"label": "Autentikasi Email",    "score": s_a, "max": CAPS["S_A"], "flags": f_a},
        "S_B": {"label": "Analisis URL",          "score": s_b, "max": CAPS["S_B"], "flags": f_b},
        "S_C": {"label": "Reputasi Domain",       "score": s_c, "max": CAPS["S_C"], "flags": f_c},
        "S_D": {"label": "Rantai Redirect",       "score": s_d, "max": CAPS["S_D"], "flags": f_d},
        "S_E": {"label": "Analisis AI (Teks NB)", "score": s_e, "max": CAPS["S_E"], "flags": f_e},
    }

    return {
        "total_score": total,
        "status":      status,
        "warna":       warna,
        "breakdown":   breakdown,
        "all_flags":   f_a + f_b + f_c + f_d + f_e,
    }