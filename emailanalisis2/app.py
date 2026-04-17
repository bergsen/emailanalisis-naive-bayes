import re
import os
import io
from concurrent.futures import ThreadPoolExecutor, as_completed

from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

load_dotenv()

# PDF extraction (opsional — graceful fallback)
try:
    import pdfplumber
    _PDFPLUMBER_OK = True
except ImportError:
    _PDFPLUMBER_OK = False

from analyzer.url_analyzer      import analyze_urls
from analyzer.redirect_trace    import trace_redirect
from analyzer.domain_reputation import get_domain_info
from analyzer.spoof_analyzer    import analyze_headers
from analyzer.scoring_engine    import calculate_score
from analyzer.llm_evaluator     import generate_narrative

# Naive Bayes (opsional — graceful fallback)
try:
    from analyzer.text_classifier import predict_text_phishing
    _NB_OK = True
except Exception:
    _NB_OK = False
    def predict_text_phishing(_text): return 0.0

app = Flask(__name__)

# Konstanta
URL_REGEX     = re.compile(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+')
HEADER_RE     = re.compile(
    r'^(From|To|Subject|Date|Return-Path|Authentication-Results'
    r'|Received|Message-ID|Reply-To|MIME-Version|Content-Type)\s*:',
    re.IGNORECASE | re.MULTILINE
)
MAX_PREVIEW   = 3000

def extract_urls(text: str) -> list:
    return list(dict.fromkeys(URL_REGEX.findall(text)))

def extract_text_from_pdf(file_bytes: bytes) -> str:
    if not _PDFPLUMBER_OK:
        return ""
    try:
        pages = []
        with pdfplumber.open(io.BytesIO(file_bytes)) as pdf:
            for page in pdf.pages:
                text = page.extract_text()
                if text:
                    pages.append(text)
        return "\n\n".join(pages)
    except Exception:
        return ""

def _has_email_headers(text: str) -> bool:
    return bool(HEADER_RE.search(text[:3000]))

def _extract_visible_header_fields(text: str) -> dict:
    fields = {}
    for field, pat in [
        ("from_",   r'(?i)^From\s*:\s*(.+)$'),
        ("to",      r'(?i)^To\s*:\s*(.+)$'),
        ("subject", r'(?i)^Subject\s*:\s*(.+)$'),
        ("date",    r'(?i)^Date\s*:\s*(.+)$'),
    ]:
        m = re.search(pat, text, re.MULTILINE)
        if m:
            fields[field] = m.group(1).strip()
    return fields

def build_email_preview(email_text: str, source: str = "raw") -> dict:
    header_fields = _extract_visible_header_fields(email_text)
    has_headers   = bool(header_fields)

    lines = email_text.splitlines()
    body_start = 0
    in_header  = True
    for i, line in enumerate(lines):
        if in_header and (not line.strip() or re.match(r'^\S.*?:', line)):
            if not line.strip():
                body_start = i + 1
                in_header  = False
        else:
            if in_header:
                body_start = 0
            break

    body_lines   = lines[body_start:]
    body_snippet = "\n".join(body_lines)[:MAX_PREVIEW]

    return {
        "source":       source,
        "headers":      header_fields,
        "body_snippet": body_snippet,
        "has_headers":  has_headers,
        "full_snippet": email_text[:MAX_PREVIEW],
    }

def _fetch_domain_info_all(urls: list) -> dict:
    if not urls:
        return {}

    results = {}
    with ThreadPoolExecutor(max_workers=min(len(urls), 5)) as ex:
        futures = {ex.submit(get_domain_info, url): url for url in urls}
        for fut in as_completed(futures):
            url = futures[fut]
            try:
                results[url] = fut.result()
            except Exception:
                results[url] = {}

    best = {}
    for info in results.values():
        if not best:
            best = info
            continue
        curr_vt  = info.get("virustotal_positives", 0) or 0
        best_vt  = best.get("virustotal_positives", 0) or 0
        curr_age = info.get("domain_age")
        best_age = best.get("domain_age")

        if curr_vt > best_vt:
            best = info
            continue
        try:
            if isinstance(curr_age, (int, float)) and isinstance(best_age, (int, float)):
                if curr_age < best_age:
                    best = info
        except Exception:
            pass

    return best

@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    email_text   = ""
    source_type  = "raw"
    is_raw_email = True
    file_info    = {}

    uploaded = request.files.get("email_file")

    if uploaded and uploaded.filename:
        ext      = os.path.splitext(uploaded.filename.lower())[1]
        raw_bytes = uploaded.read()
        file_info = {
            "name": uploaded.filename,
            "size": len(raw_bytes),
            "ext":  ext,
        }

        if ext == ".pdf":
            source_type  = "pdf"
            email_text   = extract_text_from_pdf(raw_bytes)
            if not email_text.strip():
                return render_template("index.html", error="PDF tidak dapat diekstrak. Pastikan PDF berisi teks."), 400
            is_raw_email = _has_email_headers(email_text)
        else:
            source_type  = "eml"
            is_raw_email = True
            email_text   = raw_bytes.decode("utf-8", errors="replace")
    else:
        email_text   = request.form.get("email_text", "")
        source_type  = "raw"
        is_raw_email = True

    if not email_text.strip():
        return render_template("index.html", error="Tidak ada konten email yang dapat dianalisis."), 400

    spoof_analysis = analyze_headers(email_text)
    urls           = extract_urls(email_text)
    url_analysis   = analyze_urls(urls)

    redirect_chain = trace_redirect(urls[0]) if urls else []
    domain_info = _fetch_domain_info_all(urls) if urls else {}
    phishing_probability = predict_text_phishing(email_text) if _NB_OK else 0.0

    score_result = calculate_score(
        spoof_analysis=spoof_analysis,
        url_analysis=url_analysis,
        domain_info=domain_info,
        redirect_chain=redirect_chain,
        phishing_probability=phishing_probability,
        is_raw_email=is_raw_email,
    )

    narrative = generate_narrative(
        score_result=score_result,
        spoof_analysis=spoof_analysis,
        url_analysis=url_analysis,
        domain_info=domain_info,
    )

    email_preview = build_email_preview(email_text, source=source_type)

    risk_details = {
        "score":     score_result["total_score"],
        "status":    score_result["status"],
        "warna":     score_result["warna"],
        "saran":     narrative["saran"],
        "rincian":   narrative["rincian"],
        "breakdown": score_result["breakdown"],
        "all_flags": score_result["all_flags"],
    }

    return render_template(
        "result.html",
        urls=urls,
        url_analysis=url_analysis,
        redirect_chain=redirect_chain,
        domain_info=domain_info,
        spoof_analysis=spoof_analysis,
        risk_details=risk_details,
        email_preview=email_preview,
        file_info=file_info,
        source_type=source_type,
        is_raw_email=is_raw_email,
    )

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status":    "ok",
        "version":   "3.0",
        "pdfplumber": _PDFPLUMBER_OK,
        "naive_bayes": _NB_OK,
    })

if __name__ == "__main__":
    app.run(debug=True)