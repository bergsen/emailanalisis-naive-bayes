import email
from email.policy import default
import re

def get_root_domain(domain: str) -> str | None:
    if not domain: return None
    domain = domain.lower().strip()
    parts  = domain.split('.')
    if len(parts) <= 2: return domain
    if parts[-2] in ('co', 'com', 'ac', 'go', 'net', 'org', 'sch', 'or') and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def extract_domain(header_value: str) -> str | None:
    if not header_value: return None
    match = re.search(r'<([^>]+)>', header_value)
    email_address = match.group(1) if match else header_value.strip()
    if '@' in email_address: return email_address.split('@')[-1].strip().rstrip('>')
    return None

def parse_auth_result(auth_results_header: str) -> dict:
    result = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    if not auth_results_header: return result
    text = auth_results_header.lower()
    for proto in ("spf", "dkim", "dmarc"):
        match = re.search(rf'{proto}=(\S+)', text)
        if match:
            result[proto] = re.sub(r'[;,\s].*$', '', match.group(1))
    return result

_EMAIL_ADDR_RE  = re.compile(r'[\w.+%-]+@[\w.-]+\.[a-zA-Z]{2,}')
_DISPLAY_FROM_RE = re.compile(r'^(.{2,60}?)\s*<([\w.+%-]+@[\w.-]+\.[a-zA-Z]{2,})>', re.MULTILINE)

def _has_rfc_headers(text: str) -> bool:
    header_pattern = re.compile(
        r'^(From|Return-Path|Authentication-Results|Received|MIME-Version|Message-ID|Subject|To|Date|Reply-To|Content-Type)\s*:',
        re.IGNORECASE | re.MULTILINE
    )
    return len(header_pattern.findall(text[:3000])) >= 2

def _extract_from_display_text(text: str) -> dict:
    snippet = text[:1500]
    match = _DISPLAY_FROM_RE.search(snippet)
    if match:
        name   = match.group(1).strip().strip('-').strip()
        email_ = match.group(2).strip()
        domain = email_.split('@')[-1]
        return {"from_header": f"{name} <{email_}>", "from_domain": domain}
    em = _EMAIL_ADDR_RE.search(snippet)
    if em:
        email_ = em.group(0)
        domain = email_.split('@')[-1]
        return {"from_header": email_, "from_domain": domain}
    return {"from_header": "", "from_domain": ""}

def _extract_reply_to_from_display(text: str) -> str:
    m = re.search(r'(?i)reply[\s-]?to\s*:\s*(.{5,80})', text[:2000])
    if m: return m.group(1).strip()
    return ""

def analyze_headers(raw_email_text: str) -> dict:
    is_raw = _has_rfc_headers(raw_email_text)
    if is_raw:
        return _analyze_raw_email(raw_email_text)
    return _analyze_display_text(raw_email_text)

def _analyze_raw_email(raw_email_text: str) -> dict:
    msg = email.message_from_string(raw_email_text, policy=default)
    from_header   = msg.get('From', '')
    return_path   = msg.get('Return-Path', '')
    auth_results  = msg.get('Authentication-Results', '')

    from_domain   = extract_domain(from_header)
    return_domain = extract_domain(return_path)
    root_from     = get_root_domain(from_domain)
    root_return   = get_root_domain(return_domain)

    domain_mismatch = bool(root_from and root_return and root_from != root_return)
    parsed = parse_auth_result(auth_results)

    spf_status  = parsed["spf"]
    spf_fail    = spf_status not in ("pass", "neutral")
    
    dkim_status = parsed["dkim"]
    dkim_fail   = dkim_status not in ("pass",)
    
    dmarc_status= parsed["dmarc"]
    dmarc_fail  = dmarc_status not in ("pass",)

    return {
        "input_mode":      "raw_email",
        "from_header":     from_header  or "Tidak Ditemukan",
        "return_path":     return_path  or "Tidak Ditemukan",
        "auth_results":    auth_results or "Header Autentikasi Tidak Ditemukan",
        "from_domain":     from_domain  or "-",
        "return_domain":   return_domain or "-",
        "root_from":       root_from    or "-",
        "root_return":     root_return  or "-",
        "domain_mismatch": domain_mismatch,
        "spf_status":      spf_status,
        "dkim_status":     dkim_status,
        "dmarc_status":    dmarc_status,
        "spf_fail":        spf_fail,
        "dkim_fail":       dkim_fail,
        "dmarc_fail":      dmarc_fail,
        "spf_missing":     spf_status == "missing",
        "dkim_missing":    dkim_status == "missing",
        "dmarc_missing":   dmarc_status == "missing",
    }

def _analyze_display_text(text: str) -> dict:
    extracted = _extract_from_display_text(text)
    reply_to  = _extract_reply_to_from_display(text)

    from_header  = extracted.get("from_header", "") or "Tidak Ditemukan"
    from_domain  = extracted.get("from_domain", "") or "-"
    root_from    = get_root_domain(from_domain) or "-"

    return_path   = reply_to or "Tidak Ditemukan"
    return_domain = extract_domain(reply_to) or "-"
    root_return   = get_root_domain(return_domain) or "-"
    domain_mismatch = (root_from != "-" and root_return != "-" and root_from != root_return)

    return {
        "input_mode":      "display_text",
        "from_header":     from_header,
        "return_path":     return_path,
        "auth_results":    "Header teknis tidak tersedia (teks tampilan email).",
        "from_domain":     from_domain,
        "return_domain":   return_domain,
        "root_from":       root_from,
        "root_return":     root_return,
        "domain_mismatch": domain_mismatch,
        "spf_status":      "not_available",
        "dkim_status":     "not_available",
        "dmarc_status":    "not_available",
        "spf_fail":        False,
        "dkim_fail":       False,
        "dmarc_fail":      False,
        "spf_missing":     True,
        "dkim_missing":    True,
        "dmarc_missing":   True,
    }