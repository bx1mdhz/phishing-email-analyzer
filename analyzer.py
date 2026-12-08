#!/usr/bin/env python3
"""Phishing Email Analyzer — core analysis engine.

Defensive / legal only. Paste an email you received (or upload a .eml file)
and this tool analyses it for phishing signs. It never sends mail, never
clicks links and never runs attachments — it only reads the message.

Checks (risk points sum to 100):
    sender spoofing, reply-to mismatch, SPF / DKIM / DMARC,
    suspicious links, dangerous attachments, urgency / social-engineering
    language, header anomalies.
"""
import email
import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "mcaf.ee", "su.pr", "shorte.st", "rb.gy", "cutt.ly",
}

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jar", ".msi", ".iso",
    ".ps1", ".hta", ".com", ".pif", ".docm", ".xlsm", ".pptm", ".zip",
    ".rar", ".7z", ".apk",
}

URGENCY_WORDS_EN = [
    "urgent", "immediately", "act now", "verify your account",
    "account suspended", "account locked", "confirm your identity",
    "update your payment", "your account will be closed",
    "click here to verify", "security alert", "unauthorised access",
    "limited time", "final warning", "action required",
]

URGENCY_WORDS_FR = [
    "urgent", "immédiatement", "votre compte sera fermé",
    "votre compte est suspendu", "vérifiez votre compte",
    "confirmez votre identité", "mettez à jour votre paiement",
    "cliquez ici pour vérifier", "alerte de sécurité",
    "accès non autorisé", "offre limitée", "dernier avertissement",
    "action requise", "votre compte sera bloqué",
]

KNOWN_BRANDS = {
    "paypal", "google", "microsoft", "apple", "amazon", "netflix",
    "facebook", "instagram", "banque", "cih", "attijariwafa",
    "bmce", "bank", "whatsapp", "dhl", "fedex",
}

# Official domains for the biggest impersonated brands. A link whose host
# contains the brand name but is NOT the official domain is a lookalike.
OFFICIAL_BRAND_DOMAINS = {
    "paypal": "paypal.com", "google": "google.com",
    "microsoft": "microsoft.com", "apple": "apple.com",
    "amazon": "amazon.com", "netflix": "netflix.com",
    "facebook": "facebook.com", "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
}

CHECK_DEFS = [
    {"id": "sender_spoof", "title": "Sender spoofing / display-name trick",
     "title_fr": "Usurpation de l'expéditeur",
     "severity": "HIGH", "points": 20,
     "advice": "Do not trust the display name. Check the real sender domain.",
     "advice_fr": "Ne faites pas confiance au nom affiché. Vérifiez le vrai domaine de l'expéditeur."},
    {"id": "reply_to", "title": "Reply-To address differs from sender",
     "title_fr": "L'adresse de réponse diffère de l'expéditeur",
     "severity": "HIGH", "points": 15,
     "advice": "A different Reply-To is a classic phishing sign. Reply only to the known official address.",
     "advice_fr": "Un Reply-To différent est un signe classique de phishing. Répondez uniquement à l'adresse officielle connue."},
    {"id": "auth", "title": "SPF / DKIM / DMARC authentication",
     "title_fr": "Authentification SPF / DKIM / DMARC",
     "severity": "MEDIUM", "points": 15,
     "advice": "Legitimate senders publish SPF, DKIM and DMARC. Missing or failing records are suspicious.",
     "advice_fr": "Les expéditeurs légitimes publient SPF, DKIM et DMARC. Des enregistrements absents ou en échec sont suspects."},
    {"id": "links", "title": "Suspicious links in the message",
     "title_fr": "Liens suspects dans le message",
     "severity": "HIGH", "points": 20,
     "advice": "Hover over links before clicking. Never log in from a link inside an email — type the address yourself.",
     "advice_fr": "Survolez les liens avant de cliquer. Ne vous connectez jamais depuis un lien dans un e-mail — tapez l'adresse vous-même."},
    {"id": "attachments", "title": "Dangerous attachment",
     "title_fr": "Pièce jointe dangereuse",
     "severity": "HIGH", "points": 15,
     "advice": "Do not open unexpected attachments, especially executables, macros or archives.",
     "advice_fr": "N'ouvrez pas les pièces jointes inattendues, surtout les exécutables, macros ou archives."},
    {"id": "urgency", "title": "Urgency / pressure language",
     "title_fr": "Langage d'urgence / de pression",
     "severity": "MEDIUM", "points": 10,
     "advice": "Urgency is a pressure tactic. Stop, breathe, and verify through the official website or phone number.",
     "advice_fr": "L'urgence est une tactique de pression. Arrêtez-vous, respirez, et vérifiez via le site officiel ou le numéro de téléphone."},
    {"id": "headers", "title": "Header anomalies",
     "title_fr": "Anomalies dans les en-têtes",
     "severity": "LOW", "points": 5,
     "advice": "Missing or inconsistent headers suggest a forged message.",
     "advice_fr": "Des en-têtes manquants ou incohérents suggèrent un message falsifié."},
]


@dataclass
class Finding:
    id: str
    title: str
    title_fr: str
    severity: str
    points: int
    triggered: bool
    evidence: str
    advice: str
    advice_fr: str

    def to_dict(self):
        return asdict(self)


@dataclass
class AnalysisResult:
    subject: str
    sender: str
    sender_domain: str
    risk_score: int
    verdict: str
    verdict_fr: str
    findings: list = field(default_factory=list)
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    created_at: str = ""

    def to_dict(self):
        return {
            "subject": self.subject, "sender": self.sender,
            "sender_domain": self.sender_domain,
            "risk_score": self.risk_score, "verdict": self.verdict,
            "verdict_fr": self.verdict_fr,
            "findings": [f.to_dict() for f in self.findings],
            "links": self.links, "attachments": self.attachments,
            "created_at": self.created_at,
        }

    @property
    def triggered(self):
        return [f for f in self.findings if f.triggered]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _def(check_id):
    return next(d for d in CHECK_DEFS if d["id"] == check_id)


def _make(check_id, triggered, evidence):
    d = _def(check_id)
    return Finding(
        id=d["id"], title=d["title"], title_fr=d["title_fr"],
        severity=d["severity"], points=d["points"] if triggered else 0,
        triggered=triggered, evidence=evidence,
        advice=d["advice"], advice_fr=d["advice_fr"],
    )


def verdict_for(score):
    if score >= 75:
        return "CRITICAL — almost certainly phishing", "CRITIQUE — presque certainement du phishing"
    if score >= 50:
        return "HIGH — very suspicious", "ÉLEVÉ — très suspect"
    if score >= 20:
        return "MEDIUM — suspicious, verify before acting", "MOYEN — suspect, vérifiez avant d'agir"
    return "LOW — no strong phishing signs", "FAIBLE — pas de signe fort de phishing"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_email_bytes(raw):
    """Parse raw .eml bytes into a structured dict. Never executes anything."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="ignore")
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    def _hdr(name):
        value = msg.get(name)
        return str(value).strip() if value else ""

    body_text = ""
    body_html = ""
    attachments = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition") or "")
            if "attachment" in disp:
                filename = part.get_filename() or "unnamed"
                payload = part.get_payload(decode=True) or b""
                attachments.append({
                    "filename": filename,
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "content_type": ctype,
                })
            elif ctype == "text/plain":
                try:
                    body_text += part.get_content() or ""
                except Exception:
                    pass
            elif ctype == "text/html":
                try:
                    body_html += part.get_content() or ""
                except Exception:
                    pass
    else:
        try:
            content = msg.get_content()
            if isinstance(content, str):
                if msg.get_content_type() == "text/html":
                    body_html = content
                else:
                    body_text = content
        except Exception:
            pass

    received = msg.get_all("Received", []) or []
    return {
        "from": _hdr("From"),
        "reply_to": _hdr("Reply-To"),
        "return_path": _hdr("Return-Path"),
        "to": _hdr("To"),
        "subject": _hdr("Subject"),
        "date": _hdr("Date"),
        "message_id": _hdr("Message-ID"),
        "auth_results": _hdr("Authentication-Results"),
        "received_count": len(received),
        "received": [str(r) for r in received],
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachments,
    }


def extract_links(text, html_body=""):
    """All URLs found in the plain text and HTML bodies (deduplicated)."""
    found = []
    for source in (text or "", html_body or ""):
        for m in re.findall(r"https?://[^\s\"'<>]+", source):
            url = m.rstrip(".,);]")
            if url not in found:
                found.append(url)
    return found


def sender_domain(from_header):
    m = re.search(r"[\w.+-]+@([\w.-]+\.[a-zA-Z]{2,})", from_header or "")
    return m.group(1).lower() if m else ""


def display_name(from_header):
    m = re.match(r'\s*"?(.*?)"?\s*<[^>]+>', from_header or "")
    if m:
        return m.group(1).strip()
    return ""


# ---------------------------------------------------------------------------
# DNS checks (optional — fail gracefully offline / without dnspython)
# ---------------------------------------------------------------------------

def dns_txt_records(name):
    """Return TXT records for a name, or [] when DNS is unavailable."""
    try:
        import dns.resolver
    except ImportError:
        return []
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=5)
        return [r.to_text().strip('"') for r in answers]
    except Exception:
        return []


def check_auth_records(domain):
    """SPF / DMARC (and DKIM via Authentication-Results header, if present).

    Returns (findings evidence dict, missing list). Never raises.
    """
    if not domain:
        return {"spf": "not checked", "dmarc": "not checked"}, ["spf", "dmarc"]
    txt = dns_txt_records(domain)
    spf = any(r.lower().startswith("v=spf1") for r in txt)
    dmarc_txt = dns_txt_records("_dmarc." + domain)
    dmarc = any(r.lower().startswith("v=dmarc1") for r in dmarc_txt)
    status = {
        "spf": "found" if spf else ("not found" if txt else "not checked (no DNS)"),
        "dmarc": "found" if dmarc else ("not found" if dmarc_txt else "not checked (no DNS)"),
    }
    missing = [k for k in ("spf", "dmarc") if status[k] == "not found"]
    return status, missing


# ---------------------------------------------------------------------------
# Link analysis
# ---------------------------------------------------------------------------

def analyse_link(url, sender_domain_=""):
    """Return a list of reasons a link looks suspicious (empty = looks ok)."""
    reasons = []
    try:
        parsed = urlparse(url)
    except ValueError:
        return ["unparseable URL"]
    host = (parsed.hostname or "").lower()
    if not host:
        return ["no host in URL"]
    if parsed.scheme == "http":
        reasons.append("uses plain http, not https")
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
        reasons.append("link points to a raw IP address, not a domain name")
    if host in URL_SHORTENERS or host.endswith(tuple("." + s for s in URL_SHORTENERS)):
        reasons.append("URL shortener hides the real destination")
    if "xn--" in host:
        reasons.append("punycode (internationalised) domain — possible lookalike")
    for brand, official in OFFICIAL_BRAND_DOMAINS.items():
        if brand in host and host != official and not host.endswith("." + official):
            reasons.append(
                f"looks like {brand} but the domain is not {official}")
            break
    if sender_domain_:
        brand = sender_domain_.split(".")[0]
        if brand in KNOWN_BRANDS and brand in host and host != sender_domain_ \
                and not host.endswith("." + sender_domain_):
            reasons.append(f"mentions '{brand}' but the domain is not {sender_domain_}")
    if re.search(r"@(?!$)", url):
        reasons.append("URL contains '@' — the real host may be hidden")
    return reasons


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------

def analyze_email(raw, check_dns=True):
    """Analyse one email (raw .eml bytes or text). Returns AnalysisResult."""
    parsed = parse_email_bytes(raw)
    domain = sender_domain(parsed["from"])
    links = extract_links(parsed["body_text"], parsed["body_html"])
    findings = []

    # 1. Sender spoofing / display-name trick
    name = display_name(parsed["from"])
    spoof_evidence = []
    if name:
        lowered = name.lower()
        for brand in KNOWN_BRANDS:
            if brand in lowered and brand not in domain:
                spoof_evidence.append(
                    f"display name mentions '{brand}' but the sender domain is '{domain}'")
    if not domain:
        spoof_evidence.append("no valid sender domain found in the From header")
    findings.append(_make("sender_spoof", bool(spoof_evidence),
                          "; ".join(spoof_evidence) if spoof_evidence
                          else f"Sender domain is {domain or '(unknown)'}, no brand mismatch in display name."))

    # 2. Reply-To mismatch
    reply_domain = sender_domain(parsed["reply_to"]) if parsed["reply_to"] else ""
    mismatch = bool(reply_domain and domain and reply_domain != domain)
    findings.append(_make("reply_to", mismatch,
                          f"Reply-To domain is {reply_domain}, sender domain is {domain}."
                          if mismatch else "Reply-To matches the sender (or is absent)."))

    # 3. SPF / DKIM / DMARC
    auth_header = parsed["auth_results"].lower()
    header_pass = ("spf=pass" in auth_header or "dkim=pass" in auth_header
                   or "dmarc=pass" in auth_header)
    header_fail = ("spf=fail" in auth_header or "dkim=fail" in auth_header
                   or "dmarc=fail" in auth_header)
    dns_status, dns_missing = ({}, [])
    if check_dns:
        dns_status, dns_missing = check_auth_records(domain)
    auth_bad = header_fail or bool(dns_missing)
    if header_pass and not auth_bad:
        auth_evidence = "Authentication-Results header shows a pass."
    elif header_fail:
        auth_evidence = "Authentication-Results header shows a failure: " + parsed["auth_results"][:200]
    elif dns_missing:
        auth_evidence = "Missing DNS records for sender domain: " + ", ".join(dns_missing).upper()
    elif dns_status and any(v.startswith("not checked") for v in dns_status.values()):
        auth_evidence = "DNS records could not be checked (offline or no DNS) — not counted against the score."
        auth_bad = False
    else:
        auth_evidence = "SPF and DMARC records found for the sender domain."
    # Offline "not checked" must not add points.
    if dns_status and any(v.startswith("not checked") for v in dns_status.values()) and not header_fail:
        auth_bad = False
    findings.append(_make("auth", auth_bad, auth_evidence))

    # 4. Suspicious links
    bad_links = []
    for url in links:
        reasons = analyse_link(url, domain)
        if reasons:
            bad_links.append(f"{url} — {'; '.join(reasons)}")
    findings.append(_make("links", bool(bad_links),
                          "; ".join(bad_links) if bad_links
                          else (f"{len(links)} link(s) found, none looks suspicious."
                                if links else "No links in the message.")))

    # 5. Attachments
    risky = []
    for att in parsed["attachments"]:
        name_lower = att["filename"].lower()
        ext = "." + name_lower.rsplit(".", 1)[-1] if "." in name_lower else ""
        if ext in RISKY_EXTENSIONS:
            risky.append(f"{att['filename']} ({ext}, {att['size']} bytes)")
        elif name_lower.count(".") >= 2:
            risky.append(f"{att['filename']} (double extension — often hides the real type)")
    findings.append(_make("attachments", bool(risky),
                          "; ".join(risky) if risky
                          else (f"{len(parsed['attachments'])} attachment(s), none with a risky type."
                                if parsed["attachments"] else "No attachments.")))

    # 6. Urgency / pressure language
    haystack = (parsed["subject"] + " " + parsed["body_text"]).lower()
    hits_en = [w for w in URGENCY_WORDS_EN if w in haystack]
    hits_fr = [w for w in URGENCY_WORDS_FR if w in haystack]
    hits = sorted(set(hits_en + hits_fr))
    findings.append(_make("urgency", len(hits) >= 2,
                          f"Pressure phrases found: {', '.join(hits)}" if hits
                          else "No urgency / pressure phrases found."))

    # 7. Header anomalies
    anomalies = []
    if not parsed["message_id"]:
        anomalies.append("no Message-ID header")
    if not parsed["date"]:
        anomalies.append("no Date header")
    if parsed["received_count"] == 0:
        anomalies.append("no Received headers (message did not travel through mail servers)")
    findings.append(_make("headers", bool(anomalies),
                          "; ".join(anomalies) if anomalies
                          else f"Headers look normal ({parsed['received_count']} Received hop(s))."))

    score = min(100, sum(f.points for f in findings))
    verdict, verdict_fr = verdict_for(score)
    return AnalysisResult(
        subject=parsed["subject"] or "(no subject)",
        sender=parsed["from"] or "(unknown sender)",
        sender_domain=domain,
        risk_score=score, verdict=verdict, verdict_fr=verdict_fr,
        findings=findings, links=links,
        attachments=parsed["attachments"], created_at=_now(),
    )


def report_markdown(result):
    """Markdown report for an analysis result."""
    lines = ["# Phishing Email Analysis Report", "",
             f"- **Subject:** {result.subject}",
             f"- **Sender:** {result.sender}",
             f"- **Sender domain:** {result.sender_domain or '(unknown)'}",
             f"- **Risk score:** {result.risk_score}/100",
             f"- **Verdict:** {result.verdict}",
             f"- **Date:** {result.created_at}", "",
             "| Check | Triggered | Points | Evidence |",
             "|---|---|---|---|"]
    for f in result.findings:
        lines.append(f"| {f.title} | {'YES' if f.triggered else 'no'} | {f.points} | {f.evidence} |")
    if result.links:
        lines += ["", "## Links found"]
        lines += [f"- {u}" for u in result.links]
    if result.attachments:
        lines += ["", "## Attachments"]
        lines += [f"- {a['filename']} ({a['size']} bytes, sha256 {a['sha256'][:16]}…)" for a in result.attachments]
    lines += ["", "## What to do / Que faire",
              "- Do not click links or open attachments in a suspicious email.",
              "- Verify through the official website or phone number, never through the email.",
              "- Ne cliquez pas sur les liens et n'ouvrez pas les pièces jointes d'un e-mail suspect.",
              "- Vérifiez via le site officiel ou le numéro de téléphone, jamais via l'e-mail."]
    return "\n".join(lines)
