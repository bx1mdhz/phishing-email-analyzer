"""Tests for the Phishing Email Analyzer v1.

Uses the bundled sample emails — no live mail, no network needed.
DNS checks are disabled in tests (offline-safe).
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from analyzer import (analyse_link, analyze_email, check_auth_records,
                      extract_links, report_markdown, sender_domain,
                      verdict_for)
from phishing_analyzer import main

SAMPLES = Path(__file__).parent.parent / "samples"


def _finding(result, check_id):
    return next(f for f in result.findings if f.id == check_id)


def test_phishing_sample_scores_high():
    result = analyze_email((SAMPLES / "phishing.eml").read_bytes(),
                           check_dns=False)
    assert result.risk_score >= 75, f"phishing sample should be critical, got {result.risk_score}"
    assert result.verdict.startswith("CRITICAL")
    assert result.sender_domain == "paypa1-secure.com"
    for cid in ("sender_spoof", "reply_to", "auth", "links",
                "attachments", "urgency"):
        assert _finding(result, cid).triggered, f"{cid} should trigger on phishing sample"


def test_legit_sample_scores_low():
    result = analyze_email((SAMPLES / "legit.eml").read_bytes(),
                           check_dns=False)
    assert result.risk_score < 20, f"legit sample should be low, got {result.risk_score}"
    assert result.verdict.startswith("LOW")
    assert not result.triggered


def test_sender_domain_parsing():
    assert sender_domain('"PayPal Support" <support@paypa1-secure.com>') == "paypa1-secure.com"
    assert sender_domain("plain@example.ma") == "example.ma"
    assert sender_domain("no address here") == ""


def test_extract_links_dedupes():
    text = "see https://example.com/a and https://example.com/a again"
    assert extract_links(text) == ["https://example.com/a"]


def test_link_ip_and_shortener_flagged():
    assert analyse_link("http://192.168.1.10/login")  # IP + http
    assert analyse_link("https://bit.ly/abc123")      # shortener


def test_link_lookalike_brand_flagged():
    reasons = analyse_link("https://paypal-secure-login.com/verify")
    assert any("paypal" in r for r in reasons)
    assert not analyse_link("https://www.paypal.com/signin")


def test_link_clean_ok():
    assert analyse_link("https://atlas-it.ma/reports/november-2026") == []


def test_verdict_bands():
    assert verdict_for(0)[0].startswith("LOW")
    assert verdict_for(30)[0].startswith("MEDIUM")
    assert verdict_for(60)[0].startswith("HIGH")
    assert verdict_for(90)[0].startswith("CRITICAL")


def test_risk_score_is_sum_of_points():
    result = analyze_email((SAMPLES / "phishing.eml").read_bytes(),
                           check_dns=False)
    assert result.risk_score == sum(f.points for f in result.findings)


def test_check_auth_records_offline_does_not_raise():
    # No DNS in the test env: must return "not checked", never raise.
    status, missing = check_auth_records("nonexistent-domain-xyz123.ma")
    assert "spf" in status and "dmarc" in status
    assert missing == [] or set(missing) <= {"spf", "dmarc"}


def test_report_markdown_contains_score_and_verdict():
    result = analyze_email((SAMPLES / "phishing.eml").read_bytes(),
                           check_dns=False)
    md = report_markdown(result)
    assert str(result.risk_score) in md
    assert "CRITICAL" in md
    assert "paypal-secure-login.com" in md


def test_plain_text_email_without_headers():
    result = analyze_email(b"Hello, this is a plain message with no headers.",
                           check_dns=False)
    assert result.subject == "(no subject)"
    assert result.risk_score < 50


def test_cli_analyze_phishing(tmp_path, capsys):
    rc = main(["analyze", str(SAMPLES / "phishing.eml"), "--no-dns"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "CRITICAL" in out
    assert "Risk score" in out


def test_cli_analyze_missing_file():
    assert main(["analyze", "/no/such/file.eml"]) == 1


def test_cli_demo_runs(capfd):
    assert main(["demo"]) == 0


def test_cli_report_file(tmp_path):
    report = tmp_path / "report.md"
    rc = main(["analyze", str(SAMPLES / "legit.eml"), "--no-dns",
               "--report", str(report)])
    assert rc == 0
    assert report.exists()
    assert "LOW" in report.read_text()
