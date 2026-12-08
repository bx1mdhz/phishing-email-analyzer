#!/usr/bin/env python3
"""Phishing Email Analyzer v1 — Flask web UI.

Defensive / legal only. Paste an email you received, or upload its .eml
file, and get a risk score with explanations in English and French.
The tool never sends mail, never follows links and never opens attachments.
"""
from pathlib import Path

from flask import Flask, render_template, request

import db as dbmod
from analyzer import analyze_email, report_markdown

app = Flask(__name__)
app.secret_key = "phishing-analyzer-local-only-change-me"


@app.route("/", methods=["GET"])
def index():
    history = dbmod.list_analyses()
    return render_template("index.html", history=history, result=None,
                           message=None)


@app.route("/analyze", methods=["POST"])
def do_analyze():
    message = None
    result = None
    raw = None
    check_dns = request.form.get("check_dns") == "on"
    uploaded = request.files.get("eml_file")
    if uploaded and uploaded.filename:
        raw = uploaded.read()
    else:
        pasted = request.form.get("email_text", "").strip()
        if pasted:
            raw = pasted.encode("utf-8", errors="ignore")
    if raw is None:
        message = "Paste an email or upload a .eml file first."
    else:
        try:
            analysis = analyze_email(raw, check_dns=check_dns)
            analysis_id = dbmod.save_analysis(analysis)
            result = {"id": analysis_id, **analysis.to_dict()}
        except Exception as exc:  # noqa: BLE001 - show the error in the UI
            message = f"Analysis failed: {exc}"
    history = dbmod.list_analyses()
    return render_template("index.html", history=history, result=result,
                           message=message)


@app.route("/report/<int:analysis_id>", methods=["GET"])
def report(analysis_id):
    data = dbmod.get_analysis(analysis_id)
    if not data:
        return "Report not found.", 404
    fmt = request.args.get("format", "html")
    if fmt == "md":
        from analyzer import AnalysisResult, Finding
        result = AnalysisResult(
            subject=data["subject"], sender=data["sender"],
            sender_domain=data["sender_domain"],
            risk_score=data["risk_score"], verdict=data["verdict"],
            verdict_fr=data["verdict_fr"],
            findings=[Finding(**f) for f in data["findings"]],
            links=data["links"], attachments=data["attachments"],
            created_at=data["created_at"],
        )
        return report_markdown(result), 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition":
                f"attachment; filename=phishing-report-{analysis_id}.md",
        }
    return render_template("report.html", result=data)


@app.route("/samples/<name>", methods=["GET"])
def sample(name):
    if name not in ("phishing.eml", "legit.eml"):
        return "Sample not found.", 404
    path = Path(__file__).parent / "samples" / name
    return path.read_text(encoding="utf-8"), 200, {
        "Content-Type": "text/plain; charset=utf-8",
    }


if __name__ == "__main__":
    print("Phishing Email Analyzer v1 — http://127.0.0.1:3131")
    print("Defensive use only: analyse emails you received; never click "
          "links in a suspicious message.")
    app.run(host="127.0.0.1", port=3131, debug=False)
