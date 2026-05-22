from flask import Flask, request, jsonify
from flask_cors import CORS
import requests
import time
import os

app = Flask(__name__)
CORS(app)  # Browser-аас хандахыг зөвшөөрнө

# ── API Keys ──────────────────────────────────────────
VT_API_KEY   = os.environ.get("VT_API_KEY",   "8704297bba3e09575094be887b2da02c0f18b6eec4cb01a45272f916df85cfda")
CLAUDE_API_KEY = os.environ.get("CLAUDE_API_KEY", "")  # .env файлд тавина

# ── VirusTotal ────────────────────────────────────────
@app.route("/api/virustotal", methods=["POST"])
def virustotal():
    url = request.json.get("url", "").strip()
    if not url:
        return jsonify({"error": "URL байхгүй"}), 400

    headers = {"x-apikey": VT_API_KEY}

    try:
        # 1. URL submit
        resp = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url},
            timeout=15
        )
        if not resp.ok:
            return jsonify({"error": f"VT submit алдаа: {resp.status_code}"}), 502

        analysis_id = resp.json()["data"]["id"]

        # 2. Дүн хүлээх (max 20 секунд)
        for _ in range(4):
            time.sleep(5)
            result = requests.get(
                f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                headers=headers,
                timeout=15
            )
            if not result.ok:
                continue
            data = result.json()
            status = data.get("data", {}).get("attributes", {}).get("status")
            if status == "completed":
                attrs = data["data"]["attributes"]
                stats   = attrs.get("stats", {})
                results = attrs.get("results", {})
                engines = [
                    {
                        "name":     name,
                        "category": r.get("category"),
                        "result":   r.get("result")
                    }
                    for name, r in results.items()
                ]
                return jsonify({
                    "malicious":  stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "clean":      stats.get("harmless", 0) + stats.get("undetected", 0),
                    "engines":    engines[:50]
                })

        return jsonify({"error": "VT шинжилгээ удааширлаа. Дахин оролдоно уу."}), 504

    except requests.exceptions.Timeout:
        return jsonify({"error": "VirusTotal timeout — интернэт холболт шалгана уу."}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Claude AI ─────────────────────────────────────────
@app.route("/api/claude", methods=["POST"])
def claude():
    body       = request.json or {}
    url        = body.get("url", "")
    score      = body.get("score", 0)
    findings   = body.get("findings", [])
    vt_summary = body.get("vt_summary", "VirusTotal өгөгдөл байхгүй.")

    api_key = CLAUDE_API_KEY or os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        return jsonify({"error": "CLAUDE_API_KEY тохируулагдаагүй байна."}), 500

    prompt = f"""Та мэдээллийн аюулгүй байдлын шинжээч.
Дараах URL-ийн аюулгүй байдлын дүн шинжилгээ хийнэ үү:

URL: {url}
Эрсдэлийн оноо: {score}/100
Илэрсэн асуудлууд: {'; '.join(findings)}
{vt_summary}

Монгол хэлээр 3-4 өгүүлбэрт:
1. Энэ URL аюулын шалтгаан (байвал)
2. Жинхэнэ URL-тай харьцуулах
3. Хэрэглэгчид тодорхой зөвлөмж

Мэргэжлийн, товч, ойлгомжтой байдлаар."""

    try:
        resp = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "Content-Type":      "application/json",
                "x-api-key":         api_key,
                "anthropic-version": "2023-06-01"
            },
            json={
                "model":      "claude-sonnet-4-20250514",
                "max_tokens": 1000,
                "messages":   [{"role": "user", "content": prompt}]
            },
            timeout=30
        )
        if not resp.ok:
            return jsonify({"error": f"Claude API алдаа: {resp.status_code}"}), 502

        text = resp.json()["content"][0]["text"]
        return jsonify({"analysis": text})

    except requests.exceptions.Timeout:
        return jsonify({"error": "Claude API timeout."}), 504
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Health check ──────────────────────────────────────
@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "vt_key": bool(VT_API_KEY),
        "claude_key": bool(CLAUDE_API_KEY or os.environ.get("ANTHROPIC_API_KEY"))
    })


if __name__ == "__main__":
    print("✅ PhishGuard backend ажиллаж байна → http://localhost:5000")
    app.run(debug=True, port=5000)
