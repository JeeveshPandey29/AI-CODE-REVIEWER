from pathlib import Path

from fastapi.testclient import TestClient

from ai_code_reviewer.dashboard.app import create_app


def test_dashboard_endpoints_end_to_end(tmp_path: Path) -> None:
    target = tmp_path / "sample_repo"
    target.mkdir()
    (target / "app.py").write_text(
        "from flask import request\ndef f():\n    return eval(request.args.get('x'))\n",
        encoding="utf-8",
    )
    hdir = tmp_path / "history"
    client = TestClient(create_app(history_dir=hdir))

    # UI loads
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "AI Code Reviewer" in r_idx.text

    # Plugins endpoint
    r_plug = client.get("/api/plugins")
    assert r_plug.status_code == 200
    assert len(r_plug.json()["plugins"]) == 7

    # Invalid GitHub URL rejected safely
    r_bad_gh = client.post("/api/scan/github", json={"url": "https://evil.com/a/b"})
    assert r_bad_gh.status_code == 400

    # Ollama model discovery blocks non-localhost SSRF URLs
    assert client.get("/api/ollama/models?base_url=http://169.254.169.254").status_code == 400

    # Local scan + snippets captured + history persisted
    r_scan = client.post("/api/scan/local", json={"path": str(target)})
    assert r_scan.status_code == 200
    rec = r_scan.json()
    sid = rec["scan_id"]
    assert rec["report"]["findings"]
    fp = rec["report"]["findings"][0]["fingerprint"]
    assert fp in rec["snippets"]

    # Triage update works without modifying source files
    r_tri = client.post(
        f"/api/history/{sid}/triage",
        json={"fingerprint": fp, "status": "confirmed", "note": "real bug"},
    )
    assert r_tri.status_code == 200
    assert r_tri.json()["triage"]["status"] == "confirmed"

    # Exports work
    assert client.get(f"/api/history/{sid}/export/json").status_code == 200
    assert client.get(f"/api/history/{sid}/export/markdown").status_code == 200
    assert client.get(f"/api/history/{sid}/export/sarif").status_code == 200
    r_html = client.get(f"/api/history/{sid}/export/html")
    assert r_html.status_code == 200
    assert "AI Code Reviewer Security Report" in r_html.text
    r_csv = client.get(f"/api/history/{sid}/export/csv")
    assert r_csv.status_code == 200
    assert "Severity,Confidence" in r_csv.text

    # Snippet scan works in isolation and detects SQL injection
    r_snip = client.post(
        "/api/scan/snippet",
        json={"language": "python", "code": 'cur.execute(f"SELECT * FROM users WHERE id={uid}")\n'},
    )
    assert r_snip.status_code == 200
    assert any(f["cwe"] == "CWE-89" for f in r_snip.json()["report"]["findings"])

    # Path traversal scan_id rejected
    assert client.get("/api/history/..%2F..%2Fetc").status_code in (400, 404)
