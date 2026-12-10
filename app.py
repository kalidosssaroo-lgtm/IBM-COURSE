
import csv, io, os, sqlite3
from datetime import date, datetime
from flask import Flask, jsonify, render_template, request, send_file

app = Flask(__name__)
DB = os.path.join(os.path.dirname(__file__), "vulnerabilities.db")

def db_connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db_connect() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS vulnerabilities(
        id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, asset TEXT NOT NULL,
        severity TEXT NOT NULL, internet_exposed TEXT NOT NULL, known_exploit TEXT NOT NULL,
        status TEXT NOT NULL, discovered_date TEXT NOT NULL, risk_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL, recommendation TEXT NOT NULL)""")

def assess(severity, exposed, exploit, found):
    score = {"Low":10, "Medium":30, "High":55, "Critical":70}[severity]
    score += 15 if exposed == "Yes" else 0
    score += 15 if exploit == "Yes" else 0
    age = max(0, (date.today() - datetime.strptime(found, "%Y-%m-%d").date()).days)
    score += 10 if age > 30 else (5 if age > 7 else 0)
    score = min(score, 100)
    if score >= 80:
        level, advice = "Critical", "Fix immediately; consider isolating the affected asset."
    elif score >= 60:
        level, advice = "High", "Prioritize a patch or mitigation within 24-48 hours."
    elif score >= 35:
        level, advice = "Medium", "Schedule remediation and verify the fix."
    else:
        level, advice = "Low", "Track the issue and apply routine security updates."
    return score, level, advice

def validate(data):
    keys = ["title","asset","severity","internet_exposed","known_exploit","status","discovered_date"]
    for key in keys:
        if not str(data.get(key,"")).strip():
            raise ValueError(key.replace("_"," ").title() + " is required.")
    if data["severity"] not in ["Low","Medium","High","Critical"]: raise ValueError("Invalid severity.")
    if data["internet_exposed"] not in ["Yes","No"] or data["known_exploit"] not in ["Yes","No"]:
        raise ValueError("Exposure and exploit values must be Yes or No.")
    if data["status"] not in ["Open","In Progress","Resolved"]: raise ValueError("Invalid status.")
    datetime.strptime(data["discovered_date"], "%Y-%m-%d")
    title, asset = data["title"].strip(), data["asset"].strip()
    if len(title)>150 or len(asset)>150: raise ValueError("Title and asset must be 150 characters or fewer.")
    return (title, asset, data["severity"], data["internet_exposed"], data["known_exploit"],
            data["status"], data["discovered_date"], *assess(data["severity"],data["internet_exposed"],
            data["known_exploit"],data["discovered_date"]))

@app.route("/")
def home(): return render_template("index.html")

@app.get("/api/vulnerabilities")
def listing():
    with db_connect() as con:
        rows=con.execute("SELECT * FROM vulnerabilities ORDER BY risk_score DESC,id DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/vulnerabilities")
def add():
    try:
        values=validate(request.get_json(force=True))
        with db_connect() as con:
            cur=con.execute("""INSERT INTO vulnerabilities(title,asset,severity,internet_exposed,
            known_exploit,status,discovered_date,risk_score,risk_level,recommendation)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",values)
            row=con.execute("SELECT * FROM vulnerabilities WHERE id=?",(cur.lastrowid,)).fetchone()
        return jsonify(dict(row)),201
    except (ValueError,KeyError) as e: return jsonify(error=str(e)),400

@app.patch("/api/vulnerabilities/<int:rid>")
def update(rid):
    try:
        values=validate(request.get_json(force=True))
        with db_connect() as con:
            cur=con.execute("""UPDATE vulnerabilities SET title=?,asset=?,severity=?,internet_exposed=?,
            known_exploit=?,status=?,discovered_date=?,risk_score=?,risk_level=?,recommendation=? WHERE id=?""",
            values+(rid,))
            if not cur.rowcount: return jsonify(error="Record not found."),404
            row=con.execute("SELECT * FROM vulnerabilities WHERE id=?",(rid,)).fetchone()
        return jsonify(dict(row))
    except (ValueError,KeyError) as e: return jsonify(error=str(e)),400

@app.delete("/api/vulnerabilities/<int:rid>")
def delete(rid):
    with db_connect() as con: cur=con.execute("DELETE FROM vulnerabilities WHERE id=?",(rid,))
    if not cur.rowcount: return jsonify(error="Record not found."),404
    return jsonify(message="Deleted.")

@app.get("/api/stats")
def stats():
    with db_connect() as con:
        total=con.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        opened=con.execute("SELECT COUNT(*) FROM vulnerabilities WHERE status='Open'").fetchone()[0]
        critical=con.execute("SELECT COUNT(*) FROM vulnerabilities WHERE risk_level='Critical'").fetchone()[0]
        resolved=con.execute("SELECT COUNT(*) FROM vulnerabilities WHERE status='Resolved'").fetchone()[0]
        counts={r["risk_level"]:r["n"] for r in con.execute(
            "SELECT risk_level,COUNT(*) n FROM vulnerabilities GROUP BY risk_level")}
    return jsonify(total=total,open=opened,critical=critical,resolved=resolved,
                   risk_counts={x:counts.get(x,0) for x in ["Critical","High","Medium","Low"]})

@app.get("/export")
def export():
    out=io.StringIO(); writer=csv.writer(out)
    writer.writerow(["ID","Title","Asset","Severity","Internet Exposed","Known Exploit",
                     "Status","Discovered Date","Risk Score","Risk Level","Recommendation"])
    with db_connect() as con:
        rows=con.execute("""SELECT id,title,asset,severity,internet_exposed,known_exploit,status,
        discovered_date,risk_score,risk_level,recommendation FROM vulnerabilities ORDER BY risk_score DESC""")
        writer.writerows(rows.fetchall())
    memory=io.BytesIO(out.getvalue().encode("utf-8-sig")); memory.seek(0)
    return send_file(memory,mimetype="text/csv",as_attachment=True,download_name="vulnerability_report.csv")

if __name__ == "__main__":
    init_db()
    print("Backend running. Open http://127.0.0.1:5000")
    app.run(debug=True)
