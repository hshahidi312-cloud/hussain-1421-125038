from flask import Flask, render_template_string, request
import psutil
import time

app = Flask(__name__)

# Keywords for detection
SUSPICIOUS = ["keylogger", "logger", "spy", "hook", "capture", "monitor"]

# ---------------- HTML UI ----------------
HTML = """
<!DOCTYPE html>
<html>
<head>
<title>Security Monitor Dashboard</title>

<meta http-equiv="refresh" content="{{ refresh }}">

<style>
body {font-family: Arial; background:#0f172a; color:white; margin:0;}
.header {background:#111827; padding:15px; text-align:center;}
.container {width:90%; margin:auto; margin-top:20px;}

.card {
    background:#1e293b;
    padding:15px;
    border-radius:10px;
    margin-bottom:15px;
}

table {width:100%; border-collapse:collapse;}
th {background:#2563eb; padding:10px;}
td {padding:10px; text-align:center; border-bottom:1px solid #334155;}

.high {color:#ff4d4d; font-weight:bold;}
.medium {color:orange;}
.low {color:#22c55e;}

input {
    padding:8px;
    width:200px;
    border-radius:5px;
    border:none;
}

button {
    padding:8px 12px;
    background:#2563eb;
    color:white;
    border:none;
    border-radius:5px;
    cursor:pointer;
}

.stats {
    display:flex;
    justify-content:space-around;
    margin-bottom:15px;
}
.stat-box {
    background:#1e293b;
    padding:10px;
    border-radius:10px;
    width:30%;
    text-align:center;
}
</style>

</head>

<body>

<div class="header">
<h2>KEYLOGGER DETECTION SYSTEM</h2>
</div>

<div class="container">

<div class="card">

<form method="get">
<input type="text" name="search" placeholder="Search process...">
<button type="submit">Search</button>
</form>

</div>

<div class="stats">
<div class="stat-box">Total Processes<br><b>{{ total }}</b></div>
<div class="stat-box">Suspicious<br><b style="color:#ff4d4d">{{ suspicious_count }}</b></div>
<div class="stat-box">Status<br><b>Monitoring</b></div>
</div>

<div class="card">
<h3>Process List</h3>

<table>
<tr>
<th>PID</th>
<th>Name</th>
<th>Risk</th>
</tr>

{% for p in processes %}

<tr>
<td>{{p.pid}}</td>
<td>{{p.name}}</td>

<td class="{{p.color}}">
{{p.risk}}
</td>

</tr>

{% endfor %}

</table>

</div>

</div>

</body>
</html>
"""

# ---------------- Logic ----------------

def risk_level(name):

    score = 0

    for word in SUSPICIOUS:
        if word in name.lower():
            score += 40

    if score >= 70:
        return "HIGH", "high"
    elif score >= 30:
        return "MEDIUM", "medium"
    else:
        return "LOW", "low"


def scan(search=""):

    results = []

    for p in psutil.process_iter(['pid', 'name']):

        try:
            name = p.info['name']
            pid = p.info['pid']

            if not name:
                continue

            if search.lower() not in name.lower() and search != "":
                continue

            risk, color = risk_level(name)

            results.append({
                "pid": pid,
                "name": name,
                "risk": risk,
                "color": color
            })

        except:
            pass

    return results


# ---------------- Routes ----------------

@app.route("/")
def home():

    search = request.args.get("search", "")

    processes = scan(search)

    suspicious_count = len([p for p in processes if p["risk"] == "HIGH"])

    return render_template_string(
        HTML,
        processes=processes,
        total=len(processes),
        suspicious_count=suspicious_count,
        refresh=5
    )


# ---------------- Run ----------------

if __name__ == "__main__":
    app.run(debug=True)