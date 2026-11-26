import re, sys, random
from datetime import datetime, timedelta
from collections import defaultdict
from flask import Flask, request, render_template_string

app = Flask(__name__)
FAILED = re.compile(r'^(\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]: Failed password for (invalid user )?(\S+) from ([\d.]+)')
OK = re.compile(r'^(\w{3}\s+\d+\s[\d:]{8})\s\S+\ssshd\[\d+\]: Accepted \w+ for (\S+) from ([\d.]+)')

def parse_time(ts):
    return datetime.strptime(f"{datetime.now().year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")

def analyze(text):
    ev = defaultdict(list)  # ip -> [(time, user, success, invalid_user)]
    for line in text.splitlines():
        m = FAILED.match(line)
        if m:
            ev[m.group(4)].append((parse_time(m.group(1)), m.group(3), False, bool(m.group(2))))
            continue
        m = OK.match(line)
        if m:
            ev[m.group(3)].append((parse_time(m.group(1)), m.group(2), True, False))
    alerts = []
    for ip, e in ev.items():
        e.sort()
        fails = [x for x in e if not x[2]]
        times = [x[0] for x in fails]
        burst = max((sum(1 for t in times if 0 <= (t - s).total_seconds() <= 120) for s in times), default=0)
        invalid = {x[1] for x in fails if x[3]}
        block = f"sudo ufw deny from {ip}"
        if burst >= 5:
            hit = next((x for x in e if x[2] and any(f[0] < x[0] for f in fails)), None)
            if hit:
                alerts.append(dict(ip=ip, sev="CRITICAL", type="Possible account compromise",
                    detail=f"{burst} failed logins then SUCCESS as '{hit[1]}'",
                    mitre="T1110 Brute Force, T1078 Valid Accounts", fix=block + f" ; reset password for {hit[1]}"))
            else:
                alerts.append(dict(ip=ip, sev="HIGH", type="SSH brute force",
                    detail=f"{burst} failed logins within 2 minutes", mitre="T1110 Brute Force", fix=block))
        if len(invalid) >= 3:
            alerts.append(dict(ip=ip, sev="MEDIUM", type="Username enumeration",
                detail=f"Tried {len(invalid)} invalid users: {', '.join(sorted(invalid))}",
                mitre="T1087 Account Discovery", fix=block))
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    return sorted(alerts, key=lambda a: order[a["sev"]]), len(ev)

PAGE = """
<!doctype html><title>SentinelLog</title>
<style>
body{font-family:Arial;max-width:950px;margin:30px auto;background:#0f172a;color:#e2e8f0}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #334155;text-align:left;font-size:14px}
.CRITICAL{color:#f87171;font-weight:bold}.HIGH{color:#fb923c;font-weight:bold}.MEDIUM{color:#facc15}
button{background:#38bdf8;border:0;padding:8px 16px;border-radius:6px}code{color:#86efac}
</style>
<h1>SentinelLog - SSH Attack Detector</h1>
<form method=post enctype=multipart/form-data>
<input type=file name=log required> <button>Analyze</button></form>
{% if alerts is not none %}
<h3>{{ alerts|length }} alerts from {{ n }} source IPs</h3>
<table><tr><th>Severity</th><th>IP</th><th>Type</th><th>Detail</th><th>MITRE</th><th>Action</th></tr>
{% for a in alerts %}<tr><td class="{{a.sev}}">{{a.sev}}</td><td>{{a.ip}}</td><td>{{a.type}}</td>
<td>{{a.detail}}</td><td>{{a.mitre}}</td><td><code>{{a.fix}}</code></td></tr>{% endfor %}</table>
{% endif %}
"""

@app.route("/", methods=["GET", "POST"])
def index():
    alerts, n = None, 0
    if request.method == "POST":
        alerts, n = analyze(request.files["log"].read().decode(errors="ignore"))
    return render_template_string(PAGE, alerts=alerts, n=n)

def make_sample(path="sample_auth.log"):
    t, lines = datetime.now() - timedelta(hours=1), []
    def add(msg):
        nonlocal t
        t += timedelta(seconds=random.randint(1, 4))
        lines.append(f"{t:%b %d %H:%M:%S} server sshd[{random.randint(1000,9999)}]: {msg}")
    add("Accepted password for nandini from 192.168.1.10 port 50000 ssh2")
    for _ in range(12): add("Failed password for root from 45.33.12.9 port 41000 ssh2")
    add("Accepted password for root from 45.33.12.9 port 41001 ssh2")
    for u in ["admin", "test", "oracle", "ubuntu"]:
        add(f"Failed password for invalid user {u} from 103.21.5.7 port 42000 ssh2")
    open(path, "w").write("\n".join(lines))
    print("Created", path)

if __name__ == "__main__":
    make_sample() if "--sample" in sys.argv else app.run(debug=True)