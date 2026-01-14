from flask import Flask, render_template, request, jsonify
import subprocess, re, logging, requests, threading, uuid, time, socket

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

DOMAIN_REGEX = re.compile(r"^(?!-)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,}$")
IP_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

DNS_WORDLIST = [
    "www", "api", "admin", "dev", "test", "staging",
    "beta", "internal", "vpn", "mail", "portal",
    "dashboard", "auth", "secure"
]

jobs = {}

def validate_target(t):
    return t == "localhost" or DOMAIN_REGEX.match(t) or IP_REGEX.match(t)

def is_domain(t):
    return DOMAIN_REGEX.match(t)

def is_local_or_ip(t):
    return t == "localhost" or IP_REGEX.match(t)

def run(cmd, timeout=120):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except:
        return ""

def enumerate_subdomains(domain):
    subs = set()
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=15)
        for e in r.json():
            for s in e.get("name_value", "").split("\n"):
                if "*" not in s:
                    subs.add(s.strip())
    except:
        pass
    return sorted(subs)

def dns_bruteforce(domain):
    found = set()
    for w in DNS_WORDLIST:
        sub = f"{w}.{domain}"
        try:
            socket.gethostbyname(sub)
            found.add(sub)
            time.sleep(0.1)
        except:
            continue
    return sorted(found)

def probe_http(host):
    for p in [80,443,8080,8443,3000,5000,8000,9000]:
        for scheme in ["http","https"]:
            try:
                r = requests.get(f"{scheme}://{host}:{p}", timeout=3, allow_redirects=True)
                return {"alive":True,"url":r.url,"status":r.status_code}
            except:
                continue
    return {"alive":False}

def scan_ports(target, mode):
    profiles = {
        "safe":"80,443,8080",
        "extended":"80,443,8080,8443,3000,5000,8000,9000,22",
        "full":"-"
    }

    if is_local_or_ip(target):
        cmd = ["nmap","-sT","--open","-oG","-",target]
    else:
        cmd = ["nmap","-Pn","-sT","--open","-p",profiles[mode],"-oG","-",target]

    out = run(cmd)
    ports = []

    for line in out.splitlines():
        if "Ports:" in line:
            for e in line.split("Ports:")[1].split(","):
                f = e.strip().split("/")
                if len(f)>4 and f[1]=="open":
                    ports.append({"port":f[0],"service":f[4] or "unknown"})

    return ports, out

def recon_worker(job_id,target,scan_mode):
    job = jobs[job_id]
    job["status"] = "running"

    job["progress"] = "Scanning ports"
    ports, raw = scan_ports(target, scan_mode)
    job["data"]["ports"] = ports
    job["data"]["nmap_raw"] = raw

    subs = set()
    if is_domain(target):
        job["progress"] = "Passive subdomain enumeration"
        subs.update(enumerate_subdomains(target))

        job["progress"] = "DNS brute-force enumeration"
        subs.update(dns_bruteforce(target))

        job["progress"] = "Probing subdomains"
        job["data"]["subdomain_results"] = [
            {"name":s,"probe":probe_http(s)} for s in sorted(subs)[:40]
        ]

    job["status"] = "done"
    job["progress"] = "Recon completed"

@app.route("/",methods=["GET","POST"])
def index():
    if request.method=="POST":
        target = request.form.get("target","").strip()
        scan_mode = request.form.get("scan_mode","safe")

        if not validate_target(target):
            return render_template("index.html", error="Invalid target")

        job_id = str(uuid.uuid4())
        jobs[job_id] = {
            "status":"queued",
            "progress":"Queued",
            "data":{
                "target":target,
                "scan_mode":scan_mode,
                "ports":[],
                "subdomain_results":[],
                "nmap_raw":""
            }
        }

        threading.Thread(
            target=recon_worker,
            args=(job_id,target,scan_mode),
            daemon=True
        ).start()

        return render_template("index.html", job_id=job_id)

    return render_template("index.html")

@app.route("/status/<job_id>")
def status(job_id):
    return jsonify(jobs.get(job_id,{}))

if __name__=="__main__":
    app.run(host="0.0.0.0",port=5001,debug=True)