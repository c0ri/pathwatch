#!/usr/bin/env python3
"""pathwatch: hop-by-hop path monitor with a visual report.

  python3 pathwatch.py run HOST [--port 22]     # collect + keep report.html fresh
  python3 pathwatch.py report                   # regenerate report.html from the log
  python3 pathwatch.py analyze [--dry-run]      # optional AI evaluation (Claude / OpenAI / Grok)

Every --trace-interval seconds it runs traceroute (per-hop IPs, loss, RTT).
Every --tcp-interval seconds it times a TCP connect to HOST:PORT (what SSH needs).
Open report.html in a browser; it auto-refreshes while `run` is going.
"""
import argparse, ipaddress, json, re, socket, subprocess, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = HERE / "pathwatch.jsonl"
REPORT = HERE / "report.html"
TOKEN = re.compile(r"(\*)|(\d{1,3}(?:\.\d{1,3}){3})|(\d+(?:\.\d+)?) ms")
lock = threading.Lock()


def log(rec):
    rec["t"] = time.time()
    with lock, LOG.open("a") as f:
        f.write(json.dumps(rec) + "\n")


def parse_traceroute(out):
    hops = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\s+(.*)", line)
        if not m:
            continue
        ips, rtts, lost = [], [], 0
        for star, ip, rtt in TOKEN.findall(m.group(2)):
            if star:
                lost += 1
            elif ip:
                if ip not in ips:
                    ips.append(ip)
            elif rtt:
                rtts.append(float(rtt))
        hops.append({"n": int(m.group(1)), "ips": ips, "rtts": rtts, "lost": lost})
    return hops


ASN_CACHE = HERE / "pathwatch.asn.json"
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def ip_class(ip):
    """public | private (RFC 1918 etc.) | cgnat (100.64/10, ISP-internal) | special."""
    a = ipaddress.ip_address(ip)
    if a in CGNAT:
        return "cgnat"
    if a.is_private:
        return "private"
    return "public" if a.is_global else "special"


def load_asn_cache():
    try:
        return json.loads(ASN_CACHE.read_text())
    except (OSError, ValueError):
        return {}


def lookup_asns(ips):
    """Owner/ASN for public IPs not yet cached, via Team Cymru's bulk whois (one TCP query).
    Only public IPs are sent; private/CGNAT addresses never leave this machine."""
    cache = load_asn_cache()
    todo = sorted({ip for ip in ips if ip not in cache and ip_class(ip) == "public"})
    if not todo:
        return cache
    try:
        with socket.create_connection(("whois.cymru.com", 43), timeout=10) as s:
            s.sendall(("begin\nverbose\n" + "\n".join(todo) + "\nend\n").encode())
            s.settimeout(10)
            buf = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
    except OSError as e:
        print(f"asn lookup failed ({e}); will retry later")
        return cache
    for line in buf.decode(errors="replace").splitlines():
        f = [x.strip() for x in line.split("|")]
        if len(f) >= 7 and f[1] in todo:
            cache[f[1]] = {"asn": f[0], "prefix": f[2], "cc": f[3], "registry": f[4], "name": f[6]}
    for ip in todo:  # unknown to Cymru: remember that, so we don't ask every cycle
        cache.setdefault(ip, {"asn": "NA", "prefix": "", "cc": "", "registry": "", "name": ""})
    ASN_CACHE.write_text(json.dumps(cache, indent=1))
    return cache


def do_trace(host, dest_ip):
    try:
        out = subprocess.run(["traceroute", "-n", "-q", "3", "-w", "1", "-m", "25", host],
                             capture_output=True, text=True, timeout=120).stdout
    except subprocess.TimeoutExpired:
        out = ""
    hops = parse_traceroute(out)
    log({"type": "trace", "hops": hops, "reached": any(dest_ip in h["ips"] for h in hops)})
    return hops


def do_tcp(host, port):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=3):
            pass
        log({"type": "tcp", "ms": round((time.time() - t0) * 1000, 1), "err": None})
    except OSError as e:
        log({"type": "tcp", "ms": None, "err": str(e)})


def run(a):
    dest_ip = socket.gethostbyname(a.host)
    end = time.time() + a.duration if a.duration else None
    stop = threading.Event()

    def tcp_loop():
        while not stop.is_set():
            do_tcp(a.host, a.port)
            stop.wait(a.tcp_interval)

    threading.Thread(target=tcp_loop, daemon=True).start()
    where = str(REPORT)
    if not a.no_serve:
        try:
            sys.path.insert(0, str(HERE))
            import pathwatch_server
            where = f"http://127.0.0.1:{pathwatch_server.start(a.web_port).port}/  (settings, AI evaluation and PDF work here)"
        except Exception as e:
            print(f"(local server not started: {e}; the report file still works)")
    print(f"watching {a.host} ({dest_ip}) tcp/{a.port}; open {where}  (Ctrl-C to stop)")
    try:
        while not (end and time.time() >= end):
            hops = do_trace(a.host, dest_ip)
            if not a.no_asn:
                lookup_asns([dest_ip] + [ip for h in hops for ip in h["ips"]])
            make_report(a.hours, a.host, a.port)
            stop.wait(a.trace_interval)
    except KeyboardInterrupt:
        pass
    stop.set()
    make_report(a.hours, a.host, a.port)


META = HERE / "pathwatch.meta.json"
ANALYSIS = HERE / "analysis.json"


def load_meta():
    try:
        m = json.loads(META.read_text())
        return m.get("host", ""), m.get("port", "")
    except (OSError, ValueError):
        return "", ""


def load_log(hours):
    """(traces, tcp) records from the last `hours` hours, oldest first."""
    traces, tcp = [], []
    cutoff = time.time() - hours * 3600
    if LOG.exists():
        for line in LOG.read_text().splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r["t"] < cutoff:
                continue
            (traces if r["type"] == "trace" else tcp).append(r)
    return traces, tcp


def make_report(hours, host="", port=""):
    if host:
        META.write_text(json.dumps({"host": host, "port": port}))
    else:
        host, port = load_meta()
    traces, tcp = load_log(hours)
    traces = traces[-1500:]
    try:
        hostip = socket.gethostbyname(host) if host else ""
    except OSError:
        hostip = ""
    cache = load_asn_cache()
    ips = {ip for t in traces for h in t["hops"] for ip in h["ips"]} | ({hostip} if hostip else set())
    ipinfo = {ip: {"cls": ip_class(ip), **cache.get(ip, {})} for ip in ips}
    try:
        analysis = json.loads(ANALYSIS.read_text())
    except (OSError, ValueError):
        analysis = None
    data = {"host": host, "hostip": hostip, "port": port, "traces": traces, "tcp": tcp[-20000:], "ipinfo": ipinfo,
            "analysis": analysis}
    # The data sits inside a <script> tag: escape < > & so no value (a whois owner name, AI output, a
    # hostname) can contain "</script>" or "<!--" and break out of it. \u003c etc. are still valid JSON.
    blob = json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    blob = blob.replace("__PW_SRV__", "__PW_SRV\\u005f_")  # the server-nonce placeholder must only appear once, in the template
    REPORT.write_text(HTML_FILE.read_text().replace("__DATA__", blob))
    print(f"report: {REPORT} ({len(traces)} traces, {len(tcp)} tcp probes)")


HTML_FILE = HERE / "report_template.html"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("host")
    r.add_argument("--port", type=int, default=22)
    r.add_argument("--trace-interval", type=float, default=30)
    r.add_argument("--tcp-interval", type=float, default=5)
    r.add_argument("--hours", type=float, default=24, help="history shown in the report")
    r.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = until Ctrl-C)")
    r.add_argument("--no-asn", action="store_true", help="don't look up owner/ASN of public hops (Team Cymru whois)")
    r.add_argument("--no-serve", action="store_true", help="don't start the local web server for the report")
    r.add_argument("--web-port", type=int, default=8765, help="local web server port (default 8765, 127.0.0.1 only)")
    sv = sub.add_parser("serve", help="serve the existing report with settings/AI/PDF, without collecting")
    sv.add_argument("--web-port", type=int, default=8765)
    p = sub.add_parser("report")
    p.add_argument("--hours", type=float, default=24)
    an = sub.add_parser("analyze", help="AI evaluation of the collected data (Claude, OpenAI or Grok); opt-in, sends a summary")
    an.add_argument("--provider", choices=["claude", "openai", "grok"], default="claude")
    an.add_argument("--model", help="override the provider's default model")
    an.add_argument("--hours", type=float, default=6, help="how much history to summarise (default 6)")
    an.add_argument("--notes", default="", help="free-text context for the model, e.g. 'double NAT, Wi-Fi extender, Japan'")
    an.add_argument("--redact", action="store_true", help="replace every IP address and the target name with labels before sending")
    an.add_argument("--redact-owners", action="store_true", help="also hide network owner / ASN names (they reveal your ISP)")
    an.add_argument("--dry-run", action="store_true", help="print exactly what would be sent, send nothing")
    an.add_argument("--yes", action="store_true", help="don't ask for confirmation before sending")
    an.add_argument("--key-env", help="environment variable holding the API key (default per provider)")
    an.add_argument("--base-url", help="override the API base URL (openai/grok)")
    args = ap.parse_args()
    if args.cmd == "run":
        run(args)
    elif args.cmd == "report":
        make_report(args.hours)
    elif args.cmd == "serve":
        sys.path.insert(0, str(HERE))
        import pathwatch_server
        make_report(24)
        srv = pathwatch_server.start(args.web_port)
        print(f"serving http://127.0.0.1:{srv.port}/  (Ctrl-C to stop)")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    else:
        sys.path.insert(0, str(HERE))  # so the sibling modules import even under `python -I`
        import pathwatch_ai
        raise SystemExit(pathwatch_ai.analyze(args))
