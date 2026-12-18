"""Local web server for pathwatch's report: settings dialog, AI evaluation and PDF export.

Why a server at all: a report opened as a plain file can't save an API key, call the Python code or run
Chrome. Security model (it only listens on this machine, but web pages in your browser can still reach
localhost, so it is hardened anyway):
  * binds 127.0.0.1 only;
  * the Host header must be 127.0.0.1/localhost with our port (blocks DNS-rebinding);
  * every POST needs a random per-run nonce in a custom header, delivered only in the served page, plus a
    JSON content type and a matching Origin (blocks cross-site requests);
  * API keys are accepted but never returned, logged, or written into the report.
"""
import http.server
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import urllib.parse
from pathlib import Path

import pathwatch as pw
import pathwatch_ai as ai
import pathwatch_settings as cfg

MAX_BODY = 1_000_000
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
       "img-src 'self' data: blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
_analysis_lock = threading.Lock()


def find_chrome():
    """A Chrome/Chromium/Edge binary for headless PDF printing, or None."""
    cands = [os.environ.get("PATHWATCH_CHROME", ""),
             "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
             "/Applications/Chromium.app/Contents/MacOS/Chromium",
             "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    cands += [shutil.which(n) or "" for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge")]
    return next((c for c in cands if c and os.access(c, os.X_OK)), None)


def make_pdf(port, maskip, maskowner, include_ai):
    chrome = find_chrome()
    if not chrome:
        raise FileNotFoundError("no Chrome")
    q = urllib.parse.urlencode({"print": 1, "maskip": int(maskip), "maskowner": int(maskowner), "ai": int(include_ai)})
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "report.pdf"
        # A throwaway profile so this never touches (or waits on) the user's running browser.
        cmd = [chrome, "--headless=new", "--disable-gpu", f"--user-data-dir={d}/profile", "--no-first-run",
               "--no-default-browser-check", "--hide-scrollbars", "--window-size=1200,900",
               "--virtual-time-budget=8000", "--no-pdf-header-footer", f"--print-to-pdf={out}",
               f"http://127.0.0.1:{port}/report.html?{q}"]
        subprocess.run(cmd, capture_output=True, timeout=120)
        if not out.exists() or out.stat().st_size < 1000:
            raise RuntimeError("Chrome did not produce a PDF")
        return out.read_bytes()


def providers_state():
    out = {}
    for p in cfg.PROVIDERS:
        src = cfg.key_source(p) or ("sdk" if p == "claude" else None)
        info = {"source": src, "env": cfg.KEY_ENV[p], "default_model": ai.default_model(p), "default_base": ""}
        if p != "claude":
            import ai_openai_compat
            info["default_base"] = ai_openai_compat.PROVIDERS[p]["base"]
        out[p] = info
    return out


def state():
    return {"providers": providers_state(), "settings": cfg.load(), "pdf": bool(find_chrome())}


def opts_from_settings():
    s = cfg.load()
    p = s["provider"]
    return {"provider": p, "model": s["models"].get(p) or None, "base_url": s["base_urls"].get(p) or None,
            "hours": s["hours"], "redact_ips": s["redact_ips"], "redact_owners": s["redact_owners"], "notes": s["notes"]}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "pathwatch"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # silent: never risk logging request bodies
        pass

    # ---- plumbing
    def _send(self, code, ctype, body, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, "application/json", json.dumps(obj).encode())

    def _host_ok(self):
        p = self.server.port
        return self.headers.get("Host", "") in (f"127.0.0.1:{p}", f"localhost:{p}")

    # ---- GET
    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "bad Host header"})
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/report.html"):
            if not pw.REPORT.exists():
                pw.make_report(24)
            html = pw.REPORT.read_text().replace("__PW_SRV__", self.server.nonce)
            return self._send(200, "text/html; charset=utf-8", html.encode())
        if path == "/api/state":
            return self._json(200, state())
        self._json(404, {"error": "not found"})

    # ---- POST
    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "bad Host header"})
        origin = self.headers.get("Origin")
        if origin and origin not in (f"http://127.0.0.1:{self.server.port}", f"http://localhost:{self.server.port}"):
            return self._json(403, {"error": "bad Origin"})
        if not secrets.compare_digest(self.headers.get("X-Pathwatch-Nonce", ""), self.server.nonce):
            return self._json(403, {"error": "missing or wrong nonce; reload the page"})
        if "application/json" not in self.headers.get("Content-Type", ""):
            return self._json(415, {"error": "JSON only"})
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            return self._json(413, {"error": "request too large"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._json(400, {"error": "invalid JSON"})
        path = urllib.parse.urlparse(self.path).path
        try:
            self._route(path, body)
        except ai.NeedKey as e:
            print(f"AI evaluation failed (key): {e}")
            self._json(401, {"error": str(e)})
        except ai.ProviderError as e:
            print(f"AI evaluation failed: {e}")
            self._json(502, {"error": str(e)})
        except ValueError as e:
            self._json(400, {"error": str(e)})
        except Exception as e:  # never leak internals or request data
            print(f"server error on {path}: {type(e).__name__}: {str(e)[:200]}")
            self._json(500, {"error": "internal error (see the pathwatch terminal)"})

    def _route(self, path, body):
        if path == "/api/settings":
            return self._json(200, {"settings": cfg.save(body)})
        if path == "/api/key":
            prov = body.get("provider")
            if prov not in cfg.PROVIDERS:
                raise ValueError("unknown provider")
            if body.get("clear"):
                cfg.clear_key(prov)
            else:
                cfg.set_key(prov, body.get("key"), bool(body.get("remember")))
            return self._json(200, {"providers": providers_state()})
        if path == "/api/preview":
            o = opts_from_settings()
            prep = ai.prepare(o)
            return self._json(200, {"provider": ai.LABEL[o["provider"]], "model": prep["model"], "system": prep["system"],
                                    "summary": prep["summary"], "chars": len(prep["system"]) + len(prep["summary"]),
                                    "redact_ips": o["redact_ips"], "redact_owners": o["redact_owners"]})
        if path == "/api/analyze":
            o = opts_from_settings()
            key = cfg.resolve_key(o["provider"])
            if key is None and o["provider"] != "claude":
                raise ai.NeedKey(f"No API key for {ai.LABEL[o['provider']]}. Add one in Settings first.")
            if not _analysis_lock.acquire(blocking=False):
                return self._json(409, {"error": "an evaluation is already running"})
            try:
                print(f"AI evaluation started ({o['provider']})...")
                record = ai.run_analysis(o, key)
                pw.make_report(24)
                print("AI evaluation saved to analysis.json")
            finally:
                _analysis_lock.release()
            return self._json(200, {"analysis": record})
        if path == "/api/pdf":
            try:
                pdf = make_pdf(self.server.port, bool(body.get("maskip")), bool(body.get("maskowner")), bool(body.get("ai", True)))
            except FileNotFoundError:
                return self._json(501, {"error": "Chrome was not found"})
            except (RuntimeError, subprocess.TimeoutExpired):
                return self._json(500, {"error": "PDF generation failed (Chrome did not finish)"})
            return self._send(200, "application/pdf", pdf, {"Content-Disposition": 'attachment; filename="pathwatch.pdf"'})
        self._json(404, {"error": "not found"})


def start(port=8765):
    """Start the server on the first free port at or above `port`; returns the server (has .port, .nonce)."""
    last = None
    for p in range(port, port + 20):
        try:
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", p), Handler)
        except OSError as e:
            last = e
            continue
        srv.port, srv.nonce = p, secrets.token_urlsafe(24)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
    raise last
