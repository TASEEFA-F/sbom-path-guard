import json, threading, urllib.request, urllib.error
from http.server import ThreadingHTTPServer
from sbompath.gui import server

BAD = open("tests/fixtures/with_mistakes/.github/workflows/ci.yml").read()
GOOD = open("tests/fixtures/correct/.github/workflows/ci.yml").read()

def _post(port, path, body):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req))

def _start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    srv.stage = "final"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

def test_analyze_and_report():
    srv = _start(); port = srv.server_address[1]
    try:
        r = _post(port, "/api/analyze", {"text": BAD, "name": "a.yml", "config": {}})
        assert r["summary"]["errors"] == 2 and r["exit_code"] == 1
        g = _post(port, "/api/analyze", {"text": GOOD, "name": "b.yml", "config": {}})
        assert g["summary"]["errors"] == 0 and g["exit_code"] == 0
        rep = _post(port, "/api/report", {"text": BAD, "name": "a.yml", "format": "sarif", "config": {}})
        assert json.loads(rep["report"])["version"] == "2.1.0"
    finally:
        srv.shutdown()

def test_bad_yaml_gives_error_not_crash():
    srv = _start(); port = srv.server_address[1]
    try:
        try:
            _post(port, "/api/analyze", {"text": "a: [", "name": "x.yml", "config": {}})
            assert False
        except urllib.error.HTTPError as e:
            assert e.code in (400, 422)
    finally:
        srv.shutdown()
