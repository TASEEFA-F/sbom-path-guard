import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from sbompath import remote
from sbompath.cli import main

BAD = ("name: t\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n"
       "      - run: syft . -o cyclonedx-json=out/sbom.json\n      - run: grype sbom:sbom.json\n")
COMMITTED = ("name: t\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: grype sbom:docs/sbom.json\n")
FILES = {".github/workflows/ci.yml": BAD, ".github/workflows/scan.yml": COMMITTED,
         "docs/sbom.json": "{}", "README.md": "x"}


class Fake(BaseHTTPRequestHandler):
    seen_auth = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Fake.seen_auth.append(self.headers.get("Authorization"))
        p = self.path.split("?")[0]
        if p == "/repos/o/r":
            body = {"default_branch": "main"}
        elif p == "/repos/o/r/git/trees/main":
            body = {"tree": [{"path": k, "type": "blob"} for k in FILES]}
        elif p.startswith("/o/r/main/") or p.startswith("/repos/o/r/contents/"):
            name = p.split("/main/", 1)[-1] if "/main/" in p else p.split("/contents/", 1)[-1]
            if name in FILES:
                self.send_response(200); self.end_headers(); self.wfile.write(FILES[name].encode()); return
            self.send_response(404); self.end_headers(); return
        elif p.startswith("/repos/p/private"):
            self.send_response(404); self.end_headers(); return
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps(body).encode())


@pytest.fixture()
def fake(monkeypatch):
    srv = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    monkeypatch.setattr(remote, "API", base)
    monkeypatch.setattr(remote, "RAW", base)
    Fake.seen_auth = []
    yield base
    srv.shutdown()


def test_parse_forms():
    assert remote.parse_target("github:a/b").label == "a/b"
    assert remote.parse_target("https://github.com/a/b").label == "a/b"
    assert remote.parse_target("https://github.com/a/b.git").label == "a/b"
    assert remote.parse_target("github:a/b@dev").ref == "dev"
    assert remote.parse_target("https://github.com/a/b/tree/main").ref == "main"
    with pytest.raises(remote.RemoteError):
        remote.parse_target("nonsense")


def test_is_remote_only_for_explicit_github_forms():
    assert remote.is_remote("github:a/b") and remote.is_remote("https://github.com/a/b")
    assert not remote.is_remote("a/b") and not remote.is_remote("ci.yml") and not remote.is_remote(".")


def test_scan_reads_workflows_from_github_and_knows_committed_files(fake, capsys):
    code = main(["scan", "github:o/r", "--no-color"])
    out = capsys.readouterr().out
    assert code == 1
    assert "o/r@main/.github/workflows/ci.yml" in out          # shown as a project path, not a temp folder
    assert "PROBLEMS FOUND" in out
    scan_line = [l for l in out.splitlines() if "scan.yml" in l and "PROBLEMS" in l]
    assert not scan_line                                       # docs/sbom.json is committed, so no false alarm


def test_token_is_sent_when_given(fake, capsys):
    main(["scan", "github:o/r", "--token", "abc", "--no-color"])
    assert any(a == "Bearer abc" for a in Fake.seen_auth)


def test_missing_project_gives_clear_message(fake, capsys):
    code = main(["scan", "github:p/private"])
    assert code == 2
    assert "not found" in capsys.readouterr().err.lower()


def test_github_annotation_format(tmp_path, capsys):
    f = tmp_path / "w.yml"
    f.write_text(BAD)
    code = main(["scan", str(f), "-f", "github"])
    out = capsys.readouterr().out
    assert code == 1
    assert out.startswith("::error file=")
    assert ",line=8," in out        # the scanner step is on line 8 of the file
    assert "title=R1 PATH_MISMATCH" in out
