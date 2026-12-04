"""Synthetic mutation benchmark for SBOM-Path-Guard.

Consistent workflow templates are generated, then ONE mutation is injected per
case (ground truth = the injected rule).  Unmutated templates are the negatives.
A naive baseline (a regex that only compares the file names written after
`-o ...=` / `sbom:` ) is evaluated on the same cases.
NOTE: synthetic evaluation is circular by construction (we wrote both the
mutations and the rules); it measures rule coverage, not real-world accuracy.
"""
import json, os, re, sys, itertools, textwrap
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from sbompath.parser import parse_text
from sbompath.engine import analyze

PATHS = ["sbom.json", "out/sbom.json", "reports/app.cdx.json", "build/bom.json", "dist/app.spdx.json"]
TOOLS = [  # (generator template, consumer template)
 ("syft . -o cyclonedx-json={p}", "grype sbom:{p}"),
 ("syft . -o spdx-json={p}", "trivy sbom {p}"),
 ("trivy fs --format cyclonedx --output {p} .", "grype sbom:{p}"),
 ("cdxgen -o {p} .", "grype sbom:{p}"),
 ("syft . -o cyclonedx-json={p}", "osv-scanner --sbom={p}"),
]
def alt(p):
    root, ext = p.rsplit(".", 1)
    return root + "-x." + ext
def alt_dir(p): return "other/" + os.path.basename(p)
def alt_ext(p): return p[:-5] + ".xml" if p.endswith(".json") else p + ".json"

def single(gen, con, p, cp=None):
    return f"""name: t
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: {gen.format(p=p)}
      - run: {con.format(p=cp or p)}
"""
def two(gen, con, p, up_name="s", dl_name="s", needs=True, upload=True, up_path=None, wd_gen=None, cp=None):
    nd = "    needs: gen\n" if needs else ""
    upl = f"      - uses: actions/upload-artifact@v4\n        with: {{name: {up_name}, path: {up_path or p}}}\n" if upload else ""
    wd = f"        working-directory: {wd_gen}\n" if wd_gen else ""
    return f"""name: t
on: push
jobs:
  gen:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: {gen.format(p=p)}
{wd}{upl}  scan:
    runs-on: ubuntu-latest
{nd}    steps:
      - uses: actions/download-artifact@v4
        with: {{name: {dl_name}}}
      - run: {con.format(p=cp or os.path.basename(p))}
"""
def swap(gen, con, p):
    return f"""name: t
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: {con.format(p=p)}
      - run: {gen.format(p=p)}
"""
def wdmis(gen, con, p):
    return f"""name: t
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - working-directory: app
        run: {gen.format(p=p)}
      - run: {con.format(p=p)}
"""
def nowd_ok(gen, con, p):
    return f"""name: t
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - working-directory: app
        run: {gen.format(p=p)}
      - working-directory: app
        run: {con.format(p=p)}
"""
def noprod(gen, con, p):
    return f"""name: t
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: {con.format(p=p)}
"""
def masked(gen, con, p):
    return single(gen, con, p).rstrip("\n") + " || true\n"

def cases():
    out = []
    for (g, c), p in itertools.product(TOOLS, PATHS):
        if "osv" in c and p.endswith("xml"): continue
        k = f"{g.split()[0]}->{c.split()[0]}|{p}"
        out += [
         (k+"|ok_single",   single(g, c, p), []),
         (k+"|ok_artifact", two(g, c, p), []),
         (k+"|ok_workdir",  nowd_ok(g, c, p), []),
         (k+"|typo",        single(g, c, p, alt(p)), ["R1"]),
         (k+"|dir",         single(g, c, p, alt_dir(p)), ["R1"]),
         (k+"|ext",         single(g, c, p, alt_ext(p)), ["R1"]),
         (k+"|workdir",     wdmis(g, c, p), ["R2"]),
         (k+"|artname",     two(g, c, p, dl_name="s2", cp=p), ["R4"]),
         (k+"|noupload",    two(g, c, p, upload=False, cp=p), ["R4"]),
         (k+"|noneeds",     two(g, c, p, needs=False, cp=p), ["R4"]),
         (k+"|dirassumed",  two(g, c, p, cp=p), [] if "/" not in p else ["R4"]),
         (k+"|order",       swap(g, c, p), ["R3"]),
         (k+"|noproducer",  noprod(g, c, p), ["R5"]),
         (k+"|masked",      masked(g, c, p), ["R6"]),
        ]
    return out

# ---- naive baseline: compare the file names that follow generator/consumer flags
GEN_RE = re.compile(r"(?:-o\s+\S+?=|--output\s+|-o\s+)(\S+)")
CON_RE = re.compile(r"(?:sbom:|trivy sbom\s+|--sbom=)(\S+)")
def naive(text):
    gens = [m.group(1) for m in GEN_RE.finditer(text)]
    cons = [m.group(1) for m in CON_RE.finditer(text)]
    if not gens or not cons: return []
    return ["R1"] if any(c not in gens for c in cons) else []

def predicted(text, min_sev="warning"):
    order = {"info": 0, "warning": 1, "error": 2}
    wf = parse_text(text, "b.yml")
    return sorted({f.rule_id for f in analyze(wf) if order[f.severity] >= order[min_sev]})

def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return round(p, 3), round(r, 3), round(2*p*r/(p+r), 3) if p + r else 0.0

def run():
    cs = cases()
    res = {"n_cases": len(cs), "n_negative": sum(1 for *_, t in cs if not t)}
    per = {}
    for name, fn in (("sbompath", predicted), ("naive_regex", naive)):
        tp = fp = fn_ = 0; byrule = {}
        for key, text, truth in cs:
            pred = set(fn(text)); tr = set(truth)
            for r in pred | tr:
                d = byrule.setdefault(r, [0, 0, 0])
                if r in pred and r in tr: d[0] += 1
                elif r in pred: d[1] += 1
                else: d[2] += 1
            # R6/R5 etc counted per rule above
        T = [sum(v[i] for v in byrule.values()) for i in range(3)]
        per[name] = {"overall": dict(zip(("precision", "recall", "f1"), prf(*T))), "counts": T,
                     "by_rule": {r: dict(zip(("precision", "recall", "f1"), prf(*v)), tp=v[0], fp=v[1], fn=v[2]) for r, v in sorted(byrule.items())}}
    res["results"] = per
    # misses for inspection
    res["sbompath_errors"] = [(k, truth, predicted(t)) for k, t, truth in cs if sorted(truth) != predicted(t)][:20]
    return res

if __name__ == "__main__":
    r = run()
    os.makedirs(os.path.join(os.path.dirname(__file__), "results"), exist_ok=True)
    json.dump(r, open(os.path.join(os.path.dirname(__file__), "results", "benchmark.json"), "w"), indent=1)
    print(json.dumps({k: v for k, v in r.items() if k != "sbompath_errors"}, indent=1))
    print("MISMATCHES:", len(r["sbompath_errors"])); [print(" ", x) for x in r["sbompath_errors"][:12]]
