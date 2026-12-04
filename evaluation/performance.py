"""Performance analysis: time and memory of SBOM-Path-Guard."""
import json, os, sys, time, statistics, tracemalloc, subprocess, platform
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from evaluation.benchmark import cases
from sbompath.parser import parse_text
from sbompath.engine import analyze

def once(text):
    t = time.perf_counter(); analyze(parse_text(text, "b.yml")); return (time.perf_counter() - t) * 1000

cs = cases(); texts = [t for _, t, _ in cs]
for t in texts[:20]: once(t)                      # warm up
runs = [[once(t) for t in texts] for _ in range(5)]
per = [statistics.mean(x) for x in zip(*runs)]    # mean of 5 runs for each case
per_s = sorted(per)
res = {"machine": platform.processor() or platform.machine(), "python": platform.python_version(),
       "files": len(texts), "mean_ms": round(statistics.mean(per), 3), "median_ms": round(statistics.median(per), 3),
       "p95_ms": round(per_s[int(.95 * len(per_s))], 3), "max_ms": round(max(per), 3),
       "total_s_for_350": round(sum(per) / 1000, 3)}

def big(n):                                       # n jobs chained with needs, each generates and reads an SBOM
    s = "name: big\non: push\njobs:\n"
    for i in range(n):
        s += f"  j{i}:\n    runs-on: ubuntu-latest\n" + (f"    needs: j{i-1}\n" if i else "")
        s += f"    steps:\n      - run: syft . -o cyclonedx-json=out/s{i}.json\n      - run: grype sbom:out/s{i}.json\n"
    return s
sc = []
for n in (10, 50, 100, 200, 400):
    t = big(n); ms = statistics.mean(once(t) for _ in range(5))
    sc.append({"jobs": n, "steps": 2 * n, "lines": t.count("\n"), "ms": round(ms, 1)})
res["scaling"] = sc
tracemalloc.start(); analyze(parse_text(big(400), "b.yml")); _, peak = tracemalloc.get_traced_memory(); tracemalloc.stop()
res["peak_mem_mb_400_jobs"] = round(peak / 1e6, 2)
tracemalloc.start(); analyze(parse_text(texts[0], "b.yml")); _, peak = tracemalloc.get_traced_memory(); tracemalloc.stop()
res["peak_mem_mb_one_file"] = round(peak / 1e6, 3)
# command line, whole process including Python start up, on the sample folder
d = os.path.join(os.path.dirname(__file__), "..", "tests", "fixtures", "with_mistakes")
cl = []
for _ in range(5):
    t = time.perf_counter(); subprocess.run([sys.executable, "-m", "sbompath", "scan", d, "--no-color"], capture_output=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
    cl.append(time.perf_counter() - t)
res["cli_whole_process_s"] = round(statistics.median(cl), 3)
os.makedirs(os.path.join(os.path.dirname(__file__), "results"), exist_ok=True)
json.dump(res, open(os.path.join(os.path.dirname(__file__), "results", "performance.json"), "w"), indent=1)
print(json.dumps(res, indent=1))
