# Evaluation
## Synthetic mutation benchmark (evaluation/benchmark.py)
350 cases (80 correct, 270 with one injected defect across 6 rules; 5 tool pairs x 5 paths).
SBOM-Path-Guard: precision 1.00, recall 1.00. Naive regex baseline: precision 0.79, recall 0.28 (finds only R1).
Caveat: the mutations and rules were written by the same authors, so 1.00 shows coverage of the defined
defect classes, not real-world accuracy.
## Real-world scan
276 public repositories (CNCF, SBOM-tooling, language ecosystems; `.github` only), 4,501 workflow files.
Findings: 0 errors, 0 warnings, 22 info notes (R7/R8) after fixing one false positive (gh release download).
Interpretation: mature, well-maintained projects rarely contain path errors; this sample is not random and
cannot be extrapolated to the 23.0 % figure of the base paper. Evidence of recall on real defects remains an open item.
