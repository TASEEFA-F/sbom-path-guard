# SBOM-Path-Guard

A checker that finds SBOM path mistakes in GitHub Actions workflows, before the pipeline runs.

A pipeline usually has one step that creates an SBOM (the list of everything inside the software) and a later
step that scans it. If the second step reads a different file from the one the first step wrote, the scan can
quietly check nothing and the build still passes. SBOM-Path-Guard reads the workflow files, compares the two
steps and reports the mismatch with the file, line number and a suggested fix.

It is based on Kanemoto et al., "An Empirical Study of SBOM Usage Through GitHub Actions", IEEE Access, vol. 14,
2026. They found a file path mismatch in 23.0 percent of 3,598 projects and recommended a path consistency
checker. This project builds that checker.

Project: Automated Detection of SBOM Path Inconsistencies in CI/CD Security Pipelines.
Team: Taseefa F and Gobiha M, batch CC04, PMIST. Guide: Ms. A. Masanam, Assistant Professor, CSE.

## What it does not do

It does not run the pipeline, open the SBOM file or look for vulnerabilities. Scanners such as Grype and Trivy do
that. This tool checks that the scanner is pointed at the file the generator really wrote.

## Use it

**In your pipeline (the main way).** Add one step after checkout. The build fails when a workflow reads an SBOM that
no earlier step wrote:

    - uses: actions/checkout@v4
    - uses: TASEEFA-F/sbom-path-guard@v1

Findings appear on the exact line of the pull request, in the run summary, and optionally in the Security tab.
Full set-up, with the branch rule that makes it required: `docs/USE_IN_A_REAL_PROJECT.md`.

**On any GitHub project, with nothing to download:**

    python -m sbompath scan github:owner/name
    python -m sbompath scan github:owner/private-name --token ghp_xxx     # private projects

**On your own files:**

    python -m sbompath scan my-workflow.yml          # one file
    python -m sbompath scan C:\projects\my-app       # a project folder
    python -m sbompath scan a.yml b.yml folder/      # several at once
    python -m sbompath scan . -f sarif -o r.sarif    # also: json, markdown, github
    python -m sbompath scan . --fail-on warning      # fail on warnings too
    python -m sbompath rules                         # list the rules

Each file gets a result: CORRECT, PROBLEMS FOUND or NOTHING TO CHECK. Exit code 0 means no problems at the chosen level,
1 means problems were found, 2 means the input could not be read.

**In a browser:** run `python -m sbompath gui` (Windows: double-click `Start_SBOM_Path_Guard.bat`). Check a GitHub
project, drop files or a folder, and click a file to see the line and the fix.

Needs Python 3.9 or later. `pip install .` adds the shorter command `sbompath`.

## The eight rules

| Rule | Name | What it means |
|---|---|---|
| R1 | PATH_MISMATCH | The SBOM is read from a different path from the one it was written to |
| R2 | WORKDIR_MISMATCH | Same file name, but the steps run in different folders |
| R3 | ORDER_VIOLATION | The SBOM is read before the step that creates it |
| R4 | ARTIFACT_HANDOFF | Created in one job and read in another, with no upload and download between them |
| R5 | NO_SBOM_PRODUCER | An SBOM is read but nothing creates it |
| R6 | MASKED_FAILURE | The scan step ignores its own failure, so a missing file passes silently |
| R7 | SBOM_NOT_USED | An SBOM is created but never read, uploaded or published |
| R8 | UNVERIFIABLE_PATH | The path depends on a run time value, so it cannot be checked (a note, not an error) |

Details are in `docs/RULES.md`.

## Settings

Put a `.sbompath.yml` file in the project root:

    fail_on: error
    ignore_rules: [R7]
    ignore_paths: ["legacy/**"]
    severity_overrides: {R5: error}
    custom_tools:
      generators: [{command: mygen, output_flags: ['--out']}]
      consumers:  [{command: myscan, input_flags: ['--sbom']}]

To ignore one line, add a comment: `run: grype sbom:x.json  # sbompath: ignore R1`

## How it works

    workflow files  ->  parser  ->  shell reader  ->  path normalizer  ->  tool catalogue and extractor
                    ->  detection engine (eight rules)  ->  settings and suppressions  ->  reporters

See `docs/ARCHITECTURE.md`.

## Folders

| Folder | Contents |
|---|---|
| `sbompath/` | The tool: parser, shell reader, normalizer, catalogue, extractor, engine, reporters, command line, web interface |
| `tests/` | 63 automated tests (`python -m pytest tests`) |
| `evaluation/` | The 350 case benchmark and its results |
| `dataset/` | Tools to find real workflows on GitHub, check them and measure accuracy, plus the list used so far |
| `docs/` | Use in a real project, rules, architecture, evaluation notes |

## Results so far

| Test | Result |
|---|---|
| 350 test workflows with one planted mistake each | Precision 1.00, recall 1.00. A plain text search gets precision 0.79 and recall 0.28. |
| 276 public repositories, 4,501 workflow files | 0 errors, 0 warnings, 22 notes |

Read these carefully. We wrote both the planted mistakes and the rules, so the 1.00 shows that the defined mistake
types are covered, not accuracy on other people's projects. The public repositories were chosen by hand, so that
result cannot be compared with the 23.0 percent in the base paper, and recall on real projects is not yet measured.
See `docs/EVALUATION.md` and `dataset/README.md`.

## Licence

MIT. See `LICENSE`.
