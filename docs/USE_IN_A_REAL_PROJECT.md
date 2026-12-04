# Using SBOM-Path-Guard in a real project

## The problem it solves

A GitHub Actions pipeline makes an SBOM in one step and scans it in a later step. The two steps are connected only by a
file name that a person typed twice. When the names differ, the scanner finds nothing, checks nothing, and the build
still passes. A project that thinks it is protected is not. The base paper found this in 23.0 percent of 3,598 projects.

SBOM-Path-Guard checks the workflow files themselves, before anything is built, and fails the pull request that
introduces the mismatch.

## Where it runs

It reads the workflow files in `.github/workflows`. Inside GitHub Actions these files are already in the checked out
repository, so nothing is downloaded by hand. Outside GitHub it can read a project straight from GitHub.

| Where | How | Who uses it |
|---|---|---|
| In the pipeline (recommended) | GitHub Action, on every pull request and push | The whole team, automatically |
| Before a commit | pre-commit hook or `sbompath scan .` | One developer |
| On any GitHub project | `sbompath scan github:owner/name` | A security reviewer checking many projects |
| In a browser | `sbompath gui` | Someone who prefers a page to a terminal |

## Set it up in your project (10 minutes)

### Once: put the tool on GitHub

1. Create a repository on GitHub, for example `sbom-path-guard`, in your account or organisation.
2. Upload the contents of this folder to it (`git init`, `git add .`, `git commit`, `git remote add origin ...`, `git push`).
3. Give it a version so projects can pin it: `git tag v1` then `git push origin v1`.

### In each project you want to protect

Create the file `.github/workflows/sbom-path-check.yml`:

    name: SBOM path check
    on:
      pull_request:
        paths: [".github/workflows/**"]
      push:
        branches: [main]
    permissions:
      contents: read
    jobs:
      check:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - uses: TASEEFA-F/sbom-path-guard@v1

Commit it. If you use your own copy, put your GitHub name in place of TASEEFA-F.

### Make it a rule, not a suggestion

In the project on GitHub: Settings, Rules (or Branches), add a rule for `main`, turn on "Require status checks to pass",
and choose `check`. From then on a pull request that breaks the SBOM path cannot be merged.

## What developers see

- A red cross on the pull request.
- An annotation on the exact line, in the Files changed tab, for example
  "R1 PATH_MISMATCH: Scanner reads `sbom.json` but the SBOM was generated at `sbom/app-sbom.json`. Fix: use the same path in both steps."
- A table of all findings on the run's summary page.
- Optional: findings in the repository's Security tab. Add `upload-sarif: "true"` to the step and give the job
  `permissions: security-events: write`.

## Options

    - uses: TASEEFA-F/sbom-path-guard@v1
      with:
        fail-on: warning        # error (default), warning, info or never
        path: .                 # folder to check
        upload-sarif: "true"

A `.sbompath.yml` in the project root changes the rules for that project:

    fail_on: error
    ignore_rules: [R7]
    ignore_paths: ["legacy/**"]
    severity_overrides: {R5: error}
    custom_tools:
      generators: [{command: mygen, output_flags: ['--out']}]
      consumers:  [{command: myscan, input_flags: ['--sbom']}]

To silence one line, add a comment on it: `run: grype sbom:x.json  # sbompath: ignore R1`

## Checking projects you do not own

    python -m sbompath scan github:anchore/syft
    python -m sbompath scan github:owner/name@branch github:owner/other
    python -m sbompath scan github:my-company/private-app --token ghp_xxx

For a private project, create a GitHub access token that can read it and pass it with `--token`, or set it once as
the environment variable `GITHUB_TOKEN`. The same works in the web page (Check, "Private project or rate limit?").

## Before committing

    python -m sbompath scan .

Or with pre-commit, add to `.pre-commit-config.yaml`:

    repos:
      - repo: https://github.com/TASEEFA-F/sbom-path-guard
        rev: v1
        hooks:
          - id: sbom-path-guard

## What the tool does not do

- It does not run the pipeline, open SBOM files or look for vulnerabilities. Grype, Trivy and similar tools do that.
- A path that is only known while the pipeline runs (a matrix value, a script output) cannot be checked. The tool says
  so with a note (R8) and does not guess.
- It knows the tools listed in `sbompath/catalogue.py`. A tool that is not listed is not understood; add it in
  `.sbompath.yml` under `custom_tools`.
