# Architecture
1. parser.py – YAML → Workflow/Job/Step (line numbers, env merge, needs).
2. shell.py – splits `run:` scripts into statements (heredocs, continuations, redirects, `|| true`).
3. normalizer.py – variable/expression expansion, path normalisation, glob/directory matching.
4. catalogue.py – knowledge of ~30 CLI tools and ~8 actions: which flags are SBOM outputs/inputs, default outputs.
5. extractor.py – turns steps into Facts (generate/consume/upload/download/derive/opaque).
6. engine.py – per-job availability tracking + artifact model + rules R1–R8.
7. config.py / scanner.py – `.sbompath.yml`, inline suppression, file discovery.
8. reporters.py / cli.py – text, JSON, SARIF 2.1.0, Markdown; exit codes.
Limitations: static only (no run-time values); tools outside the catalogue need `custom_tools`; GitHub Actions only.

## GitHub access (sbompath/remote.py)

`sbompath scan github:owner/name` reads a project's workflow files straight from GitHub. It lists the repository with the
GitHub API (one call for the file tree), reads `.github/workflows/*.yml`, and falls back to `git clone --sparse` if the API
cannot be used. Empty placeholder files are made for every committed file that looks like an SBOM, so a workflow that reads
a committed SBOM is not reported as missing it. A token (`--token` or `GITHUB_TOKEN`) allows private projects and a higher
rate limit. The files go to a temporary folder that is deleted after the scan; nothing in the project is run.

## Pipeline output

`--format github` prints GitHub workflow commands, so every finding becomes an annotation on its line in the pull request.
`--format markdown` is written to the run summary and `--format sarif` can be uploaded to the Security tab. `action.yml`
runs all three and fails the job at the chosen level.
