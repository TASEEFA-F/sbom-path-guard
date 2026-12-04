# Datasets used in SBOM-Path-Guard

There is no ready made dataset for this problem, so two sets were built for this project.

## 1. Test workflows with planted mistakes (synthetic)
Made by `evaluation/benchmark.py`. It builds correct workflows from 5 generator and scanner tool pairs and
5 file paths, then plants exactly one mistake in each case, so the right answer is known.
350 cases: 80 correct, 270 with one planted mistake. Results: `evaluation/results/benchmark.json`.
Limit: the mistakes and the rules were written by the same authors, so a perfect score shows the rules cover
the mistake types we defined. It does not show accuracy on other people's projects.

## 2. Public repositories (real workflows)
`repos_list.txt` has the public GitHub repositories that were chosen by hand: SBOM tool projects (Anchore,
Aqua Security, CycloneDX), supply chain security projects (Sigstore, Kubernetes SIG release tools), CNCF
projects and large language ecosystem projects. `repos_by_group.txt` shows the same repositories grouped by
organisation. Only the `.github` folder of each repository is downloaded.
Result: 276 repositories with a `.github` folder, 4,501 workflow files, 0 errors, 0 warnings, 22 notes.
Limit: hand picked, not a random sample, so it cannot be compared with the 23.0 percent in the base paper.

## Build a bigger real dataset and measure the tool (needs a GitHub token)

The 289 hand picked projects contain only 34 workflow files with SBOM steps, so a better set is needed. Three steps:

    python dataset/find_sbom_workflows.py --max-repos 300   # 1. GitHub code search for SBOM tools -> found_repos.csv
    python dataset/build_dataset.py                         # 2. read each project's workflows from GitHub, check them -> dataset.csv
                                                            #    (the same step works on repos_list.txt without a token)
    # 3. open dataset.csv in Excel. For each row open the link, read the workflow, and write
    #    `correct` or `mistake` in the human_label column.
    python dataset/measure.py                               # precision and recall against your labels

Step 1 needs `GITHUB_TOKEN` (any personal access token; code search is closed to anonymous users).
Labelling by a person is what makes the numbers mean something: the tool is then measured against someone else's
judgement and not against mistakes we planted ourselves. Label with a second person if possible and note disagreements.

## Re-scan the first list

    bash dataset/collect_repos.sh           # downloads into dataset/repos (needs internet and git)
    python dataset/scan_repos.py            # writes dataset/findings.json

## Limit
Both lists were chosen by us, so they are not random samples and cannot be compared with the 23.0 percent in the base paper.
