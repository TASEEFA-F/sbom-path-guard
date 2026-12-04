from helpers import check, rules

HEAD = "name: t\non: push\njobs:\n"


def wf(body):
    return HEAD + body


def test_consistent_syft_grype_is_clean():
    f = check(wf("""
      a:
        runs-on: ubuntu-latest
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - run: grype sbom:sbom.json
    """))
    assert rules(f) == []


def test_path_mismatch_detected():
    f = check(wf("""
      a:
        runs-on: ubuntu-latest
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - run: grype sbom:bom.json
    """))
    assert rules(f, "error") == ["R1"]


def test_dot_slash_and_double_slash_are_equal():
    f = check(wf("""
      a:
        steps:
          - run: syft . -o spdx-json=./out//sbom.json
          - run: grype sbom:out/sbom.json
    """))
    assert rules(f) == []


def test_env_variable_resolved_on_both_sides():
    f = check(wf("""
      env:
        SBOM: reports/s.json
      x: 1
    """).replace("env:\n        SBOM: reports/s.json\n      x: 1", "a:\n        env:\n          SBOM: reports/s.json\n        steps:\n          - run: syft . -o cyclonedx-json=$SBOM\n          - run: grype sbom:${{ env.SBOM }}"))
    assert rules(f) == []


def test_env_variable_pointing_to_other_file_is_mismatch():
    f = check("""
    name: t
    on: push
    env:
      GEN: a.json
      SCAN: b.json
    jobs:
      a:
        steps:
          - run: syft . -o cyclonedx-json=$GEN
          - run: grype sbom:$SCAN
    """)
    assert rules(f, "error") == ["R1"]


def test_shell_variable_assignment_tracked():
    f = check(wf("""
      a:
        steps:
          - run: |
              OUT=build/sbom.json
              syft . -o cyclonedx-json=$OUT
              grype sbom:build/sbom.json
    """))
    assert rules(f) == []


def test_workdir_mismatch():
    f = check(wf("""
      a:
        steps:
          - working-directory: app
            run: cdxgen -o bom.json .
          - run: grype sbom:bom.json
    """))
    assert rules(f, "error") == ["R2"]


def test_workdir_equal_is_ok():
    f = check(wf("""
      a:
        steps:
          - working-directory: app
            run: cdxgen -o bom.json .
          - run: grype sbom:app/bom.json
    """))
    assert rules(f) == []


def test_default_working_directory_is_used():
    f = check(wf("""
      a:
        defaults:
          run:
            working-directory: svc
        steps:
          - run: syft . -o spdx-json=s.json
          - run: trivy sbom s.json
    """))
    assert rules(f) == []


def test_order_violation():
    f = check(wf("""
      a:
        steps:
          - run: grype sbom:sbom.json
          - run: syft . -o cyclonedx-json=sbom.json
    """))
    assert rules(f, "error") == ["R3"]


def test_artifact_handoff_ok():
    f = check(wf("""
      gen:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - uses: actions/upload-artifact@v4
            with: {name: s, path: sbom.json}
      scan:
        needs: gen
        steps:
          - uses: actions/download-artifact@v4
            with: {name: s}
          - run: grype sbom:sbom.json
    """))
    assert rules(f) == []


def test_artifact_download_into_path():
    f = check(wf("""
      gen:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - uses: actions/upload-artifact@v4
            with: {name: s, path: sbom.json}
      scan:
        needs: gen
        steps:
          - uses: actions/download-artifact@v4
            with: {name: s, path: dl}
          - run: grype sbom:dl/sbom.json
    """))
    assert rules(f) == []


def test_cross_job_without_upload_is_handoff_error():
    f = check(wf("""
      gen:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
      scan:
        needs: gen
        steps:
          - run: grype sbom:sbom.json
    """))
    assert rules(f, "error") == ["R4"]


def test_cross_job_without_needs_is_handoff_error():
    f = check(wf("""
      gen:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - uses: actions/upload-artifact@v4
            with: {name: s, path: sbom.json}
      scan:
        steps:
          - run: grype sbom:sbom.json
    """))
    assert rules(f, "error") == ["R4"]


def test_artifact_name_typo_detected():
    f = check(wf("""
      gen:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - uses: actions/upload-artifact@v4
            with: {name: sbom-files, path: sbom.json}
      scan:
        needs: gen
        steps:
          - uses: actions/download-artifact@v4
            with: {name: sbom-file}
          - run: grype sbom:sbom.json
    """))
    assert "R4" in rules(f, "error")


def test_upload_path_does_not_cover_file():
    f = check(wf("""
      gen:
        steps:
          - run: syft . -o cyclonedx-json=out/sbom.json
          - uses: actions/upload-artifact@v4
            with: {name: s, path: other/}
      scan:
        needs: gen
        steps:
          - uses: actions/download-artifact@v4
            with: {name: s}
          - run: grype sbom:out/sbom.json
    """))
    assert "R4" in rules(f, "error")


def test_cp_tracks_new_location():
    f = check(wf("""
      a:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - run: cp sbom.json release/sbom.json
          - run: grype sbom:release/sbom.json
    """))
    assert rules(f) == []


def test_consumer_without_producer_warning():
    f = check(wf("""
      a:
        steps:
          - run: grype sbom:sbom.json
    """))
    assert rules(f) == ["R5"]


def test_committed_sbom_file_is_accepted(tmp_path):
    (tmp_path / "sbom.json").write_text("{}")
    f = check(wf("""
      a:
        steps:
          - run: grype sbom:sbom.json
    """), repo_root=str(tmp_path))
    assert rules(f) == []


def test_script_before_consumer_downgrades_to_note():
    f = check(wf("""
      a:
        steps:
          - run: make sbom
          - run: grype sbom:dist/sbom.json
    """))
    assert rules(f) == ["R8"]


def test_masked_failure_or_true():
    f = check(wf("""
      a:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - run: grype sbom:sbom.json || true
    """))
    assert rules(f) == ["R6"]


def test_masked_failure_continue_on_error():
    f = check(wf("""
      a:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - run: grype sbom:sbom.json
            continue-on-error: true
    """))
    assert rules(f) == ["R6"]


def test_dynamic_paths_are_not_errors():
    f = check(wf("""
      a:
        strategy:
          matrix: {svc: [a, b]}
        steps:
          - run: syft . -o cyclonedx-json=${{ matrix.svc }}.json
          - run: grype sbom:other.json
    """))
    assert rules(f, "error") == []


def test_same_dynamic_expression_matches():
    f = check(wf("""
      a:
        strategy:
          matrix: {svc: [a, b]}
        steps:
          - run: syft . -o cyclonedx-json=out-${{ matrix.svc }}.json
          - run: grype sbom:out-${{ matrix.svc }}.json
    """))
    assert rules(f) == []


def test_orphan_generator_is_note():
    f = check(wf("""
      a:
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
    """))
    assert rules(f) == ["R7"]


def test_anchore_actions_pair():
    f = check(wf("""
      a:
        steps:
          - uses: anchore/sbom-action@v0
            with: {output-file: sbom.spdx.json}
          - uses: anchore/scan-action@v3
            with: {sbom: scan.spdx.json}
    """))
    assert rules(f, "error") == ["R1"]


def test_anchore_actions_consistent():
    f = check(wf("""
      a:
        steps:
          - uses: anchore/sbom-action@v0
            with: {output-file: sbom.spdx.json}
          - uses: anchore/scan-action@v3
            with: {sbom: ./sbom.spdx.json}
    """))
    assert rules(f) == []


def test_sbom_action_without_output_is_unverifiable():
    f = check(wf("""
      a:
        steps:
          - uses: anchore/sbom-action@v0
          - run: grype sbom:sbom.json
    """))
    assert rules(f, "warning") == []


def test_trivy_action_generate_and_scan():
    f = check(wf("""
      a:
        steps:
          - uses: aquasecurity/trivy-action@master
            with: {scan-type: fs, format: cyclonedx, output: bom.json}
          - uses: aquasecurity/trivy-action@master
            with: {scan-type: sbom, scan-ref: sbom.json}
    """))
    assert rules(f, "error") == ["R1"]


def test_trivy_cli_generate_and_scan():
    f = check(wf("""
      a:
        steps:
          - run: trivy fs --format cyclonedx --output bom.json .
          - run: trivy sbom bom.json
    """))
    assert rules(f) == []


def test_cdxgen_default_output_is_bom_json():
    f = check(wf("""
      a:
        steps:
          - run: npx @cyclonedx/cdxgen -r .
          - run: grype sbom:bom.json
    """))
    assert rules(f) == []


def test_stdout_redirect_counts_as_output():
    f = check(wf("""
      a:
        steps:
          - run: npm sbom --sbom-format cyclonedx > sbom.json
          - run: grype sbom:sbom.json
    """))
    assert rules(f) == []


def test_maven_default_output():
    f = check(wf("""
      a:
        steps:
          - run: mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
          - run: grype sbom:target/bom.json
    """))
    assert rules(f) == []


def test_dependency_track_upload_consumer():
    f = check(wf("""
      a:
        steps:
          - run: syft . -o cyclonedx-json=bom.json
          - run: curl -X POST -F "bom=@bomm.json" https://dt/api/v1/bom
    """))
    assert "R1" in rules(f, "error")


def test_glob_consumer_matches():
    f = check(wf("""
      a:
        steps:
          - run: syft . -o spdx-json=out/app.spdx.json
          - uses: advanced-security/spdx-dependency-submission-action@v0.1
            with: {filePath: out, filePattern: '*.spdx.json'}
    """))
    assert rules(f) == []


def test_reusable_workflow_job_is_opaque():
    f = check(wf("""
      gen:
        uses: ./.github/workflows/sbom.yml
      scan:
        needs: gen
        steps:
          - run: grype sbom:sbom.json
    """))
    assert rules(f, "warning") == []


def test_heredoc_body_is_ignored():
    f = check(wf("""
      a:
        steps:
          - run: |
              cat > script.sh <<'EOF'
              syft . -o cyclonedx-json=ignored.json
              EOF
              grype sbom:other.json
    """))
    assert "R1" not in rules(f)


def test_inline_suppression():
    from sbompath.config import Config
    from sbompath.parser import parse_text
    from sbompath.scanner import scan_workflow
    text = HEAD + """  a:
    steps:
      - run: syft . -o cyclonedx-json=sbom.json
      - run: grype sbom:bom.json  # sbompath: ignore R1
"""
    findings, _ = scan_workflow(parse_text(text, "t.yml"), Config())
    assert [f.rule_id for f in findings if f.severity == "error"] == []


def test_gh_release_download_produces_file():
    f = check(wf("""
      a:
        steps:
          - run: gh release download -R o/r v1 --pattern app.sbom.json
          - uses: anchore/scan-action@v7
            with: {sbom: app.sbom.json}
    """))
    assert rules(f) == []


def test_masked_publish_step_is_only_a_note_but_masked_scanner_is_a_warning():
    pub = check(wf("""
      a:
        runs-on: ubuntu-latest
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - uses: softprops/action-gh-release@v2
            continue-on-error: true
            with:
              files: sbom.json
    """))
    scan = check(wf("""
      a:
        runs-on: ubuntu-latest
        steps:
          - run: syft . -o cyclonedx-json=sbom.json
          - run: grype sbom:sbom.json || true
    """))
    assert [(x.rule_id, x.severity) for x in pub if x.rule_id == "R6"] == [("R6", "info")]
    assert [(x.rule_id, x.severity) for x in scan if x.rule_id == "R6"] == [("R6", "warning")]
