# Rules
| ID | Name | Default | Meaning |
|---|---|---|---|
| R1 | PATH_MISMATCH | error (warning if via artifact / other job) | consumer reads a path no earlier step generates |
| R2 | WORKDIR_MISMATCH | error | same file name, different working directory |
| R3 | ORDER_VIOLATION | error | consumer runs before the generator |
| R4 | ARTIFACT_HANDOFF | error | cross-job use without upload/download, `needs`, matching name, or covering path |
| R5 | NO_SBOM_PRODUCER | warning | consumer reads an SBOM nothing produces (and none committed) |
| R6 | MASKED_FAILURE | warning | `|| true`, `continue-on-error`, `set +e` hides a missing SBOM |
| R7 | SBOM_NOT_USED | info | generated SBOM never scanned/uploaded/signed |
| R8 | UNVERIFIABLE_PATH | info | dynamic path or opaque step (make, script, local action, reusable workflow) |
Opaque steps and dynamic expressions downgrade findings rather than raise false errors.
