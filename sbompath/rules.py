"""Rule definitions (id, title, default severity, explanation)."""
from __future__ import annotations

from collections import OrderedDict

from .model import ERROR, INFO, WARNING

RULES = OrderedDict([
    ("R1", ("PATH_MISMATCH", ERROR,
            "The SBOM is saved at one path, but a later step reads a different path.")),
    ("R2", ("WORKDIR_MISMATCH", ERROR,
            "Same file name, but the two steps work in different folders, so they are different files.")),
    ("R3", ("ORDER_VIOLATION", ERROR,
            "A step reads the SBOM before the step that creates it has run.")),
    ("R4", ("ARTIFACT_HANDOFF", ERROR,
            "The SBOM is made in one job and read in another, but it is not uploaded and downloaded between them.")),
    ("R5", ("NO_SBOM_PRODUCER", WARNING,
            "A step reads an SBOM that nothing in the workflow creates and that is not in the repository.")),
    ("R6", ("MASKED_FAILURE", WARNING,
            "A scan or upload step is set so it can never fail the pipeline, so a missing file goes unnoticed. Only a note for publish and sign steps.")),
    ("R7", ("SBOM_NOT_USED", INFO,
            "An SBOM is created but never scanned, uploaded, signed or published.")),
    ("R8", ("UNVERIFIABLE_PATH", INFO,
            "The path is only known when the pipeline runs, so the tool cannot check it.")),
])
