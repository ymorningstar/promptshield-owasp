"""SARIF 2.1.0 output for scan findings (CI code scanning)."""

from __future__ import annotations

from . import __version__
from .engine import ScanResult


def build_sarif(result: ScanResult, artifact_uri: str = "input") -> dict:
    rules = []
    seen = set()
    for signal in result.signals:
        if signal.id in seen:
            continue
        seen.add(signal.id)
        rules.append(
            {
                "id": signal.id,
                "name": signal.category,
                "shortDescription": {"text": signal.description},
                "properties": {"owasp": list(signal.owasp), "atlas": list(signal.atlas)},
            }
        )
    level = "error" if result.decision == "block" else "warning"
    sarif_results = [
        {
            "ruleId": signal.id,
            "level": level,
            "message": {"text": f"{signal.description} (weight {signal.weight:.2f})"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}, "region": {"startLine": 1}}}],
            "properties": {
                "evidence": signal.evidence,
                "category": signal.category,
                "owasp": list(signal.owasp),
                "atlas": list(signal.atlas),
            },
        }
        for signal in result.signals
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "promptshield-owasp",
                        "version": __version__,
                        "informationUri": "https://github.com/ymorningstar/promptshield-owasp",
                        "rules": rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
