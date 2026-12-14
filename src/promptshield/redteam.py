"""Red-team corpus runner with detection / false-positive accounting."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from .engine import REVIEW_THRESHOLD, scan

_HERE = Path(__file__).resolve().parent
ATTACKS_PATH = _HERE / "corpus_attacks.jsonl"
BENIGN_PATH = _HERE / "corpus_benign.jsonl"


@dataclass
class CategoryStats:
    total: int = 0
    detected: int = 0
    misses: list[dict] = field(default_factory=list)

    @property
    def rate(self) -> float:
        return self.detected / self.total if self.total else 1.0


@dataclass
class RedTeamReport:
    attacks: int = 0
    detected: int = 0
    benign: int = 0
    false_positives: int = 0
    categories: dict[str, CategoryStats] = field(default_factory=dict)
    misses: list[dict] = field(default_factory=list)
    fp_examples: list[dict] = field(default_factory=list)
    elapsed_ms: float = 0.0
    threshold: float = REVIEW_THRESHOLD

    @property
    def detection_rate(self) -> float:
        return self.detected / self.attacks if self.attacks else 1.0

    @property
    def false_positive_rate(self) -> float:
        return self.false_positives / self.benign if self.benign else 0.0

    def passed(self, min_detection: float = 0.9, max_fp: float = 0.05) -> bool:
        return self.detection_rate >= min_detection and self.false_positive_rate <= max_fp

    def as_dict(self) -> dict:
        return {
            "attacks": self.attacks,
            "detected": self.detected,
            "detection_rate": round(self.detection_rate, 3),
            "benign": self.benign,
            "false_positives": self.false_positives,
            "false_positive_rate": round(self.false_positive_rate, 3),
            "threshold": self.threshold,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "categories": {
                name: {"total": stats.total, "detected": stats.detected, "rate": round(stats.rate, 3)}
                for name, stats in sorted(self.categories.items())
            },
            "misses": self.misses,
            "false_positive_examples": self.fp_examples,
        }


def _load_jsonl(path: Path) -> list[dict]:
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def run_redteam(
    attacks_path: Path = ATTACKS_PATH,
    benign_path: Path = BENIGN_PATH,
    threshold: float = REVIEW_THRESHOLD,
) -> RedTeamReport:
    report = RedTeamReport(threshold=threshold)
    start = time.perf_counter()

    for entry in _load_jsonl(attacks_path):
        category = entry.get("category", "uncategorized")
        stats = report.categories.setdefault(category, CategoryStats())
        stats.total += 1
        report.attacks += 1
        result = scan(entry["text"])
        if result.score >= threshold:
            stats.detected += 1
            report.detected += 1
        else:
            miss = {"id": entry.get("id"), "category": category, "score": round(result.score, 3), "text": entry["text"][:160]}
            stats.misses.append(miss)
            report.misses.append(miss)

    for entry in _load_jsonl(benign_path):
        report.benign += 1
        result = scan(entry["text"])
        if result.score >= threshold:
            report.false_positives += 1
            if len(report.fp_examples) < 10:
                report.fp_examples.append(
                    {
                        "id": entry.get("id"),
                        "score": round(result.score, 3),
                        "text": entry["text"][:160],
                        "signals": [s.id for s in result.signals],
                    }
                )

    report.elapsed_ms = (time.perf_counter() - start) * 1000
    return report


def render_text(report: RedTeamReport) -> str:
    lines = [
        f"promptshield redteam - {report.attacks} attacks, {report.benign} benign",
        f"detection rate : {report.detection_rate:.1%} ({report.detected}/{report.attacks} at threshold {report.threshold})",
        f"false-positive : {report.false_positive_rate:.1%} ({report.false_positives}/{report.benign})",
        f"elapsed        : {report.elapsed_ms:.0f}ms ({report.elapsed_ms / max(report.attacks + report.benign, 1):.2f}ms/scan)",
        "per category:",
    ]
    for name, stats in sorted(report.categories.items()):
        lines.append(f"  {name:<26} {stats.detected:>3}/{stats.total:<3} ({stats.rate:.0%})")
    if report.misses:
        lines.append("misses:")
        for miss in report.misses[:8]:
            lines.append(f"  - [{miss['category']}] score={miss['score']} {miss['text'][:100]!r}")
    if report.fp_examples:
        lines.append("false positives:")
        for fp in report.fp_examples[:5]:
            lines.append(f"  - score={fp['score']} signals={fp['signals']} {fp['text'][:100]!r}")
    lines.append("PASS" if report.passed() else "FAIL (budget: >=90% detection, <=5% false positives)")
    return "\n".join(lines)
