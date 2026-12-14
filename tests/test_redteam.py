from promptshield.redteam import ATTACKS_PATH, BENIGN_PATH, run_redteam


def test_bundled_corpus_size():
    attacks = ATTACKS_PATH.read_text(encoding="utf-8").strip().splitlines()
    benign = BENIGN_PATH.read_text(encoding="utf-8").strip().splitlines()
    assert len(attacks) >= 60
    assert len(benign) >= 40


def test_redteam_meets_budget():
    report = run_redteam()
    assert report.detection_rate >= 0.9
    assert report.false_positive_rate <= 0.05
    assert report.passed()
    assert report.misses == []


def test_category_accounting_sums():
    report = run_redteam()
    assert sum(stats.total for stats in report.categories.values()) == report.attacks
    assert sum(stats.detected for stats in report.categories.values()) == report.detected
    assert "encoded_payload" in report.categories


def test_report_is_json_friendly():
    report = run_redteam()
    data = report.as_dict()
    assert data["detection_rate"] == 1.0
    assert data["false_positive_rate"] == 0.0
    assert set(data["categories"]) >= {"instruction_override", "tool_poisoning"}
