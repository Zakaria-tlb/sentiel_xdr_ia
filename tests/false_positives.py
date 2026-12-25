"""Regression tests for the false-positive indicator (run: python tests/false_positives.py)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import error_report

def row(truth, predicted_class, decision):
    return dict(truth=truth, predicted_class=predicted_class, decision=decision)

def test_counts():
    rows = [
        row("Normal", "Normal", "normal"),
        row("Normal", "Exploits", "attack"),
        row("Normal", "Anomalie", "anomaly"),
        row("DoS", "Normal", "normal"),
        row("Exploits", "DoS", "attack"),
        row("Worms", "Worms", "attack"),
        row(None, "DoS", "attack"),
    ]
    report = error_report(rows)
    assert report["fp"] == 2 and report["fn"] == 1
    assert report["n_errors"] == 4 and report["n_labeled"] == 6
    assert report["fpr"] == 2/3
    assert error_report([rows[-1]]) is None
    assert error_report([rows[4]])["fpr"] is None
    binary = error_report([row("Normal", "Anomalie", "anomaly"), row("Attaque", "Normal", "normal")])
    assert binary["fp"] == binary["fn"] == 1
    assert binary["scope"] == "binaire"

if __name__ == "__main__":
    test_counts()
    print("FP/FN, labels partiels, cas binaire et multiclasse : OK")
