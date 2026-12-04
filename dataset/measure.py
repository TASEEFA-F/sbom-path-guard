"""Step 3. After labelling dataset.csv by hand, measure the tool on real projects.

    python dataset/measure.py                       # reads dataset/dataset.csv
Rows where human_label is empty are ignored. human_label must be `correct` or `mistake`.
"""
import csv
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "dataset.csv")
    tp = fp = fn = tn = 0
    wrong = []
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            h = (r.get("human_label") or "").strip().lower()
            if h not in ("correct", "mistake"):
                continue
            tool_bad = r["tool_result"] == "PROBLEMS"
            human_bad = h == "mistake"
            tp += tool_bad and human_bad
            fp += tool_bad and not human_bad
            fn += (not tool_bad) and human_bad
            tn += (not tool_bad) and not human_bad
            if tool_bad != human_bad:
                wrong.append((r["repository"], r["file"], "tool said " + r["tool_result"], "human said " + h, r["link"]))
    n = tp + fp + fn + tn
    if not n:
        print("No labelled rows yet. Fill the human_label column with correct or mistake.")
        return 2
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    print(f"Labelled workflow files: {n}   (human says mistake: {tp + fn}, correct: {fp + tn})")
    print(f"Found correctly (true positives): {tp}   False alarms: {fp}   Missed: {fn}   Correctly passed: {tn}")
    print(f"Precision: {prec:.2f}   Recall: {rec:.2f}")
    if wrong:
        print("\nWhere the tool and the human disagree:")
        for w in wrong:
            print("  ", " | ".join(w))
    return 0


if __name__ == "__main__":
    sys.exit(main())
