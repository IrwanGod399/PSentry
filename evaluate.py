"""Scores the recorded scripts with the trained model and prints the test results.

python evaluate.py          the test set reported in the paper (50 malicious, 50 benign)
python evaluate.py --all    every recording that was not used for training

A script raises an alarm when its score is at least 0.8 for two consecutive seconds.
The feature files and the model are pickles: only load them from a source you trust.
"""
import json
import os
import sys

import joblib
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))
import train_perdetik as tp
from build_perdetik import load_run

THRESHOLD, SECONDS = 0.8, 2


def main():
    samples = pd.read_csv(os.path.join(HERE, "data", "samples.csv"), dtype=str, keep_default_na=False)
    keep = ["test", "not_used"] if "--all" in sys.argv else ["test"]
    samples = samples[samples.paper_set.isin(keep)]
    pk = joblib.load(os.path.join(HERE, "model", "model_perdetik.joblib"))
    with open(os.path.join(HERE, "model", "vocab.json"), encoding="utf-8") as fh:
        vocab = json.load(fh)

    rows = []
    for r in samples.itertuples():
        run = load_run(os.path.join(HERE, "data", "features"), r.run_id)
        X, _, _ = tp.run_matrix(run, vocab, len(vocab), pk["fitur"], pk["tanpa_struct"], jendela=pk["jendela"])
        p = pk["model"].predict_proba(X[:300][:, pk["cols"]])[:, 1]
        rows.append(dict(run_id=r.run_id, label=r.label, paper_set=r.paper_set, max_score=round(float(p.max()), 3),
                         alarm_second=tp.first_alert(p, THRESHOLD, SECONDS)))
    res = pd.DataFrame(rows)
    out = os.path.join(HERE, "results", "evaluate_all.csv" if "--all" in sys.argv else "evaluate_test.csv")
    res.to_csv(out, index=False)

    mal, ben = res[res.label == "malicious"], res[res.label == "benign"]
    hit, false = int(mal.alarm_second.notna().sum()), int(ben.alarm_second.notna().sum())
    print(f"detected      {hit}/{len(mal)} ({100 * hit / len(mal):.1f}%)")
    print(f"false alarms  {false}/{len(ben)}")
    print(f"F1-score      {2 * hit / (hit + false + len(mal)):.3f}")
    print(f"median second {mal.alarm_second.median()}")
    print("missed       ", ", ".join(mal[mal.alarm_second.isna()].run_id))
    print("saved to     ", os.path.relpath(out, HERE))


if __name__ == "__main__":
    main()
