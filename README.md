# PSentry

Real-time detection of malicious PowerShell scripts from ETW activity trees.

PSentry follows `powershell.exe` and its child processes through Event Tracing for Windows (ETW), turns the events of each thread into n-grams of 3 to 6 tokens, and scores the script every second with a Random Forest. It raises an alarm when the score is at least 0.8 for two consecutive seconds.

## Reproduce the test results

```
pip install -r requirements.txt
python evaluate.py          # the test set reported in the paper
python evaluate.py --all    # every recording that was not used for training
```

| | Detected | False alarms | F1-score |
|---|---|---|---|
| Test set in the paper | 42/50 (84.0%) | 0/50 | 0.913 |
| All held-out recordings | 43/53 (81.1%) | 0/58 | 0.896 |

The model and the feature files are Python pickles. Only load them from a source you trust.

## Contents

| Path | What it is |
|---|---|
| `data/samples.csv` | All samples: label, family, source, set, and the SHA-256 hash of each malicious script on MalwareBazaar |
| `data/features/` | Per-second n-gram counts extracted from the ETW recordings |
| `model/` | Trained Random Forest and its vocabulary |
| `src/` | Feature extraction, training and live monitoring |
| `capture/` | ETW capture tool (C++, needs [krabsetw](https://github.com/microsoft/krabsetw)) |
| `results/` | Test results per sample, cross-validation AUC per second, and the other n-gram ranges |

The malicious scripts themselves are not included. The raw ETW recordings (203 GB) are not included either because of their size; `data/features/` holds what was extracted from them.

## About the test set

- `paper_set` in `data/samples.csv` is `train`, `test`, or `not_used`.
- Eleven valid held-out recordings are `not_used`, so they are not in the results of the paper:
  - 8 benign installers written by the authors: hb_073, hb_075, hb_076, hb_077, hb_078, hb_080, hb_081, hb_082. The model raises no alarm on them. The 4–6-gram variant raises one, on hb_078.
  - 3 malicious scripts: hm_062 (detected), hm_063 and hm_074 (both missed).
- 14 of the 50 benign test scripts ended with exit code 1.
- Four of the eight missed malicious scripts (hm_031, hm_042, hm_044, hm_047) crashed or stopped early during the recording.
