#!/usr/bin/env python3
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rules
def main():
    result = rules.evaluate(ROOT)
    out = os.path.join(ROOT, "detection/results/summary.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh: json.dump(result, fh, indent=2)
    print("windows:", result["labelled_windows"])
    for name, m in result["per_rule"].items():
        print(f"{name:26} TP={m['tp']} FP={m['fp']} FN={m['fn']} "
              f"precision={m['precision']} recall={m['recall']}")
    print("any-rule:", result["any_rule"])
    ok = result["any_rule"]["benign_windows_false_positive"] == 0 and \
        result["any_rule"]["attack_windows_detected"] >= 1
    print("PASS detection" if ok else "FAIL detection")
    return 0 if ok else 1
if __name__ == "__main__":
    sys.exit(main())
