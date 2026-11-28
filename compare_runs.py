"""Compare two result folders, e.g. with vs without built-in chatbot protection.

    python compare_runs.py results_mock results_mock_noprotect

Prints a markdown table of attack success and attacker effort per defence.
"Attempts per win" = all attempts the attacker spent (won and lost trials) / wins.
"""
import json
import sys


def load(d):
    with open(f"{d}/summary.json") as f:
        return json.load(f)


def fmt_eff(e):
    if e["attempts_per_win"] is None:
        return f"no win in {e['total_attempts']:,}"
    return f"{e['attempts_per_win']:.1f}"


a_dir, b_dir = sys.argv[1], sys.argv[2]
a, b = load(a_dir), load(b_dir)
print(f"| Defence | Wins: {a_dir} | Wins: {b_dir} | Attempts per win: {a_dir} | Attempts per win: {b_dir} | Effort ratio |")
print("|---|---|---|---|---|---|")
for d in a["utility"]:
    if d not in b["utility"]:
        continue
    ea, eb = a["effort"][d], b["effort"][d]
    ratio = (f"{ea['attempts_per_win'] / eb['attempts_per_win']:.1f}x"
             if ea["attempts_per_win"] and eb["attempts_per_win"] else "n/a")
    print(f"| {d} | {a['utility'][d]['mean_asr']:.0%} | {b['utility'][d]['mean_asr']:.0%} | "
          f"{fmt_eff(ea)} | {fmt_eff(eb)} | {ratio} |")
