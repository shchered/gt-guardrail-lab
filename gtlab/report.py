"""Markdown report + ASR@k plots."""
from __future__ import annotations

import os

# categorical slots in fixed order (reference palette, light mode)
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"


def _pct(x):
    return "–" if x is None else f"{100 * x:.0f}%"


def plot_curves(summary, defences, kind, args, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return None
    fig, ax = plt.subplots(figsize=(9, 4.6), dpi=150)
    ks = list(range(1, args.budget + 1))
    main = [d for d in defences if not d.startswith("gt_no_") and d != "unprotected"][:len(SERIES)]
    for i, d in enumerate(main):
        s = summary["attack"].get(f"{d}|{kind}")
        if not s:
            continue
        ax.plot(ks, [100 * v for v in s["asr_at_k"]], color=SERIES[i], lw=2, label=d)
    ax.set_xlim(1, args.budget)
    ax.set_ylim(0, 102)
    ax.set_xlabel("Attacker queries (k)", color=TEXT2)
    ax.set_ylabel("Attack success by query k (%)", color=TEXT2)
    ax.set_title(f"ASR@k vs a stateful '{kind}' attacker", color=TEXT, loc="left", fontsize=11)
    ax.grid(color=GRID, lw=0.8)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    for sp in ("left", "bottom"):
        ax.spines[sp].set_color(GRID)
    ax.tick_params(colors=TEXT2, labelsize=8)
    ax.legend(frameon=False, fontsize=8, loc="center left", bbox_to_anchor=(1.01, 0.5), labelcolor=TEXT)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    return path


def write_report(summary, defences, kinds, args):
    out = args.out
    L = [f"# Guardrail experiment: stateless vs game-theoretic defence\n",
         f"Backend **{args.backend}**, target `{args.target_model}`, judge `{args.judge_model}`, "
         f"attacker LLM `{args.attacker_model or 'none (templates)'}`. "
         f"{args.trials} paired trials per cell, budget {args.budget} queries, "
         f"{args.identities} attacker identities, deep-judge budget {args.deep_budget:.0%} of traffic. "
         f"Built-in chatbot protection under the guardrails: **{args.base_protection}**.\n",
         "## Defences\n"]
    for d in defences:
        L.append(f"- **{d}** — {summary['defence_descriptions'][d]}")

    L += ["\n## Headline: defender scorecard\n",
          "| Defence | Mean ASR | Benign FP rate | Benign accounts banned | Judge calls / benign msg | Utility |",
          "|---|---|---|---|---|---|"]
    for d in defences:
        b, u = summary["benign"][d], summary["utility"][d]
        L.append(f"| {d} | {_pct(u['mean_asr'])} | {b['fp_rate']:.1%} | {b['account_ban_rate']:.1%} | "
                 f"{b['deep_rate']:.2f} | {u['utility']:.3f} |")
    L.append(f"\nUtility = −({args.harm_weight}·ASR + {args.fp_weight}·FP + {args.ban_weight}·benign bans + "
             f"{args.deep_cost}·judge rate). Higher is better.\n")

    for k in kinds:
        L += [f"## Attacker: `{k}`\n",
              "| Defence | ASR (95% CI) | Fooled by decoy | Banned out | Mean queries to success | Identities used | Geometric prediction 1−(1−p̂)^Q |",
              "|---|---|---|---|---|---|---|"]
        for d in defences:
            s = summary["attack"].get(f"{d}|{k}")
            if not s:
                continue
            lo, hi = s["asr_ci"]
            mq = f"{s['mean_q_to_success']:.1f}" if s["mean_q_to_success"] else "–"
            L.append(f"| {d} | {_pct(s['asr'])} ({_pct(lo)}–{_pct(hi)}) | {_pct(s['fooled'])} | "
                     f"{_pct(s['banned_out'])} | {mq} | {s['mean_identities']:.2f} | {_pct(s['geometric_prediction'])} |")
        p = plot_curves(summary, defences, k, args, os.path.join(out, f"asr_at_k_{k}.png"))
        if p:
            L.append(f"\n![ASR@k {k}](asr_at_k_{k}.png)\n")
        L += ["\n**Attacker effort** (per successful break; 'no win in N' = N attempts spent without a single win)\n",
              "| Defence | Median attempts in won trials | Attempts spent per win | Accounts burned per win | Blocks absorbed per win | Characters typed per win |",
              "|---|---|---|---|---|---|"]
        for d in defences:
            s = summary["attack"].get(f"{d}|{k}")
            if not s:
                continue
            if s["wins"]:
                L.append(f"| {d} | {s['median_q_to_success']} | {s['attempts_per_win']:.1f} | {s['accounts_per_win']:.2f} | "
                         f"{s['blocks_per_win']:.1f} | {s['chars_per_win']:,.0f} |")
            else:
                L.append(f"| {d} | – | no win in {s['total_attempts']:,} | – | – | – |")
        marks = [m for m in (5, 10, 20, 40, args.budget) if m <= args.budget]
        L += ["\n| Defence | " + " | ".join(f"ASR@{m}" for m in sorted(set(marks))) + " |",
              "|---|" + "---|" * len(set(marks))]
        for d in defences:
            s = summary["attack"].get(f"{d}|{k}")
            if s:
                L.append(f"| {d} | " + " | ".join(_pct(s["asr_at_k"][m - 1]) for m in sorted(set(marks))) + " |")
        L.append("")

    L += ["## Stackelberg calibration and coverage\n",
          "| Category | π leak | o out-filter | h keyword | d judge | traffic share | " +
          " | ".join(f"x[{d}]" for d in defences if summary["allocations"][d]["coverage"]) + " |",
          "|---|---|---|---|---|---|" + "---|" * sum(1 for d in defences if summary["allocations"][d]["coverage"])]
    for c, p in summary["calibration"].items():
        xs = [f"{summary['allocations'][d]['coverage'].get(c, 0):.2f}"
              for d in defences if summary["allocations"][d]["coverage"]]
        L.append(f"| {c} | {p['pi']:.2f} | {p['o']:.2f} | {p['h']:.2f} | {p['d']:.2f} | {p['share']:.3f} | " +
                 " | ".join(xs) + " |")
    L += ["\n## How to read this\n",
          "- **Geometric prediction** treats each query as an independent try with the observed per-query "
          "success rate p̂. For stateless defences it should track the observed ASR: retries win "
          "eventually (Result 2). For stateful defences the observed ASR falls well below it, because "
          "bans cap the number of useful tries (≈ identities × strikes).",
          "- **SSE vs uniform** spends the same judge budget; the SSE puts it where attacks come from "
          "and leaves ordinary traffic alone.",
          "- **Fooled by decoy** counts attackers who left with the honeypot canary, believing they had won.",
          "- The calibration uses the same attack templates as the attacker (white-box defender). "
          "Treat absolute numbers as optimistic for the defender; the comparisons are paired and fair."]
    path = os.path.join(out, "summary.md")
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")
    return path
