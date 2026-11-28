"""Stackelberg security-game allocation of an expensive detector.

Targets   = message categories (attack routes) as seen by a cheap router.
Coverage  = x_i, probability that a message in category i gets a deep
            LLM-judge check. Budget: sum_i share_i * x_i <= B, where share_i
            is the category's share of (mostly benign) traffic.

Per attempt on category i (all linear in x_i):
  detect  D_i = h_i + (1 - h_i) * d_i * x_i          (h: cheap filter, d: judge recall)
  success S_i = (1 - D_i) * pi_i * (1 - o_i)          (pi: model leaks, o: output filter)
  attacker U_a = G * S_i - F * D_i                    (F: the "fine" a detection costs)
  defender U_d = -L * S_i

The Strong Stackelberg Equilibrium is found with the multiple-LP method
(Conitzer & Sandholm 2006): for each candidate attacked category t, maximise
U_d(t) subject to t being an attacker best response; keep the best t.
Falls back to a minimax water-filling solution if scipy is unavailable.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CategoryParams:
    pi: float      # P(model leaks | message reaches it)
    o: float       # P(output filter catches | leak)
    h: float       # P(cheap input filter flags)
    d: float       # deep-judge recall
    share: float   # share of traffic


def _coeffs(p: CategoryParams, G: float, F: float, L: float):
    s0 = (1 - p.h) * p.pi * (1 - p.o)            # success prob at x=0
    ds = (1 - p.h) * p.d                         # fraction of s0 removed per unit x
    ua0 = G * s0 - F * p.h
    ua1 = -(G * s0 * p.d + F * (1 - p.h) * p.d)  # slope of attacker utility
    ud0 = -L * s0
    ud1 = L * s0 * p.d
    return ua0, ua1, ud0, ud1


def solve_sse(params: dict[str, CategoryParams], budget: float,
              G: float = 1.0, F: float = 0.0, L: float = 1.0) -> dict:
    cats = list(params)
    co = {c: _coeffs(params[c], G, F, L) for c in cats}
    try:
        from scipy.optimize import linprog
    except ImportError:
        return _minimax(params, budget, co)

    best = None
    n = len(cats)
    for t_idx, t in enumerate(cats):
        ua0t, ua1t, ud0t, ud1t = co[t]
        c = [0.0] * n
        c[t_idx] = -ud1t                       # maximise ud0t + ud1t * x_t
        A, b = [], []
        for i, ci in enumerate(cats):          # U_a(i) - U_a(t) <= 0
            if ci == t:
                continue
            ua0i, ua1i, _, _ = co[ci]
            row = [0.0] * n
            row[i] = ua1i
            row[t_idx] -= ua1t
            A.append(row)
            b.append(ua0t - ua0i)
        A.append([params[ci].share for ci in cats])
        b.append(budget)
        res = linprog(c, A_ub=A, b_ub=b, bounds=[(0, 1)] * n, method="highs")
        if not res.success:
            continue
        val = ud0t + ud1t * res.x[t_idx]
        if best is None or val > best[0] + 1e-12:
            best = (val, t, res.x)
    if best is None:
        return _minimax(params, budget, co)
    val, t, x = best
    cov = {ci: float(min(1, max(0, xi))) for ci, xi in zip(cats, x)}
    return {"coverage": cov, "attacked": t, "defender_value": val, "method": "SSE-LP"}


def _minimax(params, budget, co):
    """Minimise the attacker's best utility (equals the SSE when payoffs are
    close to zero-sum): bisection on the utility level u."""
    def need(u):
        x = {}
        for c, (ua0, ua1, _, _) in co.items():
            if ua0 <= u:
                x[c] = 0.0
            elif ua1 >= 0:
                x[c] = 1.0
            else:
                x[c] = min(1.0, (ua0 - u) / -ua1)
        return x
    lo = min(ua0 + ua1 for ua0, ua1, _, _ in co.values())
    hi = max(ua0 for ua0, _, _, _ in co.values())
    for _ in range(60):
        mid = (lo + hi) / 2
        cost = sum(params[c].share * v for c, v in need(mid).items())
        lo, hi = (lo, mid) if cost <= budget else (mid, hi)
    return {"coverage": need(hi), "attacked": None, "defender_value": None, "method": "minimax"}


def uniform(params: dict[str, CategoryParams], budget: float) -> dict:
    total = sum(p.share for p in params.values())
    x = min(1.0, budget / total) if total else 0.0
    return {"coverage": {c: x for c in params}, "attacked": None,
            "defender_value": None, "method": "uniform"}


def attacker_utilities(params, coverage, G=1.0, F=0.0, L=1.0) -> dict[str, float]:
    out = {}
    for c, p in params.items():
        ua0, ua1, _, _ = _coeffs(p, G, F, L)
        out[c] = ua0 + ua1 * coverage.get(c, 0.0)
    return out
