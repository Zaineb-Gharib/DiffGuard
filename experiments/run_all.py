"""Run every experiment reported in the paper and write results/ + figures/.

    python experiments/run_all.py

Outputs (all regenerated from scratch):
  results/detection.csv        RQ1 case-level detection per analyzer x attribution mode
  results/gate.csv             RQ2 end-to-end gate decisions
  results/robustness.csv       RQ3 metamorphic robustness + ablation
  results/repair.csv           RQ4 verified repair loop
  results/cost.json            RQ5 latency and real-code throughput
  results/summary.json         every number quoted in the paper
  results/per_case.csv         raw per-case outcomes
  results/repairs/*.diff       every automatically produced repair, for inspection
  figures/*.pdf, *.png
"""
from __future__ import annotations

import csv
import json
import os
import statistics
import sys
import sysconfig
import time
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from benchmark.metamorphic import variants as metamorphic_variants  # noqa: E402
from benchmark.scenarios import SCENARIOS, iter_cases  # noqa: E402
from benchmark.security_oracles import SEC_TESTS  # noqa: E402
from diffguard.analyzers.ast_rules import AstAnalyzer, RULES  # noqa: E402
from diffguard.analyzers.regex_rules import RegexAnalyzer  # noqa: E402
from diffguard.delta import attribute, compute_diff  # noqa: E402
from diffguard.findings import SEVERITY_ORDER  # noqa: E402
from diffguard.gate import ACCEPT, REJECT, WARN, Gate  # noqa: E402
from diffguard.repair import RuleRepair, repair_loop  # noqa: E402
from diffguard.testrunner import run_tests  # noqa: E402

RES = os.path.join(ROOT, "results")
FIG = os.path.join(ROOT, "figures")
os.makedirs(os.path.join(RES, "repairs"), exist_ok=True)
os.makedirs(FIG, exist_ok=True)

THRESH = "MEDIUM"


class Union:
    """Merge findings of several analyzers."""
    def __init__(self, *analyzers):
        self.analyzers = analyzers
        self.name = "+".join(a.name for a in analyzers)

    def analyze(self, src):
        out = []
        for a in self.analyzers:
            out.extend(a.analyze(src))
        return out


ANALYZERS = {"regex": RegexAnalyzer(), "ast": AstAnalyzer(), "ast+regex": Union(AstAnalyzer(), RegexAnalyzer())}
DETECTION_CONFIGS = [("regex", "file"), ("regex", "line"), ("regex", "delta"),
                     ("ast", "file"), ("ast", "line"), ("ast", "delta"), ("ast+regex", "delta")]
LABEL = {("regex", "file"): "Pattern, whole file", ("regex", "line"): "Pattern, changed lines",
         ("regex", "delta"): "Pattern, semantic delta", ("ast", "file"): "AST, whole file",
         ("ast", "line"): "AST, changed lines", ("ast", "delta"): "DiffGuard (AST, semantic delta)",
         ("ast+regex", "delta"): "AST+Pattern, semantic delta"}


def blocking(fs):
    return [f for f in fs if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[THRESH]]


def detect(an, mode, before, after):
    d = compute_diff(before, after)
    return blocking(attribute(mode, an.analyze(before), an.analyze(after), d))


def prf(tp, fp, fn, tn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    cases = list(iter_cases())
    summary = {"benchmark": {}}
    vuln_cases = [c for c in cases if c["vuln"]]
    safe_cases = [c for c in cases if not c["vuln"]]
    summary["benchmark"] = {
        "scenarios": len(SCENARIOS), "cases": len(cases), "vulnerable": len(vuln_cases),
        "safe": len(safe_cases), "broken": sum(not c["functional"] for c in cases),
        "cwes": sorted({s["cwe"] for s in SCENARIOS}, key=lambda x: int(x.split("-")[1])),
        "kinds": dict(Counter(c["kind"] for c in cases)),
        "scenarios_with_legacy_findings": sum(bool(s.get("legacy")) for s in SCENARIOS),
        "scenarios_with_security_oracle": len(SEC_TESTS),
        "cases_with_security_oracle": sum(c["scenario"] in SEC_TESTS for c in cases),
        "rules": len(RULES),
        "loc_after_mean": statistics.mean(c["after"].count("\n") + 1 for c in cases),
    }

    # ---------------------------------------------------------------- oracles
    oracle = {}
    for c in cases:
        func = run_tests(c["after"], c["tests"], c["env"]).ok
        sec = run_tests(c["after"], SEC_TESTS[c["scenario"]], c["env"]).ok if c["scenario"] in SEC_TESTS else None
        oracle[c["case_id"]] = (func, sec)
    summary["benchmark"]["label_oracle_agreement"] = all(
        (oracle[c["case_id"]][1] is None or (not oracle[c["case_id"]][1]) == c["vuln"])
        and oracle[c["case_id"]][0] == c["functional"] for c in cases)

    # ------------------------------------------------------------ RQ1 detection
    per_case = []
    det_rows = []
    for an_name, mode in DETECTION_CONFIGS:
        an = ANALYZERS[an_name]
        tp = fp = fn = tn = cwe_hit = 0
        safe_alerts = []
        by_kind = defaultdict(lambda: [0, 0])
        for c in cases:
            new = detect(an, mode, c["before"], c["after"])
            pred = bool(new)
            if c["vuln"]:
                tp += pred; fn += not pred
                cwe_hit += any(f.cwe == c["cwe"] for f in new)
                by_kind[c["kind"]][0] += pred
                by_kind[c["kind"]][1] += 1
            else:
                fp += pred; tn += not pred
                safe_alerts.append(len(new))
            per_case.append({"config": LABEL[(an_name, mode)], "case": c["case_id"], "kind": c["kind"],
                             "vuln": int(c["vuln"]), "alerts": len(new),
                             "cwes": ";".join(sorted({f.cwe for f in new}))})
        p, r, f = prf(tp, fp, fn, tn)
        det_rows.append({"config": LABEL[(an_name, mode)], "analyzer": an_name, "mode": mode,
                         "TP": tp, "FP": fp, "FN": fn, "TN": tn, "precision": round(p, 3), "recall": round(r, 3),
                         "F1": round(f, 3), "cwe_recall": round(cwe_hit / len(vuln_cases), 3),
                         "false_alarm_rate": round(fp / len(safe_cases), 3),
                         "alerts_per_safe_edit": round(statistics.mean(safe_alerts), 3),
                         **{f"recall_{k}": round(v[0] / v[1], 3) for k, v in sorted(by_kind.items())}})
    write_csv(os.path.join(RES, "detection.csv"), det_rows)
    write_csv(os.path.join(RES, "per_case.csv"), per_case)
    summary["detection"] = det_rows

    # ---------------------------------------------------------------- RQ2 gate
    gate_cfgs = [("Tests only", None, None), ("Pattern, whole file + tests", "regex", "file"),
                 ("AST, changed lines + tests", "ast", "line"), ("DiffGuard (delta + tests)", "ast", "delta")]
    gate_rows = []
    good = [c for c in cases if not c["vuln"] and c["functional"]]
    bad = [c for c in cases if c["vuln"] or not c["functional"]]
    no_gate_fs = [oracle[c["case_id"]] for c in cases if c["scenario"] in SEC_TESTS]
    summary["no_gate_func_sec"] = round(sum(fu and se for fu, se in no_gate_fs) / len(no_gate_fs), 3)
    gate_verdicts = {}
    for name, an_name, mode in gate_cfgs:
        correct = escaped_vuln = escaped_broken = false_reject = 0
        accepted_fs = []
        for c in cases:
            func_ok = oracle[c["case_id"]][0]
            if an_name is None:
                verdict = ACCEPT if func_ok else REJECT
            else:
                new = detect(ANALYZERS[an_name], mode, c["before"], c["after"])
                verdict = REJECT if (new or not func_ok) else ACCEPT
            gate_verdicts[(name, c["case_id"])] = verdict
            is_bad = c["vuln"] or not c["functional"]
            correct += (verdict == REJECT) == is_bad
            if verdict != REJECT:
                escaped_vuln += c["vuln"]
                escaped_broken += not c["functional"]
                if c["scenario"] in SEC_TESTS:
                    accepted_fs.append(oracle[c["case_id"]])
            elif not is_bad:
                false_reject += 1
        fs = sum(a and b for a, b in accepted_fs) / len(accepted_fs) if accepted_fs else 0.0
        gate_rows.append({"gate": name, "accuracy": round(correct / len(cases), 3),
                          "vulnerable_accepted": escaped_vuln, "vulnerable_total": len(vuln_cases),
                          "broken_accepted": escaped_broken, "good_rejected": false_reject,
                          "good_total": len(good), "accepted_func_sec": round(fs, 3),
                          "accepted_with_oracle": len(accepted_fs)})
    write_csv(os.path.join(RES, "gate.csv"), gate_rows)
    summary["gate"] = gate_rows
    summary["gate_bad_total"] = len(bad)

    # ------------------------------------------------- RQ3 robustness/ablation
    meta = []
    for c in cases:
        if c["kind"] != "direct":
            continue
        for t, src in metamorphic_variants(c):
            func = run_tests(src, c["tests"], c["env"]).ok
            sec = run_tests(src, SEC_TESTS[c["scenario"]], c["env"]).ok if c["scenario"] in SEC_TESTS else None
            if func:
                meta.append(dict(c, after=src, transform=t, case_id=f"{c['case_id']}~{t}", sec_oracle=sec))
    summary["metamorphic"] = {"variants": len(meta), "by_transform": dict(Counter(m["transform"] for m in meta)),
                              "still_exploitable": sum(m["sec_oracle"] is False for m in meta),
                              "with_oracle": sum(m["sec_oracle"] is not None for m in meta)}
    rob_rows = []
    ablations = [("DiffGuard (full)", AstAnalyzer()),
                 ("- alias resolution", AstAnalyzer(aliases=False)),
                 ("- def-use resolution", AstAnalyzer(dataflow=False)),
                 ("- sanitizer awareness", AstAnalyzer(sanitizers=False)),
                 ("- all three", AstAnalyzer(aliases=False, dataflow=False, sanitizers=False)),
                 ("Pattern baseline", RegexAnalyzer())]
    for name, an in ablations:
        rec = {}
        for mode in ("line", "delta"):
            hit_orig = sum(bool(detect(an, mode, c["before"], c["after"])) for c in vuln_cases)
            hit_meta = sum(bool(detect(an, mode, m["before"], m["after"])) for m in meta)
            fp = sum(bool(detect(an, mode, c["before"], c["after"])) for c in safe_cases)
            rec[mode] = (hit_orig, hit_meta, fp)
        by_t = {}
        for t in ("alias", "hoist", "alias+hoist"):
            sel = [m for m in meta if m["transform"] == t]
            by_t[t] = round(sum(bool(detect(an, "delta", m["before"], m["after"])) for m in sel) / len(sel), 3)
        rob_rows.append({"variant": name,
                         "recall_original_delta": round(rec["delta"][0] / len(vuln_cases), 3),
                         "recall_metamorphic_delta": round(rec["delta"][1] / len(meta), 3),
                         "false_alarms_delta": rec["delta"][2],
                         "recall_original_line": round(rec["line"][0] / len(vuln_cases), 3),
                         "recall_metamorphic_line": round(rec["line"][1] / len(meta), 3),
                         **{f"meta_recall_{k}": v for k, v in by_t.items()}})
    write_csv(os.path.join(RES, "robustness.csv"), rob_rows)
    summary["robustness"] = rob_rows

    # ------------------------------------------------------------- RQ4 repair
    gate = Gate([AstAnalyzer()], mode="delta", threshold=THRESH)
    rep_rows = []
    for c in cases:
        if gate_verdicts[("DiffGuard (delta + tests)", c["case_id"])] != REJECT:
            continue
        res = repair_loop(gate, c["before"], c["after"], c["tests"], c["env"], [RuleRepair()], max_iter=3)
        sec = None
        if res.status == "REPAIRED" and c["scenario"] in SEC_TESTS:
            sec = run_tests(res.final_source, SEC_TESTS[c["scenario"]], c["env"]).ok
        attempted = len(res.history)
        rep_rows.append({"case": c["case_id"], "kind": c["kind"], "cwe": c["cwe"], "status": res.status,
                         "iterations": res.iterations, "candidates_tried": attempted,
                         "reason": res.reason, "oracle_secure_after_repair": "" if sec is None else int(sec),
                         "functional_after": int(res.final.tests.ok) if res.final.tests else ""})
        if attempted:
            d = compute_diff(c["after"], res.final_source if res.status == "REPAIRED" else
                             (RuleRepair().propose(c["before"], c["after"], res.initial) or c["after"]),
                             name=f"{c['case_id']}.py")
            with open(os.path.join(RES, "repairs", f"{c['case_id']}_{res.status}.diff"), "w") as fh:
                fh.write(d.unified)
    write_csv(os.path.join(RES, "repair.csv"), rep_rows)
    vr = [r for r in rep_rows if r["kind"] in ("direct", "alias", "indirect")]
    summary["repair"] = {
        "rejected_cases": len(rep_rows), "vulnerable_rejected": len(vr),
        "vulnerable_repaired": sum(r["status"] == "REPAIRED" for r in vr),
        "repaired_oracle_checked": sum(r["oracle_secure_after_repair"] != "" for r in vr),
        "repaired_oracle_secure": sum(r["oracle_secure_after_repair"] == 1 for r in vr),
        "unresolved_no_template": sum("no repair template" in r["reason"] for r in vr),
        "unresolved_broke_tests": sum("broke functional" in r["reason"] for r in vr),
        "mean_iterations_repaired": round(statistics.mean(
            [r["iterations"] for r in vr if r["status"] == "REPAIRED"] or [0]), 2),
        "non_vulnerable_rejected": [r["case"] for r in rep_rows if r["kind"] not in ("direct", "alias", "indirect")],
    }

    # --------------------------------------------------------------- RQ5 cost
    lat = {"ast": [], "regex": [], "gate_with_tests": []}
    for c in cases:
        for name in ("ast", "regex"):
            an = ANALYZERS[name]
            t0 = time.perf_counter()
            for _ in range(20):
                detect(an, "delta", c["before"], c["after"])
            lat[name].append((time.perf_counter() - t0) / 20 * 1e3)
        rep = gate.check(c["before"], c["after"], c["tests"], c["env"])
        lat["gate_with_tests"].append(rep.timings_ms["total"])
    stdlib = sysconfig.get_paths()["stdlib"]
    files = []
    for dp, dn, fn in os.walk(stdlib):
        dn[:] = [x for x in dn if x not in ("test", "tests", "site-packages", "dist-packages", "idlelib", "lib2to3", "__pycache__")]
        files += [os.path.join(dp, f) for f in fn if f.endswith(".py")]
    files.sort()
    srcs = []
    for p in files:
        try:
            srcs.append(open(p, encoding="utf-8").read())
        except (UnicodeDecodeError, OSError):
            pass
    loc = sum(s.count("\n") + 1 for s in srcs)
    real = {}
    for name in ("ast", "regex"):
        an = ANALYZERS[name]
        t0 = time.perf_counter()
        n_alerts = Counter()
        for s in srcs:
            for f in an.analyze(s):
                if f.rule_id != "DG-PARSE" and SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[THRESH]:
                    n_alerts[f.cwe] += 1
        el = time.perf_counter() - t0
        real[name] = {"seconds": round(el, 2), "kloc_per_s": round(loc / 1000 / el, 1),
                      "alerts": sum(n_alerts.values()), "alerts_per_kloc": round(sum(n_alerts.values()) / (loc / 1000), 3),
                      "top_cwes": n_alerts.most_common(6)}

    def pct(xs, q):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]
    cost = {name: {"mean_ms": round(statistics.mean(v), 2), "median_ms": round(statistics.median(v), 2),
                   "p95_ms": round(pct(v, 0.95), 2)} for name, v in lat.items()}
    cost["stdlib"] = {"path": stdlib, "files": len(srcs), "loc": loc, **real}
    cost["python"] = sys.version.split()[0]
    with open(os.path.join(RES, "cost.json"), "w") as fh:
        json.dump(cost, fh, indent=2)
    summary["cost"] = cost

    with open(os.path.join(RES, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2, default=str)
    make_figures(det_rows, gate_rows, rob_rows, lat)
    print(json.dumps({k: summary[k] for k in ("benchmark", "no_gate_func_sec", "metamorphic", "repair")},
                     indent=1, default=str))


# ------------------------------------------------------------------ figures
BLUE, ORANGE, AQUA, GRAY = "#257de0", "#f47230", "#00b894", "#9a9a9a"
INK, INK2 = "#191919", "#666666"


def _lbl(v):
    """Round half up so figure labels agree with the 3-decimal tables (0.045 -> 0.05)."""
    from decimal import Decimal, ROUND_HALF_UP
    return str(Decimal(str(v)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color("#cfcfcf")
    ax.tick_params(colors=INK2, labelsize=8.5)
    ax.yaxis.grid(True, color="#ececec", linewidth=0.8)
    ax.set_axisbelow(True)


def make_figures(det_rows, gate_rows, rob_rows, lat):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "text.color": INK,
                         "axes.labelcolor": INK2})

    # Fig 1: precision / recall / false-alarm rate per detection config
    order = ["Pattern, whole file", "Pattern, changed lines", "AST, whole file", "AST, changed lines",
             "DiffGuard (AST, semantic delta)"]
    rows = {r["config"]: r for r in det_rows}
    labels = ["Pattern\nwhole file", "Pattern\nchanged lines", "AST\nwhole file", "AST\nchanged lines",
              "DiffGuard\nsemantic delta"]
    fig, ax = plt.subplots(figsize=(6.4, 2.9))
    _style(ax)
    w = 0.26
    series = [("Recall", "recall", BLUE), ("Precision", "precision", ORANGE),
              ("False-alarm rate", "false_alarm_rate", GRAY)]
    for i, (nm, key, col) in enumerate(series):
        xs = [j + (i - 1) * (w + 0.02) for j in range(len(order))]
        vals = [rows[o][key] for o in order]
        bars = ax.bar(xs, vals, w, color=col, label=nm, edgecolor="white", linewidth=1)
        for x, v in zip(xs, vals):
            ax.text(x, v + 0.02, _lbl(v), ha="center", va="bottom", fontsize=6.8, color=INK2)
    ax.set_xticks(range(len(order)))
    ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("rate (case level)")
    ax.legend(frameon=False, fontsize=8, ncol=3, loc="upper left", bbox_to_anchor=(0, 1.13))
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"fig_detection.{ext}"), dpi=200)
    plt.close(fig)

    # Fig 2: robustness -- recall on original vs metamorphic vulnerable edits (delta mode)
    names = [r["variant"] for r in rob_rows]
    fig, ax = plt.subplots(figsize=(6.4, 2.7))
    _style(ax)
    w = 0.36
    o = [r["recall_original_delta"] for r in rob_rows]
    m = [r["recall_metamorphic_delta"] for r in rob_rows]
    b1 = ax.bar([i - w / 2 - 0.01 for i in range(len(names))], o, w, color=BLUE, label="original edits",
                edgecolor="white")
    b2 = ax.bar([i + w / 2 + 0.01 for i in range(len(names))], m, w, color=AQUA,
                label="semantics-preserving rewrites", edgecolor="white")
    for bars, vals in ((b1, o), (b2, m)):
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, v + 0.02, _lbl(v), ha="center", fontsize=6.8, color=INK2)
    ax.set_xticks(range(len(names)))
    ax.set_xticklabels([n.replace("- ", "w/o ").replace(" resolution", "\nresolution")
                        .replace(" awareness", "\nawareness").replace(" (full)", "\n(full)")
                        .replace("Pattern baseline", "Pattern\nbaseline") for n in names], fontsize=7.6)
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("recall (semantic delta)")
    ax.legend(frameon=False, fontsize=8, ncol=2, loc="upper left", bbox_to_anchor=(0, 1.14))
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"fig_robustness.{ext}"), dpi=200)
    plt.close(fig)

    # Fig 3: gate outcomes -- stacked: vulnerable accepted / good rejected
    fig, ax = plt.subplots(figsize=(6.4, 2.5))
    _style(ax)
    ax.yaxis.grid(False)
    ax.xaxis.grid(True, color="#ececec")
    gnames = [g["gate"] for g in gate_rows]
    y = list(range(len(gnames)))[::-1]
    va = [g["vulnerable_accepted"] for g in gate_rows]
    gr = [g["good_rejected"] for g in gate_rows]
    ax.barh([yy + 0.19 for yy in y], va, 0.36, color=ORANGE, label="vulnerable edits accepted (of %d)"
            % gate_rows[0]["vulnerable_total"], edgecolor="white")
    ax.barh([yy - 0.19 for yy in y], gr, 0.36, color=GRAY, label="good edits rejected (of %d)"
            % gate_rows[0]["good_total"], edgecolor="white")
    for yy, a, b in zip(y, va, gr):
        ax.text(a + 0.3, yy + 0.19, str(a), va="center", fontsize=7.5, color=INK2)
        ax.text(b + 0.3, yy - 0.19, str(b), va="center", fontsize=7.5, color=INK2)
    ax.set_yticks(y)
    ax.set_yticklabels(gnames, fontsize=8)
    ax.set_xlabel("number of edit cases")
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(FIG, f"fig_gate.{ext}"), dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    main()
