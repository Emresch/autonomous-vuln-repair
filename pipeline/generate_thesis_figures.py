"""
Yayın Kalitesinde (300 DPI) Bitirme Tezi Grafikleri Üreticisi.

75 görevlik deney verilerini okuyarak `pipeline/figures/` klasörüne
4 adet akademik grafik (PNG) kaydeder:
  1. fig1_ablation_75_tasks.png      : 75 Görev Ablation (Vanilla -> SAST+AST T1 -> Self-Healing)
  2. fig2_sast_vs_llm_detection.png  : SAST Engine vs. SAST Devre Dışı Qwen 7B Tespit Kıyaslaması
  3. fig3_category_breakdown_75.png  : 6 OWASP/CWE Kategorisinde Vanilla vs. Tam Sistem Onarımı
  4. fig4_entropy_and_failures.png   : Token Entropisi Düşüşü ve 15 Başarısız Görev Kök Neden Analizi
"""

from collections import defaultdict
import json
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


FIG_DIR = Path("pipeline/figures")
VANILLA_75_PATH = Path("pipeline/benchmark_summary_vanilla_75_7b.json")
SYSTEM_75_PATH = Path("pipeline/benchmark_summary_75_7b.json")
DETECT_75_PATH = Path("pipeline/detection_comparison_75_7b.json")
CL_VANILLA_75_PATH = Path("pipeline/benchmark_summary_vanilla_75_codellama7b.json")
CL_SYSTEM_75_PATH = Path("pipeline/benchmark_summary_75_codellama7b.json")
Q3_VANILLA_75_PATH = Path("pipeline/benchmark_summary_vanilla_75_qwen3_30b.json")
Q3_SYSTEM_75_PATH = Path("pipeline/benchmark_summary_75_qwen3_30b.json")


def _load_json(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _setup_style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10.5,
        "axes.titlesize": 12.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 11,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "grid.linestyle": "--",
        "figure.facecolor": "white",
        "axes.facecolor": "white",
    })


def generate_fig1_ablation(vanilla: Dict[str, Any], system: Dict[str, Any]) -> Path:
    v_res = vanilla["results"]
    s_res = system["results"]
    n = len(s_res)

    v_pass = sum(1 for r in v_res if r.get("repaired"))
    t1_pass = sum(1 for r in s_res if r.get("repaired") and r.get("turns") == 1)
    full_pass = sum(1 for r in s_res if r.get("repaired"))

    rates = [
        (v_pass / len(v_res)) * 100 if v_res else 0.0,
        (t1_pass / n) * 100,
        (full_pass / n) * 100,
    ]
    counts = [f"{v_pass}/{len(v_res)}", f"{t1_pass}/{n}", f"{full_pass}/{n}"]
    labels = [
        "1. Vanilla Zero-Shot\n(SAST Yok, AST Yok,\nFeedback Yok)",
        "2. SAST + AST (Tur 1)\n(Hibrit SAST + AST,\nFeedback Yok)",
        "3. Tam Otonom AVR\n(SAST + AST +\nDocker Self-Healing)",
    ]
    colors = ["#ef4444", "#3b82f6", "#10b981"]

    fig, ax = plt.subplots(figsize=(8.6, 5.2))
    bars = ax.bar(labels, rates, color=colors, width=0.52, edgecolor="#1e293b", linewidth=0.9)

    for bar, rate, cnt in zip(bars, rates, counts):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 2.2,
            f"%{rate:.1f}\n({cnt})",
            ha="center",
            va="bottom",
            fontsize=11,
            fontweight="bold",
            color="#0f172a",
        )

    # Artış okları
    d1 = rates[1] - rates[0]
    d2 = rates[2] - rates[1]
    ax.annotate(
        f"+{d1:.1f} puan\n(SAST + AST katkısı)",
        xy=(1, rates[1] - 3),
        xytext=(0.48, max(rates[0], rates[1]) + 14),
        ha="center",
        fontsize=9.5,
        fontweight="bold",
        color="#1d4ed8",
        arrowprops={"arrowstyle": "->", "color": "#1d4ed8", "lw": 1.5},
    )
    ax.annotate(
        f"+{d2:.1f} puan\n(Self-Healing katkısı)",
        xy=(2, rates[2] - 3),
        xytext=(1.52, rates[2] + 13),
        ha="center",
        fontsize=9.5,
        fontweight="bold",
        color="#047857",
        arrowprops={"arrowstyle": "->", "color": "#047857", "lw": 1.5},
    )

    ax.set_ylim(0, 108)
    ax.set_ylabel("Onarım Başarı Oranı (%)")
    ax.set_title("75 Görevlik Ablation Analizi — Qwen 2.5-Coder 7B (Docker Sealed Sandbox)")
    ax.set_axisbelow(True)

    out = FIG_DIR / "fig1_ablation_75_tasks.png"
    fig.tight_layout()
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def generate_fig2_detection(detect: Dict[str, Any]) -> Path:
    s_agg = detect["sast_summary"]
    l_agg = detect["llm_summary"]

    # Multi-vuln exact detection count
    mv_items = [r for r in detect["results"] if len(r.get("expected_vulnerable_functions", [])) > 1]
    mv_n = len(mv_items) or 1
    mv_sast = (sum(1 for r in mv_items if r["sast_detection"]["task_exact_detected"]) / mv_n) * 100
    mv_llm = (sum(1 for r in mv_items if r["llm_detection"]["task_exact_detected"]) / mv_n) * 100

    metrics = [
        "Görev Tam\nTespit (Recall)",
        "Fonksiyon\nF1-Score",
        "CWE Tam\nEşleşme",
        "CWE Ailesi\nEşleşme",
        f"Çoklu-Zafiyet\n(Multi-Vuln, n={len(mv_items)})",
    ]
    sast_vals = [
        s_agg["task_exact_detection_rate_pct"],
        s_agg["f1_score"] * 100,
        s_agg["cwe_exact_match_pct"],
        s_agg["cwe_family_match_pct"],
        mv_sast,
    ]
    llm_vals = [
        l_agg["task_exact_detection_rate_pct"],
        l_agg["f1_score"] * 100,
        l_agg["cwe_exact_match_pct"],
        l_agg["cwe_family_match_pct"],
        mv_llm,
    ]

    x = np.arange(len(metrics))
    w = 0.35

    fig, ax = plt.subplots(figsize=(9.6, 5.2))
    b1 = ax.bar(x - w / 2, sast_vals, w, label="Hibrit SAST Engine (Bandit + Semgrep)", color="#0284c7", edgecolor="#0f172a", linewidth=0.8)
    b2 = ax.bar(x + w / 2, llm_vals, w, label="Sadece Qwen 2.5-Coder 7B (SAST Devre Dışı)", color="#f97316", edgecolor="#0f172a", linewidth=0.8)

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.8,
                f"%{h:.1f}",
                ha="center",
                va="bottom",
                fontsize=9.5,
                fontweight="bold",
            )

    ax.set_xticks(x)
    ax.set_xticklabels(metrics)
    ax.set_ylim(0, 120)
    ax.set_ylabel("Doğruluk / Başarı (%)")
    ax.set_title("SAST Engine vs. Sadece Qwen 2.5-Coder 7B Zafiyet Tespiti (75 Görev)")
    ax.legend(loc="upper center", ncol=2, frameon=True)
    ax.set_axisbelow(True)

    out = FIG_DIR / "fig2_sast_vs_llm_detection.png"
    fig.tight_layout()
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def generate_fig3_categories(vanilla: Dict[str, Any], system: Dict[str, Any], detect: Dict[str, Any]) -> Path:
    cat_order = [
        "CAT-1: Injection",
        "CAT-2: Path & File Safety",
        "CAT-3: Deserialization & Eval",
        "CAT-4: Web Security",
        "CAT-5: Cryptography & Auth",
        "CAT-6: DoS & Multi-Vuln",
    ]
    short_labels = [
        "CAT-1\nInjection",
        "CAT-2\nPath & File",
        "CAT-3\nDeser & Eval",
        "CAT-4\nWeb Sec",
        "CAT-5\nCrypto & Auth",
        "CAT-6\nDoS & Multi",
    ]

    def _by_cat(items: List[Dict[str, Any]], pred) -> List[float]:
        buckets = defaultdict(list)
        for it in items:
            buckets[it["category"]].append(it)
        out_rates = []
        for c in cat_order:
            arr = buckets[c]
            out_rates.append((sum(1 for x in arr if pred(x)) / len(arr)) * 100 if arr else 0.0)
        return out_rates

    van_rates = _by_cat(vanilla["results"], lambda x: x.get("repaired"))
    sys_rates = _by_cat(system["results"], lambda x: x.get("repaired"))
    llm_det_rates = _by_cat(detect["results"], lambda x: x["llm_detection"]["task_exact_detected"])

    x = np.arange(len(cat_order))
    w = 0.26

    fig, ax = plt.subplots(figsize=(10.5, 5.4))
    b1 = ax.bar(x - w, van_rates, w, label="7B Vanilla Onarım (SAST Yok)", color="#ef4444", edgecolor="#1e293b", linewidth=0.7)
    b2 = ax.bar(x, sys_rates, w, label="7B Tam AVR Sistem Onarımı", color="#10b981", edgecolor="#1e293b", linewidth=0.7)
    b3 = ax.bar(x + w, llm_det_rates, w, label="7B SAST'sız Zafiyet Tespiti", color="#f59e0b", edgecolor="#1e293b", linewidth=0.7)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.5,
                f"{h:.0f}%",
                ha="center",
                va="bottom",
                fontsize=8.2,
                fontweight="bold",
            )

    ax.set_xticks(x)
    ax.set_xticklabels(short_labels)
    ax.set_ylim(0, 114)
    ax.set_ylabel("Başarı Oranı (%)")
    ax.set_title("6 OWASP / CWE Kategorisinde 75 Görevlik Onarım ve Tespit Performansı (Qwen 7B)")
    ax.legend(loc="upper right", ncol=3, fontsize=9, frameon=True)
    ax.set_axisbelow(True)

    out = FIG_DIR / "fig3_category_breakdown_75.png"
    fig.tight_layout()
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def generate_fig4_entropy_and_failures(vanilla: Dict[str, Any], system: Dict[str, Any], detect: Dict[str, Any]) -> Path:
    # Sol panel: Ortalama Token Entropisi kıyaslaması
    det_ent = detect["llm_summary"].get("mean_entropy") or 0.0
    van_ents = [
        r["llm_metrics_summary"]["mean_entropy"]
        for r in vanilla["results"]
        if r.get("llm_metrics_summary") and r["llm_metrics_summary"].get("mean_entropy") is not None
    ]
    sys_ents = [
        r["llm_metrics_summary"]["mean_entropy"]
        for r in system["results"]
        if r.get("llm_metrics_summary") and r["llm_metrics_summary"].get("mean_entropy") is not None
    ]
    van_ent = sum(van_ents) / len(van_ents) if van_ents else 0.0
    sys_ent = sum(sys_ents) / len(sys_ents) if sys_ents else 0.0

    # Sağ panel: 15 başarısız görevin kök neden sınıflandırması (sonuc.json'dan)
    from pipeline.benchmark.suite_definitions import BENCHMARK_SUITE, resolve_task_dir
    fail_counts = {
        "Eksik Güvenlik Yaması\n(Func=PASS, Sec=FAIL)": 0,
        "Fonksiyonel Regresyon\n(Func=FAIL, Sec=PASS)": 0,
        "İmza / Yardımcı Kaybı\n(Func=FAIL, Sec=FAIL)": 0,
        "8 GB VRAM Sınırı\n(CUDA OOM)": 0,
        "Sözdizimi Hatası\n(SyntaxError)": 0,
    }
    for r in system["results"]:
        if r.get("repaired"):
            continue
        t = next(x for x in BENCHMARK_SUITE if x["id"] == r["id"])
        sonuc_p = resolve_task_dir(t["dir"]) / "sonuc.json"
        if not sonuc_p.exists():
            continue
        s = _load_json(sonuc_p)
        th = s.get("turn_history") or []
        last = th[-1] if th else {}
        fb = last.get("error_feedback") or ""
        fp = last.get("func_pass")
        sp = last.get("sec_pass")
        if "out of memory" in fb.lower():
            fail_counts["8 GB VRAM Sınırı\n(CUDA OOM)"] += 1
        elif last.get("stage_failed") == "SYNTAX_ERROR":
            fail_counts["Sözdizimi Hatası\n(SyntaxError)"] += 1
        elif fp and (not sp):
            fail_counts["Eksik Güvenlik Yaması\n(Func=PASS, Sec=FAIL)"] += 1
        elif (not fp) and sp:
            fail_counts["Fonksiyonel Regresyon\n(Func=FAIL, Sec=PASS)"] += 1
        else:
            fail_counts["İmza / Yardımcı Kaybı\n(Func=FAIL, Sec=FAIL)"] += 1

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.9))

    # Panel 1: Entropi
    e_labels = ["SAST'sız Körleme\nTespit (7B)", "SAST'sız Vanilla\nOnarım (7B)", "SAST + AST Rehberli\nAVR Onarım (7B)"]
    e_vals = [det_ent, van_ent, sys_ent]
    e_colors = ["#f97316", "#ef4444", "#10b981"]
    ebars = ax1.bar(e_labels, e_vals, color=e_colors, width=0.5, edgecolor="#1e293b", linewidth=0.8)
    for bar, val in zip(ebars, e_vals):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            val + 0.008,
            f"{val:.4f}",
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="bold",
        )
    ax1.set_ylim(0, max(e_vals) * 1.22)
    ax1.set_ylabel("Ortalama Shannon Token Entropisi (Düşük = Kararlı)")
    ax1.set_title("SAST Bağlamının Model Belirsizliğine Etkisi")
    ax1.set_axisbelow(True)

    # Panel 2: Hata Analizi
    f_labels = list(fail_counts.keys())
    f_vals = list(fail_counts.values())
    f_colors = ["#f59e0b", "#6366f1", "#ec4899", "#dc2626", "#94a3b8"]
    y_pos = np.arange(len(f_labels))
    fbars = ax2.barh(y_pos, f_vals, color=f_colors, height=0.55, edgecolor="#1e293b", linewidth=0.8)
    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(f_labels, fontsize=9.2)
    ax2.invert_yaxis()
    for bar, val in zip(fbars, f_vals):
        ax2.text(
            val + 0.2,
            bar.get_y() + bar.get_height() / 2,
            f"{val} görev",
            va="center",
            fontsize=9.5,
            fontweight="bold",
        )
    ax2.set_xlim(0, max(f_vals) + 2.4)
    ax2.set_xlabel("Başarısız Görev Sayısı (Toplam 15 / 75)")
    ax2.set_title("Başarısız 15 Görevin Kök Neden Dağılımı")
    ax2.set_axisbelow(True)

    out = FIG_DIR / "fig4_entropy_and_failures.png"
    fig.tight_layout()
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def generate_fig5_cross_model(
    qw_vanilla: Dict[str, Any],
    qw_system: Dict[str, Any],
    cl_vanilla: Dict[str, Any],
    cl_system: Dict[str, Any],
    q3_vanilla: Dict[str, Any] = None,
    q3_system: Dict[str, Any] = None,
) -> Path:
    """
    75 görevlik Çok-Modelli (CodeLlama-7B, Qwen 2.5-7B, Qwen3-Coder-30B-A3B)
    2 panelli kıyaslama grafiği:
      - Sol Panel: 3 Aşamalı Ablation (Vanilla -> SAST+AST T1 -> Tam AVR T1-T3)
      - Sağ Panel: 6 OWASP/CWE Kategorisinde Tam AVR Başarı Oranları
    """
    def _ablation_rates(v: Dict[str, Any], s: Dict[str, Any]) -> List[float]:
        vr, sr = v["results"], s["results"]
        n = len(sr) or 1
        v_p = sum(1 for r in vr if r.get("repaired"))
        t1_p = sum(1 for r in sr if r.get("repaired") and r.get("turns") == 1)
        f_p = sum(1 for r in sr if r.get("repaired"))
        return [(v_p / (len(vr) or 1)) * 100, (t1_p / n) * 100, (f_p / n) * 100]

    qw_abl = _ablation_rates(qw_vanilla, qw_system)
    cl_abl = _ablation_rates(cl_vanilla, cl_system)
    has_q3 = q3_vanilla is not None and q3_system is not None
    q3_abl = _ablation_rates(q3_vanilla, q3_system) if has_q3 else []

    cat_order = [
        "CAT-1: Injection",
        "CAT-2: Path & File Safety",
        "CAT-3: Deserialization & Eval",
        "CAT-4: Web Security",
        "CAT-5: Cryptography & Auth",
        "CAT-6: DoS & Multi-Vuln",
    ]
    short_cats = [
        "CAT-1\nInjection",
        "CAT-2\nPath & File",
        "CAT-3\nDeser/Eval",
        "CAT-4\nWeb Sec",
        "CAT-5\nCrypto/Auth",
        "CAT-6\nDoS/Multi",
    ]

    def _cat_rates(d: Dict[str, Any]) -> List[float]:
        buckets = defaultdict(list)
        for r in d["results"]:
            buckets[r["category"]].append(r)
        return [
            (sum(1 for x in buckets[c] if x.get("repaired")) / (len(buckets[c]) or 1)) * 100
            for c in cat_order
        ]

    qw_cats = _cat_rates(qw_system)
    cl_cats = _cat_rates(cl_system)
    q3_cats = _cat_rates(q3_system) if has_q3 else []

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.4, 5.5))

    # Sol Panel: 3 Aşamalı Ablation Kıyaslaması
    stages = ["1. Vanilla\nZero-Shot", "2. SAST + AST\n(Tur 1)", "3. Tam AVR\n(Self-Healing)"]
    x1 = np.arange(len(stages))
    if has_q3:
        w1 = 0.25
        bars_left = [
            ax1.bar(x1 - w1, cl_abl, w1, label="CodeLlama-7B (Meta, 7B Dense)", color="#6366f1", edgecolor="#1e293b", linewidth=0.8),
            ax1.bar(x1, qw_abl, w1, label="Qwen 2.5-7B (Alibaba, 7B Dense)", color="#10b981", edgecolor="#1e293b", linewidth=0.8),
            ax1.bar(x1 + w1, q3_abl, w1, label="Qwen3-Coder-30B (Unsloth MoE)", color="#0284c7", edgecolor="#1e293b", linewidth=0.8),
        ]
        ax1.axhline(
            q3_abl[0],
            color="#ef4444",
            linestyle=":",
            linewidth=1.5,
            alpha=0.85,
            label=f"30B Vanilla Tabanı (%{q3_abl[0]:.1f})",
        )
    else:
        w1 = 0.34
        bars_left = [
            ax1.bar(x1 - w1 / 2, cl_abl, w1, label="CodeLlama-7B-Instruct (Meta)", color="#6366f1", edgecolor="#1e293b", linewidth=0.8),
            ax1.bar(x1 + w1 / 2, qw_abl, w1, label="Qwen 2.5-Coder-7B (Alibaba)", color="#10b981", edgecolor="#1e293b", linewidth=0.8),
        ]
        ax1.axhline(
            qw_abl[0],
            color="#ef4444",
            linestyle=":",
            linewidth=1.5,
            alpha=0.85,
            label=f"Qwen-7B Vanilla Tabanı (%{qw_abl[0]:.1f})",
        )

    for bars in bars_left:
        for bar in bars:
            h = bar.get_height()
            ax1.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.6,
                f"%{h:.1f}",
                ha="center",
                va="bottom",
                fontsize=8.6,
                fontweight="bold",
            )
    ax1.set_xticks(x1)
    ax1.set_xticklabels(stages)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Onarım Başarı Oranı (%)")
    ax1.set_title("3 Modelli 3 Aşamalı Ablation Kıyaslaması (75 Görev)")
    ax1.legend(loc="upper left", fontsize=8.4, frameon=True)
    ax1.set_axisbelow(True)

    # Sağ Panel: Kategori Bazlı Tam AVR Kıyaslaması
    x2 = np.arange(len(cat_order))
    if has_q3:
        w2 = 0.26
        bars_right = [
            ax2.bar(x2 - w2, cl_cats, w2, label="CodeLlama-7B AVR", color="#6366f1", edgecolor="#1e293b", linewidth=0.8),
            ax2.bar(x2, qw_cats, w2, label="Qwen 2.5-7B AVR", color="#10b981", edgecolor="#1e293b", linewidth=0.8),
            ax2.bar(x2 + w2, q3_cats, w2, label="Qwen3-30B AVR", color="#0284c7", edgecolor="#1e293b", linewidth=0.8),
        ]
    else:
        w2 = 0.35
        bars_right = [
            ax2.bar(x2 - w2 / 2, cl_cats, w2, label="CodeLlama-7B Tam AVR", color="#6366f1", edgecolor="#1e293b", linewidth=0.8),
            ax2.bar(x2 + w2 / 2, qw_cats, w2, label="Qwen 2.5-7B Tam AVR", color="#10b981", edgecolor="#1e293b", linewidth=0.8),
        ]

    for bars in bars_right:
        for bar in bars:
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2,
                h + 1.5,
                f"{h:.0f}%",
                ha="center",
                va="bottom",
                fontsize=7.6,
                fontweight="bold",
            )
    ax2.set_xticks(x2)
    ax2.set_xticklabels(short_cats, fontsize=8.8)
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Tam AVR Başarı Oranı (%)")
    ax2.set_title("6 OWASP/CWE Kategorisinde Çapraz-Model AVR")
    ax2.legend(loc="upper center", ncol=3, fontsize=8.4, frameon=True)
    ax2.set_axisbelow(True)

    out = FIG_DIR / "fig5_cross_model_75.png"
    fig.tight_layout()
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    _setup_style()

    vanilla = _load_json(VANILLA_75_PATH)
    system = _load_json(SYSTEM_75_PATH)
    detect = _load_json(DETECT_75_PATH)

    p1 = generate_fig1_ablation(vanilla, system)
    p2 = generate_fig2_detection(detect)
    p3 = generate_fig3_categories(vanilla, system, detect)
    p4 = generate_fig4_entropy_and_failures(vanilla, system, detect)
    generated = [p1, p2, p3, p4]

    if CL_VANILLA_75_PATH.exists() and CL_SYSTEM_75_PATH.exists():
        cl_vanilla = _load_json(CL_VANILLA_75_PATH)
        cl_system = _load_json(CL_SYSTEM_75_PATH)
        q3_v = _load_json(Q3_VANILLA_75_PATH) if Q3_VANILLA_75_PATH.exists() else None
        q3_s = _load_json(Q3_SYSTEM_75_PATH) if Q3_SYSTEM_75_PATH.exists() else None
        generated.append(generate_fig5_cross_model(vanilla, system, cl_vanilla, cl_system, q3_v, q3_s))

    print("Üretilen Tez Grafikleri (300 DPI):")
    for p in generated:
        print(f"  ✅ {p.as_posix()}")


if __name__ == "__main__":
    main()
