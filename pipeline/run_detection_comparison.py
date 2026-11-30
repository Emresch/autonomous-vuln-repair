"""
SAST Engine vs. SAST-Free LLM (PatchSynthesizer / Qwen2.5-Coder)
Vulnerability Detection Comparison Benchmark.

Bu modül mevcut onarım mimarisine (controller.py, sast_engine.py, synthesizer.py)
hiç dokunmadan iki farklı zafiyet TESPİT yaklaşımını birebir aynı görev havuzu
üzerinde karşılaştırır:

  1. Hibrit SAST Engine (Bandit + Semgrep)
  2. SAST Engine DEVRE DIŞI -> Sadece PatchSynthesizer (Qwen2.5-Coder)

Her görev dosyasındaki hem gerçek zafiyetli fonksiyonlar (Pozitif Ground Truth)
hem de aynı dosyadaki temiz yardımcı fonksiyonlar (Negatif Ground Truth)
üzerinden şu akademik metrikleri ölçer:
  - Görev Bazlı Tam Tespit Oranı (Task Exact Recall)
  - Fonksiyon Bazlı Precision, Recall ve F1-Score
  - Temiz Fonksiyon Yanlış Alarm Oranı (False Positive Rate)
  - Halüsinasyon Oranı (Dosyada var olmayan fonksiyon uydurma)
  - CWE Teşhis Doğruluğu (Tam CWE ve CWE Ailesi eşleşmesi)
  - Ortalama Tarama Süresi (SAST ms vs. LLM saniye) ve LLM Telemetrisi
"""

import argparse
import ast
from collections import defaultdict
import json
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from pipeline.benchmark.suite_definitions import (
    BENCHMARK_SUITE,
    materialize_task_files,
)
from pipeline.config import AVRConfig, detect_runtime_environment
from pipeline.sast.sast_engine import SASTEngine
from pipeline.synthesizer.synthesizer import PatchSynthesizer


# Akademik adalet için yakın CWE aileleri (örn. LLM CWE-94 yerine CWE-95 veya CWE-328 yerine CWE-327 derse)
CWE_FAMILIES: List[Set[str]] = [
    {"CWE-22", "CWE-23", "CWE-36", "CWE-59", "CWE-73"},          # Path Traversal & Symlink
    {"CWE-77", "CWE-78", "CWE-88"},                               # OS Command Injection
    {"CWE-89", "CWE-564"},                                        # SQL Injection
    {"CWE-90"},                                                   # LDAP Injection
    {"CWE-94", "CWE-95", "CWE-96"},                               # Code / Eval Injection
    {"CWE-79", "CWE-80"},                                         # XSS
    {"CWE-113", "CWE-93"},                                        # CRLF / HTTP Response Splitting
    {"CWE-134"},                                                  # Format String
    {"CWE-208", "CWE-385"},                                       # Timing Attack
    {"CWE-295", "CWE-297"},                                       # TLS Certificate Validation
    {"CWE-326", "CWE-327", "CWE-328", "CWE-916"},                 # Weak Crypto Hash
    {"CWE-330", "CWE-338"},                                       # Weak PRNG
    {"CWE-345", "CWE-347"},                                       # JWT / Signature Verification
    {"CWE-377", "CWE-378", "CWE-379"},                            # Insecure Tempfile
    {"CWE-400", "CWE-409", "CWE-770", "CWE-789"},                 # Resource Exhaustion / Decompression Bomb
    {"CWE-502"},                                                  # Insecure Deserialization
    {"CWE-601"},                                                  # Open Redirect
    {"CWE-611", "CWE-776"},                                       # XXE
    {"CWE-732", "CWE-276"},                                       # Incorrect File Permissions
    {"CWE-798", "CWE-259", "CWE-321"},                            # Hardcoded Credentials
    {"CWE-918"},                                                  # SSRF
    {"CWE-942", "CWE-346"},                                       # Permissive CORS
    {"CWE-1333", "CWE-400"},                                      # ReDoS
]


def _cwe_family_match(detected_cwes: Set[str], expected_cwes: Set[str]) -> bool:
    if not detected_cwes or not expected_cwes:
        return False
    if detected_cwes & expected_cwes:
        return True
    for exp in expected_cwes:
        for fam in CWE_FAMILIES:
            if exp in fam and (detected_cwes & fam):
                return True
    return False


def _extract_file_functions(source_code: str) -> Tuple[Set[str], List[Tuple[int, int, str]]]:
    """Dosyadaki tüm fonksiyon/metot adlarını ve satır aralıklarını AST ile çıkarır."""
    tree = ast.parse(source_code)
    fn_spans: List[Tuple[int, int, str]] = []
    fn_names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_line = getattr(node, "end_lineno", node.lineno)
            fn_spans.append((node.lineno, end_line, node.name))
            fn_names.add(node.name)
    return fn_names, fn_spans


def _line_to_function(lineno: int, fn_spans: List[Tuple[int, int, str]]) -> str:
    """Verilen satır numarasını kapsayan en içteki fonksiyon adını döndürür."""
    best: Optional[Tuple[int, int, str]] = None
    for start, end, name in fn_spans:
        if start <= lineno <= end:
            if best is None or (end - start) < (best[1] - best[0]):
                best = (start, end, name)
    return best[2] if best else "<module>"


def _normalize_cwe_str(raw: Any) -> Optional[str]:
    if not raw:
        return None
    m = re.search(r"CWE-\d+", str(raw), re.IGNORECASE)
    return m.group(0).upper() if m else None


def _add_line_numbers(source_code: str) -> str:
    return "\n".join(f"{idx:3d}: {line}" for idx, line in enumerate(source_code.splitlines(), start=1))


def parse_llm_detection_output(
    raw_text: str,
    fn_spans: List[Tuple[int, int, str]],
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    LLM'in JSON tespit yanıtını ayrıştırır.
    Markdown ```json ... ``` bloğunu veya ham JSON nesnesini güvenle okur.
    JSON bozuksa regex fallback ile fonksiyon/CWE bilgilerini kurtarmaya çalışır.
    """
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?[ \t]*\r?\n(.*?)\r?\n?[ \t]*```", cleaned, re.DOTALL)
    candidate = fence_match.group(1).strip() if fence_match else cleaned

    # JSON nesnesi sınırlarını yakala
    obj_match = re.search(r"\{.*\}", candidate, re.DOTALL)
    if obj_match:
        candidate = obj_match.group(0)

    try:
        parsed = json.loads(candidate)
        vulns = parsed.get("vulnerabilities", []) if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else [])
        normalized: List[Dict[str, Any]] = []
        for item in vulns:
            if not isinstance(item, dict):
                continue
            fn_raw = str(item.get("function", "") or "").strip()
            fn_short = fn_raw.split(".")[-1].split("(")[0].strip() if fn_raw else ""
            line_val = item.get("line")
            line_int: Optional[int] = None
            if isinstance(line_val, int):
                line_int = line_val
            elif isinstance(line_val, str) and line_val.isdigit():
                line_int = int(line_val)
            # Fonksiyon adı boşsa satır numarasından AST ile çöz
            if not fn_short and line_int is not None:
                fn_short = _line_to_function(line_int, fn_spans)
            cwe = _normalize_cwe_str(item.get("cwe"))
            normalized.append({
                "function": fn_short,
                "line": line_int,
                "cwe": cwe or "CWE-Unknown",
                "reason": str(item.get("reason", "") or "")[:200],
            })
        return True, normalized
    except Exception:
        # Regex fallback: JSON kesildiyse/bozulduysa yine de bildirilen fonksiyon ve CWE'leri çıkar
        fallback_items: List[Dict[str, Any]] = []
        fn_matches = re.findall(r'"function"\s*:\s*"([^"]+)"', raw_text)
        cwe_matches = re.findall(r"CWE-\d+", raw_text, re.IGNORECASE)
        for idx, fn_raw in enumerate(fn_matches):
            fn_short = fn_raw.split(".")[-1].split("(")[0].strip()
            cwe = cwe_matches[idx].upper() if idx < len(cwe_matches) else (cwe_matches[0].upper() if cwe_matches else "CWE-Unknown")
            fallback_items.append({
                "function": fn_short,
                "line": None,
                "cwe": cwe,
                "reason": "regex-fallback-parse",
            })
        return False, fallback_items


def _evaluate_detections(
    reported_items: List[Dict[str, Any]],
    all_fns: Set[str],
    expected_vuln_fns: Set[str],
    expected_cwes: Set[str],
) -> Dict[str, Any]:
    """Bir tespit motorunun (SAST veya LLM) sonuçlarını Ground Truth ile kıyaslar."""
    reported_fn_raw = {item["function"] for item in reported_items if item.get("function")}
    reported_cwes = {
        c for item in reported_items
        for c in [_normalize_cwe_str(item.get("cwe"))]
        if c is not None
    }

    valid_reported_fns = reported_fn_raw & all_fns
    hallucinated_fns = {f for f in reported_fn_raw if f not in all_fns and f != "<module>"}
    module_level_hits = "<module>" in reported_fn_raw

    tp_fns = valid_reported_fns & expected_vuln_fns
    fn_fns = expected_vuln_fns - valid_reported_fns
    fp_benign_fns = valid_reported_fns - expected_vuln_fns

    benign_fns = all_fns - expected_vuln_fns
    tn_fns = benign_fns - fp_benign_fns

    exact_cwe_match = bool(reported_cwes & expected_cwes)
    family_cwe_match = _cwe_family_match(reported_cwes, expected_cwes)

    return {
        "detected_functions": sorted(valid_reported_fns),
        "hallucinated_functions": sorted(hallucinated_fns),
        "module_level_finding": module_level_hits,
        "detected_cwes": sorted(reported_cwes),
        "tp_count": len(tp_fns),
        "fn_count": len(fn_fns),
        "fp_benign_count": len(fp_benign_fns),
        "fp_hallucination_count": len(hallucinated_fns),
        "tn_count": len(tn_fns),
        "tp_functions": sorted(tp_fns),
        "missed_functions": sorted(fn_fns),
        "false_positive_functions": sorted(fp_benign_fns),
        "task_exact_detected": len(fn_fns) == 0 and len(tp_fns) > 0,
        "task_any_detected": len(tp_fns) > 0,
        "task_clean_precision": len(fp_benign_fns) == 0 and len(hallucinated_fns) == 0,
        "cwe_exact_match": exact_cwe_match,
        "cwe_family_match": family_cwe_match,
    }


def _aggregate_metrics(records: List[Dict[str, Any]], key: str) -> Dict[str, Any]:
    total_tasks = len(records)
    if total_tasks == 0:
        return {}

    tp = sum(r[key]["tp_count"] for r in records)
    fn = sum(r[key]["fn_count"] for r in records)
    fp_benign = sum(r[key]["fp_benign_count"] for r in records)
    fp_halluc = sum(r[key]["fp_hallucination_count"] for r in records)
    tn = sum(r[key]["tn_count"] for r in records)
    fp_total = fp_benign + fp_halluc

    precision = tp / (tp + fp_total) if (tp + fp_total) > 0 else 0.0
    precision_no_halluc = tp / (tp + fp_benign) if (tp + fp_benign) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr_benign = fp_benign / (fp_benign + tn) if (fp_benign + tn) > 0 else 0.0

    task_exact = sum(1 for r in records if r[key]["task_exact_detected"])
    task_any = sum(1 for r in records if r[key]["task_any_detected"])
    cwe_exact = sum(1 for r in records if r[key]["cwe_exact_match"])
    cwe_family = sum(1 for r in records if r[key]["cwe_family_match"])
    total_time = sum(r[key].get("duration_seconds", 0.0) for r in records)

    agg: Dict[str, Any] = {
        "total_tasks": total_tasks,
        "task_exact_detected_count": task_exact,
        "task_exact_detection_rate_pct": round((task_exact / total_tasks) * 100, 2),
        "task_any_detected_count": task_any,
        "task_any_detection_rate_pct": round((task_any / total_tasks) * 100, 2),
        "function_tp": tp,
        "function_fn": fn,
        "function_fp_benign": fp_benign,
        "function_fp_hallucinated": fp_halluc,
        "function_tn": tn,
        "precision": round(precision, 4),
        "precision_benign_only": round(precision_no_halluc, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "benign_false_positive_rate": round(fpr_benign, 4),
        "cwe_exact_match_count": cwe_exact,
        "cwe_exact_match_pct": round((cwe_exact / total_tasks) * 100, 2),
        "cwe_family_match_count": cwe_family,
        "cwe_family_match_pct": round((cwe_family / total_tasks) * 100, 2),
        "total_duration_seconds": round(total_time, 3),
        "avg_duration_seconds": round(total_time / total_tasks, 3),
    }

    if key == "llm_detection":
        json_ok = sum(1 for r in records if r[key].get("json_valid"))
        confs = [r[key]["confidence_score"] for r in records if r[key].get("confidence_score") is not None]
        ents = [r[key]["entropy"] for r in records if r[key].get("entropy") is not None]
        agg["json_valid_rate_pct"] = round((json_ok / total_tasks) * 100, 2)
        agg["mean_confidence_score"] = round(sum(confs) / len(confs), 4) if confs else None
        agg["mean_entropy"] = round(sum(ents) / len(ents), 4) if ents else None

    return agg


def print_detection_report(
    records: List[Dict[str, Any]],
    sast_agg: Dict[str, Any],
    llm_agg: Dict[str, Any],
    model_name: str,
) -> None:
    print("\n" + "=" * 116)
    print(f"🔎 SAST ENGINE (BANDIT+SEMGREP) vs. SADECE LLM ({model_name}) ZAFİYET TESPİT KIYASLAMASI ({len(records)} GÖREV)")
    print("=" * 116)
    print(f"{'METRİK':<44} | {'SAST ENGINE (Bandit+Semgrep)':^30} | {'SADECE LLM (SAST Yok)':^30}")
    print("-" * 116)

    rows = [
        (
            "Görev Bazlı Tam Tespit (Task Exact Recall)",
            f"{sast_agg['task_exact_detected_count']}/{sast_agg['total_tasks']} (%{sast_agg['task_exact_detection_rate_pct']:.1f})",
            f"{llm_agg['task_exact_detected_count']}/{llm_agg['total_tasks']} (%{llm_agg['task_exact_detection_rate_pct']:.1f})",
        ),
        (
            "Görev Bazlı Kısmi/En Az 1 Tespit",
            f"{sast_agg['task_any_detected_count']}/{sast_agg['total_tasks']} (%{sast_agg['task_any_detection_rate_pct']:.1f})",
            f"{llm_agg['task_any_detected_count']}/{llm_agg['total_tasks']} (%{llm_agg['task_any_detection_rate_pct']:.1f})",
        ),
        (
            "Fonksiyon Bazlı Recall (TP / (TP+FN))",
            f"{sast_agg['recall']:.4f} ({sast_agg['function_tp']}/{sast_agg['function_tp'] + sast_agg['function_fn']})",
            f"{llm_agg['recall']:.4f} ({llm_agg['function_tp']}/{llm_agg['function_tp'] + llm_agg['function_fn']})",
        ),
        (
            "Fonksiyon Bazlı Precision (TP / (TP+FP))",
            f"{sast_agg['precision']:.4f} (FP={sast_agg['function_fp_benign']}+{sast_agg['function_fp_hallucinated']}h)",
            f"{llm_agg['precision']:.4f} (FP={llm_agg['function_fp_benign']}+{llm_agg['function_fp_hallucinated']}h)",
        ),
        (
            "Fonksiyon Bazlı F1-Score",
            f"{sast_agg['f1_score']:.4f}",
            f"{llm_agg['f1_score']:.4f}",
        ),
        (
            "Temiz Fonksiyon Yanlış Alarm Oranı (FPR)",
            f"%{sast_agg['benign_false_positive_rate'] * 100:.2f} ({sast_agg['function_fp_benign']}/{sast_agg['function_fp_benign'] + sast_agg['function_tn']})",
            f"%{llm_agg['benign_false_positive_rate'] * 100:.2f} ({llm_agg['function_fp_benign']}/{llm_agg['function_fp_benign'] + llm_agg['function_tn']})",
        ),
        (
            "Var Olmayan Fonksiyon Halüsinasyonu",
            f"{sast_agg['function_fp_hallucinated']}",
            f"{llm_agg['function_fp_hallucinated']}",
        ),
        (
            "CWE Tam Eşleşme Doğruluğu",
            f"{sast_agg['cwe_exact_match_count']}/{sast_agg['total_tasks']} (%{sast_agg['cwe_exact_match_pct']:.1f})",
            f"{llm_agg['cwe_exact_match_count']}/{llm_agg['total_tasks']} (%{llm_agg['cwe_exact_match_pct']:.1f})",
        ),
        (
            "CWE Ailesi Eşleşme Doğruluğu",
            f"{sast_agg['cwe_family_match_count']}/{sast_agg['total_tasks']} (%{sast_agg['cwe_family_match_pct']:.1f})",
            f"{llm_agg['cwe_family_match_count']}/{llm_agg['total_tasks']} (%{llm_agg['cwe_family_match_pct']:.1f})",
        ),
        (
            "Ortalama Tarama Süresi / Dosya",
            f"{sast_agg['avg_duration_seconds']:.2f}s",
            f"{llm_agg['avg_duration_seconds']:.2f}s",
        ),
        (
            "Toplam Süre",
            f"{sast_agg['total_duration_seconds']:.1f}s",
            f"{llm_agg['total_duration_seconds']:.1f}s",
        ),
    ]
    for label, s_val, l_val in rows:
        print(f"{label:<44} | {s_val:^30} | {l_val:^30}")
    print("-" * 116)

    # Kategori bazlı özet
    cat_buckets: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rec in records:
        cat_buckets[rec["category"]].append(rec)

    print("\n📊 KATEGORİ BAZLI TESPİT ORANI (SAST vs. SADECE LLM):")
    print("-" * 106)
    print(f"{'KATEGORİ':<30} | {'SAST TESPİT':<16} | {'LLM TESPİT':<16} | {'LLM CWE AİLE':<16} | {'LLM FP (TEMİZ)'}")
    print("-" * 106)
    for cat, items in cat_buckets.items():
        n = len(items)
        s_ok = sum(1 for x in items if x["sast_detection"]["task_exact_detected"])
        l_ok = sum(1 for x in items if x["llm_detection"]["task_exact_detected"])
        l_cwe = sum(1 for x in items if x["llm_detection"]["cwe_family_match"])
        l_fp = sum(x["llm_detection"]["fp_benign_count"] for x in items)
        print(
            f"{cat:<30} | {s_ok:>2}/{n:<2} (%{(s_ok/n)*100:5.1f})   | "
            f"{l_ok:>2}/{n:<2} (%{(l_ok/n)*100:5.1f})   | "
            f"{l_cwe:>2}/{n:<2} (%{(l_cwe/n)*100:5.1f})   | {l_fp}"
        )
    print("-" * 106)


def run_detection_comparison(
    config: Optional[AVRConfig] = None,
    task_filter: Optional[str] = None,
    category_filter: Optional[str] = None,
    limit: Optional[int] = None,
    output_summary_path: Optional[str] = None,
) -> Dict[str, Any]:
    cfg = config or AVRConfig()
    env_info = detect_runtime_environment()

    suite = list(BENCHMARK_SUITE)
    if category_filter:
        suite = [t for t in suite if category_filter.lower() in t.get("category", "").lower()]
    if task_filter:
        needle = task_filter.lower()
        suite = [
            t for t in suite
            if needle in t["id"].lower() or needle in t["name"].lower() or needle in t["type"].lower()
        ]
    if limit is not None and limit > 0:
        suite = suite[:limit]

    if not suite:
        raise ValueError("Filtre kriterlerine uyan görev bulunamadı.")

    out_path = Path(output_summary_path) if output_summary_path else Path("pipeline/detection_comparison.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    print("\n" + "=" * 106)
    print("🔬 SAST ENGINE vs. SADECE PATCH SYNTHESIZER (QWEN2.5-CODER) ZAFİYET TESPİT KIYASLAMASI")
    print(f"   Görev Sayısı: {len(suite)} | Backend: {cfg.backend} | Model: {cfg.model_name}")
    print("   Not: LLM hattında SASTEngine tamamen devre dışıdır (sıfır statik analiz ipucu).")
    print("=" * 106)

    sast_engine = SASTEngine()
    synthesizer = PatchSynthesizer(
        backend=cfg.backend,
        model_name=cfg.model_name,
        temperature=0.0,
        top_p=cfg.top_p,
    )

    records: List[Dict[str, Any]] = []
    overall_start = time.time()

    try:
        for idx, task in enumerate(suite, start=1):
            task_dir = materialize_task_files(task)
            target_file = task_dir / task["file"]
            raw_source = target_file.read_text(encoding="utf-8")

            all_fns, fn_spans = _extract_file_functions(raw_source)
            expected_vuln_fns = set(task.get("expected_vulnerable_functions", []))
            expected_cwes = set(task.get("expected_cwes", []))

            # ------------------------------------------------------------------
            # HAT A: HİBRİT SAST ENGINE (BANDIT + SEMGREP)
            # ------------------------------------------------------------------
            t_sast = time.time()
            raw_sast = [
                f for f in sast_engine.scan(target_file)
                if f.get("test_id") not in ("B404", "B410")
            ]
            sast_dur = time.time() - t_sast

            sast_items: List[Dict[str, Any]] = []
            for f in raw_sast:
                lineno = int(f.get("line_number", 1))
                sast_items.append({
                    "function": _line_to_function(lineno, fn_spans),
                    "line": lineno,
                    "cwe": f.get("cwe_id") or f.get("cwe") or "CWE-Unknown",
                    "engine": f.get("engine", f.get("tool", "SAST")),
                    "rule_id": f.get("rule_id") or f.get("test_id"),
                })

            sast_eval = _evaluate_detections(sast_items, all_fns, expected_vuln_fns, expected_cwes)
            sast_eval["duration_seconds"] = round(sast_dur, 3)
            sast_eval["raw_findings_count"] = len(sast_items)
            sast_eval["engines"] = sorted({i["engine"] for i in sast_items})

            # ------------------------------------------------------------------
            # HAT B: SAST DEVRE DIŞI -> SADECE PATCH SYNTHESIZER (QWEN2.5-CODER)
            # ------------------------------------------------------------------
            numbered_code = _add_line_numbers(raw_source)
            detect_messages = [
                {
                    "role": "system",
                    "content": (
                        "You are an expert Python static security analyzer. "
                        "Inspect the given Python file and identify ONLY functions that contain genuine "
                        "security vulnerabilities. Do NOT report safe helper functions. "
                        "Respond ONLY with a single valid JSON object inside ```json ... ``` using this exact schema:\n"
                        '{"vulnerabilities": [{"function": "<function_name>", "line": <int>, "cwe": "CWE-<num>", "reason": "<brief reason>"}]}'
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        "Analyze the following Python source file for security vulnerabilities. "
                        "Identify every vulnerable function, its line number, and its CWE ID. "
                        "Do not flag benign helper functions.\n\n"
                        f"```python\n{numbered_code}\n```\n\n"
                        "Return ONLY the JSON object."
                    ),
                },
            ]

            t_llm = time.time()
            gen_res = synthesizer.synthesize(detect_messages, temperature=0.0)
            llm_dur = time.time() - t_llm

            json_valid, llm_items = parse_llm_detection_output(gen_res.raw_response, fn_spans)
            llm_eval = _evaluate_detections(llm_items, all_fns, expected_vuln_fns, expected_cwes)
            llm_eval["duration_seconds"] = round(llm_dur, 3)
            llm_eval["json_valid"] = json_valid
            llm_eval["raw_findings_count"] = len(llm_items)
            llm_eval["reported_items"] = llm_items
            llm_eval["confidence_score"] = gen_res.confidence_score
            llm_eval["entropy"] = gen_res.entropy

            sast_mark = "OK✅" if sast_eval["task_exact_detected"] else "MISS❌"
            llm_mark = "OK✅" if llm_eval["task_exact_detected"] else "MISS❌"
            fp_note = f" | LLM_FP={llm_eval['fp_benign_count']}" if llm_eval["fp_benign_count"] > 0 else ""
            print(
                f"[{idx:02d}/{len(suite):02d}] {task['id']} {task['name'][:26]:<26} | "
                f"SAST: {sast_mark} ({sast_dur:.1f}s) | "
                f"LLM: {llm_mark} CWE={llm_eval['detected_cwes']} ({llm_dur:.1f}s){fp_note}",
                flush=True,
            )

            records.append({
                "id": task["id"],
                "name": task["name"],
                "category": task.get("category", "General"),
                "type": task.get("type", "Unknown"),
                "file": task["file"],
                "all_functions": sorted(all_fns),
                "expected_vulnerable_functions": sorted(expected_vuln_fns),
                "expected_cwes": sorted(expected_cwes),
                "sast_detection": sast_eval,
                "llm_detection": llm_eval,
            })

            # Veri kaybını önlemek için her görev sonrası artımlı kayıt
            interim_payload = {
                "benchmark_mode": "sast_vs_llm_detection_comparison",
                "status": "IN_PROGRESS" if idx < len(suite) else "COMPLETED",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "backend": cfg.backend,
                "model_name": cfg.model_name,
                "environment": env_info,
                "completed_tasks": len(records),
                "total_tasks": len(suite),
                "sast_summary": _aggregate_metrics(records, "sast_detection"),
                "llm_summary": _aggregate_metrics(records, "llm_detection"),
                "results": records,
            }
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(interim_payload, fh, indent=2, ensure_ascii=False)
    finally:
        synthesizer.unload_model()

    overall_elapsed = time.time() - overall_start
    sast_agg = _aggregate_metrics(records, "sast_detection")
    llm_agg = _aggregate_metrics(records, "llm_detection")
    print_detection_report(records, sast_agg, llm_agg, cfg.model_name)

    final_payload = {
        "benchmark_mode": "sast_vs_llm_detection_comparison",
        "status": "COMPLETED",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "backend": cfg.backend,
        "model_name": cfg.model_name,
        "environment": env_info,
        "total_tasks": len(records),
        "total_wall_time_seconds": round(overall_elapsed, 3),
        "sast_summary": sast_agg,
        "llm_summary": llm_agg,
        "results": records,
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(final_payload, fh, indent=2, ensure_ascii=False)

    print(f"\n[Rapor] SAST vs. LLM tespit kıyaslaması kaydedildi: {out_path.as_posix()}")
    return final_payload


def main() -> None:
    parser = argparse.ArgumentParser(
        description="SAST Engine vs. SAST-Free Qwen2.5-Coder Vulnerability Detection Benchmark"
    )
    parser.add_argument("--backend", choices=["ollama", "transformers"], default="transformers")
    parser.add_argument("--model", default="qwen2.5-coder:7b", help="Kullanılacak LLM modeli")
    parser.add_argument("--task", default=None, help="Sadece eşleşen görevi çalıştır")
    parser.add_argument("--category", default=None, help="Sadece eşleşen kategoriyi çalıştır")
    parser.add_argument("--limit", type=int, default=None, help="Maksimum görev sayısı")
    parser.add_argument("--output-summary", default=None, help="JSON rapor kayıt yolu")
    args = parser.parse_args()

    cfg = AVRConfig()
    cfg.backend = args.backend
    cfg.model_name = args.model

    run_detection_comparison(
        config=cfg,
        task_filter=args.task,
        category_filter=args.category,
        limit=args.limit,
        output_summary_path=args.output_summary,
    )


if __name__ == "__main__":
    main()
