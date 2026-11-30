# 🏆 75 Görevlik AVR Benchmark, Ablation ve SAST vs. LLM Tespit Nihai Raporu

**Tarih:** 30 Kasım 2026  
**Test Ortamı:** Gerçek Linux Sealed Docker Sandbox (`--network none`, `--read-only`, `bitirme-sandbox:latest`)  
**Donanım:** NVIDIA GeForce RTX 3050 (8 GB VRAM, CUDA 12.1)  
**Model / Backend:** `Qwen/Qwen2.5-Coder-7B-Instruct` (Hugging Face `transformers`, 4-bit NF4, `bfloat16`)  
**Görev Havuzu:** 6 OWASP / MITRE CWE Kategorisinde **75 Görev** (**82 zafiyetli fonksiyon**, **87 temiz yardımcı fonksiyon**)

---

## 1. Bölüm: 75 Görevlik 3 Aşamalı Ablation Analizi (`Qwen 2.5-Coder 7B`)

Aynı 75 görevlik havuzda mimarinin her bir bileşeninin katkısı ayrı ayrı ölçülmüştür:

| Mimari Aşama (75 Görev — `Qwen 2.5-Coder 7B`) | Onarılan Görev | Başarı Oranı | Önceki Aşamaya Göre Katkı | Ort. Entropi | Toplam Süre |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Vanilla Zero-Shot** *(SAST yok, AST yok, Feedback yok)* | **27 / 75** | **%36.0** | *Taban Çizgisi* | 0.0632 | 1057.5s |
| **2. SAST + AST (Tur 1)** *(Hibrit SAST + AST, Feedback yok)* | **48 / 75** | **%64.0** | **+21 görev (+28.0 puan)** | — | — |
| **3. Tam Otonom AVR** *(SAST + AST + Docker Self-Healing)* | **60 / 75** | **%80.0** | **+12 görev (+16.0 puan)** | **0.0186** | 3590.2s |
| **TOPLAM MİMARİ KAZANCI (Vanilla → Tam AVR)** | **+33 görev** | **2.22 Kat Artış** | **+44.0 puan net kazanç** | **3.4× daha kararlı** | — |

![75 Görevlik Ablation Analizi](figures/fig1_ablation_75_tasks.png)

### 6 OWASP / CWE Kategorisi Bazlı Tam Kıyaslama

| Kategori | 7B Vanilla (SAST Yok) | 7B SAST+AST (Tur 1) | 7B Tam AVR (T1–T3) | 7B SAST'sız Tespit |
| :--- | :---: | :---: | :---: | :---: |
| **CAT-1: Injection** | 8 / 13 (%61.5) | 12 / 13 (%92.3) | **12 / 13 (%92.3)** | 13 / 13 (%100.0) |
| **CAT-2: Path & File Safety** | 2 / 13 (%15.4) | 3 / 13 (%23.1) | **9 / 13 (%69.2)** | 13 / 13 (%100.0) |
| **CAT-3: Deserialization & Eval** | 6 / 12 (%50.0) | 8 / 12 (%66.7) | **9 / 12 (%75.0)** | 12 / 12 (%100.0) |
| **CAT-4: Web Security** | 1 / 13 (%7.7) | 9 / 13 (%69.2) | **11 / 13 (%84.6)** | 12 / 13 (%92.3) |
| **CAT-5: Cryptography & Auth** | 8 / 12 (%66.7) | 9 / 12 (%75.0) | **10 / 12 (%83.3)** | 10 / 12 (%83.3) |
| **CAT-6: DoS & Multi-Vuln** | 2 / 12 (%16.7) | 7 / 12 (%58.3) | **9 / 12 (%75.0)** | 2 / 12 (%16.7) |
| **GENEL TOPLAM (75 GÖREV)** | **27 / 75 (%36.0)** | **48 / 75 (%64.0)** | **60 / 75 (%80.0)** | **62 / 75 (%82.7)** |

![Kategori Bazlı Onarım ve Tespit Performansı](figures/fig3_category_breakdown_75.png)

---

## 2. Bölüm: SAST Engine vs. SAST Devre Dışı (`Qwen 2.5-Coder 7B`) Zafiyet Tespiti

| Akademik Değerlendirme Metriği | Hibrit SAST (`Bandit + Semgrep`) | Sadece `Qwen2.5-Coder-7B` (SAST Yok) |
| :--- | :---: | :---: |
| **Görev Bazlı Tam Tespit (Task Exact Recall)** | **75 / 75 (%100.0)** | **62 / 75 (%82.7)** |
| **Fonksiyon Bazlı Recall (`TP / (TP+FN)`)** | **1.0000** (`82/82`) | **0.8415** (`69/82`) |
| **Fonksiyon Bazlı Precision (`TP / (TP+FP)`)** | **1.0000** (`FP=0`) | **0.9718** (`FP=2`) |
| **Fonksiyon Bazlı F1-Score** | **1.0000** | **0.9020** |
| **Temiz Fonksiyon Yanlış Alarm Oranı (FPR)** | **%0.00** (`0/87`) | **%2.30** (`2/87`) |
| **CWE Tam Eşleşme Doğruluğu** | **66 / 75 (%88.0)** | **23 / 75 (%30.7)** |
| **CWE Ailesi Eşleşme Doğruluğu** | **68 / 75 (%90.7)** | **26 / 75 (%34.7)** |
| **Çoklu-Zafiyet Tam Tespit (`Multi-Vuln`, n=7)** | **7 / 7 (%100.0)** | **0 / 7 (%0.0)** |
| **Ortalama Tarama Süresi / Dosya** | **5.48 sn** *(CPU, 0 VRAM)* | **7.04 sn** *(GPU, ~5.5 GB VRAM)* |

![SAST vs. Sadece LLM Zafiyet Tespiti](figures/fig2_sast_vs_llm_detection.png)

---

## 3. Bölüm: Entropi Analizi ve Başarısız 15 Görevin Kök Neden Dökümü

| Hata Sınıfı (Tam AVR 7B — 15/75 Başarısız Görev) | Sayı | Oran | Görevler |
| :--- | :---: | :---: | :--- |
| **Eksik Güvenlik Yaması** (`Func=PASS, Sec=FAIL`) | **8** | %53.3 | `TASK-08`, `TASK-25`, `TASK-36`, `TASK-44`, `TASK-48`, `TASK-52`, `TASK-64`, `TASK-69` |
| **Fonksiyonel Regresyon** (`Func=FAIL, Sec=PASS`) | **3** | %20.0 | `TASK-49`, `TASK-57`, `TASK-68` |
| **İmza / Yardımcı Fonksiyon Kaybı** (`Func=FAIL, Sec=FAIL`) | **3** | %20.0 | `TASK-06`, `TASK-41`, `TASK-61` |
| **8 GB VRAM Donanım Sınırı (`CUDA OOM`)** | **1** | %6.7 | `TASK-31` |
| **Sözdizimi Hatası (`SyntaxError`)** | **0** | **%0.0** | **AST Syntax Guard ile 0 dosya bozulması!** |

![Entropi Düşüşü ve Hata Kök Neden Analizi](figures/fig4_entropy_and_failures.png)

---

## 4. Kaydedilen Ham Veri Dosyaları

* `pipeline/benchmark_summary_vanilla_75_7b.json` (75 Görev — 7B Vanilla Zero-Shot Onarım)
* `pipeline/benchmark_summary_75_7b.json` (75 Görev — 7B Tam AVR Sistem Onarım)
* `pipeline/detection_comparison_75_7b.json` (75 Görev — SAST vs. 7B Zafiyet Tespiti)
* `pipeline/figures/fig1_ablation_75_tasks.png` .. `fig4_entropy_and_failures.png` (300 DPI Grafikler)
