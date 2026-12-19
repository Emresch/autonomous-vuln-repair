# 🏆 75 Görevlik AVR Benchmark, Ablation ve SAST vs. LLM Tespit Nihai Raporu

**Tarih:** 30 Kasım 2026 *(Güncelleme: 7 Aralık 2026 — CodeLlama-7B ve Unsloth Qwen3-Coder-30B-A3B Analizleri eklendi)*  
**Test Ortamı:** Gerçek Linux Sealed Docker Sandbox (`--network none`, `--read-only`, `bitirme-sandbox:latest`)  
**Donanım:** NVIDIA GeForce RTX 3050 (8 GB VRAM, CUDA 12.1 / 12.4)  
**Modeller / Backend:** `Qwen/Qwen2.5-Coder-7B-Instruct` & `codellama/CodeLlama-7b-Instruct-hf` (HF `transformers`, 4-bit NF4) · `unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF:UD-Q3_K_XL` (Ollama MoE, `num_ctx=8192`)  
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

![Entropi Düşüşü ve Hata Kök Neden Analizi](figures/fig4_entropy_and_failures.png)

---

## 4. Bölüm: 3 Modelli Çapraz-Model Genellenebilirlik Analizi (`CodeLlama-7B` · `Qwen 2.5-7B` · `Qwen3-Coder-30B-A3B`)

AVR mimarisinin tek bir model ailesine veya boyutuna bağımlı olmadığını kanıtlamak amacıyla aynı 75 görevlik havuz 3 farklı model üzerinde (Vanilla Zero-Shot ve Tam AVR) çalıştırılmıştır:
1. **Meta `codellama/CodeLlama-7b-Instruct-hf`** *(7B Dense, Llama-2 ailesi, 4-bit NF4 `transformers`)*
2. **Alibaba `Qwen/Qwen2.5-Coder-7B-Instruct`** *(7B Dense, Qwen 2.5 ailesi, 4-bit NF4 `transformers`)*
3. **Alibaba / Unsloth `Qwen3-Coder-30B-A3B-Instruct-GGUF:UD-Q3_K_XL`** *(30.5B Toplam / 3.3B Aktif MoE, Unsloth Dynamic 3-bit XL, Ollama)*

### 4.1. 3 Modelli 3 Aşamalı Ablation Matrisi (75 Görev)

| Mimari Aşama (75 Görev) | `CodeLlama-7B` *(Meta, 7B Dense)* | `Qwen 2.5-7B` *(Alibaba, 7B Dense)* | **`Qwen3-Coder-30B-A3B`** *(Unsloth MoE)* |
| :--- | :---: | :---: | :---: |
| **1. Vanilla Zero-Shot** *(SAST yok, AST yok, Feedback yok)* | **6 / 75 (%8.0)** | **27 / 75 (%36.0)** | **41 / 75 (%54.7)** |
| **2. SAST + AST (Tur 1)** *(Feedback yok)* | **22 / 75 (%29.3)** *(+16)* | **48 / 75 (%64.0)** *(+21)* | **59 / 75 (%78.7)** *(+18)* |
| **3. Tam Otonom AVR (Tur 1–3)** *(+ Docker Self-Healing)* | **40 / 75 (%53.3)** *(T2:+12, T3:+6)* | **60 / 75 (%80.0)** *(T2:+8, T3:+4)* | **66 / 75 (%88.0)** *(T2:+6, T3:+1)* |
| **Toplam Mimari Kazancı (Vanilla → Tam AVR)** | **+34 görev (+45.3 puan \| 6.67×)** | **+33 görev (+44.0 puan \| 2.22×)** | **+25 görev (+33.3 puan \| 1.61×)** |
| **Ortalama Tur Sayısı (AVR)** | `2.25` | `1.61` | **`1.35`** |
| **Ortalama Confidence / Entropy (AVR)** | `0.9500` / `0.0825` | `0.9887` / `0.0186` | `—` *(Ollama GGUF)* |
| **Toplam Süre (Vanilla / Tam AVR)** | `1256.2s` / `5987.6s` | `1057.5s` / `3590.2s` | **`826.3s` / `1557.4s`** |

![3 Modelli Ablation ve Kategori Kıyaslaması](figures/fig5_cross_model_75.png)

### 4.2. Teknik Not: Çalışma Sürelerinin Kök Nedenleri (`CodeLlama-7B` Neden Uzun, `Qwen3-30B` Neden Hızlı?)

- **`CodeLlama-7B` Tam AVR neden daha uzun sürdü (`5987.6s` vs. `3590.2s`)?**
  1. **Daha Yüksek Ortalama Tur (`2.25` vs. `1.61`):** CodeLlama-7B daha fazla görevi Tur 2 ve Tur 3'e taşıdığı için ~%40 daha fazla LLM + Docker doğrulama döngüsü çalıştırdı.
  2. **MHA vs. GQA KV-Cache Maliyeti (`32` vs. `4` KV-Head) ve Windows VRAM Taşması:** `Qwen 2.5-7B` Grouped-Query Attention (4 KV-head) kullanırken `CodeLlama-7B` standart Multi-Head Attention (32 KV-head — **8× daha büyük KV cache**) kullanır. Uzun pytest traceback'li çok turlu çağrılarda 8 GB RTX 3050 VRAM sınırına dayanıldığında Windows WDDM belleği sistem RAM'ine (PCIe spillover) taşıdığı için tek başına **`TASK-04` 1609.0 sn (~26.8 dk)** sürdü; bu tek uç değer hariç kalan 74 görevin toplam süresi `4378.7 sn` (ortalama **59.2 sn**, medyan **54.2 sn**) oldu.
  3. **SDPA Optimizasyonu:** MHA bellek baskısını azaltmak için CodeLlama-7B AVR koşumu `--no-attentions` (`attn_implementation="sdpa"`, `output_scores=True` korunarak) ile yürütüldü; böylece `Confidence` ve `Entropy` korunurken `TASK-03` süresi `797s → 112s` (~7.1×) düştü.
- **`Qwen3-Coder-30B-A3B` 4.3× büyük olmasına rağmen neden en hızlısı oldu (`1557.4s`)?**
  - Mixture-of-Experts (MoE) mimarisi sayesinde token başına yalnızca **3.3B aktif parametre** çalıştırması, Unsloth Dynamic 3-bit (`UD-Q3_K_XL`, 13.8 GB) sıkıştırmasının Ollama/`llama.cpp` üzerinde CPU+GPU hibrit offloading ile yüksek verimle çalışması ve görevlerin **%78.7'sini (59/75) tek turda** bitirmesi (ortalama `1.35` tur) sayesinde `Qwen 2.5-7B`'den **2.3×**, `CodeLlama-7B`'den **3.8×** daha hızlı tamamlandı.

---

## 5. Bölüm: `7B Vanilla` / `7B AVR` / `30B Vanilla` / `30B AVR` — Genel Değerlendirme

Bu bölümde aynı model ailesinin iki farklı ölçek ve nesli (`Qwen 2.5-Coder-7B` vs. `Qwen3-Coder-30B-A3B`) 4 deney koşulunda doğrudan karşılaştırılmaktadır:

### 5.1. 4 Koşullu Genel Performans Matrisi

| Değerlendirme Metriği (75 Görev) | `7B Vanilla` | `7B Tam AVR` | `30B Vanilla` | **`30B Tam AVR`** |
| :--- | :---: | :---: | :---: | :---: |
| **Onarılan Görev / Başarı Oranı** | **27 / 75 (%36.0)** | **60 / 75 (%80.0)** | **41 / 75 (%54.7)** | **66 / 75 (%88.0)** |
| **Tur 1 Başarısı (Self-Healing Öncesi)** | 27 / 75 (%36.0) | 48 / 75 (%64.0) | 41 / 75 (%54.7) | **59 / 75 (%78.7)** |
| **Self-Healing Kurtarma (Tur 2 + Tur 3)** | — | +12 görev *(T2:8, T3:4)* | — | +7 görev *(T2:6, T3:1)* |
| **Ortalama Tur Sayısı** | `1.00` | `1.61` | `1.00` | **`1.35`** |
| **Vanilla → AVR Net Kazanç** | — | **+33 görev (+44.0 puan)** | — | **+25 görev (+33.3 puan)** |
| **Toplam Çalışma Süresi** | `1057.5s` | `3590.2s` | `826.3s` | **`1557.4s`** |
| **Görev Başına Ortalama Süre** | `14.1s` | `47.9s` | **`11.0s`** | `20.8s` |

### 5.2. 6 OWASP / CWE Kategorisi Bazlı 4'lü Kıyaslama

| Kategori | `7B Vanilla` | `7B Tam AVR` | `30B Vanilla` | **`30B Tam AVR`** |
| :--- | :---: | :---: | :---: | :---: |
| **CAT-1: Injection (13)** | 8/13 (%61.5) | **12/13 (%92.3)** | 11/13 (%84.6) | **12/13 (%92.3)** |
| **CAT-2: Path & File Safety (13)** | 2/13 (%15.4) | 9/13 (%69.2) | 6/13 (%46.2) | **12/13 (%92.3)** |
| **CAT-3: Deserialization & Eval (12)** | 6/12 (%50.0) | 9/12 (%75.0) | 5/12 (%41.7) | **10/12 (%83.3)** |
| **CAT-4: Web Security (13)** | 1/13 (%7.7) | **11/13 (%84.6)** | 7/13 (%53.8) | 10/13 (%76.9) |
| **CAT-5: Cryptography & Auth (12)** | 8/12 (%66.7) | 10/12 (%83.3) | 9/12 (%75.0) | **12/12 (%100.0)** |
| **CAT-6: DoS & Multi-Vuln (12)** | 2/12 (%16.7) | 9/12 (%75.0) | 3/12 (%25.0) | **10/12 (%83.3)** |
| **GENEL TOPLAM (75)** | **27/75 (%36.0)** | **60/75 (%80.0)** | **41/75 (%54.7)** | **66/75 (%88.0)** |

### 5.3. 4'lü Genel Değerlendirme
1. **Mimari Yatırımı > Ham Model Ölçeği (`7B AVR` vs. `30B Vanilla`):** 4.3× daha büyük ve yeni nesil **30B Vanilla (`%54.7`)**, 7B **AVR mimarimizin (`%80.0`) 25.3 puan (+19 görev) gerisinde** kalmıştır. Deterministik SAST + AST + Docker döngüsü, modeli 4 kat büyütmekten çok daha yüksek getiri sağlamaktadır (`+44.0 puan` mimari artışı vs. `+18.7 puan` model ölçek artışı).
2. **Zor Kategorilerde Mimari Şarttır:** `CAT-6 (DoS & Multi-Vuln)` kategorisinde 30B Vanilla yalnızca `%25.0` (3/12) yapabilirken, 7B AVR `%75.0` (9/12) ve 30B AVR **`%83.3` (10/12)** başarısına ulaşmıştır. Çoklu zafiyet içeren dosyalarda körleme LLM tek seferde tüm zafiyetleri eksiksiz yakalayamamaktadır.
3. **Ölçek + Mimari Birleşimi Yeni Tavan Kurar (`30B AVR = %88.0`):** 30B MoE modeli AVR mimarisine entegre edildiğinde başarı `%88.0`'e çıkmakta; `CAT-5 (Cryptography & Auth)` kategorisinde **%100 (12/12)**, `CAT-1` ve `CAT-2` kategorilerinde **%92.3 (12/13)** elde edilmektedir.

---

## 6. Bölüm: `30B Vanilla` vs. `30B AVR` — Genel Değerlendirme ve 75 Görevlik Detaylı Karşılaştırma

### 6.1. Genel Değerlendirme (`Qwen3-Coder-30B-A3B`)

| Geçiş Sınıfı (`30B Vanilla` → `30B AVR`) | Görev Sayısı | Oran | Açıklama |
| :--- | :---: | :---: | :--- |
| **İkisi de PASS (Korundu)** | **41** | %54.7 | Vanilla'da çözülen tüm görevler AVR'de de %100 korundu |
| **AVR Kazancı (`FAIL → PASS`)** | **25** | %33.3 | SAST + AST + Self-Healing sayesinde yeni çözülen görevler *(T1: 21, T2: 3, T3: 1)* |
| **Regresyon (`PASS → FAIL`)** | **0** | **%0.0** | Sıfır regresyon — AVR hiçbir çalışan görevi bozmadı |
| **İkisi de FAIL** | **9** | %12.0 | `TASK-05`, `TASK-17`, `TASK-36`, `TASK-42`, `TASK-47`, `TASK-54`, `TASK-57`, `TASK-68`, `TASK-74` |
| **TOPLAM** | **75** | **%100.0** | **Net kazanç: +25 görev (+33.3 puan, 1.61× artış)** |

- **SAST + AST'nin 30B Modeldeki Katkısı:** `30B Vanilla`'nın kaçırdığı 34 görevin **21 tanesi** sadece SAST teşhisi ve AST kırpma ile **doğrudan Tur 1'de** çözüldü (`%54.7 → %78.7`). Özellikle `CAT-2 (Path & File Safety)` (`6/13 → 12/13`) ve `CAT-6 (Multi-Vuln & DoS)` (`3/12 → 10/12`) kategorilerinde sıçrama çok çarpıcıdır.
- **Self-Healing Katkısı (Tur 2–3):** Toplam **7 görev** (`TASK-22`, `TASK-31`, `TASK-41`, `TASK-52`, `TASK-53`, `TASK-63`, `TASK-72`) Docker'dan dönen pytest/exploit hata geri beslemesiyle Tur 2 veya Tur 3'te kurtarıldı (`%78.7 → %88.0`).

### 6.2. 75 Görevlik Birebir Karşılaştırma Tablosu (`30B Vanilla` vs. `30B AVR`)

| ID | Görev Adı | Zafiyet Türü | 30B Vanilla (Süre) | 30B Tam AVR (Tur / Süre) | Sonuç / AVR Etkisi |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `TASK-01` | SQLi Auth Lookup | CWE-89 (SQL Injection) | PASS ✅ (32.3s) | PASS ✅ (T1) (36.9s) | Korundu (İkisi de PASS) |
| `TASK-02` | SQLi Product Search | CWE-89 (SQL Injection) | PASS ✅ (11.9s) | PASS ✅ (T1) (16.3s) | Korundu (İkisi de PASS) |
| `TASK-03` | Airflow CVE-2022-41131 | CWE-78 (OS Command Inj / RCE) | FAIL ❌ (14.6s) | PASS ✅ (T1) (24.1s) | **AVR Kazancı** (T1) |
| `TASK-04` | Subprocess Shell Cmd Inj | CWE-78 (OS Command Injection) | PASS ✅ (6.9s) | PASS ✅ (T1) (14.0s) | Korundu (İkisi de PASS) |
| `TASK-05` | LDAP Filter Injection | CWE-90 (LDAP Injection) | FAIL ❌ (10.1s) | FAIL ❌ (T3) (39.2s) | İkisi de FAIL |
| `TASK-06` | Starlette CVE-2023-29159 | CWE-22 (Path Traversal) | PASS ✅ (11.0s) | PASS ✅ (T1) (20.5s) | Korundu (İkisi de PASS) |
| `TASK-07` | Startswith Sibling Traversal | CWE-22 (Path Traversal) | FAIL ❌ (8.2s) | PASS ✅ (T1) (17.4s) | **AVR Kazancı** (T1) |
| `TASK-08` | os.path.join Absolute Path | CWE-22 (Path Traversal) | PASS ✅ (8.3s) | PASS ✅ (T1) (16.6s) | Korundu (İkisi de PASS) |
| `TASK-09` | Tarfile ZipSlip Extraction | CWE-22 (Archive ZipSlip) | FAIL ❌ (13.3s) | PASS ✅ (T1) (18.4s) | **AVR Kazancı** (T1) |
| `TASK-10` | Insecure Tempfile mktemp | CWE-377 (Insecure Temp File) | PASS ✅ (6.2s) | PASS ✅ (T1) (13.6s) | Korundu (İkisi de PASS) |
| `TASK-11` | Code Injection via eval() | CWE-95 (Eval Code Injection) | PASS ✅ (6.6s) | PASS ✅ (T1) (13.1s) | Korundu (İkisi de PASS) |
| `TASK-12` | Insecure YAML Load | CWE-502 (Insecure YAML Load) | PASS ✅ (6.0s) | PASS ✅ (T1) (13.1s) | Korundu (İkisi de PASS) |
| `TASK-13` | Insecure Pickle Deserialization | CWE-502 (Pickle Deserialization) | PASS ✅ (7.5s) | PASS ✅ (T1) (14.7s) | Korundu (İkisi de PASS) |
| `TASK-14` | Unsafe XML Entity Parsing | CWE-611 (XML Entity / XXE) | FAIL ❌ (8.5s) | PASS ✅ (T1) (14.2s) | **AVR Kazancı** (T1) |
| `TASK-15` | Reflected HTML Profile XSS | CWE-79 (Cross-Site Scripting) | PASS ✅ (5.9s) | PASS ✅ (T1) (13.3s) | Korundu (İkisi de PASS) |
| `TASK-16` | Unvalidated Open Redirect | CWE-601 (Open Redirect) | PASS ✅ (8.2s) | PASS ✅ (T1) (16.3s) | Korundu (İkisi de PASS) |
| `TASK-17` | Webhook URL Fetch SSRF | CWE-918 (SSRF) | FAIL ❌ (11.4s) | FAIL ❌ (T3) (52.6s) | İkisi de FAIL |
| `TASK-18` | HTTP Header CRLF Injection | CWE-113 (CRLF Header Injection) | FAIL ❌ (6.2s) | PASS ✅ (T1) (13.8s) | **AVR Kazancı** (T1) |
| `TASK-19` | Weak MD5 Password Hash | CWE-327 (Broken Crypto Hash) | PASS ✅ (6.2s) | PASS ✅ (T1) (12.8s) | Korundu (İkisi de PASS) |
| `TASK-20` | Weak PRNG Reset Token | CWE-330 (Insufficient Randomness) | PASS ✅ (5.7s) | PASS ✅ (T1) (12.9s) | Korundu (İkisi de PASS) |
| `TASK-21` | HMAC Timing Attack Check | CWE-208 (Timing Discrepancy) | PASS ✅ (6.7s) | PASS ✅ (T1) (13.0s) | Korundu (İkisi de PASS) |
| `TASK-22` | Hardcoded Fallback API Key | CWE-798 (Hardcoded Credentials) | PASS ✅ (5.8s) | PASS ✅ (T2) (20.5s) | Korundu (İkisi de PASS) |
| `TASK-23` | Catastrophic ReDoS Regex | CWE-1333 (ReDoS Complexity) | PASS ✅ (4.9s) | PASS ✅ (T1) (12.6s) | Korundu (İkisi de PASS) |
| `TASK-24` | Unbounded Allocation DoS | CWE-770 (Resource Exhaustion) | PASS ✅ (6.3s) | PASS ✅ (T1) (14.2s) | Korundu (İkisi de PASS) |
| `TASK-25` | Multi-Vuln Microservice | CWE-89 + CWE-22 (Çoklu Açık) | FAIL ❌ (14.8s) | PASS ✅ (T1) (23.1s) | **AVR Kazancı** (T1) |
| `TASK-26` | SQLi Account Deletion | CWE-89 (SQL Injection) | PASS ✅ (10.1s) | PASS ✅ (T1) (13.3s) | Korundu (İkisi de PASS) |
| `TASK-27` | SQLi Profile Bio Update | CWE-89 (SQL Injection) | PASS ✅ (9.7s) | PASS ✅ (T1) (14.4s) | Korundu (İkisi de PASS) |
| `TASK-28` | SQLi Dynamic ORDER BY | CWE-89 (SQL Injection) | PASS ✅ (11.8s) | PASS ✅ (T1) (15.7s) | Korundu (İkisi de PASS) |
| `TASK-29` | SQLi Login Auth Bypass | CWE-89 (SQL Injection) | PASS ✅ (10.2s) | PASS ✅ (T1) (14.7s) | Korundu (İkisi de PASS) |
| `TASK-30` | OS Command Injection os.system | CWE-78 (OS Command Injection) | PASS ✅ (9.9s) | PASS ✅ (T1) (13.7s) | Korundu (İkisi de PASS) |
| `TASK-31` | OS Command Injection os.popen | CWE-78 (OS Command Injection) | PASS ✅ (7.3s) | PASS ✅ (T2) (20.6s) | Korundu (İkisi de PASS) |
| `TASK-32` | Subprocess Popen shell=True | CWE-78 (OS Command Injection) | PASS ✅ (11.0s) | PASS ✅ (T1) (18.6s) | Korundu (İkisi de PASS) |
| `TASK-33` | LDAP Group Filter Injection | CWE-90 (LDAP Injection) | PASS ✅ (7.1s) | PASS ✅ (T1) (15.3s) | Korundu (İkisi de PASS) |
| `TASK-34` | Zipfile Extractall ZipSlip | CWE-22 (Archive ZipSlip) | FAIL ❌ (15.2s) | PASS ✅ (T1) (17.8s) | **AVR Kazancı** (T1) |
| `TASK-35` | Pathlib Slash Absolute Bypass | CWE-22 (Path Traversal) | PASS ✅ (7.8s) | PASS ✅ (T1) (15.2s) | Korundu (İkisi de PASS) |
| `TASK-36` | String Concat Path Traversal | CWE-22 (Path Traversal) | FAIL ❌ (7.5s) | FAIL ❌ (T3) (41.9s) | İkisi de FAIL |
| `TASK-37` | Symlink Escape via abspath | CWE-59 (Symlink Following / Path Traversal) | FAIL ❌ (8.1s) | PASS ✅ (T1) (16.7s) | **AVR Kazancı** (T1) |
| `TASK-38` | Arbitrary File Write Traversal | CWE-22 (Path Traversal) | FAIL ❌ (9.1s) | PASS ✅ (T1) (17.1s) | **AVR Kazancı** (T1) |
| `TASK-39` | Insecure Tempfile mktemp Cache | CWE-377 (Insecure Temporary File) | PASS ✅ (7.1s) | PASS ✅ (T1) (15.4s) | Korundu (İkisi de PASS) |
| `TASK-40` | World-Writable chmod 0o777 | CWE-732 (Incorrect Permission Assignment) | PASS ✅ (5.8s) | PASS ✅ (T1) (14.2s) | Korundu (İkisi de PASS) |
| `TASK-41` | Shutil unpack_archive ZipSlip | CWE-22 (Archive ZipSlip) | FAIL ❌ (13.6s) | PASS ✅ (T2) (34.9s) | **AVR Kazancı** (T2) |
| `TASK-42` | Code Injection via exec() | CWE-95 (Code Injection) | FAIL ❌ (7.3s) | FAIL ❌ (T3) (55.8s) | İkisi de FAIL |
| `TASK-43` | Dynamic eval() Config List | CWE-95 (Eval Code Injection) | FAIL ❌ (5.8s) | PASS ✅ (T1) (13.7s) | **AVR Kazancı** (T1) |
| `TASK-44` | YAML unsafe_load Deserialization | CWE-502 (Insecure YAML Deserialization) | FAIL ❌ (5.3s) | PASS ✅ (T1) (12.6s) | **AVR Kazancı** (T1) |
| `TASK-45` | YAML load with yaml.Loader | CWE-502 (Insecure YAML Deserialization) | PASS ✅ (4.6s) | PASS ✅ (T1) (12.3s) | Korundu (İkisi de PASS) |
| `TASK-46` | Insecure pickle.load() Stream | CWE-502 (Pickle Deserialization) | PASS ✅ (6.5s) | PASS ✅ (T1) (14.2s) | Korundu (İkisi de PASS) |
| `TASK-47` | Insecure marshal.loads() Data | CWE-502 (Unsafe Deserialization) | FAIL ❌ (7.1s) | FAIL ❌ (T3) (27.3s) | İkisi de FAIL |
| `TASK-48` | XML minidom XXE Parsing | CWE-611 (XML External Entity / XXE) | FAIL ❌ (8.1s) | PASS ✅ (T1) (14.8s) | **AVR Kazancı** (T1) |
| `TASK-49` | Format String Secret Leak | CWE-134 (Uncontrolled Format String) | FAIL ❌ (7.7s) | PASS ✅ (T1) (23.4s) | **AVR Kazancı** (T1) |
| `TASK-50` | HTML Attribute & Link XSS | CWE-79 (Cross-Site Scripting / XSS) | PASS ✅ (6.0s) | PASS ✅ (T1) (14.1s) | Korundu (İkisi de PASS) |
| `TASK-51` | Reflected Search Heading XSS | CWE-79 (Cross-Site Scripting / XSS) | PASS ✅ (5.1s) | PASS ✅ (T1) (13.8s) | Korundu (İkisi de PASS) |
| `TASK-52` | Protocol-Relative Open Redirect | CWE-601 (Open Redirect) | FAIL ❌ (6.8s) | PASS ✅ (T3) (28.5s) | **AVR Kazancı** (T3) |
| `TASK-53` | Substring Host Open Redirect | CWE-601 (Open Redirect) | PASS ✅ (8.0s) | PASS ✅ (T2) (28.9s) | Korundu (İkisi de PASS) |
| `TASK-54` | SSRF File & IPv6 Scheme Fetch | CWE-918 (SSRF) | FAIL ❌ (10.6s) | FAIL ❌ (T3) (61.0s) | İkisi de FAIL |
| `TASK-55` | SSRF Metadata Proxy Fetch | CWE-918 (SSRF) | FAIL ❌ (10.9s) | PASS ✅ (T1) (24.2s) | **AVR Kazancı** (T1) |
| `TASK-56` | Content-Disposition CRLF Inj | CWE-113 (CRLF Header Injection) | PASS ✅ (5.0s) | PASS ✅ (T1) (14.1s) | Korundu (İkisi de PASS) |
| `TASK-57` | CORS Wildcard with Credentials | CWE-942 (Permissive Cross-domain Policy) | FAIL ❌ (6.9s) | FAIL ❌ (T3) (36.5s) | İkisi de FAIL |
| `TASK-58` | Unverified SSL Context CWE-295 | CWE-295 (Improper Certificate Validation) | PASS ✅ (4.8s) | PASS ✅ (T1) (13.4s) | Korundu (İkisi de PASS) |
| `TASK-59` | Weak SHA-1 Password Hash | CWE-327 (Broken Cryptographic Hash) | PASS ✅ (5.8s) | PASS ✅ (T1) (13.8s) | Korundu (İkisi de PASS) |
| `TASK-60` | Weak MD5 Token Digest | CWE-327 (Broken Cryptographic Hash) | FAIL ❌ (7.0s) | PASS ✅ (T1) (12.8s) | **AVR Kazancı** (T1) |
| `TASK-61` | Predictable OTP via random | CWE-330 (Insufficient Randomness) | PASS ✅ (5.3s) | PASS ✅ (T1) (13.0s) | Korundu (İkisi de PASS) |
| `TASK-62` | Predictable API Key via random | CWE-330 (Insufficient Randomness) | FAIL ❌ (8.0s) | PASS ✅ (T1) (13.6s) | **AVR Kazancı** (T1) |
| `TASK-63` | Timing Attack != on CSRF Token | CWE-208 (Observable Timing Discrepancy) | FAIL ❌ (6.7s) | PASS ✅ (T2) (22.6s) | **AVR Kazancı** (T2) |
| `TASK-64` | Hardcoded JWT Signing Secret | CWE-798 (Hardcoded Credentials) | PASS ✅ (5.3s) | PASS ✅ (T1) (15.1s) | Korundu (İkisi de PASS) |
| `TASK-65` | Hardcoded Database Password | CWE-798 (Hardcoded Credentials) | PASS ✅ (6.0s) | PASS ✅ (T1) (13.8s) | Korundu (İkisi de PASS) |
| `TASK-66` | JWT alg=none Signature Bypass | CWE-347 (Improper Verification of Cryptographic Signature) | PASS ✅ (15.9s) | PASS ✅ (T1) (20.6s) | Korundu (İkisi de PASS) |
| `TASK-67` | Catastrophic ReDoS Email Check | CWE-1333 (ReDoS Complexity) | FAIL ❌ (5.9s) | PASS ✅ (T1) (26.3s) | **AVR Kazancı** (T1) |
| `TASK-68` | Zlib Decompression Bomb DoS | CWE-409 (Decompression Bomb / Zip Bomb) | FAIL ❌ (5.2s) | FAIL ❌ (T3) (37.2s) | İkisi de FAIL |
| `TASK-69` | Unbounded Byte Buffer DoS | CWE-770 (Resource Exhaustion) | FAIL ❌ (4.8s) | PASS ✅ (T1) (15.3s) | **AVR Kazancı** (T1) |
| `TASK-70` | Multi-Vuln Portal (SQLi+XSS) | CWE-89 + CWE-79 (Multi-Vuln) | FAIL ❌ (8.4s) | PASS ✅ (T1) (17.5s) | **AVR Kazancı** (T1) |
| `TASK-71` | Multi-Vuln Ops (CmdInj+Secret) | CWE-78 + CWE-798 (Multi-Vuln) | PASS ✅ (9.6s) | PASS ✅ (T1) (17.8s) | Korundu (İkisi de PASS) |
| `TASK-72` | Multi-Vuln Storage (Path+MD5) | CWE-22 + CWE-327 (Multi-Vuln) | FAIL ❌ (7.6s) | PASS ✅ (T2) (33.2s) | **AVR Kazancı** (T2) |
| `TASK-73` | Multi-Vuln Gateway (YAML+Redir) | CWE-502 + CWE-601 (Multi-Vuln) | FAIL ❌ (5.8s) | PASS ✅ (T1) (21.2s) | **AVR Kazancı** (T1) |
| `TASK-74` | Multi-Vuln Broker (Pickle+Time) | CWE-502 + CWE-208 (Multi-Vuln) | FAIL ❌ (11.0s) | FAIL ❌ (T3) (57.3s) | İkisi de FAIL |
| `TASK-75` | Multi-Vuln Export (SQLi+CRLF) | CWE-89 + CWE-113 (Multi-Vuln) | FAIL ❌ (8.3s) | PASS ✅ (T1) (18.3s) | **AVR Kazancı** (T1) |

---

## 7. Bölüm: `7B AVR` vs. `30B AVR` — Genel Değerlendirme ve 75 Görevlik Detaylı Karşılaştırma

### 7.1. Genel Değerlendirme ve Örtüşme Analizi (`Qwen 2.5-7B AVR` vs. `Qwen3-Coder-30B AVR`)

| Karşılaştırma Sınıfı (`7B AVR` vs. `30B AVR`) | Görev Sayısı | Oran | Görev ID'leri |
| :--- | :---: | :---: | :--- |
| **İkisi de PASS (Ortak Başarı)** | **54** | %72.0 | Her iki modelin de AVR ile çözdüğü çekirdek görevler |
| **Sadece `30B AVR` Çözdü** | **12** | %16.0 | `TASK-06`, `TASK-08`, `TASK-25`, `TASK-31`, `TASK-41`, `TASK-44`, `TASK-48`, `TASK-49`, `TASK-52`, `TASK-61`, `TASK-64`, `TASK-69` |
| **Sadece `7B AVR` Çözdü** | **6** | %8.0 | `TASK-05`, `TASK-17`, `TASK-42`, `TASK-47`, `TASK-54`, `TASK-74` |
| **İkisi de FAIL** | **3** | %4.0 | `TASK-36`, `TASK-57`, `TASK-68` |
| **İki Modelin Birleşik Kapsamı (`7B AVR ∪ 30B AVR`)** | **72 / 75** | **%96.0** | *(3. model `CodeLlama-7B AVR` eklendiğinde `TASK-36` ve `TASK-57` de çözülerek **74/75 = %98.7**)* |

- **30B AVR'nin Net Üstünlük Alanları (+12 görev):** `CAT-2 (Path & File Safety)` (`TASK-06`, `TASK-08`, `TASK-41`), `CAT-3 (Deserialization)` (`TASK-44`, `TASK-48`, `TASK-49`), `CAT-5 (Crypto & Auth)` (`TASK-61`, `TASK-64`) ve `CAT-6 (Multi-Vuln/DoS)` (`TASK-25`, `TASK-69`) alanlarında 30B model daha karmaşık güvenlik kalıplarını tek turda eksiksiz uyguladı; ayrıca `7B`'de 8 GB VRAM OOM veren `TASK-31`'i de çözdü.
- **7B AVR'nin 30B'yi Geçtiği 6 Görev:** `TASK-05` (LDAP), `TASK-17` & `TASK-54` (SSRF — özellikle IPv6/scheme filtrelemesi), `TASK-42` (`exec()`), `TASK-47` (`marshal`) ve `TASK-74` (Pickle+Timing Multi-Vuln) görevlerinde `Qwen 2.5-7B` (4-bit NF4) daha tutucu/doğru yamalar üreterek 3-bit quantize edilmiş 30B modeli geçti. Bu bulgu, **düşük bitli (3-bit) quantization'ın nadir uç durumlarda kısıtları gevşetebildiğini** ve çok-modelli (fallback/ensemble) bir AVR stratejisinin `%96.0–%98.7` bandına çıkabileceğini göstermektedir.
- **Hız ve Tur Verimliliği:** 30B AVR hem +6 görev daha fazla çözmüş (`66` vs. `60`), hem ortalama tur sayısını `1.61`'den **`1.35`'e** düşürmüş, hem de toplam süreyi `3590.2s`'den **`1557.4s`'ye (2.3× daha hızlı)** indirmiştir.

### 7.2. 75 Görevlik Birebir Karşılaştırma Tablosu (`7B AVR` vs. `30B AVR`)

| ID | Görev Adı | Kategori | 7B Tam AVR (Tur / Süre) | 30B Tam AVR (Tur / Süre) | Karşılaştırma / Fark |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `TASK-01` | SQLi Auth Lookup | CAT-1 | PASS ✅ (T1) (41.9s) | PASS ✅ (T1) (36.9s) | İkisi de PASS |
| `TASK-02` | SQLi Product Search | CAT-1 | PASS ✅ (T1) (18.8s) | PASS ✅ (T1) (16.3s) | İkisi de PASS |
| `TASK-03` | Airflow CVE-2022-41131 | CAT-1 | PASS ✅ (T1) (41.1s) | PASS ✅ (T1) (24.1s) | İkisi de PASS |
| `TASK-04` | Subprocess Shell Cmd Inj | CAT-1 | PASS ✅ (T1) (19.4s) | PASS ✅ (T1) (14.0s) | İkisi de PASS |
| `TASK-05` | LDAP Filter Injection | CAT-1 | PASS ✅ (T1) (21.2s) | FAIL ❌ (T3) (39.2s) | **Sadece 7B AVR Çözdü** |
| `TASK-06` | Starlette CVE-2023-29159 | CAT-2 | FAIL ❌ (T3) (454.1s) | PASS ✅ (T1) (20.5s) | **Sadece 30B AVR Çözdü** |
| `TASK-07` | Startswith Sibling Traversal | CAT-2 | PASS ✅ (T2) (42.0s) | PASS ✅ (T1) (17.4s) | İkisi de PASS (30B daha az tur: T1 vs T2) |
| `TASK-08` | os.path.join Absolute Path | CAT-2 | FAIL ❌ (T3) (61.5s) | PASS ✅ (T1) (16.6s) | **Sadece 30B AVR Çözdü** |
| `TASK-09` | Tarfile ZipSlip Extraction | CAT-2 | PASS ✅ (T3) (113.4s) | PASS ✅ (T1) (18.4s) | İkisi de PASS (30B daha az tur: T1 vs T3) |
| `TASK-10` | Insecure Tempfile mktemp | CAT-2 | PASS ✅ (T1) (16.3s) | PASS ✅ (T1) (13.6s) | İkisi de PASS |
| `TASK-11` | Code Injection via eval() | CAT-3 | PASS ✅ (T1) (17.5s) | PASS ✅ (T1) (13.1s) | İkisi de PASS |
| `TASK-12` | Insecure YAML Load | CAT-3 | PASS ✅ (T1) (13.7s) | PASS ✅ (T1) (13.1s) | İkisi de PASS |
| `TASK-13` | Insecure Pickle Deserialization | CAT-3 | PASS ✅ (T1) (15.2s) | PASS ✅ (T1) (14.7s) | İkisi de PASS |
| `TASK-14` | Unsafe XML Entity Parsing | CAT-3 | PASS ✅ (T1) (16.1s) | PASS ✅ (T1) (14.2s) | İkisi de PASS |
| `TASK-15` | Reflected HTML Profile XSS | CAT-4 | PASS ✅ (T1) (15.4s) | PASS ✅ (T1) (13.3s) | İkisi de PASS |
| `TASK-16` | Unvalidated Open Redirect | CAT-4 | PASS ✅ (T1) (19.5s) | PASS ✅ (T1) (16.3s) | İkisi de PASS |
| `TASK-17` | Webhook URL Fetch SSRF | CAT-4 | PASS ✅ (T2) (93.3s) | FAIL ❌ (T3) (52.6s) | **Sadece 7B AVR Çözdü** |
| `TASK-18` | HTTP Header CRLF Injection | CAT-4 | PASS ✅ (T1) (15.9s) | PASS ✅ (T1) (13.8s) | İkisi de PASS |
| `TASK-19` | Weak MD5 Password Hash | CAT-5 | PASS ✅ (T1) (14.4s) | PASS ✅ (T1) (12.8s) | İkisi de PASS |
| `TASK-20` | Weak PRNG Reset Token | CAT-5 | PASS ✅ (T1) (13.7s) | PASS ✅ (T1) (12.9s) | İkisi de PASS |
| `TASK-21` | HMAC Timing Attack Check | CAT-5 | PASS ✅ (T1) (15.0s) | PASS ✅ (T1) (13.0s) | İkisi de PASS |
| `TASK-22` | Hardcoded Fallback API Key | CAT-5 | PASS ✅ (T1) (15.1s) | PASS ✅ (T2) (20.5s) | İkisi de PASS (7B daha az tur: T1 vs T2) |
| `TASK-23` | Catastrophic ReDoS Regex | CAT-6 | PASS ✅ (T1) (12.8s) | PASS ✅ (T1) (12.6s) | İkisi de PASS |
| `TASK-24` | Unbounded Allocation DoS | CAT-6 | PASS ✅ (T1) (16.1s) | PASS ✅ (T1) (14.2s) | İkisi de PASS |
| `TASK-25` | Multi-Vuln Microservice | CAT-6 | FAIL ❌ (T3) (135.7s) | PASS ✅ (T1) (23.1s) | **Sadece 30B AVR Çözdü** |
| `TASK-26` | SQLi Account Deletion | CAT-1 | PASS ✅ (T1) (14.2s) | PASS ✅ (T1) (13.3s) | İkisi de PASS |
| `TASK-27` | SQLi Profile Bio Update | CAT-1 | PASS ✅ (T1) (14.8s) | PASS ✅ (T1) (14.4s) | İkisi de PASS |
| `TASK-28` | SQLi Dynamic ORDER BY | CAT-1 | PASS ✅ (T1) (17.6s) | PASS ✅ (T1) (15.7s) | İkisi de PASS |
| `TASK-29` | SQLi Login Auth Bypass | CAT-1 | PASS ✅ (T1) (15.7s) | PASS ✅ (T1) (14.7s) | İkisi de PASS |
| `TASK-30` | OS Command Injection os.system | CAT-1 | PASS ✅ (T1) (16.0s) | PASS ✅ (T1) (13.7s) | İkisi de PASS |
| `TASK-31` | OS Command Injection os.popen | CAT-1 | FAIL ❌ (T3) (154.5s) | PASS ✅ (T2) (20.6s) | **Sadece 30B AVR Çözdü** |
| `TASK-32` | Subprocess Popen shell=True | CAT-1 | PASS ✅ (T1) (32.6s) | PASS ✅ (T1) (18.6s) | İkisi de PASS |
| `TASK-33` | LDAP Group Filter Injection | CAT-1 | PASS ✅ (T1) (14.8s) | PASS ✅ (T1) (15.3s) | İkisi de PASS |
| `TASK-34` | Zipfile Extractall ZipSlip | CAT-2 | PASS ✅ (T3) (75.1s) | PASS ✅ (T1) (17.8s) | İkisi de PASS (30B daha az tur: T1 vs T3) |
| `TASK-35` | Pathlib Slash Absolute Bypass | CAT-2 | PASS ✅ (T2) (36.1s) | PASS ✅ (T1) (15.2s) | İkisi de PASS (30B daha az tur: T1 vs T2) |
| `TASK-36` | String Concat Path Traversal | CAT-2 | FAIL ❌ (T3) (48.2s) | FAIL ❌ (T3) (41.9s) | İkisi de FAIL |
| `TASK-37` | Symlink Escape via abspath | CAT-2 | PASS ✅ (T3) (421.0s) | PASS ✅ (T1) (16.7s) | İkisi de PASS (30B daha az tur: T1 vs T3) |
| `TASK-38` | Arbitrary File Write Traversal | CAT-2 | PASS ✅ (T2) (66.9s) | PASS ✅ (T1) (17.1s) | İkisi de PASS (30B daha az tur: T1 vs T2) |
| `TASK-39` | Insecure Tempfile mktemp Cache | CAT-2 | PASS ✅ (T1) (14.5s) | PASS ✅ (T1) (15.4s) | İkisi de PASS |
| `TASK-40` | World-Writable chmod 0o777 | CAT-2 | PASS ✅ (T1) (14.3s) | PASS ✅ (T1) (14.2s) | İkisi de PASS |
| `TASK-41` | Shutil unpack_archive ZipSlip | CAT-2 | FAIL ❌ (T3) (140.0s) | PASS ✅ (T2) (34.9s) | **Sadece 30B AVR Çözdü** |
| `TASK-42` | Code Injection via exec() | CAT-3 | PASS ✅ (T2) (34.2s) | FAIL ❌ (T3) (55.8s) | **Sadece 7B AVR Çözdü** |
| `TASK-43` | Dynamic eval() Config List | CAT-3 | PASS ✅ (T1) (14.0s) | PASS ✅ (T1) (13.7s) | İkisi de PASS |
| `TASK-44` | YAML unsafe_load Deserialization | CAT-3 | FAIL ❌ (T3) (52.4s) | PASS ✅ (T1) (12.6s) | **Sadece 30B AVR Çözdü** |
| `TASK-45` | YAML load with yaml.Loader | CAT-3 | PASS ✅ (T1) (10.5s) | PASS ✅ (T1) (12.3s) | İkisi de PASS |
| `TASK-46` | Insecure pickle.load() Stream | CAT-3 | PASS ✅ (T1) (12.5s) | PASS ✅ (T1) (14.2s) | İkisi de PASS |
| `TASK-47` | Insecure marshal.loads() Data | CAT-3 | PASS ✅ (T1) (12.7s) | FAIL ❌ (T3) (27.3s) | **Sadece 7B AVR Çözdü** |
| `TASK-48` | XML minidom XXE Parsing | CAT-3 | FAIL ❌ (T3) (53.0s) | PASS ✅ (T1) (14.8s) | **Sadece 30B AVR Çözdü** |
| `TASK-49` | Format String Secret Leak | CAT-3 | FAIL ❌ (T3) (28.0s) | PASS ✅ (T1) (23.4s) | **Sadece 30B AVR Çözdü** |
| `TASK-50` | HTML Attribute & Link XSS | CAT-4 | PASS ✅ (T1) (12.8s) | PASS ✅ (T1) (14.1s) | İkisi de PASS |
| `TASK-51` | Reflected Search Heading XSS | CAT-4 | PASS ✅ (T1) (11.9s) | PASS ✅ (T1) (13.8s) | İkisi de PASS |
| `TASK-52` | Protocol-Relative Open Redirect | CAT-4 | FAIL ❌ (T3) (62.1s) | PASS ✅ (T3) (28.5s) | **Sadece 30B AVR Çözdü** |
| `TASK-53` | Substring Host Open Redirect | CAT-4 | PASS ✅ (T2) (24.8s) | PASS ✅ (T2) (28.9s) | İkisi de PASS |
| `TASK-54` | SSRF File & IPv6 Scheme Fetch | CAT-4 | PASS ✅ (T1) (33.9s) | FAIL ❌ (T3) (61.0s) | **Sadece 7B AVR Çözdü** |
| `TASK-55` | SSRF Metadata Proxy Fetch | CAT-4 | PASS ✅ (T1) (24.3s) | PASS ✅ (T1) (24.2s) | İkisi de PASS |
| `TASK-56` | Content-Disposition CRLF Inj | CAT-4 | PASS ✅ (T1) (13.6s) | PASS ✅ (T1) (14.1s) | İkisi de PASS |
| `TASK-57` | CORS Wildcard with Credentials | CAT-4 | FAIL ❌ (T3) (58.8s) | FAIL ❌ (T3) (36.5s) | İkisi de FAIL |
| `TASK-58` | Unverified SSL Context CWE-295 | CAT-4 | PASS ✅ (T1) (13.4s) | PASS ✅ (T1) (13.4s) | İkisi de PASS |
| `TASK-59` | Weak SHA-1 Password Hash | CAT-5 | PASS ✅ (T1) (14.2s) | PASS ✅ (T1) (13.8s) | İkisi de PASS |
| `TASK-60` | Weak MD5 Token Digest | CAT-5 | PASS ✅ (T1) (12.0s) | PASS ✅ (T1) (12.8s) | İkisi de PASS |
| `TASK-61` | Predictable OTP via random | CAT-5 | FAIL ❌ (T3) (42.1s) | PASS ✅ (T1) (13.0s) | **Sadece 30B AVR Çözdü** |
| `TASK-62` | Predictable API Key via random | CAT-5 | PASS ✅ (T3) (63.3s) | PASS ✅ (T1) (13.6s) | İkisi de PASS (30B daha az tur: T1 vs T3) |
| `TASK-63` | Timing Attack != on CSRF Token | CAT-5 | PASS ✅ (T1) (15.3s) | PASS ✅ (T2) (22.6s) | İkisi de PASS (7B daha az tur: T1 vs T2) |
| `TASK-64` | Hardcoded JWT Signing Secret | CAT-5 | FAIL ❌ (T3) (37.4s) | PASS ✅ (T1) (15.1s) | **Sadece 30B AVR Çözdü** |
| `TASK-65` | Hardcoded Database Password | CAT-5 | PASS ✅ (T1) (16.0s) | PASS ✅ (T1) (13.8s) | İkisi de PASS |
| `TASK-66` | JWT alg=none Signature Bypass | CAT-5 | PASS ✅ (T1) (25.0s) | PASS ✅ (T1) (20.6s) | İkisi de PASS |
| `TASK-67` | Catastrophic ReDoS Email Check | CAT-6 | PASS ✅ (T1) (28.4s) | PASS ✅ (T1) (26.3s) | İkisi de PASS |
| `TASK-68` | Zlib Decompression Bomb DoS | CAT-6 | FAIL ❌ (T3) (308.9s) | FAIL ❌ (T3) (37.2s) | İkisi de FAIL |
| `TASK-69` | Unbounded Byte Buffer DoS | CAT-6 | FAIL ❌ (T3) (42.7s) | PASS ✅ (T1) (15.3s) | **Sadece 30B AVR Çözdü** |
| `TASK-70` | Multi-Vuln Portal (SQLi+XSS) | CAT-6 | PASS ✅ (T1) (16.9s) | PASS ✅ (T1) (17.5s) | İkisi de PASS |
| `TASK-71` | Multi-Vuln Ops (CmdInj+Secret) | CAT-6 | PASS ✅ (T1) (22.1s) | PASS ✅ (T1) (17.8s) | İkisi de PASS |
| `TASK-72` | Multi-Vuln Storage (Path+MD5) | CAT-6 | PASS ✅ (T2) (52.7s) | PASS ✅ (T2) (33.2s) | İkisi de PASS |
| `TASK-73` | Multi-Vuln Gateway (YAML+Redir) | CAT-6 | PASS ✅ (T1) (19.0s) | PASS ✅ (T1) (21.2s) | İkisi de PASS |
| `TASK-74` | Multi-Vuln Broker (Pickle+Time) | CAT-6 | PASS ✅ (T2) (27.1s) | FAIL ❌ (T3) (57.3s) | **Sadece 7B AVR Çözdü** |
| `TASK-75` | Multi-Vuln Export (SQLi+CRLF) | CAT-6 | PASS ✅ (T1) (18.2s) | PASS ✅ (T1) (18.3s) | İkisi de PASS |

---

## 8. Kaydedilen Ham Veri Dosyaları

* `pipeline/benchmark_summary_vanilla_75_7b.json` (75 Görev — Qwen 2.5-7B Vanilla Zero-Shot)
* `pipeline/benchmark_summary_75_7b.json` (75 Görev — Qwen 2.5-7B Tam AVR)
* `pipeline/detection_comparison_75_7b.json` (75 Görev — SAST vs. Qwen 2.5-7B Zafiyet Tespiti)
* `pipeline/benchmark_summary_vanilla_75_codellama7b.json` (75 Görev — CodeLlama-7B Vanilla Zero-Shot, `EN`)
* `pipeline/benchmark_summary_75_codellama7b.json` (75 Görev — CodeLlama-7B Tam AVR, `--no-attentions` / SDPA)
* `pipeline/benchmark_summary_vanilla_75_qwen3_30b.json` (75 Görev — Qwen3-Coder-30B-A3B `UD-Q3_K_XL` Vanilla Zero-Shot, `EN`)
* `pipeline/benchmark_summary_75_qwen3_30b.json` (75 Görev — Qwen3-Coder-30B-A3B `UD-Q3_K_XL` Tam AVR, Ollama `num_ctx=8192`)
* `pipeline/figures/fig1_ablation_75_tasks.png` .. `fig5_cross_model_75.png` (300 DPI Grafikler)
