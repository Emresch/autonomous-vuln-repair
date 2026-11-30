# AVR Pipeline UML v4 — Adım Adım Açıklama Rehberi

Bu doküman, [umlcodev4.txt](umlcodev4.txt) içerisindeki güncel mimari akışın her bir adımını (`autonumber` sırasına göre) tek cümleyle özetlemektedir.

## Başlangıç
1. **Start Repair Task:** `Benchmark Runner`, hedef görev dizini ve yapılandırma ayarlarıyla `Self-Healing Controller`'ı başlatır.

## Phase 1: Baseline Sanity Check (Başlangıç Durum Teyidi)
2. **Run Unit Tests:** Controller, mevcut kodun işlevselliğini ölçmek için Docker sandbox içinde birim testlerini tetikler.
3. **Run Exploit Tests:** Controller, güvenlik açığının başlangıçta gerçekten sömürülebildiğini doğrulamak için exploit testlerini tetikler.
4. **pytest (`func_test.py`):** Sandbox, orijinal işlevsellik testlerini ağ erişimi kapalı ve salt-okunur ortamda paralel olarak çalıştırır.
5. **pytest (`sec_test.py`):** Sandbox, zafiyetin varlığını kanıtlayan güvenlik/exploit testlerini paralel olarak çalıştırır.
6. **Functional Status:** Birim testlerinin geçip geçmediği bilgisi Controller'a döndürülür.
7. **Security Status:** Exploit testinin sonucu (beklenen durum: başarısız/açık mevcut) Controller'a döndürülür.
8. **Early Exit (`alt`):** Kod baştan bozuksa (`ABORTED_BROKEN_CODE`) veya zaten güvenliyse (`ALREADY_SECURE`) onarım başlatılmadan erken çıkış yapılır.

## Phase 2: Hybrid SAST & AST Target Extraction (Hibrit Statik Analiz ve Kapsam Çıkarımı)
9. **Scan Source Code:** Controller, görev dosyalarındaki zafiyetleri konumlandırmak için `SAST Engine`'i çalıştırır.
10. **Static Analysis & Noise Filtering:** Bandit ve Semgrep birlikte çalıştırılır ve test dosyaları ile gürültülü import kuralları filtrelenir.
11. **Vulnerability Findings:** Tespit edilen zafiyetlerin CWE kodu, kural kimliği, dosya ve satır bilgileri Controller'a iletilir.
12. **Extract Enclosing Functions:** Controller, SAST'ın işaret ettiği satırları kapsayan fonksiyonları ayıklaması için `AST Context Pruner`'ı çağırır.
13. **Pruned Function Scope & Imports:** İlgili fonksiyon blokları, sınıf bağlamı ve dosya importları temizlenmiş hedef kapsam olarak Controller'a döner.

## Phase 3: Iterative Self-Healing Loop `[Turn <= 3]` (Kendi Kendini İyileştirme Döngüsü)
14. **Rollback Files to Original State:** Her onarım turunun başında tüm hedef dosyalar bellekten temiz orijinal haline sıfırlanır.
15. **Resolve Target Function:** Çoklu zafiyet içeren dosyalarda satır kaymalarından etkilenmemek için hedef fonksiyon güncel dosya üzerinde adıyla konumlandırılır.
16. **Current Function Scope:** Güncellenmiş fonksiyon kodu ve satır aralığı Controller'a döndürülür.
17. **Generate Patch (with History):** Controller, önceki turlardaki konuşma geçmişini ve hata geri bildirimlerini ekleyerek `Patch Synthesizer`'dan (`Qwen2.5-Coder`) yeni bir yama ister.
18. **Candidate Patch:** LLM tarafından üretilen aday fonksiyon yaması Controller'a döndürülür.
19. **Validate Syntax (AST):** Controller, aday yamayı bellekte orijinal dosyayla birleştirip diske yazmadan önce sözdizimi kontrolüne gönderir.
20. **Syntax Status:** Kodun geçerli bir Python sözdizimine sahip olup olmadığı sonucu döndürülür.
21. **Syntax Feedback (`alt` - Hata Durumu):** Sözdizimi veya LLM üretim hatası varsa dosya diske yazılmaz, Docker çalıştırılmaz ve hata mesajı bir sonraki tur için modele geri beslenir.
22. **Run Unit Tests (`else` - Geçerli Durum):** Sözdizimi geçerliyse yama diske uygulanır ve birim testleri Docker'a gönderilir.
23. **Run Exploit Tests:** Aynı anda güvenlik/exploit testleri de Docker sandbox'a gönderilir.
24. **pytest (`func_test.py`):** Yamalı kod üzerinde tüm işlevsellik testleri paralel olarak koşturulur.
25. **pytest (`sec_test.py`):** Yamalı kod üzerinde tüm exploit testleri paralel olarak koşturulur.
26. **Functional Result:** Birim testlerinin başarı durumu ve olası traceback çıktısı Controller'a iletilir.
27. **Security Result:** Exploit testinin geçip geçmediği ve güvenlik logları Controller'a iletilir.
28. **Verified Patch & Report (`alt` - Başarılı):** Her iki test de geçerse unified diff hesaplanır, `sonuc.json` kaydedilir ve doğrulanmış yama raporlanır.
29. **Error Feedback (`else` - Başarısız):** Regresyon varsa veya açık kapanmadıysa ilgili test çıktıları bir sonraki turda düzeltilmek üzere modele geri bildirim olarak eklenir.

## Döngü Sonu (Tüm Turlar Başarısızsa)
30. **Final Rollback (`alt`):** 3 tur sonunda onarım sağlanamazsa hedef dosyalar temiz orijinal haline geri döndürülür.
31. **Failure Report:** Tüm tur geçmişini ve hata özetini içeren başarısızlık raporu `sonuc.json` olarak Benchmark Runner'a sunulur.
