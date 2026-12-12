# Changelog

Tum onemli degisiklikler bu dosyada dokumante edilmektedir.

Format [Keep a Changelog 1.0.0](https://keepachangelog.com/en/1.0.0/) standardina dayanir,
ve bu proje [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) kullanir.

## [Unreleased]

## [1.4.2] - 2026-12-12

> **Canlı ortam notu:** Yalnız KamuSM listesinden (ya da kök klasöründen) çıkarılan kökleri
> etkiler: bunlar artık bir sonraki başarılı yenilemede güvenilir olmaktan çıkar.

### Fixed
- Kök sertifika yenilemesi güvenilir kaynağa yalnız ekleme yapıyordu: KamuSM listesinden
  çıkarılan (ör. süresi dolan ya da iptal edilen) bir kök, uygulama yeniden başlayana kadar
  güvenilir kalıyordu. Kaynak artık her başarılı yenilemede güncel kökler, sertifika deposu
  (`CERTSTORE_PATH`), özel kök ve çalışma anında eklenen sertifikalardan baştan kurulur ve
  tek atamayla yerine konur; listeden çıkan her kök `WARN` olarak loglanır. Yenileme
  başarısızsa önceki kaynak olduğu gibi kalır. Aynı düzeltme kök klasörü çözümleyicisinde
  (`certificate-folder`) de geçerlidir.
- PR'lardaki CHANGELOG kontrolü (`scripts/check-changelog-updated.sh`), mevcut `[Unreleased]`
  başlığının altına giriş ekleyen PR'ları da "bölüme yeni satır eklenmemiş" diyerek reddediyordu:
  başlık diff'te yalnız `+`/`-` ile başlayan satır olarak aranıyordu, oysa mevcut başlık bağlam
  satırı olarak görünür ya da hunk'ın dışında kalır. Kontrol artık iki ucun `[Unreleased]`
  bölümlerini karşılaştırır; boş satırlar ve yalnız alt başlık (`### Fixed` gibi) giriş sayılmaz.

## [1.4.1] - 2026-12-11

> **Canlı ortam notu:** Doğrulama kararları değişmez. Yalnız kök sertifika deposunun
> yüklenme zamanı ve yenileme metriği değişir.

### Fixed
- Açılışta KamuSM kök deposu indirilemezse (ör. `depo.kamusm.gov.tr`'ye anlık bağlantı
  zaman aşımı) depo boş kalıyor, readiness DOWN olan pod ertesi gece 03:15 cron'una kadar
  trafik dışı bekliyordu; rollout'ta yeni pod hazır olmadığı için dağıtım da takılıyordu.
  Depo boşken kökler `trusted.root.empty-retry-delay-ms` aralığıyla (öntanım 30 sn,
  `TRUSTED_ROOT_EMPTY_RETRY_DELAY_MS`) yeniden yüklenir; depo doluyken hiçbir şey yapılmaz.
- Online resolver indirme hatasını yutup önceki listeyi koruduğunda yenileme
  `mdss_trusted_root_refresh_total{result="success"}` sayılıyor ve son-başarı zamanı
  ilerliyordu: gece yenilemesi günlerce başarısız olsa `TrustedRootRefreshStale` alarmı
  çalmazdı. `TrustedRootCertificateResolver.refreshTrustedRoots()` artık yeni liste
  yüklenip yüklenmediğini döndürür; yüklenmediyse `failure` sayılır.

## [1.4.0] - 2026-12-09

> **Canlı ortam notu:** Bu sürüm doğrulama kararlarını değiştirmez. TÜBİTAK örnek
> paketinde (371 dosya, RootA–D, canlı politika) Java 8 / 21 ve tek / çift Bouncy Castle
> ile yanıtlar, zaman damgaları ve rastgele kimlikler dışında birebir aynıdır.

### Changed
- Docker imajı Java 21 ile çalışır (`eclipse-temurin:21-jre`); jar Java 8 hedefli kalır,
  `java -jar` ile Java 8'de çalışmaya devam eder. JVM G1 kullanır ve boşta 60 sn'de bir
  periyodik GC yapar (`G1PeriodicGCInterval`, `Min/MaxHeapFreeRatio=10/30`): büyük
  belgelerden sonra büyüyen heap, yük bitince işletim sistemine geri verilir. Java 8'de
  JVM 100m CPU isteğinden 1 çekirdek görüp SerialGC seçiyor, heap'i boşta hiç
  küçültmüyordu. Heap tükenirse JVM kapanır (`ExitOnOutOfMemoryError`), Kubernetes
  yeniden başlatır. CI testleri JDK 8 ve 21'de koşar.

### Fixed
- Bouncy Castle iki sürümle paketleniyordu: pom'daki `bcprov-jdk15on` / `bcpkix-jdk15on`
  1.70 ile DSS 6.3'ün getirdiği `*-jdk18on` 1.81 aynı sınıfları taşıyor, jar'da önce
  gelen 1.70 yükleniyordu. DSS 1.81'e göre derlendiği halde sertifika, CMS, OCSP ve
  zaman damgası ayrıştırması 1.70 sınıflarıyla çalışıyor, sonraki güvenlik düzeltmeleri
  (ör. CVE-2024-29857) devreye girmiyordu. `jdk15on` bağımlılıkları kaldırıldı; yalnız
  DSS'in Bouncy Castle sürümü kalır.
- `java` süreci `sh -c` altında çalıştığı için SIGTERM'i almıyor, kapanışta
  `terminationGracePeriodSeconds` sonunda öldürülüyordu: `exec java`.

## [1.3.2] - 2026-10-16

### Added
- Açılış koruması (`ClasspathShadowGuard`): sınıfyolu gölgeleri (`KeyUsageCheck`,
  `SignatureECDSA`) yüklenmemişse uygulama başlamaz. Gölge yalnız uygulama sınıfları
  bağımlılıklardan önce geldiğinde (`java -jar`, Docker imajı) devreye girer; aksi
  halde doğrulama kararı sessizce değişirdi.

### Removed
- `EcdsaXmlSignaturePreprocessor` ve `verification.ecdsa-der-preprocessor-enabled`
  bayrağı. Doğrulanan bayt dizisi artık imza üreticisinin gönderdiğiyle aynıdır
  (bildirim / suppression `sha256Hex` değerleri orijinal belgeye aittir). Bayrağı
  ortam değişkeni veya properties ile verenler için etkisizdir, kaldırılabilir.

### Fixed
- Zaman damgalı EC (ECDSA) imzalar geçersiz çıkıyordu: `EST_EC256` / `_EC384` /
  `_EC512`, `ESXL1_MM_EC*` (ve "yeni" sürümleri), `ESA_MM_EC*` (TÜBİTAK kripto
  süiti; `BES_EC*` etkilenmez). `EcdsaXmlSignaturePreprocessor`, DER kodlu
  `SignatureValue`'yu doğrulamadan önce belgede raw `r‖s`'ye çeviriyordu; imza
  zaman damgası özgün `SignatureValue` baytlarını damgaladığı için damganın
  mesaj özeti tutmuyordu. Hata 0.2.1'den beri vardı; 1.3.0'a kadar TR uyum
  kapısı göstergeyi `TOTAL_PASSED` bıraktığı için arayüz imzayı geçerli
  gösteriyordu, 1.3.0 (`MDSS-TR-TIMESTAMP-INVALID`, gösterge tutarlılığı) ile
  görünür oldu. DER değer artık belge değiştirilmeden doğrulanır: Santuario
  `SignatureECDSA` sınıfyolu gölgesi (bkz. `docs/dss-overrides.md`). TÜBİTAK
  paketinde (371 dosya) yalnız bu 12 dosya geçersizden geçerliye döndü.

## [1.3.1] - 2026-10-15

### Fixed
- Sıkı referans kuralı, zaman damgası (TSA) zincirinin CA sertifikasını yalnız imzanın
  `CompleteCertificateRefs` / `CertificateValues` alanında arıyordu; zaman damgasının
  kendi içinde taşıdığı sertifika sayılmıyordu. TSA zinciri imzacı zincirinden farklı
  bir köke bağlandığında geçerli imza `MDSS-TR-CERT-REF-MISSING` ile reddediliyordu
  (`ESXL1_MM_54`: imza zaman damgası, `ESXL1_MM_76`: SigAndRefs zaman damgası, ikisi de
  TS C1 → Root C, Root C damganın içinde; `ESA_MM_54`, `_76`). TÜBİTAK bu dosyaları
  geçerli kabul eder. `CompleteCertificateRefs` imzacı sertifikasının zincirini kapsar
  (ETSI TS 101 903 §7.4.1); TSA zinciri için, iptal verisinde olduğu gibi, damganın
  kendi verisi de kullanılır. Karşılaştırma sertifika kimliğiyle yapıldığı için imzada
  aynı anahtarlı süresi dolmuş Root A sürümü taşıyan `ESA/ESXL1_MM_110` da reddediliyordu;
  Root A damganın içinde olduğundan artık geçerli (1.3.0 öncesi sonuç). Kök ne imzada ne
  damgada varsa ret sürer: `ESXL1_MM_91` / `ESA_MM_91` (TS C1 damgası Root C'yi
  taşımıyor). Kontrol imzanın `TimeStampValidationData` sertifikalarını da kabul eder.

## [1.3.0] - 2026-10-14

> **Canlı ortam notu:** Bu sürüm doğrulama kararlarını değiştirir. Sıkı referans
> kuralları (`TR_STRICT_REFERENCE_ENABLED`, varsayılan **açık**, yalnız
> `TR_COMPLIANCE_CHECKS_ENABLED` açıkken etkili) uzun dönemli imzada imzanın kendi
> doğrulama verisini zorunlu kılar: çevrimiçi veya zaman damgası içinden bulunan
> geçerli veri artık eksik / bozuk / süresi dolmuş referans verisini kurtarmaz.
> Zaman damgası ve güven kökü kuralları TR uyum bayrağıyla her imza seviyesinde
> çalışır. TÜBİTAK örnek paketinde (371 dosya, RootA–D, canlı politika) 136
> dosya geçerliden geçersize döndü (tamamı paketteki olumsuz senaryolar); 4 mali
> mühür örneği (`*_37`) geçersizden geçerliye döndü, kripto süitinin RSA /
> RSA-PSS örnekleri geçerli kalır.

### Added
- **Sıkı referans kullanımı** (`verification.tr-compliance.strict-reference-enabled`,
  `TR_STRICT_REFERENCE_ENABLED`) — MA3 `force-strict-reference-use=true` eşdeğeri,
  `ValidationDataChecker`. Uzun dönemli imzada (-C / -X / -XL / -A):
  - `MDSS-TR-CERT-REF-MISSING` / `MDSS-TR-CERT-REF-INVALID` — zincirdeki CA
    sertifikası (kök / alt kök) `CompleteCertificateRefs` içinde yok veya özeti
    eşleşmiyor; zaman damgası zincirinin CA'sı imzanın doğrulama verisinde yok
    (`ESXL1_MM_54`, `_57`–`_60`, `_76`).
  - `MDSS-TR-CERT-VALUE-MISSING` — zincirdeki CA sertifikası `CertificateValues`
    içinde yok; güven deposu / AIA ile bulunan sertifika kullanılmaz (`ESXL1_MM_79`, `_81`).
  - `MDSS-TR-REVOCATION-REF-MISSING` / `MDSS-TR-REVOCATION-REF-INVALID` —
    `RevocationValues` ile `CompleteRevocationRefs` eşleşmiyor: referans yok, özeti
    hatalı veya iptal değeri değiştirilmiş (`ESXL1_MM_61`–`_68`, `_84`, `_88`, `_90`);
    değeri olmayan referans `MDSS-TR-REVOCATION-DATA-MISSING` (`_83`, `_85`–`_87`, `_89`).
  - İmzacı zincirinin iptal durumu yalnız `RevocationValues` verisiyle
    değerlendirilir; referans verilen her SİL / OCSP kabul edilebilir olmalı.
    Zaman damgası zinciri için damganın kendi içindeki veri de kullanılır:
    `MDSS-TR-REVOCATION-DATA-MISSING`, `MDSS-TR-REVOCATION-SIGNATURE-INVALID`
    (bozuk SİL / OCSP; DSS'in bağlayamadığı bozuk SİL düzenleyici DN'inden
    bulunur), `MDSS-TR-OCSP-EXPIRED` (kontrol zamanından 24 saatten eski,
    `nextUpdate`'siz cevap), `MDSS-TR-OCSP-RESPONDER-INVALID` (OCSP sertifikası
    cevap anında süresi dolmuş, imzası bozuk veya iptal edilmiş),
    `MDSS-TR-CERT-REVOKED` (alt kök veya zaman damgası sertifikası kontrol
    zamanından önce iptal edilmiş). `MDSS-TR-CRL-EXPIRED` bu veriyle de üretilir
    (`ESXL1_MM_19`, `_20`, `_23`, `_27`–`_35`, `_51`, `_55`, `_56`, `_73`, `_77`, `_78`).
- BES / ES-T (ve sıkı referans kapalıyken) aynı iptal kuralları **esnek** çalışır:
  DSS'in bulduğu veri (imzadaki, çevrimiçi; zaman damgası içindeki veri yalnız TSA
  zinciri için), biri yeterli, veri yokluğu ret nedeni değil. Alt kök / zaman damgası
  sertifikası kontrol zamanından önce iptal edilmişse veya bulunan verinin hiçbiri
  kabul edilebilir değilse reddedilir (`BES_19`, `_27`, `_30`, `_31`, `EST_19`, `_27`,
  `_30`, `_51`, `_55`). Eski `checkCrlValidity` kuralı bunun içine alındı.
- Her imza seviyesinde (TR uyum bayrağı):
  - `MDSS-TR-TRUST-ANCHOR-SIGNATURE-INVALID` — imzacı veya zaman damgası
    zincirinin kendinden imzalı kökünün imzası bozuk; güven deposunda olması
    yetmez (`ESXL1_MM_36`, `_53`, `_75`).
  - `MDSS-TR-TIMESTAMP-INVALID` — zaman damgasının imzası veya mesaj özeti bozuk
    (`ESXL1_MM_47`, `_48`, `_70`).
  - `MDSS-TR-TSA-CERT-INVALID` — TSA sertifikası damga anında geçersiz, imzası
    bozuk veya güvenilir köke bağlanamıyor (`ESXL1_MM_49`, `_50`, `_71`, `_72`).
- Eksik referans / iptal verisi bulgusuna `VALIDATION_EVIDENCE_INCOMPLETE`
  ("Eksik bilginin tamamlanması gerekmektedir") önerisi eşlik eder.

### Changed
- `signer-strict` (varsayılan profil): imzacı ve karşı imza `RevocationFreshness`
  FAIL → WARN. Kural iptal verisinin doğrulama anına göre son 24 saatte
  yayımlanmasını istiyordu; uzun dönemli imzadaki (imzadan önce yayımlanmış, hâlâ
  geçerli) SİL'ler yüzünden her -XL / -A imza `TRY_LATER` ile reddediliyordu. Canlı
  değerlendirme sunucusu bu yüzden arayüzden düzenlenmiş özel XML kullanıyordu (eski
  şablon `ESXL1_MM_37`'yi bozdu). Geçerlilik penceresi artık `MDSS-TR-CRL-EXPIRED` /
  `MDSS-TR-OCSP-EXPIRED` ile denetlenir. Karşı imza kuralı da WARN olduğu için seri imza
  örnekleri (`*_serial`) geçerli döner. TÜBİTAK değerlendirmesi yerleşik
  `signer-strict` ile yapılabilir.
- Arşiv önerileri rehberin §2.1 kuralına göre: yalnız geçerli ve arşiv zaman
  damgası olmayan imzada.
  - `ARCHIVE_REQUIRED_DIGEST_POLICY` ("Geçersiz Özet Algoritması, İmza En Kısa
    Sürede Arşivlenmelidir"): imza veya imzalı referansı BTK listesi
    (SHA2-256/384/512, SHA3-256/384/512) dışında özet algoritması kullanıyorsa;
    SHA-1 politikada kabul edildiği için DSS uyarısı hiç gelmiyordu (`ESXL1_MM_4`).
  - `ARCHIVE_REQUIRED_REVOCATION_EVIDENCE` ("Dosya arşivlenmelidir"): imzacı
    dışında doğrulamada kullanılan bir sertifika (alt kök, OCSP, zaman damgası)
    kontrol zamanından sonra iptal edildiyse (`ESXL1_MM_43`–`_46`, `_52`, `_74`).
    DSS iptal verisi tazelik uyarıları artık arşiv gerekçesi değildir; neredeyse
    her -XL imzada "Dosya arşivlenmelidir" çıkıyordu.
  - `ARCHIVE_TIMESTAMP_MISSING` (INFO) kaldırıldı.
  - TR uyum kuralı imzayı reddederse arşiv önerileri kaldırılır.
- Gölgelenen `KeyUsageCheck`: mali mühür sertifikasında imzacı listesindeki
  `nonRepudiation` aranmaz. Arayüzün eski politika şablonu (`nonRepudiation` +
  `digitalSignature`) AND semantiğiyle geçerli mali mühür imzasını
  (`ESXL1_MM_37`) reddediyordu.

### Fixed
- Strict mode imzayı zaman damgası mesaj özeti yüzünden geçersiz saydığında
  karar `TOTAL_PASSED` kalıyordu (`valid=false` + `TOTAL_PASSED`, `ESXL1_MM_47`);
  karar artık TR bulgusundan gelir.

## [1.2.1] - 2026-10-11

### Fixed
- `MDSS-TR-KEYUSAGE-PROFILE`, DSS'in zaten reddettiği imzanın kararını
  `INDETERMINATE` / `CHAIN_CONSTRAINTS_FAILURE`'a çeviriyordu; ör. kurcalanmış
  belgede `TOTAL_FAILED` / `HASH_FAILURE`, iptal edilmiş sertifikada `REVOKED`
  kayboluyordu. Karar artık yalnız DSS imzayı geçirdiyse değişir; DSS
  reddettiyse indication ve subIndication korunur, ihlal yalnız
  `appliedRejections` ve `rootCause` ile eklenir.
- Herhangi bir Mersel ret kodu, DSS'in `SIG_CONSTRAINTS_FAILURE` "(Kritik
  hata)" satırını `validationErrors`'tan siliyordu. Bastırma artık yalnız bu
  hatayı açıklayan `MDSS-XADES-LEGACY-TR-MISSING-SP-REFERENCE` için yapılır.

## [1.2.0] - 2026-10-11

> **Canlı ortam notu:** Bu sürüm doğrulama kararlarını değiştirir; değişikliklerin
> bir kısmı bayrağa bağlı değildir.
>
> - TR uyum kontrolleri (`TR_COMPLIANCE_CHECKS_ENABLED`) ve imzacı profil KeyUsage
>   kontrolü (`MDSS-TR-KEYUSAGE-PROFILE`,
>   `VERIFICATION_SIGNER_KEYUSAGE_PROFILE_ENABLED`) varsayılan olarak **açıktır**:
>   DSS'in geçirdiği imzalar reddedilebilir (ör. BTK / ETSI / UserNotice ibaresi
>   eksik NES, yalnız `digitalSignature` taşıyan NES, EKU'su veya politikası eksik
>   mali mühür, ne mali mühür ne NES olan imzacı). İkisi de `false` ile kapatılır.
> - Hazır politikalarda imzacı ve karşı imza sertifikası için `digitalSignature`
>   artık zorunludur (bkz. "Changed"). Bu değişiklik bayrağa bağlı **değildir**:
>   yalnız `nonRepudiation` taşıyan sertifikalar iki bayrak kapalıyken de
>   reddedilir. Gölgelenen `KeyUsageCheck` nedeniyle eski iki `<Id>`'li liste
>   özel politikayla (`DSS_POLICY_PATH`) da geri getirilemez; orada "ve" olarak
>   değerlendirilir.
> - SİL/AIA gzip düzeltmesi yalnız sıkıştırılmış isteği reddeden sunucuları
>   (ör. KamuSM test deposu) etkiler; canlı KamuSM deposu gzip'i kabul ettiği
>   için orada davranış değişmez (bkz. "Fixed").

### Added
- İmza yanıtında imzacı sertifikasının profili ve nitelikli sertifika ibareleri;
  her doğrulama seviyesinde döner, doğrulama kararını değiştirmez:
  `signatures[].signerCertificateProfile` (`NES_E_IMZA` / `MALI_MUHUR` /
  `UNKNOWN`, sertifika OID'lerinden) ve `CertificateInfo.qcStatements`
  (QCStatements ibare OID'leri; ör. BTK `2.16.792.1.61.0.1.5070.1.1`, ETSI
  `0.4.0.1862.1.1`). .NET istemci modelleri güncellendi.
- **TR uyum kontrolleri** (`verification.tr-compliance.enabled`,
  `TR_COMPLIANCE_CHECKS_ENABLED`, varsayılan **açık**) — TÜBİTAK e-Fatura ön hazırlık
  değerlendirmesindeki MA3 politikasının DSS politika şemasıyla ifade edilemeyen
  kuralları, DSS doğrulamasından sonra `TrComplianceChecker` ile uygulanır.
  Bulgu üretilen imza `valid=false` olur, `rootCause` ve `validationErrors`
  başına olaya özgü Türkçe gerekçe yazılır, `appliedRejections[]` DSS'in asıl
  kararını (`originalIndication`) taşır. Yeni `RejectionCode`'lar
  (`docs/rejections/MDSS-TR-*.md`):
  - `MDSS-TR-XADES-DETACHED` — ayrık (belge dışı referanslı) XAdES imza, özgün
    belge (`originalDocument`) gönderilmediyse veya gönderilen belge ayrık
    referansların hepsini doğrulamıyorsa (veri bulunamadı / özet tutmadı).
    Özgün belgeyle doğrulanan ayrık imza, enveloping ve enveloped kabul edilir;
    karşı imzalar kural dışıdır.
  - `MDSS-TR-CERT-SIGNATURE-INVALID` — imzası düzenleyicisiyle doğrulanamayan
    sertifika (DSS yalnız "zincir güven kökü içermiyor" diyordu). Aday
    düzenleyiciler: güven kökleri, belgedeki sertifikalar, gerekirse AIA.
  - `MDSS-TR-CERT-EXPIRED-AT-SIGNING-TIME` / `MDSS-TR-CERT-NOT-YET-VALID-AT-SIGNING-TIME`
    — en erken imza zaman damgası (yoksa beyan edilen zaman) sertifikanın
    geçerlilik aralığı dışında (DSS iptal verisi seçiminde durup
    `BBB_XCV_IARDPFC` raporluyordu).
  - `MDSS-TR-CRL-EXPIRED` — zincirdeki sertifikanın yalnız SİL'i var ve hiçbirinin
    `nextUpdate`'i kontrol zamanını (imza zaman damgası, yoksa doğrulama zamanı)
    kapsamıyor; MA3 `CRLDateChecker` eşdeğeri.
  - NES (mali mühür olmayan imzacı): `MDSS-TR-NES-CERTIFICATE-POLICY`
    (UserNotice), `MDSS-TR-NES-QC-ETSI` (`0.4.0.1862.1.1`),
    `MDSS-TR-NES-QC-BTK` (`2.16.792.1.61.0.1.5070.1.1`). NES nonRepudiation
    burada değil; aşağıdaki profil KeyUsage kontrolündedir.
  - Mali mühür (EKU `…5.7.50.1` veya politika `…5.7.4.1`):
    `MDSS-TR-SEAL-EXTENDED-KEY-USAGE`, `MDSS-TR-SEAL-CERTIFICATE-POLICY`.
- **İmzacı sertifikası profil KeyUsage kontrolü** (`MDSS-TR-KEYUSAGE-PROFILE`,
  `verification.signer-keyusage-profile-enabled`, varsayılan **açık**). Profil
  sertifikanın OID'lerinden tespit edilir (mali mühür: EKU `…5.7.50.1` veya
  politika `…5.7.4.1`; NES: politika `…5.7.1.1` veya KamuSM QC ibaresi):
  NES'te `digitalSignature` ve `nonRepudiation` birlikte, mali mühürde yalnız
  `digitalSignature` zorunlu. İhlalde imzanın `rootCause` alanı bu koddur (TR
  uyum kodlarıyla aynı kontrat).
- `XadesSignaturePackagingDetector#externalReferenceUris`.

### Changed
- Hazır politikalarda (`kamusm-signer-strict-constraint.xml`,
  `kamusm-strict-constraint.xml`) imzacı ve karşı imza sertifikasının
  `<KeyUsage>` kısıtı "`nonRepudiation` veya `digitalSignature`" yerine yalnız
  `digitalSignature`. NES'e özgü `nonRepudiation` zorunluluğu
  `MDSS-TR-KEYUSAGE-PROFILE` kontrolündedir.
- DSS 6.3 `KeyUsageCheck` sınıfı projede gölgelendi (classpath shadow): imzacı
  sertifikası için birden fazla `<Id>` listelenen `<KeyUsage>` kısıtı artık "ve"
  olarak değerlendirilir (DSS'te "veya"). Hazır politikalar tek `<Id>`
  kullandığından yalnız özel politikaları (`DSS_POLICY_PATH`) etkiler. DSS sürümü
  yükseltilirken `docs/dss-overrides.md`'deki bakım kuralları uygulanmalıdır.

### Fixed
- **Çevrimiçi SİL ve AIA indirmesi KamuSM test deposunda hiç çalışmıyordu.**
  Apache HttpClient 5 varsayılan `Accept-Encoding: gzip` gönderir;
  `depo.test3.kamusm.gov.tr` bu isteği `302 → /` ile yönlendirir ve yönlendirilen
  adres `400` döner. SİL ve AIA indirmesi artık otomatik pazarlanır
  (`AdaptiveCompressionDataLoader`): standart istekle başlar, sunucu
  sıkıştırılmış isteği HTTP hatasıyla reddederse aynı istek sıkıştırmasız
  yeniden denenir ve host hatırlanır (zaman aşımı / bağlantı hatalarında ikinci
  deneme yapılmaz; sıkıştırmayı doğru destekleyen sağlayıcılar etkilenmez).
  Etki: test deposuna bağlı (TÜBİTAK Uyum Değerlendirme) ortamlarda ara
  sertifikası gömülü olmayan BES / ES-T imzalarda zincir artık kurulur; önceden
  hepsi `BBB_XCV_CCCBB` ("zincir güven kökü içermiyor") ile geçersizdi. Canlı
  KamuSM deposu (`depo.kamusm.gov.tr`) gzip'i kabul ettiği için orada davranış
  değişmez.
- `BBB_CV_IRDOF` (imzalanan referans verisi bulunamadı) XCV INDETERMINATE iken
  CASCADE sayılıp kök neden olarak gizleniyordu; artık her zaman ROOT_CAUSE.
- `/api/v1/health` ve `/api/v1/info` sürümü `@project.version@` dönüyordu:
  `pom.xml`'deki özel `<resources>` bloğu `application*.properties`
  filtrelemesini kapatıyordu. Not: Docker imajı
  `src/main/resources/application.properties` dosyasını filtrelenmemiş haliyle
  `/app/config/` altına kopyaladığından ve bu dosya jar içindekinin önüne
  geçtiğinden imajda sürüm hâlâ `@project.version@` görünür.

## [1.1.0] - 2026-10-04

> **Canlı ortam notu:** Bu sürümün yeni davranışları üç feature flag
> arkasındadır ve üçü de varsayılan olarak **kapalıdır**:
> `POLICY_ACTIVATION_ENABLED`, `REQUEST_TRUST_ENABLED` (ayrıca `evaluation`
> profili) ve `REVOCATION_FAST_FAIL_ENABLED`. Bu ENV'lerin verilmediği
> ortamlarda doğrulama kararları ve revocation davranışı v1.0.4 ile aynıdır;
> yanıtlara yalnız yeni alanlar eklenir ve `timestampInfo.valid`'in anlamı
> değişir (bkz. "Changed").

### Added
- **Çalışma anında doğrulama politikası etkinleştirme** —
  `GET/POST /api/v1/policy/active` (bkz. [docs/policy-activation.md](docs/policy-activation.md)).
  `mode=BUILT_IN` (`signer-strict`|`strict`), `mode=CUSTOM_XML` (yüklenen XML;
  opsiyonel `policyName`) veya `mode=CONFIGURED` (başlangıç yapılandırmasına
  dönüş). Etkinleştirme global (sonraki tüm imza doğrulamaları) ve bellek içidir;
  yeniden başlatma `dss.policy.path` / `dss.policy.profile`'a döner. Her istek
  güncel `expectedPolicyId` ister (eskiyse `409 CONFLICT`); `policyId`
  örneğe özgü revizyon kimliğidir. Özel XML boyut sınırından (`dss.policy.max-bytes`,
  `POLICY_MAX_BYTES`, varsayılan 1 MiB) geçmeli, DOCTYPE/ENTITY içermemeli
  (XXE-güvenli ayrıştırma), iyi biçimlendirilmiş olmalı ve doğrulamanın kullandığı
  DSS API'siyle (`ValidationPolicyLoader`, `ConstraintsParameters` XSD) yüklenmeli;
  aksi halde `400 INVALID_POLICY`. Etkinleştirmeler INFO seviyesinde yalnız
  policyId/profile/source/origin/name/sha256 ile loglanır.
  **Feature flag:** POST yalnız `POLICY_ACTIVATION_ENABLED=true`
  (`dss.policy.activation-enabled`, varsayılan `false`) ile açılır; evaluation
  profili veya `REQUEST_TRUST_ENABLED` açmaz. Kapalıyken
  `403 POLICY_ACTIVATION_DISABLED` döner, açıkken başlangıçta WARN loglanır.
  **Prod ortamında kesinlikle kullanmayın** — bu özellik yalnız TÜBİTAK Uyum
  Değerlendirme sürecindeki deployment'lar için geliştirilmiştir.
- **`policyContext`** — imza doğrulama yanıtları kullanılan politikayı
  (`policyId`, `profile`, `source`, `name`, `sha256`) bildirir. Politika istek
  başında tek bir değişmez snapshot olarak okunur; DSS'e verilen XML ile
  `policyContext` aynı snapshot'tan gelir, eşzamanlı etkinleştirme bir isteğin
  politikasını karıştırmaz.
- **`/api/v1/info` → `policyCapabilities`** (`activationSupported`,
  `activationEnabled`, `maxBytes`). `verificationPolicy` aynı şekli korur, artık
  **etkin** politikayı gösterir.
- **Yüklenemeyen yapılandırma politikasından kurtarma** — explicit
  `dss.policy.path` yüklenemezken `GET /api/v1/policy/active`'in
  `503 POLICY_UNAVAILABLE` gövdesi artık güncel `policyId` ve
  `activationEnabled` alanlarını da taşır (yapılandırma yolu yine yazılmaz).
  İstemci bu `policyId`'yi `expectedPolicyId` olarak gönderip `BUILT_IN` veya
  `CUSTOM_XML` etkinleştirebilir ya da düzeltilmiş dosyayı `CONFIGURED` ile
  yükleyebilir (dosya hâlâ bozuksa `503`, durum değişmez). O ana kadar imza
  doğrulamaları fail-fast kalır; sessiz fallback yok. Dosya sunucuda
  kendiliğinden düzelip ilk istekte yüklenirse yeni bir `policyId` alır, böylece
  hata durumunu görmüş istemcinin bayat isteği `409 CONFLICT` ile reddedilir.
  Etkin bir politika varken başarısız `CONFIGURED` dönüşü de `503` (güncel
  `policyId` ile) döner ve etkin politikayı korur.
- **Etkin politikanın XML içeriği** — `GET /api/v1/policy/active/xml`, DSS'e
  verilen politika XML'ini (yerleşik profil, arayüzden yüklenen özel XML veya
  `dss.policy.path`) yeniden kodlamadan döner; gövdenin SHA-256'sı etkin
  politikanın `sha256`'sıdır. Başlıklar: `X-Policy-Id`, `X-Policy-Sha256`,
  `ETag: "<sha256>"`, `Cache-Control: no-store`, `Content-Type:
  application/xml;charset=UTF-8` (charset belgenin kendi kodlaması),
  `Content-Disposition: inline; filename="…"` (yerleşik profil dosya adı,
  ASCII'ye indirgenmiş `policyName` veya `active-policy.xml`; sunucu yolu asla) ve
  `Content-Security-Policy: default-src 'none'; sandbox`. Gövde ve başlıklar tek
  bir snapshot'tan üretilir. Okuma `dss.policy.activation-enabled`'dan bağımsızdır;
  hata durumunda `GET /api/v1/policy/active` ile aynı `503 POLICY_UNAVAILABLE`
  (politika hata yanıtları `Accept`'ten bağımsız olarak `application/json`).
  Arayüz XML'i okuyup düzenleyerek `mode=CUSTOM_XML` +
  `expectedPolicyId=<X-Policy-Id>` ile kaydedebilir. `/api/v1/info`
  `policyCapabilities.contentAvailable: true` ile bildirir; CORS `ETag`,
  `X-Policy-Id` ve `X-Policy-Sha256` başlıklarını tarayıcıya açar.
- **İstek bazında ve global güven kökü** (bkz. [docs/request-trust.md](docs/request-trust.md)) —
  tüm verify uç noktalarına opsiyonel `trustMode` (`SERVER` varsayılan |
  `CUSTOM`), `trustedCertificates` (X.509 DER/PEM; en fazla 100 sertifika /
  1 MiB) ve `expectedTrustId` parametreleri eklendi; `CUSTOM` yalnız o isteğin
  güven köklerini belirler. `GET /api/v1/trust/active` etkin kök kümesini
  (DER SHA-256, subject, issuer, seri no) döner. `POST /api/v1/trust/active`
  (`mode=CUSTOM|SERVER`, `expectedTrustId`, tekrarlanabilir `retainSha256` ve
  `trustedCertificates`) kök kümesini global olarak değiştirir; bayat
  `expectedTrustId` `409 TRUST_CHANGED` döner.
  **Feature flag:** `REQUEST_TRUST_ENABLED=true`
  (`verification.request-trust.enabled`, varsayılan `false`) veya `evaluation`
  profili ile açılır. Kapalıyken `trustMode=CUSTOM` ve POST `400` döner;
  `SERVER` modu v1.0.4 ile aynı kökleri kullanır. **Prod ortamında
  kullanmayın** — TÜBİTAK Uyum Değerlendirme sürecindeki izole deployment'lar
  için geliştirilmiştir.
- **`trustContext`** — imza ve zaman damgası doğrulama yanıtları kullanılan
  kök kümesini (`mode`, `activeTrustId`, kök özetleri, `snapshotSha256`)
  bildirir. Her istek kök kümesinin değişmez bir kopyasıyla çalışır; eşzamanlı
  bir kök değişimi devam eden isteği etkilemez.
- **`evaluation` Spring profili** (`application-evaluation.properties`) —
  `REQUEST_TRUST_ENABLED`'ı varsayılan olarak açar ve INVALID imza
  bildirimlerini kapatır. Politika etkinleştirmeyi ve revocation fast-fail'i
  açmaz.
- **`/api/v1/info` → `trustCapabilities`** (`requestTrustEnabled`,
  `activeTrustSupported`, `contractVersion`, `serverResolver`,
  `onlineValidationEnabled`, `maxCertificates`, `maxBytes`) ve
  **`runtimeProfiles`**.
- **Sertifika, imza ve zaman damgası kanıtları** (bkz.
  [docs/certificate-evidence-contract.md](docs/certificate-evidence-contract.md)) —
  `CertificateInfo`: `certificateBase64` (DER), `sha256Fingerprint`,
  `sha1Fingerprint`, `certificateId`, `issuerCertificateId`, `keyUsages`,
  `extendedKeyUsages`, `certificatePolicyOids`, kritik/kritik olmayan uzantı
  OID'leri, `subjectAlternativeNames`, `certificateAuthority`,
  `basicConstraints`. `SignatureInfo`: tüm zaman damgaları `timestamps[]`
  (`timestampInfo` ilkinin takma adı olarak korunur), `signedReferences`,
  `parentSignatureId`, `counterSignature`, `counterSignatureIds`.
  `TimestampInfo`: `timestampId`, `indication`, `subIndication`,
  `messageImprintDataFound`, `messageImprintDataIntact`, `tsaCertificate`,
  `certificateChain`; `messageImprint` (Base64), `digestAlgorithm` ve
  `serialNumber` artık doldurulur. `/api/v1/verify/timestamp` yanıtına
  `certificateChain` eklendi. DSS sertifika ve zaman damgası ham verisini dışa
  aktarır (`TokenExtractionStrategy.EXTRACT_CERTIFICATES_AND_TIMESTAMPS`).
  Alanlar yalnız eklenmiştir; yanıt (ve webhook gövdesi) sertifika başına
  ~2-3 KB büyür.
- **`recommendations`** — imza başına bilgilendirici öneri kodları (ör.
  `ARCHIVE_REQUIRED_REVOCATION_EVIDENCE`, `TIMESTAMP_VALIDATION_INCOMPLETE`,
  `REVOCATION_EVIDENCE_MISSING`). Doğrulama kararını asla değiştirmez.
- **Kubernetes izleme manifestleri** — `devops/k8s/monitoring/` (metrics
  Service, ServiceMonitor, PrometheusRule, probe patch; kube-prometheus-stack).
- **Revocation fast-fail feature flag'i** — `verification.revocation.fast-fail.enabled`
  (`REVOCATION_FAST_FAIL_ENABLED`), varsayılan **kapalı**. Kapalıyken revocation
  davranışı v1.0.4 ile birebir aynıdır (her hata yeniden denenir, hata
  hatırlanmaz). Açıkken aşağıdaki negatif cache, single-flight ve kalıcı
  hataların yeniden denenmemesi birlikte devreye girer; KamuSM test deposunun
  kalıcı HTTP 400 döndüğü TÜBİTAK Uyum Değerlendirme / test deployment'ları
  için geliştirilmiştir.
- **Revocation negatif cache + single-flight** (yalnız fast-fail açıkken) —
  başarısız OCSP/CRL fetch'leri
  (sertifika + issuer + dağıtım noktası/responder URL'leri bazında) kısa süre
  hatırlanır; bu sürede aynı sertifika için ağa çıkılmaz ve başarısız fetch'in
  ürettiği sonucun aynısı (`null` token) döner. Takas: responder TTL içinde
  toparlanırsa o sertifika için TTL dolana kadar "revocation verisi yok" kalır.
  Kalıcı hatalar `verification.revocation.failure-cache.ttl-seconds`
  (`REVOCATION_FAILURE_CACHE_TTL_SECONDS`, varsayılan 300 s; `0` = kapalı),
  geçici hatalar `...failure-cache.transient-ttl-seconds`
  (`REVOCATION_FAILURE_CACHE_TRANSIENT_TTL_SECONDS`, varsayılan 30 s) kadar
  tutulur; boyut `...failure-cache.max-size` (`REVOCATION_FAILURE_CACHE_MAX_SIZE`,
  varsayılan 1000, OCSP/CRL ayrı). Aynı sertifika için eşzamanlı istekler tek
  fetch'i paylaşır. İlk cache'lemede INFO (`CRL fetch failure cached for N s`),
  cache'ten dönüşte DEBUG log; metrikler `cache_*{cache="mersel.revocation.(ocsp|crl).failure"}`.

### Changed
- **`signatures[].timestampInfo.valid` (ve `timestamps[].valid`) anlamı** —
  önce yalnız message imprint'in bulunup sağlam olduğunu gösteriyordu; artık
  DSS'in o zaman damgası için verdiği `PASSED`/`TOTAL_PASSED` kararını gösterir
  (TSA imzası, TSA zinciri, EKU ve politika kuralları dahil). Değer yalnız
  `true` → `false` yönünde değişebilir: imprint sağlam ama DSS zaman damgasını
  geçirmediğinde (ör. TSA zinciri güvenilir köke bağlanmıyor). Normal KamuSM
  zaman damgalarında değer değişmez. Eski anlam `messageImprintDataFound` +
  `messageImprintDataIntact` alanlarındadır; `INDETERMINATE`/`FAILED` ayrımı
  `indication`'dadır. İmza ve sonuç `valid`/`status`,
  `validationDetails.timestampValid`, bildirimler ve metrikler etkilenmez.
  .NET istemcisindeki `TimestampInfo.Valid` açıklaması zaten bu anlamı tarif
  ediyordu.
- Politika çözümleme `AdvancedSignatureVerificationService`'ten
  `ActivePolicyStore`'a taşındı. Yapılandırmadaki politika ilk ihtiyaçta bir kez
  okunup önbelleğe alınır (her doğrulamada yeniden okunmaz); `dss.policy.path`
  dosyasındaki değişiklikler yeniden başlatma veya `mode=CONFIGURED` ile alınır.
  Explicit `dss.policy.path` erişilemezse davranış aynıdır: servis ayağa kalkar,
  doğrulamalar aynı `VerificationException` mesajıyla fail-fast olur (sessiz
  fallback yok); `GET /api/v1/policy/active` `503 POLICY_UNAVAILABLE` döner.

### Security
- **Bağımsız zaman damgası doğrulamasında TSA sertifikası CMS SignerIdentifier
  ile seçilir** (`/api/v1/verify/timestamp`) — zincir, EKU, geçerlilik ve iptal
  kontrolleri önceden token içindeki ilk sertifikaya uygulanıyordu; artık
  imzayı gerçekten atan sertifikaya uygulanır. SID ile eşleşen sertifika
  bulunamazsa hata döner. Normal KamuSM token'larında sonuç değişmez.

### Fixed
- .NET istemcisi: `TimestampInfo.MessageImprint` ve
  `TimestampVerificationResult.MessageImprint` açıklamaları "hex" diyordu;
  API değeri Base64 döndürür (davranış değişmedi, yalnız doküman).
- **Yavaş doğrulama: kalıcı revocation hataları gereksiz yere yeniden deneniyordu**
  (yalnız fast-fail açıkken; kapalıyken davranış değişmedi).
  `RetryExecutor` her hatayı geçici sayıyordu; KamuSM test CRL'leri
  (`depo.test3.kamusm.gov.tr`) kalıcı `HTTP 400` döndüğü için her CRL 1 + 2
  retry ve ~0.6 s backoff ile ~0.8-1.0 s sürüyor, ESA örneklerinde 4 CRL ile
  istek başına ~3.5 s ekleniyordu. Yeni `RevocationFailureClassifier` yalnız
  geçici hataları (timeout, bağlantı reddi/reset, HTTP 408/425/429/5xx, OCSP
  `TRY_LATER`/`INTERNAL_ERROR`) yeniden dener; HTTP 4xx, bozuk/okunamayan
  CRL/OCSP cevabı, DNS hatası ve desteklenmeyen protokol/URL ilk denemede
  biter (DNS hatası çözümleyici kesintisinde de oluştuğu için negatif cache'te
  geçici hata TTL'iyle tutulur). HTTP status, OCSP/CRL DataLoader'larına takılan
  `StatusAwareHttpClientResponseHandler` ile tipli okunur (mesaj DSS'inkiyle
  birebir aynı); DSS mesajından parse yedek yoldur. Retry atlanan hatalar
  `mdss_revocation_retry_total{event="permanent"}` ile sayılır. Ölçüm (aynı
  makine, aynı politika/kökler): ESA_MM_48 3.3-3.6 s → ilk istek ~0.7 s
  (sıcak JVM), tekrarlar ~0.12-0.17 s; 9 ESA sıralı 20.0 s → 6.9 s (soğuk
  başlangıç dahil). Doğrulama sonuçları 18/18 örnekte birebir aynı.

## [1.0.4] - 2026-06-17

### Fixed
- **`HttpTimeout` arızası giderildi — DSS HTTP connection pool yeniden boyutlandırıldı.**
  10 pod'lu üretimde, birkaç saat çalıştıktan sonra verifier'a gelen isteklerde
  `HttpTimeout` görülüyordu. Kök neden, DSS 6.3 `CommonsDataLoader`'ın bu yük
  profili için tehlikeli default'larıydı: `connectionsMaxPerRoute=2`,
  `connectionsMaxTotal=20`, `timeoutConnectionRequest=60000ms`. Tüm OCSP/CRL
  istekleri **tek** KamuSM host'una (tek route) gittiğinden pod başına yalnızca
  **2 eşzamanlı** revocation fetch yapılabiliyor; havuz dolunca sonraki Tomcat
  thread'leri bağlantı için **60 saniye** bloke kalıyordu. Bu thread'ler saatler
  içinde birikip tüm Tomcat worker havuzunu kilitliyor ve istemciler timeout
  alıyordu (kademeli brownout, self-heal yok).

  [`RevocationServicesConfiguration.applyTimeouts`](src/main/java/io/mersel/dss/verify/api/config/RevocationServicesConfiguration.java)
  artık connect + socket timeout'a ek olarak şunları da override ediyor:
  `connection-request-timeout=3s` (60s yerine — havuz açlığında 60sn asılmak
  yerine hızlı fail eder, thread serbest kalır ve retry/fallback devreye girer),
  `maxPerRoute=50`, `maxTotal=200`. Hepsi `REVOCATION_HTTP_*` env var'larıyla
  ayarlanabilir. **Revocation denetim mantığı değişmedi**; yalnızca tıkanmaya yol
  açan HTTP altyapısı sağlamlaştırıldı — veri gerçekten alınamadığında strict
  policy yine `INDETERMINATE/NO_REVOCATION_DATA` döndürür.

- **CRL cache için ayrı (daha küçük) kapasite** —
  CRL token'ları MB seviyesine ulaşabildiğinden OCSP ile aynı 10.000'lik cache
  cap'ini paylaşmaları heap amplifikasyonu riski taşıyordu. Yeni
  `verification.revocation.crl.cache.max-size` (default 256,
  `REVOCATION_CRL_CACHE_MAX_SIZE`) CRL cache'ini ayrı sınırlar. CRL cache
  anahtarı **bilinçli olarak** sertifika bazında bırakıldı; `CRLToken`
  sertifikaya özgü iptal durumu taşıdığından issuer bazlı paylaşım yanlış sonuç
  üretirdi.

### Added
- **Kapsamlı domain (iş) metrikleri — `VerificationMetrics`.**
  Yeni [`VerificationMetrics`](src/main/java/io/mersel/dss/verify/api/metrics/VerificationMetrics.java)
  bileşeni, doğrulama akışının her aşamasını ölçen null-safe bir Micrometer
  sarmalayıcısıdır (MeterRegistry yoksa sessizce devre dışı kalır). Eklenen
  başlıca metrikler:
  - `mdss_verification_duration_seconds` — uçtan uca istek sonuçlanma süresi
    (`type`/`level`/`result` etiketli, percentile histogram + SLO bucket'ları)
  - `mdss_verification_stage_duration_seconds` — aşama bazlı kırılım
    (`read_input → build_validator → dss_validate → parse_result`); "doğrulama
    neden yavaş?" sorusunun cevabı
  - `mdss_verification_errors_total` — exception (parse/IO/altyapı) sayacı
  - `mdss_signature_results_total` — imza başına `indication`/`sub_indication`
    dağılımı (kök neden analizi)
  - `mdss_timestamp_duration_seconds` — RFC 3161 zaman damgası doğrulama süresi
  - `mdss_revocation_fetch_duration_seconds` — OCSP/CRL fetch hız+latency
    (`type`/`outcome` etiketli)
  - `mdss_revocation_retry_total` — retry olayları (`retried`/`recovered`/`exhausted`)
  - `mdss_aia_fetch_duration_seconds` — AIA (ara CA) fetch süresi
  - `mdss_trusted_root_refresh_total`, `mdss_trusted_root_certificates`,
    `mdss_trusted_root_last_success_timestamp_seconds` — güven deposu sağlığı
  - `mdss_notification_dispatch_total` — bildirim kanalı (webhook/slack) sonuçları

  İlgili akışlar enstrümante edildi:
  [`AdvancedSignatureVerificationService`](src/main/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationService.java),
  [`AdvancedTimestampVerificationService`](src/main/java/io/mersel/dss/verify/api/services/timestamp/AdvancedTimestampVerificationService.java),
  [`LoggingCachingOCSPSource`](src/main/java/io/mersel/dss/verify/api/services/revocation/LoggingCachingOCSPSource.java) /
  [`LoggingCachingCRLSource`](src/main/java/io/mersel/dss/verify/api/services/revocation/LoggingCachingCRLSource.java),
  [`RetryExecutor`](src/main/java/io/mersel/dss/verify/api/services/revocation/RetryExecutor.java),
  [`NormalizingCachingAiaDataLoader`](src/main/java/io/mersel/dss/verify/api/services/aia/NormalizingCachingAiaDataLoader.java),
  [`KamusmRootCertificateService`](src/main/java/io/mersel/dss/verify/api/services/certificate/KamusmRootCertificateService.java),
  [`InvalidSignatureNotifier`](src/main/java/io/mersel/dss/verify/api/services/notification/InvalidSignatureNotifier.java).

- **Kubernetes readiness HealthIndicator'ları (kademeli çökmeye karşı self-heal).**
  Yalnız `readiness` grubuna eklenen iki gösterge (liveness'a DEĞİL — geçici
  problem pod'u öldürmemeli, yalnız trafikten çekmeli):
  - [`ThreadPoolSaturationHealthIndicator`](src/main/java/io/mersel/dss/verify/api/health/ThreadPoolSaturationHealthIndicator.java)
    (`verifierThreadPool`) — `tomcat.threads.busy/max` eşiği (default %95,
    `verification.health.thread-pool-saturation-threshold`) aşılınca
    `OUT_OF_SERVICE` döner; doygun pod load balancer'dan düşer, yük sağlıklı
    pod'lara kayar, yük azalınca pod kendiliğinden tekrar hazır olur.
  - [`TrustedRootHealthIndicator`](src/main/java/io/mersel/dss/verify/api/health/TrustedRootHealthIndicator.java)
    (`trustedRootStore`) — güven deposu boşsa pod hazır değil (güvenlik ağı).
  Probe'lar `management.endpoint.health.probes.enabled=true` ile aktif;
  `/actuator/health/readiness` ve `/actuator/health/liveness` kullanılabilir.

- **Mersel DSS Verify API Grafana dashboard'u (otomatik provision).**
  Yeni [`mersel-dss-verify-api.json`](devops/monitoring/grafana/dashboards/mersel-dss-verify-api.json):
  SLO/özet, istek hacmi & sonuç dağılımı, latency (p50/p95/p99 + heatmap +
  aşama kırılımı), kök neden (`sub_indication`), bağımlılıklar (OCSP/CRL/AIA
  fetch + retry + cache hit-rate + güven deposu) ve JVM/runtime bölümleri.
  Docker Compose'da `Verify API` klasörü altında elle import gerektirmeden gelir.

- **Yeni Prometheus alert'leri** —
  [`alerts.yml`](devops/monitoring/prometheus/alerts.yml): `HighVerificationFailureRate`,
  `HighVerificationErrorRate`, `HighVerificationLatencyP95`,
  `HighRevocationFetchErrorRate`, `HighTomcatThreadSaturation`,
  `TrustedRootRefreshStale`, `TrustedRootStoreEmpty`.

### Changed
- **Prometheus `application` etiketi tutarlılığı** —
  [`prometheus.yml`](devops/monitoring/prometheus/prometheus.yml)'deki statik
  `application: 'verify-api'` scrape etiketi kaldırıldı; uygulamanın kendi
  `application="mersel-dss-verify-api"` (Micrometer/`spring.application.name`)
  etiketi tek doğruluk kaynağıdır. Statik etiket `honor_labels=false` altında
  uygulamanın etiketini `exported_application`'a gölgeliyordu. Ayrıca JSON dönen
  `/actuator/health`'ı Prometheus text formatı sanıp sürekli parse hatası veren
  `verify-api-health` scrape job'ı kaldırıldı.
- **Micrometer histogram/SLO konfigürasyonu** —
  [`application.properties`](src/main/resources/application.properties)'e HTTP ve
  domain timer'ları için percentile-histogram + SLO bucket tanımları eklendi;
  Grafana p95/p99, heatmap ve Apdex panelleri ile alert eşiklerini besler.
- **Monitoring dokümantasyonu güncellendi** —
  [`devops/monitoring/README.md`](devops/monitoring/README.md) ve
  [dashboard README](devops/monitoring/grafana/dashboards/README.md): gerçek
  metrik isimleriyle PromQL örnekleri, güncel alert tablosu, connection pool
  tuning ve Kubernetes probe rehberi.

## [1.0.3] - 2026-06-09

### Fixed
- **Geçerli RFC 3161 zaman damgaları artık `VALID` doğrulanıyor (false-negative fix)** —
  `/api/v1/verify/timestamp` endpoint'i, çıplak `TimeStampToken` (CMS `SignedData`;
  `.tsq`/`.tst`) biçiminde gelen zaman damgalarını her zaman geçersiz sayıyordu.
  Sebep [`AdvancedTimestampVerificationService.verifyTimestampIntegrity`](src/main/java/io/mersel/dss/verify/api/services/timestamp/AdvancedTimestampVerificationService.java)
  içindeki `new TimeStampResponse(bytes)` çağrısıydı: bu kurucu her girdinin tam
  bir `TimeStampResp` (`PKIStatusInfo` + token) olmasını bekler, çıplak token'da
  ASN.1 parse hatasıyla patlar ve **"Zaman damgası bütünlüğü bozulmuş - imza
  doğrulaması başarısız"** hatasıyla sonuç `INVALID` dönerdi. Üretilen çıktının
  kriptografik olarak sağlam olmasına rağmen (TÜBİTAK/KamuSM TSA'larının yaygın
  çıktı biçimi) doğrulama başarısızdı.

  Artık ham bayt dizisi önce çıplak `TimeStampToken`, olmazsa tam
  `TimeStampResponse` (`.tsr`) olarak parse edilip token'ın **gömülü TSA
  sertifikasıyla** RFC 3161 imzası gerçekten doğrulanıyor
  (`JcaSimpleSignerInfoVerifierBuilder`). Bu hem false-negative'i giderir hem de
  her iki çıktı biçimini destekler; imzası kurcalanmış token'lar yine `INVALID`
  döner (bozuk yapı `INVALID_FORMAT`, kırık imza "bütünlüğü bozulmuş").

- **TSA sertifikası güvenilir KamuSM köküne artık zincirlenebiliyor** —
  Eski güven kontrolü ([`KamusmRootCertificateService.isTrusted`](src/main/java/io/mersel/dss/verify/api/services/certificate/KamusmRootCertificateService.java))
  yalnızca **birebir üyelik** bakıyordu (`trustedCertificateSource.getCertificates().contains(cert)`).
  Timestamp token'ı genelde yalnızca TSA *leaf* sertifikasını taşır; güven
  deposunda ise KamuSM *kök* sertifikaları bulunur. Bu yüzden geçerli KamuSM TSA
  sertifikaları bile **"TSA sertifikası güvenilir bir root'a zincirlenemiyor"**
  uyarısı alıyordu (XAdES tarafı DSS `CertificateVerifier` ile bu zinciri zaten
  otomatik kuruyordu — RFC 3161 yolunda eksikti).

  Yeni [`KamusmRootCertificateService.isChainTrusted(CertificateToken, List)`](src/main/java/io/mersel/dss/verify/api/services/certificate/KamusmRootCertificateService.java)
  metodu, leaf → issuer(kök) zincirini token içindeki sertifikalar + KamuSM güven
  deposu üzerinden imza doğrulamasıyla kuruyor (XAdES davranışının RFC 3161
  karşılığı). Sonuç `tsaCertificate.trusted` alanına da yansıtılıyor.

### Changed
- **Timestamp doğrulamada TSA issuer'ı güven deposundan çözülüyor; revocation
  artık çalışıyor** — KamuSM TSA token'ları issuer (kök) sertifikayı gömmediği
  için issuer yalnızca token içinde aranıyor, bulunamayınca revocation komple
  atlanıyordu ("issuer bulunamadı; revocation atlandı" uyarısı). Yeni
  `resolveIssuerCertificate(...)`, issuer'ı token'da bulamazsa güven deposundaki
  KamuSM köklerinden çözüyor; böylece TSA leaf için CRL/OCSP iptal kontrolü
  yapılabiliyor ve `tsaCertificate.revocation` alanı doluyor.
- **`tsaCertificate.valid` alanı tutarlı set ediliyor** — [`CertificateInfoExtractor`](src/main/java/io/mersel/dss/verify/api/services/util/CertificateInfoExtractor.java)
  bu alanı set etmediği için primitive default `false` kalıyor, sertifika
  güvenilir/geçerli olsa bile `trusted: true` iken `valid: false` gibi tutarsız
  görünüyordu. Artık tüm kontroller sonrası `valid = trusted && !expired && !revoked`
  olarak hesaplanıyor.

> Not: Bu sürümdeki değişiklikler **yalnızca zaman damgası (RFC 3161) doğrulama
> akışını** etkiler ([`TimestampVerificationService`](src/main/java/io/mersel/dss/verify/api/services/timestamp/TimestampVerificationService.java)
> ve [`AdvancedTimestampVerificationService`](src/main/java/io/mersel/dss/verify/api/services/timestamp/AdvancedTimestampVerificationService.java)).
> `KamusmRootCertificateService`'e yalnızca **yeni** `isChainTrusted` metodu
> eklendi; mevcut `isTrusted` ve diğer metotlar değişmedi. XAdES/PAdES/CAdES imza
> doğrulama yolu DSS'in kendi `CertificateWrapper.isTrusted()` (DiagnosticData)
> değerlendirmesini kullandığından bu değişikliklerden **etkilenmez**.

## [1.0.2] - 2026-06-08

### Fixed
- **SHA1 özet algoritması kullanan mali mühür imzaları artık doğrulanabiliyor**
  ([#3](https://github.com/mersel-dss/mersel-dss-verifier-api-java/issues/3)) —
  Bazı mali mühür imzalarında `SignedProperties` referansı ve `CertDigest`
  kısımlarında SHA1 özet algoritması kullanılmaktadır. `AcceptableDigestAlgo`
  beyaz listesinde SHA1 bulunmaması ve `AlgoExpirationDate`'te 2012-08-01
  tarihiyle geçersiz sayılması, DSS'in `CRYPTO_CONSTRAINTS_FAILURE_NO_POE`
  hatasıyla imzayı reddetmesine sebep oluyordu.

  Her iki üretim policy dosyasına (`kamusm-signer-strict-constraint.xml`,
  `kamusm-strict-constraint.xml`) SHA1 `AcceptableDigestAlgo` listesine
  eklendi ve `AlgoExpirationDate`'ten kaldırıldı. İmza algoritması
  (SignatureMethod) SHA256 olan, yalnızca referans/CertDigest özetinde
  SHA1 kullanan belgeler artık başarılı şekilde doğrulanmaktadır.

## [1.0.1] - 2026-06-05

## [1.0.0] - 2026-05-28

### Fixed
- **🐞 Tolerance gate v2.0/v2.1 — Cryptographic re-validation katmanı
  tasarım hatasıydı; v2.2'de tamamen kaldırıldı (regression fix)** —
  Gate v2.0 + v2.1, KamuSM/GİB legacy XAdES Type URI suppression'ına
  bir 8. koşul olarak "cryptographic re-validation" eklemişti
  ([`AdvancedSignatureVerificationService.attemptCryptographicReValidation`](src/main/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationService.java)
  + [`LegacyTurkishXadesTypeUriDetector.normalizeTypeUri`](src/main/java/io/mersel/dss/verify/api/services/util/LegacyTurkishXadesTypeUriDetector.java)).
  Mantık: allow-list onayından sonra detector yanlış-yazılmış Type URI'yi
  standart varyantla değiştirir, XML yeniden DSS'e verilir; yeni verdict
  `TOTAL_PASSED` ise "kanıt-bazlı onay" sayılır.

  **Tasarım hatası**: `<ds:Reference Type="...">` attribute değeri
  `<ds:SignedInfo>` bloğunda yer alır ve imza kapsamındadır;
  `SignatureValue = sign(canonicalize(SignedInfo))`. Byte stream'inde
  Type attribute'sini değiştirmek canonical SignedInfo byte dizisini
  değiştirir, dolayısıyla mevcut SignatureValue artık geçerli değildir
  ve DSS pipeline `INDETERMINATE / SIG_CRYPTO_FAILURE` döner. Gerçek
  P1 (`.xsd` varyantı) ve P2 (`v1.3.2#`, `v1.4.1#` versiyonlu varyant)
  vakalarda re-validation **her zaman patlardı**; tek "başarılı" senaryo
  birim testlerin mock'ladığı `ReValidationResult("PASSED")` çağrısıydı.
  Mock-driven yanılgı tipik vakası: production-grade test eksikti,
  hata gerçek XML üzerinden ancak son kullanıcı raporuyla yakalandı.

  **Etki**: Gate v2.0/v2.1 production'a girdiği andan itibaren tüm
  KamuSM/GİB P1/P2 imzaları (yani **yaygın yerleşik senaryo**)
  tolerance gate v2'ye girdiklerinde re-validation katmanında
  `SIG_CRYPTO_FAILURE` alıp **suppression reddedilmiş** olarak
  raporlanıyordu — kullanıcılar daha önce VALID gördükleri Mali Mühür
  imzaları aniden INVALID alıyorlardı. Önceki sürümlerde (gate v1.x)
  allow-list mantığı tek başına yeterliydi, bu vakalar VALID
  raporlanıyordu.

  **Fix**: Katman ve ona bağlı tüm artefakt'lar silindi:
  - `AdvancedSignatureVerificationService`:
    - `attemptCryptographicReValidation` metodu
    - `ReValidationContext` ve `ReValidationResult` inner class'ları
    - `recordReValidationDuration` helper'ı
    - `METRIC_TOLERANCE_REVALIDATION_SECONDS` constant'ı
    - `bumpToleranceApplied(String reValidationVerdict)` →
      `bumpToleranceApplied()` (parametresiz)
    - `evaluateTrLegacyXadesTolerance(... ReValidationContext ctx)` →
      `(... byte[] originalXmlBytes)` (sadece SHA-256/size hesaplaması için)
    - Class-level Javadoc'taki Layer 3 atıfları "tasarım hatası" notuyla
      değiştirildi
    - `TOLERANCE_GATE_VERSION = "v2.1"` → `"v2.2"` (allow-list-only)
  - `LegacyTurkishXadesTypeUriDetector`:
    - `normalizeTypeUri` metodu
    - `replaceAllTypeAttrValue` helper'ı
    - `CANONICAL_SIGNED_PROPERTIES_TYPE_URI` constant'ı
  - `AppliedSuppression` (model):
    - `reValidationVerdict` alanı + getter/setter
    - Audit constructor 15-args → 14-args
  - `VerificationConfiguration`:
    - `trLegacyXadesReValidationEnabled` field/property/getter/setter
    - `trLegacyXadesReValidationFailClosed` field/property/getter/setter
  - `application.properties`:
    - `verification.tr-legacy-xades-re-validation-enabled`
    - `verification.tr-legacy-xades-re-validation-fail-closed`
    - Yerine "v2.2'de kaldırıldı" açıklayıcı yorum bloğu
  - `devops/docker/docker-compose.yml`:
    - `TR_LEGACY_XADES_RE_VALIDATION` env var
  - `devops/monitoring/prometheus/alerts.yml`:
    - `MdssToleranceReValidationErrorRate` alarm'ı
    - `MdssToleranceReValidationLatencyHigh` alarm'ı
    - `mdss_tolerance_applied_total` metric'inden `re_validation` label
  - Testler:
    - `AdvancedSignatureVerificationServiceReValidationFailClosedTest`
      tamamen silindi
    - `LegacyTurkishXadesTypeUriDetectorNormalizationTest` tamamen silindi
    - `AppliedSuppressionAuditMetadataTest` 14-args constructor'a güncellendi
  - Dokümantasyon:
    - [`MDSS-XADES-LEGACY-TR-TYPE-URI.md`](docs/suppressions/MDSS-XADES-LEGACY-TR-TYPE-URI.md):
      "Gate v2.2 — allow-list-only" başlığı, 8 koşul → 7 koşul, tarihsel
      not blokları, audit JSON örnekleri, metric/alarm tabloları,
      FAQ + changelog girişleri

  **Backward compatibility**: Eski JSON kayıtlarında `reValidationVerdict`
  alanı veya `evidence.expectedTypeUri` görülürse Jackson bunları
  sessizce yok sayar (unknown field). Eski env var'lar
  (`TR_LEGACY_XADES_RE_VALIDATION`, `TR_LEGACY_XADES_RE_VALIDATION_FAIL_CLOSED`)
  Spring Boot tarafından sessizce ignore edilir.

  **Gate v2.2 (mevcut) — Allow-list-only mantık**: 7 katmanlı süzgeç
  (config + indication + subIndication + signatureIntact + signatureValid
  + observedFailureKeys ⊆ allow-list + pattern eşleşmesi) tek başına
  yeterli güveni sağlar. KeyUsage / chain / revocation freshness /
  policy hash gibi tüm gerçek FAIL'leri yakalar — `BBB_SAV_ISQPMDOSPP`
  dışında **herhangi** bir FAIL key gate'i kapatır.

  **Regresyon kanıtı**: 397 test PASS (önceden 418'di; ~21 test
  re-validation/normalization mock'larına dayanıyordu, silindi).
  End-to-end kanıt: `20e854a3-1cf2-43db-a103-48d9c173d141.xml` (3 günlük
  KamuSM Mali Mühür receipt-advice imzası, Type URI =
  `http://uri.etsi.org/01903/v1.3.2#SignedProperties` — P2 patolojisi)
  v0.4.2 build'inde gate v2.0/v2.1 ile INVALID dönüyordu; v2.2 ile
  `valid:true`, `gateVersion:"v2.2"`, audit kaydında temiz allow-list
  kanıtıyla VALID dönüyor.

- **🐛 Triple Validation Bug — `SignatureVerificationService` aynı dokümanı
  3 kez DSS pipeline'ından geçiriyordu** —
  [`SignatureVerificationService.verifySignature`](src/main/java/io/mersel/dss/verify/api/services/verification/SignatureVerificationService.java)
  içinde `validator.validateDocument()` üç ayrı yerden çağrılıyordu:
  ana akış (line 125), `populateSignatureInfo` içinde sertifika bilgisi
  almak için (line 283), `determineSignatureType` içinde imza formatı
  almak için (line 374). Her çağrı **DSS pipeline'ın tamamını** yeniden
  koşturuyordu (BBB + AdES + LTV/LTA + OCSP/CRL fetch dahil) —
  performans olarak 3x maliyet, ayrıca **tutarlılık riski**: OCSP
  responder farklı saniyede farklı cevap verebilir, `BestSignatureTime`
  hesaplaması saniye-seviyesi varyasyon gösterebilir, KeyUsage gibi
  constraint'lerin verdict'i değişebilir (race-condition'a açık).

  **Etki**: Bu service şu an hiçbir controller'a bağlı değil (prod
  traffic'i `AdvancedSignatureVerificationService` taşıyor, o
  doğru kalıpta yazılmış). Ancak future endpoint'ler (lite endpoint,
  batch API) burayı çağırdığı an aktif olacaktı; ayrıca kod organizasyonu
  olarak yanlış kalıp (copy-paste tehlikesi) idi.

  **Fix**: `Reports` nesnesini ana method'da bir kez alıp
  `parseVerificationResult(Reports reports, VerificationLevel level)`
  method'una parametre olarak iletiyoruz. Downstream yardımcılar
  (`populateSignatureInfo`, `determineSignatureType`, `createValidationDetails`)
  bu tek nesneden okur. DSS pipeline tek seferde koşar — Single-Validation
  Contract. Sertifika bilgisi artık `reports.getDiagnosticData()` ile
  daha önce build edilmiş DiagnosticData üzerinden çekiliyor; imza tipi
  daha önce alınmış `SimpleReport` üzerinden okunuyor.

  **Regresyon kanıtı**:
  [`SignatureVerificationServiceSingleValidationTest`](src/test/java/io/mersel/dss/verify/api/services/verification/SignatureVerificationServiceSingleValidationTest.java)
  6 senaryoda kontratı kilitler:
  1. Happy path tek imza — `getDiagnosticData()` tam **1 kez** (önceden
     2 kez idi: bir `populateSignatureInfo`, bir `determineSignatureType`).
  2. Çoklu imza (3 sig) — `getDiagnosticData()` tam N kez (her signature
     loop iterasyonunda bir kez, ek pipeline tetikleme YOK).
  3. COMPREHENSIVE seviye — `createValidationDetails` ek
     `getDiagnosticData()` tetiklemez.
  4. İmza bulunmayan doküman — `getDiagnosticData()` **never** (early
     return).
  5. InOrder — SimpleReport önce, DiagnosticData sonra (kanonik sıra).
  6. `determineSignatureType` SimpleReport'tan okuma — pipeline yeniden
     tetiklenmez.

  Yarın biri tekrar `validator.validateDocument()` çağrısı sızdırırsa
  veya bir ek `reports.getDiagnosticData()` cycle'ı eklerse bu testler
  patlar.

### Security
- **🔒 Crypto-modern policy hardening — `kamusm-signer-strict` ve
  `kamusm-strict` profillerinde 4 üretim seviyesi sıkılaştırma
  (BREAKING)** — Her iki üretim policy XML'inde aşağıdaki dört kural
  değiştirildi; profil ETSI EN 319 102-1 / SOG-IS 2026+ paritesi ile
  uyumlu hale getirildi. Mevcut KamuSM Mali Mühür sertifikaları
  (RSA-2048, SHA-256) etkilenmez; etkilenen senaryolar üretim
  ortamında zaten istenmeyen vakalar.

  | Constraint | Önceki | Yeni | Niçin |
  |---|---|---|---|
  | `AcceptableDigestAlgo` | `MD5`, `SHA1` listede | İkisi de silindi | MD5 (2004-08-01) ve SHA1 (2012-08-01) tarihsel olarak çoktan kırık. `AcceptableDigestAlgo`'da kalmak "yarın 1 satır config ile yeniden açılabilir" kapısı bırakıyordu. `AlgoExpirationDate` altındaki entries forensic için korunur — pratikte unreachable. |
  | `MiniPublicKeySize` (RSA, RSASSA-PSS) | `786` bit | `2048` bit | `786` typo olası, kuralın gerçek niyeti 768 idi — her iki değer de 1990'lar standardı. NIST SP 800-57 ≥ 2030 yönelimi 3072 bit; 2048 bugün kabul edilen minimum. KamuSM Mali Mühür default'u zaten 2048. |
  | `RevocationFreshness` (signer, counter-sig signer) | `IGNORE` | `FAIL` `Unit=HOURS` `Value=24` | IGNORE = "1 yıllık bayat CRL bile geçer". KamuSM OCSP real-time, CRL 7 günlük ritim; 24h üst sınır eIDAS-QES paralelidir. Stale revocation ile iptal edilmiş sertifika tolere edilemez. |
  | `RevocationFreshness` (TSA signer) | `IGNORE` | `WARN` `Unit=HOURS` `Value=168` | TSA CRL haftalık ritimle yenilenir, iptal nadirdir. 7 gün operasyonel pencerede tipik TSA ritmi ile uyumlu, bayat veri uyarısı için yeterli ufuk. CA/intermediate katmanlarında freshness IGNORE kalır (bakım pencereleri yanlış pozitif yaratmasın). |
  | `PolicyHashMatch` | `WARN` | `FAIL` | İmza bir signature policy referansı taşıyorsa hash imza zamanında ne idiyse o olmalı. WARN, "policy değiştirildi ama imza eski hash'le bağlı" durumunu sessize alır — eIDAS-QES non-repudiation iddiası bu kontrol ile ayakta durur. |

  **Operasyonel etki**: Her dört kural da modern KamuSM toolchain'i ile
  uyumlu. Etkilenebilecek senaryolar:
  1. Üreteç MD5/SHA1 hash kullanan eski (2010 öncesi) e-faturalar →
     `INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE` (önceden de
     `AlgoExpirationDate` tarafından reddedilebiliyordu, fark
     tutarsızlığın kapatılması).
  2. RSA < 2048 bit eski test sertifikalarıyla imzalanmış belgeler →
     `CRYPTO_CONSTRAINTS_FAILURE`. KamuSM prod sertifikaları zaten
     RSA-2048+.
  3. CRL/OCSP altyapısı 24h+ kesintiye uğramışken imzalanmış belgeler
     → revocation kontrolü `INDETERMINATE`. Bu vakada manuel inceleme
     ve gerekirse profil downgrade ile çözülür.
  4. KamuSM/GİB resmi signature policy'sini deklare eden imzalar hash
     uyumsuzluğunda artık FAIL — policy dokümanı sabit hash ile
     yayınlandığı için bu pratikte saldırı tespiti.

  **Geriye dönüş**: Profili `dss.policy.profile=legacy-historic` veya
  özel `dss.policy.path=file:/path/to/custom.xml` ile override mümkün.
  Bu sıkılaştırmalar 2026'da default prod seviyesidir; tarihsel
  belge arşivlerini doğrulamak için ayrı bir profil kurmak makuldür.

- **🛡️ Legacy-TR XAdES suppression gate v2.1 — Re-validation ERROR
  fail-closed (safe-by-default hardening)** — Cryptographic re-validation
  katmanı (gate v2 katman 3) Java exception atarsa (örn. DSS pipeline'ında
  `NullPointerException`, `IOException`, JAXB hatası, `OutOfMemoryError`,
  `ConcurrentModificationException`) gate v2.0'da **konservatif olarak yine
  tolere ediyordu** (fail-open) — "operatör log'a bakıp inceleyebilir"
  semantiği. v2.1 bu davranışı **fail-closed**'a çevirdi (safe-by-default):
  re-validation exception atarsa tolerance **reddedilir**, DSS'in orijinal
  `INDETERMINATE/SIG_CONSTRAINTS_FAILURE` verdict'i korunur.

  **Niçin değişti?** Re-validation exception atması transient bir hata
  DEĞİLDİR — DSS upgrade regresyonu, classpath uyumsuzluğu, memory
  pressure gibi operasyonel inceleme gerektiren senaryoları işaret eder.
  ETSI EN 319 102-1 ruhuna uygun olarak "kanıt yoksa kabul etme" prensibi
  uygulanır. Bu tip belirsiz durumlarda imzayı tolere etmek yerine
  reddetmek güvenli default.

  **Operatör escape hatch**: Eski v2.0 davranışını isteyenler explicit
  olarak `verification.tr-legacy-xades-re-validation-fail-closed=false`
  (env `TR_LEGACY_XADES_RE_VALIDATION_FAIL_CLOSED=false`) set edebilir;
  startup log'unda fail-open seçimi uyarısı görünür, audit log'da
  `reValidationVerdict = "ERROR:<ClassName>"` kalır. Bu yalnız DSS
  upgrade regresyonu sırasında geçici iş sürekliliği için önerilir,
  production default için ASLA.

  **Metric & alarm**: `mdss_tolerance_rejected_total{reason="re_validation_error"}`
  metric artık fiilen artar (önceden `applied_total` artıyordu).
  Alertmanager `MdssToleranceReValidationErrorRate` alarmı sustained
  >10% ERROR rate için zaten kuruluydu — kuralın gerçek aksiyonu artık
  fail-closed reddetme. Audit gate versionu `v2.0 → v2.1` bump edildi;
  eski v2.0 kayıtları tarihsel forensic için orijinal sürümleriyle
  dokunulmaz kalır.

  9 yeni unit test
  ([`AdvancedSignatureVerificationServiceReValidationFailClosedTest`](src/test/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationServiceReValidationFailClosedTest.java))
  davranışı sabitler: fail-closed default kontratı, gate version v2.1,
  ERROR + fail-closed → null (6 farklı exception sınıfı), ERROR +
  fail-open → AppliedSuppression with ERROR verdict, PASSED happy-path
  her iki flag'le de tolerate eder, FAILED her iki flag'le de reject
  eder (re-validation kanıt-bazlı katmanın değişmez davranışı), DISABLED
  (re-val kapalı) durumunda fail-closed flag etkisiz.

- **`SigningCertificate.KeyUsage` artık FAIL — şifreleme sertifikasıyla
  imzalama vakası kapatıldı (BREAKING)** — Hem `kamusm-signer-strict-constraint.xml`
  (default) hem `kamusm-strict-constraint.xml` profilinde imzacı sertifika
  KeyUsage kontrolü Level=`WARN`'dan Level=`FAIL`'e yükseltildi; kabul edilen
  bit kümesi `nonRepudiation` VEYA `digitalSignature` (DSS bunu OR olarak
  değerlendirir, yani EN AZ BİRİ varsa OK). Aynı değişiklik
  `CounterSignatureConstraints.SigningCertificate.KeyUsage` için de yapıldı —
  sayaç imzalar ana imzacıyla aynı QC kurallarına tabi.

  **Operasyonel etki**: KamuSM Mali Mühür ekosisteminde kurumlara iki ayrı
  sertifika veriliyor — imzalama (`KeyUsage = digitalSignature` ve/veya
  `nonRepudiation`) ve şifreleme (`KeyUsage = keyEncipherment + keyAgreement`,
  `EKU = TLS Web Client Authentication`). Bazı imzalama araçları yanlışlıkla
  ikincisini XML imzasında kullanıyor; üretimde
  `99967f00-1cef-467c-99d2-65e29c7dfb68.xml` vakası bu durumu gösterdi.
  Önceki WARN konfigürasyonunda DSS bu hatayı yalnızca uyarıya düşürüyor ve
  imza kalan koşullar geçtiği için VALID görünebiliyordu; TÜBİTAK
  doğrulayıcısı ise QC kuralı gereği FAIL veriyordu. Yeni FAIL seviyesi iki
  doğrulayıcının verdict'ini paralel hâle getirir.

  **Kimleri etkiler?** Şifreleme amaçlı verilmiş Mali Mühür sertifikalarıyla
  imzalanmış e-Belge'ler (e-Fatura, e-İrsaliye, ReceiptAdvice vb.) bu
  hardening sonrası `INDETERMINATE`/`INVALID` olarak raporlanır. CA
  Certificate'in `keyCertSign` kontrolü zaten FAIL'di; o değişmedi.

- **🛡️ Legacy-TR XAdES suppression gate v2.0 — Universal Allow-List
  (security hardening, gizli açık kapatıldı)** —
  `MDSS-XADES-LEGACY-TR-TYPE-URI` toleransı gate v1.x'te yalnız BBB SAV
  beyaz-listesi (`isOnlyBbbSavFailureMessageDigestOrSignedProperties`) ve
  XCV defense-in-depth (`hasAnyBbbXcvFailure`) helper'larıyla çalışıyordu.
  **FC/ISC/VCI/CV/PSV blokları kontrol edilmiyordu** — saldırgan
  **hash mismatch (CV blok `BBB_CV_IRDOI`) yaratıp** üzerine legacy Type URI
  yazım hatası eklerse, gate kapanmıyor ve manipüle edilmiş içerik
  yanlışlıkla VALID görünebiliyordu. Gate v2 bu açığı kapatır:

  - **Universal Allow-List**: Yeni helper
    [`collectAllBbbFailureKeys`](src/main/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationService.java)
    DSS BBB pipeline'ındaki TÜM blokları (FC/ISC/VCI/CV/SAV/XCV-top/SubXCV/PSV)
    tek noktada gezer; gözlenen `NOT_OK` constraint key set'i
    `ALLOWED_TOLERANCE_FAILURE_KEYS = {BBB_SAV_ISQPMDOSPP}`'nin alt-kümesi
    olmalıdır. Tek izinli key bu; herhangi başka bir blokta tek bir FAIL bile
    gate'i kapatır. Eski `isOnlyBbbSavFailureMessageDigestOrSignedProperties`
    ve `hasAnyBbbXcvFailure` helper'ları silindi (artık tek bir whitelist
    mantığıyla kapsanıyor).
  - **SubIndication EnumSet** (taxonomy white-list lock):
    `ALLOWED_TOLERANCE_SUB_INDICATIONS = EnumSet.of(SIG_CONSTRAINTS_FAILURE)`.
    DSS yarın yeni SubIndication eklerse default tolere edilmez. Asla bypass
    edilmeyen örnekler: `HASH_FAILURE`, `FORMAT_FAILURE`,
    `CHAIN_CONSTRAINTS_FAILURE`, `CRYPTO_CONSTRAINTS_FAILURE`, `EXPIRED`,
    `REVOKED`, `NO_POE`.
  - **Cryptographic re-validation** (kanıt-bazlı üçüncü katman): Allow-list
    onayından sonra yeni
    [`LegacyTurkishXadesTypeUriDetector.normalizeTypeUri`](src/main/java/io/mersel/dss/verify/api/services/util/LegacyTurkishXadesTypeUriDetector.java)
    ile Type URI standart varyantla
    (`http://uri.etsi.org/01903#SignedProperties`) değiştirilip XML aynı
    CertificateVerifier + policy + detached content konfigürasyonuyla DSS'e
    yeniden verilir. Yeni verdict `TOTAL_PASSED` değilse tolerance reddedilir
    — yapılan tek değişiklik Type URI olsa bile başka bir gizli problem
    yakalanır. Tipik ek maliyet ~150–250ms (yalnız suppression
    candidate'ları için). Default açık; config flag
    `verification.tr-legacy-xades-re-validation-enabled` (ENV
    `TR_LEGACY_XADES_RE_VALIDATION`).
  - **Forensic audit metadata**:
    [`AppliedSuppression`](src/main/java/io/mersel/dss/verify/api/models/AppliedSuppression.java)
    model'ine 6 yeni alan eklendi: `gateVersion` (`v2.0`),
    `allowedFailureKeys`, `observedFailureKeys`, `documentSha256`,
    `documentSizeBytes`, `reValidationVerdict`
    (`PASSED`/`DISABLED`/`ERROR:…`). Backward compatible — eski 8-args
    constructor null bırakır; yeni 14-args constructor forensic alanları
    doldurur. Set'ler defensive copy + `Collections.unmodifiableSet` ile
    audit kaydının kirletilmesi engellenir.
  - **Prometheus telemetry**: 3 metric ailesi MeterRegistry'e yazılır
    (best-effort; null güvenli):
    - `mdss_tolerance_applied_total{code,gate_version,re_validation}`
    - `mdss_tolerance_rejected_total{code,gate_version,reason}` (10 farklı
      `reason` label'ı: `indication_not_indeterminate`,
      `sub_indication_not_allowed`, `unallowed_failure_key`, vb.)
    - `mdss_tolerance_revalidation_seconds` (Timer)
  - **Alertmanager kuralları** (`devops/monitoring/prometheus/alerts.yml`):
    `MdssToleranceUsageSpike`, `MdssToleranceReValidationErrorRate`,
    `MdssToleranceReValidationLatencyHigh`, `MdssToleranceRejectionRateHigh`.

  Detaylar: [docs/suppressions/MDSS-XADES-LEGACY-TR-TYPE-URI.md](docs/suppressions/MDSS-XADES-LEGACY-TR-TYPE-URI.md).

### Added
- **DSS i18n locale konfigürasyonu — Türkçe artık varsayılan dil
  (TRUSTED_SERVICE_STATUS dahil tüm BBB mesajları)** — DSS validation
  pipeline'ı tüm BBB constraint mesajlarını
  (`BBB_XCV_ISCGKU`, `TRUSTED_SERVICE_STATUS`, `QUAL_HAS_GRANTED`, vb.)
  artık varsayılan olarak **Türkçe** doldurur. Yapı:
  - **Yeni property**: `verification.i18n-locale` (env var
    `VERIFICATION_I18N_LOCALE`); default `tr`. Geçerli değerler herhangi
    bir BCP-47 tag (`tr`, `en`, `en-US`, `fr`, `tr-TR`, ...).
  - **Yeni Spring config**:
    [`I18nProviderConfiguration`](src/main/java/io/mersel/dss/verify/api/config/I18nProviderConfiguration.java)
    config'i okur, `Locale` bean'i expose eder ve startup-time WARN
    log'u basar (geçersiz tag verildiğinde sessiz İngilizce'ye DEĞİL,
    explicit Türkçe default'a düşer — operatörü yanıltmamak için).
  - **DSS validator wiring**:
    `AdvancedSignatureVerificationService` ve `SignatureVerificationService`
    her validator yaratımından sonra `validator.setLocale(dssValidationLocale)`
    çağırır; DSS pipeline `I18nProvider`'ını configured locale ile
    kurar ve tüm `XmlConstraint.error.value` alanlarını Türkçe doldurur.
  - **TR çeviri dosyası — UTF-8 source-of-truth**:
    [`src/main/resources/dss-messages_tr.properties`](src/main/resources/dss-messages_tr.properties)
    standart Spring Boot resource konumunda, standart Java
    `ResourceBundle` formatında, **DSS 6.3
    `dss-messages.properties` dosyasındaki 823 anahtarın TAMAMI**
    Türkçe'ye çevrildi (BBB FC/CV/ICS/RFC, ADEST, BSV, LTV, ARCH,
    ACCM, SAV, TAV, VCI, XCV — top-level + tüm SubXCV constraint'ler,
    TSL, PCV, PSV, TSV, QUAL_TL, QUAL_CERT/QC/QSCD, QWAC, TLS
    Certificate Binding, tokens, additional info template'leri, BBB
    block başlıkları, validation süreç adları, ETSI EN 319 102-1
    semantics, custom değişkenler). Türkçe karakterler **doğrudan**
    UTF-8 olarak yazılır (İmza, Sertifika, güven, geçerlilik, ...) —
    IDE'de temiz okunur. Header bölümü i18n kullanım talimatlarını,
    build pipeline davranışını, fallback zinciri ve `MessageFormat`
    placeholder kurallarını dokumante eder.
  - **Build pipeline (UTF-8 → ASCII escape)**: `pom.xml`'e iki adım
    eklendi:
    1) `<build><resources>` bloğunda `dss-messages*.properties`
       dosyaları `maven-resources-plugin`'in default copy'sinden
       **exclude** edildi — UTF-8 byte'ların runtime'da mojibake'e
       ("GÃ¼ven" yerine "Güven") yol açmasını önlemek için.
    2) `maven-antrun-plugin` + Apache Ant 1.10.x dependency'si:
       `process-resources` phase'inde Ant'in `<native2ascii>` task'ı
       `src/main/resources/dss-messages*.properties` dosyalarını okur,
       non-ASCII karakterleri Unicode escape (`\uXXXX`) ile değiştirir
       ve `target/classes/dss-messages*.properties` olarak yazar.

    Tek kanal (yalnız antrun) sayesinde IDE incremental build'lerinde
    bile encoding tutarlı. Runtime'da Java `PropertyResourceBundle`
    JVM'in encoding davranışından bağımsız olarak doğru çevirileri
    okur. Geliştirici manuel native2ascii pass'i çalıştırmak zorunda
    değil; üretilen ASCII sürüm `target/`
    altında olduğundan kaynak kontrolüne girmez. Plugin Java 8+
    uyumlu Ant 1.10.x kullanır (JDK 9+'da kaldırılan
    `sun.tools.native2ascii` toolchain'ine bağımlı DEĞİL).
  - **Fallback davranışı**: `dss-messages_tr.properties` içinde eksik
    bıraktığımız anahtarlar otomatik olarak DSS jar default'una
    (`dss-messages.properties` — İngilizce) düşer. Boş çıktı oluşmaz;
    gelecekte DSS yeni anahtar eklerse İngilizce gözükür ve gradual
    translation desteklenir.
  - **Encoding notu**: Java `PropertyResourceBundle` JVM'e göre
    UTF-8 / ISO-8859-1 davranışı değişebildiği için TR çevirileri
    runtime'da Unicode escape (`\uXXXX`) formatına dönüştürülür —
    encoding'den bağımsız portable. Source dosyası UTF-8 (geliştirici
    rahatlığı), build pipeline `native2ascii` ile escape üretir
    (yukarıdaki "Build pipeline" maddesi).
  - **Statik kodlar**: `TRUSTED_SERVICE_STATUS`, `TRUST_SERVICE_NAME`,
    `TRUSTED_SERVICE_TYPE` gibi DSS i18n anahtarları parametre olarak
    ETSI URI / enum kodu (`http://uri.etsi.org/TrstSvc/Svcstatus/granted`,
    `OK`, `INVALID`, vb.) alır; bu URI/enum değerleri DSS tarafında
    çevrilmez ve `validationErrors` çıktısında orijinal kod olarak
    görünür — "statik kodları response'da direkt dönelim" gereksinimi
    bu sayede karşılanır.

  Örnek çıktı (Türkçe locale aktif):
  ```json
  "validationErrors": [
    "[BBB_XCV_ISCGKU] Sertifika beklenen anahtar kullanım alanına (KeyUsage) sahip değil — imza için yetkilendirilmemiş!",
    "[TRUSTED_SERVICE_STATUS] Güven hizmeti durumu : http://uri.etsi.org/TrstSvc/Svcstatus/granted"
  ]
  ```

  17 yeni unit test
  ([`I18nLocaleConfigurationTest`](src/test/java/io/mersel/dss/verify/api/config/I18nLocaleConfigurationTest.java))
  davranışı sabitler: locale parsing, default fallback, BCP-47 region tag,
  geçersiz tag handling, classpath bundle resolution, TR override sızması,
  eksik anahtar için English fallback.

- **`validationErrors` artık BBB constraint kodlarını insan-okur mesajla
  birlikte taşıyor** — DSS'in opaque BBB anahtarları
  (`BBB_XCV_ISCGKU`, `BBB_FC_IEFF`, `BBB_SAV_ISCDC` vb.) doğrulayıcı
  yanıtında `[KEY] kısa açıklama` formatında listeleniyor. Mesaj kaynağı
  DSS `dss-i18n` paketi (transitive olarak `dss-validation` üzerinden
  geliyor; ek dependency YOK): pipeline her FAIL constraint için
  `XmlConstraint.error.value` alanını
  [`I18nProvider`](https://github.com/esig/dss/tree/master/dss-i18n)
  ile **configured locale** (default `tr`) ile doldurulmuş halde sağlıyor
  — biz onu yalnızca topluyoruz.

  Yeni helper [`AdvancedSignatureVerificationService#collectFailingBbbConstraintMessages`](src/main/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationService.java)
  Basic Building Blocks içindeki `FC` (Format Checks), `ISC` (Signing Cert
  Identification), `VCI` (Validation Context Init), `CV` (Cryptographic
  Verification), `SAV` (Signed Attributes Validation), `XCV` (X509
  Certificate Validation — top-level + her `SubXCV` zincir katmanı) ve
  `PSV` (Past Signature Validation) bloklarını gezip `NOT_OK` constraint'leri
  toplar. Constraint `additionalInfo` doluysa (örn. CN, serial,
  expiry tarihi) " — " ile birleştirilir; aynı satır birden fazla kez
  eklenmez (LinkedHashSet ile sıra korunur, dedup uygulanır).

  Örnek çıktı (şifreleme sertifikasıyla imzalanmış e-Belge, varsayılan TR locale):
  ```json
  "validationErrors": [
    "İmza geçersiz: INDETERMINATE (CHAIN_CONSTRAINTS_FAILURE)",
    "[BBB_XCV_ISCGKU] Sertifika beklenen anahtar kullanım alanına (KeyUsage) sahip değil — imza için yetkilendirilmemiş!"
  ]
  ```

  İngilizce'ye geçmek için `verification.i18n-locale=en`.

  Operatör/son kullanıcı opaque kodun ne demek olduğunu artık tek bakışta
  görür — eski response'da yalnız `INDETERMINATE (CHAIN_CONSTRAINTS_FAILURE)`
  cümlesi vardı, kök neden lookup gerektiriyordu. Tolerans/rejection
  uygulanan akışlar etkilenmedi: legacy-TR XAdES suppression devredeyken
  zaten errors listesi boş; `MDSS-…` rejection enrichment ile satır birlikte
  görünür.

- **Yapısal hata alanı: default tek kök neden + opt-in kategorize liste —
  `signatures[i].rootCause: FailedConstraint` (+ opt-in
  `signatures[i].failedConstraints: List<FailedConstraint>`)** — Önceden
  BBB FAIL satırları yalnız `validationErrors: ["[BBB_XCV_ISCGKU] ..."]`
  formatında tek-satır string olarak geliyordu (regex parse gerekiyordu).
  Yeni nihai kontrat iki katmanlı: default davranış sadece tek bir
  `rootCause` döner (UX odaklı — operatör tek somut sebep görür); audit
  ihtiyacı için `?includeFailedConstraints=true` opt-in parametre ile
  tüm pipeline satırları kategorize halde dönülür.

  Default kontrat:
  [`SignatureInfo.rootCause: FailedConstraint`](src/main/java/io/mersel/dss/verify/api/models/SignatureInfo.java)
  (ve simetrik
  [`TimestampInfo.rootCause`](src/main/java/io/mersel/dss/verify/api/models/TimestampInfo.java))
  DSS i18n bundle anahtarını ve locale-çevrili insan mesajını ayrı
  alanlar hâlinde **tek** nesne olarak taşır. ETSI EN 319 102-1
  terminolojisinde DSS DetailedReport içindeki `<Constraint Status="NOT_OK">`
  elementleri "*failed constraints*" olarak adlandırılır; `rootCause`
  bunlardan tek bir kök neden seçer.

  ```json
  "rootCause": {
    "key": "BBB_XCV_ISCGKU",
    "message": "İmzacı sertifikası, beklenen anahtar kullanım alanına (KeyUsage) sahip değil! — Anahtar kullanımı : [KEY_ENCIPHERMENT, KEY_AGREEMENT]"
  }
  ```

  **Filter kuralları (muhafazakâr):**
  - **XCV roll-up**: XCV-top bloğundaki `BBB_XCV_SUB` /
    `BBB_XCV_ICTIVRSC` summary constraint'leri SubXCV'lerden biri NOT_OK
    ise filtrelenir (üst-blok yalnız alt-bloğun yansımasıdır).
  - **SAV/CV cascade**: SAV/CV bloklarındaki NOT_OK constraint'ler
    XCV bloğunun `Conclusion.Indication`'ı INDETERMINATE/FAILED ise
    filtrelenir (sertifika context'i kullanılamaz hale gelmiş; bu
    blokların "kontrol edilemedi" üretmesi doğal yan ürün).

  **Birden fazla gerçek kök neden** (örn. signer + counter signer
  ayrı KeyUsage failure): DSS gezme sırasına göre ilk satır seçilir
  (deterministik: FC → ISC → VCI → CV → SAV → XCV-top → SubXCV[0..n]
  → PSV). Eksiksiz detay isteyen operatör
  `?includeFailedConstraints=true` ile kategorize tam listeyi
  alabilir (aşağıya bkz.).

  **Defansif fallback**: Listede hiç ROOT_CAUSE satırı yoksa (DSS
  yeni sürümünde whitelist eksik veya beklenmeyen blok ilişkisi → tüm
  satırlar DERIVED/CASCADE sınıflanmış), `selectRootCause` defansif
  olarak listenin ilk elemanına düşer. Operatör hiçbir zaman bilgisiz
  kalmaz; yanlış pozitif sınıflandırma nedeniyle gerçek kök nedenleri
  gizleme riski yok.

  Implementasyon:
  [`AdvancedSignatureVerificationService.collectFailingBbbConstraintDetails`](src/main/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationService.java)
  tüm BBB FAIL constraint'lerini `classifyFailure` ile kategorize
  edilmiş tek bir listede döner; `selectRootCause(List)` ROOT_CAUSE
  satırını seçer; helper'lar `hasAnySubXcvFailure`,
  `isIndeterminateOrFailed`. `BbbBlockKind` enum + `XCV_ROLL_UP_KEYS`
  whitelist iç state. Unit testler
  ([`AdvancedSignatureVerificationServiceFailedConstraintTest`](src/test/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationServiceFailedConstraintTest.java),
  [`AdvancedSignatureVerificationServiceSelectRootCauseTest`](src/test/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationServiceSelectRootCauseTest.java)):
  kanonik üç-aşamalı zincir üç kategoride doğru etiketlenir,
  BBB_XCV_SUB ve BBB_XCV_ICTIVRSC DERIVED'a düşer, SAV/CV CASCADE
  olur, XCV PASSED iken SAV ROOT_CAUSE kalır, whitelist-dışı XCV-top
  key'leri konservatif ROOT_CAUSE olarak korunur, selectRootCause
  fallback davranışı doğrulanır. Ek model contract testleri:
  [`SignatureInfoRootCauseTest`](src/test/java/io/mersel/dss/verify/api/models/SignatureInfoRootCauseTest.java) —
  setter/getter round-trip, NON_NULL JSON kontratı,
  `failedConstraints` opt-in alanının default null olması.

- **Opt-in kategorize `failedConstraints` listesi — `?includeFailedConstraints=true`
  query parameter ile audit detay** — Endpoint'lere yeni opsiyonel
  query parametresi (`includeFailedConstraints`, default `false`).
  `true` ise her imzaya yeni alan
  [`SignatureInfo.failedConstraints: List<FailedConstraint>`](src/main/java/io/mersel/dss/verify/api/models/SignatureInfo.java)
  (ve simetrik
  [`TimestampInfo.failedConstraints`](src/main/java/io/mersel/dss/verify/api/models/TimestampInfo.java))
  doldurulur — DSS pipeline'ının ürettiği <em>tüm</em> BBB FAIL
  constraint'leri, her biri yeni
  [`FailureCategory`](src/main/java/io/mersel/dss/verify/api/models/FailureCategory.java)
  enum'u ile etiketlenmiş halde:
  - **`ROOT_CAUSE`** — pipeline'ın gerçek başarısızlık sebepleri
    (SubXCV içindeki spesifik check'ler, FC/ISC/VCI/PSV bağımsız
    failure'lar, XCV-top'un whitelist dışı key'leri).
  - **`DERIVED`** — XCV-top summary roll-up satırları
    (`BBB_XCV_SUB`, `BBB_XCV_ICTIVRSC`) — SubXCV'lerden biri zaten
    NOT_OK olduğu için tetiklenmiş yansıma.
  - **`CASCADE`** — SAV/CV bloklarındaki downstream yan ürün satırları
    (XCV INDETERMINATE/FAILED olduğunda sertifika context'i
    kullanılamadığı için).

  **Niçin opt-in?** Default `rootCause` operatöre yeterlidir — tek
  aksiyon alabileceği somut neden. Kategorize liste yalnız audit,
  forensic, "neden bu satır seçildi?" sorusu veya frontend'de gelişmiş
  bir detay paneli için anlamlı; her zaman dönmek istemci kontratını
  şişirir. JSON enum kontratı: enum sabit adı UPPER_CASE
  (`"category": "ROOT_CAUSE"`) — diğer API enum'larıyla
  (`SignatureType`, `SignaturePackaging`, `ChainRevocationStatus`,
  `VerificationLevel`, `SuppressionCode`, `RejectionCode`) aynı
  convention; istemci SDK'lar tek code-path ile çözer.

  ```json
  {
    "rootCause": {
      "key": "BBB_XCV_ISCGKU",
      "message": "İmzacı sertifikası, beklenen anahtar kullanım alanına (KeyUsage) sahip değil! — Anahtar kullanımı : [KEY_ENCIPHERMENT, KEY_AGREEMENT]"
    },
    "failedConstraints": [
      {
        "key": "BBB_XCV_ISCGKU",
        "message": "İmzacı sertifikası, beklenen anahtar kullanım alanına ...",
        "category": "ROOT_CAUSE"
      },
      {
        "key": "BBB_XCV_SUB",
        "message": "SubXCV sonucu geçerli mi?",
        "category": "DERIVED"
      },
      {
        "key": "BBB_SAV_ISQPMDOSPP",
        "message": "İmzalı qualifying property mevcut mu?",
        "category": "CASCADE"
      }
    ]
  }
  ```

  Tüm doğrulama endpoint'leri parametreyi destekler: birleşik
  `/api/v1/verify/signature` ve geriye uyumluluk için `/xades`,
  `/pades`, `/cades`. Default davranış değişmez (alan `null` kalır,
  NON_NULL ile JSON'a yazılmaz, response şişmez); yalnız flag
  verildiğinde liste eklenir.

  **Boş liste sözleşmesi:** Opt-in açıkken alan deterministik olarak
  set edilir — imzada FAIL constraint yoksa bile boş array (`[]`)
  döner. Frontend "opt-in onayını" alanın varlığından okur; null vs
  `[]` ayrımı tutarlı (`if (sig.failedConstraints) { ... }`).

  **Imza ↔ timestamp simetri:** Aynı kontrat
  [`TimestampInfo`](src/main/java/io/mersel/dss/verify/api/models/TimestampInfo.java)
  için de geçerli — DSS DetailedReport'taki timestamp BBB bloğu (BBB
  Id = `TimestampWrapper.getId()`) gezilerek `rootCause` doldurulur,
  opt-in açıkken `failedConstraints` listesi de yazılır. Aynı
  sınıflandırma kuralları (XCV roll-up DERIVED, SAV/CV cascade
  CASCADE) timestamp tarafında da geçerli — TSA sertifika zinciri
  KeyUsage uygunsuzluğu, NotExpired ihlali, revocation problemleri
  imza tarafıyla birebir aynı yapıda raporlanır.

  **JSON kontrat detayları:**
  - `key` alanı DSS i18n bundle anahtarı (`BBB_XCV_ISCGKU`,
    `TRUSTED_SERVICE_STATUS`, vb.) — locale değişse de aynı kalır;
    audit ve frontend lookup table için stabil makine kontratıdır.
  - `message` alanı configured locale (default `tr`) ile doldurulmuş
    insan-okur metin; `additionalInfo` doluysa " — " ile birleştirilir.
  - `category` alanı `rootCause` tek nesnesi için null kalır (her
    zaman ROOT_CAUSE olduğu için kategori taşımaya gerek yok);
    `failedConstraints` listesindeki her satır kendi kategorisini taşır.
  - `@JsonInclude(NON_NULL)` ile null alanlar JSON'a yazılmaz; ayrıca
    `application.properties`'e `spring.jackson.default-property-inclusion=non_null`
    eklendi — yeni model eklenirken annotation unutulsa bile null
    alanlar JSON'a sızmaz (kontrat istikrarı).

  Üretim yolu:
  [`AdvancedSignatureVerificationService#collectFailingBbbConstraintDetails`](src/main/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationService.java)
  DetailedReport'taki tüm BBB bloklarını (FC, ISC, VCI, CV, SAV, XCV +
  her SubXCV katmanı, PSV) gezer; `XmlStatus.NOT_OK` constraint'leri
  `classifyFailure` ile etiketler; `selectRootCause` listeden tek bir
  ROOT_CAUSE satırını seçer. Mevcut string-format helper
  (`collectFailingBbbConstraintMessages`) artık bu yapısal helper'ı
  sarmalayan ince bir adapter — geriye uyumluluk korunur, regresyon yok.

  Kontrat testleri:
  - [`UnifiedVerificationControllerIncludeFailedConstraintsTest`](src/test/java/io/mersel/dss/verify/api/controllers/UnifiedVerificationControllerIncludeFailedConstraintsTest.java)
    — query parametresinin uçtan uca doğru aktığını, default kapalı
    davranışı ve opt-in true durumunda her üç kategorinin JSON'a
    düştüğünü doğrular.
  - [`AdvancedSignatureVerificationServiceTimestampInfoTest`](src/test/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationServiceTimestampInfoTest.java)
    — imza simetrisinde `TimestampInfo.rootCause` ve opt-in
    `failedConstraints` alanlarının timestamp BBB bloğundan
    doldurulduğunu kilitler (önceki versiyonda hayalet alandı,
    asla doldurulmuyordu).
  - [`AdvancedSignatureVerificationServiceEmptyListBehaviorTest`](src/test/java/io/mersel/dss/verify/api/services/verification/AdvancedSignatureVerificationServiceEmptyListBehaviorTest.java)
    — opt-in açıkken boş liste de set edildiğini, kapalıyken alanın
    NON_NULL ile gizlendiğini, ikisinin JSON'da ayırt edilebildiğini
    doğrular.

### Changed
- **Doğrulama exception'ları (bozuk XML, eksik namespace, parse hataları)
  artık Slack/webhook bildirimi tetikliyor** — Önceden `/api/v1/verify/xades`,
  `/api/v1/verify/signature` ve diğer imza doğrulama endpoint'lerine geçersiz
  XML (örn. namespace bağlanmamış prefix, XML olmayan içerik) gönderildiğinde
  endpoint 400 + `VERIFICATION_ERROR` ile dönüyor ama Slack/webhook hiç
  bildirim almıyordu — çünkü `notifyIfInvalid()` çağrısı try bloğunun
  success-path'ine gömülüydü; DSS'in parse exception'ı onu hiç çalıştırmadan
  catch bloğuna düşürüyordu. Şimdi:
  - `AdvancedSignatureVerificationService.verifySignature()` dosya
    metadatasını ve byte içeriklerini ÖNDEN okuyor (method-scope), parse
    hatası sonrası catch bloğunda erişilebilir kalıyor.
  - Yeni private helper `notifyVerificationFailure(...)` sentetik bir
    `VerificationResult` üretiyor: `valid=false`, `status="VERIFICATION_ERROR"`
    (yeni status — receiver "imza bozuk" ile "doğrulama hiç çalıştırılamadı"
    arasını ayırt edebilsin), `verificationTime`, `signatureCount=0`,
    `errors[]` exception cause zincirini 5 seviyeye kadar (sonsuz döngü
    koruması var) içeriyor.
  - Mevcut `InvalidSignatureNotifier.notifyIfInvalid(...)` dispatch yolu
    olduğu gibi tekrar kullanılıyor — generic webhook + HMAC, Slack incoming
    webhook, Slack bot file upload, x-log-* korelasyon header'ları, dosya
    sha256/size/base64 içerik gating, `notification.invalid-signature.*`
    config tüm flag'leriyle. Slack mesajı da aynı Block Kit formatında düşer:
    dosya adı, status (`VERIFICATION_ERROR`), parse hatası errors[]'da, tüm
    inline base64 fallback / bot upload yolları aynı boyut sınırlarıyla
    çalışır. Operatör başarısız doğrulama isteklerini (saldırı denemesi,
    upstream üretici bozuk XML basıyor, vb.) artık chat'te canlı görür.
  - Bildirim üretimi/dispatch'i Throwable yutuyor — verifier'ın `400` HTTP
    yanıt kontratı (operatöre `VerificationException` re-throw'u) bozulmaz.
  - `originalDocument.getBytes()` artık tek noktada okunup hem DSS detached
    content olarak hem de bildirim akışına geçirilir — daha önce success-path
    içinde ikinci bir kez okunuyordu (artık tek read).

## [0.4.2] - 2026-05-26

### Added
- **INVALID imza bildirimleri `x-log-*` korelasyon header'larını taşıyor** —
  Request thread'inde `LogHeadersFilter`'ın MDC'ye koyduğu tüm `x-log-*`
  prefix'li header'lar (request ID, tenant, kullanıcı, trace), notifier'ın
  sync kısmında snapshot edilip async dispatch yolundaki **her kanala**
  taşınır:
  - **Generic webhook JSON payload** — yeni `logHeaders: { "x-log-id":
    "...", "x-log-tenant": "...", ... }` alanı. Anahtarlar deterministik
    olsun diye sözlük sıralı (TreeMap); hiç header yoksa alan `null`
    serializasyon hariciyle JSON'a düşmez (schema kararlı).
  - **Webhook pass-through HTTP header'ları** — receiver kendi log
    aggregator'ında istek bazlı korelasyon kurabilsin diye her header
    HTTP header olarak da iletilir. HMAC imza sözleşmesi BOZULMAZ —
    `X-Mersel-Signature` hala yalnız `timestamp + "." + rawBody` üzerine
    hesaplanır (header'lar imzaya dahil edilmez; receiver doğrulama yolu
    aynı kalır, geriye uyumlu).
  - **Slack mesaj** — özet field bloğundan sonra yeni bir "*Korelasyon
    (x-log-*):*" section'ı; 10'a kadar header listelenir, fazlası
    "+N daha" satırıyla özetlenir (Block Kit 3000-char/section limiti
    için sertleştirme). Hiç header yoksa blok eklenmez (chat'i gürültüye
    sokmayız).
  - **Slack bot file upload `initial_comment`** — aynı x-log-* listesi
    plain mrkdwn satırı olarak dosyanın altında görünür.
  - **Async-safe snapshot**: MDC thread-local; OkHttp dispatcher'a
    geçtikten sonra MDC erişimi YOK. Notifier `MDC.getCopyOfContextMap()`'i
    sync kısımda alıp dispatch zincirine immutable bir kopya geçirerek
    bu boşluğu kapatır. Tüm dispatch metodları null-safe.
- **`.NET istemci — per-request custom header desteği** — `VerifySignatureRequest`
  ve `VerifyTimestampRequest` üzerine yeni `Headers: IDictionary<string,
  string>?` alanı. `DssVerifierHttpBase` artık `HttpClient.PostAsync(...)`
  yerine `HttpRequestMessage` + `SendAsync(...)` kullanarak isteğe
  request-level header ekleyebilir; verifier sub-client'ları
  `request.Headers`'ı buraya iletir. `TryAddWithoutValidation` ile
  eklenir (içerik header validation şikayetlerini by-pass eder); tek
  bir bozuk header diğer header'ların eklenmesini bozmaz. Tipik
  kullanım: upstream akıştan gelen `x-log-id / x-log-tenant / x-log-user
  / x-log-trace` gibi korelasyon başlıklarını DSS Verifier log/alarm
  akışına aktarmak — sunucu tarafında otomatik olarak MDC'ye taşınır,
  log satırlarına JSON olarak iliştirilir ve INVALID imza
  webhook/Slack bildirimlerine de propagate edilir. README'ye uçtan
  uca örnek eklendi.

## [0.4.1] - 2026-05-26

### Added
- **`.NET / NuGet istemci SDK'sı: `MERSEL.Services.DssVerifier.Client`** —
  Verifier API'yi HTTP üzerinden tüketen, tek satır DI kaydıyla
  uygulamaya entegre olabilen resmi .NET istemcisi
  (`clients/dotnet-client/`).
  - **Motivasyon**: Türkiye'deki muhasebe / mali müşavir / ön muhasebe
    yazılım evlerinin önemli bir kısmı .NET ekosisteminde — klasik
    .NET Framework 4.6.1+ on-prem WinForms/WPF kurulumlarından, modern
    ASP.NET Core 8 bulut backend'lerine kadar. Bu kullanıcıların imza
    doğrulama akışlarını entegre etmesi için iki yol vardı: (a) ham
    `HttpClient` ile multipart isteklerini elle inşa etmek (her
    upgrade'de breaking pattern, model evrimi izlenemiyor); (b) Swagger
    Codegen ile otomatik istemci üretmek (jenerik, idiomatic değil,
    Türkiye-spesifik `MDSS-*` suppression/rejection alanlarının
    semantiği üreticinin elinde kayboluyor). Resmi tipli SDK ile her
    iki problemi de çözüyoruz: response sözleşmesi (`SignatureInfo`,
    `AppliedSuppression`, `AppliedRejection`, `ChainRevocationStatus`)
    Java tarafıyla 1:1 senkron, evrim API kontratıyla koordineli.
  - **TFM stratejisi — `netstandard2.0` + `net8.0`**: Sahadaki tüm
    runtime'ları kapsamak ve modern LTS'in optimizasyonlarını birlikte
    sunmak için iki-hedefli paket. `netstandard2.0` ile yakalananlar:
    .NET Framework 4.6.1+, .NET Core 2.x/3.x, .NET 5/6/7/9, Mono 5.4+,
    Xamarin (iOS / Android / Mac), Unity 2018.1+. `net8.0` ile modern
    runtime'lar source-gen JSON, JIT iyileştirmeleri ve HTTP/2 keep-alive
    optimizasyonlu özel asset alır. Ara TFM'lere (net6/7/9) gerek yok —
    netstandard2.0 hepsini zaten karşılıyor; ekstra hedef yalnız paket
    boyutunu büyütür ve CI matrix'ini şişirir. Pazardaki yerleşik
    rakiplerin SDK'larının çoğu yalnız `netstandard2.1` ya da `net6+`
    veriyor; bu, klasik .NET Framework 4.7/4.8 entegrasyonlarında "REST'i
    elle çağır" denilmesine yol açıyor — biz sahada bu engeli kaldırdık.
  - **Mimari**: Aggregator pattern + `IHttpClientFactory`. Tüketici
    tarafta birleşik `IDssVerifierClient` cephesinin yanı sıra
    `ISignatureVerifier`, `ITimestampVerifier`, `IHealthClient`
    sub-interface'leri bağımsız inject edilebilir (slim consumer ihtiyacı
    için). Tüm sub-client'lar tek bir named `HttpClient`
    (`DssVerifierClientOptions.HttpClientName`) paylaşır — `Polly`,
    `AddHttpMessageHandler`, gateway auth header'ları gibi cross-cutting
    eklentiler tek noktadan zincire eklenebilir. Sunucu auth uygulamaz
    (internal / gateway-arkası mimari); kullanıcı extra header'larını
    standart `IHttpClientBuilder.ConfigureHttpClient` zinciri ile ekler.
  - **DI kaydı — üç overload**: (a) `AddDssVerifierClient(IConfiguration,
    sectionName)` — `appsettings.json` (`Services:DssVerifier` default
    section) bağlama; (b) `AddDssVerifierClient(Action<Options>)` — kod
    ile yapılandırma; (c) `AddDssVerifierClient(string baseUrl)` — hızlı
    yol. `Options.Validate(...)` ile `BaseUrl` boş bırakılırsa DI build
    aşamasında fail-fast.
  - **Endpoint kapsamı**: `POST /api/v1/verify/signature` (XAdES /
    PAdES / CAdES tek API — sunucu format kararını içeriği inceleyerek
    verir; istemci tarafında ayrım gerekmez), `POST /api/v1/verify/timestamp`
    (standalone RFC 3161), `GET /api/v1/health`, `GET /api/v1/info`.
    Detached imza akışları için `VerifyDetachedAsync(signed, original)`
    kısa-yol overload'ı.
  - **`MDSS-*` kataloğunun tipli expose'u**: `Models/Enums/SuppressionCode`
    ve `RejectionCode` enum'ları Java tarafındaki kararlı kod kataloğunu
    birebir yansıtır. `Extensions.GetCode()` ile enum→kanonik kod string
    dönüşümü (`MDSS_XADES_LEGACY_TR_TYPE_URI` → `MDSS-XADES-LEGACY-TR-TYPE-URI`),
    `TryParse(string)` ile wire format → enum dönüşümü; bilinmeyen kodlar
    `null` döner (forward-compatible — yeni kod eklendikçe eski client
    crash etmez, sadece `string Code` alanı dolu kalır). Bu, audit /
    compliance / Prometheus metric label akışlarında "kod ile branch
    etmek" senaryosunu net şekilde çözer.
  - **Hata sözleşmesi — semantic ayrım**: İmza geçersiz çıkması bir HTTP
    hatası **değildir** — sunucu HTTP 200 + `VerificationResult.Valid =
    false` döner; çağıran kod bu alanı + `AppliedRejections` listesini
    inceler. Yalnız transport / sunucu hataları (4xx/5xx) için
    `DssVerifierApiException` fırlatılır; `ApiError` üzerinden sunucunun
    yapılandırılmış `ErrorResponse` gövdesi (`error`, `message`,
    `details`, `timestamp`, `path`) erişilebilir. `Internal/DssVerifierHttpBase`
    içinde JSON parse heuristic'i Content-Type yokken bile gövdeyi
    deşifre etmeye çalışır (defansif).
  - **Multi-TFM uyumluluk detayları**: `await using` ve `CancellationToken`
    almak isteyen `ReadAsStringAsync(ct)` / `ReadAsStreamAsync(ct)`
    overload'ları `#if NET6_0_OR_GREATER` guard'ı ile koşullu; netstandard2.0
    build'inde fallback `using` + parametre-yok varyantları kullanılır.
    `ImplicitUsings` kapatıldı; `GlobalUsings.cs` tek noktada her iki TFM
    için aynı namespace set'ini ilan eder — TFM'ler arası subtle import
    kayması riski yok.
  - **NuGet release otomasyonu — `.github/workflows/nuget.yml`**: Aynı
    `v*` tag push'unda `release.yml` (JAR + SBOM + checksum) ve
    `docker-publish.yml` ile **paralel** koşan, birbirinden bağımsız
    workflow. Tag'i SemVer 2.0.0 olarak parse edip
    `dotnet pack -p:Version=...` ile csproj'daki `0.0.0-dev` placeholder'ı
    override eder; `-SNAPSHOT` reddedilir; `--skip-duplicate` ile re-run
    idempotent. Manuel `workflow_dispatch` ile `dry_run` modu (artifact
    üret, push etme) smoke test için açık. Çıktılar: `.nupkg` +
    SourceLink + symbols (`.snupkg`) — NuGet'e push edilen paket her
    zaman sunucu release tag'iyle senkron (`dotnet add package
    MERSEL.Services.DssVerifier.Client --version 0.5.1` dediğinde aynı
    sürümün Docker imajı + GitHub Release JAR'ı birebir eşleşir).
    `setup-dotnet` sadece `8.0.x` SDK'yı kurar — Roslyn cross-targets ile
    netstandard2.0 build'i için ayrıca SDK kurmaya gerek yok.
  - **Build doğrulaması**: `dotnet build -c Release` her iki TFM için
    de **0 warning, 0 error**; `dotnet pack` `lib/netstandard2.0/` +
    `lib/net8.0/` asset'leri ile yaklaşık 80 KB `.nupkg` üretir
    (sade payload, hızlı restore).
  - **NuGet yayın ön koşulu**: Repo `Settings → Secrets → Actions`
    altına `NUGET_API_KEY` secret'i ve `nuget` adında bir GitHub
    environment (opsiyonel ama önerilir — production protection rule
    için) tanımlanmalı.

## [0.4.0] - 2026-05-25

### Added
- **`x-log-*` request header'ları artık tüm log satırlarında JSON olarak
  otomatik görünür — opt-in correlation/trace observability sözleşmesi.**
  - **Motivasyon**: Operatör, çağıran sistemden gelen takip metadatasını
    (örn. `X-Log-Id: abc`, `X-Log-Kimlik: kajsdh`) controller / service
    kodunda elle parametre olarak taşımadan, GİB submission ID'si veya
    müşteri tarafı correlation key'lerini doğrulama akışlarının (XAdES /
    CAdES / PAdES verify, certificate inspection, vb.) info / warn / error
    satırlarının hepsinde gözleyebilmeli. Manuel
    `LOGGER.info("[{}]", traceId, ...)` pattern'i controller, ~servis ve
    `GlobalExceptionHandler` arasında çoğaltılması anlamsız boilerplate
    olurdu.
  - **Mekanizma**: Yeni `LogHeadersFilter`
    (`Ordered.HIGHEST_PRECEDENCE + 50`) request başında `x-log-` prefix'li
    tüm header'ları (case-insensitive) yakalayıp SLF4J `MDC`'ye
    `xlog.<lower-case-name>` formunda yazar; request bitince (exception
    path dahil) sadece kendi yazdığı anahtarları temizler — başka kodun
    MDC'sine dokunmaz. Yeni `LogHeadersConverter` Logback
    `ClassicConverter`'ı pattern içinde `%xLogHeaders` olarak kayıtlı;
    her log event'inde `xlog.*` MDC entry'lerini alfabetik sırada JSON
    nesnesine serialize eder. Hiç header yoksa boş string döner — mevcut
    log gürültüsü artmaz.
  - **Çıktı formatı**: `xlog={"x-log-id":"abc","x-log-kimlik":"kajsdh"}`.
    Konum: standart pattern'in sonunda (`%msg` sonrası, `%n` öncesi).
    `logback-spring.xml` içindeki CONSOLE / `application.log` /
    `error.log` / `verification.log` appender'larının hepsi yeni
    pattern'i kullanır.
  - **Güvenlik sertleştirmesi**: (a) request başına en fazla
    20 `x-log-*` header işlenir — şişirilmiş header bombasına karşı
    sınır; (b) her değer 512 karaktere kırpılır; (c) CR/LF + diğer
    ASCII kontrol karakterleri boşluğa çevrilir — klasik CRLF log
    injection vektörü kapatılır; (d) converter ikinci savunma hattı
    olarak `<0x20` kontrol karakterlerini RFC 8259 JSON kaçışına uğratır.
  - **Async sınırlama**: SLF4J MDC thread-local'dir; `@Async`
    dispatch'lerinde context otomatik propagate olmaz.
    `InvalidSignatureNotifier` gibi fire-and-forget async bildirim
    yollarında correlation header'ı async task içinden görünmez (request
    thread'inde sync atılan log'larda zaten görünür). Bu davranış
    bilinçli — async pipeline'ın MDC kopyalamasını isteyen kullanıcı
    explicit `MDC.getCopyOfContextMap()` taşımalı.
  - **Geriye dönük uyumluluk**: Mevcut log analiz/parse araçları için
    breaking değil — log satırının yapısı korunur, `xlog={...}` bloğu
    sadece request thread'inde ve sadece `x-log-*` header gönderildiğinde
    eklenir. Header gelmeyen istekler aynı çıktıyı üretir.
  - Üç yeni test sınıfı: `LogHeadersFilterTest` (MDC propagation,
    cleanup, CRLF sanitization, max headers / max value length, exception
    cleanup), `LogHeadersConverterTest` (boş MDC, alfabetik sıralama,
    JSON kaçışları), `LogHeadersEndToEndTest` (gerçek Logback pattern
    içinden uçtan uca emisyon — INFO / WARN / ERROR seviyeleri ve
    request-context dışı izolasyon).
- **İmza doğrulama yanıtında kriptografik algoritma görünürlüğü
  (`signatureAlgorithm` + `digestAlgorithm`)**: Daha önce
  `SignatureInfo` modelinde bu iki alan tanımlıydı ancak servis
  doldurmuyor, JSON'da hiç görünmüyordu — operatör "belge nasıl
  özetlenmiş, nasıl imzalanmış?" sorusuna cevap için ya
  COMPREHENSIVE moda geçip sertifikanın `signatureAlgorithm`'ına
  bakıyor (yanlış; o CA→leaf algoritması) ya da DSS DetailedReport'u
  manuel parse ediyordu. Artık her doğrulama yanıtında imzanın
  kendisinin kompozit algoritması (örn. `RSA_SHA256`, `ECDSA_SHA384`)
  ve `ds:SignedInfo` özet algoritması (örn. `SHA256`) tek bakışta
  görünür.
  - `AdvancedSignatureVerificationService.processSignatureWrapper`
    DSS `SignatureWrapper.getSignatureAlgorithm()` /
    `getDigestAlgorithm()` üzerinden iki alanı set eder; alanlar
    SIMPLE ve COMPREHENSIVE modlarda eşit görünür (audit/kriptografik
    politika kontrolü için seviye-bağımsız sözleşme).
  - `signatureAlgorithm` DSS `SignatureAlgorithm` enum sabit adıyla
    (`RSA_SHA256`) raporlanır — machine-readable, stabil. DiagnosticData
    kompozit dönemediği nadir durumlarda encryption+digest enum'ları
    birleştirilerek aynı formatta gösterilir (defansif fallback);
    her ikisi de yoksa alan `null` kalır ve `@JsonInclude(NON_NULL)`
    sayesinde JSON'a hiç düşmez (geriye dönük uyumluluk).
  - `digestAlgorithm` DSS `DigestAlgorithm.getName()` ile insan-okur
    formda (`SHA256`) raporlanır; aynı `NON_NULL` sözleşmesiyle
    korunur.
  - `SignatureInfo` üzerindeki bu iki alanın artık dış API
    kontratının parçası olduğunu kayıt altına alan iki yeni
    `SignatureInfoTest` testi eklendi (set→JSON round-trip + null
    elision). Aktif kullanımda olmayan legacy `SignatureVerificationService`
    bilinçli olarak değiştirilmedi (controller'a bağlı değil; ileride
    aktive edilirse aynı blok oraya da taşınmalı).
- **INVALID imza bildirim altyapisi (webhook + Slack mesaj + Slack dosya
  upload + HMAC imza)**: Bir imza dogrulama sonucu `INVALID` oldugunda
  konfigure edilmis hedeflere <em>async, best-effort, fire-and-forget</em>
  bildirim gondererek mukellef tarafinin saatlerce sonra fark ettigi
  Mali Muhur anomalilerini saniyeler icinde alarm kanalina dusurur.
  Tum kanallar bagimsiz aktivasyona sahip; sifirli env durumunda heap/IO
  maliyeti tamamen sifirdir. Yerlesik bulut cozumlerinin UI bildirimi +
  gunluk cron rapor modelinin <strong>aksine</strong> olay-tabanli
  push-arkitektur.
  - Yeni paket: `services/notification` — `InvalidSignatureNotifier`
    orkestrator, `SlackFileUploader` 3-adimli Slack file API sarmali,
    `InvalidSignatureWebhookPayload` JSON schema (`event` / `source` /
    `notificationTime` / `file{name,sizeBytes,contentType,sha256Hex,
    base64Content,contentOmittedReason}` / `originalDocument` /
    `result`).
  - Yeni konfigurasyon: `config/InvalidSignatureNotificationConfiguration`
    (env-driven, tek env var ile aktivasyon prensibi — operator URL set
    eder etmez kanal acilir).
  - **Generic webhook kanali** — operatorun kendi alert/ticket/audit
    sistemine JSON POST. Payload `result` alaninda **DSS dogrulama
    sonucunun tamami** (signatures, certificateChain, validationDetails,
    appliedRejections, appliedSuppressions) gomulur — receiver ayri bir
    kisaltma kontrati parse etmek zorunda degildir. Dogrulanan dosya
    base64 olarak `file.base64Content` icine, dosyanin SHA-256 hash'i
    `file.sha256Hex` icine gomulur (icerik <em>opsiyonel</em>, hash
    her zaman).
  - **Slack incoming webhook kanali** — Slack kanalinda Block Kit
    formatinda zenginlestirilmis alarm mesaji. Mesaj `attachments`
    legacy field'i icine gomulur (`color: "#A30200"`) — boylece mesajin
    sol kenarinda <strong>kirmizi dikey serit</strong> olusur, INVALID
    alarmi bir bakista ayirt edilir. Block Kit kendi basina renk
    desteklemediginden Slack'in danger sinyallemesi icin tek desteklenen
    yol budur. Icerik: header + summary fields (dosya/status/imza tipi/
    sayi) + hata listesi (max 5, kalanlar ozetlenir) + per-signature
    blok (indication / subIndication / imzaci CN + Mersel rejection
    kodu). Base64 icerik chat kanalina ASLA gitmez.
  - **Slack bot file upload kanali** — alarm mesajina ek olarak
    dogrulanan dosyayi Slack kanalina <strong>indirilebilir ek</strong>
    olarak yukler. Slack `files.upload` Kasim 2025'te sunset edildigi
    icin yeni zorunlu 3-adimli flow kullanilir:
    `files.getUploadURLExternal` → upload_url'e raw byte POST →
    `files.completeUploadExternal`. Hem `INVALID_SIGNATURE_SLACK_BOT_TOKEN`
    (xoxb-… Bot User OAuth Token, scope: `files:write`) hem
    `INVALID_SIGNATURE_SLACK_CHANNEL` (kanal ADI degil ID, `C0123…`
    formati) set edilmedikce upload tetiklenmez. Dosya
    `MAX_CONTENT_SIZE_BYTES` esigini aliyorsa upload atlanir; webhook
    payload zaten metadata + omittedReason tasidigindan veri kaybi yok.
  - **Slack-only / single-URL dagitim modu — inline base64** — Operatorun
    Slack uygulamasi + bot token + `files:write` scope yonetmek
    istemedigi/kuramayacagi senaryolar icin (kurumsal IT politikasi,
    hizli POC, kucuk ekip): dogrulanan dosya Slack chat mesajinin ICINE
    base64 + triple-backtick code block olarak gomulur. Boylece operator
    yalniz tek bir Slack incoming webhook URL'i set eder, harici depo
    veya bot/scope kurulumu gerekmez — pazardaki yerlesik cozumlerin
    "linke tikla, login ol, dosyayi indir" akisindan farkli olarak
    dosya tam Slack mesajinin icinde, **chat'ten cikmadan**. Davranis:
    - **Opt-in**, default `false`. Operator bilincli olarak
      `INVALID_SIGNATURE_SLACK_INLINE_BASE64_ENABLED=true` yapmadikca
      Slack mesaji sade kalir (chat'i base64 ile kirletme riski yok).
    - **Default 8KB boyut sinir**i — base64 expansion 4/3x ile 8KB
      binary ≈ 10.9KB string; Slack mesaj toplam 40KB sinirin altinda
      rahatca yasar. Sinir asilirsa inline atlanir; mesajda "boyut
      limit asildi" notice satiri belirir (sessiz drop YOK).
    - **Otomatik chunk**ing — Block Kit per-section text limiti 3000
      char (toplam 40KB sinirindan ONCE vuran constraint).
      `chunkForSlackSection()` static helper'i base64 string'i ~2700
      char'lik parcalara boler ve birden fazla section block'a basar.
      8KB icin ~5 blok; Block Kit per-message 50 blok izninin cok
      altinda. Round-trip garantisi: `String.join("", chunks)` her
      zaman orijinal base64'e esit — tek char drift bile dosyayi
      bozar, dedicated test ile korunur.
    - **Bot upload'dan bagimsiz** — iki kanal ayni anda da set
      edilebilir (ikisi de tetiklenir, kanallar birbirini bastirmaz).
      Operator trade-off'u: bot upload daha kaliteli UX
      (gercek download'lanabilir dosya), inline base64 ise tek URL'le
      ayakta kalir.
    - **Alici tarafi decode** — mesajdaki code block icerigini secip
      `pbpaste | base64 -d > signed.bin` (macOS) veya
      `xclip -o | base64 -d > signed.bin` (Linux); multi-chunk
      durumunda tum code block'lar concat edilip ayni komuta verilir.
  - **HMAC webhook imzasi (kaynak dogrulama)** —
    `INVALID_SIGNATURE_WEBHOOK_SECRET` set edilirse her generic webhook
    POST'una su header'lar eklenir (kararli API kontrati):
    - `X-Mersel-Event: invalid-signature` — event tipi
    - `X-Mersel-Webhook-Id: <uuid>` — her delivery icin essiz (receiver
      idempotency icin)
    - `X-Mersel-Webhook-Timestamp: <unix-epoch-seconds>` — replay
      protection
    - `X-Mersel-Signature: sha256=<hex>` —
      HMAC-SHA256(`"<timestamp>.<rawBody>"`, secret) lowercase hex
    
    Signing string'e timestamp dahil etmek (Stripe-style) sadece body
    imzalamak yerine replay vektorunu kapatir. Receiver tarafinda
    constant-time karsilastirma ZORUNLU (timingSafeEqual / MessageDigest.isEqual);
    `==` veya `equals()` timing saldirilarina acik. Slack incoming
    webhook icin HMAC YOK — Slack URL'in kendisi resmi secret
    modelidir; HMAC header'i Slack tarafinda parse edilemez. Slack bot
    token zaten kendi auth katmanini saglar.
  - **Best-effort + async + defense-in-depth** — Tum kanallar OkHttp
    `Call.enqueue()` ile arka plana atilir; verifier thread'i HTTP'yi
    beklemez. Bildirim hatasi dogrulama akisini ASLA bozmaz, asla
    `valid` field'ini etkilemez. UC KATMAN exception kalkani:
    1. `AdvancedSignatureVerificationService` <strong>VE</strong>
       `SignatureVerificationService` (lite verifier) — her ikisinde
       de `notifyIfInvalid()` cagrisi `Throwable` catch'iyle saril
       (verifier'in son perdesi); ayrica `originalDocument.getBytes()`
       ayri try/catch'te (temp-file IO hatasinda bildirim signedBytes
       ile yine gider). Lite verifier'a entegrasyon defansif:
       `UnifiedVerificationController` su an yalniz advanced verifier'i
       kullaniyor, ama gelecekte lite endpoint baglanirsa bildirim
       <em>otomatik</em> aktif olur — sessiz kaybolan INVALID notification
       riski yok.
    2. `InvalidSignatureNotifier.notifyIfInvalid()` outer `Throwable`
       catch + her dispatch kanali (webhook / Slack mesaj / Slack file
       upload) <strong>bagimsiz</strong> try/catch'te — birinin patlamasi
       digerini engellemez (operator izolasyon talep ediyor).
    3. OkHttp callback'lerinde `onResponse` ve `onFailure` ayri ayri
       `Throwable` catch; SlackFileUploader'in 3 step'inde Request build
       + JSON parse ayri guard'larla; HMAC hesabi `null` doner
       (header silinir, throw etmez).
    
    Receiver 500/timeout/yanlis URL/malformed apiBase/connection refused
    hepsi WARN log + akis devam. Retry yok (idempotency receiver
    tarafinda); cunku dogrulama bir kez yapildi, bildirim ikinci sinif
    audit kanali.
  - **Lazy OkHttpClient init — gercek zero-overhead** — Onceki
    implementasyon @PostConstruct'ta KOSULSUZ bir OkHttpClient kurar,
    dispatcher thread pool + connection pool yaratirdi (URL set
    edilmemis olsa bile ~birkac MB heap + 2-3 idle thread yasardi).
    Yeni davranis: `config.isEnabled()` false VEYA
    `config.hasAnyDestination()` false ise OkHttpClient YARATILMAZ;
    `httpClient` null kalir, "zero-overhead" iddasi gercek anlamiyla
    tutulur. `fireWebhookPost` ve `fireSimplePost` metodlarinda null
    guard'lar var — runtime'da config setter ile destination set
    edilse ama bean refresh atlansa bile NPE atmaz, WARN log + sus
    + verifier akisi temiz.
  - **Gizlilik kontrolu** — `INCLUDE_CONTENT=false` ile base64 icerik
    payload'dan dusurulebilir; SHA-256 hash yine gider, dolayisiyla
    receiver dosyayi kendi arsivinden eslestirebilir. Dosya
    `MAX_CONTENT_SIZE_BYTES` (default 10MB) ustundeyse otomatik atlanir
    ve `contentOmittedReason` alanina (`EXCLUDED_BY_CONFIG` veya
    `EXCEEDED_MAX_SIZE`) yazilir — receiver "icerik gelmedi, neden?"
    sorusunun cevabini payload'dan goruyor.
  - 13 yeni env var (hepsi opsiyonel, default'lar `application.properties`
    icinde yorumlu): `INVALID_SIGNATURE_NOTIFICATION_ENABLED`,
    `INVALID_SIGNATURE_WEBHOOK_URL`, `INVALID_SIGNATURE_WEBHOOK_SECRET`,
    `INVALID_SIGNATURE_SLACK_WEBHOOK_URL`,
    `INVALID_SIGNATURE_SLACK_BOT_TOKEN`, `INVALID_SIGNATURE_SLACK_CHANNEL`,
    `INVALID_SIGNATURE_SLACK_INLINE_BASE64_ENABLED`,
    `INVALID_SIGNATURE_SLACK_INLINE_BASE64_MAX_BYTES`,
    `INVALID_SIGNATURE_NOTIFICATION_INCLUDE_CONTENT`,
    `INVALID_SIGNATURE_NOTIFICATION_MAX_CONTENT_SIZE_BYTES`,
    `INVALID_SIGNATURE_NOTIFICATION_CONNECT_TIMEOUT_MS`,
    `INVALID_SIGNATURE_NOTIFICATION_READ_TIMEOUT_MS`.
  - Yeni test bagimliligi (sadece test scope):
    `okhttp3:mockwebserver:4.2.2` — InvalidSignatureNotifier ve
    SlackFileUploader'in 3-adimli akisini in-process gercek bir TCP
    server'la birebir dogrular; HTTP davranisi mock'lanmadi, asil
    OkHttp pipeline'i kullanildi.
  - 36 yeni unit test (`InvalidSignatureNotifierTest`): gate
    davranislari (null/VALID/disabled/no-destination), generic webhook
    full payload + base64 content + sha256 hex, `includeContent=false`
    + `maxSize` override'lari, detached imza icin `originalDocument`
    alani, receiver 500 + malformed URL toleransi, Slack `attachments`
    color sidebar + Block Kit format + base64 sizmamasi, Slack hata
    listesi truncation, per-signature Mersel rejection kodlari, HMAC
    header'larinin secret olmadan/varken davranisi, HMAC'in body ve
    timestamp degisikliklerine duyarliligi, blank secret guvenligi,
    payload.result alaninin tum `VerificationResult` JSON kontrati,
    Slack 3-step file upload end-to-end (getUploadURLExternal → CDN
    binary POST → completeUploadExternal), file upload boyut sinirinda
    atlanma davranisi, Slack step 1 `ok:false` durumunda zincir
    kesilmesi. <strong>Slack inline base64 (Slack-only mod) testleri</strong>:
    default opt-out (chat kirletmeme), opt-in tek-chunk roundtrip,
    8KB icerigin coklu Block Kit section'larina chunk'lanmasi (her
    section ≤2900 char + drift'siz reassemble + decode roundtrip
    orijinal byte'lara dogru donus), boyut cap'i asildiginda
    omission notice + decode hint suppression, MockWebServer
    uzerinden end-to-end transfer.
    <strong>Defense-in-depth/async sozlesme testleri</strong>:
    malformed webhook URL, tum hedeflerin patolojik olmasi, bozuk
    serializer, receiver hang (caller HTTP'yi beklemiyor: elapsed <1s),
    async tetikleme (receiver 800ms delay'lerken caller <500ms doner),
    kanal izolasyonu (webhook patladiginda Slack yine tetikleniyor).
    <strong>Lazy init + null guard testleri</strong>: destination
    yokken OkHttpClient kurulmamasi, feature disabled iken aynisi,
    runtime config degisiminde null httpClient'a karsi NPE'siz davranis.
  - Yeni dokumantasyon: `docs/notifications/HOW_TO_USE.md` — operator
    rehberi (aktivasyon matrisi, webhook payload semasi, Node.js/Python/
    Java icin HMAC verification ornekleri, Slack bot kurulum adimlari,
    sorun giderme tablosu, pazardaki yerlesik cozumlere kiyas).

- **AIA (Authority Information Access) normalizing + caching katmani**:
  Eimzatr ekosistemindeki bazi ESHS'ler (ornek
  `http://depo.e-imzatriptal.com/sertifika/neshs-v3.cer`) ara CA sertifikasini
  `Content-Type: application/pkix-cert` ile servis ederken **raw DER yerine
  naked base64-encoded text** donuyor. Java `CertificateFactory` raw DER veya
  BEGIN/END header'li PEM kabul eder; naked base64'u reddeder ve DSS
  `NO_CERTIFICATE_CHAIN_FOUND` doner — gercerli bir imza zinciri ZINCIRSIZ
  goruluyordu. Yeni `NormalizingCachingAiaDataLoader` bu naked base64
  payload'larini decode edip DER'e cevirir; ayrica Caffeine cache ile ayni
  ara CA URL'ine yalnizca bir kez gidilir.
  - Yeni sinif: `NormalizingCachingAiaDataLoader implements DataLoader`
    (`services/aia` paketinde). Bir delegate DataLoader'i (tipik
    `CommonsDataLoader`) sarar. Normalize sirasi (idempotent — zaten DER
    veya PEM olana dokunmaz):
    1. DER mi? (`0x30 0x82` prefix — X.509 long-form length tag) → as-is.
    2. PEM mi? (`-----BEGIN` marker'i ilk 64 byte icinde) → as-is.
    3. Naked base64 mi? Whitespace strip + MIME decode + DER prefix
       kontrolu → decoded DER doner.
    4. Hicbiri eslesmezse orijinali doner (WARN log + hex prefix dump);
       DSS kendi hatasini raporlasin, biz maskeleyip yanlis bir sey
       uretmiyoruz.
  - Negative caching: bos response veya null da cache'lenir (kisa TTL'de
    ayni patolojik URL'i tekrar fetch etmek yerine memo'dan null doner).
    Exception ise cache'lenmez — transient olabilir, DSS retry'a aciktir.
  - Cache wiring: `RevocationServicesConfiguration` artik AIA icin bu
    decorator'i kuruyor; Caffeine cache Spring Boot Actuator uzerinden
    Prometheus'a publish ediliyor (`cache_size{cache="mersel.aia.fetch"}`,
    `cache_gets_total{cache="mersel.aia.fetch", result="hit|miss"}`,
    `cache_puts_total`, `cache_evictions_total`).
  - 2 yeni parametre (env var ile override edilebilir):
    - `verification.aia.cache.max-size` (default `256` — KamuSM
      ekosisteminde aktif ara CA sayisi <=20, 256 haftalarca rahat
      yeter).
    - `verification.aia.cache.ttl-seconds` (default `86400` = 24 saat —
      ara CA sertifikalarinin gecerlilik suresi yillarca oldugu icin
      gunluk TTL guvenli).
  - Serialization opt-out: `DataLoader` interface'i Serializable extends
    ettigi icin compiler `NormalizingCachingAiaDataLoader`'a da
    Serializable ekliyor; ancak canli durumu (HTTP delegate + Caffeine
    cache) transient — deserialize'da her ikisi de null olur ve sonraki
    cagri NPE atar. Bu durumu erkenden yakalamak icin sinifa `writeObject`
    ve `readObject` eklendi; her ikisi de `NotSerializableException`
    firlatir. Spring singleton bean yanlislikla session replication /
    distributed cache'e girerse runtime'da net hata alinir.
  - 24 yeni unit test (`NormalizingCachingAiaDataLoaderTest`): DER
    passthrough, PEM passthrough, naked base64 decode (sentetik 1500+ byte
    X.509 sertifikasi ile), Eimzatr endpoint regresyon repro'su,
    cache-hit-miss-eviction davranisi, negative caching, exception
    transient'ligi, multi-URL `get(List)` delegasyonu, `setContentType`
    passthrough, constructor invariant'lari (null delegate / negative
    cache size / negative TTL), serialization opt-out.

- **XAdES tek referansli imza patolojisi icin `RejectionCode` framework'u**:
  Mersel DSS Verifier artik DSS verdict'i `INVALID` olan imzalar icin de
  Turkiye ekosistemine ozgu **kataloglu tani kodu** raporlayabiliyor.
  `AppliedSuppression` (DSS INVALID → biz VALID, override) ile semantik
  olarak farkli yeni bir konsept: `AppliedRejection` (DSS INVALID → biz de
  INVALID, ama "neden" sorusuna kataloglu kod + somut kanit ile cevap
  veririz). Verdict degismez; yalniz tani kanali zenginlestirilir.
  - Yeni enum: `RejectionCode` (`models/enums` paketinde). Naming
    convention `MDSS-{LAYER}-{DESCRIPTIVE-SLUG}` — `SuppressionCode` ile
    ayni semayi paylasir; ayni kod hem suppression hem rejection olarak
    gorunmez (ekleme sirasinda calisma kontrolu yapilir).
  - Yeni model: `AppliedRejection` (`@JsonInclude(NON_NULL)`). Alanlar
    `code`, `title`, `reason`, `severity`, `originalIndication`,
    `originalSubIndication`, `evidence` (immutable map), `docsUrl`. Audit/
    compliance icin DSS'in *gercek* kararini (override oncesi) muhafaza
    eder — denetleyici "DSS aslinda ne demisti, biz neden bu kodu
    ekledik?" sorusuna kesin cevap alir.
  - Yeni alan: `SignatureInfo.appliedRejections` (List). Bos veya null ise
    DSS'in jenerik subIndication'i tek basina yeterli kabul edildi
    demektir.
  - Ilk kayitli kod: **`MDSS-XADES-LEGACY-TR-MISSING-SP-REFERENCE`** —
    XAdES imza yalnizca bir `<ds:Reference>` tasiyor; `<xades:SignedProperties>`
    elementi XML icinde mevcut fakat hicbir Reference ona pointing degil.
    ETSI EN 319 132-1 (XAdES-BES) iki referans (biri belge body'si, biri
    SignedProperties) zorunlulugu ihlali. Sonuc: `SigningTime`,
    `SigningCertificate` digest, `SignaturePolicyIdentifier`,
    `SignerRole`, `CommitmentTypeIndication` gibi imzanin anlamini
    tasiyan alanlar imza kapsami disinda kalir; post-signing modifiye
    edilebilir ve imza yine matematik olarak dogrulanir. Yapisal hata
    imzayi ureten yazilimda; iki referans uretilmelidir.
  - Severity `ERROR`. Verdict her zaman `INVALID`; rejection objesi
    yalnizca tani kanalidir. Operator DSS'in jenerik
    `SIG_CONSTRAINTS_FAILURE`'i yerine spesifik Mersel kodu ile yapisal
    nedeni gorur, log/grep ile filtreleyebilir.
  - Konfigurasyon flag'i: **`verification.tr-legacy-xades-rejection-enrichment-enabled`**
    (default `true`). Bu flag yalnizca tani kanalini kontrol eder; imzanin
    `valid=false` davranisini DEGISTIRMEZ. Operator enrichment'i kapatmak
    isterse Mersel kodu uretilmez, DSS'in jenerik subIndication'i tek
    basina raporlanir.
  - Detector genisletmesi (`LegacyTurkishXadesTypeUriDetector`): yeni P3
    patolojisi (MISSING_SP_REFERENCE) eklendi. P1/P2 (TYPE_URI varyantlari,
    suppression) onceligini korur — ilk eslesme doner. Detector artik
    `LegacyTurkishXadesAnomaly` immutable kayit doner (kind + evidence);
    eski `String detect(byte[])` API'si yeni `LegacyTurkishXadesAnomaly
    detectAnomaly(byte[])` ile yer degistirdi (canonical API).
  - **Per-SignedProperties-Id evaluation**: P3 mantigi multi-signature
    senaryolarini da dogru ele alir. Tek SP varsa konservatif Type-only
    fallback korunur (geriye donuk uyum); birden fazla SP varsa her Id
    icin ayri URI fragment kontrolu yapilir, Type-only fallback
    uygulanmaz (hangi SP'ye isaret ettigi belirsiz). "A bagli, B degil"
    senaryosunda B artik dogru flag edilir.
  - 16 yeni unit test (`LegacyTurkishXadesTypeUriDetectorTest` P3
    bolumu): standart XAdES'te P3 atlanmasi, sadece URI fragment ile
    bagli SP, sadece Type ile bagli SP (konservatif fallback), multi-sig
    tum bagli, multi-sig mixed (A bagli + B bagsiz → B flag), multi-sig
    her ikisi de bagsiz (ilk dokuman sirasinda flag), Type URI varyanti
    onceligi (P1/P2 P3'ten once kazanir), SignedProperties yok, prefixsiz
    namespace.
  - 9 yeni unit test (`AppliedRejectionTest`): code/severity sabitleri,
    docs URL sabiti, immutability, SignatureInfo exposure, JSON
    serialization, `@JsonInclude(NON_NULL)` davranisi, RejectionCode
    namespace'inin SuppressionCode ile carismamasi.

- **`docs/rejections/` dokumantasyon klasoru**: Her kayitli `RejectionCode`
  icin detayli MD sayfasi.
  - [`docs/rejections/README.md`](docs/rejections/README.md) — index +
    naming convention + kararlilik kurallari + severity rehberi +
    contributor guide.
  - [`docs/rejections/MDSS-XADES-LEGACY-TR-MISSING-SP-REFERENCE.md`](docs/rejections/MDSS-XADES-LEGACY-TR-MISSING-SP-REFERENCE.md)
    — sorun ozeti, dogru iki-referansli yapi vs. tek-referansli regresyon,
    saldiri yuzeyi tablosu (SigningTime / SigningCertificate /
    SignaturePolicyIdentifier / SignerRole / CommitmentTypeIndication
    icin tahrifat senaryolari ve pratik etkileri), yasal uyumluluk
    cercevesi (eIDAS / 5070 sayili kanun / ETSI EN 319 132-1), cozum
    (imzayi ureten yazilimin sorumlulugu — iki referans uretmelidir),
    tetik kosullari, API yanit ornegi, log ornegi.
  - [`docs/suppressions/README.md`](docs/suppressions/README.md) altina
    rejection klasorune cross-reference notu eklendi.

### Changed
- **`SignatureVerificationService` (lite verifier) — INVALID
  bildirim entegrasyonu eklendi**: Onceden yalniz
  `AdvancedSignatureVerificationService` notifier'a baglanmisti;
  `SignatureVerificationService` da `INVALID` doneriyordu ama
  bildirim sessizce atlaniyordu. `UnifiedVerificationController` su
  an yalniz advanced verifier'i kullandigi icin production'da sorun
  degildi, ama gelecekte birisi lite verifier'i bir endpoint'e
  baglarsa bildirim akisinin <em>otomatik</em> aktif olmasi icin
  defansif integration eklendi. Ayni 3-katmanli try/catch pattern:
  `@Autowired(required=false)` (bean yoksa verifier yine calisir),
  `Throwable` outer catch (verifier'in son perdesi),
  `originalDocument.getBytes()` ayri try/catch (temp-file IO
  izolasyonu).

- **`AdvancedSignatureVerificationService.processSignature(...)` —
  TR-ozel patoloji degerlendirmesi tekleştirildi**: gate kontrolu ve
  detector cagrisi tek bir noktada yapiliyor; sonuc (anomaly objesi) iki
  evaluate metodu arasinda paylasiliyor. Eskiden `evaluateTrLegacyXadesTolerance`
  ve `evaluateTrLegacyXadesRejection` ayri ayri `matchesTrLegacyXadesGate`
  + `detectAnomaly` cagiriyordu — buyuk UBL faturalarda (100KB+) ayni XML
  iki kez regex parse ediliyordu. Yeni akis tek pass.
  - Evaluate metodlarinin imzalari sadelesti: `signatureWrapper`,
    `detailedReport`, `originalXmlBytes` parametreleri cikarildi; yerine
    onceden tespit edilmis `LegacyTurkishXadesAnomaly` objesi geliyor.
- **`AdvancedSignatureVerificationService.collectErrorsAndWarnings(...)` —
  rejection enrichment iken cift hata satiri kaldirildi**: Rejection
  devredeyken `validationErrors` icine iki ayri satir ekleniyordu:
  - `[MDSS-XADES-LEGACY-TR-MISSING-SP-REFERENCE] <reason>` (Mersel
    kataloglu).
  - `Imza uyarisi: SIG_CONSTRAINTS_FAILURE (Kritik hata)` (DSS jenerik).
  API tuketicileri "kac hata var?" sorusunda iki cevap aliyordu, ayni
  yapisal sorun icin tekrarli bilgi. Artik rejection devredeyken jenerik
  satir atlanir; Mersel kataloglu satir tek ana hata olarak kalir.
- **`LegacyTurkishXadesTypeUriDetector` API canonical'i degisti**:
  `detect(byte[])` (eski) → `detectAnomaly(byte[])` (yeni). Eski API
  P3 patolojisini raporlayamadigi icin yeni canonical metoda gecis
  yapildi; her caller `LegacyTurkishXadesAnomaly` objesini alir.

### Fixed
- **Multi-signature `MISSING_SP_REFERENCE` false-negative'i**: Detector'in
  onceki fast-negative gate'i ("XML'de herhangi bir Type=SP Reference
  varsa P3'u atla") multi-signature senaryosunda Signature-B'nin
  bagsiz SignedProperties'ini kaciriyordu (Signature-A'nin dogru
  Reference'i butun XML icin gate'i kapatiyordu). Yeni per-SP-Id mantik
  her Id'yi bagimsiz degerlendirir.
  Once SIMPLE mod tuketicisi yalniz `signerCertificate.revocation`'i goruyordu
  — "leaf GOOD ama bir ara CA REVOKED" gibi senaryolar yalniz COMPREHENSIVE
  modda `certificateChain[].revocation` alt nesneleriyle ifsa ediliyordu.
  Yeni alan `SignatureInfo.chainRevocationStatus` her iki modda dolar; tek
  bir enum string ile tuketicinin zincirin geneline dair tek bakista dogru
  karari vermesini saglar. Detay icin yine `level=COMPREHENSIVE` gerekir.
  - Yeni enum: `ChainRevocationStatus` (`models/enums` paketinde) — 5 deger:
    - `ALL_GOOD` — leaf + tum ara CA'lar GOOD.
    - `LEAF_REVOKED` — leaf REVOKED (CA durumuna bakilmaz, en kritik sinyal).
    - `LEAF_GOOD_CA_REVOKED` — leaf GOOD ama bir ara CA REVOKED. `signer-strict`
      profilinde imza yine `valid: true` (CA icin `NotRevoked=WARN`); `strict`
      profilinde `valid: false` + `REVOKED_CA_NO_POE` sub-indication.
    - `UNKNOWN` — leaf UNKNOWN, ya da leaf GOOD ama zincirde UNKNOWN var.
    - `NOT_CHECKED` — hicbir cert icin revocation kontrolu yapilmadi
      (cevrimdisi mod, B-level imza, responder hep down).
  - Oncellendirme: leaf REVOKED > leaf UNKNOWN > CA REVOKED > CA UNKNOWN
    > ALL_GOOD. Leaf'in durumu CA'dan once kazanir — guvenlik-first.
  - Yeni metod: `RevocationInfoExtractor.computeChainStatus(List<CertificateWrapper>)`
    — DSS DiagnosticData zinciri uzerinden enum'u hesaplar. Root cert icin
    DSS revocation token uretmedigi (`null`) durumda sessizce atlar.
  - `AdvancedSignatureVerificationService.populateSignatureInfo(...)` her
    iki modda da bu metodu cagiriyor — SIMPLE'da da gorunur.
  - 14 yeni unit test: `RevocationInfoExtractorTest` (10 yeni — `computeChainStatus`
    icin null/empty, ALL_GOOD, LEAF_REVOKED, leaf UNKNOWN > CA REVOKED,
    LEAF_GOOD_CA_REVOKED, leaf GOOD + CA UNKNOWN, leaf missing + CA var,
    nothing checked, CA REVOKED > CA UNKNOWN, tek elemanli zincir),
    `SignatureInfoTest` (4 yeni — setter/getter round-trip, null default,
    JSON enum adi, NON_NULL omit).
  - **Onemli kavramsal not**: Bu alan dogrulama kararini DEGISTIRMEZ.
    DSS policy zincirin tamamini `SigningCertificate` + `CACertificate`
    bloklari uzerinden kendi kurallari cercevesinde kontrol eder.
    `chainRevocationStatus` yalniz UI/audit gorunurlugu icin bir ozet
    sinyal — `signatures[].valid` hep DSS policy karariyla belirlenir.

- **OCSP/CRL sonuclari artik response'a yansiyor** (`signerCertificate.revocation`
  + `tsaCertificate.revocation`):
  Daha once `CertificateInfo.revoked` hardcoded `false`, `revocationReason` /
  `revocationDate` / `revocationTime` hicbir zaman set edilmiyordu —
  REVOKED bir sertifika icin bile response'da `"revoked": false` goruluyordu.
  Yeni davranis: DSS DiagnosticData'daki revocation token'larindan en uygun
  olani secilip zengin bir `RevocationInfo` alt nesnesi olarak response'a
  eklenir; geriye donuk alanlar (`revoked`, `revocationReason`,
  `revocationDate`, `revocationTime`) da gercek degerle dolar.
  - Yeni model: `RevocationInfo` (`@JsonInclude(NON_NULL)`); alanlar
    `source` (OCSP|CRL), `status` (GOOD|REVOKED|UNKNOWN), `revocationDate`,
    `revocationReason`, `producedAt`, `thisUpdate`, `nextUpdate`,
    `responderUrl`, `origin` (EXTERNAL|CACHED|REVOCATION_VALUES|...).
  - Yeni alan: `CertificateInfo.revocation`. Revocation token hic yoksa
    (`null`) JSON'a dusmez — `@JsonInclude(NON_NULL)` ile sessiz omit.
  - Yeni component: `RevocationInfoExtractor` (`services/util` paketinde).
    SRP gozeterek `AdvancedSignatureVerificationService`'ten ayri tutuldu;
    REVOKED varsa onu, yoksa en guncel `productionDate`'li token'i secer
    (security-first policy). Tum DSS exception'lari defensive yutulur.
    - `extractFor(CertificateWrapper)` — DSS DiagnosticData'dan extraction
      (imza dogrulama akisi).
    - `fromToken(RevocationToken<?>)` — ham OCSP/CRL token'larindan
      extraction (standalone timestamp dogrulama akisi). Generic API:
      hem OCSPToken hem CRLToken icin tek arayuz.
    - `isNotRevoked(CertificateWrapper)` — `ValidationDetails` icin
      hizli kontrol.
  - Origin bilgisi LT-level imzalarda gomulu revocation'i ayirt etmeyi
    saglar: `EXTERNAL` = canli sorgu, `CACHED` = Caffeine hit,
    `REVOCATION_VALUES` / `CMS_SIGNED_DATA` = imzanin icinde gomulu kanit.
  - `ValidationDetails.certificateNotRevoked` artik hardcoded `true` degil;
    DSS DiagnosticData'dan gercek durum okunur. Cevrimdisi mod / revocation
    verisi yok durumunda `true` doner (strict policy bunu zaten
    `RevocationDataAvailable=FAIL` ile yakalar).
  - **Timestamp dogrulama akisinda da simetri**:
    - `AdvancedTimestampVerificationService.checkRevocation(...)` artik
      sorgu sonucundaki OCSPToken/CRLToken'i `RevocationInfo`'ya cevirip
      `RevocationCheckResult.revocationInfo`'ya koyar; caller bunu
      `applyRevocationToCertInfo(certInfo, info)` static helper'i ile TSA
      sertifika response'una yansitir. Eskiden `tsaCertificate.revoked`
      hardcoded `false` goruluyordu — artik gercek durum.
    - `TimestampVerificationService` (basit `/timestamp/verify` endpoint)
      eskiden TSA cert icin hicbir revocation kontrolu yapmiyordu; artik
      `online-validation-enabled=true` iken OCSP/CRL'i sorgulayip ayni
      `applyRevocationToCertInfo(...)` ile TSA cert info'sunu zenginlestiriyor.
      Online validation kapaliysa eski davranis korunur.
  - 27 yeni unit test: `RevocationInfoTest` (6), `CertificateInfoRevocationTest`
    (4), `RevocationInfoExtractorTest` (17 — `extractFor` icin 10 + `fromToken`
    icin 7 senaryo: GOOD/REVOKED/UNKNOWN, OCSP/CRL, alan-bazli exception
    toleransi, bos sourceURL, subtyping), `AdvancedTimestampVerificationServiceTest`
    (5 — `applyRevocationToCertInfo` static helper'inin GOOD/REVOKED/UNKNOWN
    /null davranisi).

- **Revocation retry — anlik flake toleransi (strict-safe)**:
  Strict policy (signer-strict / strict) revocation verisini ZORUNLU
  isaretler; tek bir KamuSM 503 / connection reset / TLS glitch gecerli
  bir e-Faturayi <code>INDETERMINATE/NO_REVOCATION_DATA</code>'ya
  dusururdu. Yeni decorator katmani anlik flake'i gercek kesintilerden
  ayirir — anlik flake'te retry basarili, gercek kesintide tum retry
  tukenince hala FAIL doner (yani "iptal mi belli degil"i asla VALID
  gostermez).
  - Yeni sinif: `RetryPolicy` — immutable deger nesnesi. Field invariant'i
    constructor'da fail-fast: <code>maxAttempts >= 1</code>,
    <code>maxBackoffMs >= initialBackoffMs</code>,
    <code>backoffMultiplier >= 1.0</code>,
    <code>0 <= jitterRatio <= 1.0</code>.
  - Yeni interface: `Sleeper` — `Thread.sleep` abstraction'i (test
    deterministik kalsin diye); production'da `Sleeper.threadSleep()`.
  - Yeni sinif: `RetryExecutor` — generic exponential backoff + jitter
    runner. Davranis sozlesmesi: supplier `null` donerse retry YAPILMAZ
    (transient degil); `RuntimeException` firlatirsa policy tukene kadar
    dener, son exception caller'a yeniden firlatilir. Sleep sirasinda
    `InterruptedException` -> interrupt flag restore + retry'larin
    agresif sonlanmasi.
  - Yeni decorator: `RetryingOCSPSource implements OCSPSource` —
    `OnlineOCSPSource` ile `LoggingCachingOCSPSource` arasinda konumlanir
    (cache hit retry'a girmez, sadece HTTP fetch hatalarinda devreye girer).
  - Yeni decorator: `RetryingCRLSource implements CRLSource` — ayni mantik.
  - Wiring: `RevocationServicesConfiguration` buildRetryPolicy()
    helper'i ile config'i policy'ye cevirir. `policy.maxAttempts > 1`
    ise decorator devreye girer, aksi halde direkt online source.
    Decorator sirasi: `Online -> Retrying -> LoggingCaching ->
    CertificateVerifier`.
  - 6 yeni parametre (tamami env var ile override edilebilir):
    - `verification.revocation.retry.enabled` (default `true`)
    - `verification.revocation.retry.max-attempts` (default `3`)
    - `verification.revocation.retry.initial-backoff-ms` (default `200`)
    - `verification.revocation.retry.max-backoff-ms` (default `2000`)
    - `verification.revocation.retry.backoff-multiplier` (default `2.0`)
    - `verification.revocation.retry.jitter-ratio` (default `0.2`)
  - 30 yeni unit test: `RetryPolicyTest` (10), `RetryExecutorTest` (9),
    `RetryingOCSPSourceTest` (6), `RetryingCRLSourceTest` (5).
    Mock'lanan `Sleeper` ile retry sayilarini, sleep progression'unu
    ve interrupt davranisini saniyelerce yavaslamadan dogruluyoruz.
  - Worst-case latency hesabi (audit icin): bir token icin
    `maxAttempts * httpTimeout + Σ backoffs`. Default'larla
    `3 * 10s + (0.2s + 0.4s) ~ 30.6s`. Tipik flake yalniz 0.2-0.4s ekler.

- **Revocation cache observability — Prometheus metrics**:
  `LoggingCachingOCSPSource` ve `LoggingCachingCRLSource` icindeki Caffeine
  cache instance'lari artik Spring Boot Actuator uzerinden Prometheus'a
  publish ediliyor. `/actuator/prometheus` endpoint'inde gorunen metric
  aileleri (her ikisi de hem `mersel.revocation.ocsp` hem
  `mersel.revocation.crl` tag'iyle ayni anda):
  - `cache_size` — anlik cache entry sayisi.
  - `cache_gets_total{result="hit"|"miss"}` — fetch istegi sayilari;
    hit-rate buradan turetilir.
  - `cache_puts_total` — cache'e girilen response sayisi (REVOKED/GOOD;
    UNKNOWN ve null bilincli olarak cache'lenmez).
  - `cache_evictions_total` — TTL veya size limit kaynakli evict sayisi.
  - Operatorel kullanim: KamuSM responder yavasligini izlemek icin
    `rate(cache_gets_total{result="miss"}[5m])`; gercek HTTP yuku icin
    `rate(cache_puts_total[1h])`.
  - Implementasyon: `RevocationServicesConfiguration` bean yaratimi
    sirasinda `CaffeineCacheMetrics.monitor(registry, cache, name)` cagrisi
    yapiyor. {@link io.micrometer.core.instrument.MeterRegistry}
    `ObjectProvider` ile inject ediliyor — graceful degradation: registry
    yoksa (orn. minimal test slice) metric kaydi atlanir, cache calismaya
    devam eder.
  - Wrapper'lara minimal eklenti: `public Cache<String, ?> caffeineCache()`
    accessor — Spring tarafinda metric binding icin; Micrometer bagimliligi
    bilincli olarak wrapper'a sizmaz (dependency yonu tek istikamette).

### Fixed
- **Sertifika iptal durumu response'a yansimiyordu** (kritik audit/compliance
  bug'i): `AdvancedSignatureVerificationService.extractCertificateInfo(...)`
  icindeki <code>boolean isRevoked = false; // DSS 6.3'te revocation bilgisi
  farkli sekilde aliniyor</code> hardcoded'u ve
  `createComprehensiveValidationDetails` icindeki <code>setCertificateNotRevoked(true);
  // DSS 6.3'te farkli kontrol</code> hardcoded'u temizlendi. Imzanin
  `valid` field'i zaten DSS policy tarafindan dogru raporlaniyordu (REVOKED
  sertifikalar `INDETERMINATE` veya `TOTAL_FAILED` doneriyordu), ancak
  `signerCertificate.revoked`, `revocationReason`, `revocationDate`,
  `validationDetails.certificateNotRevoked` alanlari hep "iptal degil"
  goruluyordu — UI ve audit tooling'i yaniltici. Artik tum bu alanlar DSS
  DiagnosticData'dan dogru sekilde dolduruluyor.
- **`CertificateInfoExtractor` icinde yaniltici hardcoded `setRevoked(false)`
  satiri temizlendi**: Bu extractor ham `CertificateToken`'dan calisir ve
  DSS DiagnosticData yoktur; revocation bilgisi uretemez. Eski kodda hardcoded
  `false` set ediliyordu — caller bunu override etmediyse REVOKED bir TSA cert
  bile "iptal degil" goruluyordu. Artik bu satir kaldirildi (primitive boolean
  default'u olan `false` zaten korunur), revocation alanlarinin set edilmesi
  sorumlulugu caller'a (timestamp dogrulama akisina) verildi.
- **Davranis degisikligi — `CertificateInfo.valid` artik revocation'i da hesaba
  katar**: Eskiden `valid = !expired` formulu kullaniliyordu (`isRevoked` hep
  hardcoded `false` oldugu icin). Yeni formul: `valid = !expired && !revoked`.
  Pratik sonuc: suresi gecmemis fakat REVOKED bir sertifika eskiden
  `valid: true` raporlaniyordu, artik `valid: false` doner. Bu davranissal
  dogru hareket; sadece API tuketicileri eski yanilgiya gore ozel bir
  ozumleme yaptilarsa fark edebilir.

## [0.3.1] - 2026-05-23

### Added
- **XAdES paketleme tipi raporlamasi** (`SignatureInfo.signaturePackaging`):
  Her XAdES imzasi icin paketleme tipi W3C XMLDSig terminolojisiyle
  raporlaniyor — `ENVELOPED` (imza belgenin icinde, UBL e-Fatura kalibi),
  `ENVELOPING` (data `ds:Object` icinde) veya `DETACHED` (data ayri). DSS
  6.3 bu bilgiyi verification akisinda hicbir reports/diagnostic alaninda
  expose etmiyor (sadece imza URETIRKEN parametre aliyor); biz DOM
  seviyesinde `ds:SignedInfo/ds:Reference` yapisini okuyarak tespit
  ediyoruz.
  - Yeni enum: `SignaturePackaging` — sabit isimleri DSS upstream
    `eu.europa.esig.dss.enumerations.SignaturePackaging` ile birebir ayni
    (istemcide mapping katmani gerekmez).
  - Yeni utility: `XadesSignaturePackagingDetector` — tip-bazli,
    sira-bagimsiz algoritma. `Reference.Type` attribute'una gore meta
    referanslari (SignedProperties, KeyInfo/X509Data, KamuSM legacy
    `…/v1.3.2/XAdES.xsd#SignedProperties` varyanti dahil) paketleme
    kararindan disliyor, kalan data ref(ler)i icin
    `enveloped-signature` transform / bos URI / `#objId` -> internal
    `ds:Object` ayrimini yapiyor.
  - `AdvancedSignatureVerificationService` wiring: validator'dan
    `AdvancedSignature` listesi alinip her imza icin paketleme
    hesaplaniyor; `signatureId -> packaging` map'i `processSignature`'a
    aktariliyor. CAdES/PAdES icin alan `null` -> `@JsonInclude(NON_NULL)`
    sayesinde JSON'a dusmuyor.
  - Best-effort: DOM tespit hatasi verification akisini bloklamaz, WARN
    log dusup paketleme alani null geri doner.
  - 13 unit test (`XadesSignaturePackagingDetectorTest`): TUBITAK BES
    sirasi (SignedProperties once), DSS-orijinal sirasi (data once),
    URI=#objId iC ds:Object, external URI, AXA SIGORTA e-Fatura
    ApplicationResponse regresyon testi, KamuSM legacy SignedProperties
    Type URI meta-filtreleme, UnsignedSignatureProperties altindaki
    nested Reference'larin yoksayilmasi.
  - 4 unit test (`SignatureInfoTest`): setter/getter round-trip, null
    default, JSON enum sabit-adi serializasyonu, `NON_NULL` davranisi.
  - 2 unit test (`SignaturePackagingTest`): enum sabit isimleri W3C/DSS
    upstream uyumu, arity guard.
- **Applied Suppressions / audit trail**: Mersel DSS Verifier'in DSS karari
  uzerine *override* uyguladigi her durum artik response icinde yapilandirilmis
  olarak raporlaniyor. Yeni `signatures[i].appliedSuppressions` alani:
  - `code` — kararli, public API kontrati olan tanimlayici (ornek:
    `MDSS-XADES-LEGACY-TR-TYPE-URI`).
  - `title`, `reason`, `severity` (`INFO` / `WARN` / `CRITICAL`).
  - `originalIndication`, `originalSubIndication` — DSS'in *gercek* karari
    (override oncesi). "DSS aslinda ne demisti, biz ne yaptik" sorusuna kesin
    cevap; audit/compliance icin kritik.
  - `evidence` — override'i tetikleyen somut delil (free-form key/value;
    her kod icin sema farklilasir).
  - `docsUrl` — GitHub repo altinda `docs/suppressions/<CODE>.md` dosyasina
    isaret eder; operatore tek tikla detayli sebep + tolerans kurali +
    severity gerekcesi + kapatma yonergesi.
  - Yeni model siniflari: `AppliedSuppression`, `SuppressionCode` (enum;
    naming: `MDSS-{LAYER}-{DESCRIPTIVE-SLUG}`).
  - Ilk kayitli kod: `MDSS-XADES-LEGACY-TR-TYPE-URI` — TR-legacy XAdES
    SignedProperties Type URI toleransinda otomatik atanir.
  - 6 unit test (`AppliedSuppressionTest`): naming convention guard,
    kararli code string'leri, JSON serializasyon, `@JsonInclude(NON_NULL)`
    davranisi, immutable `evidence` map'i.
- **Suppression dokumantasyon klasoru**: [`docs/suppressions/`](docs/suppressions/)
  altinda her kayitli kod icin detayli MD sayfasi.
  - [`docs/suppressions/README.md`](docs/suppressions/README.md) — index +
    naming convention + kararlilik + severity rehberi + contributors guide.
  - [`docs/suppressions/MDSS-XADES-LEGACY-TR-TYPE-URI.md`](docs/suppressions/MDSS-XADES-LEGACY-TR-TYPE-URI.md)
    — TR-legacy XAdES Type URI toleransinin tam dokumani: sorun aciklamasi,
    6 tetik kosulu, sonuc tablosu, ornek audit kaydi, risk degerlendirmesi.

### Changed
- `validationWarnings` icindeki TR-toleransi mesajinin onune kod prefix'i
  eklendi (ornek: `[MDSS-XADES-LEGACY-TR-TYPE-URI] ...`); operatorler log
  uzerinde grep edebilir.
- `AdvancedSignatureVerificationService.applyTrLegacyXadesToleranceIfApplicable`
  artik `evaluateTrLegacyXadesTolerance` adina sahip; boolean yerine
  `AppliedSuppression` dondurur ki audit kaydi tek noktadan uretilsin.

## [0.3.0] - 2026-05-22

### Added
- **TR-Legacy XAdES SignedProperties Type URI toleransi**: KamuSM / GIB
  ekosistemindeki bazi imzalama araclari, XAdES `Reference` Type URI'sini
  standart disi yaziyor (ornek: `http://uri.etsi.org/01903/v1.3.2/XAdES.xsd#SignedProperties`,
  standartta olmasi gereken `http://uri.etsi.org/01903#SignedProperties`).
  Eclipse DSS spec'e harfiyen uydugu icin bu imzalari `INDETERMINATE /
  SIG_CONSTRAINTS_FAILURE` ile reddederken, TUBITAK Imzager ve KamuSM tarafi
  bu imzalari kabul ediyor. Bu surumden itibaren Mersel DSS Verifier de —
  kriptografik butunluk dogruysa — bu Turkiye-ozel uretici hatasini affediyor.
  - Yeni utility: `LegacyTurkishXadesTypeUriDetector` (byte-level pattern
    matching, jenerik bir SIG_CONSTRAINTS bypass'i degil; `01903 + .xsd +
    #SignedProperties` paterni dis,inda hicbir SIG_CONSTRAINTS_FAILURE turunu
    affetmez).
  - `AdvancedSignatureVerificationService.processSignature(...)`: tolerans
    altI kosulun tumu saglandiginda devreye girer (config flag, indication,
    subIndication, `signatureIntact && signatureValid`, BBB SAV'da yalniz
    `BBB_SAV_ISQPMDOSPP` FAIL, XML'de patern eslesmesi).
  - Override edildiginde DSS'in `INDETERMINATE` indication'i `TOTAL_PASSED`'e
    yukseltilir, `validationErrors` yerine acik bir `validationWarnings` mesaji
    olusturulur, `verification.log`'a olay tek satirda kaydedilir.
  - 11 unit test (`LegacyTurkishXadesTypeUriDetectorTest`): standart URI'ler
    (xades111, xades122, xades132), case insensitive Reference/Type/prefix
    varyasyonlari, Turkce karakter encoding, false-positive trap'leri.
- Konfigurasyon flag'i: `verification.tr-legacy-xades-tolerance-enabled`
  - ENV var: `TR_LEGACY_XADES_TOLERANCE` (default `true`).
  - Default `true` olmasinin nedeni: bu API zaten Turkiye ekosistemi icin
    uretildi; TUBITAK Imzager paralelinde davranmasi onceliklidir.
  - eIDAS-QES paralelinde davranmak isteyen kurumsal operatorler `false`
    yaparak DSS'in stricte davranisina geri donebilir.

### Changed
- `AdvancedSignatureVerificationService.collectErrorsAndWarnings(...)` artik
  TR-toleransi farkindadir; toleransli imzalarda `validationErrors` listesini
  bos birakir, sebebi `validationWarnings`'e operatore yonelik dille yazar.
- `VerificationConfiguration` sinifina `trLegacyXadesToleranceEnabled` getter/
  setter ve detayli javadoc eklendi.

## [0.2.1] - 2026-05-22

### Added
- GIB / TUBITAK Mali Muhur v3 imzali XAdES dokumanlarinin DSS uzerinde
  dogrulanabilmesi icin `EcdsaXmlSignaturePreprocessor` eklendi. ASN.1
  DER-encoded ECDSA `SignatureValue`'larini W3C XMLDSig raw `r||s` formatina
  donusturur; SignedInfo digest'leri korunur.
- 11 CI-safe unit test (`EcdsaXmlSignaturePreprocessorTest`): BouncyCastle ile
  runtime synthetic fixture uretir, hicbir external dosyaya bagimli degildir.
- Emergency kill-switch: `verification.ecdsa-der-preprocessor-enabled` (default `true`).
- Release surec altyapisi:
  - `scripts/release.sh` (lokal release hazirlama)
  - `scripts/bump-version.sh` (SemVer bump)
  - `scripts/extract-release-notes.sh` (CHANGELOG bolum cikartici)
  - `scripts/build-release-notes.sh` (release notes + provenance)
  - `scripts/check-changelog-updated.sh` (PR guard)
  - `.github/workflows/release.yml` (immutable GitHub Release pipeline)
  - `.github/workflows/changelog-check.yml` (PR-time CHANGELOG kontrolu)
  - `docs/RELEASE_PROCESS.md` (release dokumantasyonu)
- `pom.xml`'e build provenance plugin'leri:
  - `maven-jar-plugin` manifestEntries (Implementation-*, Build-*, X-Mersel-*)
  - `spring-boot-maven-plugin` build-info goal (-> /actuator/info)
  - `maven-source-plugin` (sources.jar)
  - `cyclonedx-maven-plugin` 2.8.0 (CycloneDX 1.5 SBOM)
  - `project.build.outputTimestamp` (reproducible builds Maven 3.6.1+)

### Changed
- `AdvancedSignatureVerificationService` ve `SignatureVerificationService`:
  XML byte'larini DSS'e gecmeden once `EcdsaXmlSignaturePreprocessor`'dan
  gecirir; preprocessor sertifika EC degilse veya gerekli kosullar saglanmazsa
  no-op doner.

---

## [0.2.0] - 2026-05-17

### Added
- **DSS 6.3 CAdES backend**: `dss-cms-object` modülü `pom.xml`'e eklendi.
  DSS 6.3'ten itibaren `dss-cades` artık `ICMSUtils` için runtime
  implementasyonu gerektiriyor; eksikse CAdES doğrulaması 500 +
  `"No implementation found for ICMSUtils in classpath"` ile patlıyordu.
- **DSS 6.3 PAdES backend**: `dss-pades-pdfbox` modülü eklendi ve
  `pdfbox` 2.0.24 → **3.0.5** yükseltildi. Eski pdfbox'la PAdES doğrulaması
  `NoSuchFieldError: streamCache` runtime hatası veriyordu.
- **Production-grade validation policy mimarisi**: KamuSM/Mali Mühür için
  iki built-in profil + tam custom override desteği.
    - `policy/kamusm-signer-strict-constraint.xml` — **DEFAULT**:
      İmzacı sertifika için OCSP/CRL **FAIL** (iptal kontrolü zorunlu),
      ara CA için **WARN** (kısa kesintilerde valid e-Faturalar
      INDETERMINATE'e düşmesin), TS signing cert için **WARN** (TSA iptali
      nadirdir). Mali Mühür üretim default'u.
    - `policy/kamusm-strict-constraint.xml` — eIDAS-QES paraleli:
      İmzacı + ara CA + TS signer için **FAIL**. Online OCSP/CRL altyapısı
      kesintisiz çalışan ortamlar için maksimum güvenlik profili.
    - `dss.policy.profile=signer-strict|strict` ile profil seçimi
      (env: `DSS_POLICY_PROFILE`).
    - `dss.policy.path=file:|classpath:|http(s):` ile tam custom XML
      (env: `DSS_POLICY_PATH`). Set edilirse `profile` ignore edilir.
      Production'da typical: `file:/etc/mersel-dss-verify/policy.xml`
      (k8s ConfigMap/Secret ile mount).
    - Policy XML'leri DSS native `SigningCertificate` / `CACertificate` /
      `Timestamp.SigningCertificate` node'larıyla **CA, ara, imzacı**
      katmanları için ayrı davranış geçilebilir biçimde yapılandırıldı.
- **CertificateInfo.trusted alanı doldurulmaya başlandı**: önceki
  versiyonda her sertifika için `trusted=false` dönüyordu; DSS diagnostic
  data'sının `CertificateWrapper.isTrusted()` çıktısı DTO'ya yansıtıldı.

### Changed
- `AdvancedSignatureVerificationService.openValidationPolicyStream()` artık
  **fail-fast**: explicit verilen `dss.policy.path` erişilemezse
  `VerificationException` atar (sessiz DSS default'a düşmek prod riski).
  Built-in profil XML'i jar'da yoksa da fail-fast — sadece "bilinmeyen
  profil ismi" verildiğinde default profile düşülür ve **WARN** loglanır.
- `AdvancedSignatureVerificationService.validateDocument(...)` policy
  stream'i try-with-resources ile yönetiyor.
- Startup'ta `@PostConstruct` sanity check: profil + `online-validation-enabled`
  kombinasyonu çelişkiliyse (örn. signer-strict + online=false) yüksek
  sesle uyarır — operatörün dikkatini çeker, davranışı değiştirmez.
- `ValidationReportLogger.logDetailedReport` çağrısı `INFO` yerine
  `DEBUG` seviyesinde (gürültü engellendi; ihtiyaç olduğunda logback
  level=DEBUG ile açılır).

### Removed
- **`policy/kamusm-permissive-constraint.xml`** kaldırıldı. Her katmanda
  revocation kontrollerini WARN'a indirmek production senaryosu için
  güvenli bir default değildi (iptal edilmiş imzacı sertifikalar "valid"
  görünebilirdi). Test ortamları kendi `dss.policy.path`'lerini mount
  etmeli (örn. `mersel-dss-signer-api-java` test container'ı bunu yapıyor).
- **`VERIFICATION_POLICY=STRICT|RELAXED` property** kaldırıldı.
  `VerificationConfiguration.verificationPolicy` field/getter'ı vardı ama
  hiçbir karar akışında okunmuyordu — operatör `RELAXED` yapsa bile
  davranış değişmiyordu. **Sessiz no-op'lar yanıltıcı**: kaldırıldı.
  DSS validation davranışı `dss.policy.profile` (signer-strict|strict) +
  `dss.policy.path` (custom XML override) ile yönetilir; rapor seviyesi
  katılık için `verification.strict-mode` (ENV: `VERIFICATION_STRICT_MODE`)
  kullanılmaya devam edilir. application-test.properties ve README'den
  de referanslar temizlendi.

### Fixed
- **`AdvancedSignatureVerificationService.createComprehensiveValidationDetails`**:
  `details.setCertificateChainValid(!signatureWrapper.isSignatureIntact())`
  çağrısı açık bir typo'ydu (imza sağlamsa zincir invalid mantığı).
  Doğru kaynak `signatureWrapper.isTrustedChain()`.

### Known limitations
- `dss.policy.path` Spring Resource paterni kullanır
  (`classpath:`, `file:`, `http(s):`); kompleks URI rewrite/auth header
  yapıları için ek adapter yazılmalı.
- pdfbox 3.x JDK 8 ile çalışır ama JPMS modüllerine geçen projeler için
  upgrade path ayrıca planlanmalı.

---

## [0.1.0] - 2026-03-11

### Added
- Ilk release.

---

> **Versioning & Kategori rehberi:** [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md).
