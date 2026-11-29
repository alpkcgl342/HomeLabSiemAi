# Yapay Zeka Destekli Ev Ağı SIEM Projesi — Proje Raporu

> **Durum:** Bu rapor; otomatik testleri, sentetik veri sonuçlarını ve 21-28 Kasım 2026 arasında
> gerçek ev ağında (Security Onion 3.4 EVAL) yapılan testlerin sonuçlarını içerir.

## Özet

Bu projede ev ağı trafiğini izlemek için açık kaynak **Security Onion** platformu üzerinde yerel
bir SIEM (Security Information and Event Management) ortamı kuruldu. Ev ağına özgü tehditler
için 18 Suricata ve 8 Sigma kuralı yazıldı. İmza tabanlı tespitlerin yetersiz kaldığı durumlar
için Python ile davranışsal analizler ve makine öğrenmesi (Isolation Forest) tabanlı anomali
tespiti geliştirildi. Tüm bulgular, yerel çalışan bir büyük dil modeli (Ollama) ile önceliklendirilip
açıklandı ve haftalık Türkçe/İngilizce rapora dönüştürüldü. Kurallar "detection-as-code"
yaklaşımıyla GitHub'da tutulmakta ve her değişiklikte otomatik olarak test edilmektedir.

**Anahtar kelimeler:** SIEM, Security Onion, Suricata, Zeek, Sigma, MITRE ATT&CK, LLM, Ollama, anomali tespiti

## 1. Giriş ve amaç

Akıllı TV, IP kamera, NAS gibi IoT cihazlarının artmasıyla ev ağları kurumsal ağlara benzer
risklerle karşı karşıya kaldı. Ancak evlerde ağ trafiğini izleyen bir güvenlik ekibi yoktur.
Bu projenin amaçları şunlardır:

1. Ev ağı trafiğini toplayan ve saklayan bir SIEM ortamı kurmak.
2. Ev ağına özgü tehditler için tespit kuralları yazmak ve bu kuralları MITRE ATT&CK ile eşlemek.
3. Teknik bilgisi olmayan bir ev kullanıcısının da anlayabileceği yapay zeka destekli raporlar üretmek.
4. Bunları gizliliği koruyarak, yani verinin evden çıkmadığı bir yapıda gerçekleştirmek.

## 2. Kapsam ve tehdit modeli

| Tehdit | Örnek senaryo | Tespit katmanı |
|---|---|---|
| Ele geçirilmiş IoT cihazı | Kameranın C2 sunucusuna düzenli bağlanması | Beaconing analizi, Suricata 9100018 |
| Veri sızdırma | NAS'tan gece saatlerinde GB'larca yükleme | Exfil analizi, Sigma büyük yükleme |
| DNS tünelleme | TXT sorgularıyla veri kaçırma | DNS entropi analizi, Suricata 9100005, Sigma |
| Yetkisiz cihaz | Ağa bağlanan "kali" cihazı | Envanter karşılaştırması, Sigma DHCP |
| Keşif | Ağ içi port taraması | Suricata 9100001/9100002, tarama analizi |
| Dışarıya açık servis | İnternetten Telnet/RDP denemesi | Suricata 9100007/9100008 |
| Sosyal mühendislik | "Teknik destek" dolandırıcısının AnyDesk ile bağlanması | Suricata 9100013/9100015 |
| Kaynak istismarı | Kripto madenciliği | Suricata 9100016, Sigma madencilik havuzu |

## 3. Mimari

Ayrıntılı diyagram: [architecture.md](../architecture.md)

* **Trafik toplama:** Yönetilebilir switch üzerinde port mirroring kullanıldı. Modem uplink portu, PC'deki ikinci ağ kartına yansıtıldı.
* **Sensör ve SIEM:** Security Onion, sanal makinede EVAL modunda çalıştırıldı. Bu modda imza tabanlı IDS için Suricata, protokol logları için Zeek, depolama için Elasticsearch ve Sigma kuralları için ElastAlert kullanılıyor.
* **Yapay zeka asistanı:** Python ile yazılan `homesiem` paketi ve Ollama, Docker üzerinde çalıştırıldı.
* **Raporlama:** Haftalık Markdown rapor ve makine tarafından okunabilir `findings.json` üretildi.

Security Onion bir Linux dağıtımı olduğu için Docker Compose ile kurulamaz. Bu yüzden SIEM
sanal makinede, yapay zeka bileşenleri ise Docker'da çalıştırıldı.

## 4. Kurulum (özet)

Kullanılan sürüm **Security Onion 3.4.0** (2 Kasım 2026). 2.4 sürümünün desteği 1 Ekim 2026'da
sona erdiği için 3.x tercih edildi. Ayrıntılı adımlar: [setup-security-onion.md](../setup-security-onion.md)

| Adım | Açıklama |
|---|---|
| 1 | Security Onion 3.4.0 ISO'su (~12 GB) indirildi, SHA256 özeti `Get-FileHash` ile doğrulandı |
| 2 | VirtualBox VM'i oluşturuldu: Oracle Linux 9.x, 4 vCPU, 12 GB RAM, 200 GB dinamik disk |
| 3 | İki köprü (bridged) ağ kartı: enp0s3 yönetim, enp0s8 dinleme (promiscuous: Allow All) |
| 4 | EVAL kurulumu: statik IP `192.168.1.250/24`, gateway `192.168.1.1`, web erişimi yalnızca analist PC'ye (`192.168.1.100`) açık |
| 5 | `HOME_NET` varsayılan (RFC 1918) bırakıldı; `DNS_SERVERS` = modem (`192.168.1.1`) + sensör (`192.168.1.250`) |
| 6 | 18 Suricata kuralı GitHub'daki ham dosya URL'si üzerinden ayrı bir kural seti (`homelabsiemai`) olarak eklendi; Sigma kuralları Detections ekranından eklendi |
| 7 | `docker compose up -d ollama panel` ile Ollama ve web paneli başlatıldı, `llama3.1:8b` indirildi |
| 8 | Loglar `fetch_so_logs.ps1` ile SSH üzerinden çekildi, web panelinden analiz çalıştırıldı |

**Kullanılan donanım:** Windows ana makine, 32 GB RAM, 12 iş parçacığı, kablolu Ethernet (Realtek GbE).
Port mirroring switch'i yok; ilk aşamada sensör ana makinenin kendi trafiğini ve ağdaki yayın
trafiğini (DHCP, ARP, mDNS, SSDP) görüyor.

**Kurulumda karşılaşılan sorunlar ve çözümleri:**

* **Docker imajı çekme hatası:** `docker compose` yerel olarak derlenmesi gereken asistan imajını
  Docker Hub'dan çekmeye çalıştı. Çözüm: `--build` parametresi ve `pull_policy: build`.
* **Klavye düzeni:** ISO kurulumu ve kurtarma ortamı ABD klavye düzenini, kurulu sistemin konsolu ise
  Türkçe düzeni kullanıyor. Bu yüzden alt çizgi içeren kullanıcı adı girişte farklı yazıldı ve
  "Login incorrect" hatası alındı. ISO'daki Rescue modu ile gerçek kullanıcı adı (`ls /mnt/sysroot/home`)
  bulundu ve şifre sıfırlandı (`passwd`, `touch /.autorelabel`).
* **ISO takılı kalınca kurulum menüsü:** Yeniden başlatmada ISO çıkarılmadığı için menü kendiliğinden
  kurulum seçeneğine geçti ve disk silme onayı istedi. Onay verilmeden ISO çıkarıldı ve VM sıfırlandı.
* **LLM performansı:** GPU olmadan `llama3.1:8b` ile bir analiz yaklaşık 8-10 dakika sürdü.

## 5. Tespit kuralları

Tam liste ve MITRE eşlemesi: [detection-catalog.md](../detection-catalog.md)

* **Suricata (18 kural, SID 9100001–9100018):** Ağ paketleri üzerinde gerçek zamanlı çalışan imzalar. Her kural `metadata` alanında MITRE taktik ve teknik ID'si taşır. Bu sayede Security Onion'ın ATT&CK Navigator görünümünde ve yapay zeka raporunda otomatik olarak eşlenir.
* **Sigma (8 kural):** Zeek logları üzerinde çalışan, platformdan bağımsız kurallar. Aynı kurallar Splunk, Elastic veya Wazuh gibi başka SIEM'lere de dönüştürülebilir.
* **Davranışsal analizler:** İmzaların yakalayamadığı, zamana yayılan davranışlar için yazıldı:
  - **Beaconing:** Bağlantılar arasındaki sürelerin değişim katsayısı (CV) ölçülür. CV ≤ 0.15 ise trafik makine düzenliliğinde kabul edilir.
  - **DNS tünelleme:** Alt alan adlarının Shannon entropisine ve benzersiz alt alan adı sayısına bakılır.
  - **Port taraması:** Kayan zaman penceresinde bir kaynağın ulaştığı benzersiz hedef:port çiftleri sayılır.
  - **Veri sızdırma:** Dışarı giden toplam veri hacmi ölçülür; gece saatlerindeki yüklemelere daha fazla ağırlık verilir.
  - **Yeni cihaz:** DHCP kayıtları `assets.yaml` envanteriyle karşılaştırılır. Rastgele (gizlilik) MAC adresi kullanan cihazlar daha düşük önemle raporlanır.
* **Makine öğrenmesi:** Her cihaz ve her saat için 7 özellikli bir vektör oluşturuldu: bağlantı sayısı, giden/gelen bayt, benzersiz hedef, benzersiz port, harici trafik oranı ve gece bayrağı. Isolation Forest bu vektörlerle etiketsiz veriden "normal" davranışı öğrenir ve sapmaları gerekçeleriyle raporlar.

## 6. Yapay zeka modülü

* **Model:** Ollama üzerinde yerel olarak `llama3.1:8b` çalıştırıldı (değiştirilebilir). Ev trafiği hassas veri olduğu için bulut API'si tercih edilmedi.
* **Görevler:**
  1. **Triyaj:** Her bulgu için 1-10 arası risk puanı, açıklama ve önerilen aksiyon üretilir. Model JSON çıktı verir.
  2. **Yönetici özeti:** Teknik olmayan okuyucu için kısa bir özet ve 3 öncelikli öneri yazılır.
  3. **Soru-cevap:** `homesiem ask "En şüpheli cihaz hangisi?"` gibi sorular cevaplanır.
* **Güvenlik:** DNS adı ya da DHCP host adı gibi log alanları saldırgan tarafından kontrol edilebilir.
  Bu alanlar modele yalnızca JSON veri olarak verilir ve sistem talimatı modele bu alanlardaki
  talimatları yok saymasını söyler (prompt injection önlemi). Model çıktısı hiçbir zaman komut
  olarak çalıştırılmaz.
* **Dayanıklılık:** Ollama erişilemezse sistem kural tabanlı triyaja geçer ve rapor yine üretilir.
* **Not:** Security Onion'ın ticari Pro sürümünde de bir yapay zeka asistanı bulunuyor. Bu proje,
  benzer bir yeteneği ücretsiz ve tamamen yerel olarak sunan açık kaynak bir alternatif niteliğindedir.

## 7. Test ve doğrulama

### 7.1 Otomatik testler (CI)

| Test | Sonuç |
|---|---|
| Suricata 7 sözdizimi kontrolü | 18/18 kural yüklendi ✔ |
| Scapy ile üretilen PCAP'in Suricata'da tekrar oynatılması | **18/18 kural tetiklendi** ✔ |
| `sigma check` | 8 kural, 0 hata ✔ |
| Sigma → Elasticsearch/Lucene dönüşümü | Başarılı ✔ |
| Python birim/uçtan uca testleri (pytest) | 9/9 başarılı ✔ |

### 7.2 Sentetik veri seti sonuçları

`homesiem demo` komutu, 6 cihazlı bir ev ağının 3 günlük trafiğini üretir (yaklaşık 13.000 bağlantı
ve 11.000 DNS sorgusu) ve bu trafiğin içine 5 saldırı senaryosu yerleştirir:

| Senaryo | Tespit edildi mi? | Tespit eden | Önem |
|---|---|---|---|
| Kameranın her ~300 sn'de C2 sunucusuna bağlanması | ✔ (CV = 0.011) | analytics:beaconing | high |
| Laptoptan DNS tünelleme (420 TXT sorgusu) | ✔ | analytics:dns + Suricata 9100005 | high |
| "kali" cihazının ağa katılıp NAS'ı taraması | ✔ | new_devices + port_scan + Suricata 9100001/9100009 | high |
| NAS'tan gece saat 03:00'te 2,4 GB yükleme | ✔ | analytics:exfil | high |
| DoH, AnyDesk, internetten Telnet denemesi | ✔ | Suricata | low–high |

Normal cihazlarda beaconing için yanlış pozitif oluşmadı (test edildi). Isolation Forest ise
saldırgan cihaz da dahil olmak üzere birkaç düşük/orta önemli anomali raporladı. Akıllı TV'nin
akşam saatlerindeki yoğun trafiği gibi bulgular, ince ayar gerektiren tipik yanlış pozitiflerdir.

Örnek rapor: [sample-report.tr.md](sample-report.tr.md)

### 7.3 Canlı ortam testleri

Testler analist bilgisayarından (Windows, `192.168.1.100`) zararsız isteklerle yapıldı ve
Security Onion **Alerts** ekranında, ardından yapay zeka panelinde kontrol edildi.

| Test (komut) | Suricata | Sigma | AI risk | Not |
|---|---|---|---|---|
| Nmap user-agent (`curl -A "...Nmap Scripting Engine..." http://example.com`) | ✔ ET SCAN Possible Nmap User-Agent Observed | – | – | Uçtan uca zincirin ilk kanıtı |
| DoH (`curl https://cloudflare-dns.com/dns-query...`) | ✔ HOMENET 9100004 + ET INFO Cloudflare DoH | – | 8/10 | Özel kural ile ET kuralı aynı olayı yakaladı |
| Yerel DNS'i atlama (`nslookup example.com 1.1.1.1`) | ✔ HOMENET 9100003 | – | 8/10 | `DNS_SERVERS` ayarı sonrası çalıştı |
| Uzaktan erişim aracı (`curl https://anydesk.com`) | ✔ HOMENET 9100013 | – | – | |
| Dinamik DNS (`nslookup homesiem-test.duckdns.org`) | ✔ HOMENET 9100006 + ET DYN_DNS | ✔ HOMENET Dynamic DNS (Sigma) | 5/10 | Aynı olay üç farklı kuralla tespit edildi |
| Hatalı web girişleri (SOC) | – | ✔ Security Onion - SOC Login Failure (×5) | – | Kurulum sırasındaki gerçek hatalı girişler |
| Port taraması / SSH kaba kuvvet / DNS tünelleme | yapılmadı | | | Ağda Linux test makinesi yoktu; bu senaryolar PCAP tekrar testi (18/18) ve sentetik veriyle doğrulandı |

**Detection-as-code doğrulaması:** Kuralların önem derecesi (`signature_severity`) GitHub'da bir
PR ile güncellendi; Security Onion'da *Suricata FULL UPDATE* sonrası 18 kuralın önem derecesi
"unknown" değerinden high/low değerlerine geçti. Kural kaynağı Git olduğu için her değişiklik
CI'da test ediliyor ve sensöre otomatik dağıtılıyor.

## 8. Gerçek ağdan gözlemler

28 Kasım 2026'da yaklaşık 1 saatlik gerçek trafik (Suricata eve.json) yapay zeka paneliyle analiz edildi:

* **Hacim:** 2.286 bağlantı, 530 DNS sorgusu, 11 Suricata alarmı, 5 iç cihaz.
* **En çok veri gönderen cihaz:** analist bilgisayarı (`192.168.1.100`, ~40 MB) - sensör yalnızca
  bu bilgisayarın trafiğini ve ağdaki yayın trafiğini gördüğü için beklenen bir sonuç.
* **En çok sorgulanan alan adı:** `dns.google` (120 sorgu). Bilgisayarın DNS'i modem yerine doğrudan
  Google'a ayarlıydı ve tarayıcı DNS-over-HTTPS kullanıyordu.

**Yanlış pozitifler ve yapılan ince ayarlar:**

| Bulgu | Neden | Yapılan düzenleme |
|---|---|---|
| "Host sweep from 192.168.1.100: 114 host:port pairs" | Normal web gezintisi; dedektör cevap alan internet bağlantılarını da sayıyordu | Dedektör yalnızca ağ içi hedefleri ve cevapsız bağlantıları sayacak şekilde değiştirildi, test eklendi |
| Sürekli "DNS query bypassing local resolver" | Windows DNS ayarı Google'a yönlendirilmişti | Windows DNS'i modeme çevrildi |
| Sensörün kendi DNS sorguları | Security Onion kurulumda 8.8.8.8 kullanacak şekilde ayarlandı | Sensör IP'si `DNS_SERVERS` listesine eklendi |
| ET USER_AGENTS Steam HTTP Client | Bilgisayarda Steam istemcisi | Bilgi amaçlı bırakıldı (tuning adayı) |
| Her DNS sorgusunda çift Sigma eşleşmesi | Suricata hem sorguyu hem cevabı logluyor | Kurallara `dns.query.type: request` filtresi eklendi |

**Yapay zeka değerlendirmesi:** Gerçek verideki 11 bulgunun tamamında model riski makul sıraladı:
test kaynaklı DNS bypass ve DoH en üstte (8/10), bilgi amaçlı ET INFO alarmları en altta (2/10).
Öneriler doğru ancak genel kalmaya eğilimli. **Önemli bir hata da gözlemlendi:** Yanlış dosya yolu
nedeniyle **sıfır olay** okunduğunda model yine de "şüpheli aktivite tespit edilmedi, ağ normal
çalışıyor" yazdı. Bu, LLM'lerin veri yokken bile kendinden emin cevap üretebildiğini gösterdi.
Koda, veri bulunamazsa analizi durduran ve hatayı açıkça gösteren bir koruma eklendi.

## 9. Kısıtlar

* Kablosuz istemciler arasındaki trafik switch'e uğramadığı için görülmeyebilir.
* TLS şifreli olduğundan içerik görünmez. Analiz meta verilerle (SNI, JA3, hacim, zamanlama) yapılır.
* 7-8B parametreli yerel modeller büyük bulut modellerine göre daha zayıf akıl yürütür ve
  GPU olmadan yavaş çalışır.
* Sentetik veri gerçek ağ çeşitliliğini tam olarak yansıtmaz. Eşik değerleri gerçek veriyle ayarlanmalıdır.
* Port mirroring switch'i olmadığı için sensör şu an yalnızca analist bilgisayarının trafiğini ve ağdaki
  yayın trafiğini görüyor; diğer cihazların internet trafiği kapsam dışında.
* LLM, veri olmadığında bile güven verici bir özet yazabiliyor; çıktısı her zaman ham veriyle doğrulanmalı.
* Taşınabilir Sigma kuralları (`product: zeek`) Security Onion'ın dönüşüm hattında eşlenmiyor; platforma
  özel kural sürümleri gerekiyor.

## 10. Otomasyon ve gelecek çalışmalar

**Haftalık otomatik rapor** ([automation.md](../automation.md)): Windows Görev Zamanlayıcısı her
pazartesi son 7 günün loglarını SSH anahtarıyla çeker ve yerel LLM ile analiz eder. Sensörde hesaba genel
şifresiz sudo verilmedi; yalnızca argümanını doğrulayan ve çıktısını stdout'a yazan tek bir yardımcı
komut (`homesiem-pack-eve`) şifresiz çalıştırılabiliyor (en az yetki ilkesi).

Gelecek çalışmalar:

* GeoIP ve tehdit istihbaratı (abuse.ch, OTX) ile zenginleştirme
* Yüksek riskli bulgular için Telegram ve e-posta bildirimi
* Doğrulanmış bulgulardan LLM yardımıyla otomatik Sigma kuralı önerisi
* Rapor geçmişi için dashboard

## 11. Öğrenilenler

* **SIEM mimarisi:** Trafik yakalama (sensör), depolama (Elasticsearch), arama (Hunt/Kibana) ve alarm
  üretimi (Suricata, ElastAlert) katmanları ve sensörün kapsamını belirleyen ağ topolojisi.
* **Tespit mühendisliği:** Suricata kuralı yazma, eşik değerleri, MITRE ATT&CK etiketleme; Sigma kurallarının
  platform alan adlarına bağımlılığı; kuralların PCAP tekrarıyla ve canlı trafikle test edilmesi;
  yanlış pozitiflerin veriyle ayarlanması.
* **Detection-as-code:** Kuralların Git'te tutulması, CI ile test edilmesi ve sensöre otomatik dağıtılması.
* **Veriyle doğrulama:** "Zeek verisi var" varsayımının Kibana Dev Tools sorgularıyla yanlışlanması ve
  asistanın gerçek alan adlarına göre güncellenmesi.
* **Yapay zeka:** Yerel LLM'in gizlilik avantajı ve performans bedeli; prompt injection'a karşı log
  alanlarının veri olarak verilmesi; boş veride sahte "her şey yolunda" çıktısı.
* **Sorun giderme:** Klavye düzeni farkı yüzünden kayıtlı şifrenin çalışmaması (ISO kurtarma ile çözüldü),
  VM "durum kaydet" ile kapatılınca saatin kaymasıyla oluşan 403 hataları, Docker Compose'un yerel imajı
  uzak kayıttan çekmeye çalışması, yanlış dosya yolu ile boş analiz, kurulum ISO'su takılıyken
  disk silme onayı ile karşılaşma.
* **Güvenli geliştirme:** Yerel web panelinde CSP, Host başlığı kontrolü, XSS'e karşı güvenli DOM kullanımı;
  gerçek MAC/IP bilgilerinin repoya girmemesi.

## 12. Etik

Yalnızca proje sahibine ait ev ağı izlendi ve hanede yaşayanlar bilgilendirildi. Repoya gerçek log
konulmadı. Paylaşılan tüm örnekler sentetiktir ya da `sanitize_logs.py` ile anonimleştirilmiştir.
Testlerde yalnızca belgeleme amaçlı IP aralıkları (RFC 5737) ve `.example` alan adları kullanıldı.

## Kaynakça

1. Security Onion Documentation — https://docs.securityonion.net
2. Suricata User Guide — https://docs.suricata.io
3. Zeek Documentation — https://docs.zeek.org
4. Sigma Specification — https://github.com/SigmaHQ/sigma-specification
5. MITRE ATT&CK — https://attack.mitre.org
6. Ollama — https://ollama.com
7. Liu, Ting & Zhou, "Isolation Forest", IEEE ICDM 2008
