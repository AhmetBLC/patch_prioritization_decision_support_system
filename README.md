# Yama Önceliklendirme Karar Destek Sistemi

Yazılım zafiyetleri (CVE) için bağlam duyarlı yama önceliklendirme KDS'sinin web arayüzü.
Bildirideki yöntemin çalışan prototipidir: makine öğrenmesiyle tahmin edilen istismar olasılığını,
kurumun varlık bağlamıyla AHP ağırlıklı SAW yöntemiyle birleştirir ve her iş öğesine
**Hemen yamala / Bu hafta / Planlı bakım / Kabul et ve izle** kararlarından birini verir.

## Çalıştırma

Gerekli olan tek şey Python 3.10 ya da daha yeni bir sürüm.

**Windows:** `baslat_windows.bat` dosyasına çift tıklayın.

**macOS / Linux:** terminalde `bash baslat_mac_linux.sh` çalıştırın.

**Elle çalıştırmak için** proje klasöründe bir terminal açın:

```
pip install -r requirements.txt
streamlit run app.py
```

Uygulama tarayıcıda `http://localhost:8501` adresinde açılır. İlk açılışta veri yüklenirken
birkaç saniye beklenir; sonrası hızlıdır.

## Sayfalar

| Sayfa | Ne yapar |
|---|---|
| Genel bakış | Seçilen ayın özeti, karar dağılımı, en acil 15 iş öğesi, geriye dönük doğrulama; **Excel ve PDF rapor indirme** |
| Karar listesi | Ayın tüm iş öğeleri; karar, varlık ve CVE'ye göre filtre; CSV indirme |
| Açık detayı | Bir kararın neden verildiği: puanın ölçütlere göre ayrışması |
| Yeni açık değerlendir | CVSS vektörü, EPSS, CWE ve üretici girilen yeni bir açığa karar verir |
| Tarama dosyası yükle | **Nessus / OpenVAS CSV'si ya da CVE listesi** yüklenir; makineler varlıklara atanır, her açık karara bağlanır; sonuç CSV / Excel indirilir |
| Canlı veri | Seçilen gün için **NVD, EPSS ve CISA KEV** internetten çekilir, o günün açıkları aynı yöntemle karara bağlanır (gösterim amaçlı, aşağıdaki nota bakın) |
| Varlık envanteri | Varlıkları, üreticilerini ve kritiklik / erişilebilirlik / yama maliyeti değerlerini düzenleme |
| AHP ağırlıkları | İkili karşılaştırmalar, ağırlıklar, λmax, CI ve CR; isteğe bağlı **çok uzmanlı (grup) AHP** |
| Duyarlılık analizi | Ağırlıklar ±%20 / ±%50 değişince sıralama ve kararlar ne kadar değişiyor |
| Yöntem karşılaştırması | CVSS, EPSS, bağlamsız ML, ML + AHP-TOPSIS ve önerilen yöntemin kapsama karşılaştırması |
| Hakkında | Yöntem, veri kaynakları ve bildiri bilgisi |

Kenar çubuğundan değerlendirilen ay ve aylık yama kapasitesi (%1 / %4 / %10) değiştirilebilir.

### Ek seçenekler

Bunların hepsi isteğe bağlıdır; varsayılan ayarlarla sonuçlar bildirideki tablolarla aynı kalır.

- **Çok uzmanlı (grup) AHP:** AHP sayfasındaki anahtarla açılır. Birden fazla uzmanın (en çok 5) ikili
  karşılaştırmaları geometrik ortalamayla birleştirilir (AIJ). Örnek uzmanlar kurgusaldır.
- **Rapor indirme:** Seçilen ayın karar özeti Excel (özet, karar listesi, varlık özeti, AHP ağırlıkları)
  ve tek sayfalık PDF olarak indirilir. Örnek çıktılar `ornek_cikti/` klasöründedir.
- **Tarama dosyası:** Dosyadaki bir CVE × varlık çifti ayın iş öğeleri arasında varsa onun puanı ve kararı
  aynen kullanılır; yoksa aynı AHP-SAW puanıyla ayın sıralamasına yerleştirilir. O tarihte KEV'de olan
  açıklar kural gereği doğrudan "Hemen yamala" alır. Örnek dosyalar `ornek_tarama/` klasöründedir.
- **Canlı veri:** Şubat 2025'ten önce yayımlanan açıklar uygulamanın verisinden, sonrakiler NVD'den gelir.
  İlk çekim API anahtarı olmadan 10–15 dakika sürer; sonraki çekimlerde yalnızca yeni kayıtlar iner.
  Ücretsiz NVD API anahtarıyla çok daha hızlıdır. Çekilen günler `veri/canli/` klasöründe saklanır
  (git'e girmez) ve internet olmadan da yeniden gösterilebilir.

## Klasör yapısı

```
app.py                     Streamlit arayüzü (11 sayfa)
kds/karar.py               Envanter, AHP (tek ve grup), iş öğeleri, SAW/TOPSIS, kararlar, duyarlılık
kds/model.py               İstismar tahmin modeli ve CVSS v3.1 hesaplayıcı
kds/rapor.py               Excel ve PDF karar raporu
kds/tarama.py              Tarama dosyası okuma ve karara bağlama
kds/canli.py               Canlı veri: NVD + EPSS + KEV indirme ve günlük anlık görüntü
model/istismar_modeli.npz  Eğitilmiş Gradient Boosting modeli (47 ağaç)
veri/cve_aylik.csv.gz      Test dönemi (Temmuz 2024 – Şubat 2025) aylık CVE anlık görüntüleri
veri/kev.csv               CISA KEV kataloğu (tarama sayfasındaki KEV kuralı için)
ornek_tarama/              Örnek Nessus CSV'si ve CVE listesi
ornek_cikti/               Şubat 2025 için örnek Excel ve PDF raporu
testler/                   Duman testi (Streamlit olmadan) ve bildiri sayılarının doğrulama testi
arastirma/                 Bildirinin veri toplama, model eğitimi ve karar katmanı notebook'ları
bildiri/                   Türkçe bildiri ve ICPAR İngilizce tam metin / özet
sunum/                     ICPAR sunumunun konuşma metni ve demo akışı
CLAUDE.md                  Claude Code için proje bağlamı
```

## Test

```
python testler/dogrulama.py      # bildirideki bütün sayıları kontrol eder (TAMAM / HATA)
python testler/duman_testi.py .  # bütün sayfaları Streamlit olmadan çalıştırır
```

## Notlar

- Veri, bildirideki test dönemidir: 8 aylık anlık görüntü, 1.422.323 CVE × ay gözlemi.
  Her satırda NVD bilgileri, o günkü EPSS skoru, modelin istismar olasılığı ve
  "30 gün içinde KEV'e girdi mi?" etiketi bulunur. Etiket karar anında bilinmez;
  yalnızca geriye dönük doğrulama ekranlarında gösterilir.
- Model, scikit-learn sürümüne bağlı kalmamak için ağaç düğümleri hâlinde saklanır ve
  numpy ile çalıştırılır. Tahminleri orijinal modelle birebir aynıdır.
- Varsayılan ayarlarla sonuçlar bildirideki tablolarla aynıdır (AHP CR = 0,004;
  VPN geçidindeki 8 istismarın 8'i "Hemen yamala").
- Canlı veri sayfasının sonuçları **gösterim amaçlıdır**. Model EPSS v3 döneminde eğitildi; güncel EPSS
  farklı bir model sürümüyle yayımlanıyor. Ayrıca NVD, yeni açıkların bir kısmına üretici (CPE) bilgisini
  geç ekliyor; bu açıklar envanterle eşleşmez.
