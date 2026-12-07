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
| Genel bakış | Seçilen ayın özeti, karar dağılımı, en acil 15 iş öğesi, geriye dönük doğrulama |
| Karar listesi | Ayın tüm iş öğeleri; karar, varlık ve CVE'ye göre filtre; CSV indirme |
| Açık detayı | Bir kararın neden verildiği: puanın ölçütlere göre ayrışması |
| Yeni açık değerlendir | CVSS vektörü, EPSS, CWE ve üretici girilen yeni bir açığa karar verir |
| Varlık envanteri | Varlıkları, üreticilerini ve kritiklik / erişilebilirlik / yama maliyeti değerlerini düzenleme |
| AHP ağırlıkları | İkili karşılaştırmalar, ağırlıklar, λmax, CI ve CR |
| Duyarlılık analizi | Ağırlıklar ±%20 / ±%50 değişince sıralama ve kararlar ne kadar değişiyor |
| Yöntem karşılaştırması | CVSS, EPSS, bağlamsız ML, ML + AHP-TOPSIS ve önerilen yöntemin kapsama karşılaştırması |

Kenar çubuğundan değerlendirilen ay ve aylık yama kapasitesi (%1 / %4 / %10) değiştirilebilir.

## Klasör yapısı

```
app.py                     Streamlit arayüzü
kds/karar.py               Envanter, AHP, iş öğeleri, SAW/TOPSIS, kararlar, duyarlılık
kds/model.py               İstismar tahmin modeli ve CVSS v3.1 hesaplayıcı
model/istismar_modeli.npz  Eğitilmiş Gradient Boosting modeli (47 ağaç)
veri/cve_aylik.csv.gz      Test dönemi (Temmuz 2024 – Şubat 2025) aylık CVE anlık görüntüleri
testler/                   Streamlit olmadan duman testi
arastirma/                 Bildirinin veri toplama, model eğitimi ve karar katmanı notebook'ları
bildiri/                   Türkçe bildiri, ICPAR İngilizce tam metin ve kaynaklar
sunum/                     ICPAR sunumunun konuşma metni
CLAUDE.md                  Claude Code için proje bağlamı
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
