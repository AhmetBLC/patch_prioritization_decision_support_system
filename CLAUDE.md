# CLAUDE.md: Yama Önceliklendirme KDS projesi

Bu dosya, bu klasörde çalışacak Claude'a projenin bağlamını verir. Önce bunu oku.

## Kullanıcı ve çalışma biçimi

- Kullanıcı: Ahmet Balcı, Gaziantep İslam Bilim ve Teknoloji Üniversitesi, Bilgisayar Mühendisliği yüksek lisans öğrencisi.
- Bu proje **Karar Destek Sistemleri** dersinin projesi. Bildirisi yazıldı, ICPAR 2026'da kabul edildi ve sunuldu. Geriye ders için çalışan bir **prototip** (Streamlit uygulaması) kaldı. Teslime yaklaşık bir ay var (Aralık 2026 başı itibarıyla).
- **Her zaman Türkçe yaz.** Kod içindeki değişken adları ve arayüz metinleri de Türkçe.
- Kullanıcı karmaşık anlatımı sevmiyor: **adım adım, kısa ve sade** anlat. Ne yapması gerektiğini numaralı adımlarla söyle.
- **Arayüz sade dille yazılır** (kullanıcı teorik dili anlaşılmaz buldu). Arayüzde: sistem (varlık), yapılacak iş (iş öğesi), saldırı riski (istismar olasılığı yüzdeliği), hasar büyüklüğü, sistemin önemi, internete açıklık, yama zorluğu, öncelik puanı (KDS puanı). Akademik karşılıklar yalnızca "Proje hakkında" sayfasındaki sözlükte ve "Yöntem ve doğrulama" grubunda. Kenar çubuğu iki grup: Kullanım (Ana sayfa, Yapılacaklar listesi, Bir açığı incele, Tarama dosyası yükle, Sistemlerim) ve Yöntem ve doğrulama. Koddaki iç sayfa adları eskisi gibi ("Genel bakış", "Varlık envanteri"…); menüdeki adlar `KULLANIM` / `YONTEM` sözlüklerinde. Görsel tasarım Antigravity ile yapılacak: `tasarim/antigravity_brifi.md`.
- Arayüzde sayılar Türk biçiminde gösterilir: ondalık virgül (0,875), binlik nokta (56.560), yüzde işareti önde (%36,0). `app.py` içindeki `tam()`, `ondalik()`, `yuzde()` yardımcılarını kullan.

## Proje ne yapıyor?

Kurumun önünde binlerce açık (CVE) varken hangisinin önce yamalanacağına karar veren bir KDS.

1. **İstismar tahmini (ML):** Her CVE için 30 gün içinde istismar edilme (CISA KEV'e girme) olasılığı. Gradient Boosting (HistGradientBoostingClassifier).
2. **Karar katmanı (ÇKKV):** Beş ölçüt AHP ile ağırlıklandırılır, SAW ile puanlanır:
   - C1 İstismar olasılığı (fayda), modelin ay içindeki yüzdelik sırası. **Ağırlık 0,387**
   - C2 Teknik etki, CVSS etki alt skoru 0–6 (fayda). **0,119**
   - C3 Varlık kritikliği 1–5 (fayda). **0,212**
   - C4 Ağ erişilebilirliği 1–3 (fayda). **0,212**
   - C5 Yama maliyeti 1–5 (**maliyet**). **0,069**
   - λmax = 5,017, CI = 0,0043, **CR = 0,0039**
3. **Karar:** Puanlar her ay kendi içinde sıralanır. İlk %1 **Hemen yamala**, sonraki %4 **Bu hafta**, sonraki %10 **Planlı bakım**, kalanı **Kabul et ve izle** (SSVC: Immediate / Out-of-Band / Scheduled / Defer). %15'lik kapasite, kurumların aylık ~%15,5 kapatma oranına dayanır (Jacobs vd. 2023). KEV'de zaten olan açıklar kurala göre doğrudan Hemen yamala alır.
4. **İş öğesi:** CVE × varlık. Eşleşme, CVE'nin CPE'sindeki üretici adı ile envanterdeki varlığın üretici listesi üzerinden yapılır.

### Sızıntı (leakage) önleme, bozulmaması gereken tasarım kararları

- **Aylık anlık görüntü:** Her ayın 1'inde (T) o gün KEV'de **olmayan** CVE'ler alınır. Etiket: CVE (T, T+30 gün] içinde KEV'e girdi mi?
- T anında KEV'de olan CVE'ler veriden çıkarılır, çünkü EPSS v3 KEV üyeliğini girdi olarak kullanıyor.
- NVD referans sayısı özelliği **kullanılmıyor**, çünkü NVD, CVE KEV'e girdikten sonra referans ekliyor.
- EPSS için T gününün dosyası yoksa en fazla 5 gün **geriye** gidilir, asla ileriye değil.
- Eğitim: 2023-04 – 2024-06 (15 ay; negatiflerin %10'u, ağırlık 10). Test: 2024-07 – 2025-02 (8 ay, 1.422.323 satır, 89 pozitif).
- SAW ile TOPSIS ve olasılık dönüşümü (yüzdelik), test verisine dokunmadan 2024-03 – 2024-06 doğrulama döneminde seçildi.

## Klasör yapısı

```
app.py                      Streamlit arayüzü (11 sayfa, kenar çubuğundan seçilir)
kds/karar.py                Envanter, AHP, iş öğeleri, SAW/TOPSIS, karar, duyarlılık, kapsama
kds/rapor.py                Aylık karar raporu: Excel (openpyxl) ve PDF (fpdf2); Ana sayfadan indirilir
kds/tarama.py               Tarama dosyası (Nessus/OpenVAS CSV, düz CVE listesi) okuma ve karara bağlama
kds/canli.py                Canlı veri: seçilen gün için NVD + EPSS + KEV indirip anlık görüntü üretir
ornek_cikti/                Şubat 2025 için örnek Excel ve PDF raporu
ornek_tarama/               "Tarama dosyası yükle" sayfasının örnek Nessus CSV'si ve CVE listesi
veri/kev.csv                CISA KEV kataloğu (eklenme tarihiyle); tarama sayfasındaki KEV kuralı için
veri/canli/                 Canlı veri önbelleği (NVD kayıtları, günlük anlık görüntüler); git'e girmez
kds/model.py                İstismar modeli (numpy ile ağaç yürütme) + CVSS v3.1 hesaplayıcı
model/istismar_modeli.npz   47 ağaçlık model, sklearn'den bağımsız; model_bilgi.json özellik listesi
veri/cve_aylik.csv.gz       Uygulamanın verisi: test dönemi, CVE × ay, ml_olasilik dahil
.streamlit/config.toml      Tema
testler/                    Streamlit olmadan duman testi (sahte streamlit modülü)
arastirma/                  Bildirinin araştırma hattı (Colab'da yazıldı, yerelde de çalışır)
  veri_toplama_v2.ipynb     NVD + EPSS + KEV indirip aylık anlık görüntüleri üretir (ağ gerekir, uzun sürer)
  model_egitimi.ipynb       Modeli eğitir; tablo1, tablo2, şekil 2, test tahminleri
  kds_katmani.ipynb         AHP, SAW/TOPSIS, vaka çalışması, duyarlılık; tablo 3–6
  veri_v2/                  egitim.csv.gz, test.csv.gz, kev_ham.csv (notebook'ların girdisi)
  model_sonuclari/          Colab çıktıları (test_tahminleri.csv.gz bildirideki sayıların kaynağı)
  kds_sonuclari/            Karar katmanı tabloları
  sekiller/                 Bildiri şekilleri ve onları üreten betikler
bildiri/turkce/             Türkçe bildiri (Zotero atıflı .docx) ve kaynakça (.ris)
bildiri/icpar_ingilizce/    ICPAR şablonunda İngilizce tam metin, özet, şablonlar, telif formu
bildiri/kaynaklar_pdf/      Temel kaynakların PDF'leri
sunum/konusma_metni.md      ICPAR sunumunun slayt başlıkları ve konuşma metni
sunum/demo_akisi.md         5 dakikalık demo sırası ve hazır cevaplar
tasarim/antigravity_brifi.md  Görsel tasarım için Antigravity'ye verilecek brif
```

`arastirma/` içindeki notebook'lar `veri_v2/` ve `model_sonuclari/` klasörlerini **çalıştıkları klasörde** arar. Bu yüzden `arastirma/` içinden çalıştırılmalı. Colab dışında dosya yükleme adımı atlanır.

## Çalıştırma ve test

```
pip install -r requirements.txt
streamlit run app.py
```

Duman testi (Streamlit kurulu olmasa da bütün sayfaları çalıştırır):

```
python testler/duman_testi.py .
```

Streamlit kurulu olduğu için yerelde uygulamayı gerçekten çalıştırıp tarayıcıda kontrol et. Bulut ortamında yalnızca duman testi yapılabilmişti; arayüz henüz gerçek tarayıcıda hiç görülmedi.

## Doğrulama: varsayılan ayarlarla bu sayılar çıkmalı

`kds/karar.py`'de bir şey değiştirirsen bunları tekrar kontrol et. Bunlar bildirideki tablolardır, **değişmemeleri gerekir**:

- İş öğesi: ayda ortalama 56.560; toplam 452.482; istismar edilen iş öğesi 60 (59 farklı CVE).
- Karar dağılımı, 8 ayın toplamı (istismar yok / var): Hemen yamala 4.505 / 13 · Bu hafta 18.088 / 13 · Planlı bakım 45.248 / 5 · Kabul et ve izle 384.581 / 29.
- VPN geçidindeki 8 istismarın 8'i Hemen yamala (CVE-2024-7593, 40766, 23113, 29824, 5910, 9463, 9465, 53704).
- Kapsama %, efor %5 (ham / bağlam ağırlıklı): CVSS 6,7 / 3,1 · EPSS 30,0 / 23,2 · ML 53,3 / 55,9 · ML+AHP-TOPSIS 38,3 / 52,4 · **ML+AHP-SAW 43,3 / 59,6**.
- Shimizu kuralı (EPSS ≥ 0,088 ve CVSS ≥ 7) iş öğesi düzeyinde: efor %3,2, kapsama %25,0.
- Duyarlılık (Şubat 2025, ±%50): en düşük ρ 0,975 (istismar olasılığı); en yüksek karar değişimi %6,63 (varlık kritikliği). SAW–TOPSIS ρ = 0,955.
- Model (CVE düzeyi, test): ROC-AUC 0,875 [0,838–0,908]; EPSS 0,650; CVSS 0,743; ilk %1'de kapsama %36,0.

Bütün bu sayıları tek komutla kontrol eden test (her satır TAMAM/HATA yazar, en sonda özet verir):

```
python testler/dogrulama.py
```

Hızlı kontrol betiği:

```python
from kds import karar as K
cve = K.veri_yukle(); io = K.is_ogeleri(cve, K.VARSAYILAN_ENVANTER)
w, *_ = K.ahp(K.VARSAYILAN_AHP); io = K.puanla(io, w)
print(io.groupby(["karar", "etiket"]).size())
```

## Kurallar

- Bildirideki sayıları değiştirecek bir yöntem değişikliği yapma. Yeni bir yöntem denemek istersen onu **ek seçenek** olarak ekle; varsayılan davranış bildiriyle aynı kalsın.
- `model/istismar_modeli.npz` modeli sklearn'e bağımlı olmasın diye numpy ile yürütülüyor. Yeni model eğitirsen aynı formata aktar ve tahminlerin orijinal `predict_proba` ile aynı olduğunu doğrula.
- Etiket (`etiket`, "30 gün içinde KEV'e girdi") karar anında bilinmez. Arayüzde yalnızca "geriye dönük doğrulama" olarak, açıkça belirtilerek gösterilir.
- Streamlit sürüm farkları için `GENIS` sözlüğünü kullan (1.46+ `width="stretch"`, öncesi `use_container_width=True`).
- `st.cache_resource` ile önbelleğe alınan DataFrame'leri yerinde değiştirme; önce kopya al.
- `kds/` içindeki modülleri değiştirince çalışan Streamlit sunucusunu yeniden başlat; sunucu bu modülleri her zaman yeniden yüklemiyor.
- Ek seçenekler (varsayılanı bildiriyle aynı): çok uzmanlı (grup) AHP, AHP sayfasındaki anahtarla açılır; uzman yargıları geometrik ortalamayla (AIJ) birleştirilir (`K.grup_matrisi`). Örnek uzmanlar kurgusaldır.
- Canlı veri (`kds/canli.py`, "Canlı veri" sayfası): 2025-02-01'den önce yayımlanan CVE'ler `cve_aylik.csv.gz`'nin son anlık görüntüsünden, sonrakiler NVD API'den (artımlı, `veri/canli/nvd_yeni.csv.gz`) gelir. Sızıntı kuralları aynıdır (T'de KEV'dekiler çıkarılır, EPSS yalnızca geriye 5 gün, referans sayısı yok). Özellik üretimi doğrulandı: Şubat 2025 aynı hatla yeniden hesaplanınca `ml_olasilik` farkı < 1e-7. Güncel EPSS yeni model sürümünde (v3 değil): sonuçlar gösterim amaçlıdır, arayüzde böyle yazar.
- Tarama dosyası yükleme: dosyadaki CVE × varlık çifti ayın iş öğeleri arasında varsa puanı/kararı aynen alınır; yoksa aynı AHP-SAW puanıyla ayın sıralamasına yerleştirilir (`K.ek_ogeleri_puanla`, ayın kendi sıralamasını değiştirmez). T tarihinde KEV'de olan CVE'ler kural gereği Hemen yamala alır.

## Geliştirme fikirleri (kullanıcıyla konuşulmadı, öneri olarak sun)

1. **Kendi tarama çıktısını yükleme:** Nessus/OpenVAS CSV'si veya CVE listesi yüklenip o listeye karar verilmesi (gerçek kurum senaryosu, bildirideki gelecek çalışma 1).
2. **Güncel veri:** Yerelde internet var. Seçilen gün için NVD + EPSS + KEV'i çekip modelle anında puanlama (veri toplama notebook'undaki fonksiyonlar yeniden kullanılabilir).
3. **Çok uzmanlı AHP:** Birden fazla uzmanın karşılaştırmalarını geometrik ortalamayla birleştirme; isteğe bağlı bulanık AHP (gelecek çalışma 2).
4. **Rapor çıktısı:** Seçilen ayın karar özetini PDF/Excel olarak indirme.
5. **Ders raporu:** Uygulamanın ekran görüntüleriyle kısa bir proje raporu.
