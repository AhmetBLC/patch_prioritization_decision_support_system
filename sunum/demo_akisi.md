# Demo akışı (yaklaşık 5 dakika)

Sayfa adları kenar çubuğundaki adlardır (Kullanım / Yöntem ve doğrulama grupları).

Bütün sayılar varsayılan ayarlarla ve **Şubat 2025** anlık görüntüsüyle (kenar çubuğundaki varsayılan ay) geçerlidir.

## Sunumdan önce (bir gün önce, 10 dakika)

1. Uygulamayı açın (proje klasöründe PowerShell):
   `.\.venv\Scripts\python.exe -m streamlit run app.py`
2. **Güncel veri (internetten)** sayfasını açıp **Veriyi çek ve değerlendir** düğmesine bir kez basın. Önbellek dolu olduğu için
   yalnızca son günlerin kayıtları iner. Böylece sunumda internet yavaş olsa bile çekilmiş gün hazır durur.
3. Sayfaları bir kez gezin (ilk açılışta her sayfa birkaç saniye hesaplar, sonra hızlıdır).
4. İnternet ya da indirme sorun çıkarırsa yedek: `ornek_cikti/yama_karar_raporu_2025-02.pdf`.

## Gösterim sırası

### 1. Ana sayfa (45 sn)
- "Şubat 2025'te 190.417 açık vardı. Bizim sistemlerimizi etkileyen **59.290 yapılacak iş** çıkıyor (bir açık, etkilediği her sistem için ayrı iş)."
- Dört karar kutusunu gösterin: **Hemen yamala 588**, Bu hafta 2.374, Planlı bakım 5.939, Kabul et ve izle 50.389.
- "Kapasite %1 / %4 / %10: kurumların ayda kapatabildiği ~%15 oranına dayanıyor."

### 2. Bir açığı incele (1 dk)
- Açık numarası kutusuna **CVE-2024-53704** yazıp Enter'a basın (SonicWall VPN açığı).
- Söylenecek: "Bu açığın **EPSS puanı yalnızca 0,00043**. EPSS'e bakan biri bunu atlardı. Bizim model olasılığı 0,489
  buluyor (ayın %5'lik dilimi), varlık da en kritik ve internete açık VPN. Sonuç: **59.290 iş içinde 149. sıra,
  Hemen yamala**. Bu açık 30 gün içinde gerçekten istismar edildi."
- Çubuk grafik: "Puanın hangi ölçütten geldiği görülüyor; karar açıklanabilir."

### 3. Sistemlerim → kararlar değişiyor (1,5 dk)
- **VPN / uzak erişim geçidi** satırında **İnternete açıklık (1–3)** hücresine çift tıklayın, değeri silip **1** yazın,
  Enter'a basın (ya da başka bir hücreye tıklayın). Sonra **Değişiklikleri uygula**.
- Söylenecek: "Diyelim VPN'i internetten kapattık, yalnızca iç ağdan erişiliyor."
- **Ana sayfa**'ya dönün: en acil 10 işin başında artık **Kurumsal web sunucusu** var. "Acil işler hangi
  sistemlerde?" grafiğinde VPN kayboldu; acil kapasite web sunucusuna ve Windows/AD'ye kaydı.
  (Arka plandaki sayı: VPN'in "Hemen yamala" işleri 536 → 0; web sunucusu 50 → 281; Windows/AD 0 → 277.)
- Söylenecek: "Aynı açıklar, farklı bağlam, farklı karar. Sistemin farkı bu."
- Bitince **Sistemlerim → Örnek kuruma dön**.

### 4. Tarama dosyası yükle (1 dk)
- Örnek **Nessus taraması** kendiliğinden yüklü gelir (dosya seçmeye gerek yok).
- "Kurum kendi tarayıcısının çıktısını yüklüyor. Makineler varlıklara bağlanıyor; KEV'de olan açıklar kural gereği
  doğrudan Hemen yamala alıyor; sistemin tanımadığı açıklar nedeniyle ayrı listede."

### 5. PDF rapor (30 sn)
- **Ana sayfa → PDF raporu indir**. Tek sayfalık yönetici özeti açılır.
- "Karar anındaki bilgiyle hazırlanıyor; geriye dönük istismar bilgisi rapora girmiyor."

### (İsteğe bağlı) Güncel veri (30 sn)
- Önceden çekilmiş günü gösterin; **düğmeye sunumda basmayın** (NVD yavaşsa bekletir).
- Mutlaka söyleyin: "Bu sayfa **gösterim amaçlı**. Model EPSS v3 döneminde eğitildi, güncel EPSS farklı bir sürüm;
  doğrulanmış sonuçlar bildirideki test dönemine ait."

## Hazır cevaplar

**"Acil kapasitenin neredeyse tamamı tek varlığa (VPN) gidiyor, bu bir sorun değil mi?"**

Şubat 2025'te 588 "Hemen yamala" kararının 536'sı (%91) VPN geçidinde. Bu bir hata değil, bağlamın sonucu: VPN hem
en kritik varlık (5/5) hem doğrudan internete açık (3/3) ve SonicWall, Fortinet, Ivanti gibi üreticiler son yıllarda
en çok istismar edilen ürünler arasında. Nitekim test döneminde VPN'de istismar edilen 8 açığın 8'i de "Hemen yamala"
almıştı. Ayrıca demoda gösterildiği gibi, VPN'in erişilebilirliği değişince acil kapasite hemen diğer varlıklara
dağılıyor. Yani yöntem bir varlığa takılı kalmıyor, riski nerede görüyorsa oraya yöneliyor. Kurum isterse varlık
başına üst sınır gibi bir kural ek seçenek olarak eklenebilir; bu, gelecek çalışma olarak düşünülebilir.

**"Güncel verideki olasılıklar neden daha yüksek?"**

Model EPSS v3 puanlarıyla eğitildi; EPSS daha sonra yeni bir model sürümüne geçti ve puanların dağılımı değişti.
Bu yüzden güncel veri sayfası yöntemin uygulanabilirliğini gösteriyor; sayısal doğrulama bildirideki test dönemine aittir.
Modeli güncel EPSS sürümüyle yeniden eğitmek gelecek çalışmadır.

**"Etiket (istismar edildi mi) karar anında biliniyor mu?"**

Hayır. Her ayın 1'inde yalnızca o günün bilgisi kullanılıyor; KEV'de zaten olan açıklar çıkarılıyor, EPSS için
ileri tarihli dosya asla kullanılmıyor. Etiket yalnızca "geriye dönük doğrulama" bölümlerinde, açıkça belirtilerek
gösteriliyor.
