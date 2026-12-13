# Antigravity için tasarım brifi

Bu dosyayı Antigravity'ye ilk mesaj olarak verin (ya da "tasarim/antigravity_brifi.md dosyasını oku ve uygula" deyin).

---

## Görev

Bu bir **Streamlit** uygulaması (`app.py`): yazılım güvenlik açıkları için yama önceliklendirme karar destek
sistemi. İçerik ve dil sadeleştirildi; senden istenen yalnızca **görsel tasarım**: uygulamayı modern, sade ve
profesyonel bir ürün gibi göstermek. Hedef kitle: bilgi işlem yöneticisi ve ders hocası (yüksek lisans, Karar Destek
Sistemleri dersi). İlk bakışta "bu sistem ne yapıyor" anlaşılmalı.

## Kesin kurallar (bozulursa proje geçersiz olur)

1. **`kds/` klasörüne, `model/` ve `veri/` klasörlerine dokunma.** Hesaplamalar ve bildirideki sayılar oradan gelir.
2. **Yalnızca `app.py`, `.streamlit/config.toml` ve istersen yeni bir `assets/` (CSS, görsel) klasörü** değişebilir.
3. **Streamlit'te kal.** React, Next.js vb. başka bir teknolojiye geçme. Görünüş için şunları kullanabilirsin:
   `.streamlit/config.toml` teması, `st.markdown("<style>…</style>", unsafe_allow_html=True)` ile özel CSS,
   HTML kartlar, `st.container(border=True)`, `st.columns`, Altair grafikleri.
4. **Metinleri ve sayfa adlarını değiştirme.** Sade dil bilinçli seçildi (aşağıdaki sözlük). Teknik terim ekleme.
5. **Sayı biçimi Türkçe:** ondalık virgül (0,875), binlik nokta (56.560), yüzde önde (%36,0). `app.py`'deki `tam()`,
   `ondalik()`, `yuzde()`, `tr_tablo()` yardımcılarını kullan.
6. **Streamlit sürüm farkı:** genişlik için `**GENIS` sözlüğünü kullan (`use_container_width` doğrudan yazma).
7. `st.cache_resource` ile gelen DataFrame'leri yerinde değiştirme; önce `.copy()` al.
8. **Arayüz metinleri ve değişken adları Türkçe** kalır.
9. Geriye dönük bilgi ("sonradan saldırıda kullanıldı", `etiket` sütunu) yalnızca açıkça "geriye dönük doğrulama"
   olarak işaretlenmiş yerlerde gösterilir; ana listelere varsayılan olarak ekleme.

## Her değişiklikten sonra çalıştır

```
.\.venv\Scripts\python.exe testler/dogrulama.py      # sonda "SONUÇ: Bütün sayılar bildiriyle aynı." yazmalı
.\.venv\Scripts\python.exe testler/duman_testi.py .  # her sayfa "tamam" yazmalı
.\.venv\Scripts\python.exe -m streamlit run app.py   # tarayıcıda http://localhost:8501
```

Duman testi sahte bir streamlit modülü kullanır (`testler/sahte_streamlit.py`). Yeni bir `st.` fonksiyonu
kullanırsan (ör. `st.container`, `st.popover`) onu sahte modüle de ekle, yoksa test hata verir.

## Sayfa yapısı (değiştirme, yalnızca görünüşünü iyileştir)

Kenar çubuğunda iki grup var:

**Kullanım** (herkes için)
- **Ana sayfa:** tek cümlelik amaç, 3 adımlık şema (Açıklar → Değerlendirme → Karar), dört karar kartı,
  en acil 10 iş, rapor indirme, "acil işler hangi sistemlerde" grafiği.
- **Yapılacaklar listesi:** filtrelenebilir tablo.
- **Bir açığı incele:** bir açığın neden o kararı aldığı (etken çubuk grafiği).
- **Tarama dosyası yükle:** Nessus/OpenVAS/CVE listesi yükleme.
- **Sistemlerim:** kurumun sistemleri (düzenlenebilir tablo).

**Yöntem ve doğrulama** (hoca / akademik okuyucu için; her sayfanın başında "Bu sayfa ne gösteriyor?" kutusu var)
- Yöntem karşılaştırması, Ölçüt ağırlıkları (AHP), Duyarlılık analizi, Elle açık gir (CVSS),
  Güncel veri (internetten), Proje hakkında.

## Sade dil sözlüğü (arayüzde bu adlar kullanılır)

| Arayüzde | Akademik karşılığı (yalnızca "Proje hakkında" sayfasında) |
|---|---|
| Sistem | Varlık |
| Yapılacak iş | İş öğesi (CVE × varlık) |
| Saldırı riski | İstismar olasılığı (yüzdelik) |
| Hasar büyüklüğü | CVSS etki alt skoru |
| Sistemin önemi | Varlık kritikliği |
| İnternete açıklık | Ağ erişilebilirliği |
| Yama zorluğu | Yama maliyeti |
| Öncelik puanı | KDS (AHP-SAW) puanı |

## Dört karar ve renkleri (renkleri koru, anlam taşıyor)

| Karar | Anlamı | Renk |
|---|---|---|
| Hemen yamala | En kısa sürede, beklemeden | `#9A3412` (koyu turuncu-kırmızı) |
| Bu hafta | Bu hafta içinde yamalanmalı | `#E8A33D` (amber) |
| Planlı bakım | Bir sonraki planlı bakımda | `#6B9BD1` (mavi) |
| Kabul et ve izle | Şimdilik bekleyebilir, izlenir | `#B8B2A6` (gri) |

Bu renkler `app.py`'deki `KARAR_RENK` sözlüğündedir; grafikler ve etiketler oradan okur.

## Tasarım önerileri (serbestsin, bunlar fikir)

- Ana sayfanın üstünde güçlü bir başlık alanı: büyük soru ("Hangi güvenlik açığını önce kapatmalıyım?"),
  altında tek cümle, yanında ya da altında 3 adımlık akış kartları.
- Dört karar kartı: renkli sol kenar ya da üst şerit, büyük sayı, altında kısa anlam.
- Tablolarda "Karar" sütununu renkli rozet gibi göstermek (Streamlit `column_config` ya da Styler ile).
- Kenar çubuğu: grup başlıkları daha belirgin, seçili sayfa vurgulu, alttaki ayarlar (ay seçimi, kapasite,
  ağırlıklar) görsel olarak menüden ayrılmış.
- Tutarlı boşluklar, yuvarlatılmış köşeler, hafif gölgeler; sayfa genişliği çok geniş ekranda okunur kalsın.
- Mevcut renk paleti: arka plan `#FBFAF7`, ikincil `#F1EDE4`, metin `#14213D`, vurgu `#C2410C`. Değiştirebilirsin
  ama karar renkleriyle uyumlu ve yüksek kontrastlı kalsın.
- Karanlık mod gerekmez.

## Bitince kontrol listesi

- [ ] `testler/dogrulama.py` → "Bütün sayılar bildiriyle aynı."
- [ ] `testler/duman_testi.py .` → bütün sayfalar "tamam"
- [ ] Tarayıcıda 11 sayfanın hepsi açılıyor, sayılar Türk biçiminde
- [ ] Ana sayfada Şubat 2025 için kartlarda 588 / 2.374 / 5.939 / 50.389 görünüyor
- [ ] Sistemlerim'de bir değeri değiştirip "Değişiklikleri uygula" deyince kararlar değişiyor
