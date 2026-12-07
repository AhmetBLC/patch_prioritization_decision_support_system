# ICPAR sunumu: slayt içerikleri ve konuşma metni

Sunumun kendisi Claude'daki Slides artifact'ında duruyor ("Zafiyet Yama Önceliklendirme KDS Sunumu"). Bu dosya slayt başlıklarını ve her slaytın konuşma metnini düz metin olarak saklar. Toplam süre yaklaşık 8 dakika.

## Slayt 1: Yazılım Zafiyetlerinde Bağlam Duyarlı Yama Önceliklendirme için Karar Destek Sistemi

Merhaba, ben Ahmet Balcı. Gaziantep İslam Bilim ve Teknoloji Üniversitesi’nde Bilgisayar Mühendisliği yüksek lisansı yapıyorum. Bu çalışmayı Doç. Dr. Cemal Aktürk hocamla birlikte hazırladık. Konumuz yazılım zafiyetlerinde yama önceliklendirme. Kısaca şunu soruyoruz: bir kurumun önünde binlerce açık varken hangisine önce yama yapılmalı? Bunun için makine öğrenmesini ve AHP’yi bir araya getiren bir karar destek sistemi geliştirdik.

## Slayt 2: Açık sayısı her yıl artıyor, yama kapasitesi aynı kalıyor

Önce problemi biraz açayım. Her yıl yayımlanan zafiyet sayısı artıyor. Sadece 2022 yılında yirmi beş binin üzerinde yeni CVE kaydı yayımlandı. Ama kurumların bunları kapatma hızı aynı oranda artmıyor. Yapılan bir çalışmaya göre kurumlar açık zafiyetlerinin ayda ortalama yüzde on beş buçuğunu kapatabiliyor. Yani hepsini yamalamak gibi bir şansımız yok. Bu durumda asıl soru şu oluyor: hangisine önce yama yapacağız? Biz de bu soruya odaklandık.

## Slayt 3: Kullanılan ölçütler ne eksik bırakıyor?

Peki bugün bu karar nasıl veriliyor? En yaygın yöntem CVSS puanı yedi ve üzeri olanları önce yamalamak. Fakat CVSS bir şiddet ölçüsü, risk ölçüsü değil. Literatürde bu yaklaşımın gerçek istismar riskini sadece yüzde üç dört civarında azalttığı gösterilmiş. İkinci seçenek EPSS. EPSS bir açığın otuz gün içinde istismar edilme olasılığını tahmin ediyor, bu açıdan daha iyi. Ama kurumun hangi sistemleri olduğunu, hangisinin kritik olduğunu bilmiyor. Ayrıca CISA’nın KEV kataloğundaki istismarların yüzde yirmisinden azı, kataloğa girmeden önce EPSS’de 0,5’in üstünde skor almış. Bize en yakın çalışma Shimizu ve Hashimoto’nun çalışması. Onlar bu üç kaynağı sabit eşiklerle bir karar ağacında birleştiriyor. Ama yazarların kendisi de kurumsal bağlamı kullanmadıklarını söylüyor. Bizim çıkış noktamız tam olarak bu boşluk.

## Slayt 4: Üç katmanlı karar destek sistemi

Önerdiğimiz sistem üç katmandan oluşuyor. En üstte veri kaynakları var. NVD’den açığın teknik özelliklerini, FIRST’ten EPSS skorlarını, CISA KEV’den de hangi açıkların gerçekten istismar edildiğini alıyoruz. İkinci katmanda bir makine öğrenmesi modeli her açık için istismar olasılığı hesaplıyor. Üçüncü katmanda bu olasılığı kurumun kendi bilgileriyle birleştiriyoruz. Yani açık hangi sistemde, o sistem ne kadar kritik, internetten erişilebiliyor mu, yamalamak ne kadar zahmetli. Bu beş ölçütü AHP ile ağırlıklandırıp her açığa bir puan veriyoruz. Sonuçta her açık dört karardan birini alıyor: hemen yamala, bu hafta yamala, planlı bakımda yamala ya da kabul et ve izle. KEV’de zaten bulunan açıklar modele hiç girmeden doğrudan hemen yamala kararı alıyor.

## Slayt 5: Aylık anlık görüntü ile sızıntısız veri seti

Veri tarafında en çok dikkat ettiğimiz konu sızıntıydı. Bunun için aylık anlık görüntü yaklaşımı kullandık. Her ayın ilk gününde, o gün henüz KEV’de olmayan bütün açıkları alıyoruz ve sadece o gün bilinen bilgilerle özellik üretiyoruz. Etiket de şu: bu açık sonraki otuz gün içinde KEV’e girdi mi, girmedi mi? Otuz günü bilerek seçtik, çünkü EPSS de aynı pencereyle tahmin yapıyor, böylece ikisini doğrudan karşılaştırabiliyoruz. İki sızıntı kaynağını özellikle kapattık. EPSS, KEV bilgisini kendi girdisi olarak kullanıyor; KEV’deki açıkları dışarıda bırakarak bunu engelledik. NVD de açık KEV’e girdikten sonra kayda yeni referanslar ekliyor; bu yüzden referans sayısına dayanan özellikleri modelden çıkardık. Eğitimde on beş ay, testte ise sekiz ay var. Test döneminde yaklaşık bir milyon dört yüz bin gözlem ve sadece seksen dokuz istismar bulunuyor. Yani çok dengesiz bir problem.

## Slayt 6: Beş ölçüt, AHP ile ağırlıklandırıldı

Karar katmanında beş ölçüt kullanıyoruz. En büyük ağırlık, modelin verdiği istismar olasılığında. Onu varlığın kritikliği ve internetten erişilebilir olup olmadığı izliyor. CVSS’den gelen teknik etki ve yama maliyeti daha düşük ağırlıkta kalıyor. Yama maliyeti burada fayda değil maliyet ölçütü, yani maliyet arttıkça puan düşüyor. Ağırlıkları AHP ile ikili karşılaştırma yaparak belirledik. Tutarlılık oranı 0,004 çıktı, 0,1 sınırının çok altında. Puanlama için SAW yöntemini kullandık. Aslında başta TOPSIS düşünüyorduk ama test verisine dokunmadan ayrı bir doğrulama döneminde ikisini karşılaştırdık; SAW daha iyi sonuç verdi. Son olarak her ay puanlar sıralanıyor. İlk yüzde bir hemen yamala, sonraki yüzde dört bu hafta, sonraki yüzde on planlı bakım, kalanlar da kabul et ve izle oluyor. Toplamda yaklaşık yüzde on beşlik bu kapasite, kurumların gerçek kapatma oranından geliyor.

## Slayt 7: Model, EPSS ve CVSS’yi açık farkla geçti

Şimdi sonuçlara geçelim. Ana model olarak Gradient Boosting kullandık. Test döneminde ROC-AUC değeri 0,875 çıktı. Aynı veride EPSS 0,650’de, CVSS ise 0,743’te kaldı. Güven aralıkları da çakışmıyor, yani fark tesadüfi değil. Bence pratikte daha anlamlı olan sağdaki grafik. Diyelim ki kurum her ay açıkların sadece yüzde birini yamalayabiliyor. Model bu durumda istismarların yüzde otuz altısını yakalıyor. EPSS yüzde on dört buçukta, CVSS ise yüzde birde kalıyor. Bir de ilginç bir nokta var. EPSS’yi özellik olarak modelden çıkardığımızda ROC-AUC neredeyse değişmiyor ama ilk yüzde birdeki yakalama oranı yüzde yirmi iki buçuğa düşüyor. Yani EPSS tek başına zayıf bir sıralayıcı olsa da en riskli küçük dilimi ayırt etmekte modele katkı sağlıyor.

## Slayt 8: Aynı iş yüküyle iki kat istismar yakalanıyor

Bize en yakın çalışmanın kuralıyla doğrudan karşılaştırma yaptık. Shimizu ve Hashimoto’nun kuralı, EPSS 0,088 ve CVSS yedi üzerindeki açıkları seçiyor. Test döneminde bu kural açıkların yüzde 1,94’ünü seçiyor ve istismarların yüzde 21,3’ünü yakalıyor. Biz aynı sayıda açığı modelin sıralamasına göre seçtiğimizde bu oran yüzde 42,7’ye çıkıyor. Yani aynı iş yüküyle yaklaşık iki kat daha fazla istismarı önceden kapatmış oluyoruz. Bu arada CVSS yedi ve üzeri kuralı yüksek kapsama veriyor gibi görünüyor ama bunun için açıkların yarısından fazlasını yamalamak gerekiyor. Bu da pratikte uygulanabilir değil.

## Slayt 9: Kritik VPN ağ geçidindeki 8 istismarın hepsi en üst kategoride

Karar katmanını göstermek için on üç varlıktan oluşan sanal bir kurum tasarladık. Bu kurumda VPN ağ geçidi, Windows sunucuları, veritabanı, kameralar gibi farklı varlıklar var ve her birinin kritiklik, erişilebilirlik ve yama maliyeti değeri SSVC tanımlarına göre belirlendi. Kurum her ay ortalama elli altı bin civarında iş öğesiyle karşı karşıya. Burada en çarpıcı sonuç VPN ağ geçidinde çıktı. Test döneminde bu kritik ve internete açık varlıkta sekiz açık istismar edildi. Önerilen sistem sekizinin de hemen yamala kategorisine koydu. Bağlamı kullanmayan model beşini, EPSS ikisini koyabildi, CVSS ise hiçbirini koyamadı. Üstelik bu açıkların çoğunun EPSS skoru 0,01’in altındaydı. Bir de karar kategorileri anlamlı ayrışıyor: hemen yamala kategorisinde istismar oranı, kabul et ve izle kategorisinin yaklaşık otuz sekiz katı.

## Slayt 10: Ağırlıklar değişse de kararlar büyük ölçüde aynı kalıyor

AHP ağırlıkları sonuçta bir uzman yargısına dayanıyor. O yüzden “ağırlıkları biraz değiştirsek sonuç tamamen değişir mi?” sorusuna da baktık. Her ölçütün ağırlığını tek tek artı eksi yüzde elli değiştirdik. En kötü durumda bile sıralama korelasyonu 0,975’in altına düşmedi ve kararı değişen iş öğesi oranı yüzde altı virgül altıyı geçmedi. Sonuçlar üzerinde en etkili ölçüt varlık kritikliği oldu. Ayrıca SAW ve TOPSIS sıralamaları arasındaki korelasyon da 0,955, yani yöntem seçimi sonucu kökten değiştirmiyor.

## Slayt 11: Nerede dikkatli olmalı, sırada ne var?

Çalışmanın bazı sınırlılıkları da var. Etiket olarak KEV kullandık ama KEV sadece kamuya açık şekilde doğrulanmış istismarları içeriyor. Hedefli ya da raporlanmamış saldırılar veride negatif görünüyor olabilir. Pozitif örnek sayımız da az; eğitimde yüz dört, testte seksen dokuz. Güven aralıklarıyla bunu gösterdik ama daha uzun dönemlerle tekrar denemek gerekiyor. Vaka çalışmasındaki kurum sanal ve AHP yargılarını tek bir değerlendirici verdi. İleride sistemi gerçek bir kurumun tarama çıktıları ve varlık envanteriyle denemeyi, AHP yargılarını birden fazla uzmandan toplamayı ve yeni çıkan EPSS sürüm dördü ile NIST’in LEV metriğini modele eklemeyi planlıyoruz. Bir de sistemi, ağırlıkları kullanıcının kendisinin ayarlayabileceği bir web arayüzüyle kullanıma açmak istiyoruz.

## Slayt 12: İstismar tahminini kurumsal bağlamla birleştirmek, en riskli açıkları daha erken öne çıkarıyor.

Toparlarsam, bu çalışmada istismar tahminini kurumun kendi bağlamıyla birleştiren bir karar destek sistemi önerdik. Tamamen açık verilerle ve sızıntıyı önleyen bir tasarımla eğittiğimiz model EPSS’yi ve CVSS’yi geride bıraktı. Aynı iş yüküyle, en yakın çalışmanın kuralına göre yaklaşık iki kat istismar yakaladı. Kurum bağlamını eklediğimizde de kritik varlıklardaki istismarların hepsi en acil kategoriye düştü. Kısacası, sadece açığın kendisine değil, o açığın hangi sistemde olduğuna da bakmak önceliklendirmeyi belirgin şekilde iyileştiriyor. Dinlediğiniz için teşekkür ederim. Soru ve görüşleriniz için e-posta adresim ekranda.
