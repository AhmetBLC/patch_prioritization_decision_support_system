"""Bildirideki sayıların değişmediğini kontrol eder (CLAUDE.md'deki "Doğrulama" bölümü).
Kullanım: python testler/dogrulama.py
Her satır TAMAM ya da HATA yazar; en sonda özet verilir."""
import os
import sys

PROJE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJE)

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from kds import karar as K  # noqa: E402

hatalar = []


def _sade(x):
    """numpy sayılarını düz Python sayısına çevirir (çıktı okunaklı olsun)."""
    if isinstance(x, (tuple, list)):
        return type(x)(_sade(v) for v in x)
    return x.item() if hasattr(x, "item") else x


def kontrol(ad, gercek, beklenen, tol=0.0):
    gercek, beklenen = _sade(gercek), _sade(beklenen)
    if isinstance(beklenen, (int, float)) and not isinstance(beklenen, bool):
        dogru = abs(gercek - beklenen) <= tol
    else:
        dogru = gercek == beklenen
    print(f"{'TAMAM' if dogru else 'HATA '}  {ad}: {gercek} (beklenen {beklenen})")
    if not dogru:
        hatalar.append(ad)


cve = K.veri_yukle()
io = K.is_ogeleri(cve, K.VARSAYILAN_ENVANTER)
w, lmax, ci, cr = K.ahp(K.VARSAYILAN_AHP)
kontrol("AHP ağırlıkları", tuple(np.round(w, 3)), (0.387, 0.119, 0.212, 0.212, 0.069))
kontrol("λmax", round(lmax, 3), 5.017)
kontrol("CR", round(cr, 4), 0.0039)

io = K.puanla(io, w)
kontrol("Ayda ortalama iş öğesi", round(io.groupby("anlik_goruntu").size().mean()), 56560)
kontrol("Toplam iş öğesi", len(io), 452482)
kontrol("İstismar edilen iş öğesi", int(io.etiket.sum()), 60)
kontrol("İstismar edilen farklı CVE", io[io.etiket == 1].cve_id.nunique(), 59)

tab = io.groupby(["karar", "etiket"]).size()
for karar, (yok, var) in {"Hemen yamala": (4505, 13), "Bu hafta": (18088, 13),
                          "Planlı bakım": (45248, 5), "Kabul et ve izle": (384581, 29)}.items():
    kontrol(f"Karar dağılımı: {karar}", (int(tab[(karar, 0)]), int(tab[(karar, 1)])), (yok, var))

vpn = io[(io.varlik == "VPN / uzak erişim geçidi") & (io.etiket == 1)]
kontrol("VPN istismarları", sorted(vpn.cve_id), sorted(
    ["CVE-2024-7593", "CVE-2024-40766", "CVE-2024-23113", "CVE-2024-29824",
     "CVE-2024-5910", "CVE-2024-9463", "CVE-2024-9465", "CVE-2024-53704"]))
kontrol("VPN istismarlarında Hemen yamala", int((vpn.karar == "Hemen yamala").sum()), 8)

st = K.strateji_kolonlari(io, w)
beklenen = {"CVSS": (6.7, 3.1), "EPSS": (30.0, 23.2), "ML (bağlamsız)": (53.3, 55.9),
            "ML + AHP-TOPSIS": (38.3, 52.4), "ML + AHP-SAW (önerilen)": (43.3, 59.6)}
for ad, kol in K.STRATEJILER.items():
    k1, k2 = K.kapsama(st, kol, 0.05)
    kontrol(f"Kapsama %5 {ad}", (round(k1, 1), round(k2, 1)), beklenen[ad])
    hizli = K.kapsama_egrisi(st, kol, [0.05]).iloc[0]
    kontrol(f"Hızlı eğri = kapsama ({ad})", (round(hizli.kapsama, 6), round(hizli.baglam, 6)),
            (round(k1, 6), round(k2, 6)))

sh = (st.epss_skor >= 0.088) & (st.cvss_skor >= 7)
kontrol("Shimizu efor %", round(100 * sh.mean(), 1), 3.2)
kontrol("Shimizu kapsama %", round(100 * (sh & (st.etiket == 1)).sum() / st.etiket.sum(), 1), 25.0)

son = io[io.anlik_goruntu == "2025-02-01"]
d = K.duyarlilik(son, w)
d50 = d[d["Ağırlık değişimi"].abs() == 0.5]
en_dusuk = d50.loc[d50["Spearman ρ"].idxmin()]
en_yuksek = d50.loc[d50["Kararı değişen %"].idxmax()]
kontrol("Duyarlılık en düşük ρ", round(en_dusuk["Spearman ρ"], 3), 0.975)
kontrol("Duyarlılık en düşük ρ ölçütü", en_dusuk["Ölçüt"], "İstismar olasılığı")
kontrol("Duyarlılık en yüksek karar değişimi %", round(en_yuksek["Kararı değişen %"], 2), 6.63)
kontrol("Duyarlılık en yüksek değişim ölçütü", en_yuksek["Ölçüt"], "Varlık kritikliği")
M = son[K.SUTUNLAR].to_numpy(float)
kontrol("SAW–TOPSIS ρ", round(K.spearman(K.saw(M, w), K.topsis(M, w)), 3), 0.955)

# Model: test tahminleri (CVE × ay satırları)
t = pd.read_csv(os.path.join(PROJE, "arastirma", "model_sonuclari", "test_tahminleri.csv.gz"))


def auc(y, s):
    r = s.rank()
    n1 = y.sum()
    return (r[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * (len(y) - n1))


kontrol("Model ROC-AUC", round(auc(t.etiket, t.ml_olasilik), 3), 0.875)
kontrol("EPSS ROC-AUC", round(auc(t.etiket, t.epss_skor.fillna(0)), 3), 0.650)
kontrol("CVSS ROC-AUC", round(auc(t.etiket, t.cvss_skor.fillna(0)), 3), 0.743)
yak = sum(g.nlargest(int(len(g) * 0.01), "ml_olasilik").etiket.sum() for _, g in t.groupby("anlik_goruntu"))
kontrol("İlk %1'de kapsama", round(100 * yak / t.etiket.sum(), 1), 36.0)

# Grup AHP (ek seçenek): tek uzmanlı grup bildirinin ağırlıklarını aynen vermeli
w_grup, *_ = K.ahp(K.grup_matrisi([K.VARSAYILAN_AHP]))
kontrol("Grup AHP (1 uzman) = bildiri ağırlıkları", bool(np.allclose(w_grup, w)), True)
kontrol("Grup AHP (aynı 3 uzman) = bildiri ağırlıkları",
        bool(np.allclose(K.ahp(K.grup_matrisi([K.VARSAYILAN_AHP] * 3))[0], w)), True)

print()
print("SONUÇ:", "Bütün sayılar bildiriyle aynı." if not hatalar else f"{len(hatalar)} HATA: {hatalar}")
sys.exit(1 if hatalar else 0)
