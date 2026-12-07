"""İstismar tahmin modeli.

Bildirideki Gradient Boosting modeli (HistGradientBoostingClassifier, 47 ağaç)
scikit-learn sürümüne bağlı kalmamak için ağaç düğümleri hâlinde
`model/istismar_modeli.npz` dosyasına aktarıldı. Bu modül o ağaçları
yalnızca numpy ile çalıştırır; sonuç, orijinal modelin predict_proba
çıktısıyla aynıdır.
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

KLASOR = Path(__file__).resolve().parent.parent / "model"


class IstismarModeli:
    def __init__(self, klasor: Path = KLASOR):
        z = np.load(klasor / "istismar_modeli.npz")
        self.value = z["value"]
        self.feature = z["feature"]
        self.esik = z["esik"]
        self.eksik_sol = z["eksik_sol"].astype(bool)
        self.sol = z["sol"]
        self.sag = z["sag"]
        self.yaprak = z["yaprak"].astype(bool)
        self.baslangic = z["baslangic"]
        self.taban = float(z["taban"][0])
        bilgi = json.loads((klasor / "model_bilgi.json").read_text(encoding="utf-8"))
        self.ozellikler = bilgi["ozellikler"]
        self.cwe_top = bilgi["cwe_top"]
        self.sat_top = bilgi["sat_top"]

    # ------------------------------------------------------------------
    def ozellik_matrisi(self, df: pd.DataFrame) -> np.ndarray:
        """Eğitimdekiyle aynı özellikleri üretir.

        Gerekli sütunlar: cvss_skor, cvss_istismar_alt, cvss_etki_alt,
        cve_yasi_gun, epss_skor, epss_yuzdelik, av, ac, pr, ui, s, c, i, a,
        cwe (';' ile ayrılmış), satici (';' ile ayrılmış).
        """
        X = {
            "cvss": df.cvss_skor.fillna(0),
            "cvss_ist": df.cvss_istismar_alt.fillna(0),
            "cvss_etki": df.cvss_etki_alt.fillna(0),
            "cvss_yok": df.cvss_skor.isna().astype(int),
            "log_yas": np.log1p(df.cve_yasi_gun.clip(lower=0)),
            "epss": df.epss_skor.fillna(0),
            "epss_yuzde": df.epss_yuzdelik.fillna(0),
            "epss_yok": df.epss_skor.isna().astype(int),
        }
        for ad in self.ozellikler:
            on, _, deger = ad.partition("_")
            if on in ("av", "ac", "pr", "ui", "s", "c", "i", "a") and ad not in X:
                X[ad] = (df[on] == deger).astype(np.int8)
        cw = df.cwe.fillna("").map(lambda s: set(str(s).split(";")))
        sa = df.satici.fillna("").map(lambda s: set(str(s).split(";")))
        for c in self.cwe_top:
            X[f"cwe_{c}"] = cw.map(lambda z, c=c: c in z).astype(np.int8)
        for s in self.sat_top:
            X[f"sat_{s}"] = sa.map(lambda z, s=s: s in z).astype(np.int8)
        return pd.DataFrame(X, index=df.index)[self.ozellikler].to_numpy(np.float64)

    def olasilik(self, X: np.ndarray) -> np.ndarray:
        X = np.atleast_2d(np.asarray(X, dtype=np.float64))
        ham = np.full(len(X), self.taban)
        satir = np.arange(len(X))
        for kok in self.baslangic:
            dugum = np.full(len(X), kok)
            while True:
                aktif = ~self.yaprak[dugum]
                if not aktif.any():
                    break
                d = dugum[aktif]
                x = X[satir[aktif], self.feature[d]]
                sola = np.where(np.isnan(x), self.eksik_sol[d], x <= self.esik[d])
                dugum[aktif] = kok + np.where(sola, self.sol[d], self.sag[d])
            ham += self.value[dugum]
        return 1.0 / (1.0 + np.exp(-ham))


# ----------------------------------------------------------------------
# CVSS v3 vektöründen model girdilerini üretme (yeni açık değerlendirme için)
_AD = {
    "AV": ("av", {"N": "NETWORK", "A": "ADJACENT_NETWORK", "L": "LOCAL", "P": "PHYSICAL"}),
    "AC": ("ac", {"L": "LOW", "H": "HIGH"}),
    "PR": ("pr", {"N": "NONE", "L": "LOW", "H": "HIGH"}),
    "UI": ("ui", {"N": "NONE", "R": "REQUIRED"}),
    "S": ("s", {"U": "UNCHANGED", "C": "CHANGED"}),
    "C": ("c", {"H": "HIGH", "L": "LOW", "N": "NONE"}),
    "I": ("i", {"H": "HIGH", "L": "LOW", "N": "NONE"}),
    "A": ("a", {"H": "HIGH", "L": "LOW", "N": "NONE"}),
}
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _yukari_yuvarla(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (int(i / 10000) + 1) / 10.0


def cvss_coz(vektor: str) -> dict:
    """'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' biçimindeki CVSS v3.1 vektörünü
    çözer; temel skor ile istismar ve etki alt skorlarını hesaplar."""
    parca = dict(p.split(":", 1) for p in vektor.replace("CVSS:3.1/", "").replace("CVSS:3.0/", "").split("/") if ":" in p)
    eksik = [k for k in _AD if k not in parca]
    if eksik:
        raise ValueError("Vektörde eksik alan: " + ", ".join(eksik))
    for k, (_, eslem) in _AD.items():
        if parca[k] not in eslem:
            raise ValueError(f"{k} için geçersiz değer: {parca[k]}")
    degisti = parca["S"] == "C"
    pr = {"N": 0.85, "L": 0.68 if degisti else 0.62, "H": 0.5 if degisti else 0.27}[parca["PR"]]
    istismar = 8.22 * _W["AV"][parca["AV"]] * _W["AC"][parca["AC"]] * pr * _W["UI"][parca["UI"]]
    iss = 1 - (1 - _W["CIA"][parca["C"]]) * (1 - _W["CIA"][parca["I"]]) * (1 - _W["CIA"][parca["A"]])
    etki = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if degisti else 6.42 * iss
    if etki <= 0:
        skor = 0.0
    elif degisti:
        skor = _yukari_yuvarla(min(1.08 * (etki + istismar), 10))
    else:
        skor = _yukari_yuvarla(min(etki + istismar, 10))
    sonuc = {"cvss_skor": skor, "cvss_istismar_alt": round(istismar, 1), "cvss_etki_alt": round(max(etki, 0), 1)}
    for k, (sutun, eslem) in _AD.items():
        sonuc[sutun] = eslem[parca[k]]
    return sonuc
