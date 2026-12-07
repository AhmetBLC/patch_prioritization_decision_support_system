"""Zafiyet tarayıcısı çıktısını (Nessus / OpenVAS CSV'si ya da düz CVE listesi) okur ve
içindeki açıkları seçilen ayın verisiyle, bildirideki yöntemle karara bağlar.

Yöntem değişmez: tarama dosyasındaki bir CVE × varlık çifti ayın iş öğeleri arasında zaten varsa
onun puanı ve kararı aynen kullanılır; yoksa (ör. tarayıcı açığı başka bir varlıkta bulduysa) aynı
AHP-SAW puanıyla ayın sıralamasına yerleştirilir. O tarihte KEV'de olan açıklar kural gereği
doğrudan "Hemen yamala" alır.
"""
import csv
import io
import re
from pathlib import Path

import numpy as np
import pandas as pd

from . import karar as K

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
# Varlık / makine bilgisinin bulunabileceği sütun adları (öncelik sırasıyla, küçük harf)
VARLIK_SUTUNLARI = ["varlık", "varlik", "asset", "hostname", "host", "dns name", "netbios name", "ip"]
URETICIYE_GORE = "(üreticiye göre)"


def kev_yukle(yol: Path = K.VERI / "kev.csv") -> pd.DataFrame:
    k = pd.read_csv(yol)
    k["kev_eklenme_tarihi"] = pd.to_datetime(k.kev_eklenme_tarihi)
    return k


# ----------------------------------------------------------------------
def dosya_oku(icerik: bytes) -> tuple[pd.DataFrame, str]:
    """Dosyadan (CVE, kaynak) çiftlerini çıkarır. kaynak: makine/varlık adı (yoksa boş).
    Döner: DataFrame[cve_id, kaynak] ve tanınan biçim."""
    metin = icerik.decode("utf-8-sig", errors="replace")
    # Ayırıcı yalnızca bunlar arasından seçilir ("-" gibi karakterler CVE numarasını bölmesin)
    try:
        ayirici = csv.Sniffer().sniff(metin[:20000], delimiters=",;\t|").delimiter
    except csv.Error:
        ayirici = ","
    try:
        df = pd.read_csv(io.StringIO(metin), sep=ayirici, dtype=str, keep_default_na=False, on_bad_lines="skip")
    except Exception:  # düzensiz metin: düz liste olarak okunur
        df = None
    # Başlık satırının kendisi CVE içeriyorsa dosya başlıksızdır: düz liste olarak oku
    if df is not None and not any(CVE_RE.search(str(c)) for c in df.columns):
        kucuk = {str(c).strip().lower(): c for c in df.columns}
        cve_sutun = [c for c in df.columns if "cve" in str(c).lower()]
        if cve_sutun:
            if "plugin id" in kucuk:
                bicim = "Nessus CSV"
            elif "nvt name" in kucuk or "nvt oid" in kucuk:
                bicim = "OpenVAS CSV"
            else:
                bicim = "CSV"
            kaynak_sutun = next((kucuk[k] for k in VARLIK_SUTUNLARI if k in kucuk), None)
            satirlar = []
            for _, r in df.iterrows():
                kaynak = str(r[kaynak_sutun]).strip() if kaynak_sutun else ""
                for c in cve_sutun:
                    for cve in CVE_RE.findall(str(r[c])):
                        satirlar.append((cve.upper(), kaynak))
            if satirlar:
                return _sonuc(satirlar), bicim
    # Düz liste: her satırda bir ya da birkaç CVE; satırın geri kalanı varlık adı sayılır
    satirlar = []
    for satir in metin.splitlines():
        cveler = CVE_RE.findall(satir)
        if not cveler:
            continue
        kalan = CVE_RE.sub("", satir).strip(" \t,;|")
        satirlar += [(c.upper(), kalan) for c in cveler]
    return _sonuc(satirlar), "CVE listesi"


def _sonuc(satirlar) -> pd.DataFrame:
    return pd.DataFrame(satirlar, columns=["cve_id", "kaynak"]).drop_duplicates().reset_index(drop=True)


def varsayilan_eslestirme(kaynaklar, env: pd.DataFrame) -> dict:
    """Kaynak adı envanterdeki bir varlığın adıyla aynıysa (büyük/küçük harf farkı önemsiz) o varlığa,
    değilse üreticiye göre eşleştirmeye bağlanır."""
    adlar = {v.strip().lower(): v for v in K.envanteri_temizle(env).varlik}
    return {k: adlar.get(str(k).strip().lower(), URETICIYE_GORE) for k in kaynaklar}


# ----------------------------------------------------------------------
def degerlendir(liste: pd.DataFrame, eslestirme: dict, cve_tum: pd.DataFrame, ay: str, io_ay: pd.DataFrame,
                env: pd.DataFrame, w: np.ndarray, kapasite, kev: pd.DataFrame):
    """Döner: (sonuç tablosu, değerlendirilemeyenler tablosu)."""
    env = K.envanteri_temizle(env).set_index("varlik")
    env_saticilar = {v: set(s.split(";")) - {""} for v, s in env.saticilar.items()}
    T = pd.Timestamp(ay)
    kev_t = set(kev.loc[kev.kev_eklenme_tarihi <= T, "cve_id"])
    cve_ay = cve_tum[cve_tum.anlik_goruntu == ay].drop_duplicates("cve_id").set_index("cve_id")
    # KEV'deki açıklar o ayın verisinde yoktur (bilinçli olarak çıkarıldı); üretici bilgisi diğer aylardan alınır
    meta = cve_tum.drop_duplicates("cve_id", keep="last").set_index("cve_id")
    medyan_etki = io_ay.teknik_etki.median() if len(io_ay) else cve_tum.cvss_etki_alt.median()

    ogeler, disarida = [], []
    for cve, kaynak in liste[["cve_id", "kaynak"]].itertuples(index=False):
        if cve in kev_t:
            durum = "KEV"
        elif cve in cve_ay.index:
            durum = "veride"
        else:
            disarida.append((kaynak, cve, "Bu ayın verisinde yok: CVE anlık görüntüden sonra yayımlanmış, CVSS "
                                          "puanı henüz yok ya da test döneminin (Tem 2024 – Şub 2025) dışında."))
            continue
        kaynak_satir = cve_ay.loc[cve] if durum == "veride" else (meta.loc[cve] if cve in meta.index else None)
        satici = set(str(kaynak_satir.satici).split(";")) if kaynak_satir is not None and pd.notna(
            kaynak_satir.satici) else set()
        hedef = eslestirme.get(kaynak, URETICIYE_GORE)
        if hedef != URETICIYE_GORE and hedef in env.index:
            varliklar = [(hedef, "Tarama ataması")]
        else:
            varliklar = [(v, "Üreticiye göre") for v, s in env_saticilar.items() if s & satici]
        if not varliklar:
            disarida.append((kaynak, cve, "Envanterdeki hiçbir varlıkla eşleşmedi (üretici: "
                                          f"{', '.join(sorted(satici)) or 'bilinmiyor'}). Kaynağı bir varlığa "
                                          "atayın ya da üreticiyi envantere ekleyin."))
            continue
        for v, nasil in varliklar:
            ogeler.append({"kaynak": kaynak, "cve_id": cve, "varlik": v, "eslesme": nasil, "durum": durum})

    disarida = pd.DataFrame(disarida, columns=["Kaynak", "CVE", "Neden"])
    if not ogeler:
        return pd.DataFrame(), disarida
    o = pd.DataFrame(ogeler).drop_duplicates(["kaynak", "cve_id", "varlik"]).reset_index(drop=True)

    # Varlık bağlamı ve CVE bilgileri
    o["kritiklik"] = o.varlik.map(env.kritiklik)
    o["aciklik"] = o.varlik.map(env.aciklik)
    o["yama_maliyeti"] = o.varlik.map(env.yama_maliyeti)
    for sutun in ["ml_olasilik", "olasilik_yuzdelik", "cvss_skor", "cvss_etki_alt", "epss_skor"]:
        o[sutun] = o.cve_id.map(cve_ay[sutun]) if sutun in cve_ay else np.nan
    o["cvss_skor"] = o.cvss_skor.fillna(o.cve_id.map(meta.cvss_skor))
    o["teknik_etki"] = o.cvss_etki_alt.fillna(medyan_etki)
    o["skor"], o["sira"], o["karar"] = np.nan, np.nan, ""

    # 1) KEV kuralı
    kv = o.durum == "KEV"
    o.loc[kv, "karar"] = "Hemen yamala"
    o.loc[kv, "eslesme"] = o.loc[kv, "eslesme"] + " · KEV kuralı"
    # 2) Ayın iş öğeleri arasında zaten olan çiftler: puan ve karar aynen alınır
    mevcut = io_ay.set_index(["cve_id", "varlik"])[["skor", "sira", "karar"]]
    mevcut = mevcut[~mevcut.index.duplicated()]
    anahtar = pd.MultiIndex.from_frame(o[["cve_id", "varlik"]])
    var = (~kv) & anahtar.isin(mevcut.index)
    if var.any():
        bul = mevcut.loc[anahtar[var]]
        o.loc[var, ["skor", "sira", "karar"]] = bul.to_numpy()
    # 3) Yeni çiftler: aynı yöntemle ayın sıralamasına yerleştirilir
    yeni = (~kv) & ~var
    if yeni.any() and len(io_ay):
        s, sira, karar = K.ek_ogeleri_puanla(io_ay, o.loc[yeni], w, kapasite)
        o.loc[yeni, "skor"], o.loc[yeni, "sira"], o.loc[yeni, "karar"] = s, sira, karar

    o["_k"] = o.karar.map({k: i for i, k in enumerate(K.KARARLAR)})
    o = o.sort_values(["_k", "skor"], ascending=[True, False], na_position="first")
    sonuc = pd.DataFrame({
        "Kaynak": o.kaynak,
        "CVE": o.cve_id,
        "Varlık": o.varlik,
        "Karar": o.karar,
        "Eşleşme": o.eslesme,
        "KDS puanı": o.skor.astype(float),
        "Ay içindeki sıra": o.sira.astype(float),
        "İstismar olasılığı": o.ml_olasilik.astype(float),
        "CVSS": o.cvss_skor.astype(float),
        "EPSS": o.epss_skor.astype(float),
        "Kritiklik": o.kritiklik.astype(int),
        "Erişilebilirlik": o.aciklik.astype(int),
        "Yama maliyeti": o.yama_maliyeti.astype(int),
    }).reset_index(drop=True)
    return sonuc, disarida
