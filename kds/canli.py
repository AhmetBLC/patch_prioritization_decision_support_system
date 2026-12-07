"""Canlı veri: seçilen gün için NVD + EPSS + CISA KEV'i indirip o günün anlık görüntüsünü üretir.

Bildirideki veri toplama hattının (arastirma/veri_toplama_v2.ipynb) aynı kurallarıyla çalışır:
- T günü KEV'de olan CVE'ler çıkarılır (EPSS, KEV üyeliğini girdi olarak kullanır).
- NVD referans sayısı kullanılmaz (KEV'e girdikten sonra eklenir: sızıntı).
- EPSS için T gününün dosyası yoksa en fazla 5 gün GERİYE gidilir, asla ileriye değil.

Hız için: 2025-02-01'den önce yayımlanmış CVE'ler uygulamanın mevcut verisinden (cve_aylik.csv.gz,
son anlık görüntü) alınır; NVD'den yalnızca o tarihten sonra yayımlananlar indirilir ve
veri/canli/ klasöründe saklanır (sonraki çekimlerde yalnızca yeni kayıtlar iner).

Etiket ("30 gün içinde KEV'e girdi") canlı veride bilinmez; anlık görüntüde boş (NaN) kalır.
"""
import gzip
import io
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import requests

from . import karar as K
from .model import IstismarModeli, cvss_coz

KLASOR = K.VERI / "canli"
NVD_ONBELLEK = KLASOR / "nvd_yeni.csv.gz"
NVD_BILGI = KLASOR / "nvd_bilgi.json"
TABAN_SONU = "2025-02-01"  # bu tarihten önce yayımlanan CVE'ler mevcut veriden gelir

KEV_URLLERI = [
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.csv",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.csv",
]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URLLERI = [
    "https://epss.empiricalsecurity.com/epss_scores-{tarih}.csv.gz",
    "https://epss.cyentia.com/epss_scores-{tarih}.csv.gz",
]
BASLIK = {"User-Agent": "Mozilla/5.0 (akademik arastirma - KDS prototipi)"}
SUTUNLAR = ["cve_id", "yayin_tarihi", "durum", "cvss_skor", "cvss_vektor", "cvss_istismar_alt", "cvss_etki_alt",
            "av", "ac", "pr", "ui", "s", "c", "i", "a", "cwe", "satici"]


def _bos_ilerleme(oran: float, metin: str):
    pass


def _getir(adresler, **fmt):
    """Adresleri sırayla dener; ilk başarılı yanıtı döndürür, hiçbiri olmazsa None."""
    for a in adresler:
        try:
            r = requests.get(a.format(**fmt), headers=BASLIK, timeout=120)
            if r.status_code == 200 and r.content:
                return r
        except requests.RequestException:
            continue
    return None


# ---------------------------------------------------------------- KEV
def kev_indir() -> pd.DataFrame:
    r = _getir(KEV_URLLERI)
    if r is None:
        raise RuntimeError("CISA KEV kataloğu indirilemedi. İnternet bağlantısını kontrol edin.")
    kev = pd.read_csv(io.StringIO(r.text))
    kev = kev[["cveID", "dateAdded", "knownRansomwareCampaignUse"]].rename(
        columns={"cveID": "cve_id", "dateAdded": "kev_eklenme_tarihi", "knownRansomwareCampaignUse": "kev_fidye_yazilimi"})
    kev["kev_eklenme_tarihi"] = pd.to_datetime(kev.kev_eklenme_tarihi)
    return kev


# ---------------------------------------------------------------- EPSS
def epss_indir(T, geri_gun: int = 5):
    """Döner: (EPSS tablosu, kullanılan gün, EPSS model sürümü). Gün yoksa yalnızca geriye gidilir."""
    T = pd.Timestamp(T)
    for k in range(geri_gun + 1):
        gun = (T - pd.Timedelta(days=k)).strftime("%Y-%m-%d")
        r = _getir(EPSS_URLLERI, tarih=gun)
        if r is None:
            continue
        try:
            metin = gzip.decompress(r.content).decode("utf-8")
        except OSError:
            metin = r.content.decode("utf-8")
        satirlar = metin.splitlines()
        ust = satirlar[0] if satirlar[0].startswith("#") else ""
        surum = ust.split(",")[0].replace("#model_version:", "") if ust else "bilinmiyor"
        epss = pd.read_csv(io.StringIO("\n".join(satirlar[1:] if ust else satirlar))).rename(
            columns={"cve": "cve_id", "epss": "epss_skor", "percentile": "epss_yuzdelik"})
        return epss, gun, surum
    raise RuntimeError(f"{T.date()} ve önceki {geri_gun} gün için EPSS dosyası bulunamadı.")


# ---------------------------------------------------------------- NVD
def _cvss3(metrics):
    for anahtar in ("cvssMetricV31", "cvssMetricV30"):
        liste = metrics.get(anahtar) or []
        if liste:
            secilen = ([m for m in liste if m.get("type") == "Primary"] or liste)[0]
            return secilen.get("cvssData", {}), secilen.get("exploitabilityScore"), secilen.get("impactScore")
    return None, None, None


def nvd_kaydi_ayikla(item) -> dict:
    """Veri toplama notebook'undaki ayıklamanın aynısı (referans sütunları hariç: sızıntı)."""
    cve = item["cve"]
    s = {"cve_id": cve["id"], "yayin_tarihi": cve.get("published", "")[:10], "durum": cve.get("vulnStatus", "")}
    cvss, ist, etki = _cvss3(cve.get("metrics", {}))
    if cvss:
        v = cvss.get("vectorString", "")
        s.update({"cvss_skor": cvss.get("baseScore"), "cvss_vektor": v.split("/", 1)[1] if v.startswith("CVSS:") else v,
                  "av": cvss.get("attackVector"), "ac": cvss.get("attackComplexity"),
                  "pr": cvss.get("privilegesRequired"), "ui": cvss.get("userInteraction"), "s": cvss.get("scope"),
                  "c": cvss.get("confidentialityImpact"), "i": cvss.get("integrityImpact"),
                  "a": cvss.get("availabilityImpact"), "cvss_istismar_alt": ist, "cvss_etki_alt": etki})
    cweler = {d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
              if d.get("value", "").startswith("CWE-")}
    s["cwe"] = ";".join(sorted(cweler))
    saticilar = set()
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                p = m.get("criteria", "").split(":")
                if m.get("vulnerable") and len(p) > 4:
                    saticilar.add(p[3])
    s["satici"] = ";".join(sorted(saticilar))
    return s


def nvd_onbellek_bilgisi() -> dict:
    if NVD_BILGI.exists():
        return json.loads(NVD_BILGI.read_text(encoding="utf-8"))
    return {}


def nvd_guncelle(T, api_anahtari: str = "", ilerleme=_bos_ilerleme) -> pd.DataFrame:
    """2025-02-01'den T'ye kadar yayımlanan CVE'leri NVD'den indirir. Önbellekte olan dönem tekrar
    indirilmez; önbellek, son indirilen günden (1 gün örtüşmeyle) devam eder."""
    KLASOR.mkdir(parents=True, exist_ok=True)
    T = pd.Timestamp(T).normalize()
    bilgi = nvd_onbellek_bilgisi()
    eski = pd.read_csv(NVD_ONBELLEK, dtype=str, keep_default_na=False) if NVD_ONBELLEK.exists() else None
    baslangic = pd.Timestamp(bilgi.get("son_gun", TABAN_SONU)) - pd.Timedelta(days=1 if eski is not None else 0)
    baslangic = max(baslangic, pd.Timestamp(TABAN_SONU))
    if eski is not None and pd.Timestamp(bilgi.get("son_gun", TABAN_SONU)) >= T:
        ilerleme(1.0, "NVD önbelleği zaten güncel.")
        return _nvd_tipleri(eski)

    basliklar = dict(BASLIK)
    if api_anahtari.strip():
        basliklar["apiKey"] = api_anahtari.strip()
    bekleme = 0.7 if api_anahtari.strip() else 6.5  # NVD sınırı: anahtarsız 30 sn'de 5 istek
    toplam_gun = max((T - baslangic).days, 1)
    satirlar, dilim = [], baslangic
    while dilim < T:
        dilim_sonu = min(dilim + timedelta(days=119), T)  # NVD en fazla 120 günlük aralık kabul eder
        indeks = 0
        while True:
            params = {"pubStartDate": dilim.strftime("%Y-%m-%dT00:00:00.000"),
                      "pubEndDate": dilim_sonu.strftime("%Y-%m-%dT00:00:00.000"),
                      "resultsPerPage": 2000, "startIndex": indeks}
            for deneme in range(6):
                try:
                    r = requests.get(NVD_URL, params=params, headers=basliklar, timeout=120)
                    if r.status_code == 200:
                        break
                    if r.status_code in (401, 403) and api_anahtari.strip() and deneme == 0:
                        ilerleme(_oran(dilim, baslangic, toplam_gun), "NVD API anahtarı reddedildi, bekleniyor…")
                except requests.RequestException:
                    pass
                time.sleep(10 * (deneme + 1))
            else:
                raise RuntimeError("NVD'ye ulaşılamadı (çok fazla deneme). Biraz bekleyip tekrar deneyin; "
                                   "önceki parçalar kaydedilmedi.")
            veri = r.json()
            satirlar.extend(nvd_kaydi_ayikla(it) for it in veri.get("vulnerabilities", []))
            toplam = veri.get("totalResults", 0)
            indeks += veri.get("resultsPerPage", 0) or 2000
            ilerleme(_oran(dilim, baslangic, toplam_gun, indeks / max(toplam, 1), dilim_sonu),
                     f"NVD: {dilim.date():%d.%m.%Y} – {dilim_sonu.date():%d.%m.%Y} · "
                     f"{min(indeks, toplam):,}/{toplam:,} kayıt".replace(",", "."))
            time.sleep(bekleme)
            if indeks >= toplam:
                break
        dilim = dilim_sonu

    yeni = pd.DataFrame(satirlar, columns=SUTUNLAR).astype(str).replace({"None": "", "nan": ""})
    birlesik = yeni if eski is None else pd.concat([eski, yeni])
    birlesik = birlesik.drop_duplicates("cve_id", keep="last")
    birlesik.to_csv(NVD_ONBELLEK, index=False, compression="gzip")
    NVD_BILGI.write_text(json.dumps({"son_gun": str(T.date()), "kayit": len(birlesik),
                                     "guncelleme": datetime.now().isoformat(timespec="seconds")},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    return _nvd_tipleri(birlesik)


def _oran(dilim, baslangic, toplam_gun, ic_oran: float = 0.0, dilim_sonu=None) -> float:
    gecen = (dilim - baslangic).days
    if dilim_sonu is not None:
        gecen += ic_oran * (dilim_sonu - dilim).days
    return float(min(max(gecen / toplam_gun, 0.0), 1.0))


def _nvd_tipleri(d: pd.DataFrame) -> pd.DataFrame:
    d = d.replace({"": np.nan})
    for c in ["cvss_skor", "cvss_istismar_alt", "cvss_etki_alt"]:
        d[c] = pd.to_numeric(d[c], errors="coerce")
    d["yayin_tarihi"] = pd.to_datetime(d.yayin_tarihi, errors="coerce")
    return d[d.durum.fillna("") != "Rejected"]


# ---------------------------------------------------------------- Taban (mevcut veri)
def _vektor_coz(v):
    try:
        return cvss_coz(v)
    except (ValueError, AttributeError, TypeError):
        return {}


def taban_verisi(cve_tum: pd.DataFrame) -> pd.DataFrame:
    """2025-02-01'den önce yayımlanmış CVE'ler: uygulamanın verisindeki son kayıtları, model girdileriyle."""
    d = cve_tum.sort_values("anlik_goruntu").drop_duplicates("cve_id", keep="last")
    d = d[pd.to_datetime(d.yayin_tarihi) < pd.Timestamp(TABAN_SONU)]
    cozulen = pd.DataFrame([_vektor_coz(v) for v in d.cvss_vektor], index=d.index)
    t = pd.DataFrame({"cve_id": d.cve_id, "yayin_tarihi": pd.to_datetime(d.yayin_tarihi), "durum": "",
                      "cvss_skor": d.cvss_skor, "cvss_vektor": d.cvss_vektor, "cvss_etki_alt": d.cvss_etki_alt,
                      "cwe": d.cwe, "satici": d.satici})
    t["cvss_istismar_alt"] = cozulen.get("cvss_istismar_alt")
    for c in ["av", "ac", "pr", "ui", "s", "c", "i", "a"]:
        t[c] = cozulen.get(c)
    return t[SUTUNLAR].reset_index(drop=True)


# ---------------------------------------------------------------- Anlık görüntü
def anlik_goruntu(T, cve_tum: pd.DataFrame, nvd_yeni: pd.DataFrame, epss: pd.DataFrame, kev: pd.DataFrame,
                  model: IstismarModeli) -> pd.DataFrame:
    """T gününün anlık görüntüsü: T'den önce yayımlanmış, T'de KEV'de olmayan CVE'ler + model olasılığı.
    Sütunlar uygulamanın aylık verisiyle aynıdır (etiket boş)."""
    T = pd.Timestamp(T).normalize()
    taban = taban_verisi(cve_tum)
    yeni = nvd_yeni[~nvd_yeni.cve_id.isin(taban.cve_id)]
    d = pd.concat([taban, yeni[SUTUNLAR]], ignore_index=True)
    d = d[d.yayin_tarihi < T]
    kev_t = set(kev.loc[kev.kev_eklenme_tarihi <= T, "cve_id"])
    d = d[~d.cve_id.isin(kev_t)].merge(epss[["cve_id", "epss_skor", "epss_yuzdelik"]], on="cve_id", how="left")
    d["cve_yasi_gun"] = (T - d.yayin_tarihi).dt.days
    d["ml_olasilik"] = model.olasilik(model.ozellik_matrisi(d))
    d["anlik_goruntu"] = str(T.date())
    d["etiket"] = np.nan  # karar anında bilinmez
    d["olasilik_yuzdelik"] = d.ml_olasilik.rank(pct=True)
    d["epss_yuzdelik_ay"] = d.epss_skor.rank(pct=True)
    d["yayin_tarihi"] = d.yayin_tarihi.dt.strftime("%Y-%m-%d")
    return d.reset_index(drop=True)


def kayit_yolu(T) -> Path:
    return KLASOR / f"anlik_{pd.Timestamp(T).date()}.csv.gz"


def kaydet(d: pd.DataFrame, T, bilgi: dict):
    KLASOR.mkdir(parents=True, exist_ok=True)
    d.to_csv(kayit_yolu(T), index=False, compression="gzip")
    kayit_yolu(T).with_suffix("").with_suffix(".json").write_text(
        json.dumps(bilgi, ensure_ascii=False, indent=2), encoding="utf-8")


def kayitli_gunler() -> list[str]:
    if not KLASOR.exists():
        return []
    return sorted((p.name[6:16] for p in KLASOR.glob("anlik_*.csv.gz")), reverse=True)


def yukle(gun: str) -> tuple[pd.DataFrame, dict]:
    yol = kayit_yolu(gun)
    d = pd.read_csv(yol, low_memory=False)
    bj = yol.with_suffix("").with_suffix(".json")
    return d, (json.loads(bj.read_text(encoding="utf-8")) if bj.exists() else {})


def olustur(T, cve_tum: pd.DataFrame, model: IstismarModeli, api_anahtari: str = "", ilerleme=_bos_ilerleme):
    """Bütün adımlar: KEV, EPSS, NVD (artımlı), anlık görüntü, diske kayıt. Döner: (veri, bilgi)."""
    T = pd.Timestamp(T).normalize()
    ilerleme(0.0, "CISA KEV kataloğu indiriliyor…")
    kev = kev_indir()
    ilerleme(0.03, "EPSS puanları indiriliyor…")
    epss, epss_gunu, epss_surumu = epss_indir(T)
    nvd = nvd_guncelle(T, api_anahtari, lambda o, m: ilerleme(0.05 + 0.85 * o, m))
    ilerleme(0.92, "Model olasılıkları hesaplanıyor…")
    d = anlik_goruntu(T, cve_tum, nvd, epss, kev, model)
    bilgi = {"gun": str(T.date()), "epss_gunu": epss_gunu, "epss_surumu": epss_surumu,
             "kev_sayisi": int((kev.kev_eklenme_tarihi <= T).sum()), "cve_sayisi": len(d),
             "yeni_cve": int((pd.to_datetime(d.yayin_tarihi) >= pd.Timestamp(TABAN_SONU)).sum()),
             "olusturma": datetime.now().isoformat(timespec="seconds")}
    kaydet(d, T, bilgi)
    ilerleme(1.0, "Hazır.")
    return d, bilgi
