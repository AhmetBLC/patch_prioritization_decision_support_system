"""Karar katmanı: varlık envanteri, AHP, iş öğeleri, SAW/TOPSIS, karar eşikleri,
duyarlılık analizi ve strateji karşılaştırması."""
from pathlib import Path

import numpy as np
import pandas as pd

VERI = Path(__file__).resolve().parent.parent / "veri"

# ----------------------------------------------------------------------
# Varsayılan sanal kurum (bildirideki Tablo 6)
VARSAYILAN_ENVANTER = pd.DataFrame(
    [
        ("Kurumsal web sunucusu", "apache;php;wordpress", 3, 3, 2),
        ("Windows sunucular ve AD", "microsoft", 5, 2, 4),
        ("VPN / uzak erişim geçidi", "ivanti;fortinet;paloaltonetworks;sonicwall;citrix", 5, 3, 3),
        ("Sanallaştırma altyapısı", "vmware", 5, 2, 5),
        ("Kurumsal veritabanı", "oracle", 5, 1, 5),
        ("Linux uygulama sunucuları", "linux;debian;redhat;canonical", 4, 2, 3),
        ("Yedekleme sistemi", "veeam", 4, 1, 2),
        ("Dosya transfer sunucusu", "progress", 3, 3, 2),
        ("Yazılım geliştirme (CI/CD)", "jenkins;atlassian", 3, 2, 2),
        ("Kullanıcı bilgisayarları", "adobe;google;mozilla", 2, 2, 1),
        ("IP kamera ve NVR", "dahuasecurity;hikvision;reolink;nuuo", 1, 2, 3),
        ("Ağ izleme sistemi", "solarwinds;paessler", 4, 1, 2),
        ("Ağ cihazları (router/switch)", "cisco;draytek;juniper", 4, 2, 4),
    ],
    columns=["varlik", "saticilar", "kritiklik", "aciklik", "yama_maliyeti"],
)

KRITERLER = ["İstismar olasılığı", "Teknik etki (CVSS)", "Varlık kritikliği", "Ağ erişilebilirliği", "Yama maliyeti"]
KISA = ["C1", "C2", "C3", "C4", "C5"]
YON = np.array([1, 1, 1, 1, -1])  # 1: fayda, -1: maliyet
SUTUNLAR = ["olasilik_yuzdelik", "teknik_etki", "kritiklik", "aciklik", "yama_maliyeti"]

# Bildirideki ikili karşılaştırma matrisi (Tablo 3)
VARSAYILAN_AHP = np.array(
    [
        [1, 3, 2, 2, 5],
        [1 / 3, 1, 1 / 2, 1 / 2, 2],
        [1 / 2, 2, 1, 1, 3],
        [1 / 2, 2, 1, 1, 3],
        [1 / 5, 1 / 2, 1 / 3, 1 / 3, 1],
    ],
    float,
)
RI = {1: 0.0, 2: 0.0, 3: 0.58, 4: 0.90, 5: 1.12, 6: 1.24, 7: 1.32, 8: 1.41, 9: 1.45}

KARARLAR = ["Hemen yamala", "Bu hafta", "Planlı bakım", "Kabul et ve izle"]
SSVC = {"Hemen yamala": "Immediate", "Bu hafta": "Out-of-Band", "Planlı bakım": "Scheduled", "Kabul et ve izle": "Defer"}
VARSAYILAN_KAPASITE = (1.0, 4.0, 10.0)  # yüzde: hemen, bu hafta, planlı


# ----------------------------------------------------------------------
def ahp(A: np.ndarray):
    """Özvektör yöntemiyle ağırlıklar; λmax, CI ve CR ile birlikte döner."""
    ev, evec = np.linalg.eig(A)
    k = int(np.argmax(ev.real))
    w = np.abs(evec[:, k].real)
    w = w / w.sum()
    n = len(A)
    lmax = float(ev.real[k])
    ci = (lmax - n) / (n - 1) if n > 1 else 0.0
    cr = ci / RI[n] if RI.get(n) else 0.0
    return w, lmax, ci, cr


def grup_matrisi(matrisler) -> np.ndarray:
    """Birden fazla uzmanın karşılaştırma matrislerini bireysel yargıların geometrik ortalamasıyla
    (AIJ) birleştirir. Sonuç yine karşılıklı (reciprocal) bir matristir."""
    M = np.array([np.asarray(m, float) for m in matrisler])
    return np.exp(np.log(M).mean(axis=0))


def matris_ust_ucgenden(degerler: dict) -> np.ndarray:
    """{(i, j): a_ij} (i<j) sözlüğünden karşılıklı (reciprocal) matris kurar."""
    n = len(KRITERLER)
    A = np.ones((n, n))
    for (i, j), v in degerler.items():
        A[i, j] = v
        A[j, i] = 1.0 / v
    return A


# ----------------------------------------------------------------------
def veri_yukle(yol: Path = VERI / "cve_aylik.csv.gz") -> pd.DataFrame:
    d = pd.read_csv(yol, low_memory=False)
    # İstismar olasılığının ay içindeki yüzdelik sırası, o aydaki TÜM CVE'ler arasında hesaplanır
    d["olasilik_yuzdelik"] = d.groupby("anlik_goruntu").ml_olasilik.rank(pct=True)
    d["epss_yuzdelik_ay"] = d.groupby("anlik_goruntu").epss_skor.rank(pct=True)
    return d


def envanteri_temizle(env: pd.DataFrame) -> pd.DataFrame:
    e = env.copy()
    e = e[e.varlik.fillna("").str.strip() != ""]
    e["saticilar"] = e.saticilar.fillna("").str.lower().str.replace(" ", "", regex=False)
    for k, (alt, ust) in {"kritiklik": (1, 5), "aciklik": (1, 3), "yama_maliyeti": (1, 5)}.items():
        e[k] = pd.to_numeric(e[k], errors="coerce").fillna(alt).clip(alt, ust).astype(int)
    return e.drop_duplicates("varlik").reset_index(drop=True)


def is_ogeleri(cve: pd.DataFrame, env: pd.DataFrame) -> pd.DataFrame:
    """Her CVE'yi, üreticisi envanterdeki bir varlıkla eşleşiyorsa o varlıkla eşler
    (CVE × varlık = iş öğesi)."""
    env = envanteri_temizle(env)
    esl = env.assign(satici=env.saticilar.str.split(";")).explode("satici")
    esl = esl[esl.satici.fillna("") != ""][["satici", "varlik"]]
    if esl.empty:
        return pd.DataFrame()
    hedef = set(esl.satici)
    d = cve[cve.satici.notna()]
    d = d.assign(satici=d.satici.str.split(";")).explode("satici")
    d = d[d.satici.isin(hedef)]
    io = d.merge(esl, on="satici").drop_duplicates(["anlik_goruntu", "cve_id", "varlik"])
    io = io.merge(env.drop(columns="saticilar"), on="varlik")
    io["teknik_etki"] = io.cvss_etki_alt.fillna(io.cvss_etki_alt.median())
    io["baglam_agirligi"] = io.kritiklik * io.aciklik
    return io.reset_index(drop=True)


# ----------------------------------------------------------------------
def normalize(M: np.ndarray, yon: np.ndarray = YON) -> np.ndarray:
    rng = np.ptp(M, 0) + 1e-12
    return np.where(yon == 1, (M - M.min(0)) / rng, (M.max(0) - M) / rng)


def saw(M, w, yon=YON):
    return normalize(M, yon) @ w


def topsis(M, w, yon=YON):
    R = M / np.sqrt((M ** 2).sum(0))
    V = R * w
    ideal = np.where(yon == 1, V.max(0), V.min(0))
    anti = np.where(yon == 1, V.min(0), V.max(0))
    dp = np.sqrt(((V - ideal) ** 2).sum(1))
    dn = np.sqrt(((V - anti) ** 2).sum(1))
    return dn / (dp + dn)


def esikler(kapasite):
    h, b, p = kapasite
    return np.cumsum([h, b, p]) / 100.0


def karar_ver(skor: np.ndarray, kapasite=VARSAYILAN_KAPASITE) -> np.ndarray:
    r = pd.Series(skor).rank(pct=True, ascending=False).to_numpy()
    e = esikler(kapasite)
    return np.select([r <= e[0], r <= e[1], r <= e[2]], KARARLAR[:3], KARARLAR[3])


def puanla(io: pd.DataFrame, w: np.ndarray, kapasite=VARSAYILAN_KAPASITE, yontem="SAW") -> pd.DataFrame:
    """Her ay ayrı ayrı puanlar ve karar verir (normalizasyon ve sıralama ay içinde)."""
    io = io.copy()
    io["skor"] = 0.0
    io["karar"] = ""
    io["sira"] = 0
    f = saw if yontem == "SAW" else topsis
    for _, idx in io.groupby("anlik_goruntu").groups.items():
        g = io.loc[idx]
        s = f(g[SUTUNLAR].to_numpy(float), w)
        io.loc[idx, "skor"] = s
        io.loc[idx, "karar"] = karar_ver(s, kapasite)
        io.loc[idx, "sira"] = pd.Series(s).rank(ascending=False, method="first").astype(int).to_numpy()
    return io


def ek_ogeleri_puanla(io_ay: pd.DataFrame, yeni: pd.DataFrame, w: np.ndarray, kapasite=VARSAYILAN_KAPASITE):
    """Ayın iş öğelerini DEĞİŞTİRMEDEN yeni öğeleri o ayın sıralamasına yerleştirip karara bağlar
    ('Yeni açık değerlendir' ile aynı mantık). Döner: puan, ay içindeki sıra, karar."""
    taban = io_ay[SUTUNLAR].to_numpy(float)
    Y = yeni[SUTUNLAR].to_numpy(float)
    s = normalize(np.vstack([taban, Y])) @ w
    st, sy = s[:len(taban)], s[len(taban):]
    artan = np.sort(st)
    sira = len(st) - np.searchsorted(artan, sy, side="right") + 1  # kendinden yüksek puanlı öğe sayısı + 1
    oran = sira / (len(st) + 1)
    e = esikler(kapasite)
    karar = np.select([oran <= e[0], oran <= e[1], oran <= e[2]], KARARLAR[:3], KARARLAR[3])
    return sy, sira, karar


def katkilar(io_ay: pd.DataFrame, w: np.ndarray) -> pd.DataFrame:
    """SAW puanının ölçütlere ayrıştırılması (aynı ay içindeki normalizasyonla)."""
    N = normalize(io_ay[SUTUNLAR].to_numpy(float))
    return pd.DataFrame(N * w, columns=KRITERLER, index=io_ay.index)


# ----------------------------------------------------------------------
def spearman(a, b) -> float:
    return float(pd.Series(a).rank().corr(pd.Series(b).rank()))


def duyarlilik(io_ay: pd.DataFrame, w: np.ndarray, kapasite=VARSAYILAN_KAPASITE, degisimler=(-0.5, -0.2, 0.2, 0.5)):
    M = io_ay[SUTUNLAR].to_numpy(float)
    taban = saw(M, w)
    tk = karar_ver(taban, kapasite)
    satir = []
    for i, kr in enumerate(KRITERLER):
        for d in degisimler:
            w2 = w.copy()
            w2[i] *= 1 + d
            w2 /= w2.sum()
            s2 = saw(M, w2)
            satir.append((kr, d, spearman(taban, s2), 100 * float((karar_ver(s2, kapasite) != tk).mean())))
    return pd.DataFrame(satir, columns=["Ölçüt", "Ağırlık değişimi", "Spearman ρ", "Kararı değişen %"])


def kapsama(io: pd.DataFrame, kolon: str, efor: float):
    """Her ay iş öğelerinin ilk `efor` kadarı yamalanırsa yakalanan istismar yüzdesi
    ve bağlam ağırlıklı kapsama."""
    pos = io[io.etiket == 1]
    if pos.empty:
        return float("nan"), float("nan")
    yak = yb = 0.0
    for _, g in io.groupby("anlik_goruntu"):
        sec = g.nlargest(int(len(g) * efor), kolon)
        s = sec[sec.etiket == 1]
        yak += len(s)
        yb += s.baglam_agirligi.sum()
    return 100 * yak / len(pos), 100 * yb / pos.baglam_agirligi.sum()


def kapsama_egrisi(io: pd.DataFrame, kolon: str, eforlar) -> pd.DataFrame:
    """`kapsama` ile aynı sonucu birçok efor düzeyi için tek geçişte hesaplar.
    Her ay bir kez (kararlı) sıralanır; ilk k satırdaki istismarlar birikimli toplamdan okunur.
    Kararlı azalan sıralama, `nlargest(keep="first")` ile aynı eşitlik kuralını uygular."""
    pos = io[io.etiket == 1]
    if pos.empty:
        return pd.DataFrame({"kapsama": np.nan, "baglam": np.nan}, index=list(eforlar))
    yak = np.zeros(len(eforlar))
    yb = np.zeros(len(eforlar))
    for _, g in io.groupby("anlik_goruntu"):
        s = g.sort_values(kolon, ascending=False, kind="stable")
        e = (s.etiket.to_numpy() == 1)
        ky = np.concatenate([[0], np.cumsum(e)])
        kb = np.concatenate([[0], np.cumsum(np.where(e, s.baglam_agirligi.to_numpy(), 0))])
        for i, ef in enumerate(eforlar):
            k = int(len(g) * ef)
            yak[i] += ky[k]
            yb[i] += kb[k]
    return pd.DataFrame({"kapsama": 100 * yak / len(pos), "baglam": 100 * yb / pos.baglam_agirligi.sum()},
                        index=list(eforlar))


def strateji_kolonlari(io: pd.DataFrame, w: np.ndarray) -> pd.DataFrame:
    io = io.copy()
    io["s_cvss"] = io.cvss_skor.fillna(0)
    io["s_epss"] = io.epss_skor.fillna(0)
    io["s_ml"] = io.ml_olasilik
    io["s_saw"] = 0.0
    io["s_topsis"] = 0.0
    for _, idx in io.groupby("anlik_goruntu").groups.items():
        M = io.loc[idx, SUTUNLAR].to_numpy(float)
        io.loc[idx, "s_saw"] = saw(M, w)
        io.loc[idx, "s_topsis"] = topsis(M, w)
    return io


STRATEJILER = {
    "CVSS": "s_cvss",
    "EPSS": "s_epss",
    "ML (bağlamsız)": "s_ml",
    "ML + AHP-TOPSIS": "s_topsis",
    "ML + AHP-SAW (önerilen)": "s_saw",
}
