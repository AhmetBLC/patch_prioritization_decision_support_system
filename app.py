"""Yazılım Zafiyetleri için Bağlam Duyarlı Yama Önceliklendirme Karar Destek Sistemi.

Çalıştırma:  streamlit run app.py
"""
import hashlib
import io
import re
from datetime import date
from pathlib import Path

import altair as alt
import numpy as np
import pandas as pd
import streamlit as st

from kds import karar as K
from kds import rapor as R
from kds import canli as C
from kds import tarama as TR
from kds.model import IstismarModeli, cvss_coz

st.set_page_config(page_title="Yama Önceliklendirme KDS", page_icon="🛡", layout="wide")

KARAR_RENK = {"Hemen yamala": "#9A3412", "Bu hafta": "#E8A33D", "Planlı bakım": "#6B9BD1", "Kabul et ve izle": "#B8B2A6"}
AY_ADI = {1: "Ocak", 2: "Şubat", 3: "Mart", 4: "Nisan", 5: "Mayıs", 6: "Haziran", 7: "Temmuz",
          8: "Ağustos", 9: "Eylül", 10: "Ekim", 11: "Kasım", 12: "Aralık"}


def ay_etiketi(s: str) -> str:
    y, m, _ = s.split("-")
    return f"{AY_ADI[int(m)]} {y}"


def yuzde(x: float, basamak: int = 1) -> str:
    return f"%{x:.{basamak}f}".replace(".", ",")


def tam(n) -> str:
    return f"{int(n):,}".replace(",", ".")


def ondalik(x: float, basamak: int = 3) -> str:
    return f"{x:.{basamak}f}".replace(".", ",")


def _surum(v: str) -> tuple:
    return tuple(int(p) for p in re.findall(r"\d+", v)[:2])


# Streamlit 1.46+ 'width="stretch"' kullanır; eski sürümler '**GENIS'
GENIS = {"width": "stretch"} if _surum(st.__version__) >= (1, 46) else {"use_container_width": True}


def tarih(s) -> str:
    """'2024-07-01' → '01.07.2024'"""
    try:
        return pd.Timestamp(s).strftime("%d.%m.%Y")
    except (ValueError, TypeError):
        return str(s)


def tr_tablo(df: pd.DataFrame, basamak: dict | None = None, varsayilan: int = 3):
    """Tabloyu Türk sayı biçimiyle gösterir (0,875 · 56.560). Görünen metin biçimlenir,
    sütuna tıklayınca sıralama yine gerçek sayılarla yapılır."""
    s = df.style
    ondalikli = [c for c in df.columns if pd.api.types.is_float_dtype(df[c])]
    tamsayi = [c for c in df.columns if pd.api.types.is_integer_dtype(df[c])]
    if ondalikli:
        s = s.format(precision=varsayilan, decimal=",", thousands=".", na_rep="", subset=ondalikli)
    if tamsayi:
        s = s.format(thousands=".", subset=tamsayi)
    for c, b in (basamak or {}).items():
        if c in df.columns:
            s = s.format(precision=b, decimal=",", thousands=".", na_rep="", subset=[c])
    return s


def tablo_yuksekligi(n: int) -> int:
    """Kaydırma çubuğu çıkmadan n satırı gösteren yükseklik."""
    return 35 * (n + 1) + 3


# ----------------------------------------------------------------------
# Grafikler (Altair): sıra korunur, eksen sıfırdan başlar, sayılar Türk biçiminde
TR_SAYI = {"number": {"decimal": ",", "thousands": ".", "grouping": [3], "currency": ["", ""]}}


def grafik_goster(c, yukseklik: int):
    c = (c.properties(height=yukseklik)
         .configure(locale=TR_SAYI)
         .configure_axis(labelLimit=320, labelFontSize=12, titleFontSize=12, titleFontWeight="normal")
         .configure_legend(labelLimit=320, orient="bottom", title=None, labelFontSize=12))
    st.altair_chart(c, **GENIS)


def cubuk_grafik(veri: pd.Series, renk: str, eksen: str, bicim: str = ".3f", yukseklik: int = 260):
    """Yatay çubuk grafik; çubuklar serideki sırayla, yukarıdan aşağı dizilir."""
    df = pd.DataFrame({"ad": list(veri.index), "deger": veri.to_numpy(float)})
    c = alt.Chart(df).mark_bar(color=renk, cornerRadiusEnd=3).encode(
        y=alt.Y("ad:N", sort=list(df.ad), title=None),
        x=alt.X("deger:Q", title=eksen, scale=alt.Scale(zero=True)),
        tooltip=[alt.Tooltip("ad:N", title="Ölçüt"), alt.Tooltip("deger:Q", title=eksen, format=bicim)],
    )
    etiket = c.mark_text(align="left", dx=4, fontSize=12, color="#14213D").encode(
        text=alt.Text("deger:Q", format=bicim))
    grafik_goster(c + etiket, yukseklik)


# ======================================================================
# Veri ve hesaplar (önbellekli)
@st.cache_resource(show_spinner="Veri yükleniyor…")
def cve_verisi() -> pd.DataFrame:
    return K.veri_yukle()


@st.cache_resource(show_spinner=False)
def model() -> IstismarModeli:
    return IstismarModeli()


def env_anahtar(env: pd.DataFrame) -> tuple:
    e = K.envanteri_temizle(env)
    return tuple(map(tuple, e[["varlik", "saticilar", "kritiklik", "aciklik", "yama_maliyeti"]].itertuples(index=False)))


def env_from_key(anahtar: tuple) -> pd.DataFrame:
    return pd.DataFrame(list(anahtar), columns=["varlik", "saticilar", "kritiklik", "aciklik", "yama_maliyeti"])


@st.cache_resource(show_spinner="İş öğeleri oluşturuluyor…", max_entries=4)
def is_ogeleri(env_key: tuple) -> pd.DataFrame:
    return K.is_ogeleri(cve_verisi(), env_from_key(env_key))


@st.cache_resource(show_spinner="Kararlar hesaplanıyor…", max_entries=8)
def puanli(env_key: tuple, w_key: tuple, kapasite: tuple) -> pd.DataFrame:
    ogeler = is_ogeleri(env_key)
    if ogeler.empty:
        return ogeler
    return K.puanla(ogeler, np.array(w_key), kapasite)


@st.cache_resource(show_spinner="Stratejiler karşılaştırılıyor…", max_entries=4)
def strateji_verisi(env_key: tuple, w_key: tuple) -> pd.DataFrame:
    return K.strateji_kolonlari(is_ogeleri(env_key), np.array(w_key))


@st.cache_data(show_spinner=False, max_entries=8)
def efor_egrisi(env_key: tuple, w_key: tuple) -> pd.DataFrame:
    st_ = strateji_verisi(env_key, w_key)
    eforlar = [0.5, 1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 20]
    rows = {}
    for ad, kol in K.STRATEJILER.items():
        rows[ad] = K.kapsama_egrisi(st_, kol, [e / 100 for e in eforlar]).kapsama.to_numpy()
    df = pd.DataFrame(rows, index=eforlar)
    df.index.name = "Efor (%)"
    return df


@st.cache_resource(show_spinner=False)
def kev_verisi() -> pd.DataFrame:
    return TR.kev_yukle()


@st.cache_data(show_spinner=False, max_entries=8)
def rapor_dosyasi(tur: str, env_key: tuple, w_key: tuple, kapasite: tuple, ay: str, cr: float, ahp_modu: str) -> bytes:
    """Seçilen ayın Excel ('excel') ya da PDF ('pdf') raporu. Aynı ayarlarla ikinci kez hızlı gelir."""
    io_ay = puanli(env_key, w_key, kapasite)
    io_ay = io_ay[io_ay.anlik_goruntu == ay]
    r = R.rapor_verisi(io_ay, int((cve_verisi().anlik_goruntu == ay).sum()), ay, np.array(w_key), cr,
                       kapasite, ahp_modu)
    return R.excel_raporu(r) if tur == "excel" else R.pdf_raporu(r)


# Canlı veri (internetten çekilen günlük anlık görüntüler, veri/canli/ içinde saklanır)
@st.cache_resource(show_spinner="Canlı veri yükleniyor…", max_entries=3)
def canli_verisi(gun: str, surum: float):
    return C.yukle(gun)


@st.cache_resource(show_spinner="Canlı veri için kararlar hesaplanıyor…", max_entries=4)
def canli_puanli(gun: str, surum: float, env_key: tuple, w_key: tuple, kapasite: tuple) -> pd.DataFrame:
    d, _ = canli_verisi(gun, surum)
    ogeler = K.is_ogeleri(d, env_from_key(env_key))
    return ogeler if ogeler.empty else K.puanla(ogeler, np.array(w_key), kapasite)


@st.cache_data(show_spinner=False, max_entries=8)
def canli_rapor(tur: str, gun: str, surum: float, env_key: tuple, w_key: tuple, kapasite: tuple, cr: float,
                ahp_modu: str) -> bytes:
    io_c = canli_puanli(gun, surum, env_key, w_key, kapasite)
    r = R.rapor_verisi(io_c, len(canli_verisi(gun, surum)[0]), gun, np.array(w_key), cr, kapasite, ahp_modu,
                       gorunum=f"{tarih(gun)} (canlı veri)", baslik=f"Karar raporu: {tarih(gun)} (canlı veri)")
    return R.excel_raporu(r) if tur == "excel" else R.pdf_raporu(r)


# Yeni Streamlit sürümleri indirme verisini düğmeye basılınca üretebilir (sayfa her yenilendiğinde değil)
try:
    from streamlit.elements.widgets.button import DownloadButtonDataType as _IndirmeTuru
    TEMBEL_INDIRME = "Callable" in str(_IndirmeTuru)
except ImportError:
    TEMBEL_INDIRME = False


# ======================================================================
# Oturum durumu
PAIRS = [(i, j) for i in range(5) for j in range(i + 1, 5)]
OLCEK = [9, 8, 7, 6, 5, 4, 3, 2, 1, 1 / 2, 1 / 3, 1 / 4, 1 / 5, 1 / 6, 1 / 7, 1 / 8, 1 / 9]


def en_yakin_olcek(v: float) -> float:
    return min(OLCEK, key=lambda o: abs(np.log(o) - np.log(v)))


BILDIRI_YARGILARI = [en_yakin_olcek(K.VARSAYILAN_AHP[i, j]) for i, j in PAIRS]

# Çok uzmanlı AHP için örnek (kurgusal) uzmanlar; yargılar PAIRS sırasıyla:
# C1-C2, C1-C3, C1-C4, C1-C5, C2-C3, C2-C4, C2-C5, C3-C4, C3-C5, C4-C5
ORNEK_UZMANLAR = [
    ("Uzman 1 (bildiri yazarı)", BILDIRI_YARGILARI),
    ("Uzman 2 (SOC analisti)", [3, 3, 1, 7, 1, 1 / 3, 3, 1 / 3, 3, 7]),
    ("Uzman 3 (sistem yöneticisi)", [2, 1 / 2, 1, 2, 1 / 3, 1 / 2, 1, 2, 3, 2]),
]
MAKS_UZMAN = 5


def yargi_yukle(onek: str, degerler):
    """Bir yargı setini (10 ikili karşılaştırma) oturuma yazar. onek: 'ahp' tek uzman, 'u0'… uzmanlar."""
    for (i, j), v in zip(PAIRS, degerler):
        st.session_state[f"{onek}_{i}_{j}"] = v
        st.session_state.pop(f"_{onek}_{i}_{j}", None)


def ahp_varsayilan():
    yargi_yukle("ahp", BILDIRI_YARGILARI)


def ornek_uzmanlar():
    adlar = []
    for u in range(MAKS_UZMAN):
        ad, degerler = ORNEK_UZMANLAR[u] if u < len(ORNEK_UZMANLAR) else (f"Uzman {u + 1}", BILDIRI_YARGILARI)
        yargi_yukle(f"u{u}", degerler)
        adlar.append(ad)
    st.session_state.uzman_adlari = adlar
    st.session_state.uzman_sayisi = len(ORNEK_UZMANLAR)
    st.session_state.pop("_uzman_sayisi", None)


def kopyala(anahtar: str):
    # Widget değerini kalıcı anahtara taşır (sayfa değişince widget durumu silinir)
    st.session_state[anahtar] = st.session_state[f"_{anahtar}"]


def yargi_matrisi(onek: str) -> np.ndarray:
    return K.matris_ust_ucgenden({(i, j): st.session_state[f"{onek}_{i}_{j}"] for i, j in PAIRS})


if "envanter" not in st.session_state:
    st.session_state.envanter = K.VARSAYILAN_ENVANTER.copy()
    st.session_state.env_surum = 0
if "ahp_0_1" not in st.session_state:
    ahp_varsayilan()
if "u0_0_1" not in st.session_state:
    ornek_uzmanlar()
st.session_state.setdefault("ahp_grup", False)  # varsayılan: tek uzman (bildiri)
for k, v in zip(("kap_h", "kap_b", "kap_p"), K.VARSAYILAN_KAPASITE):
    st.session_state.setdefault(k, v)

UZMAN_MATRISLERI = [yargi_matrisi(f"u{u}") for u in range(st.session_state.uzman_sayisi)]
if st.session_state.ahp_grup:
    A = K.grup_matrisi(UZMAN_MATRISLERI)
else:
    A = yargi_matrisi("ahp")
W, LMAX, CI, CR = K.ahp(A)
AHP_MODU = f"Grup ({st.session_state.uzman_sayisi} uzman)" if st.session_state.ahp_grup else "Tek uzman (bildiri)"
W_KEY = tuple(np.round(W, 10))
ENV_KEY = env_anahtar(st.session_state.envanter)

cve = cve_verisi()
AYLAR = sorted(cve.anlik_goruntu.unique())

# ======================================================================
# Kenar çubuğu
with st.sidebar:
    st.markdown("### Yama Önceliklendirme KDS")
    sayfa = st.radio(
        "Sayfa",
        ["Genel bakış", "Karar listesi", "Açık detayı", "Yeni açık değerlendir", "Tarama dosyası yükle",
         "Canlı veri", "Varlık envanteri",
         "AHP ağırlıkları", "Duyarlılık analizi", "Yöntem karşılaştırması", "Hakkında"],
        label_visibility="collapsed",
    )
    # Sayfa değişti mi? (Streamlit kaydırma konumunu korur; dosyanın sonunda en üste kaydırılır)
    SAYFA_DEGISTI = st.session_state.get("_son_sayfa", sayfa) != sayfa
    st.session_state._son_sayfa = sayfa
    st.divider()
    ay = st.selectbox("Anlık görüntü (ayın 1'i)", AYLAR, index=len(AYLAR) - 1, format_func=ay_etiketi)
    if sayfa == "Canlı veri":
        st.caption("Canlı veri sayfası bu ay seçimini kullanmaz; günü sayfanın kendisinde seçin.")
    with st.expander("Aylık yama kapasitesi", expanded=False):
        st.caption("İş öğelerinin yüzde kaçı her kategoriye girsin? Varsayılan toplam %15, "
                   "kurumların aylık ortalama kapatma oranına (%15,5) dayanır.")
        st.slider("Hemen yamala (%)", 0.5, 5.0, step=0.5, key="kap_h")
        st.slider("Bu hafta (%)", 1.0, 10.0, step=0.5, key="kap_b")
        st.slider("Planlı bakım (%)", 2.0, 30.0, step=1.0, key="kap_p")
    KAP = (st.session_state.kap_h, st.session_state.kap_b, st.session_state.kap_p)
    st.divider()
    st.caption("AHP ağırlıkları" + (f" · **grup, {st.session_state.uzman_sayisi} uzman**"
                                    if st.session_state.ahp_grup else " · tek uzman (bildiri)"))
    for ad, w in zip(K.KRITERLER, W):
        st.caption(f"{ad}: **{ondalik(w)}**")
    if CR >= 0.1:
        st.warning(f"CR = {CR:.3f} ≥ 0,1: yargılar tutarsız.")

IO = puanli(ENV_KEY, W_KEY, KAP)
if IO.empty:
    st.error("Envanterdeki üreticilerle eşleşen hiçbir CVE yok. Varlık envanteri sayfasından üretici ekleyin.")
    st.stop()
IO_AY = IO[IO.anlik_goruntu == ay]


def karar_rozeti(k: str) -> str:
    return f"<span style='background:{KARAR_RENK[k]};color:{'#FFF' if k == 'Hemen yamala' else '#1B1B1B'};" \
           f"padding:3px 10px;border-radius:12px;font-weight:600'>{k}</span>"


def karar_tablosu(df: pd.DataFrame, geriye_donuk: bool) -> pd.DataFrame:
    t = pd.DataFrame({
        "Sıra": df.sira,
        "CVE": df.cve_id,
        "Varlık": df.varlik,
        "Karar": df.karar,
        "KDS puanı": df.skor,
        "İstismar olasılığı": df.ml_olasilik,
        "Olasılık yüzdeliği": df.olasilik_yuzdelik,  # 0–1; arayüzde yüzde olarak gösterilir
        "CVSS": df.cvss_skor,
        "EPSS": df.epss_skor,
        "Kritiklik": df.kritiklik,
        "Erişilebilirlik": df.aciklik,
        "Yama maliyeti": df.yama_maliyeti,
    })
    if geriye_donuk:
        t["30 gün içinde KEV'e girdi"] = np.where(df.etiket == 1, "Evet", "")
    return t.sort_values("Sıra")


KARAR_BASAMAK = {"KDS puanı": 4, "İstismar olasılığı": 5, "Olasılık yüzdeliği": 4, "CVSS": 1, "EPSS": 5}


def karar_tablosu_goster(df: pd.DataFrame, geriye_donuk: bool, **k):
    st.dataframe(tr_tablo(karar_tablosu(df, geriye_donuk), KARAR_BASAMAK), hide_index=True, **GENIS,
                 column_config=TABLO_AYAR, **k)


TABLO_AYAR = {
    "Olasılık yüzdeliği": st.column_config.ProgressColumn(min_value=0, max_value=1, format="percent"),
}

# ======================================================================
# SAYFALAR
if sayfa == "Genel bakış":
    st.title("Yazılım zafiyetleri için yama önceliklendirme")
    st.markdown(
        "Bu sistem, her açığın **istismar edilme olasılığını** makine öğrenmesiyle tahmin eder ve bunu "
        "kurumun **varlık bağlamıyla** (kritiklik, ağ erişilebilirliği, yama maliyeti) AHP ağırlıklı "
        "SAW yöntemiyle birleştirir. Sonuçta her iş öğesi (CVE × varlık) dört karardan birini alır."
    )
    st.subheader(f"{ay_etiketi(ay)} anlık görüntüsü")
    c = st.columns(4)
    c[0].metric("Değerlendirilen CVE", f"{(cve.anlik_goruntu == ay).sum():,}".replace(",", "."))
    c[1].metric("İş öğesi (CVE × varlık)", f"{len(IO_AY):,}".replace(",", "."))
    c[2].metric("Envanterdeki varlık", len(ENV_KEY))
    c[3].metric("AHP tutarlılık oranı (CR)", f"{CR:.3f}".replace(".", ","), "tutarlı" if CR < 0.1 else "tutarsız",
                delta_color="normal" if CR < 0.1 else "inverse")

    c = st.columns(4)
    say = IO_AY.karar.value_counts()
    for col, k in zip(c, K.KARARLAR):
        with col:
            st.markdown(karar_rozeti(k), unsafe_allow_html=True)
            st.metric(f"SSVC: {K.SSVC[k]}", f"{int(say.get(k, 0)):,}".replace(",", "."), label_visibility="visible")

    st.markdown("**Bu ayın raporu:** özet, karar listesi, varlıklar ve ağırlıklar (Excel) · "
                "tek sayfalık yönetici özeti (PDF)")
    c = st.columns([1, 1, 3])
    ad = f"yama_karar_raporu_{ay[:7]}"
    argumanlar = (ENV_KEY, W_KEY, KAP, ay, float(CR), AHP_MODU)
    for col, tur, etiket, uzanti, mime in [
        (c[0], "excel", "Excel raporu indir", "xlsx",
         "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (c[1], "pdf", "PDF raporu indir", "pdf", "application/pdf"),
    ]:
        veri = (lambda t=tur: rapor_dosyasi(t, *argumanlar)) if TEMBEL_INDIRME else rapor_dosyasi(tur, *argumanlar)
        ek = {"icon": ":material/download:", "on_click": "ignore"} if _surum(st.__version__) >= (1, 46) else {}
        col.download_button(etiket, veri, file_name=f"{ad}.{uzanti}", mime=mime, **ek)

    st.subheader("Bu ay en acil 15 iş öğesi")
    karar_tablosu_goster(IO_AY.nsmallest(15, "sira"), False, height=tablo_yuksekligi(15))

    st.subheader("Varlıklara göre acil iş öğeleri")
    acil = IO_AY[IO_AY.karar.isin(["Hemen yamala", "Bu hafta"])]
    if not acil.empty:
        sayim = acil.groupby(["varlik", "karar"]).size().rename("adet").reset_index()
        sira = sayim.groupby("varlik").adet.sum().sort_values(ascending=False).index.tolist()
        sayim["yigin"] = sayim.karar.map({"Hemen yamala": 0, "Bu hafta": 1})
        c = alt.Chart(sayim).mark_bar().encode(
            y=alt.Y("varlik:N", sort=sira, title=None),
            x=alt.X("adet:Q", title="İş öğesi sayısı", axis=alt.Axis(format=",d")),
            color=alt.Color("karar:N", scale=alt.Scale(domain=["Hemen yamala", "Bu hafta"],
                                                       range=[KARAR_RENK["Hemen yamala"], KARAR_RENK["Bu hafta"]])),
            order=alt.Order("yigin:Q"),
            tooltip=[alt.Tooltip("varlik:N", title="Varlık"), alt.Tooltip("karar:N", title="Karar"),
                     alt.Tooltip("adet:Q", title="İş öğesi", format=",d")],
        )
        grafik_goster(c, 36 * len(sira) + 40)

    with st.expander("Geriye dönük doğrulama: bu ay sonradan istismar edilen açıklar hangi kararı almıştı?"):
        st.caption("Etiket: CVE, anlık görüntüden sonraki 30 gün içinde CISA KEV kataloğuna eklendi mi? "
                   "Bu bilgi karar anında bilinmez; sistemin geçmişte nasıl davrandığını göstermek için verilir.")
        pos = IO_AY[IO_AY.etiket == 1]
        if pos.empty:
            st.info("Bu ay envanterle eşleşen istismar yok.")
        else:
            karar_tablosu_goster(pos, True)

# ----------------------------------------------------------------------
elif sayfa == "Karar listesi":
    st.title("Karar listesi")
    st.caption(f"{ay_etiketi(ay)} · {tam(len(IO_AY))} iş öğesi · puan ay içinde sıralanır, kapasiteye göre karara çevrilir.")
    c1, c2, c3 = st.columns([2, 3, 2])
    kararlar = c1.multiselect("Karar", K.KARARLAR, default=["Hemen yamala", "Bu hafta"],
                              placeholder="Tüm kararlar")
    varliklar = c2.multiselect("Varlık", sorted(IO_AY.varlik.unique()), placeholder="Tüm varlıklar")
    arama = c3.text_input("CVE ara", placeholder="ör. CVE-2024-40766")
    geriye = st.toggle("Geriye dönük doğrulama sütununu göster (30 gün içinde KEV'e girdi mi?)", value=False)

    f = IO_AY
    if kararlar:
        f = f[f.karar.isin(kararlar)]
    if varliklar:
        f = f[f.varlik.isin(varliklar)]
    if arama.strip():
        f = f[f.cve_id.str.contains(arama.strip(), case=False, regex=False)]
    tablo = karar_tablosu(f, geriye)
    st.write(f"**{tam(len(tablo))}** satır")
    GOSTER = 3000
    st.dataframe(tr_tablo(tablo.head(GOSTER), KARAR_BASAMAK), hide_index=True, **GENIS, height=560,
                 column_config=TABLO_AYAR)
    if len(tablo) > GOSTER:
        st.caption(f"İlk {GOSTER} satır gösteriliyor; tamamı için CSV indirin.")
    # Türkçe Excel'in doğru açması için ';' ayırıcı ve ondalık virgül
    st.download_button("CSV olarak indir", tablo.to_csv(index=False, sep=";", decimal=",").encode("utf-8-sig"),
                       file_name=f"kararlar_{ay}.csv", mime="text/csv")

# ----------------------------------------------------------------------
elif sayfa == "Açık detayı":
    st.title("Açık detayı: bu karar neden verildi?")
    c1, c2 = st.columns([2, 3])
    cve_id = c1.text_input("CVE numarası", value=st.session_state.get("detay_cve", IO_AY.nsmallest(1, "sira").cve_id.iloc[0]))
    st.session_state.detay_cve = cve_id
    sec = IO_AY[IO_AY.cve_id.str.upper() == cve_id.strip().upper()]
    if sec.empty:
        st.warning(f"{ay_etiketi(ay)} ayında bu CVE envanterdeki bir varlıkla eşleşmiyor ya da o ay değerlendirilmedi.")
        st.caption("İpucu: Karar listesindeki bir CVE numarasını kopyalayın.")
        st.stop()
    varlik = c2.selectbox("Varlık", sec.varlik.tolist())
    r = sec[sec.varlik == varlik].iloc[0]

    c = st.columns(4)
    with c[0]:
        st.markdown(karar_rozeti(r.karar), unsafe_allow_html=True)
        st.caption(f"SSVC: {K.SSVC[r.karar]}")
    c[1].metric("Ay içindeki sıra", f"{int(r.sira):,} / {len(IO_AY):,}".replace(",", "."))
    c[2].metric("KDS puanı", f"{r.skor:.4f}".replace(".", ","))
    c[3].metric("İstismar olasılığı", f"{r.ml_olasilik:.4f}".replace(".", ","),
                f"ilk {yuzde(100 * (1 - r.olasilik_yuzdelik), 2)} içinde", delta_color="off")

    kat = K.katkilar(IO_AY, W).loc[r.name]
    st.subheader("Puanın ölçütlere göre ayrışması")
    st.caption("SAW puanı = Σ ağırlık × normalize değer. Normalizasyon o ayın tüm iş öğeleri üzerinden yapılır; "
               "yama maliyeti bir maliyet ölçütüdür, yükseldikçe katkısı azalır.")
    cubuk_grafik(kat, "#E8A33D", "Puana katkı", ".3f", 230)
    cvss_metin = ondalik(r.cvss_skor, 1) if pd.notna(r.cvss_skor) else "yok"
    deger = [f"{ondalik(r.ml_olasilik, 5)} (yüzdelik {ondalik(100 * r.olasilik_yuzdelik, 2)})",
             f"{ondalik(r.teknik_etki, 1)} / 6 (CVSS {cvss_metin})", f"{r.kritiklik} / 5", f"{r.aciklik} / 3",
             f"{r.yama_maliyeti} / 5"]
    st.dataframe(tr_tablo(pd.DataFrame({"Ölçüt": K.KRITERLER, "Ham değer": deger, "Ağırlık": W,
                                        "Katkı": kat.values}), {"Ağırlık": 3, "Katkı": 4}),
                 hide_index=True, **GENIS)
    epss_metin = ondalik(r.epss_skor, 5) if pd.notna(r.epss_skor) else "yok"
    st.markdown(f"**CVSS vektörü:** `{r.cvss_vektor}` · **CWE:** {r.cwe} · **Üretici:** {r.satici} · "
                f"**EPSS:** {epss_metin} · **Yayın:** {tarih(r.yayin_tarihi)}")
    st.link_button("NVD kaydını aç", f"https://nvd.nist.gov/vuln/detail/{r.cve_id}")
    if r.etiket == 1:
        st.info("Geriye dönük bilgi: bu CVE, anlık görüntüden sonraki 30 gün içinde CISA KEV kataloğuna eklendi.")

# ----------------------------------------------------------------------
elif sayfa == "Yeni açık değerlendir":
    st.title("Yeni bir açığı değerlendir")
    st.caption("Açığın bilgilerini girin. Model istismar olasılığını hesaplar; açık, seçilen ayın iş öğeleri "
               "arasına eklenerek aynı yöntemle puanlanır ve karara bağlanır.")
    m = model()
    with st.form("yeni"):
        c1, c2 = st.columns(2)
        ad = c1.text_input("CVE numarası (isteğe bağlı)", "CVE-YENİ")
        vektor = c2.text_input("CVSS v3.1 vektörü", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                               help="Örnek: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        c1, c2, c3 = st.columns(3)
        epss = c1.number_input("EPSS skoru", 0.0, 1.0, 0.01, step=0.001, format="%.5f")
        yayin = c2.date_input("Yayın tarihi", value=date.fromisoformat(ay), format="DD.MM.YYYY")
        cwe = c3.text_input("CWE", "CWE-78", help="Birden fazlaysa ';' ile ayırın")
        tum_saticilar = sorted({s for v in K.envanteri_temizle(st.session_state.envanter).saticilar for s in v.split(";") if s})
        c1, c2 = st.columns(2)
        secenek = tum_saticilar + ["(envanterde olmayan)"]
        satici = c1.selectbox("Üretici", secenek, index=secenek.index("fortinet") if "fortinet" in secenek else 0)
        diger = c2.text_input("Envanterde olmayan üretici adı", "")
        kev = st.checkbox("Bu açık CISA KEV kataloğunda (aktif olarak istismar ediliyor)")
        gonder = st.form_submit_button("Değerlendir", type="primary")
    if gonder:
        try:
            cv = cvss_coz(vektor.strip())
        except (ValueError, KeyError) as e:
            st.error(f"CVSS vektörü okunamadı: {e}")
            st.stop()
        sat = diger.strip().lower().replace(" ", "") if satici == "(envanterde olmayan)" else satici
        ay_cve = cve[cve.anlik_goruntu == ay]
        epss_yuzde = float(np.searchsorted(np.sort(ay_cve.epss_skor.fillna(0).to_numpy()), epss, side="right") / len(ay_cve))
        satir = pd.DataFrame([{**cv, "epss_skor": epss, "epss_yuzdelik": epss_yuzde, "cwe": cwe, "satici": sat,
                               "cve_yasi_gun": max((date.fromisoformat(ay) - yayin).days, 0)}])
        p = float(m.olasilik(m.ozellik_matrisi(satir))[0])
        yuzdelik = float((ay_cve.ml_olasilik < p).mean() + 0.5 * (ay_cve.ml_olasilik == p).mean())
        c = st.columns(4)
        c[0].metric("CVSS temel skoru", ondalik(cv["cvss_skor"], 1))
        c[1].metric("Teknik etki alt skoru", ondalik(cv["cvss_etki_alt"], 1))
        c[2].metric("Tahmini istismar olasılığı (30 gün)", f"{p:.4f}".replace(".", ","))
        c[3].metric("Ay içindeki yüzdelik", yuzde(100 * yuzdelik, 2))

        env = K.envanteri_temizle(st.session_state.envanter)
        eslesen = env[env.saticilar.str.split(";").map(lambda l: sat in l)]
        if eslesen.empty:
            st.warning(f"'{sat}' üreticisi envanterdeki hiçbir varlıkla eşleşmiyor. Bu açık kurum için bir iş öğesi "
                       "oluşturmuyor. Varlık envanteri sayfasından üreticiyi bir varlığa ekleyebilirsiniz.")
        else:
            sonuc = []
            for _, v in eslesen.iterrows():
                if kev:
                    sonuc.append((v.varlik, "Hemen yamala", None, None, "KEV kuralı: aktif istismar"))
                    continue
                yeni = pd.DataFrame([{"olasilik_yuzdelik": yuzdelik, "teknik_etki": cv["cvss_etki_alt"],
                                      "kritiklik": v.kritiklik, "aciklik": v.aciklik, "yama_maliyeti": v.yama_maliyeti}])
                M = pd.concat([IO_AY[K.SUTUNLAR], yeni], ignore_index=True).to_numpy(float)
                s = K.saw(M, W)
                k = K.karar_ver(s, KAP)[-1]
                sira = int((s > s[-1]).sum()) + 1
                sonuc.append((v.varlik, k, round(float(s[-1]), 4), f"{sira:,} / {len(s):,}".replace(",", "."), "AHP-SAW puanı"))
            st.subheader(f"{ad} için kararlar")
            for varlik, k, skor, sira, neden in sonuc:
                c1, c2 = st.columns([1, 3])
                c1.markdown(karar_rozeti(k), unsafe_allow_html=True)
                c2.markdown(f"**{varlik}** · {neden}" +
                            (f" · puan {ondalik(skor, 4)} · sıra {sira}" if skor is not None else ""))
        st.caption("Not: EPSS yüzdeliği, seçilen aydaki EPSS dağılımından yaklaşık olarak hesaplanır.")

# ----------------------------------------------------------------------
elif sayfa == "Tarama dosyası yükle":
    st.title("Tarama dosyası yükle")
    st.markdown(
        "Zafiyet tarayıcısının çıktısını yükleyin; dosyadaki açıklar **seçilen ayın** verisiyle ve aynı yöntemle "
        "karara bağlanır. Kabul edilen biçimler:\n"
        "- **Nessus CSV** (CVE ve Host sütunları), **OpenVAS CSV** (CVEs ve IP/Hostname sütunları)\n"
        "- **CVE listesi** (.txt/.csv): her satırda bir CVE, isterseniz yanında varlık adı "
        "(ör. `CVE-2024-40766, VPN / uzak erişim geçidi`)")
    ORNEKLER = {"Nessus taraması (örnek)": "nessus_ornek.csv", "CVE listesi (örnek)": "cve_listesi_ornek.txt"}
    c1, c2 = st.columns([3, 2])
    yuklenen = c1.file_uploader("Dosya seçin", type=["csv", "txt"])
    ornek = c2.selectbox("Dosya yüklemezseniz kullanılacak örnek", list(ORNEKLER),
                         help="Örnek dosyalar proje klasöründeki ornek_tarama/ içindedir.")
    if yuklenen is not None:
        icerik, dosya_adi = yuklenen.getvalue(), yuklenen.name
    else:
        icerik = (Path(__file__).parent / "ornek_tarama" / ORNEKLER[ornek]).read_bytes()
        dosya_adi = ORNEKLER[ornek]
    liste, bicim = TR.dosya_oku(icerik)
    st.caption(f"**{dosya_adi}** · tanınan biçim: {bicim} · {tam(liste.cve_id.nunique())} farklı CVE, "
               f"{tam(len(liste))} CVE × kaynak satırı")
    if liste.empty:
        st.warning("Dosyada CVE numarası (CVE-YYYY-NNNN) bulunamadı.")
        st.stop()

    # 1) Kaynak (makine) → varlık ataması
    st.subheader("1. Makineleri varlıklara atayın")
    st.caption(f"“{TR.URETICIYE_GORE}” seçilirse açık, üreticisi eşleşen bütün envanter varlıklarına bağlanır "
               "(sistemin varsayılan eşlemesi). Bir varlık seçerseniz o makinedeki açıklar doğrudan o varlığa "
               "bağlanır. Adı envanterdeki bir varlıkla aynı olan kaynaklar otomatik atanır.")
    imza = hashlib.md5(icerik).hexdigest()[:12]  # aynı dosya için atamalar hatırlanır
    kayit = f"tarama_esl_{imza}"
    if kayit not in st.session_state:
        esl0 = TR.varsayilan_eslestirme(liste.kaynak.unique(), st.session_state.envanter)
        st.session_state[kayit] = pd.DataFrame({
            "Kaynak": list(esl0),
            "CVE sayısı": [int((liste.kaynak == k).sum()) for k in esl0],
            "Varlık": list(esl0.values()),
        })
    secenekler = [TR.URETICIYE_GORE] + K.envanteri_temizle(st.session_state.envanter).varlik.tolist()
    esl_tablo = st.data_editor(
        st.session_state[kayit].assign(Kaynak=lambda d: d.Kaynak.replace("", "(belirtilmemiş)")),
        key=f"_esl_{imza}", hide_index=True, **GENIS, disabled=["Kaynak", "CVE sayısı"],
        column_config={"Varlık": st.column_config.SelectboxColumn("Varlık", options=secenekler, required=True,
                                                                   width="large")},
    )
    esl_tablo = pd.DataFrame(esl_tablo).assign(Kaynak=lambda d: d.Kaynak.replace("(belirtilmemiş)", ""))
    st.session_state[kayit] = esl_tablo
    eslestirme = dict(zip(esl_tablo.Kaynak, esl_tablo.Varlık))

    # 2) Değerlendirme
    sonuc, disarida = TR.degerlendir(liste, eslestirme, cve, ay, IO_AY, st.session_state.envanter, W, KAP,
                                     kev_verisi())
    st.subheader(f"2. Kararlar ({ay_etiketi(ay)} anlık görüntüsüne göre)")
    c = st.columns(4)
    c[0].metric("Değerlendirilen iş öğesi", tam(len(sonuc)))
    c[1].metric("Etkilenen varlık", tam(sonuc["Varlık"].nunique()) if len(sonuc) else "0")
    c[2].metric("O tarihte KEV'de", tam(sonuc["Eşleşme"].str.contains("KEV").sum()) if len(sonuc) else "0")
    c[3].metric("Değerlendirilemeyen", tam(len(disarida)))
    if len(sonuc):
        say = sonuc.Karar.value_counts()
        c = st.columns(4)
        for col, k in zip(c, K.KARARLAR):
            with col:
                st.markdown(karar_rozeti(k), unsafe_allow_html=True)
                st.metric(f"SSVC: {K.SSVC[k]}", tam(say.get(k, 0)))
        st.dataframe(tr_tablo(sonuc, {"KDS puanı": 4, "Ay içindeki sıra": 0, "İstismar olasılığı": 5, "CVSS": 1,
                                      "EPSS": 5}), hide_index=True, **GENIS,
                     height=min(tablo_yuksekligi(len(sonuc)), 600))
        st.caption("Bir CVE × varlık çifti bu ayın iş öğeleri arasında zaten varsa puanı ve kararı Karar listesindekiyle "
                   "aynıdır; yoksa aynı AHP-SAW puanıyla ayın sıralamasına yerleştirilir. O tarihte CISA KEV "
                   "kataloğunda olan açıklar kural gereği doğrudan Hemen yamala alır (puanı yoktur).")
        c1, c2, _ = st.columns([1, 1, 3])
        c1.download_button("CSV olarak indir",
                           sonuc.to_csv(index=False, sep=";", decimal=",").encode("utf-8-sig"),
                           file_name=f"tarama_kararlari_{ay[:7]}.csv", mime="text/csv")
        tampon = io.BytesIO()
        with pd.ExcelWriter(tampon, engine="openpyxl") as yazici:
            sonuc.to_excel(yazici, sheet_name="Kararlar", index=False)
            disarida.to_excel(yazici, sheet_name="Değerlendirilemeyen", index=False)
        c2.download_button("Excel olarak indir", tampon.getvalue(), file_name=f"tarama_kararlari_{ay[:7]}.xlsx",
                           mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    if len(disarida):
        st.subheader("Değerlendirilemeyen açıklar")
        st.dataframe(disarida.assign(Kaynak=disarida.Kaynak.replace("", "(belirtilmemiş)")), hide_index=True,
                     **GENIS)

# ----------------------------------------------------------------------
elif sayfa == "Canlı veri":
    st.title("Canlı veri")
    st.markdown(
        "Seçilen gün için **NVD** (açık kayıtları), **FIRST EPSS** (istismar puanları) ve **CISA KEV** "
        "(istismar edildiği bilinen açıklar) internetten çekilir. O gün KEV'de olmayan açıklar bildirideki "
        "modelle puanlanır ve aynı AHP-SAW yöntemiyle karara bağlanır. Envanter, AHP ağırlıkları ve kapasite "
        "uygulamadaki ayarlarınızdır.")
    st.info(
        "**Gösterim amaçlıdır.** Bildirideki doğrulanmış sonuçlar Temmuz 2024 – Şubat 2025 test dönemine aittir.\n"
        "- EPSS o tarihten sonra yeni model sürümlerine geçti; bizim model EPSS v3 ile eğitildi. Canlı olasılıklar "
        "bu yüzden bildirideki kadar güvenilir sayılmamalı.\n"
        "- NVD, yeni açıkların bir kısmına üretici (CPE) bilgisini geç ekliyor; bunlar envanterle henüz eşleşmez.\n"
        "- \"30 gün içinde istismar edildi mi?\" bilgisi karar anında bilinmez; bu sayfada gösterilmez.")

    c1, c2 = st.columns([1, 2])
    gun = c1.date_input("Gün", value=date.today(), min_value=date(2025, 2, 2), max_value=date.today(),
                        format="DD.MM.YYYY")
    anahtar = c2.text_input("NVD API anahtarı (isteğe bağlı)", type="password",
                            help="Anahtar olmadan NVD dakikada ~10 isteğe izin verir: ilk indirme 5–10 dakika sürer. "
                                 "Ücretsiz anahtarla (nvd.nist.gov/developers) ~1 dakika. Anahtar diske kaydedilmez.")
    nb = C.nvd_onbellek_bilgisi()
    st.caption("NVD önbelleği: " + (f"{tarih(nb['son_gun'])} gününe kadar {tam(nb['kayit'])} yeni kayıt; "
                                    "yalnızca eksik günler indirilir." if nb else
                                    "henüz yok; ilk çekimde Şubat 2025'ten bu yana yayımlanan açıklar indirilir."))
    if st.button("Veriyi çek ve değerlendir", type="primary"):
        cubuk = st.progress(0.0, text="Başlıyor…")
        try:
            _, b = C.olustur(gun, cve, model(), anahtar, lambda o, m: cubuk.progress(min(max(o, 0.0), 1.0), text=m))
            st.session_state.canli_gun = b["gun"]
            cubuk.empty()
        except Exception as e:  # ağ hatası vb.: sayfa çökmesin
            cubuk.empty()
            st.error(f"Veri çekilemedi: {e}")

    gunler = C.kayitli_gunler()
    if not gunler:
        st.info("Henüz çekilmiş canlı veri yok. Bir gün seçip **Veriyi çek ve değerlendir** düğmesine basın.")
        st.stop()
    secili = st.session_state.get("canli_gun")
    secili = st.selectbox("Gösterilecek gün", gunler, index=gunler.index(secili) if secili in gunler else 0,
                          format_func=tarih, help="Daha önce çekilen günler veri/canli/ klasöründe saklanır.")
    st.session_state.canli_gun = secili
    surum = C.kayit_yolu(secili).stat().st_mtime
    d_c, bilgi = canli_verisi(secili, surum)
    io_c = canli_puanli(secili, surum, ENV_KEY, W_KEY, KAP)

    st.subheader(f"{tarih(secili)} anlık görüntüsü")
    st.caption(f"EPSS dosyası: {tarih(bilgi.get('epss_gunu', ''))} · EPSS model sürümü: {bilgi.get('epss_surumu', '?')} "
               f"· o gün KEV'de {tam(bilgi.get('kev_sayisi', 0))} açık (bunlar zaten Hemen yamala, listeye alınmaz)")
    c = st.columns(4)
    c[0].metric("Değerlendirilen CVE", tam(len(d_c)))
    c[1].metric("Şubat 2025'ten sonra yayımlanan", tam(bilgi.get("yeni_cve", 0)))
    c[2].metric("İş öğesi (CVE × varlık)", tam(len(io_c)))
    c[3].metric("En yüksek istismar olasılığı", ondalik(d_c.ml_olasilik.max(), 3))
    if io_c.empty:
        st.warning("Envanterdeki üreticilerle eşleşen açık yok.")
        st.stop()

    c = st.columns(4)
    say = io_c.karar.value_counts()
    for col, k in zip(c, K.KARARLAR):
        with col:
            st.markdown(karar_rozeti(k), unsafe_allow_html=True)
            st.metric(f"SSVC: {K.SSVC[k]}", tam(say.get(k, 0)))

    c = st.columns([1, 1, 3])
    argumanlar = (secili, surum, ENV_KEY, W_KEY, KAP, float(CR), AHP_MODU)
    for col, tur, etiket, uzanti, mime in [
        (c[0], "excel", "Excel raporu indir", "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        (c[1], "pdf", "PDF raporu indir", "pdf", "application/pdf"),
    ]:
        veri = (lambda t=tur: canli_rapor(t, *argumanlar)) if TEMBEL_INDIRME else canli_rapor(tur, *argumanlar)
        ek = {"icon": ":material/download:", "on_click": "ignore"} if _surum(st.__version__) >= (1, 46) else {}
        col.download_button(etiket, veri, file_name=f"yama_karar_raporu_canli_{secili}.{uzanti}", mime=mime, **ek)

    st.subheader("En acil 15 iş öğesi")
    karar_tablosu_goster(io_c.nsmallest(15, "sira"), False, height=tablo_yuksekligi(15))

    st.subheader("Karar listesi")
    c1, c2 = st.columns([2, 3])
    kararlar = c1.multiselect("Karar", K.KARARLAR, default=["Hemen yamala", "Bu hafta"], placeholder="Tüm kararlar",
                              key="canli_karar")
    arama = c2.text_input("CVE ara", placeholder="ör. CVE-2025-", key="canli_ara")
    f = io_c if not kararlar else io_c[io_c.karar.isin(kararlar)]
    if arama.strip():
        f = f[f.cve_id.str.contains(arama.strip(), case=False, regex=False)]
    st.write(f"**{tam(len(f))}** satır" + (" (ilk 1.000 gösteriliyor)" if len(f) > 1000 else ""))
    karar_tablosu_goster(f.nsmallest(1000, "sira"), False)

    st.subheader("Yeni açıklar: Şubat 2025'ten sonra yayımlananlar")
    yeni = d_c[pd.to_datetime(d_c.yayin_tarihi) >= pd.Timestamp(C.TABAN_SONU)]
    c = st.columns(3)
    c[0].metric("Yeni CVE", tam(len(yeni)))
    c[1].metric("Üretici (CPE) bilgisi olmayan", yuzde(100 * yeni.satici.isna().mean()))
    c[2].metric("CVSS v3 puanı olmayan", yuzde(100 * yeni.cvss_skor.isna().mean()))
    en_yuksek = yeni.nlargest(10, "ml_olasilik")
    st.caption("Envanterden bağımsız, istismar olasılığı en yüksek 10 yeni açık:")
    st.dataframe(tr_tablo(pd.DataFrame({
        "CVE": en_yuksek.cve_id, "Yayın": en_yuksek.yayin_tarihi.map(tarih), "Üretici": en_yuksek.satici.fillna(""),
        "İstismar olasılığı": en_yuksek.ml_olasilik, "CVSS": en_yuksek.cvss_skor, "EPSS": en_yuksek.epss_skor}),
        {"İstismar olasılığı": 4, "CVSS": 1, "EPSS": 5}), hide_index=True, **GENIS)

# ----------------------------------------------------------------------
elif sayfa == "Varlık envanteri":
    st.title("Varlık envanteri")
    st.markdown(
        "Kurumun varlıklarını ve her varlıkta kullanılan yazılımların **üreticilerini** girin (NVD/CPE adıyla, "
        "küçük harf, `;` ile ayrılmış). Bir CVE'nin üreticisi bir varlıkla eşleşirse bir **iş öğesi** oluşur.\n\n"
        "- **Kritiklik (1–5):** varlık durursa iş ne kadar etkilenir (SSVC görev etkisi)\n"
        "- **Erişilebilirlik (1–3):** 1 iç ağ/izole, 2 kontrollü erişim, 3 internete açık\n"
        "- **Yama maliyeti (1–5):** kesinti süresi ve yamalamanın zahmeti"
    )
    duzen = st.data_editor(
        st.session_state.envanter,
        key=f"env_editor_{st.session_state.env_surum}",
        num_rows="dynamic",
        **GENIS,
        hide_index=True,
        column_config={
            "varlik": st.column_config.TextColumn("Varlık", required=True, width="medium"),
            "saticilar": st.column_config.TextColumn("Üreticiler (CPE)", width="large"),
            "kritiklik": st.column_config.NumberColumn("Kritiklik", min_value=1, max_value=5, step=1, default=3),
            "aciklik": st.column_config.NumberColumn("Erişilebilirlik", min_value=1, max_value=3, step=1, default=2),
            "yama_maliyeti": st.column_config.NumberColumn("Yama maliyeti", min_value=1, max_value=5, step=1, default=3),
        },
    )
    c1, c2, _ = st.columns([1, 1, 3])
    if c1.button("Değişiklikleri uygula", type="primary"):
        st.session_state.envanter = K.envanteri_temizle(pd.DataFrame(duzen))
        st.session_state.env_surum += 1
        st.rerun()
    if c2.button("Varsayılan kuruma dön"):
        st.session_state.envanter = K.VARSAYILAN_ENVANTER.copy()
        st.session_state.env_surum += 1
        st.rerun()

    st.subheader(f"{ay_etiketi(ay)} için varlık başına iş öğesi")
    ozet = IO_AY.groupby("varlik").agg(is_ogesi=("cve_id", "size"),
                                       hemen=("karar", lambda s: (s == "Hemen yamala").sum()),
                                       bu_hafta=("karar", lambda s: (s == "Bu hafta").sum()))
    ozet.columns = ["İş öğesi", "Hemen yamala", "Bu hafta"]
    ozet = ozet.sort_values("İş öğesi", ascending=False).rename_axis("Varlık").reset_index()
    st.dataframe(tr_tablo(ozet), hide_index=True, **GENIS, height=tablo_yuksekligi(len(ozet)))

    st.subheader("Üretici adı bul")
    q = st.text_input("Üretici ara (ör. 'fort', 'apache')", "")
    if q.strip():
        say = (cve[cve.anlik_goruntu == ay].satici.dropna().str.split(";").explode().value_counts())
        bul = say[say.index.str.contains(q.strip().lower(), regex=False)].head(30)
        if bul.empty:
            st.info("Bu ay bu adı içeren bir üretici yok.")
        else:
            st.dataframe(tr_tablo(bul.rename("Bu aydaki CVE sayısı").rename_axis("Üretici").reset_index()),
                         hide_index=True, **GENIS)

# ----------------------------------------------------------------------
elif sayfa == "AHP ağırlıkları":
    st.title("AHP ile ölçüt ağırlıkları")
    st.markdown("Her ölçüt çiftini Saaty ölçeğiyle karşılaştırın (1: eşit önemli, 3: biraz, 5: belirgin, "
                "7: çok, 9: kesinlikle daha önemli). Ağırlıklar özvektör yöntemiyle hesaplanır.")
    st.caption("Kaydırıcıyı **sola** çekmek soldaki ölçütü, **sağa** çekmek sağdaki ölçütü daha önemli yapar. "
               "Etiket hangi ölçütün kaç kat önemli olduğunu gösterir (ör. “C1 3×”).")

    def yargi_kaydiricilari(onek: str):
        for i, j in PAIRS:
            st.select_slider(
                f"{K.KRITERLER[i]}  ↔  {K.KRITERLER[j]}",
                options=OLCEK,
                value=st.session_state[f"{onek}_{i}_{j}"],
                key=f"_{onek}_{i}_{j}",
                on_change=kopyala,
                args=(f"{onek}_{i}_{j}",),
                format_func=lambda v, i=i, j=j: "Eşit" if v == 1 else (
                    f"{K.KISA[i]} {v:g}×" if v > 1 else f"{K.KISA[j]} {1 / v:g}×"),
            )

    grup = st.toggle("Çok uzmanlı (grup) AHP", value=st.session_state.ahp_grup, key="_ahp_grup",
                     on_change=kopyala, args=("ahp_grup",),
                     help="Açıkken birden fazla uzmanın yargıları geometrik ortalamayla birleştirilir ve bütün "
                          "sistem grup ağırlıklarını kullanır. Kapalıyken bildirideki tek uzman yargıları geçerlidir.")
    sol, sag = st.columns([3, 2])
    with sol:
        if not grup:
            yargi_kaydiricilari("ahp")
            st.button("Bildirideki yargılara dön", on_click=ahp_varsayilan)
        else:
            c1, c2 = st.columns([1, 2])
            n = c1.number_input("Uzman sayısı", min_value=2, max_value=MAKS_UZMAN, step=1,
                                value=st.session_state.uzman_sayisi, key="_uzman_sayisi",
                                on_change=kopyala, args=("uzman_sayisi",))
            c2.button("Örnek uzmanları yükle", on_click=ornek_uzmanlar,
                      help="Üç kurgusal uzman: bildiri yazarı, SOC analisti, sistem yöneticisi.")
            adlar = st.session_state.uzman_adlari
            for u, sekme in enumerate(st.tabs(adlar[:n])):
                with sekme:
                    cr_u = K.ahp(UZMAN_MATRISLERI[u])[3] if u < len(UZMAN_MATRISLERI) else None
                    if cr_u is not None:
                        (st.caption if cr_u < 0.1 else st.warning)(
                            f"Bu uzmanın tutarlılık oranı CR = {ondalik(cr_u, 4)}"
                            + ("" if cr_u < 0.1 else " ≥ 0,1: yargılar tutarsız, gözden geçirilmeli."))
                    yargi_kaydiricilari(f"u{u}")
    with sag:
        st.subheader("Grup ağırlıkları" if grup else "Ağırlıklar")
        cubuk_grafik(pd.Series(W, index=[f"{k} {a}" for k, a in zip(K.KISA, K.KRITERLER)]),
                     "#E8A33D", "Ağırlık", ".3f", 230)
        c = st.columns(3)
        c[0].metric("λmax", f"{LMAX:.3f}".replace(".", ","))
        c[1].metric("CI", f"{CI:.4f}".replace(".", ","))
        c[2].metric("CR", f"{CR:.4f}".replace(".", ","))
        if CR < 0.1:
            st.success("CR < 0,1: karşılaştırmalar tutarlı.")
        else:
            st.error("CR ≥ 0,1: karşılaştırmalar tutarsız. Yargıları gözden geçirin; ağırlıklar yine de uygulanıyor.")
        st.caption("Grup karşılaştırma matrisi (yargıların geometrik ortalaması)" if grup
                   else "Karşılaştırma matrisi")
        st.dataframe(tr_tablo(pd.DataFrame(A, index=K.KISA, columns=K.KISA)), **GENIS)

    if grup:
        st.subheader("Uzmanlar ve grup karşılaştırması")
        st.caption("Grup matrisi, her ikili karşılaştırmada uzman yargılarının geometrik ortalamasıdır "
                   "(AIJ yöntemi, Saaty ve Aczél 1983). Bu yöntem karşılıklılığı korur; grup matrisinin "
                   "tutarlılığı ayrıca kontrol edilir. Bildiri satırı karşılaştırma içindir.")
        satirlar = []
        for ad, M in zip(st.session_state.uzman_adlari, UZMAN_MATRISLERI):
            w_u, _, _, cr_u = K.ahp(M)
            satirlar.append((ad, *w_u, cr_u))
        satirlar.append(("Grup (geometrik ortalama)", *W, CR))
        w_b, _, _, cr_b = K.ahp(K.VARSAYILAN_AHP)
        satirlar.append(("Bildiri (tek uzman)", *w_b, cr_b))
        tablo = pd.DataFrame(satirlar, columns=["Uzman", *[f"{k} {a}" for k, a in zip(K.KISA, K.KRITERLER)], "CR"])
        st.dataframe(tr_tablo(tablo, {"CR": 4}), hide_index=True, **GENIS)

        uzun = tablo.drop(columns="CR").melt("Uzman", var_name="Ölçüt", value_name="Ağırlık")
        kisiler = tablo.Uzman.tolist()
        renkler = ["#6B9BD1", "#7C9A6B", "#B8B2A6", "#8E7CC3", "#D4A5A5"][:len(kisiler) - 2] + ["#C2410C", "#14213D"]
        g = alt.Chart(uzun).mark_bar().encode(
            y=alt.Y("Ölçüt:N", sort=list(tablo.columns[1:-1]), title=None),
            yOffset=alt.YOffset("Uzman:N", sort=kisiler),
            x=alt.X("Ağırlık:Q"),
            color=alt.Color("Uzman:N", sort=kisiler, scale=alt.Scale(domain=kisiler, range=renkler)),
            tooltip=["Uzman:N", "Ölçüt:N", alt.Tooltip("Ağırlık:Q", format=".3f")],
        )
        grafik_goster(g, 90 * len(K.KRITERLER))

# ----------------------------------------------------------------------
elif sayfa == "Duyarlılık analizi":
    st.title("Duyarlılık analizi")
    st.markdown(f"{ay_etiketi(ay)} iş öğeleri üzerinde her ölçütün ağırlığı tek tek değiştirilir, diğerleri yeniden "
                "normalize edilir. Sıralama uyumu Spearman ρ ile, karar kararlılığı kararı değişen iş öğesi oranıyla ölçülür.")
    d = K.duyarlilik(IO_AY, W, KAP)
    ozet = d.groupby("Ölçüt", sort=False).agg(**{"En düşük ρ": ("Spearman ρ", "min"),
                                                 "En yüksek karar değişimi %": ("Kararı değişen %", "max")})
    c1, c2 = st.columns(2)
    c1.metric("En kötü durumda Spearman ρ", f"{ozet['En düşük ρ'].min():.3f}".replace(".", ","))
    c2.metric("En kötü durumda kararı değişen", yuzde(ozet["En yüksek karar değişimi %"].max(), 2))
    st.caption("Ölçüt başına, ağırlık değişimleri içinde en çok kararı değiştiren durum:")
    cubuk_grafik(ozet["En yüksek karar değişimi %"], "#6B9BD1", "Kararı değişen iş öğesi (%)", ".2f", 230)
    tablo = d.assign(**{"Ağırlık değişimi": d["Ağırlık değişimi"].map(
        lambda x: ("+" if x > 0 else "−") + f"%{abs(x) * 100:.0f}")})
    st.dataframe(tr_tablo(tablo, {"Spearman ρ": 3, "Kararı değişen %": 2}), hide_index=True, **GENIS)
    M = IO_AY[K.SUTUNLAR].to_numpy(float)
    st.caption(f"SAW ile TOPSIS sıralamaları arasındaki Spearman ρ: {ondalik(K.spearman(K.saw(M, W), K.topsis(M, W)))}")

    st.subheader("Kendi senaryonu dene")
    c1, c2 = st.columns(2)
    i = K.KRITERLER.index(c1.selectbox("Ölçüt", K.KRITERLER))
    deg = c2.slider("Ağırlık değişimi (%)", -90, 200, 50, step=10)
    w2 = W.copy()
    w2[i] *= 1 + deg / 100
    w2 /= w2.sum()
    s2 = K.saw(M, w2)
    k2 = K.karar_ver(s2, KAP)
    degisen = IO_AY.assign(yeni_karar=k2)[IO_AY.karar.to_numpy() != k2]
    st.write("Yeni ağırlıklar: " + " · ".join(f"{a} {ondalik(b)}" for a, b in zip(K.KISA, w2)))
    st.write(f"Kararı değişen iş öğesi: **{tam(len(degisen))}** ({yuzde(100 * len(degisen) / len(IO_AY), 2)}) · "
             f"Spearman ρ = {ondalik(K.spearman(K.saw(M, W), s2))}")
    if len(degisen):
        st.caption("Kararı değişen iş öğeleri: satır mevcut karar, sütun yeni karar.")
        gecis = (pd.crosstab(degisen.karar, degisen.yeni_karar)
                 .reindex(index=K.KARARLAR, columns=K.KARARLAR, fill_value=0)
                 .rename_axis("Mevcut karar ↓ / Yeni karar →").reset_index())
        gecis.columns.name = None
        st.dataframe(tr_tablo(gecis), hide_index=True, **GENIS)

# ----------------------------------------------------------------------
elif sayfa == "Yöntem karşılaştırması":
    st.title("Yöntem karşılaştırması (test dönemi, 8 ay)")
    st.markdown("Her ay iş öğelerinin belirli bir yüzdesi yamalanırsa, sonraki 30 günde istismar edilenlerin ne "
                "kadarı önceden yakalanır? **Bağlam ağırlıklı kapsama**, yakalanan istismarları varlığın "
                "kritiklik × erişilebilirlik değeriyle ağırlıklandırır.")
    stv = strateji_verisi(ENV_KEY, W_KEY)
    pos = stv[stv.etiket == 1]
    if pos.empty:
        st.info("Bu envanterle eşleşen istismar yok.")
        st.stop()
    efor = st.slider("Efor: her ay yamalanan iş öğesi oranı (%)", 0.5, 20.0, 5.0, step=0.5)
    satir = []
    for ad, kol in K.STRATEJILER.items():
        k = K.kapsama_egrisi(stv, kol, [efor / 100]).iloc[0]
        satir.append((ad, k.kapsama, k.baglam))
    tab = pd.DataFrame(satir, columns=["Strateji", "Kapsama %", "Bağlam ağırlıklı kapsama %"])
    stratejiler = list(K.STRATEJILER)
    olculer = ["Kapsama %", "Bağlam ağırlıklı kapsama %"]
    uzun = tab.melt("Strateji", var_name="Ölçü", value_name="Değer")
    c1, c2 = st.columns([5, 4])
    with c1:
        g = alt.Chart(uzun).encode(
            y=alt.Y("Strateji:N", sort=stratejiler, title=None),
            yOffset=alt.YOffset("Ölçü:N", sort=olculer),
            x=alt.X("Değer:Q", title=f"Yakalanan istismar (%), efor %{ondalik(efor, 1)}",
                    scale=alt.Scale(domain=[0, 100])),
            color=alt.Color("Ölçü:N", sort=olculer, scale=alt.Scale(domain=olculer, range=["#6B9BD1", "#E8A33D"])),
            tooltip=["Strateji:N", "Ölçü:N", alt.Tooltip("Değer:Q", format=".1f")],
        )
        grafik_goster(g.mark_bar() + g.mark_text(align="left", dx=3, fontSize=11).encode(
            text=alt.Text("Değer:Q", format=".1f"), color=alt.value("#14213D")), 340)
    c2.dataframe(tr_tablo(tab.rename(columns={"Bağlam ağırlıklı kapsama %": "Bağlam ağırlıklı %"}), varsayilan=1),
                 hide_index=True, **GENIS)
    sh = (stv.epss_skor >= 0.088) & (stv.cvss_skor >= 7)
    s = stv[sh & (stv.etiket == 1)]
    st.caption(f"Shimizu ve Hashimoto kuralı (EPSS ≥ 0,088 ve CVSS ≥ 7): efor {yuzde(100 * sh.mean())}, kapsama "
               f"{yuzde(100 * len(s) / len(pos))}, bağlam ağırlıklı kapsama "
               f"{yuzde(100 * s.baglam_agirligi.sum() / pos.baglam_agirligi.sum())}.")
    st.subheader("Efor–kapsama eğrisi")
    st.caption("Kalın turuncu çizgi önerilen yöntem; dikey kesikli çizgi yukarıda seçilen efor düzeyi.")
    egri = efor_egrisi(ENV_KEY, W_KEY).reset_index().melt("Efor (%)", var_name="Strateji", value_name="Kapsama (%)")
    onerilen = "ML + AHP-SAW (önerilen)"
    cizgi = alt.Chart(egri).mark_line(point=True).encode(
        x=alt.X("Efor (%):Q", axis=alt.Axis(format=".0f")),
        y=alt.Y("Kapsama (%):Q", scale=alt.Scale(domain=[0, 100])),
        color=alt.Color("Strateji:N", sort=stratejiler, scale=alt.Scale(
            domain=stratejiler, range=["#9CA3AF", "#6B9BD1", "#E8A33D", "#7C9A6B", "#C2410C"])),
        strokeWidth=alt.condition(alt.datum.Strateji == onerilen, alt.value(4), alt.value(1.8)),
        tooltip=["Strateji:N", alt.Tooltip("Efor (%):Q", format=".1f"), alt.Tooltip("Kapsama (%):Q", format=".1f")],
    )
    dikey = alt.Chart(pd.DataFrame({"x": [efor]})).mark_rule(strokeDash=[5, 4], color="#14213D").encode(
        x=alt.X("x:Q", title="Efor (%)"))
    grafik_goster(cizgi + dikey, 400)

    st.subheader("Kritik ve internete açık varlıklardaki istismarlar")
    kk = IO[(IO.etiket == 1) & (IO.kritiklik >= 4) & (IO.aciklik == 3)]
    if kk.empty:
        st.info("Bu envanterde kritiklik ≥ 4 ve internete açık varlıkta istismar yok.")
    else:
        st.dataframe(tr_tablo(pd.DataFrame({"Ay": kk.anlik_goruntu.map(ay_etiketi), "CVE": kk.cve_id,
                                            "Varlık": kk.varlik, "CVSS": kk.cvss_skor, "EPSS": kk.epss_skor,
                                            "Karar": kk.karar}), {"CVSS": 1, "EPSS": 5}),
                     hide_index=True, **GENIS)
        st.caption(f"{(kk.karar == 'Hemen yamala').sum()} / {len(kk)} tanesi 'Hemen yamala' kategorisinde.")

# ----------------------------------------------------------------------
else:
    st.title("Hakkında")
    st.markdown("""
**Yazılım Zafiyetlerinde Bağlam Duyarlı Yama Önceliklendirme için Karar Destek Sistemi**

Ahmet Balcı, Doç. Dr. Cemal Aktürk · Gaziantep İslam Bilim ve Teknoloji Üniversitesi

**Veri kaynakları**
- **NVD (API 2.0):** CVSS v3.1 vektörü ve alt skorlar, CWE, üretici (CPE)
- **FIRST EPSS v3:** her anlık görüntü günündeki EPSS skoru ve yüzdeliği
- **CISA KEV:** etiket kaynağı (30 gün içinde kataloğa eklendi mi?)

**Yöntem**
1. *Aylık anlık görüntü:* her ayın 1'inde o gün KEV'de olmayan CVE'ler alınır; özellikler yalnızca o günün bilgisiyle üretilir.
2. *İstismar tahmini:* Gradient Boosting modeli (test ROC-AUC 0,875; EPSS 0,650; CVSS 0,743).
3. *Karar katmanı:* beş ölçüt AHP ile ağırlıklandırılır (CR = 0,004), SAW ile puanlanır. İsteğe bağlı olarak AHP ağırlıkları sayfasında birden fazla uzmanın yargıları geometrik ortalamayla birleştirilebilir (grup AHP); varsayılan bildirideki tek uzman yargılarıdır.
4. *Karar:* puanlar ay içinde sıralanır; ilk %1 Hemen yamala, sonraki %4 Bu hafta, sonraki %10 Planlı bakım, kalanı Kabul et ve izle. KEV'deki açıklar doğrudan Hemen yamala alır.

**Test dönemi:** Temmuz 2024 – Şubat 2025 · 1.422.323 CVE × ay gözlemi · 89 istismar

**Sınırlılıklar:** KEV yalnızca kamuya açık istismarları içerir; sanal kurum ve AHP yargıları tek değerlendiriciye aittir; üretici düzeyinde eşleme, kurumdaki sürümün gerçekten etkilenip etkilenmediğini ayırt etmez.
""")

# ======================================================================
# Sayfa değiştiyse içerik çizildikten sonra en üste kaydır
if SAYFA_DEGISTI:
    st.components.v1.html(
        f"<script>/* {sayfa} */ const d = window.parent.document; const yukari = () => "
        "(d.querySelector('[data-testid=\"stMain\"]') || d.querySelector('section.main'))"
        "?.scrollTo({top: 0}); [0, 200, 600].forEach(t => setTimeout(yukari, t));</script>",
        height=0)
