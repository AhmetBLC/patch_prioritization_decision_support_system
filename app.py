"""Yazılım Zafiyetleri için Bağlam Duyarlı Yama Önceliklendirme Karar Destek Sistemi.

Çalıştırma:  streamlit run app.py
"""
import re
from datetime import date

import numpy as np
import pandas as pd
import streamlit as st

from kds import karar as K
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
    io = is_ogeleri(env_key)
    if io.empty:
        return io
    return K.puanla(io, np.array(w_key), kapasite)


@st.cache_resource(show_spinner="Stratejiler karşılaştırılıyor…", max_entries=4)
def strateji_verisi(env_key: tuple, w_key: tuple) -> pd.DataFrame:
    return K.strateji_kolonlari(is_ogeleri(env_key), np.array(w_key))


@st.cache_data(show_spinner=False, max_entries=8)
def efor_egrisi(env_key: tuple, w_key: tuple) -> pd.DataFrame:
    st_ = strateji_verisi(env_key, w_key)
    eforlar = [0.5, 1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 20]
    rows = {}
    for ad, kol in K.STRATEJILER.items():
        rows[ad] = [K.kapsama(st_, kol, e / 100)[0] for e in eforlar]
    df = pd.DataFrame(rows, index=eforlar)
    df.index.name = "Efor (%)"
    return df


# ======================================================================
# Oturum durumu
PAIRS = [(i, j) for i in range(5) for j in range(i + 1, 5)]
OLCEK = [9, 8, 7, 6, 5, 4, 3, 2, 1, 1 / 2, 1 / 3, 1 / 4, 1 / 5, 1 / 6, 1 / 7, 1 / 8, 1 / 9]


def en_yakin_olcek(v: float) -> float:
    return min(OLCEK, key=lambda o: abs(np.log(o) - np.log(v)))


def ahp_varsayilan():
    for i, j in PAIRS:
        st.session_state[f"ahp_{i}_{j}"] = en_yakin_olcek(K.VARSAYILAN_AHP[i, j])
        st.session_state.pop(f"_ahp_{i}_{j}", None)


def ahp_kopyala(i, j):
    # Kaydırıcının değerini kalıcı anahtara taşır (sayfa değişince widget durumu silinir)
    st.session_state[f"ahp_{i}_{j}"] = st.session_state[f"_ahp_{i}_{j}"]


if "envanter" not in st.session_state:
    st.session_state.envanter = K.VARSAYILAN_ENVANTER.copy()
    st.session_state.env_surum = 0
if "ahp_0_1" not in st.session_state:
    ahp_varsayilan()
for k, v in zip(("kap_h", "kap_b", "kap_p"), K.VARSAYILAN_KAPASITE):
    st.session_state.setdefault(k, v)

A = K.matris_ust_ucgenden({(i, j): st.session_state[f"ahp_{i}_{j}"] for i, j in PAIRS})
W, LMAX, CI, CR = K.ahp(A)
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
        ["Genel bakış", "Karar listesi", "Açık detayı", "Yeni açık değerlendir", "Varlık envanteri",
         "AHP ağırlıkları", "Duyarlılık analizi", "Yöntem karşılaştırması", "Hakkında"],
        label_visibility="collapsed",
    )
    st.divider()
    ay = st.selectbox("Anlık görüntü (ayın 1'i)", AYLAR, index=len(AYLAR) - 1, format_func=ay_etiketi)
    with st.expander("Aylık yama kapasitesi", expanded=False):
        st.caption("İş öğelerinin yüzde kaçı her kategoriye girsin? Varsayılan toplam %15, "
                   "kurumların aylık ortalama kapatma oranına (%15,5) dayanır.")
        st.slider("Hemen yamala (%)", 0.5, 5.0, step=0.5, key="kap_h")
        st.slider("Bu hafta (%)", 1.0, 10.0, step=0.5, key="kap_b")
        st.slider("Planlı bakım (%)", 2.0, 30.0, step=1.0, key="kap_p")
    KAP = (st.session_state.kap_h, st.session_state.kap_b, st.session_state.kap_p)
    st.divider()
    st.caption("AHP ağırlıkları")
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
        "KDS puanı": df.skor.round(4),
        "İstismar olasılığı": df.ml_olasilik,
        "Olasılık yüzdeliği": (100 * df.olasilik_yuzdelik).round(2),
        "CVSS": df.cvss_skor,
        "EPSS": df.epss_skor,
        "Kritiklik": df.kritiklik,
        "Erişilebilirlik": df.aciklik,
        "Yama maliyeti": df.yama_maliyeti,
    })
    if geriye_donuk:
        t["30 gün içinde KEV'e girdi"] = np.where(df.etiket == 1, "Evet", "")
    return t.sort_values("Sıra")


TABLO_AYAR = {
    "İstismar olasılığı": st.column_config.NumberColumn(format="%.5f"),
    "Olasılık yüzdeliği": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%.1f"),
    "EPSS": st.column_config.NumberColumn(format="%.5f"),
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

    st.subheader("Bu ay en acil 15 iş öğesi")
    st.dataframe(karar_tablosu(IO_AY.nsmallest(15, "sira"), False), hide_index=True, **GENIS,
                 column_config=TABLO_AYAR)

    st.subheader("Varlıklara göre acil iş öğeleri")
    acil = IO_AY[IO_AY.karar.isin(["Hemen yamala", "Bu hafta"])]
    pivot = acil.pivot_table(index="varlik", columns="karar", values="cve_id", aggfunc="count", fill_value=0)
    pivot = pivot.reindex(columns=[k for k in ["Hemen yamala", "Bu hafta"] if k in pivot.columns])
    if not pivot.empty:
        st.bar_chart(pivot, horizontal=True, color=[KARAR_RENK[k] for k in pivot.columns], height=420)

    with st.expander("Geriye dönük doğrulama: bu ay sonradan istismar edilen açıklar hangi kararı almıştı?"):
        st.caption("Etiket: CVE, anlık görüntüden sonraki 30 gün içinde CISA KEV kataloğuna eklendi mi? "
                   "Bu bilgi karar anında bilinmez; sistemin geçmişte nasıl davrandığını göstermek için verilir.")
        pos = IO_AY[IO_AY.etiket == 1]
        if pos.empty:
            st.info("Bu ay envanterle eşleşen istismar yok.")
        else:
            st.dataframe(karar_tablosu(pos, True), hide_index=True, **GENIS, column_config=TABLO_AYAR)

# ----------------------------------------------------------------------
elif sayfa == "Karar listesi":
    st.title("Karar listesi")
    st.caption(f"{ay_etiketi(ay)} · {tam(len(IO_AY))} iş öğesi · puan ay içinde sıralanır, kapasiteye göre karara çevrilir.")
    c1, c2, c3 = st.columns([2, 3, 2])
    kararlar = c1.multiselect("Karar", K.KARARLAR, default=["Hemen yamala", "Bu hafta"])
    varliklar = c2.multiselect("Varlık", sorted(IO_AY.varlik.unique()))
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
    st.dataframe(tablo.head(GOSTER), hide_index=True, **GENIS, height=560, column_config=TABLO_AYAR)
    if len(tablo) > GOSTER:
        st.caption(f"İlk {GOSTER} satır gösteriliyor; tamamı için CSV indirin.")
    st.download_button("CSV olarak indir", tablo.to_csv(index=False).encode("utf-8-sig"),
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
    st.bar_chart(pd.DataFrame({"Katkı": kat.values}, index=kat.index), horizontal=True, color="#E8A33D", height=260)
    deger = [f"{r.ml_olasilik:.5f} (yüzdelik {100 * r.olasilik_yuzdelik:.2f})",
             f"{r.teknik_etki:.1f} / 6 (CVSS {r.cvss_skor})", f"{r.kritiklik} / 5", f"{r.aciklik} / 3", f"{r.yama_maliyeti} / 5"]
    st.dataframe(pd.DataFrame({"Ölçüt": K.KRITERLER, "Ham değer": deger, "Ağırlık": W.round(3),
                               "Katkı": kat.values.round(4)}), hide_index=True, **GENIS)
    st.markdown(f"**CVSS vektörü:** `{r.cvss_vektor}` · **CWE:** {r.cwe} · **Üretici:** {r.satici} · "
                f"**EPSS:** {r.epss_skor} · **Yayın:** {r.yayin_tarihi}")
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
        yayin = c2.date_input("Yayın tarihi", value=date.fromisoformat(ay))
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
        c[0].metric("CVSS temel skoru", cv["cvss_skor"])
        c[1].metric("Teknik etki alt skoru", cv["cvss_etki_alt"])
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
                c2.markdown(f"**{varlik}** · {neden}" + (f" · puan {skor} · sıra {sira}" if skor is not None else ""))
        st.caption("Not: EPSS yüzdeliği, seçilen aydaki EPSS dağılımından yaklaşık olarak hesaplanır.")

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
    st.dataframe(ozet.sort_values("İş öğesi", ascending=False), **GENIS)

    st.subheader("Üretici adı bul")
    q = st.text_input("Üretici ara (ör. 'fort', 'apache')", "")
    if q.strip():
        say = (cve[cve.anlik_goruntu == ay].satici.dropna().str.split(";").explode().value_counts())
        bul = say[say.index.str.contains(q.strip().lower(), regex=False)].head(30)
        st.dataframe(bul.rename("Bu aydaki CVE sayısı").rename_axis("Üretici"), **GENIS)

# ----------------------------------------------------------------------
elif sayfa == "AHP ağırlıkları":
    st.title("AHP ile ölçüt ağırlıkları")
    st.markdown("Her ölçüt çiftini Saaty ölçeğiyle karşılaştırın (1: eşit önemli, 3: biraz, 5: belirgin, "
                "7: çok, 9: kesinlikle daha önemli). Ağırlıklar özvektör yöntemiyle hesaplanır.")
    sol, sag = st.columns([3, 2])
    with sol:
        for i, j in PAIRS:
            st.select_slider(
                f"{K.KRITERLER[i]}  ↔  {K.KRITERLER[j]}",
                options=OLCEK,
                value=st.session_state[f"ahp_{i}_{j}"],
                key=f"_ahp_{i}_{j}",
                on_change=ahp_kopyala,
                args=(i, j),
                format_func=lambda v, i=i, j=j: "Eşit" if v == 1 else (
                    f"{K.KISA[i]} {v:g}×" if v > 1 else f"{K.KISA[j]} {1 / v:g}×"),
            )
        st.button("Bildirideki yargılara dön", on_click=ahp_varsayilan)
    with sag:
        st.subheader("Ağırlıklar")
        st.bar_chart(pd.DataFrame({"Ağırlık": W}, index=[f"{k} {a}" for k, a in zip(K.KISA, K.KRITERLER)]),
                     horizontal=True, color="#E8A33D", height=280)
        c = st.columns(3)
        c[0].metric("λmax", f"{LMAX:.3f}".replace(".", ","))
        c[1].metric("CI", f"{CI:.4f}".replace(".", ","))
        c[2].metric("CR", f"{CR:.4f}".replace(".", ","))
        if CR < 0.1:
            st.success("CR < 0,1: karşılaştırmalar tutarlı.")
        else:
            st.error("CR ≥ 0,1: karşılaştırmalar tutarsız. Yargıları gözden geçirin; ağırlıklar yine de uygulanıyor.")
        st.caption("Karşılaştırma matrisi")
        st.dataframe(pd.DataFrame(A, index=K.KISA, columns=K.KISA).round(3), **GENIS)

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
    st.bar_chart(ozet[["En yüksek karar değişimi %"]], horizontal=True, color="#6B9BD1", height=260)
    tablo = d.assign(**{"Ağırlık değişimi": d["Ağırlık değişimi"].map(lambda x: f"{x:+.0%}"),
                        "Spearman ρ": d["Spearman ρ"].round(3), "Kararı değişen %": d["Kararı değişen %"].round(2)})
    st.dataframe(tablo, hide_index=True, **GENIS)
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
        gecis = pd.crosstab(degisen.karar, degisen.yeni_karar)
        st.dataframe(gecis, **GENIS)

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
        k1, k2 = K.kapsama(stv, kol, efor / 100)
        satir.append((ad, round(k1, 1), round(k2, 1)))
    tab = pd.DataFrame(satir, columns=["Strateji", "Kapsama %", "Bağlam ağırlıklı kapsama %"]).set_index("Strateji")
    c1, c2 = st.columns([3, 2])
    c1.bar_chart(tab, horizontal=True, stack=False, height=320, color=["#6B9BD1", "#E8A33D"])
    c2.dataframe(tab, **GENIS)
    sh = (stv.epss_skor >= 0.088) & (stv.cvss_skor >= 7)
    s = stv[sh & (stv.etiket == 1)]
    st.caption(f"Shimizu ve Hashimoto kuralı (EPSS ≥ 0,088 ve CVSS ≥ 7): efor {yuzde(100 * sh.mean())}, kapsama "
               f"{yuzde(100 * len(s) / len(pos))}, bağlam ağırlıklı kapsama "
               f"{yuzde(100 * s.baglam_agirligi.sum() / pos.baglam_agirligi.sum())}.")
    st.subheader("Efor–kapsama eğrisi")
    st.line_chart(efor_egrisi(ENV_KEY, W_KEY), height=380, x_label="Efor (%)", y_label="Kapsama (%)")

    st.subheader("Kritik ve internete açık varlıklardaki istismarlar")
    kk = IO[(IO.etiket == 1) & (IO.kritiklik >= 4) & (IO.aciklik == 3)]
    if kk.empty:
        st.info("Bu envanterde kritiklik ≥ 4 ve internete açık varlıkta istismar yok.")
    else:
        st.dataframe(pd.DataFrame({"Ay": kk.anlik_goruntu.map(ay_etiketi), "CVE": kk.cve_id, "Varlık": kk.varlik,
                                   "CVSS": kk.cvss_skor, "EPSS": kk.epss_skor, "Karar": kk.karar}),
                     hide_index=True, **GENIS, column_config=TABLO_AYAR)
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
3. *Karar katmanı:* beş ölçüt AHP ile ağırlıklandırılır (CR = 0,004), SAW ile puanlanır.
4. *Karar:* puanlar ay içinde sıralanır; ilk %1 Hemen yamala, sonraki %4 Bu hafta, sonraki %10 Planlı bakım, kalanı Kabul et ve izle. KEV'deki açıklar doğrudan Hemen yamala alır.

**Test dönemi:** Temmuz 2024 – Şubat 2025 · 1.422.323 CVE × ay gözlemi · 89 istismar

**Sınırlılıklar:** KEV yalnızca kamuya açık istismarları içerir; sanal kurum ve AHP yargıları tek değerlendiriciye aittir; üretici düzeyinde eşleme, kurumdaki sürümün gerçekten etkilenip etkilenmediğini ayırt etmez.
""")
