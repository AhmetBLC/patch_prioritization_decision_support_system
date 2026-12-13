"""Her sayfayı sahte streamlit ile çalıştırır. Kullanım: python duman_testi.py <proje klasörü>"""
import importlib
import os
import runpy
import sys
import time
import traceback

PROJE = os.path.abspath(sys.argv[1])
ARAC = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [PROJE, ARAC]
os.chdir(PROJE)

SAYFALAR = ["Genel bakış", "Karar listesi", "Açık detayı", "Yeni açık değerlendir", "Tarama dosyası yükle", "Canlı veri", "Varlık envanteri",
            "AHP ağırlıkları", "Duyarlılık analizi", "Yöntem karşılaştırması", "Hakkında"]
sonuc = []
st = None
# Önce bütün sayfalar varsayılan (tek uzman) ayarla, sonra iki sayfa çok uzmanlı (grup) AHP ile çalışır
CALISMALAR = [(s, False) for s in SAYFALAR] + [("AHP ağırlıkları", True), ("Genel bakış", True)]
for sayfa, grup in CALISMALAR:
    os.environ["SAYFA"] = sayfa
    if st is None:
        st = importlib.import_module("sahte_streamlit")
        sys.modules["streamlit"] = st
    st.SAYFA = sayfa
    st.session_state["ahp_grup"] = grup
    st.session_state["sayfa"] = sayfa
    st.LOG.clear()
    t = time.time()
    try:
        runpy.run_path(os.path.join(PROJE, "app.py"), run_name="__main__")
        durum = "tamam"
    except st.StopException as e:
        durum = f"durdu ({e})"
    except Exception:
        durum = "HATA\n" + traceback.format_exc()
    hatalar = [x for x in st.LOG if x[0] in ("error", "warning")]
    sonuc.append((sayfa + (" [grup AHP]" if grup else ""), durum, round(time.time() - t, 1), len(st.LOG), hatalar[:3]))
for s in sonuc:
    print(s[0], "|", s[1], "|", s[2], "sn |", s[3], "çağrı", "|", s[4] if s[4] else "")
