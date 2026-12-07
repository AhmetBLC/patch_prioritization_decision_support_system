"""Seçilen ayın karar özetini Excel ve PDF raporu olarak üretir.

Raporlar karar anındaki bilgiyle hazırlanır: geriye dönük etiket ("30 gün içinde KEV'e girdi")
rapora KONMAZ, çünkü karar anında bilinmez.
"""
import io
from datetime import date
from pathlib import Path

import pandas as pd

from . import karar as K

KARAR_RENK = {"Hemen yamala": "9A3412", "Bu hafta": "E8A33D", "Planlı bakım": "6B9BD1", "Kabul et ve izle": "B8B2A6"}
AY_ADI = ["Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran", "Temmuz", "Ağustos", "Eylül", "Ekim", "Kasım", "Aralık"]


# ----------------------------------------------------------------------
# Türkçe sayı biçimi
def tam(n) -> str:
    return f"{int(n):,}".replace(",", ".")


def ondalik(x: float, basamak: int = 3) -> str:
    return f"{x:.{basamak}f}".replace(".", ",")


def yuzde(x: float, basamak: int = 1) -> str:
    return f"%{x:.{basamak}f}".replace(".", ",")


def ay_etiketi(s: str) -> str:
    y, m, _ = s.split("-")
    return f"{AY_ADI[int(m) - 1]} {y}"


# ----------------------------------------------------------------------
def rapor_verisi(io_ay: pd.DataFrame, cve_sayisi: int, ay: str, w, cr: float, kapasite, ahp_modu: str,
                 gorunum: str | None = None, baslik: str | None = None) -> dict:
    """Excel ve PDF'in ortak girdisi. io_ay: seçilen ayın puanlanmış iş öğeleri.
    gorunum / baslik: canlı veri gibi ayın 1'i olmayan anlık görüntüler için (varsayılan: aylık)."""
    say = io_ay.karar.value_counts()
    acil = io_ay[io_ay.karar != "Kabul et ve izle"].sort_values("sira")
    liste = pd.DataFrame({
        "Sıra": acil.sira.astype(int),
        "CVE": acil.cve_id,
        "Varlık": acil.varlik,
        "Karar": acil.karar,
        "SSVC": acil.karar.map(K.SSVC),
        "KDS puanı": acil.skor.round(4),
        "İstismar olasılığı": acil.ml_olasilik.round(5),
        "Olasılık yüzdeliği (%)": (100 * acil.olasilik_yuzdelik).round(2),
        "CVSS": acil.cvss_skor,
        "EPSS": acil.epss_skor,
        "Kritiklik": acil.kritiklik,
        "Erişilebilirlik": acil.aciklik,
        "Yama maliyeti": acil.yama_maliyeti,
    })
    varlik = (io_ay.groupby(["varlik", "karar"]).size().unstack(fill_value=0)
              .reindex(columns=K.KARARLAR, fill_value=0))
    varlik.insert(0, "İş öğesi", varlik.sum(axis=1))
    varlik = varlik.sort_values(["Hemen yamala", "Bu hafta", "İş öğesi"], ascending=False)
    varlik = varlik.rename_axis("Varlık").reset_index()
    varlik.columns.name = None
    agirlik = pd.DataFrame({"Kod": K.KISA, "Ölçüt": K.KRITERLER, "Ağırlık": [round(float(x), 3) for x in w],
                            "Yön": ["Fayda" if y == 1 else "Maliyet" for y in K.YON]})
    return {
        "ay": ay,
        "ay_adi": ay_etiketi(ay),
        "gorunum": gorunum or f"{ay_etiketi(ay)} (ayın 1'i)",
        "baslik": baslik or f"Aylık karar raporu: {ay_etiketi(ay)}",
        "tarih": date.today().strftime("%d.%m.%Y"),
        "cve_sayisi": int(cve_sayisi),
        "is_ogesi": len(io_ay),
        "varlik_sayisi": io_ay.varlik.nunique(),
        "kararlar": {k: int(say.get(k, 0)) for k in K.KARARLAR},
        "kapasite": tuple(kapasite),
        "cr": float(cr),
        "ahp_modu": ahp_modu,
        "liste": liste,
        "varlik": varlik,
        "agirlik": agirlik,
    }


# ----------------------------------------------------------------------
# Excel
def excel_raporu(r: dict) -> bytes:
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    h, b, p = r["kapasite"]
    ozet = [
        ("Rapor", "Yazılım zafiyetleri için yama önceliklendirme KDS: aylık karar raporu"),
        ("Rapor tarihi", r["tarih"]),
        ("Anlık görüntü", r["gorunum"]),
        ("Değerlendirilen CVE", r["cve_sayisi"]),
        ("İş öğesi (CVE × varlık)", r["is_ogesi"]),
        ("Eşleşen varlık", r["varlik_sayisi"]),
        ("AHP", r["ahp_modu"]),
        ("AHP tutarlılık oranı (CR)", round(r["cr"], 4)),
        ("Kapasite (Hemen / Bu hafta / Planlı)", f"%{h:g} / %{b:g} / %{p:g}".replace(".", ",")),
        ("", ""),
        ("Karar", "İş öğesi"),
        *[(f"{k} ({K.SSVC[k]})", n) for k, n in r["kararlar"].items()],
        ("", ""),
        ("Not", "Karar listesi sayfasında 'Kabul et ve izle' dışındaki iş öğeleri vardır. "
                "Tam liste uygulamadaki Karar listesi sayfasından CSV olarak indirilebilir."),
    ]
    tablolar = {
        "Özet": pd.DataFrame(ozet, columns=["Bilgi", "Değer"]),
        "Karar listesi": r["liste"],
        "Varlık özeti": r["varlik"],
        "AHP ağırlıkları": r["agirlik"],
    }
    bicim = {"KDS puanı": "0.0000", "İstismar olasılığı": "0.00000", "Olasılık yüzdeliği (%)": "0.00",
             "CVSS": "0.0", "EPSS": "0.00000", "Ağırlık": "0.000", "İş öğesi": "#,##0",
             "Hemen yamala": "#,##0", "Bu hafta": "#,##0", "Planlı bakım": "#,##0", "Kabul et ve izle": "#,##0"}
    baslik_dolgu = PatternFill("solid", fgColor="14213D")
    tampon = io.BytesIO()
    with pd.ExcelWriter(tampon, engine="openpyxl") as yazici:
        for ad, df in tablolar.items():
            df.to_excel(yazici, sheet_name=ad, index=False)
            ws = yazici.sheets[ad]
            for hucre in ws[1]:
                hucre.font = Font(bold=True, color="FFFFFF")
                hucre.fill = baslik_dolgu
                hucre.alignment = Alignment(vertical="center", wrap_text=True)
            ws.freeze_panes = "A2"
            for j, sutun in enumerate(df.columns, start=1):
                harf = get_column_letter(j)
                uzunluk = max([len(str(sutun))] + [len(str(v)) for v in df[sutun].head(200)])
                ws.column_dimensions[harf].width = min(max(10, uzunluk + 2), 70)
                if sutun in bicim:
                    for hucre in ws[harf][1:]:
                        hucre.number_format = bicim[sutun]
            if ad == "Karar listesi" and len(df):
                ws.auto_filter.ref = ws.dimensions
                kj = list(df.columns).index("Karar") + 1
                for hucre in ws[get_column_letter(kj)][1:]:
                    renk = KARAR_RENK.get(hucre.value)
                    if renk:
                        hucre.fill = PatternFill("solid", fgColor=renk)
                        hucre.font = Font(bold=True, color="FFFFFF" if hucre.value == "Hemen yamala" else "1B1B1B")
            if ad == "Özet":
                ws["A1"].font = ws["B1"].font = Font(bold=True, color="FFFFFF")
                for satir in ws.iter_rows(min_row=2):
                    if satir[0].value == "Karar":
                        satir[0].font = satir[1].font = Font(bold=True)
                    if satir[0].value and str(satir[0].value).split(" (")[0] in KARAR_RENK:
                        k = str(satir[0].value).split(" (")[0]
                        satir[0].fill = PatternFill("solid", fgColor=KARAR_RENK[k])
                        satir[0].font = Font(bold=True, color="FFFFFF" if k == "Hemen yamala" else "1B1B1B")
                    if isinstance(satir[1].value, int):
                        satir[1].number_format = "#,##0"
                    satir[1].alignment = Alignment(wrap_text=True, horizontal="left")
                ws.column_dimensions["B"].width = 70
    return tampon.getvalue()


# ----------------------------------------------------------------------
# PDF
FONT_ADAYLARI = [
    ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
    ("C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/segoeuib.ttf"),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
    ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
]
TR_LATIN = str.maketrans("şŞğĞıİ−×↔→↓·", "sSgGiI-x->v.")


def _hex(renk: str):
    return tuple(int(renk[i:i + 2], 16) for i in (0, 2, 4))


def pdf_raporu(r: dict, acil_sayisi: int = 15) -> bytes:
    from fpdf import FPDF
    from fpdf.fonts import FontFace

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(True, margin=15)
    font = next(((n, b) for n, b in FONT_ADAYLARI if Path(n).exists() and Path(b).exists()), None)
    if font:
        pdf.add_font("TR", "", font[0])
        pdf.add_font("TR", "B", font[1])
        aile, metin = "TR", (lambda s: str(s))
    else:  # Türkçe destekli font yoksa harfler sadeleştirilir
        aile, metin = "Helvetica", (lambda s: str(s).translate(TR_LATIN))

    lacivert, gri = _hex("14213D"), (110, 110, 110)

    def yaz(s, boyut=10, kalin=False, renk=lacivert, h=5.5, hiza="L"):
        pdf.set_font(aile, "B" if kalin else "", boyut)
        pdf.set_text_color(*renk)
        pdf.multi_cell(0, h, metin(s), align=hiza, new_x="LMARGIN", new_y="NEXT")

    def tablo(basliklar, satirlar, genislik, hizalar, boyut=8.5, renkli_sutun=None):
        pdf.set_font(aile, "", boyut)
        pdf.set_text_color(*lacivert)
        pdf.set_fill_color(246, 244, 239)  # önceki kutuların dolgu rengi tabloya taşınmasın
        baslik_stili = FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=lacivert)
        with pdf.table(col_widths=genislik, text_align=hizalar, headings_style=baslik_stili,
                       line_height=1.45 * boyut / 2.8, borders_layout="HORIZONTAL_LINES",
                       cell_fill_color=(246, 244, 239), cell_fill_mode="ROWS") as t:
            satir = t.row()
            for b in basliklar:
                satir.cell(metin(b))
            for s in satirlar:
                satir = t.row()
                for j, deger in enumerate(s):
                    if renkli_sutun is not None and j == renkli_sutun and deger in KARAR_RENK:
                        stil = FontFace(emphasis="BOLD", fill_color=_hex(KARAR_RENK[deger]),
                                        color=(255, 255, 255) if deger == "Hemen yamala" else (27, 27, 27))
                        satir.cell(metin(deger), style=stil)
                    else:
                        satir.cell(metin(deger))

    pdf.add_page()
    pdf.set_margins(15, 15, 15)
    # Başlık
    yaz("Yama Önceliklendirme KDS", 9, renk=gri)
    yaz(r["baslik"], 18, kalin=True, h=9)
    h, b, p = r["kapasite"]
    yaz(f"Rapor tarihi {r['tarih']} · Anlık görüntü {r['gorunum']} · AHP: {r['ahp_modu']} "
        f"(CR = {ondalik(r['cr'], 4)}) · Kapasite: Hemen %{ondalik(h, 1)}, Bu hafta %{ondalik(b, 1)}, "
        f"Planlı %{ondalik(p, 1)}", 8.5, renk=gri, h=4.5)
    pdf.ln(3)

    # Özet sayılar
    yaz(f"{tam(r['cve_sayisi'])} CVE değerlendirildi; kurumun {r['varlik_sayisi']} varlığıyla eşleşerek "
        f"{tam(r['is_ogesi'])} iş öğesi (CVE × varlık) oluştu. Kararların dağılımı:", 10)
    pdf.ln(1.5)
    kutu_g, kutu_y = (pdf.w - 30 - 9) / 4, 18
    x0, y0 = pdf.get_x(), pdf.get_y()
    for i, (k, n) in enumerate(r["kararlar"].items()):
        x = x0 + i * (kutu_g + 3)
        pdf.set_fill_color(*_hex(KARAR_RENK[k]))
        pdf.rect(x, y0, kutu_g, kutu_y, style="F")
        yazi = (255, 255, 255) if k == "Hemen yamala" else (27, 27, 27)
        pdf.set_text_color(*yazi)
        pdf.set_xy(x + 2, y0 + 2)
        pdf.set_font(aile, "B", 8.5)
        pdf.cell(kutu_g - 4, 4, metin(f"{k} ({K.SSVC[k]})"))
        pdf.set_xy(x + 2, y0 + 7.5)
        pdf.set_font(aile, "B", 15)
        pdf.cell(kutu_g - 4, 8, metin(f"{tam(n)}  ({yuzde(100 * n / max(r['is_ogesi'], 1))})"))
    pdf.set_xy(x0, y0 + kutu_y + 5)

    # En acil iş öğeleri
    yaz(f"En acil {acil_sayisi} iş öğesi", 12, kalin=True, h=7)
    ilk = r["liste"].head(acil_sayisi)
    tablo(["Sıra", "CVE", "Varlık", "Karar", "KDS puanı", "İstismar ol.", "CVSS", "EPSS"],
          [(tam(s.Sıra), s.CVE, s.Varlık, s.Karar, ondalik(s["KDS puanı"], 4), ondalik(s["İstismar olasılığı"], 4),
            "" if pd.isna(s.CVSS) else ondalik(s.CVSS, 1), "" if pd.isna(s.EPSS) else ondalik(s.EPSS, 4))
           for _, s in ilk.iterrows()],
          (9, 27, 46, 24, 16, 17, 10, 14), ("RIGHT", "LEFT", "LEFT", "LEFT", "RIGHT", "RIGHT", "RIGHT", "RIGHT"),
          renkli_sutun=3)
    pdf.ln(4)

    # Varlıklara göre
    yaz("Varlıklara göre kararlar", 12, kalin=True, h=7)
    v = r["varlik"]
    tablo(["Varlık", "İş öğesi", "Hemen yamala", "Bu hafta", "Planlı bakım", "Kabul et ve izle"],
          [(s.Varlık, tam(s["İş öğesi"]), tam(s["Hemen yamala"]), tam(s["Bu hafta"]), tam(s["Planlı bakım"]),
            tam(s["Kabul et ve izle"])) for _, s in v.iterrows()],
          (58, 22, 24, 20, 22, 24), ("LEFT", "RIGHT", "RIGHT", "RIGHT", "RIGHT", "RIGHT"))
    pdf.ln(4)

    # Ağırlıklar
    yaz("Ölçüt ağırlıkları (AHP)", 12, kalin=True, h=7)
    a = r["agirlik"]
    tablo(["Kod", "Ölçüt", "Ağırlık", "Yön"],
          [(s.Kod, s.Ölçüt, ondalik(s.Ağırlık, 3), s.Yön) for _, s in a.iterrows()],
          (14, 70, 22, 24), ("LEFT", "LEFT", "RIGHT", "LEFT"))
    pdf.ln(4)

    yaz("Yöntem: Her CVE için 30 gün içinde istismar edilme olasılığı Gradient Boosting modeliyle tahmin edilir "
        "(NVD, FIRST EPSS, CISA KEV verisi). Bu olasılığın ay içindeki yüzdeliği; CVSS teknik etkisi, varlık "
        "kritikliği, ağ erişilebilirliği ve yama maliyetiyle AHP ağırlıklı SAW yöntemiyle birleştirilir. Puanlar ay "
        "içinde sıralanır ve kapasiteye göre dört karara çevrilir. Bu rapor bir karar desteğidir; son karar "
        "güvenlik ekibine aittir.", 8, renk=gri, h=4)
    return bytes(pdf.output())
