"""Streamlit kurulu olmayan ortamda app.py'yi duman testinden geçirmek için sahte modül.
Her çağrıyı kaydeder; widget'lar varsayılan değerlerini döndürür."""
import os
import sys
import types
import datetime

import pandas as pd

__version__ = "1.50.0"
LOG = []
SAYFA = os.environ.get("SAYFA", "Genel bakış")
FORM_GONDER = os.environ.get("FORM", "1") == "1"


class StopException(Exception):
    pass


class _State(dict):
    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError:
            raise AttributeError(k)

    def __setattr__(self, k, v):
        self[k] = v


session_state = _State()


def _kayit(ad, *a, **k):
    LOG.append((ad, a, k))


def _cache(*da, **dk):
    if da and callable(da[0]) and not dk:
        f = da[0]
        memo = {}

        def g(*a):
            if a not in memo:
                memo[a] = f(*a)
            return memo[a]
        return g
    return _cache


cache_resource = _cache
cache_data = _cache


class _Ctx:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def __getattr__(self, ad):
        return globals()[ad]


def set_page_config(**k): _kayit("set_page_config", **k)
def markdown(*a, **k): _kayit("markdown", *a)
def title(*a, **k): _kayit("title", *a)
def subheader(*a, **k): _kayit("subheader", *a)
def caption(*a, **k): _kayit("caption", *a)
def write(*a, **k): _kayit("write", *a)
def divider(): pass
def info(*a, **k): _kayit("info", *a)
def success(*a, **k): _kayit("success", *a)
def warning(*a, **k): _kayit("warning", *a)
def error(*a, **k): _kayit("error", *a)
def rerun(): raise StopException("rerun")
def stop(): raise StopException("stop")


def metric(label, value, delta=None, **k):
    assert isinstance(value, (str, int, float)), value
    _kayit("metric", label, value, delta)


def dataframe(data, **k):
    if hasattr(data, "to_html") and hasattr(data, "data"):  # pandas Styler: biçimlemeyi gerçekten çalıştır
        data.to_html()
        data = data.data
    assert isinstance(data, (pd.DataFrame, pd.Series)), type(data)
    for anahtar in k:
        assert anahtar in {"hide_index", "use_container_width", "width", "height", "column_config"}, anahtar
    if "column_config" in k and isinstance(data, pd.DataFrame):
        for c in k["column_config"]:
            pass
    _kayit("dataframe", data.shape)


def _grafik(ad):
    def f(data, **k):
        assert isinstance(data, pd.DataFrame), type(data)
        if "color" in k and isinstance(k["color"], list):
            assert len(k["color"]) == data.shape[1], (k["color"], data.columns)
        _kayit(ad, data.shape, k)
    return f


bar_chart = _grafik("bar_chart")
line_chart = _grafik("line_chart")


def altair_chart(chart, **k):
    chart.to_dict()  # şemayı doğrular; hatalı grafik burada hata verir
    _kayit("altair_chart", k)


components = types.SimpleNamespace(v1=types.SimpleNamespace(html=lambda *a, **k: _kayit("html", *a)))


def radio(label, options, key=None, **k):
    # Sayfa menüsü iki radyodan oluşur; seçili sayfa session_state["sayfa"]'dan okunur
    if key is not None and key in session_state:
        return session_state[key]
    return options[0]


def selectbox(label, options, index=0, **k):
    options = list(options)
    assert options, label
    return options[index]


def multiselect(label, options, default=None, **k):
    return list(default or [])


def slider(label, min_value=None, max_value=None, value=None, step=None, key=None, **k):
    if key is not None:
        return session_state[key]
    return value


def select_slider(label, options, value=None, key=None, on_change=None, args=(), format_func=str, **k):
    for o in options:
        format_func(o)
    if key is not None and key in session_state:
        return session_state[key]
    assert value in options, (label, value)
    if key is not None:
        session_state[key] = value
    return value


def text_input(label, value="", **k): return value


class _Ilerleme:
    def progress(self, *a, **k): pass
    def empty(self): pass


def progress(*a, **k): return _Ilerleme()
def file_uploader(label, **k): return None  # yüklenen dosya yok: sayfa örnek dosyayı kullanır
def number_input(label, min_value=None, max_value=None, value=None, **k): return value
def date_input(label, value=None, **k): return value
def checkbox(label, value=False, **k): return value
def toggle(label, value=False, **k): return value


def button(label, on_click=None, **k):
    return False


def form_submit_button(label, **k): return FORM_GONDER
def download_button(label, data, **k):
    if callable(data):  # tembel indirme: dosyayı gerçekten üretip boyutuna bak
        data = data()
    assert len(data) > 0, label
    _kayit("download", label, len(data))
def link_button(label, url, **k): _kayit("link", url)


def data_editor(data, **k):
    assert isinstance(data, pd.DataFrame)
    return data.copy()


def columns(spec, **k):
    n = spec if isinstance(spec, int) else len(spec)
    return [_Ctx() for _ in range(n)]


def expander(*a, **k): return _Ctx()
def form(*a, **k): return _Ctx()
def tabs(labels): return [_Ctx() for _ in labels]


sidebar = _Ctx()


class _CC:
    def __getattr__(self, ad):
        def f(*a, **k):
            return (ad, a, k)
        return f


column_config = _CC()
