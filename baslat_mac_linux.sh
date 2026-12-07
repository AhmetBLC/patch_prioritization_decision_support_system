#!/usr/bin/env bash
cd "$(dirname "$0")"
PY=python3
command -v python3 >/dev/null 2>&1 || PY=python
echo "Gerekli paketler kuruluyor (ilk seferde birkaç dakika sürebilir)..."
$PY -m pip install -r requirements.txt
echo "Uygulama başlatılıyor: http://localhost:8501"
$PY -m streamlit run app.py
