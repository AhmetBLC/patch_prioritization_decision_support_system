@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=python
where python >nul 2>nul || set PY=py
echo Gerekli paketler kuruluyor (ilk seferde birkac dakika surebilir)...
%PY% -m pip install -r requirements.txt
echo.
echo Uygulama baslatiliyor. Tarayici kendiliginden acilmazsa http://localhost:8501 adresine gidin.
echo Kapatmak icin bu pencerede Ctrl+C'ye basin.
%PY% -m streamlit run app.py
pause
