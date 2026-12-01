@echo off
setlocal
cd /d "%~dp0"

rem --- Localizar Python real ---
set "PY="
if exist "%LOCALAPPDATA%\Programs\Python\Python315\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python315\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY set "PY=python"

echo ============================================================
echo  Recompilando "VirusTotal portable cjdeacon.exe"
echo  (GUI + ayuda embebida)
echo ============================================================
echo.

%PY% -m pip install --disable-pip-version-check -r requirements.txt pyinstaller
if errorlevel 1 goto :fallo

rem Cerrar una instancia abierta para que no bloquee el exe
taskkill /IM "VirusTotal portable cjdeacon.exe" /F >nul 2>&1

%PY% -m PyInstaller --onefile --noconsole --name "VirusTotal portable cjdeacon" --add-data "AYUDA.html;." --version-file version_info.txt --clean --noconfirm vt_gui.py
if errorlevel 1 goto :fallo

copy /Y "dist\VirusTotal portable cjdeacon.exe" "VirusTotal portable cjdeacon.exe" >nul
echo.
echo OK: %~dp0VirusTotal portable cjdeacon.exe
echo.
pause
exit /b 0

:fallo
echo.
echo ERROR: no se pudo compilar. Revisa los mensajes anteriores.
echo.
pause
exit /b 1
