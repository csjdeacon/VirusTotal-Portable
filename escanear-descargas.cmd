@echo off
setlocal
cd /d "%~dp0"

rem --- Localizar un Python real (evita el alias roto de Microsoft Store) ---
set "PY="
if exist "%LOCALAPPDATA%\Programs\Python\Python315\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python315\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if not defined PY (
    where py >nul 2>nul
    if not errorlevel 1 set "PY=py -3"
)
if not defined PY set "PY=python"

set "RUTA=%USERPROFILE%\Descargas"

echo ============================================================
echo  VirusTotal portable cjdeacon - Escaneo de Descargas (solo hash, SIN subir nada)
echo  Ruta: %RUTA%
echo  Python: %PY%
echo ============================================================
echo.

%PY% vt_scan.py --folder "%RUTA%" --recursive --extensions exe,dll,ps1,js,vbs,zip,rar,7z,docm,xlsm,scr,msi

echo.
echo Abriendo el ultimo reporte HTML...
for /f "delims=" %%f in ('dir /b /o-d "reportes\reporte_vt_*.html" 2^>nul') do (
    start "" "reportes\%%f"
    goto :done
)
:done
endlocal
pause
