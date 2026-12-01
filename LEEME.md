# VirusTotal portable cjdeacon — escáner de archivos con VirusTotal (API v3)

Herramienta de Windows que analiza **archivos o carpetas concretas** usando la
**API oficial de VirusTotal**. No automatiza la página web (eso va contra los términos de
servicio y se rompe con cada cambio del sitio).

Incluye dos formas de uso:
- **Interfaz gráfica** (`VirusTotal portable cjdeacon.exe`): selecciona archivos/carpetas con botones. Es la opción recomendada.
- **Línea de comandos** (`vt_scan.py`): para scripts o automatizaciones puntuales.

---

## 1. Qué hace y qué no hace

**Hace:**
- Calcula el SHA-256 de cada archivo y consulta el informe existente en VirusTotal.
- Si el archivo aún no está en VirusTotal, puede subirlo **solo si tú lo autorizas** con `--upload`.
- Muestra los conteos de motores (maliciosos, sospechosos, inofensivos, no detectados…).
- Clasifica el riesgo y **sugiere acciones concretas**.
- Genera reportes **HTML, JSON y CSV**.
- Guarda una caché local para no repetir consultas (ahorra cuota diaria).
- Respeta el límite de la API gratuita (4 peticiones/min → 15 s entre peticiones).
- Incluye una **interfaz gráfica** con botones para elegir archivos o carpetas y ver el progreso.
- Trae un **archivo de ayuda embebido en el `.exe`** con precauciones y límites diarios.

**No hace:**
- No es un antivirus en tiempo real ni sustituye a Windows Defender.
- No limpia ni borra nada automáticamente: solo informa y recomienda.
- No escanea todo el disco "a ciegas" (malgasta cuota y expone archivos personales).

---

## 2. Avisos importantes (léelos antes de usar)

1. **Uso personal.** La API pública es para uso individual/investigación, no comercial.
2. **Privacidad.** Todo indicador enviado o consultado se añade al dataset de VirusTotal y
   queda accesible para la comunidad. **No subas ni consultes hashes de archivos con datos
   personales, contraseñas, documentos confidenciales ni información identificable.**
   Por defecto el programa **nunca sube archivos**: solo consulta por hash.
3. **Falsos positivos y negativos.** Un resultado es una pista, no una verdad absoluta.
   Confirma siempre con otra fuente antes de borrar nada.
4. **Límites del plan gratuito:** 4 peticiones/minuto y 500 peticiones/día. Archivos de
   hasta 32 MB se suben con `POST /files`; de 32 MB a 650 MB usa `GET /files/upload_url`.

---

## 3. Cómo obtener tu clave API (gratis)

1. Entra en <https://www.virustotal.com/gui/join-us> y crea una cuenta (o inicia sesión).
2. Abre <https://www.virustotal.com/gui/my-apikey> (estando logueado).
3. Copia el valor de **API key**. Guárdalo como un secreto: quien lo tenga puede usar tu cuota.
4. Elige una de estas formas de pasársela al programa:

   - Variable de entorno (recomendado):
     ```cmd
     setx VT_API_KEY "tu_clave_aqui"
     ```
     (cierra y vuelve a abrir la terminal después).
   - Parámetro: `--api-key tu_clave_aqui`.
   - Fichero `config.json` (ya existe en esta carpeta: ábrelo y rellena `api_key`).

---

## 4. Instalación

**En este equipo ya se ha instalado Python 3.15.2** (con `pip` y el launcher `py`) en:

```
%LOCALAPPDATA%\Programs\Python\Python315\python.exe
```

Instala las dependencias (solo hace falta una vez):

```cmd
cd /d "%~dp0"
py -3 -m pip install -r requirements.txt
```

> Si una terminal **ya abierta** sigue resolviendo `python` al alias de Microsoft Store
> (error *"El proceso no tiene una identidad del paquete"*), cierra y vuelve a abrir la
> terminal. También puedes usar siempre la ruta completa:
> ```cmd
> "%LOCALAPPDATA%\Programs\Python\Python315\python.exe" -m pip install -r requirements.txt
> ```
> El archivo `escanear-descargas.cmd` ya detecta automáticamente ese Python real.
>
> Nota: Python 3.12 dejó de recibir instaladores binarios en python.org (solo fuentes),
> por eso se instaló la rama 3.15. El script funciona con Python 3.10 o superior.

---

## 5. Configuración

Copia `config.example.json` a `config.json` y ajusta lo que quieras. Opciones principales:

| Clave | Significado | Por defecto |
|---|---|---|
| `api_key` | Clave API (mejor usar `VT_API_KEY`) | `""` |
| `delay` | Segundos mínimos entre peticiones | `15` |
| `poll_interval` | Segundos entre comprobaciones de estado | `15` |
| `max_wait` | Espera máxima por análisis (s) | `180` |
| `upload` | Permitir subir archivos desconocidos | `false` |
| `max_size_mb` | Tamaño máximo por archivo | `650` |
| `extensions` | Extensiones a incluir (`[]` = todas) | `[]` |
| `exclude_dirs` | Nombres de carpeta a ignorar | ver ejemplo |
| `output_dir` | Carpeta de reportes | `reportes` |
| `formats` | `html`, `json`, `csv` | los tres |
| `cache_days` | Días de validez de la caché (`0` la desactiva) | `7` |

La línea de comandos siempre prevalece sobre `config.json`.

---

## 6. Uso

### Ver qué archivos se analizarían (sin llamar a la API)
```cmd
py -3 vt_scan.py --folder "%USERPROFILE%\Descargas" --recursive --dry-run
```

### Analizar un archivo puntual (modo privado: solo hash)
```cmd
py -3 vt_scan.py --file "C:\Descargas\setup.exe"
```

### Analizar varios archivos
```cmd
py -3 vt_scan.py --file "archivo1.exe" --file "archivo2.dll"
```

### Analizar una carpeta, solo ciertas extensiones
```cmd
py -3 vt_scan.py --folder "%USERPROFILE%\Descargas" --recursive --extensions exe,dll,ps1,js,zip
```

### Permitir subir los archivos que VirusTotal aún no conoce
```cmd
py -3 vt_scan.py --folder "%USERPROFILE%\Descargas" --recursive --upload --yes
```
> `--upload` muestra una advertencia y pide confirmación. `--yes` la omite
> (útil para scripts). Si no pasas `--upload`, los archivos desconocidos aparecen
> como `sin_reporte` con la sugerencia de volver a ejecutar con ese flag.

### Opciones útiles
| Opción | Descripción |
|---|---|
| `--hash-only` | Fuerza el modo privado (anula `--upload` de la config). |
| `--api-key KEY` | Clave API explícita. |
| `--delay 20` | Más conservador si la API responde 429. |
| `--cache-days 0` | Desactiva la caché. |
| `--formats html,json` | Elige formatos de salida. |
| `--quiet` | Solo errores. |
| `--config ruta.json` | Usar otro fichero de configuración. |
| `-h` | Ayuda completa. |

### Atajos listos para usar
- **Recomendado:** doble clic en `VirusTotal portable cjdeacon.exe` para usar la interfaz gráfica.
- `escanear-descargas.cmd` analiza tu carpeta Descargas desde la línea de comandos y abre el reporte HTML.

---

## 7. Reportes

Se guardan en `reportes/` con marca de tiempo, p. ej.:

- `reporte_vt_20261117_143000.html` → visor legible con resumen, tabla, detecciones por
  motor y recomendaciones.
- `reporte_vt_20261117_143000.json` → datos completos para procesarlos.
- `reporte_vt_20261117_143000.csv` → resumen para Excel (incluye BOM UTF-8).

La caché se guarda en `.vt_cache.json` junto al script. Bórrala si quieres forzar consultas.

---

## 8. Interpretar el resultado y qué hacer

| Clasificación | Significado | Acción sugerida |
|---|---|---|
| **ALTO** | 5+ motores maliciosos | No ejecutar, poner en cuarentena, escanear el equipo, investigar el origen. |
| **MEDIO** | 1–4 motores maliciosos | Verificar firma y procedencia; segunda opinión antes de fiarse. |
| **PRECAUCION** | Motores "sospechosos" | Revisar, comprobar origen, volver a consultar en unos días. |
| **BAJO** | 0 detecciones | Probablemente limpio; mantener el sistema actualizado. |
| **sin_reporte** | VirusTotal no lo conoce | Usar `--upload` solo si no es información sensible. |

El informe HTML incluye una lista de pasos concretos para cada caso. Ante un positivo real,
un orden sensato sería: **aislar → no ejecutar → escanear con Defender/otro antivirus →
identificar la familia de malware → restaurar desde copia si hizo falta → cambiar
credenciales si pudo haber robo de datos.**

Para una revisión de todo el equipo, complementa con herramientas locales
(`MpCmdRun.exe -Scan -ScanType 2` de Windows Defender, o ClamAV), que no envían tus datos
a terceros.

---

## 9. Interfaz gráfica y ejecutable (ya incluidos)

### Ejecutar la GUI

Doble clic en:

```
C:\Users\Sobremesa\Documents\Proyecto predeterminado\vt-scanner\VirusTotal portable cjdeacon.exe
```

(También hay una copia en `dist\VirusTotal portable cjdeacon.exe`.) No necesita Python ni instalación: es un
ejecutable de un solo archivo (~15 MB).

### Llevarlo a otro PC

Copia **únicamente** `VirusTotal portable cjdeacon.exe` a cualquier Windows 10/11 de 64 bits con
internet. No hace falta copiar esta carpeta ni instalar Python.

1. Doble clic en el exe.
2. Pega tu clave API (gratis) y pulsa **Guardar clave**.
3. Añade archivos/carpetas y pulsa **Analizar**.

La clave se guarda en `%APPDATA%\VirusTotal portable cjdeacon\config.json` de ese PC; no viaja
con el exe. Los reportes se crean en `Documentos\VirusTotal portable cjdeacon - reportes`.
La ayuda (precauciones y límites diarios) ya va dentro del exe, en el botón **Ayuda y límites**.

**Flujo en la ventana:**
1. Pega tu API key y pulsa **Guardar clave** (se guarda en `%APPDATA%\VirusTotal portable cjdeacon\config.json`).
2. **Añadir archivos...** o **Añadir carpeta...** (marca «Incluir subcarpetas» si procede).
3. Deja desmarcada la casilla de subida para el **modo privado**; márcala solo si aceptas enviar
   archivos a VirusTotal (aparece un aviso rojo y se pide confirmación).
4. Pulsa **Analizar**. Los resultados van apareciendo en la tabla con código de color.
5. **Ver reporte HTML** abre el informe detallado en tu navegador.

Los reportes se guardan en `Documentos\VirusTotal portable cjdeacon - reportes`.

### Ayuda integrada

El botón **Ayuda y límites** abre `AYUDA.html`, que va **dentro del ejecutable**. Contiene:

- Precauciones de privacidad y uso (no subir datos personales, falsos positivos, uso personal).
- **Límites diarios del plan gratuito:** 4 peticiones/minuto, 500 peticiones/día,
  hasta 32 MB por subida directa y 650 MB máximo vía endpoint de archivo grande.
- Explicación de cuántas peticiones consume cada archivo, cómo ahorrar cuota con la caché,
  interpretación de resultados y solución de problemas.

También puedes abrir el archivo directamente desde la carpeta del proyecto (`AYUDA.html`).

### Actualizaciones automáticas (GitHub)

- El botón **Buscar actualizaciones** (en la cabecera de la ventana) consulta la última
  *release* publicada en **`https://github.com/csjdeacon/VirusTotal-Portable`**.
- Si hay una versión más reciente, se ofrece **descargar e instalar** el nuevo `.exe`
  automáticamente: la app se cierra, el instalador temporal sustituye el ejecutable y
  vuelve a abrirse ya actualizado.
- Si ya estás al día o aún no hay releases, simplemente lo indica.
- La clave API no se incluye en el `.exe`, así que tras actualizar tendrás que volver a
  guardarla si el perfil de usuario se ha borrado; normalmente se conserva.

### Publicar una versión nueva en GitHub

El repositorio incluye `.github\workflows\release.yml`. Para publicar:

1. Sube el código a `https://github.com/csjdeacon/VirusTotal-Portable`.
   **No subas `config.json`**: contiene tu clave API real. Ya está excluido por `.gitignore`;
   en su lugar se sube `config.example.json`. Tampoco hace falta subir el `.exe`, lo genera
   GitHub Actions.
2. Crea y sube una etiqueta con el número de versión, por ejemplo:

   ```
   git tag v2.0.0
   git push origin v2.0.0
   ```

3. GitHub Actions compila el `.exe`, ajusta la versión automáticamente desde la etiqueta y lo
   publica como *release* con el ejecutable adjunto.

Cuando un usuario abra una versión anterior y pulse **Buscar actualizaciones**, verá la nueva
release y podrá instalarla con un clic. Hasta que exista la primera release, el botón indica
amablemente que aún no hay versiones publicadas.

### Recompilar el ejecutable

Si modificas el código, ejecuta `compilar.cmd`. Vuelve a generar `dist\VirusTotal portable cjdeacon.exe` y
actualiza la copia `VirusTotal portable cjdeacon.exe`. Comando equivalente:

```cmd
py -3 -m PyInstaller --onefile --noconsole --name "VirusTotal portable cjdeacon" --add-data "AYUDA.html;." --version-file version_info.txt --clean --noconfirm vt_gui.py
```

> Para comprobar una compilación sin abrir la ventana: `VirusTotal portable cjdeacon.exe --selftest` escribe el
> diagnóstico en `%TEMP%\vt-portable-cjdeacon-selftest.txt`.

---

## 10. Solución de problemas

- **"La API key no es válida (401/403)"** → cópiala de nuevo desde
  <https://www.virustotal.com/gui/my-apikey> y asegúrate de no tener espacios.
- **HTTP 429 / "Límite de peticiones"** → aumenta `--delay` a 20–30 s y no superes
  500 peticiones al día (recuerda que sondear el estado también cuenta).
- **"sin_reporte" en todos los archivos** → es normal si no usas `--upload`. El modo
  privado solo encuentra archivos que ya alguien envió a VirusTotal.
- **Error al subir archivos grandes** → el plan gratuito admite hasta 650 MB; el
  programa usa automáticamente el endpoint de subida grande por encima de 32 MB.
- **La consola muestra caracteres raros** → ejecuta `chcp 65001` antes de lanzar el script.
- **La ventana GUI muestra un error** → el detalle se guarda en `%TEMP%\vt-portable-cjdeacon-error.txt`.
- **El botón «Ayuda y límites» no abre nada** → comprueba que el `.exe` sea la versión compilada
  con `--add-data "AYUDA.html;."` (recompila con `compilar.cmd`).

---

### Referencias oficiales
- Resumen de la API v3: <https://docs.virustotal.com/reference/overview>
- Subir un archivo: <https://docs.virustotal.com/reference/files-scan>
- Límites de la API pública: <https://docs.virustotal.com/reference/public-vs-premium-api>
- Tu clave API: <https://www.virustotal.com/gui/my-apikey>
