# VirusTotal portable 

![Ventana principal de VirusTotal portable cjdeacon](captura.png)

*Interfaz principal: selección de archivos, opciones de análisis, progreso, resultados y botón de actualización.*

## Resumen

**VirusTotal portable cjdeacon** es una aplicación portable para Windows que revisa archivos y
carpetas usando la **API oficial v3 de VirusTotal**. No necesita instalación ni Python: es un
único `.exe` que puedes llevar en un USB a cualquier PC con Windows 10/11 de 64 bits e internet.

Funciona con un criterio **privado por defecto**: calcula el hash SHA-256 de cada archivo y solo
pregunta a VirusTotal si ya conoce ese hash. **No envía el archivo**. Si el usuario lo autoriza
expresamente marcando la opción de subida, los archivos desconocidos sí se envían para su análisis.

## Descargas

**[⬇ Descargar VirusTotal portable cjdeacon.exe (v2.0.0, 14,8 MB)](https://github.com/csjdeacon/VirusTotal-Portable/releases/download/v2.0.0/VirusTotal.portable.cjdeacon.exe)**

| Archivo | Versión | Tamaño | Descarga |
| --- | --- | --- | --- |
| `VirusTotal.portable.cjdeacon.exe` | v2.0.0 | 14,8 MB | [Descargar](https://github.com/csjdeacon/VirusTotal-Portable/releases/download/v2.0.0/VirusTotal.portable.cjdeacon.exe) |

Todas las versiones están disponibles en
[Releases](https://github.com/csjdeacon/VirusTotal-Portable/releases). El ejecutable no necesita
instalación ni Python; solo Windows 10/11 de 64 bits e internet.

## Qué hace

- Selecciona archivos individuales o carpetas completas, con opción de incluir subcarpetas.
- Filtra por extensiones (por ejemplo, `.exe,.dll,.docm`) para no gastar cuota en archivos irrelevantes.
- Consulta por hash SHA-256 y, solo si se activa la opción, sube archivos que VirusTotal aún no conoce.
- Respeta los límites de la API: 4 peticiones por minuto y 500 por día, con pausa automática entre consultas.
- Guarda una caché local de 7 días para repetir análisis sin consumir peticiones innecesarias.
- Clasifica cada resultado (ALTO, MEDIO, PRECAUCION, BAJO u OTRO) y ofrece recomendaciones de actuación.
- Genera reportes en **HTML**, **JSON** y **CSV** en `Documentos\VirusTotal portable cjdeacon - reportes`.
- Incluye ayuda integrada con precauciones, interpretación de resultados y solución de problemas.
- Comprueba y puede instalar actualizaciones automáticamente desde GitHub Releases.

## Privacidad y precauciones

- La clave API se guarda solo en el PC del usuario, en
  `%APPDATA%\VirusTotal portable cjdeacon\config.json`, y **no viaja dentro del exe**.
- En modo privado, VirusTotal recibe únicamente el hash SHA-256; aun así, esa consulta es visible
  para VirusTotal. No analices datos personales ni información confidencial.
- Al subir un archivo, este queda disponible para la comunidad y los fabricantes de antivirus.
  La aplicación pide confirmación antes de hacerlo.
- Un resultado limpio no garantiza que un archivo sea seguro; los falsos positivos y negativos existen.

## Uso rápido

Copia el `.exe` donde quieras y ábrelo con doble clic:

1. Pega tu clave API (gratis en <https://www.virustotal.com/gui/my-apikey>) y pulsa **Guardar**.
2. Añade archivos o carpetas con los botones correspondientes.
3. Ajusta las opciones y pulsa **Analizar**.
4. Consulta el botón **Ayuda y límites** para ver precauciones y límites del plan gratuito.
5. Usa **Ver reporte HTML** para abrir el informe detallado.

## Actualizaciones

El botón **Buscar actualizaciones** consulta este repositorio. Si hay una versión nueva, descarga
el `.exe` de la release, cierra la aplicación, sustituye el ejecutable y la vuelve a abrir.

Para publicar una versión nueva basta con subir una etiqueta `vX.Y.Z`: el workflow
`.github/workflows/release.yml` compila el exe, sincroniza el número de versión y publica la release.

## Desarrollo

```cmd
pip install -r requirements.txt pyinstaller
compilar.cmd
```

`compilar.cmd` genera `dist\VirusTotal portable cjdeacon.exe` y actualiza la copia en la raíz.
El código fuente está en `vt_scan.py` (lógica de API y reportes) y `vt_gui.py` (interfaz y actualizador).

## Enlaces

- [Documentación de la API v3 de VirusTotal](https://docs.virustotal.com/reference/overview)
- [Obtener clave API](https://www.virustotal.com/gui/my-apikey)
- [Manual completo en español](LEEME.md)

VirusTotal es una marca de Google. Esta herramienta no está afiliada oficialmente a VirusTotal.
