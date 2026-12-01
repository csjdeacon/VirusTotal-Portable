#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vt_scan.py - Escáner de archivos/carpetas usando la API v3 de VirusTotal.

No automatiza la web: usa exclusivamente la API oficial con tu clave personal.
Por defecto SOLO consulta por hash (no sube nada). Para subir archivos
desconocidos hay que pasar --upload de forma explícita.

Ejemplos:
  python vt_scan.py --file "C:\\Descargas\\setup.exe"
  python vt_scan.py --file "archivo1.exe" --file "archivo2.dll"
  python vt_scan.py --folder "C:\\Descargas" --recursive --upload
  python vt_scan.py --folder "C:\\Descargas" --extensions exe,dll,ps1,js --dry-run
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import os
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    import requests
except ImportError:
    print(
        "ERROR: falta la librería 'requests'.\n"
        "Instálala con:  pip install -r requirements.txt",
        file=sys.stderr,
    )
    sys.exit(2)

# Evitar errores de codificación en la consola de Windows.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


API_BASE = "https://www.virustotal.com/api/v3"
SMALL_FILE_LIMIT = 32 * 1024 * 1024      # POST /files
MAX_FILE_LIMIT = 650 * 1024 * 1024       # GET /files/upload_url
CHUNK_SIZE = 1024 * 1024

DEFAULT_CONFIG: dict[str, Any] = {
    "api_key": "",
    "delay": 15,               # 4 peticiones/minuto => 15 s entre peticiones
    "poll_interval": 15,
    "max_wait": 180,
    "output_dir": "reportes",
    "formats": ["html", "json", "csv"],
    "upload": False,
    "max_size_mb": 650,
    "extensions": [],
    "exclude_dirs": ["node_modules", ".git", "__pycache__", "$Recycle.Bin", "System Volume Information"],
    "cache_days": 7,
    "quiet": False,
}


# --------------------------------------------------------------------------- #
# Utilidades
# --------------------------------------------------------------------------- #

def human_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(CHUNK_SIZE), b""):
            digest.update(block)
    return digest.hexdigest()


def epoch_to_iso(value: Any) -> str:
    if isinstance(value, (int, float)) and value > 0:
        try:
            return datetime.fromtimestamp(value, timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return str(value)
    return str(value or "")


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def log(message: str, quiet: bool = False) -> None:
    if not quiet:
        print(message, flush=True)


# --------------------------------------------------------------------------- #
# Configuración y argumentos
# --------------------------------------------------------------------------- #

def config_path_from(argv: list[str] | None) -> Path:
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", default=str(Path(__file__).with_name("config.json")))
    known, _ = pre.parse_known_args(argv)
    return Path(known.config).expanduser()


def load_config(path: Path) -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if path.exists():
        try:
            user_cfg = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(user_cfg, dict):
                for key, value in user_cfg.items():
                    if key in cfg:
                        cfg[key] = value
        except (OSError, json.JSONDecodeError) as exc:
            print(f"AVISO: no se pudo leer {path}: {exc}", file=sys.stderr)
    elif path.name == "config.json":
        print("AVISO: no existe config.json; se usan los valores por defecto.", file=sys.stderr)
    return cfg


def parse_args(argv: list[str] | None, cfg: dict[str, Any]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Escanea archivos/carpetas con la API oficial de VirusTotal (v3).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  %(prog)s --file "C:\\Descargas\\setup.exe"
  %(prog)s --folder "C:\\Descargas" --recursive --upload --yes
  %(prog)s --folder "C:\\Descargas" --extensions exe,dll,ps1,js --dry-run
  %(prog)s --hash-only --folder "D:\\Portables" --recursive

Privacidad:
  Sin --upload el programa SOLO consulta por hash SHA-256; nunca envía el archivo.
  Con --upload, los archivos no conocidos se envían a VirusTotal y quedan
  accesibles para la comunidad. No subas datos personales o confidenciales.
""",
    )
    parser.add_argument("--file", action="append", default=[], metavar="RUTA",
                        help="Archivo a analizar (se puede repetir).")
    parser.add_argument("--folder", action="append", default=[], metavar="RUTA",
                        help="Carpeta a analizar (se puede repetir).")
    parser.add_argument("--recursive", action="store_true",
                        help="Incluir subcarpetas al usar --folder.")
    parser.add_argument("--extensions", default=",".join(cfg.get("extensions") or []),
                        metavar="LISTA",
                        help="Solo estos extensiones, p. ej. exe,dll,ps1,js,zip (vacío = todas).")
    parser.add_argument("--exclude-dirs", default=",".join(cfg.get("exclude_dirs") or []),
                        metavar="LISTA", help="Nombres de carpeta a ignorar.")
    parser.add_argument("--max-size-mb", type=float, default=cfg.get("max_size_mb", 650),
                        help="Tamaño máximo por archivo en MB (por defecto 650).")

    parser.add_argument("--api-key", default=cfg.get("api_key", ""),
                        help="Clave API (o variable de entorno VT_API_KEY, o config.json).")
    parser.add_argument("--delay", type=float, default=cfg.get("delay", 15),
                        help="Segundos mínimos entre peticiones (por defecto 15).")
    parser.add_argument("--poll-interval", type=float, default=cfg.get("poll_interval", 15),
                        help="Segundos entre comprobaciones de estado (por defecto 15).")
    parser.add_argument("--max-wait", type=float, default=cfg.get("max_wait", 180),
                        help="Tiempo máximo de espera por análisis en segundos (por defecto 180).")

    parser.add_argument("--upload", dest="upload", action="store_true",
                        default=bool(cfg.get("upload", False)),
                        help="Permitir subir a VirusTotal los archivos sin reporte previo.")
    parser.add_argument("--hash-only", dest="upload", action="store_false",
                        help="Nunca subir archivos (modo privado; es el comportamiento por defecto).")
    parser.add_argument("--yes", action="store_true",
                        help="No pedir confirmación antes de subir archivos.")

    parser.add_argument("--output-dir", default=cfg.get("output_dir", "reportes"),
                        help="Carpeta donde guardar los reportes.")
    parser.add_argument("--formats", default=",".join(cfg.get("formats") or ["html", "json", "csv"]),
                        help="Formatos de reporte: html,json,csv (separados por coma).")
    parser.add_argument("--cache-days", type=float, default=cfg.get("cache_days", 7),
                        help="Días de validez de la caché local (0 = desactivada).")
    parser.add_argument("--dry-run", action="store_true",
                        help="Mostrar los archivos que se analizarían, sin llamar a la API.")
    parser.add_argument("--quiet", action="store_true", default=bool(cfg.get("quiet", False)),
                        help="Mostrar solo errores.")

    return parser.parse_args(argv)


def split_list(value: str | list[str] | tuple[str, ...] | None) -> list[str]:
    """Acepta una cadena separada por comas o una lista de cadenas."""
    if not value:
        return []
    if isinstance(value, str):
        items = value.split(",")
    else:
        items = [str(item) for item in value]
    return [item.strip().lower() for item in items if item and item.strip()]


# --------------------------------------------------------------------------- #
# Cliente de la API
# --------------------------------------------------------------------------- #

class VTError(Exception):
    pass


class VTNotFound(VTError):
    pass


class VTAuthError(VTError):
    pass


class VTRateLimited(VTError):
    pass


class RateLimiter:
    """Garantiza un intervalo mínimo entre peticiones (límite de 4/min)."""

    def __init__(self, delay: float):
        self.delay = max(0.0, float(delay))
        self._last = 0.0

    def wait(self) -> None:
        if self._last:
            remaining = self.delay - (time.monotonic() - self._last)
            if remaining > 0:
                time.sleep(remaining)
        self._last = time.monotonic()


class VTClient:
    def __init__(self, api_key: str, limiter: RateLimiter):
        self.session = requests.Session()
        self.session.headers.update({
            "x-apikey": api_key,
            "User-Agent": "VirusTotal-portable-cjdeacon/1.0 (API v3)",
            "Accept": "application/json",
        })
        self.limiter = limiter
        self.timeout = 40
        self.max_retries = 3

    def _request(self, method: str, url: str, **kwargs: Any) -> dict[str, Any]:
        for attempt in range(self.max_retries + 1):
            self.limiter.wait()
            try:
                response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            except requests.RequestException as exc:
                if attempt >= self.max_retries:
                    raise VTError(f"Error de red: {exc}") from exc
                time.sleep(2 ** attempt)
                continue

            if response.status_code in (401, 403):
                raise VTAuthError(
                    "La API key no es válida o no tiene permisos (HTTP "
                    f"{response.status_code}). Revisa tu clave en "
                    "https://www.virustotal.com/gui/my-apikey"
                )
            if response.status_code == 404:
                raise VTNotFound()
            if response.status_code == 429:
                if attempt >= self.max_retries:
                    raise VTRateLimited("Límite de peticiones superado (HTTP 429).")
                time.sleep(60)
                continue
            if response.status_code >= 500:
                if attempt >= self.max_retries:
                    raise VTError(f"Error del servidor de VirusTotal (HTTP {response.status_code}).")
                time.sleep(2 ** attempt)
                continue
            if not response.ok:
                raise VTError(
                    f"Error HTTP {response.status_code}: {response.text[:300]}"
                )
            try:
                return response.json()
            except ValueError as exc:
                raise VTError("La respuesta de la API no es JSON válido.") from exc
        raise VTError("No se pudo completar la petición.")

    def get_file_report(self, sha256: str) -> dict[str, Any]:
        data = self._request("GET", f"{API_BASE}/files/{sha256}")
        return data.get("data", {}).get("attributes", {})

    def upload_file(self, path: Path) -> str:
        size = path.stat().st_size
        if size <= SMALL_FILE_LIMIT:
            with path.open("rb") as fh:
                data = self._request(
                    "POST", f"{API_BASE}/files",
                    files={"file": (path.name, fh, "application/octet-stream")},
                )
        else:
            # La URL devuelta está firmada: NO le enviamos la API key.
            url_data = self._request("GET", f"{API_BASE}/files/upload_url")
            upload_url = url_data.get("data", "")
            if not upload_url.startswith("https://"):
                raise VTError("La API no devolvió una URL de subida válida.")
            self.limiter.wait()
            try:
                with path.open("rb") as fh:
                    response = requests.post(
                        upload_url,
                        files={"file": (path.name, fh, "application/octet-stream")},
                        timeout=max(self.timeout, 180),
                    )
            except requests.RequestException as exc:
                raise VTError(f"Error de red al subir el archivo: {exc}") from exc
            if not response.ok:
                raise VTError(
                    f"Error al subir el archivo grande: HTTP {response.status_code} "
                    f"{response.text[:300]}"
                )
            try:
                data = response.json()
            except ValueError as exc:
                raise VTError("Respuesta inválida tras la subida del archivo.") from exc
        analysis_id = data.get("data", {}).get("id", "")
        if not analysis_id:
            raise VTError("La API no devolvió un ID de análisis.")
        return analysis_id

    def get_analysis(self, analysis_id: str) -> dict[str, Any]:
        data = self._request("GET", f"{API_BASE}/analyses/{analysis_id}")
        return data.get("data", {}).get("attributes", {})

    def wait_for_analysis(self, analysis_id: str, poll_interval: float,
                          max_wait: float) -> dict[str, Any]:
        deadline = time.monotonic() + max_wait
        while True:
            attributes = self.get_analysis(analysis_id)
            status = attributes.get("status")
            if status == "completed":
                return attributes
            if status in ("queued", "in-progress"):
                if time.monotonic() >= deadline:
                    raise VTError(
                        "El análisis sigue en cola tras el tiempo de espera. "
                        "Vuelve a ejecutar el programa más tarde."
                    )
                time.sleep(max(1.0, poll_interval))
                continue
            raise VTError(f"Estado de análisis desconocido: {status!r}")


# --------------------------------------------------------------------------- #
# Resultados y evaluación
# --------------------------------------------------------------------------- #

@dataclass
class ScanResult:
    path: str
    name: str
    size: int
    sha256: str
    status: str                      # analizado | sin_reporte | error | omitido
    source: str = ""                 # cache | hash | upload
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    timeout: int = 0
    failure: int = 0
    type_unsupported: int = 0
    detections: list[dict[str, str]] = field(default_factory=list)
    severity: str = "OTRO"
    risk_label: str = ""
    suggestions: list[str] = field(default_factory=list)
    permalink: str = ""
    scan_date: str = ""
    analyzed_at: str = ""
    error: str = ""


def build_detections(results_map: dict[str, Any]) -> list[dict[str, str]]:
    detections: list[dict[str, str]] = []
    for engine, info in (results_map or {}).items():
        if not isinstance(info, dict):
            continue
        category = info.get("category", "")
        if category not in ("malicious", "suspicious"):
            continue
        detections.append({
            "motor": str(info.get("engine_name") or engine),
            "categoria": category,
            "deteccion": str(info.get("result") or ""),
            "version": str(info.get("engine_version") or ""),
            "actualizado": str(info.get("engine_update") or ""),
        })
    detections.sort(key=lambda item: (item["categoria"] != "malicious", item["motor"].lower()))
    return detections


def evaluate(stats: dict[str, Any], detections: list[dict[str, str]]) -> tuple[str, str, list[str]]:
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    failure = int(stats.get("failure") or 0)
    unsupported = int(stats.get("type-unsupported") or 0)

    if malicious >= 5:
        severity, label = "ALTO", "Amenaza muy probable"
    elif malicious >= 1:
        severity, label = "MEDIO", "Amenaza posible"
    elif suspicious >= 1:
        severity, label = "PRECAUCION", "Requiere revisión"
    else:
        severity, label = "BAJO", "Sin detecciones"

    suggestions: list[str] = []
    if severity == "ALTO":
        suggestions += [
            "No ejecutes ni abras el archivo y ponlo en cuarentena de inmediato.",
            "Busca de dónde vino (descarga, correo, USB) y elimina esa fuente.",
            "Identifica el nombre de detección que aparece abajo y búscalo para saber qué familia de malware es.",
            "Escanea el equipo con Windows Defender a pantalla completa (o tu antivirus) y con una segunda opinión local.",
        ]
        if failure or unsupported:
            suggestions.append("Algunos motores no pudieron analizarlo; no concluyas que es inofensivo.")
        suggestions += [
            "Si llegó a ejecutarse, revisa procesos/inicio automático y restaura desde una copia limpia.",
            "Si pudo robar credenciales, cambia las contraseñas desde otro equipo limpio.",
        ]
    elif severity == "MEDIO":
        suggestions += [
            "No lo ejecutes hasta verificar su procedencia y firma digital.",
            "Revisa qué motores lo marcan como malicioso y con qué nombre (ver tabla inferior).",
            "Compara el resultado con un análisis local (Windows Defender/ClamAV) antes de decidir.",
            "Si es un archivo legítimo poco común, confirma su hash en la web del fabricante.",
        ]
    elif severity == "PRECAUCION":
        suggestions += [
            "No hay detecciones maliciosas, pero varios motores lo consideran sospechoso.",
            "Comprueba la firma digital y que la descarga provenga de un sitio oficial.",
            "Vigila el archivo y vuelve a consultarlo en unos días por si cambia la reputación.",
        ]
    else:
        suggestions += [
            "Ningún motor lo detectó en el momento del análisis.",
            "Recuerda que ningún antivirus detecta el 100% de las amenazas: mantén el sistema actualizado.",
        ]
        if failure or unsupported:
            suggestions.append("Algunos motores no pudieron analizarlo; la ausencia de detección es menos fiable.")

    if detections:
        suggestions.append(
            "Los falsos positivos existen: confirma con otra fuente antes de borrar nada definitivamente."
        )
    return severity, label, suggestions


# --------------------------------------------------------------------------- #
# Caché local
# --------------------------------------------------------------------------- #

class Cache:
    def __init__(self, path: Path, days: float):
        self.path = path
        self.ttl = timedelta(days=days) if days > 0 else None
        self.data: dict[str, Any] = {}
        if self.ttl is not None and path.exists():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    self.data = loaded
            except (OSError, json.JSONDecodeError):
                self.data = {}

    def get(self, key: str) -> dict[str, Any] | None:
        if self.ttl is None:
            return None
        entry = self.data.get(key)
        if not isinstance(entry, dict):
            return None
        try:
            cached_at = datetime.fromisoformat(entry["cached_at"])
        except (KeyError, ValueError, TypeError):
            return None
        if datetime.now(timezone.utc) - cached_at > self.ttl:
            return None
        result = entry.get("result")
        return result if isinstance(result, dict) else None

    def set(self, key: str, result: dict[str, Any]) -> None:
        if self.ttl is None:
            return
        self.data[key] = {
            "cached_at": datetime.now(timezone.utc).isoformat(),
            "result": result,
        }

    def save(self) -> None:
        if self.ttl is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(
                json.dumps(self.data, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError as exc:
            print(f"AVISO: no se pudo guardar la caché: {exc}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# Descubrimiento de archivos
# --------------------------------------------------------------------------- #

def collect_files(args: argparse.Namespace) -> list[Path]:
    extensions = set(split_list(args.extensions))
    excluded = set(split_list(args.exclude_dirs))
    max_bytes = int(args.max_size_mb * 1024 * 1024)
    seen: set[str] = set()
    files: list[Path] = []

    for raw in list(args.file) + list(args.folder):
        path = Path(raw).expanduser()
        if path.is_file():
            candidates = [path]
        elif path.is_dir():
            pattern = "**/*" if args.recursive else "*"
            candidates = [item for item in path.glob(pattern) if item.is_file()]
        else:
            print(f"AVISO: ruta no encontrada: {path}", file=sys.stderr)
            continue

        for candidate in candidates:
            if excluded.intersection(part.lower() for part in candidate.parts[:-1]):
                continue
            if extensions and candidate.suffix.lower().lstrip(".") not in extensions:
                continue
            try:
                size = candidate.stat().st_size
            except OSError as exc:
                print(f"AVISO: no se puede leer {candidate}: {exc}", file=sys.stderr)
                continue
            if size > max_bytes:
                continue
            if size == 0:
                continue
            try:
                resolved = str(candidate.resolve())
            except OSError:
                resolved = str(candidate)
            if resolved in seen:
                continue
            seen.add(resolved)
            files.append(candidate)

    return sorted(files, key=lambda item: str(item).lower())


# --------------------------------------------------------------------------- #
# Reportes
# --------------------------------------------------------------------------- #

BADGE_CLASS = {
    "ALTO": "b-alto",
    "MEDIO": "b-medio",
    "PRECAUCION": "b-precaucion",
    "BAJO": "b-bajo",
    "OTRO": "b-otro",
}


def render_html(results: list[ScanResult], generated_at: str, mode: str) -> str:
    esc = html.escape
    counts = {"ALTO": 0, "MEDIO": 0, "PRECAUCION": 0, "BAJO": 0, "OTRO": 0}
    for result in results:
        counts[result.severity if result.severity in counts else "OTRO"] += 1

    out: list[str] = []
    out.append("<!doctype html>")
    out.append('<html lang="es"><head><meta charset="utf-8">')
    out.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    out.append("<title>Reporte de análisis - VirusTotal</title>")
    out.append("<style>")
    out.append("""
    body{font-family:"Segoe UI",Arial,sans-serif;margin:0;background:#f4f6f8;color:#222}
    .wrap{max-width:1120px;margin:0 auto;padding:24px}
    h1{font-size:24px;margin:0 0 4px}
    h2{font-size:16px;margin:0;padding:12px 16px;background:#f0f3f6;border-bottom:1px solid #e3e6e9;word-break:break-all}
    .muted{color:#667;font-size:13px}
    .cards{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}
    .card{background:#fff;border-radius:8px;padding:14px 18px;box-shadow:0 1px 3px #0002;min-width:125px}
    .card b{display:block;font-size:22px;margin-top:4px}
    .card span{font-size:12px;color:#667}
    .alto{color:#b00020}.medio{color:#c05600}.precaucion{color:#8a6d00}.bajo{color:#1b7f3a}.otro{color:#455}
    table{width:100%;border-collapse:collapse;background:#fff;font-size:13px}
    th,td{padding:8px 10px;border-bottom:1px solid #e3e6e9;text-align:left;vertical-align:top}
    th{background:#eef1f4}
    .file{margin:18px 0;background:#fff;border-radius:8px;box-shadow:0 1px 3px #0002;overflow:hidden}
    .body{padding:12px 16px}
    .badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600}
    .b-alto{background:#fde7ea;color:#b00020}.b-medio{background:#fff0e0;color:#c05600}
    .b-precaucion{background:#fff8dc;color:#8a6d00}.b-bajo{background:#e6f4ea;color:#1b7f3a}
    .b-otro{background:#eceff1;color:#455}
    ul{margin:6px 0 0 18px;padding:0}
    .aviso{background:#fff8e1;border-left:4px solid #f9a825;padding:10px 14px;margin:14px 0;font-size:13px}
    .error{background:#fde7ea;border-left:4px solid #b00020;padding:10px 14px;font-size:13px}
    code{font-size:12px;word-break:break-all}
    a{color:#1565c0}
    .kv{font-size:13px;line-height:1.7}
    """)
    out.append("</style></head><body><div class='wrap'>")
    out.append("<h1>Reporte de análisis &mdash; VirusTotal</h1>")
    out.append(
        f"<div class='muted'>Generado: {esc(generated_at)} &nbsp;|&nbsp; "
        f"Archivos: {len(results)} &nbsp;|&nbsp; Modo: {esc(mode)}</div>"
    )
    out.append(
        "<div class='aviso'><b>Aviso importante:</b> VirusTotal comparte los archivos e "
        "indicadores enviados con la comunidad y con fabricantes de antivirus. No envíes "
        "información personal o confidencial. Los resultados pueden incluir falsos positivos: "
        "no elimines archivos definitivamente sin verificarlos antes.</div>"
    )
    out.append("<div class='cards'>")
    for key, label in (
        ("ALTO", "Riesgo alto"),
        ("MEDIO", "Riesgo medio"),
        ("PRECAUCION", "Precaución"),
        ("BAJO", "Sin detecciones"),
        ("OTRO", "Sin reporte / error"),
    ):
        cls = BADGE_CLASS[key].replace("b-", "")
        out.append(
            f"<div class='card'><span>{label}</span><b class='{cls}'>{counts[key]}</b></div>"
        )
    out.append("</div>")

    out.append(
        "<table><thead><tr><th>Archivo</th><th>Tamaño</th><th>SHA-256</th><th>Estado</th>"
        "<th>Mal.</th><th>Sosp.</th><th>Riesgo</th><th>Enlace</th></tr></thead><tbody>"
    )
    for result in results:
        badge = BADGE_CLASS.get(result.severity, "b-otro")
        link = (
            f"<a href='{esc(result.permalink)}' target='_blank' rel='noopener'>Ver en VT</a>"
            if result.permalink else "-"
        )
        out.append(
            "<tr>"
            f"<td>{esc(result.name)}</td>"
            f"<td>{esc(human_size(result.size))}</td>"
            f"<td><code>{esc(result.sha256[:16])}...</code></td>"
            f"<td>{esc(result.status)}</td>"
            f"<td>{result.malicious}</td>"
            f"<td>{result.suspicious}</td>"
            f"<td><span class='badge {badge}'>{esc(result.severity)}</span></td>"
            f"<td>{link}</td>"
            "</tr>"
        )
    out.append("</tbody></table>")

    for result in results:
        badge = BADGE_CLASS.get(result.severity, "b-otro")
        out.append("<div class='file'>")
        out.append(f"<h2>{esc(result.name)}</h2>")
        out.append("<div class='body'>")
        out.append(
            "<div class='kv'>"
            f"<b>Ruta:</b> <code>{esc(result.path)}</code><br>"
            f"<b>SHA-256:</b> <code>{esc(result.sha256)}</code><br>"
            f"<b>Tamaño:</b> {esc(human_size(result.size))} &nbsp;|&nbsp; "
            f"<b>Origen del dato:</b> {esc(result.source or '-')} &nbsp;|&nbsp; "
            f"<b>Fecha del análisis:</b> {esc(result.scan_date or '-')}"
            "</div>"
        )
        out.append(
            f"<p><span class='badge {badge}'>{esc(result.severity)}</span> "
            f"<b>{esc(result.risk_label or result.status)}</b></p>"
        )
        out.append(
            "<div class='kv'>"
            f"Maliciosos: <b>{result.malicious}</b> &nbsp;|&nbsp; "
            f"Sospechosos: <b>{result.suspicious}</b> &nbsp;|&nbsp; "
            f"Inofensivos: {result.harmless} &nbsp;|&nbsp; "
            f"No detectados: {result.undetected} &nbsp;|&nbsp; "
            f"Errores: {result.failure} &nbsp;|&nbsp; "
            f"No soportados: {result.type_unsupported}"
            "</div>"
        )
        if result.error:
            out.append(f"<div class='error'><b>Incidente:</b> {esc(result.error)}</div>")
        if result.suggestions:
            out.append("<p><b>Qué hacer:</b></p><ul>")
            for suggestion in result.suggestions:
                out.append(f"<li>{esc(suggestion)}</li>")
            out.append("</ul>")
        if result.detections:
            out.append("<p><b>Detecciones de motores:</b></p>")
            out.append(
                "<table><thead><tr><th>Motor</th><th>Categoría</th><th>Detección</th>"
                "<th>Versión</th><th>Actualizado</th></tr></thead><tbody>"
            )
            for detection in result.detections:
                out.append(
                    "<tr>"
                    f"<td>{esc(detection['motor'])}</td>"
                    f"<td>{esc(detection['categoria'])}</td>"
                    f"<td>{esc(detection['deteccion'])}</td>"
                    f"<td>{esc(detection['version'])}</td>"
                    f"<td>{esc(detection['actualizado'])}</td>"
                    "</tr>"
                )
            out.append("</tbody></table>")
        out.append("</div></div>")

    out.append("</div></body></html>")
    return "\n".join(out)


def write_reports(results: list[ScanResult], output_dir: Path,
                  formats: set[str], generated_at: str, mode: str) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    written: list[Path] = []

    if "html" in formats:
        path = output_dir / f"reporte_vt_{stamp}.html"
        path.write_text(render_html(results, generated_at, mode), encoding="utf-8")
        written.append(path)

    if "json" in formats:
        path = output_dir / f"reporte_vt_{stamp}.json"
        payload = {
            "generado": generated_at,
            "modo": mode,
            "resultados": [asdict(result) for result in results],
        }
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        written.append(path)

    if "csv" in formats:
        path = output_dir / f"reporte_vt_{stamp}.csv"
        with path.open("w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow([
                "archivo", "ruta", "size_bytes", "sha256", "estado", "origen",
                "maliciosos", "sospechosos", "inofensivos", "no_detectados",
                "errores", "no_soportados", "riesgo", "motores_detectantes", "enlace", "error",
            ])
            for result in results:
                writer.writerow([
                    result.name, result.path, result.size, result.sha256, result.status,
                    result.source, result.malicious, result.suspicious, result.harmless,
                    result.undetected, result.failure, result.type_unsupported,
                    result.severity,
                    "; ".join(d["motor"] for d in result.detections),
                    result.permalink, result.error,
                ])
        written.append(path)

    return written


# --------------------------------------------------------------------------- #
# Flujo principal
# --------------------------------------------------------------------------- #

def analyze_file(path: Path, client: VTClient, args: argparse.Namespace,
                 cache: Cache, quiet: bool) -> ScanResult:
    name = path.name
    try:
        size = path.stat().st_size
        digest = sha256_file(path)
    except OSError as exc:
        return ScanResult(
            path=str(path), name=name, size=0, sha256="",
            status="error", error=f"No se pudo leer el archivo: {exc}",
            analyzed_at=now_iso(),
        )

    base = ScanResult(
        path=str(path), name=name, size=size, sha256=digest,
        status="sin_reporte", analyzed_at=now_iso(),
        permalink=f"https://www.virustotal.com/gui/file/{digest}",
    )

    cached = cache.get(digest)
    if cached:
        cached["path"] = base.path
        cached["name"] = base.name
        cached["size"] = base.size
        cached["sha256"] = base.sha256
        cached["analyzed_at"] = base.analyzed_at
        cached["permalink"] = base.permalink
        cached["source"] = "cache"
        return ScanResult(**cached)

    attributes: dict[str, Any] | None = None
    source = ""
    try:
        attributes = client.get_file_report(digest)
        source = "hash"
        scan_date = epoch_to_iso(attributes.get("last_analysis_date"))
    except VTNotFound:
        scan_date = ""
        if args.upload:
            log("   No está en VT; subiendo el archivo...", quiet)
            try:
                analysis_id = client.upload_file(path)
                attributes = client.wait_for_analysis(
                    analysis_id, args.poll_interval, args.max_wait
                )
                source = "upload"
                scan_date = epoch_to_iso(attributes.get("date"))
            except VTError as exc:
                base.error = f"No se pudo analizar: {exc}"
                base.status = "error"
                base.suggestions = [
                    "Vuelve a intentarlo más tarde (puede ser un límite de velocidad o de tamaño)."
                ]
                return base
    except VTError as exc:
        base.error = str(exc)
        base.status = "error"
        return base

    if attributes is None:
        base.source = "hash"
        base.status = "sin_reporte"
        base.suggestions = [
            "VirusTotal aún no conoce este archivo.",
            "Para analizarlo, vuelve a ejecutar con --upload (recuerda que el archivo "
            "quedará accessible a la comunidad; no subas datos confidenciales).",
        ]
        return base

    stats = attributes.get("last_analysis_stats") or attributes.get("stats") or {}
    results_map = attributes.get("last_analysis_results") or attributes.get("results") or {}
    detections = build_detections(results_map)
    severity, label, suggestions = evaluate(stats, detections)

    result = ScanResult(
        path=base.path,
        name=base.name,
        size=base.size,
        sha256=base.sha256,
        status="analizado",
        source=source,
        malicious=int(stats.get("malicious") or 0),
        suspicious=int(stats.get("suspicious") or 0),
        harmless=int(stats.get("harmless") or 0),
        undetected=int(stats.get("undetected") or 0),
        timeout=int(stats.get("timeout") or 0),
        failure=int(stats.get("failure") or 0),
        type_unsupported=int(stats.get("type-unsupported") or 0),
        detections=detections,
        severity=severity,
        risk_label=label,
        suggestions=suggestions,
        permalink=base.permalink,
        scan_date=scan_date,
        analyzed_at=base.analyzed_at,
    )
    cache.set(base.sha256, asdict(result))
    return result


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cfg = load_config(config_path_from(argv))
    args = parse_args(argv, cfg)
    quiet = args.quiet

    api_key = (args.api_key or os.environ.get("VT_API_KEY", "")).strip()
    if not api_key and not args.dry_run:
        print(
            "ERROR: necesitas una clave API de VirusTotal.\n"
            "  1) Regístrate gratis en https://www.virustotal.com/gui/join-us\n"
            "  2) Abre https://www.virustotal.com/gui/my-apikey y copia tu clave\n"
            "  3) Pásala con --api-key TU_CLAVE, o ponla en config.json, "
            "o define la variable de entorno VT_API_KEY",
            file=sys.stderr,
        )
        return 2

    files = collect_files(args)
    if not files:
        print("No se encontraron archivos para analizar.", file=sys.stderr)
        return 1

    log(f"Archivos encontrados: {len(files)}", quiet)
    if args.dry_run:
        for path in files:
            print(path)
        return 0

    mode = "consulta por hash + subida de desconocidos" if args.upload else "solo consulta por hash (privado)"
    if args.upload and not args.yes:
        print(
            "\nATENCION: vas a ENVIAR archivos a VirusTotal.\n"
            "Todo lo que se sube se comparte con la comunidad y fabricantes de antivirus.\n"
            "No subas documentos personales, contraseñas ni información confidencial.\n"
        )
        answer = input("¿Continuar? [s/N]: ").strip().lower()
        if answer not in ("s", "si", "sí", "y", "yes"):
            print("Operación cancelada.")
            return 0

    limiter = RateLimiter(args.delay)
    client = VTClient(api_key, limiter)
    cache = Cache(Path(__file__).with_name(".vt_cache.json"), args.cache_days)
    results: list[ScanResult] = []

    for index, path in enumerate(files, 1):
        log(f"[{index}/{len(files)}] {path}", quiet)
        result = analyze_file(path, client, args, cache, quiet)
        results.append(result)
        log(
            f"   -> {result.status} | {result.severity} "
            f"(maliciosos={result.malicious}, sospechosos={result.suspicious}) "
            f"| origen={result.source or '-'}",
            quiet,
        )
        if result.error:
            print(f"   ERROR: {result.error}", file=sys.stderr)

    cache.save()
    generated_at = now_iso()
    formats = set(split_list(args.formats)) or {"html", "json", "csv"}
    reports = write_reports(results, Path(args.output_dir).expanduser(), formats, generated_at, mode)

    print("\n===== RESUMEN =====")
    print(f"Archivos procesados : {len(results)}")
    for key, label in (
        ("ALTO", "Riesgo alto"),
        ("MEDIO", "Riesgo medio"),
        ("PRECAUCION", "Precaución"),
        ("BAJO", "Sin detecciones"),
        ("OTRO", "Sin reporte / error"),
    ):
        count = sum(1 for item in results if item.severity == key)
        if count:
            print(f"  {label:<22}: {count}")
    if reports:
        print("\nReportes generados:")
        for report in reports:
            print(f"  {report}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrumpido por el usuario.", file=sys.stderr)
        sys.exit(130)
