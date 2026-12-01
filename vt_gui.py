#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vt_gui.py - Interfaz gráfica moderna para vt_scan.

Reutiliza toda la lógica de vt_scan.py (API v3 de VirusTotal).
Se empaqueta como ejecutable con PyInstaller; el archivo AYUDA.html va incluido
dentro del .exe y se abre con el botón "Ayuda".

Incluye actualizador automático desde GitHub:
  Repositorio: csjdeacon/VirusTotal-Portable
  Release:     https://github.com/csjdeacon/VirusTotal-Portable/releases

Uso interno:  "VirusTotal portable cjdeacon.exe" --selftest  (diagnóstico sin abrir la ventana)
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import webbrowser
from pathlib import Path
from types import SimpleNamespace

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError as exc:  # pragma: no cover
    print(f"ERROR: tkinter no disponible: {exc}", file=sys.stderr)
    sys.exit(2)

import requests
import vt_scan


# --------------------------------------------------------------------------- #
# Constantes de la aplicación
# --------------------------------------------------------------------------- #

APP_NAME = "VirusTotal portable cjdeacon"
APP_SLUG = "vt-portable-cjdeacon"
APP_VERSION = "2.0.0"
APP_TITLE = f"{APP_NAME} — análisis con VirusTotal"
REPORT_DIR = Path.home() / "Documents" / f"{APP_NAME} - reportes"

# GitHub no admite espacios en nombres de repositorio, por eso "VirusTotal-Portable".
GITHUB_REPO = "csjdeacon/VirusTotal-Portable"
GITHUB_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_PAGE = f"https://github.com/{GITHUB_REPO}/releases/latest"
GITHUB_USER_AGENT = f"{APP_SLUG}/{APP_VERSION}"

# Paleta de colores del diseño.
BG = "#eef2f7"
CARD = "#ffffff"
BORDER = "#dde3ec"
TEXT = "#1c2128"
MUTED = "#5f6670"
HEADER_BG = "#173b63"
HEADER_TEXT = "#ffffff"
ACCENT = "#1f6feb"
ACCENT_HOVER = "#1858c4"
DANGER = "#b91c1c"
DANGER_HOVER = "#991b1b"
OK_GREEN = "#1b7f3a"
WARNING_ORANGE = "#c05600"

SECTION_FONT = ("Segoe UI", 8, "bold")
BODY_FONT = ("Segoe UI", 10)
BOLD_FONT = ("Segoe UI", 10, "bold")
TITLE_FONT = ("Segoe UI", 18, "bold")
SUBTITLE_FONT = ("Segoe UI", 10)
SMALL_FONT = ("Segoe UI", 9)
MONO_FONT = ("Consolas", 9)


# --------------------------------------------------------------------------- #
# Rutas (funciona tanto ejecutando el .py como dentro del .exe)
# --------------------------------------------------------------------------- #

def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def resource_path(name: str) -> Path:
    if is_frozen() and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / name
    return Path(__file__).resolve().parent / name


def config_path() -> Path:
    if is_frozen():
        base = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
        return base / APP_NAME / "config.json"
    return Path(__file__).resolve().parent / "config.json"


def cache_path() -> Path:
    return config_path().parent / ".vt_cache.json"


def _read_key_from(path: Path) -> str:
    if not path.exists():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return str(data.get("api_key", "") or "").strip()
    except (OSError, json.JSONDecodeError):
        return ""


def load_api_key() -> str:
    key = _read_key_from(config_path())
    if key:
        return key
    # Si aún no hay configuración de la GUI, hereda la clave del config.json
    # que esté junto al ejecutable (o junto al script, en modo fuente).
    base = Path(sys.executable).parent if is_frozen() else Path(__file__).resolve().parent
    return _read_key_from(base / "config.json")


def save_api_key(key: str) -> None:
    path = config_path()
    data = dict(vt_scan.DEFAULT_CONFIG)
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                data.update(loaded)
        except (OSError, json.JSONDecodeError):
            pass
    data["api_key"] = key.strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def open_with_default(path: Path) -> None:
    try:
        webbrowser.open(path.as_uri())
    except Exception:
        try:
            os.startfile(str(path))  # noqa: S606 - apertura explícita por el usuario
        except Exception as exc:
            messagebox.showerror("No se pudo abrir", str(exc))


# --------------------------------------------------------------------------- #
# Actualizador automático (GitHub Releases)
# --------------------------------------------------------------------------- #

def version_tuple(value: str) -> tuple[int, ...]:
    """Convierte 'v2.1.0' o '2.1.0' en (2, 1, 0) para poder comparar."""
    parts = value.strip().lstrip("vV").split(".")
    result: list[int] = []
    for part in parts:
        digits = ""
        for char in part:
            if char.isdigit():
                digits += char
            else:
                break
        result.append(int(digits) if digits else 0)
    while len(result) < 3:
        result.append(0)
    return tuple(result[:3])


def check_update_available() -> dict[str, object]:
    """Consulta la última release de GitHub.

    Devuelve:
      ok        -> la consulta se pudo hacer
      available -> hay versión más reciente que la actual
      tag       -> etiqueta de la release (p. ej. v2.1.0)
      notes     -> notas de publicación
      asset     -> datos del .exe adjunto a descargar
      page      -> URL de la release en GitHub
      msg       -> mensaje para el usuario si falla
    """
    result: dict[str, object] = {
        "ok": False,
        "available": False,
        "tag": "",
        "notes": "",
        "asset": None,
        "page": GITHUB_PAGE,
        "msg": "",
    }
    try:
        response = requests.get(
            GITHUB_API,
            timeout=15,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": GITHUB_USER_AGENT,
            },
        )
    except requests.RequestException as exc:
        result["msg"] = f"No se pudo conectar con GitHub: {exc}"
        return result

    if response.status_code == 404:
        result["msg"] = (
            "Aún no hay versiones publicadas en el repositorio de GitHub.\n"
            "Publica una release con el .exe adjunto para poder actualizar."
        )
        return result
    if not response.ok:
        result["msg"] = f"GitHub respondió con error {response.status_code}."
        return result

    try:
        data = response.json()
    except ValueError:
        result["msg"] = "La respuesta de GitHub no es JSON válido."
        return result

    tag = str(data.get("tag_name", "") or "").strip()
    if not tag:
        result["msg"] = "La última release no tiene etiqueta de versión."
        return result

    if version_tuple(tag) <= version_tuple(APP_VERSION):
        result["ok"] = True
        result["available"] = False
        result["tag"] = tag
        result["msg"] = f"Ya tienes la última versión ({APP_VERSION})."
        return result

    assets = data.get("assets") or []
    asset = next(
        (item for item in assets if str(item.get("name", "")).lower().endswith(".exe")),
        None,
    )
    result.update(
        {
            "ok": True,
            "available": True,
            "tag": tag,
            "notes": str(data.get("body", "") or "").strip(),
            "asset": asset,
            "page": str(data.get("html_url", GITHUB_PAGE) or GITHUB_PAGE),
        }
    )
    return result


def download_update(asset: dict, q: queue.Queue) -> Path | None:
    """Descarga el .exe de la release a una carpeta temporal."""
    url = str(asset.get("browser_download_url", "") or "")
    if not url:
        return None
    target = Path(tempfile.gettempdir()) / f"{APP_SLUG}-update-{int(time.time())}.exe"
    try:
        with requests.get(
            url,
            stream=True,
            timeout=60,
            headers={"User-Agent": GITHUB_USER_AGENT},
        ) as response:
            response.raise_for_status()
            total = int(response.headers.get("content-length", 0) or 0)
            downloaded = 0
            with target.open("wb") as fh:
                for chunk in response.iter_content(chunk_size=256 * 1024):
                    if chunk:
                        fh.write(chunk)
                        downloaded += len(chunk)
                        q.put(("download_progress", downloaded, total))
    except (requests.RequestException, OSError) as exc:
        q.put(("update_error", f"No se pudo descargar la actualización: {exc}", None))
        return None
    return target


def _update_script_path() -> Path:
    return Path(tempfile.gettempdir()) / f"{APP_SLUG}-actualizar.cmd"


def write_update_script(new_exe: Path, target_exe: Path) -> Path:
    """Crea un .cmd que espera a que la app se cierre, la sustituye y la relanza."""
    script = _update_script_path()
    content = "\n".join([
        "@echo off",
        "setlocal EnableExtensions",
        f'set "NUEVO={new_exe}"',
        f'set "DESTINO={target_exe}"',
        "",
        'if not exist "%NUEVO%" exit /b 1',
        "",
        "rem Espera a que el usuario cierre la app",
        "set /a intentos=0",
        ":esperar",
        "set /a intentos+=1",
        'tasklist /FI "PID eq %~1" 2>nul | find /I "%~1" >nul',
        "if errorlevel 1 goto instalar",
        "if %intentos% geq 30 goto instalar",
        "timeout /t 1 /nobreak >nul",
        "goto esperar",
        "",
        ":instalar",
        'copy /Y "%NUEVO%" "%DESTINO%" >nul',
        "if errorlevel 1 exit /b 1",
        'del /F /Q "%NUEVO%" >nul 2>&1',
        'start "" "%DESTINO%"',
        "endlocal",
        "",
    ])
    script.write_text(content, encoding="utf-8")
    return script


def launch_update(script: Path, new_exe: Path, target_exe: Path) -> None:
    """Lanza el script de actualización y cierra la aplicación actual."""
    try:
        subprocess.Popen(
            f'"{script}" {os.getpid()} "{new_exe}" "{target_exe}"',
            shell=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except OSError as exc:
        raise RuntimeError(f"No se pudo iniciar el actualizador: {exc}") from exc


# --------------------------------------------------------------------------- #
# Trabajo en segundo plano
# --------------------------------------------------------------------------- #

def worker(entries: list[tuple[str, str]], opts: dict, api_key: str,
           q: queue.Queue) -> None:
    try:
        files = [path for kind, path in entries if kind == "file"]
        folders = [path for kind, path in entries if kind == "folder"]

        args = SimpleNamespace(
            file=files,
            folder=folders,
            recursive=opts["recursive"],
            extensions=opts["extensions"],
            exclude_dirs=list(vt_scan.DEFAULT_CONFIG["exclude_dirs"]),
            max_size_mb=650,
            upload=opts["upload"],
            poll_interval=15,
            max_wait=180,
        )

        targets = vt_scan.collect_files(args)
        q.put(("status", f"Archivos encontrados: {len(targets)}", None))
        if not targets:
            q.put(("done", "No se encontraron archivos para analizar.", []))
            return

        limiter = vt_scan.RateLimiter(opts["delay"])
        client = vt_scan.VTClient(api_key, limiter)
        cache = vt_scan.Cache(cache_path(), opts["cache_days"])
        results: list[vt_scan.ScanResult] = []
        total = len(targets)
        mode = "consulta + subida" if opts["upload"] else "solo consulta por hash"

        for index, path in enumerate(targets, 1):
            q.put(("progress", index, total))
            q.put(("status", f"[{index}/{total}] {path.name}", None))
            result = vt_scan.analyze_file(path, client, args, cache, True)
            results.append(result)
            q.put(("result", result, None))

        cache.save()
        reports = vt_scan.write_reports(
            results, REPORT_DIR, {"html", "json", "csv"}, vt_scan.now_iso(), mode
        )
        q.put(("done", f"Completado: {len(results)} archivos analizados.",
               [str(item) for item in reports]))
    except Exception as exc:  # noqa: BLE001 - se reporta en la interfaz
        q.put(("error", f"{type(exc).__name__}: {exc}", traceback.format_exc()))


def update_worker(q: queue.Queue, install: bool, asset: dict | None) -> None:
    """Comprueba la versión y, si se pide, descarga e instala la actualización."""
    try:
        info = check_update_available()
        if not info["ok"]:
            q.put(("update_error", str(info["msg"]), None))
            return
        if not info["available"]:
            q.put(("update_result", str(info["msg"]), None))
            return

        tag = str(info["tag"])
        notes = str(info["notes"])
        q.put(("update_available", tag, notes))

        if install and isinstance(info["asset"], dict):
            asset = info["asset"]
            new_exe = download_update(asset, q)
            if new_exe is None:
                return
            if not is_frozen():
                q.put(("update_error",
                       "Descarga lista, pero la actualización automática solo funciona con el .exe portable.",
                       None))
                return
            target_exe = Path(sys.executable)
            script = write_update_script(new_exe, target_exe)
            q.put(("update_ready", script, new_exe))
    except Exception as exc:  # noqa: BLE001 - se reporta en la interfaz
        q.put(("update_error", f"{type(exc).__name__}: {exc}", traceback.format_exc()))


# --------------------------------------------------------------------------- #
# Interfaz
# --------------------------------------------------------------------------- #

class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"{APP_TITLE} · v{APP_VERSION}")
        self.root.geometry("1120x740")
        self.root.minsize(980, 660)

        self.entries: list[tuple[str, str]] = []
        self.queue: queue.Queue = queue.Queue()
        self.thread: threading.Thread | None = None
        self.update_thread: threading.Thread | None = None
        self.running = False
        self.last_html: Path | None = None
        self.pending_update: tuple[Path, Path] | None = None

        self.key_var = tk.StringVar()
        self.status_var = tk.StringVar(value="Listo. Añade archivos o carpetas para empezar.")
        self.update_var = tk.StringVar(value=f"Versión {APP_VERSION}")
        self.recursive_var = tk.BooleanVar(value=True)
        self.upload_var = tk.BooleanVar(value=False)
        self.ext_var = tk.StringVar(value="")

        self._setup_style()
        self._build()
        self.key_var.set(load_api_key())
        self._on_upload_toggle()
        self.root.after(100, self._poll)

    # ------------------------------ estilo ------------------------------- #

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=BG, foreground=TEXT, font=BODY_FONT)
        style.configure("Card.TFrame", background=CARD)
        style.configure("Card.TLabel", background=CARD, foreground=TEXT, font=BODY_FONT)
        style.configure("Section.TLabel", background=CARD, foreground=MUTED,
                         font=SECTION_FONT)
        style.configure("Primary.TButton", background=ACCENT, foreground="#ffffff",
                         font=BOLD_FONT, padding=(14, 8), borderwidth=0, focusthickness=0)
        style.map("Primary.TButton", background=[("active", ACCENT_HOVER)])
        style.configure("Secondary.TButton", background="#e8edf3", foreground=TEXT,
                         font=SMALL_FONT, padding=(10, 6), borderwidth=0, focusthickness=0)
        style.map("Secondary.TButton", background=[("active", "#dbe4ee")])
        style.configure("Danger.TButton", background=DANGER, foreground="#ffffff",
                         font=BOLD_FONT, padding=(12, 6), borderwidth=0, focusthickness=0)
        style.map("Danger.TButton", background=[("active", DANGER_HOVER)])
        style.configure("Treeview", background="#ffffff", fieldbackground="#ffffff",
                         foreground=TEXT, rowheight=28, font=BODY_FONT, borderwidth=0)
        style.configure("Treeview.Heading", background="#eef2f6", foreground=TEXT,
                        font=("Segoe UI", 9, "bold"), borderwidth=0)
        style.map("Treeview", background=[("selected", ACCENT)],
                  foreground=[("selected", "#ffffff")])
        style.configure("Horizontal.TProgressbar", troughcolor="#e5eaf0",
                        background=ACCENT, thickness=8, borderwidth=0)
        style.configure("TCheckbutton", background=CARD, foreground=TEXT, font=SMALL_FONT)
        style.map("TCheckbutton", background=[("active", CARD)])

    # --------------------------- construcción ---------------------------- #

    def _build(self) -> None:
        self.root.configure(bg=BG)

        # Cabecera
        header = tk.Frame(self.root, bg=HEADER_BG, height=68)
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)

        title = tk.Label(header, text=APP_NAME, font=TITLE_FONT,
                        bg=HEADER_BG, fg=HEADER_TEXT)
        title.pack(side=tk.LEFT, padx=(20, 8))
        subtitle = tk.Label(header, text="·  análisis con la API v3 de VirusTotal",
                           font=SUBTITLE_FONT, bg=HEADER_BG, fg="#b9cbe2")
        subtitle.pack(side=tk.LEFT, pady=(6, 0))

        version_lbl = tk.Label(header, textvariable=self.update_var, font=SMALL_FONT,
                              bg=HEADER_BG, fg="#b9cbe2")
        version_lbl.pack(side=tk.RIGHT, padx=(0, 10))
        self.update_btn = ttk.Button(header, text="Buscar actualizaciones",
                                    style="Secondary.TButton",
                                    command=self._check_updates)
        self.update_btn.pack(side=tk.RIGHT, padx=(0, 6), pady=14)

        # Cuerpo
        container = tk.Frame(self.root, bg=BG)
        container.pack(fill=tk.BOTH, expand=True, padx=18, pady=18)
        container.columnconfigure(0, weight=0, uniform="col")
        container.columnconfigure(1, weight=1, uniform="col")
        container.rowconfigure(0, weight=1)

        # Columna izquierda
        left_card = tk.Frame(container, bg=CARD, highlightthickness=1,
                              highlightbackground=BORDER)
        left_card.grid(row=0, column=0, sticky="nsw", padx=(0, 12))
        left_card.columnconfigure(0, weight=1)

        self._build_api_section(left_card)
        self._build_selection_section(left_card)
        self._build_options_section(left_card)
        self._build_progress_section(left_card)
        self._build_update_section(left_card)

        # Columna derecha
        right_card = tk.Frame(container, bg=CARD, highlightthickness=1,
                              highlightbackground=BORDER)
        right_card.grid(row=0, column=1, sticky="nsew")
        right_card.columnconfigure(0, weight=1)
        right_card.rowconfigure(0, weight=0)
        right_card.rowconfigure(1, weight=1)

        self._build_results_section(right_card)
        self._build_actions_section(right_card)

        # Pie
        footer = tk.Label(self.root,
                          text=f"Reportes en: {REPORT_DIR}",
                          font=SMALL_FONT, bg=BG, fg=MUTED)
        footer.pack(side=tk.BOTTOM, fill=tk.X, pady=(0, 8))

    def _build_api_section(self, parent: tk.Frame) -> None:
        ttk.Label(parent, text="CUENTA", style="Section.TLabel") \
            .pack(anchor=tk.W, padx=18, pady=(14, 6))
        row = ttk.Frame(parent, style="Card.TFrame")
        row.pack(fill=tk.X, padx=18, pady=(0, 8))
        row.columnconfigure(1, weight=1)

        ttk.Label(row, text="API key:", style="Card.TLabel").grid(row=0, column=0, padx=(0, 6))
        self.key_entry = ttk.Entry(row, textvariable=self.key_var, width=30, show="*")
        self.key_entry.grid(row=0, column=1, sticky="ew")
        ttk.Button(row, text="Mostrar", style="Secondary.TButton",
                   command=self._toggle_key).grid(row=0, column=2, padx=(6, 0))
        ttk.Button(row, text="Guardar", style="Primary.TButton",
                   command=self._save_key).grid(row=0, column=3, padx=(6, 0))

        ttk.Label(parent,
                  text="Gratis en https://www.virustotal.com/gui/my-apikey\nSe guarda solo en este equipo.",
                  style="Card.TLabel", foreground=MUTED, font=SMALL_FONT,
                  justify=tk.LEFT).pack(anchor=tk.W, padx=18, pady=(0, 10))

        separator = ttk.Separator(parent, style="Card.TFrame")
        separator.pack(fill=tk.X, padx=18, pady=(0, 4))

    def _build_selection_section(self, parent: tk.Frame) -> None:
        ttk.Label(parent, text="SELECCIÓN", style="Section.TLabel") \
            .pack(anchor=tk.W, padx=18, pady=(10, 6))

        list_wrap = tk.Frame(parent, bg=CARD, highlightthickness=1,
                             highlightbackground=BORDER)
        list_wrap.pack(fill=tk.X, padx=18, pady=(0, 8))
        scroll = ttk.Scrollbar(list_wrap, orient=tk.VERTICAL)
        self.listbox = tk.Listbox(
            list_wrap,
            yscrollcommand=scroll.set,
            selectmode=tk.EXTENDED,
            height=7,
            font=SMALL_FONT,
            bg="#ffffff",
            fg=TEXT,
            selectbackground=ACCENT,
            selectforeground="#ffffff",
            relief="flat",
            highlightthickness=0,
        )
        scroll.config(command=self.listbox.yview)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        btn_row = ttk.Frame(parent, style="Card.TFrame")
        btn_row.pack(fill=tk.X, padx=18, pady=(0, 8))
        ttk.Button(btn_row, text="Añadir archivos...", style="Primary.TButton",
                   command=self._add_files).pack(side=tk.LEFT)
        ttk.Button(btn_row, text="Añadir carpeta...", style="Secondary.TButton",
                   command=self._add_folder).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(btn_row, text="Quitar", style="Secondary.TButton",
                   command=self._remove_selected).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(btn_row, text="Limpiar", style="Secondary.TButton",
                   command=self._clear).pack(side=tk.LEFT, padx=(6, 0))

        separator = ttk.Separator(parent, style="Card.TFrame")
        separator.pack(fill=tk.X, padx=18, pady=(0, 4))

    def _build_options_section(self, parent: tk.Frame) -> None:
        ttk.Label(parent, text="OPCIONES", style="Section.TLabel") \
            .pack(anchor=tk.W, padx=18, pady=(10, 6))

        opts_row = ttk.Frame(parent, style="Card.TFrame")
        opts_row.pack(fill=tk.X, padx=18, pady=(0, 4))
        ttk.Checkbutton(opts_row, text="Incluir subcarpetas",
                       variable=self.recursive_var).pack(side=tk.LEFT)

        ext_row = ttk.Frame(parent, style="Card.TFrame")
        ext_row.pack(fill=tk.X, padx=18, pady=(4, 4))
        ttk.Label(ext_row, text="Extensiones (vacío = todas):",
                  style="Card.TLabel", font=SMALL_FONT).pack(side=tk.LEFT)
        ttk.Entry(ext_row, textvariable=self.ext_var, width=18).pack(side=tk.LEFT, padx=(6, 0))

        self.upload_chk = ttk.Checkbutton(
            parent,
            text="Permitir subir archivos desconocidos a VirusTotal",
            variable=self.upload_var,
            command=self._on_upload_toggle,
        )
        self.upload_chk.pack(anchor=tk.W, padx=18, pady=(6, 2))

        self.warning_lbl = ttk.Label(
            parent,
            text="",
            style="Card.TLabel",
            foreground=DANGER,
            wraplength=330,
            justify=tk.LEFT,
            font=SMALL_FONT,
        )
        self.warning_lbl.pack(fill=tk.X, padx=18, pady=(0, 10))

        separator = ttk.Separator(parent, style="Card.TFrame")
        separator.pack(fill=tk.X, padx=18, pady=(0, 4))

    def _build_progress_section(self, parent: tk.Frame) -> None:
        ttk.Label(parent, text="PROGRESO", style="Section.TLabel") \
            .pack(anchor=tk.W, padx=18, pady=(10, 6))
        self.progress = ttk.Progressbar(parent, mode="determinate", maximum=1, value=0,
                                        style="Horizontal.TProgressbar")
        self.progress.pack(fill=tk.X, padx=18, pady=(0, 4))
        self.status_lbl = ttk.Label(parent, textvariable=self.status_var,
                                    style="Card.TLabel", font=SMALL_FONT,
                                    foreground=MUTED, wraplength=330, justify=tk.LEFT)
        self.status_lbl.pack(anchor=tk.W, padx=18, pady=(0, 10))

    def _build_update_section(self, parent: tk.Frame) -> None:
        ttk.Label(parent, text="ACTUALIZACIONES", style="Section.TLabel") \
            .pack(anchor=tk.W, padx=18, pady=(10, 6))
        self.update_status_lbl = ttk.Label(parent, textvariable=self.update_var,
                                          style="Card.TLabel", font=SMALL_FONT,
                                          foreground=MUTED, wraplength=330,
                                          justify=tk.LEFT)
        self.update_status_lbl.pack(anchor=tk.W, padx=18, pady=(0, 10))

    def _build_results_section(self, parent: tk.Frame) -> None:
        ttk.Label(parent, text="RESULTADOS", style="Section.TLabel") \
            .pack(anchor=tk.W, padx=18, pady=(14, 6))
        columns = ("archivo", "estado", "riesgo", "mal", "sosp")
        self.tree = ttk.Treeview(parent, columns=columns, show="headings", height=14)
        headings = {
            "archivo": ("Archivo", 420),
            "estado": ("Estado", 100),
            "riesgo": ("Riesgo", 110),
            "mal": ("Maliciosos", 85),
            "sosp": ("Sospechosos", 95),
        }
        for col in columns:
            self.tree.heading(col, text=headings[col][0])
            self.tree.column(col, width=headings[col][1], anchor=tk.W)
        tree_scroll = ttk.Scrollbar(parent, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 18))
        self.tree.pack(fill=tk.BOTH, expand=True, padx=(18, 0), pady=(0, 8))

        for tag, color in (
            ("ALTO", "#fde7ea"),
            ("MEDIO", "#fff0e0"),
            ("PRECAUCION", "#fff8dc"),
            ("BAJO", "#e6f4ea"),
            ("OTRO", "#eceff1"),
        ):
            self.tree.tag_configure(tag, background=color)

    def _build_actions_section(self, parent: tk.Frame) -> None:
        actions = ttk.Frame(parent, style="Card.TFrame")
        actions.pack(fill=tk.X, padx=18, pady=(0, 16))
        self.analyze_btn = ttk.Button(actions, text="Analizar", style="Primary.TButton",
                                     command=self._start)
        self.analyze_btn.pack(side=tk.LEFT)
        self.report_btn = ttk.Button(actions, text="Ver reporte HTML",
                                    style="Secondary.TButton",
                                    command=self._open_report, state=tk.DISABLED)
        self.report_btn.pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(actions, text="Ayuda y límites", style="Secondary.TButton",
                   command=self._open_help).pack(side=tk.LEFT, padx=(6, 0))
        ttk.Button(actions, text="Salir", style="Secondary.TButton",
                   command=self._close).pack(side=tk.RIGHT)

    # --------------------------- utilidades ------------------------------ #

    def _toggle_key(self) -> None:
        self.key_entry.config(show="" if self.key_entry.cget("show") == "*" else "*")

    def _save_key(self) -> None:
        try:
            save_api_key(self.key_var.get())
            messagebox.showinfo("Guardado", "La clave API se guardó en este equipo.",
                                parent=self.root)
        except OSError as exc:
            messagebox.showerror("Error", f"No se pudo guardar: {exc}", parent=self.root)

    def _on_upload_toggle(self) -> None:
        if self.upload_var.get():
            self.warning_lbl.config(
                text=("ATENCIÓN: los archivos desconocidos se ENVIARÁN a VirusTotal y quedarán "
                      "accesibles para la comunidad y fabricantes de antivirus. No analices "
                      "documentos personales, contraseñas ni información confidencial.")
            )
        else:
            self.warning_lbl.config(
                text="Modo privado: solo se consulta por hash SHA-256; no se sube ningún archivo."
            )

    def _add_files(self) -> None:
        paths = filedialog.askopenfilenames(title="Seleccionar archivos",
                                          filetypes=[("Todos los archivos", "*.*")])
        for path in paths:
            item = ("file", path)
            if item not in self.entries:
                self.entries.append(item)
                self.listbox.insert(tk.END, f"[Archivo] {path}")
        self._update_status()

    def _add_folder(self) -> None:
        path = filedialog.askdirectory(title="Seleccionar carpeta")
        if path:
            item = ("folder", path)
            if item not in self.entries:
                self.entries.append(item)
                self.listbox.insert(tk.END, f"[Carpeta] {path}")
        self._update_status()

    def _remove_selected(self) -> None:
        for index in reversed(self.listbox.curselection()):
            self.listbox.delete(index)
            del self.entries[index]
        self._update_status()

    def _clear(self) -> None:
        self.listbox.delete(0, tk.END)
        self.entries.clear()
        self._update_status()

    def _update_status(self) -> None:
        if not self.running:
            self.status_var.set(f"{len(self.entries)} elementos seleccionados. Listo para analizar.")

    def _open_help(self) -> None:
        path = resource_path("AYUDA.html")
        if path.exists():
            open_with_default(path)
        else:
            messagebox.showerror("Ayuda no encontrada",
                                 f"No se encontró el archivo de ayuda:\n{path}",
                                 parent=self.root)

    def _open_report(self) -> None:
        if self.last_html and self.last_html.exists():
            open_with_default(self.last_html)
        else:
            messagebox.showinfo("Sin reporte", "Todavía no hay un reporte de esta sesión.",
                                parent=self.root)

    def _close(self) -> None:
        self.root.destroy()

    # --------------------------- actualización --------------------------- #

    def _check_updates(self) -> None:
        if self.update_thread and self.update_thread.is_alive():
            return
        self.update_btn.config(state=tk.DISABLED)
        self.update_var.set("Comprobando actualizaciones…")
        self.update_thread = threading.Thread(target=update_worker,
                                             args=(self.queue, True, None), daemon=True)
        self.update_thread.start()

    def _apply_update(self, script: Path, new_exe: Path) -> None:
        try:
            launch_update(script, new_exe, Path(sys.executable))
            self.root.after(500, self._close)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Actualización", f"No se pudo iniciar la actualización:\n{exc}",
                                 parent=self.root)
            self.update_var.set(f"Versión {APP_VERSION}")
            self.update_btn.config(state=tk.NORMAL)

    # ------------------------------ análisis ----------------------------- #

    def _start(self) -> None:
        if self.running:
            return
        if not self.entries:
            messagebox.showwarning("Sin archivos", "Añade al menos un archivo o carpeta.",
                                   parent=self.root)
            return
        api_key = self.key_var.get().strip()
        if not api_key:
            messagebox.showwarning(
                "Falta la clave API",
                "Pega tu clave API de VirusTotal y pulsa 'Guardar clave'.\n"
                "La consigues gratis en https://www.virustotal.com/gui/my-apikey",
                parent=self.root,
            )
            self.key_entry.focus_set()
            return
        save_api_key(api_key)

        if self.upload_var.get():
            ok = messagebox.askyesno(
                "Confirmación de subida",
                "Vas a ENVIAR archivos a VirusTotal.\n\n"
                "Todo lo que se sube se comparte con la comunidad y con fabricantes "
                "de antivirus. No subas datos personales ni información confidencial.\n\n"
                "¿Continuar?",
                parent=self.root,
            )
            if not ok:
                return

        self.running = True
        self.last_html = None
        self.analyze_btn.config(state=tk.DISABLED)
        self.report_btn.config(state=tk.DISABLED)
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.progress.config(value=0, maximum=len(self.entries))
        self.status_var.set("Preparando archivos...")

        opts = {
            "recursive": self.recursive_var.get(),
            "extensions": ",".join(vt_scan.split_list(self.ext_var.get())),
            "upload": self.upload_var.get(),
            "delay": 15,
            "cache_days": 7,
        }
        entries = list(self.entries)
        self.thread = threading.Thread(target=worker, args=(entries, opts, api_key, self.queue),
                                      daemon=True)
        self.thread.start()

    def _poll(self) -> None:
        try:
            while True:
                kind, payload, extra = self.queue.get_nowait()
                self._handle(kind, payload, extra)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _handle(self, kind: str, payload, extra) -> None:  # noqa: ANN001
        if kind == "status":
            self.status_var.set(str(payload))
        elif kind == "progress":
            self.progress.config(value=payload, maximum=extra)
        elif kind == "download_progress":
            total = int(extra or 0)
            if total:
                self.progress.config(value=int(payload), maximum=total)
                self.update_var.set(f"Descargando actualización… {int(payload / total * 100)}%")
            else:
                self.progress.config(value=0, maximum=1)
                self.update_var.set("Descargando actualización…")
        elif kind == "result":
            result: vt_scan.ScanResult = payload
            tag = result.severity if result.severity in (
                "ALTO", "MEDIO", "PRECAUCION", "BAJO", "OTRO") else "OTRO"
            self.tree.insert(
                "", tk.END,
                values=(result.name, result.status, result.severity,
                        result.malicious, result.suspicious),
                tags=(tag,),
            )
            self.tree.see(tk.END)
        elif kind == "done":
            self.running = False
            self.analyze_btn.config(state=tk.NORMAL)
            self.status_var.set(str(payload))
            reports = extra or []
            html = next((Path(item) for item in reports if item.endswith(".html")), None)
            if html:
                self.last_html = html
                self.report_btn.config(state=tk.NORMAL)
            message = str(payload)
            if reports:
                message += "\n\nReportes:\n" + "\n".join(f"  {item}" for item in reports)
            messagebox.showinfo("Análisis terminado", message, parent=self.root)
        elif kind == "error":
            self.running = False
            self.analyze_btn.config(state=tk.NORMAL)
            self.status_var.set("Error: " + str(payload))
            self._write_diagnostic(str(extra or ""))
            messagebox.showerror("Error", f"{payload}", parent=self.root)
        elif kind == "update_available":
            tag = str(payload)
            notes = str(extra or "")
            ok = messagebox.askyesno(
                "Actualización disponible",
                f"Hay una versión nueva: {tag} (tienes la {APP_VERSION}).\n\n"
                f"{notes}\n\n¿Quieres descargarla e instalarla ahora?",
                parent=self.root,
            )
            if not ok:
                self.update_var.set(f"Versión {APP_VERSION} · disponible {tag}")
                self.update_btn.config(state=tk.NORMAL)
        elif kind == "update_result":
            self.update_var.set(str(payload))
            self.update_btn.config(state=tk.NORMAL)
        elif kind == "update_error":
            self.update_var.set(f"Versión {APP_VERSION} · error al comprobar")
            self.update_btn.config(state=tk.NORMAL)
            self._write_diagnostic(str(extra or ""))
            messagebox.showwarning("Actualización", str(payload), parent=self.root)
        elif kind == "update_ready":
            script, new_exe = payload, extra
            self.update_var.set("Actualización descargada. La app se cerrará y se abrirá sola.")
            self._apply_update(Path(script), Path(new_exe))

    def _write_diagnostic(self, text: str) -> None:
        diagnostic = Path(tempfile.gettempdir()) / f"{APP_SLUG}-error.txt"
        try:
            diagnostic.write_text(text, encoding="utf-8")
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Arranque
# --------------------------------------------------------------------------- #

def selftest() -> int:
    help_path = resource_path("AYUDA.html")
    lines = [
        f"app={APP_NAME}",
        f"version={APP_VERSION}",
        f"frozen={is_frozen()}",
        f"python={sys.version.split()[0]}",
        f"help_path={help_path}",
        f"help_exists={help_path.exists()}",
        f"config_path={config_path()}",
        f"api_key_loaded={bool(load_api_key())}",
        f"github_repo={GITHUB_REPO}",
        f"split_list_test={vt_scan.split_list(['a', 'b']) == ['a', 'b']}",
        f"report_dir={REPORT_DIR}",
        f"vt_scan_import=OK (API_BASE={vt_scan.API_BASE})",
    ]
    out = Path(tempfile.gettempdir()) / f"{APP_SLUG}-selftest.txt"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


def main() -> int:
    if "--selftest" in sys.argv:
        return selftest()

    root = tk.Tk()
    try:
        App(root)
        root.mainloop()
    except Exception as exc:  # noqa: BLE001
        detail = traceback.format_exc()
        diagnostic = Path(tempfile.gettempdir()) / f"{APP_SLUG}-error.txt"
        try:
            diagnostic.write_text(detail, encoding="utf-8")
        except OSError:
            pass
        try:
            messagebox.showerror("Error al iniciar", f"{exc}\n\nDetalle: {diagnostic}")
        except Exception:
            print(detail, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
