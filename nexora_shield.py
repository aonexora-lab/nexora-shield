import hashlib
import json
import math
import os
import re
import sqlite3
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox
import customtkinter as ctk

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False


# =====================================================================
# 1. PATHS & CONFIGURATION
# =====================================================================
APP_DATA = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "NexoraShield"
QUARANTINE_DIR = APP_DATA / "Quarantine"
MANIFEST_PATH = QUARANTINE_DIR / "manifest.json"
DB_PATH = APP_DATA / "signatures.db"

APP_DATA.mkdir(parents=True, exist_ok=True)
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)


# =====================================================================
# 2. SIGNATURE DATABASE & THREAT ENGINE
# =====================================================================
class SignatureDatabase:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS signatures (
                    hash TEXT PRIMARY KEY,
                    hash_type TEXT NOT NULL,
                    threat_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    added_date TEXT NOT NULL
                )
            """)
            # Seed default test & known malware signatures
            defaults = [
                # Official EICAR Standard Antivirus Test File (SHA-256 & MD5)
                ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "SHA256", "EICAR-Test-File (Standard AV Check)", "HIGH"),
                ("44d88612fea8a8f36de82e1278abb02f", "MD5", "EICAR-Test-File (MD5)", "HIGH"),
                # Sample historical WannaCry / Emotet / RedLine hashes
                ("ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa", "SHA256", "Ransom.Win32.WannaCry.A", "CRITICAL"),
                ("24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", "SHA256", "Ransom.Win32.WannaCry.Dropper", "CRITICAL"),
                ("db349b97c37d22f5ea1d1841e3c89eb4", "MD5", "Ransom.Win32.WannaCry.MD5", "CRITICAL"),
            ]
            now = datetime.now().strftime("%Y-%m-%d %H:%M")
            for h, htype, name, sev in defaults:
                conn.execute(
                    "INSERT OR IGNORE INTO signatures VALUES (?, ?, ?, ?, ?)",
                    (h.lower(), htype, name, sev, now)
                )

    def lookup(self, sha256: str, md5: str):
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.execute(
                "SELECT threat_name, severity, hash_type FROM signatures WHERE hash = ? OR hash = ?",
                (sha256.lower(), md5.lower())
            )
            return cur.fetchone()

    def add_signature(self, file_hash: str, threat_name: str, severity: str = "HIGH"):
        file_hash = file_hash.strip().lower()
        htype = "SHA256" if len(file_hash) == 64 else ("MD5" if len(file_hash) == 32 else "UNKNOWN")
        if htype == "UNKNOWN":
            raise ValueError("Hash must be a valid 64-char SHA-256 or 32-char MD5 string.")
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO signatures VALUES (?, ?, ?, ?, ?)",
                (file_hash, htype, threat_name.strip(), severity, now)
            )

    def count(self) -> int:
        with sqlite3.connect(self.db_path) as conn:
            return conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0]

    def sync_malwarebazaar_feed(self) -> int:
        """Pulls recent SHA-256 malware signatures from abuse.ch MalwareBazaar public feed."""
        if not HAS_REQUESTS:
            raise RuntimeError("Install 'requests' (pip install requests) to sync live threat feeds.")
        url = "https://mb-api.abuse.ch/api/v1/"
        resp = requests.post(url, data={"query": "get_recent", "selector": "100"}, timeout=15)
        resp.raise_for_status()
        payload = resp.json()
        if payload.get("query_status") != "ok":
            raise RuntimeError(f"Feed status: {payload.get('query_status')}")

        added = 0
        now = datetime.now().strftime("%Y-%m-%d %H:%M")
        with sqlite3.connect(self.db_path) as conn:
            for item in payload.get("data", []):
                sha = item.get("sha256_hash", "").lower()
                sig = item.get("signature") or item.get("file_type") or "MalwareBazaar.Generic"
                if len(sha) == 64:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO signatures VALUES (?, 'SHA256', ?, 'CRITICAL', ?)",
                        (sha, f"Malware.{sig}", now)
                    )
                    added += cur.rowcount
        return added


class ScanEngine:
    # Byte/String heuristic rules (YARA-style pattern matching)
    BYTE_SIGNATURES = [
        (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*", "EICAR.TestString.Raw", "HIGH"),
        (b"powershell -enc ", "Trojan.PS.EncodedCommand", "HIGH"),
        (b"Invoke-Mimikatz", "HackTool.PS.Mimikatz", "CRITICAL"),
        (b"VirtualAllocEx", "Heuristic.Win32.ProcessInjection", "MEDIUM"),
        (b"SetWindowsHookExA", "Heuristic.Win32.KeyloggerHook", "MEDIUM"),
    ]

    EXECUTABLE_EXTS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi"}

    def __init__(self, db: SignatureDatabase):
        self.db = db

    @staticmethod
    def compute_hashes(file_path: Path):
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        with file_path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                sha256.update(chunk)
                md5.update(chunk)
        return sha256.hexdigest().lower(), md5.hexdigest().lower()

    @staticmethod
    def compute_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        length = len(data)
        entropy = 0.0
        for c in counts:
            if c:
                p = c / length
                entropy -= p * math.log2(p)
        return entropy

    def scan_file(self, file_path: Path):
        """
        Returns dict if threat detected, otherwise None.
        """
        if not file_path.is_file() or QUARANTINE_DIR in file_path.parents:
            return None

        # Skip huge files > 150 MB for speed
        if file_path.stat().st_size > 150 * 1024 * 1024:
            return None

        sha256, md5 = self.compute_hashes(file_path)

        # Layer 1: Exact SHA-256 / MD5 Database Lookup
        match = self.db.lookup(sha256, md5)
        if match:
            threat_name, severity, htype = match
            return {
                "file": str(file_path),
                "name": file_path.name,
                "threat": threat_name,
                "severity": severity,
                "method": f"{htype} Signature Match",
                "sha256": sha256
            }

        # Read first 2MB for byte pattern & entropy inspection
        with file_path.open("rb") as f:
            sample = f.read(2 * 1024 * 1024)

        # Layer 2: Byte-Pattern / YARA-style Signatures
        for pattern, threat_name, severity in self.BYTE_SIGNATURES:
            if pattern in sample:
                # Only trigger API-import heuristics on executables/scripts
                if severity == "MEDIUM" and file_path.suffix.lower() not in self.EXECUTABLE_EXTS:
                    continue
                return {
                    "file": str(file_path),
                    "name": file_path.name,
                    "threat": threat_name,
                    "severity": severity,
                    "method": "Byte-Pattern Signature",
                    "sha256": sha256
                }

        # Layer 3: High-Entropy Packed Executable Heuristic
        if file_path.suffix.lower() in {".exe", ".dll", ".scr"} and len(sample) > 4096:
            entropy = self.compute_entropy(sample)
            if entropy > 7.55:
                return {
                    "file": str(file_path),
                    "name": file_path.name,
                    "threat": f"Heuristic.PackedExecutable (Entropy {entropy:.2f})",
                    "severity": "MEDIUM",
                    "method": "Shannon Entropy Analysis",
                    "sha256": sha256
                }

        return None


# =====================================================================
# 3. QUARANTINE VAULT MANAGER (XOR ISOLATION + RESTORE)
# =====================================================================
class QuarantineManager:
    XOR_KEY = 0x5A

    def __init__(self):
        if not MANIFEST_PATH.exists():
            self._save_manifest({})

    def _load_manifest(self) -> dict:
        try:
            return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_manifest(self, data: dict):
        MANIFEST_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def isolate(self, detection: dict) -> str:
        src = Path(detection["file"])
        if not src.exists():
            return ""
        qid = str(uuid.uuid4())
        vault_file = QUARANTINE_DIR / f"{qid}.nxq"

        raw = src.read_bytes()
        scrambled = bytes(b ^ self.XOR_KEY for b in raw)
        vault_file.write_bytes(scrambled)
        src.unlink()

        manifest = self._load_manifest()
        manifest[qid] = {
            "id": qid,
            "original_path": str(src),
            "file_name": src.name,
            "threat": detection["threat"],
            "severity": detection["severity"],
            "sha256": detection["sha256"],
            "quarantined_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
        self._save_manifest(manifest)
        return qid

    def restore(self, qid: str) -> str:
        manifest = self._load_manifest()
        entry = manifest.get(qid)
        if not entry:
            raise FileNotFoundError("Quarantine record not found.")

        vault_file = QUARANTINE_DIR / f"{qid}.nxq"
        dest = Path(entry["original_path"])
        dest.parent.mkdir(parents=True, exist_ok=True)

        scrambled = vault_file.read_bytes()
        restored = bytes(b ^ self.XOR_KEY for b in scrambled)
        dest.write_bytes(restored)
        vault_file.unlink(missing_ok=True)

        del manifest[qid]
        self._save_manifest(manifest)
        return str(dest)

    def delete_permanently(self, qid: str):
        manifest = self._load_manifest()
        if qid in manifest:
            vault_file = QUARANTINE_DIR / f"{qid}.nxq"
            vault_file.unlink(missing_ok=True)
            del manifest[qid]
            self._save_manifest(manifest)

    def list_items(self) -> list:
        return list(self._load_manifest().values())


# =====================================================================
# 4. REAL-TIME BACKGROUND PROTECTION MONITOR
# =====================================================================
class RealtimeProtector:
    def __init__(self, engine: ScanEngine, quarantine: QuarantineManager, on_threat_callback, on_log_callback):
        self.engine = engine
        self.quarantine = quarantine
        self.on_threat = on_threat_callback
        self.on_log = on_log_callback
        self.active = False
        self.watch_paths = [
            Path.home() / "Downloads",
            Path.home() / "Desktop",
        ]
        self._observer = None
        self._poll_thread = None

    def start(self):
        if self.active:
            return
        self.active = True
        valid_paths = [p for p in self.watch_paths if p.exists()]

        if HAS_WATCHDOG and valid_paths:
            self._observer = Observer()
            handler = _WatchdogHandler(self._inspect_path)
            for p in valid_paths:
                self._observer.schedule(handler, str(p), recursive=True)
            self._observer.start()
            self.on_log(f"[SHIELD] Real-Time Watchdog active on {len(valid_paths)} directories.")
        else:
            self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
            self._poll_thread.start()
            self.on_log("[SHIELD] Real-Time Polling Guard active.")

    def stop(self):
        self.active = False
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=2)
            self._observer = None
        self.on_log("[SHIELD] Real-Time Protection paused.")

    def _inspect_path(self, path_str: str):
        if not self.active:
            return
        file_path = Path(path_str)
        # Wait briefly for browser download lock to release
        time.sleep(0.4)
        try:
            result = self.engine.scan_file(file_path)
            if result:
                self.quarantine.isolate(result)
                self.on_threat(result)
        except Exception:
            pass

    def _poll_loop(self):
        seen = {}
        while self.active:
            for folder in self.watch_paths:
                if not folder.exists():
                    continue
                for f in folder.iterdir():
                    if f.is_file():
                        mtime = f.stat().st_mtime
                        if seen.get(str(f)) != mtime:
                            seen[str(f)] = mtime
                            self._inspect_path(str(f))
            time.sleep(2)


if HAS_WATCHDOG:
    class _WatchdogHandler(FileSystemEventHandler):
        def __init__(self, callback):
            self.callback = callback

        def on_created(self, event):
            if not event.is_directory:
                threading.Thread(target=self.callback, args=(event.src_path,), daemon=True).start()

        def on_modified(self, event):
            if not event.is_directory:
                threading.Thread(target=self.callback, args=(event.src_path,), daemon=True).start()


# =====================================================================
# 5. MODERN CYBERSECURITY DESKTOP UI (CUSTOMTKINTER)
# =====================================================================
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

BG_DARK = "#0B0F19"
SIDEBAR_BG = "#111827"
CARD_BG = "#161E31"
ACCENT_CYAN = "#06B6D4"
ACCENT_GREEN = "#10B981"
ACCENT_RED = "#EF4444"
ACCENT_AMBER = "#F59E0B"
TEXT_MUTED = "#94A3B8"


class NexoraShieldApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Nexora Shield — Windows Endpoint Security v1.0")
        self.geometry("1120x700")
        self.minsize(980, 620)
        self.configure(fg_color=BG_DARK)

        # Core Engines
        self.db = SignatureDatabase(DB_PATH)
        self.engine = ScanEngine(self.db)
        self.quarantine = QuarantineManager()
        self.protector = RealtimeProtector(
            self.engine, self.quarantine, self._handle_realtime_threat, self._append_log
        )

        # State Metrics
        self.total_scanned = 0
        self.threats_blocked = 0
        self.scanning = False
        self.stop_scan_flag = False
        self.auto_quarantine = ctk.BooleanVar(value=True)

        self._build_layout()
        self.protector.start()
        self._refresh_stats()

    # ---------------- UI STRUCTURE ----------------
    def _build_layout(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Sidebar
        self.sidebar = ctk.CTkFrame(self, width=230, corner_radius=0, fg_color=SIDEBAR_BG)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(7, weight=1)

        brand = ctk.CTkLabel(
            self.sidebar, text="🛡 NEXORA SHIELD",
            font=ctk.CTkFont(size=20, weight="bold"), text_color=ACCENT_CYAN
        )
        brand.grid(row=0, column=0, padx=20, pady=(26, 4), sticky="w")

        sub = ctk.CTkLabel(
            self.sidebar, text="ENDPOINT SECURITY SUITE",
            font=ctk.CTkFont(size=11, weight="bold"), text_color=TEXT_MUTED
        )
        sub.grid(row=1, column=0, padx=22, pady=(0, 24), sticky="w")

        self.nav_buttons = {}
        nav_items = [
            ("dashboard", "  Dashboard Overview"),
            ("scanner", "  Threat Scanner"),
            ("realtime", "  Real-Time Shield"),
            ("quarantine", "  Quarantine Vault"),
            ("signatures", "  Signature Database"),
        ]
        for idx, (key, label) in enumerate(nav_items, start=2):
            btn = ctk.CTkButton(
                self.sidebar, text=label, anchor="w", height=42, corner_radius=8,
                fg_color="transparent", hover_color="#1E293B",
                font=ctk.CTkFont(size=14, weight="bold"),
                command=lambda k=key: self.show_view(k)
            )
            btn.grid(row=idx, column=0, padx=14, pady=4, sticky="ew")
            self.nav_buttons[key] = btn

        # Sidebar Footer Badge
        self.engine_badge = ctk.CTkLabel(
            self.sidebar, text="● ENGINE ONLINE\nv1.0.0-win64",
            font=ctk.CTkFont(size=12), text_color=ACCENT_GREEN, justify="left"
        )
        self.engine_badge.grid(row=8, column=0, padx=20, pady=20, sticky="sw")

        # Main Container
        self.main_area = ctk.CTkFrame(self, corner_radius=0, fg_color=BG_DARK)
        self.main_area.grid(row=0, column=1, sticky="nsew", padx=24, pady=24)
        self.main_area.grid_columnconfigure(0, weight=1)
        self.main_area.grid_rowconfigure(0, weight=1)

        self.views = {
            "dashboard": self._build_dashboard_view(),
            "scanner": self._build_scanner_view(),
            "realtime": self._build_realtime_view(),
            "quarantine": self._build_quarantine_view(),
            "signatures": self._build_signatures_view(),
        }
        self.show_view("dashboard")

    def show_view(self, key: str):
        for k, frame in self.views.items():
            frame.grid_forget()
            self.nav_buttons[k].configure(fg_color="transparent", text_color="#E2E8F0")

        self.views[key].grid(row=0, column=0, sticky="nsew")
        self.nav_buttons[key].configure(fg_color="#1E293B", text_color=ACCENT_CYAN)

        if key == "quarantine":
            self._refresh_quarantine_list()
        elif key == "signatures":
            self._refresh_stats()

    # ---------------- VIEW 1: DASHBOARD ----------------
    def _build_dashboard_view(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        frame.grid_columnconfigure((0, 1, 2), weight=1)
        frame.grid_rowconfigure(3, weight=1)

        # Status Hero Banner
        self.hero_card = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=14, border_width=1, border_color="#1E293B")
        self.hero_card.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 18))
        self.hero_card.grid_columnconfigure(0, weight=1)

        self.hero_title = ctk.CTkLabel(
            self.hero_card, text="✔  SYSTEM PROTECTED — REAL-TIME SHIELD ACTIVE",
            font=ctk.CTkFont(size=20, weight="bold"), text_color=ACCENT_GREEN
        )
        self.hero_title.grid(row=0, column=0, padx=24, pady=(20, 4), sticky="w")

        self.hero_sub = ctk.CTkLabel(
            self.hero_card,
            text="Multi-layer SHA-256 hash verification, byte-signature inspection, and active folder guard are running.",
            font=ctk.CTkFont(size=13), text_color=TEXT_MUTED
        )
        self.hero_sub.grid(row=1, column=0, padx=24, pady=(0, 20), sticky="w")

        ctk.CTkButton(
            self.hero_card, text="Quick Scan Downloads", height=40, fg_color=ACCENT_CYAN,
            text_color="#0B0F19", font=ctk.CTkFont(size=13, weight="bold"),
            command=self._quick_scan_downloads
        ).grid(row=0, column=1, rowspan=2, padx=24)

        # Metric Cards
        self.card_scanned = self._metric_card(frame, 1, 0, "FILES INSPECTED", "0", ACCENT_CYAN)
        self.card_threats = self._metric_card(frame, 1, 1, "THREATS NEUTRALIZED", "0", ACCENT_RED)
        self.card_sigs = self._metric_card(frame, 1, 2, "LOADED SIGNATURES", str(self.db.count()), ACCENT_GREEN)

        # Live Security Feed
        ctk.CTkLabel(
            frame, text="LIVE TELEMETRY & PROTECTION LOG",
            font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT_MUTED
        ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(18, 6))

        self.log_box = ctk.CTkTextbox(
            frame, fg_color=CARD_BG, corner_radius=12, font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#E2E8F0", border_width=1, border_color="#1E293B"
        )
        self.log_box.grid(row=3, column=0, columnspan=3, sticky="nsew")
        self._append_log("[INIT] Nexora Shield Core Engine initialized.")
        self._append_log(f"[DB] Loaded {self.db.count()} malware signatures (SHA-256 / MD5 / Heuristics).")
        return frame

    def _metric_card(self, parent, row, col, title, value, color):
        card = ctk.CTkFrame(parent, fg_color=CARD_BG, corner_radius=12, border_width=1, border_color="#1E293B")
        card.grid(row=row, column=col, sticky="ew", padx=(0 if col == 0 else 8, 0 if col == 2 else 8))
        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=11, weight="bold"), text_color=TEXT_MUTED).pack(
            anchor="w", padx=18, pady=(14, 2)
        )
        val_lbl = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=28, weight="bold"), text_color=color)
        val_lbl.pack(anchor="w", padx=18, pady=(0, 14))
        return val_lbl

    # ---------------- VIEW 2: SCANNER ----------------
    def _build_scanner_view(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(3, weight=1)

        header = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=12)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header, text="On-Demand Malware & Signature Scanner",
            font=ctk.CTkFont(size=18, weight="bold")
        ).grid(row=0, column=0, padx=20, pady=(16, 4), sticky="w")

        ctk.CTkCheckBox(
            header, text="Auto-Quarantine detected threats immediately",
            variable=self.auto_quarantine, font=ctk.CTkFont(size=13)
        ).grid(row=1, column=0, padx=20, pady=(0, 16), sticky="w")

        btn_bar = ctk.CTkFrame(header, fg_color="transparent")
        btn_bar.grid(row=0, column=1, rowspan=2, padx=20)

        ctk.CTkButton(
            btn_bar, text="Scan Folder...", height=38, fg_color=ACCENT_CYAN,
            text_color="#0B0F19", font=ctk.CTkFont(weight="bold"),
            command=self._choose_folder_scan
        ).pack(side="left", padx=6)

        ctk.CTkButton(
            btn_bar, text="Scan Single File...", height=38, fg_color="#334155",
            command=self._choose_file_scan
        ).pack(side="left", padx=6)

        self.stop_btn = ctk.CTkButton(
            btn_bar, text="Stop", height=38, width=80, fg_color=ACCENT_RED,
            state="disabled", command=self._stop_scan
        )
        self.stop_btn.pack(side="left", padx=6)

        # Progress Card
        prog_card = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=12)
        prog_card.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        prog_card.grid_columnconfigure(0, weight=1)

        self.scan_status_lbl = ctk.CTkLabel(
            prog_card, text="Ready to scan. Select a directory or file.",
            font=ctk.CTkFont(size=13), text_color=TEXT_MUTED
        )
        self.scan_status_lbl.grid(row=0, column=0, padx=18, pady=(12, 6), sticky="w")

        self.scan_progress = ctk.CTkProgressBar(prog_card, height=10, progress_color=ACCENT_CYAN)
        self.scan_progress.grid(row=1, column=0, padx=18, pady=(0, 14), sticky="ew")
        self.scan_progress.set(0)

        ctk.CTkLabel(
            frame, text="DETECTION RESULTS", font=ctk.CTkFont(size=12, weight="bold"), text_color=TEXT_MUTED
        ).grid(row=2, column=0, sticky="w", pady=(4, 6))

        self.scan_results_box = ctk.CTkTextbox(
            frame, fg_color=CARD_BG, corner_radius=12, font=ctk.CTkFont(family="Consolas", size=12)
        )
        self.scan_results_box.grid(row=3, column=0, sticky="nsew")
        return frame

    # ---------------- VIEW 3: REAL-TIME SHIELD ----------------
    def _build_realtime_view(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)

        card = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=14)
        card.grid(row=0, column=0, sticky="ew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card, text="Active Real-Time File System Guard",
            font=ctk.CTkFont(size=18, weight="bold")
        ).grid(row=0, column=0, padx=22, pady=(20, 4), sticky="w")

        ctk.CTkLabel(
            card,
            text="Monitors high-risk entry folders (Downloads & Desktop) and automatically neutralizes dropped malware.",
            font=ctk.CTkFont(size=13), text_color=TEXT_MUTED
        ).grid(row=1, column=0, padx=22, pady=(0, 18), sticky="w")

        self.rt_switch = ctk.CTkSwitch(
            card, text="Protection Enabled", font=ctk.CTkFont(size=14, weight="bold"),
            progress_color=ACCENT_GREEN, command=self._toggle_realtime
        )
        self.rt_switch.select()
        self.rt_switch.grid(row=0, column=1, rowspan=2, padx=22)

        # Watched Paths List
        paths_card = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=14)
        paths_card.grid(row=1, column=0, sticky="ew", pady=16)

        ctk.CTkLabel(
            paths_card, text="PROTECTED PERIMETER DIRECTORIES",
            font=ctk.CTkFont(size=12, weight="bold"), text_color=TEXT_MUTED
        ).pack(anchor="w", padx=22, pady=(16, 8))

        for p in self.protector.watch_paths:
            ctk.CTkLabel(
                paths_card, text=f"  🛡  {p}", font=ctk.CTkFont(family="Consolas", size=13), text_color="#E2E8F0"
            ).pack(anchor="w", padx=22, pady=4)

        ctk.CTkLabel(paths_card, text="").pack(pady=4)
        return frame

    # ---------------- VIEW 4: QUARANTINE VAULT ----------------
    def _build_quarantine_view(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(1, weight=1)

        top = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=12)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top, text="Encrypted Quarantine Vault (.NXQ Isolation)",
            font=ctk.CTkFont(size=18, weight="bold")
        ).grid(row=0, column=0, padx=20, pady=(16, 2), sticky="w")

        ctk.CTkLabel(
            top, text="Isolated files are XOR-scrambled and stripped of execution rights. Restore only trusted files.",
            font=ctk.CTkFont(size=12), text_color=TEXT_MUTED
        ).grid(row=1, column=0, padx=20, pady=(0, 16), sticky="w")

        ctk.CTkButton(
            top, text="Refresh Vault", width=120, fg_color="#334155",
            command=self._refresh_quarantine_list
        ).grid(row=0, column=1, rowspan=2, padx=20)

        self.quarantine_scroll = ctk.CTkScrollableFrame(frame, fg_color=CARD_BG, corner_radius=12)
        self.quarantine_scroll.grid(row=1, column=0, sticky="nsew")
        self.quarantine_scroll.grid_columnconfigure(0, weight=1)
        return frame

    # ---------------- VIEW 5: SIGNATURE DATABASE ----------------
    def _build_signatures_view(self):
        frame = ctk.CTkFrame(self.main_area, fg_color="transparent")
        frame.grid_columnconfigure(0, weight=1)

        # Cloud Sync Card
        sync_card = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=12)
        sync_card.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        sync_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            sync_card, text="Threat Intelligence & Malware Signature Feed",
            font=ctk.CTkFont(size=18, weight="bold")
        ).grid(row=0, column=0, padx=20, pady=(16, 4), sticky="w")

        self.sig_count_lbl = ctk.CTkLabel(
            sync_card, text=f"Active local definitions: {self.db.count()} signatures",
            font=ctk.CTkFont(size=13), text_color=ACCENT_CYAN
        )
        self.sig_count_lbl.grid(row=1, column=0, padx=20, pady=(0, 16), sticky="w")

        self.sync_btn = ctk.CTkButton(
            sync_card, text="Sync Live MalwareBazaar Feed", height=38,
            fg_color=ACCENT_GREEN, text_color="#0B0F19", font=ctk.CTkFont(weight="bold"),
            command=self._sync_feed_async
        )
        self.sync_btn.grid(row=0, column=1, rowspan=2, padx=20)

        # Manual Hash Addition Card
        add_card = ctk.CTkFrame(frame, fg_color=CARD_BG, corner_radius=12)
        add_card.grid(row=1, column=0, sticky="ew")
        add_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            add_card, text="Add Custom SHA-256 / MD5 Malware Signature",
            font=ctk.CTkFont(size=15, weight="bold")
        ).grid(row=0, column=0, padx=20, pady=(16, 10), sticky="w")

        self.hash_entry = ctk.CTkEntry(
            add_card, placeholder_text="Paste 64-character SHA-256 or 32-character MD5 hash...", height=38
        )
        self.hash_entry.grid(row=1, column=0, padx=20, pady=6, sticky="ew")

        self.threat_name_entry = ctk.CTkEntry(
            add_card, placeholder_text="Threat label (e.g., Trojan.Win32.CustomSample)", height=38
        )
        self.threat_name_entry.grid(row=2, column=0, padx=20, pady=6, sticky="ew")

        ctk.CTkButton(
            add_card, text="Add Signature to Database", height=38, fg_color=ACCENT_CYAN,
            text_color="#0B0F19", font=ctk.CTkFont(weight="bold"),
            command=self._add_custom_signature
        ).grid(row=3, column=0, padx=20, pady=(10, 18), sticky="w")

        return frame

    # ---------------- ACTIONS & THREADED WORKERS ----------------
    def _append_log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.after(0, lambda: self._insert_log_line(f"[{ts}] {msg}\n"))

    def _insert_log_line(self, line: str):
        self.log_box.insert("end", line)
        self.log_box.see("end")

    def _refresh_stats(self):
        self.card_scanned.configure(text=str(self.total_scanned))
        self.card_threats.configure(text=str(self.threats_blocked))
        count = self.db.count()
        self.card_sigs.configure(text=str(count))
        if hasattr(self, "sig_count_lbl"):
            self.sig_count_lbl.configure(text=f"Active local definitions: {count} signatures")

    def _toggle_realtime(self):
        if self.rt_switch.get():
            self.protector.start()
            self.hero_title.configure(text="✔  SYSTEM PROTECTED — REAL-TIME SHIELD ACTIVE", text_color=ACCENT_GREEN)
        else:
            self.protector.stop()
            self.hero_title.configure(text="⚠  REAL-TIME SHIELD PAUSED — SYSTEM EXPOSED", text_color=ACCENT_AMBER)

    def _handle_realtime_threat(self, result: dict):
        self.threats_blocked += 1
        self._append_log(f"[BLOCKED] {result['name']} -> {result['threat']} ({result['method']})")
        self.after(0, self._refresh_stats)
        self.after(0, lambda: messagebox.showwarning(
            "Nexora Shield — Threat Blocked!",
            f"Real-Time Protection intercepted and quarantined a threat:\n\n"
            f"File: {result['name']}\n"
            f"Threat: {result['threat']}\n"
            f"Detection: {result['method']}"
        ))

    def _quick_scan_downloads(self):
        self.show_view("scanner")
        downloads = Path.home() / "Downloads"
        self._start_scan([downloads])

    def _choose_folder_scan(self):
        folder = filedialog.askdirectory(title="Select Folder to Scan")
        if folder:
            self._start_scan([Path(folder)])

    def _choose_file_scan(self):
        file_path = filedialog.askopenfilename(title="Select File to Scan")
        if file_path:
            self._start_scan([Path(file_path)])

    def _stop_scan(self):
        self.stop_scan_flag = True
        self.scan_status_lbl.configure(text="Stopping scan...")

    def _start_scan(self, targets: list):
        if self.scanning:
            return
        self.scanning = True
        self.stop_scan_flag = False
        self.stop_btn.configure(state="normal")
        self.scan_results_box.delete("1.0", "end")
        self.scan_progress.set(0)
        threading.Thread(target=self._run_scan_worker, args=(targets,), daemon=True).start()

    def _run_scan_worker(self, targets: list):
        files_to_scan = []
        for t in targets:
            if t.is_file():
                files_to_scan.append(t)
            elif t.is_dir():
                for root, _, files in os.walk(t):
                    for name in files:
                        files_to_scan.append(Path(root) / name)

        total = max(len(files_to_scan), 1)
        found = 0

        for idx, fpath in enumerate(files_to_scan, start=1):
            if self.stop_scan_flag:
                break
            try:
                self.total_scanned += 1
                if idx % 5 == 0 or idx == total:
                    prog = idx / total
                    self.after(0, lambda p=prog, n=fpath.name: (
                        self.scan_progress.set(p),
                        self.scan_status_lbl.configure(text=f"Scanning ({idx}/{total}): {n}")
                    ))

                detection = self.engine.scan_file(fpath)
                if detection:
                    found += 1
                    self.threats_blocked += 1
                    action = "Detected (Report Only)"
                    if self.auto_quarantine.get():
                        self.quarantine.isolate(detection)
                        action = "Quarantined & Neutralized"

                    entry = (
                        f"[!] THREAT: {detection['threat']} [{detection['severity']}]\n"
                        f"    File:   {detection['file']}\n"
                        f"    Method: {detection['method']}\n"
                        f"    SHA256: {detection['sha256']}\n"
                        f"    Action: {action}\n"
                        f"{'-'*68}\n"
                    )
                    self.after(0, lambda e=entry: self.scan_results_box.insert("end", e))
                    self._append_log(f"[SCAN HIT] {detection['name']} -> {detection['threat']}")
            except (PermissionError, OSError):
                continue

        self.scanning = False
        summary = f"Scan finished: {len(files_to_scan)} files inspected, {found} threats found."
        self.after(0, lambda: (
            self.scan_status_lbl.configure(text=summary),
            self.scan_progress.set(1.0),
            self.stop_btn.configure(state="disabled"),
            self._refresh_stats()
        ))
        if found == 0:
            self.after(0, lambda: self.scan_results_box.insert("end", "✔ No threats detected. All scanned files are clean.\n"))

    def _refresh_quarantine_list(self):
        for widget in self.quarantine_scroll.winfo_children():
            widget.destroy()

        items = self.quarantine.list_items()
        if not items:
            ctk.CTkLabel(
                self.quarantine_scroll, text="Vault is empty. No isolated threats.",
                font=ctk.CTkFont(size=14), text_color=TEXT_MUTED
            ).pack(pady=40)
            return

        for item in items:
            row = ctk.CTkFrame(self.quarantine_scroll, fg_color="#1E293B", corner_radius=10)
            row.pack(fill="x", padx=10, pady=6)
            row.grid_columnconfigure(0, weight=1)

            info = (
                f"{item['file_name']}   [{item['threat']}]\n"
                f"Original Path: {item['original_path']}   |   Isolated: {item['quarantined_at']}"
            )
            ctk.CTkLabel(row, text=info, justify="left", font=ctk.CTkFont(size=12)).grid(
                row=0, column=0, padx=14, pady=10, sticky="w"
            )

            qid = item["id"]
            ctk.CTkButton(
                row, text="Restore", width=85, fg_color=ACCENT_AMBER, text_color="#0B0F19",
                command=lambda i=qid: self._restore_item(i)
            ).grid(row=0, column=1, padx=6)

            ctk.CTkButton(
                row, text="Delete", width=85, fg_color=ACCENT_RED,
                command=lambda i=qid: self._delete_item(i)
            ).grid(row=0, column=2, padx=(0, 12))

    def _restore_item(self, qid: str):
        try:
            restored_path = self.quarantine.restore(qid)
            self._append_log(f"[RESTORED] File restored from vault: {restored_path}")
            self._refresh_quarantine_list()
        except Exception as e:
            messagebox.showerror("Restore Error", str(e))

    def _delete_item(self, qid: str):
        self.quarantine.delete_permanently(qid)
        self._append_log(f"[PURGED] Quarantined sample permanently deleted ({qid[:8]}).")
        self._refresh_quarantine_list()

    def _sync_feed_async(self):
        self.sync_btn.configure(state="disabled", text="Syncing...")
        threading.Thread(target=self._sync_worker, daemon=True).start()

    def _sync_worker(self):
        try:
            added = self.db.sync_malwarebazaar_feed()
            self._append_log(f"[FEED] Synced MalwareBazaar feed (+{added} new SHA-256 signatures).")
            self.after(0, lambda: (
                self._refresh_stats(),
                messagebox.showinfo("Threat Feed Updated", f"Successfully synced {added} new malware signatures.")
            ))
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Sync Failed", str(e)))
        finally:
            self.after(0, lambda: self.sync_btn.configure(state="normal", text="Sync Live MalwareBazaar Feed"))

    def _add_custom_signature(self):
        h = self.hash_entry.get().strip()
        name = self.threat_name_entry.get().strip() or "Custom.Malware.Signature"
        try:
            self.db.add_signature(h, name)
            self.hash_entry.delete(0, "end")
            self.threat_name_entry.delete(0, "end")
            self._refresh_stats()
            self._append_log(f"[DB] Added custom signature: {name} ({h[:16]}...)")
            messagebox.showinfo("Signature Added", f"Added {name} to Nexora Shield database.")
        except Exception as e:
            messagebox.showerror("Invalid Signature", str(e))


if __name__ == "__main__":
    app = NexoraShieldApp()
    app.mainloop()