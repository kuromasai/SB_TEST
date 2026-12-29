#!/usr/bin/env python3
"""
Station Blanche - Application PyQt5
Interface graphique pour le scan USB sécurisé
"""

import sys
import os
import re
import json
import glob
import fcntl
import signal
import shutil
import hashlib
import tempfile
import threading
import subprocess
from datetime import datetime

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QTextEdit, QProgressBar, QComboBox,
    QTabWidget, QFrame, QMessageBox
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer, QUrl
from PyQt5.QtGui import QTextCursor, QPixmap
from PyQt5.QtWebEngineWidgets import QWebEngineView, QWebEngineSettings

from clamav_limites import CLAMSCAN_ARGS, clamd_mismatch
from common import (
    BIN, LOGS, REPORTS, MOUNT, YARA_RULES, LOGO_PATH, CLAMAV_FILES, YARA_FILES, CLAMAV_MAX_AGE_DAYS,
    CHU_BLUE_DARK, CHU_BLUE_LIGHT, CHU_GRAY, CHU_BG, CHU_SURFACE, CHU_BORDER, CHU_TEXT,
    STATUS_GREEN, STATUS_ORANGE, STATUS_RED,
    affichable, load_json, write_json, clamav_db_info, age_days,
)

STEPS = [
    ("Inventaire",         "list_files.py"),
    ("ClamAV",             None),
    ("Vérif. archives",    "scan_archives.py"),
    ("YARA-X",             None),
    ("Analyse documents",  "scan_docs.py"),
    ("Parsing ClamAV",     "parse_clamav.py"),
    ("Parsing YARA",       "parse_yara.py"),
    ("Corrélation",        "correlate.py"),
    ("Quarantaine",        "quarantine.py"),
    ("Rapport",            "generate_report.py"),
    ("Envoi dashboard",    "export_scan.py"),
]
# Index de chaque étape, dérivé de STEPS : réordonner STEPS suffit
STEP_IDX = {label: i for i, (label, _) in enumerate(STEPS)}

# Délais maximum (secondes) : au-delà, le processus est tué et le scan échoue
PYTHON_TIMEOUT = 30 * 60
CLAMAV_TIMEOUT = 4 * 3600
YARA_COMPILE_TIMEOUT = 30 * 60
YARA_TIMEOUT = 4 * 3600
SYSTEM_CMD_TIMEOUT = 60
# Mise en file d'envoi : local uniquement (pas de réseau), donc rapide
EXPORT_TIMEOUT = 5 * 60

CLAMD_CONF = "/etc/clamav/clamd.conf"

# Verrou d'instance unique. Dans logs/ : exclu du rsync de l'installeur
INSTANCE_LOCK = f"{LOGS}/interface.lock"

YARA_COMPILED = f"{YARA_RULES}/compiled_rules.yarc"
YARA_COMPILED_SIG = f"{YARA_COMPILED}.sig"

# Montage sans relire le journal (ce qui écrirait sur la clé), si nécessaire
MOUNT_OPTIONS = "ro,nosuid,nodev,noexec"
NO_JOURNAL_OPTIONS = {
    "ext3": "noload", "ext4": "noload", "xfs": "norecovery",
    "f2fs": "norecovery", "btrfs": "rescue=nologreplay",
}

# FAT : noms de fichiers en UTF-8. Selon le noyau, un caractère inconnu serait sinon
# lu « ? » (nom trompeur non détecté, fichier impossible à ouvrir).
FS_OPTIONS = {"vfat": "utf8=1"}

# Un disque USB monté à l'un de ces endroits est celui du système : jamais proposé
SYSTEM_MOUNTPOINTS = {"/", "/boot", "/boot/efi", "/home", "/opt", "/usr", "/var", "[SWAP]"}

LSBLK_COLUMNS = "NAME,TYPE,SIZE,MOUNTPOINT,TRAN,FSTYPE,LABEL,SERIAL,VENDOR,MODEL,PARTTYPE"

# Partition « étendue » (table MBR) : simple contenant, ses partitions logiques sont
# listées à part par lsblk
EXTENDED_PARTTYPES = {"0x5", "0xf", "0x85"}

# Formats lisibles seulement avec un mot de passe (nom donné par blkid -> affichage)
ENCRYPTED_FSTYPES = {"BitLocker": "BitLocker", "crypto_LUKS": "LUKS"}

# Une partition sans système de fichiers n'est ignorée que si elle est entièrement à
# zéro (ex. partition réservée créée par Windows). Au-delà de cette taille, on ne la
# relit pas : elle est signalée illisible.
BLANK_CHECK_MAX = 256 * 1024 * 1024

STYLE = f"""
QMainWindow, QWidget {{
    background-color: {CHU_BG};
    color: {CHU_TEXT};
    font-family: 'IBM Plex Sans', 'Segoe UI', 'Arial', sans-serif;
}}

QLabel#title {{
    font-size: 22px;
    font-weight: 600;
    color: {CHU_BLUE_DARK};
    padding: 10px 0px 2px 0px;
    letter-spacing: 0.5px;
}}

QLabel#subtitle {{
    font-size: 11px;
    color: {CHU_GRAY};
    padding-bottom: 10px;
}}

QLabel#section {{
    font-size: 11px;
    font-weight: 600;
    color: {CHU_GRAY};
    text-transform: uppercase;
    letter-spacing: 1.5px;
    padding-top: 8px;
}}

QLabel#device_label {{
    font-size: 13px;
    color: {CHU_TEXT};
}}

QLabel#status_clean {{
    font-size: 15px;
    font-weight: 600;
    color: {STATUS_GREEN};
    padding: 6px;
}}
QLabel#status_infected {{
    font-size: 15px;
    font-weight: 600;
    color: {STATUS_RED};
    padding: 6px;
}}
QLabel#status_suspicious {{
    font-size: 15px;
    font-weight: 600;
    color: {STATUS_ORANGE};
    padding: 6px;
}}
QLabel#status_idle {{
    font-size: 13px;
    color: {CHU_GRAY};
    padding: 6px;
}}

QComboBox {{
    background-color: {CHU_SURFACE};
    color: {CHU_TEXT};
    border: 1px solid {CHU_BORDER};
    border-radius: 6px;
    padding: 6px 12px;
    font-size: 13px;
    min-width: 200px;
}}
QComboBox::drop-down {{
    border: none;
}}
QComboBox QAbstractItemView {{
    background-color: {CHU_SURFACE};
    color: {CHU_TEXT};
    border: 1px solid {CHU_BORDER};
    selection-background-color: {CHU_BLUE_LIGHT};
    selection-color: #ffffff;
}}

QPushButton#btn_scan {{
    background-color: {CHU_BLUE_DARK};
    color: #ffffff;
    border: none;
    border-radius: 6px;
    padding: 8px 22px;
    font-size: 13px;
    font-weight: 600;
}}
QPushButton#btn_scan:hover {{
    background-color: {CHU_BLUE_LIGHT};
}}
QPushButton#btn_scan:disabled {{
    background-color: #C7CDD3;
    color: #F2F5F8;
}}

QPushButton#btn_cancel {{
    background-color: {CHU_SURFACE};
    color: {STATUS_RED};
    border: 1px solid {STATUS_RED};
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 12px;
}}
QPushButton#btn_cancel:disabled {{
    color: #C7CDD3;
    border-color: {CHU_BORDER};
}}

QPushButton#btn_refresh {{
    background-color: {CHU_SURFACE};
    color: {CHU_GRAY};
    border: 1px solid {CHU_BORDER};
    border-radius: 6px;
    padding: 8px 14px;
    font-size: 12px;
}}
QPushButton#btn_refresh:hover {{
    background-color: {CHU_BG};
    color: {CHU_TEXT};
    border-color: {CHU_BLUE_LIGHT};
}}

QProgressBar {{
    background-color: {CHU_BORDER};
    border: none;
    border-radius: 4px;
    height: 8px;
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    background-color: {CHU_BLUE_LIGHT};
    border-radius: 4px;
}}

QLabel#progress_status {{
    font-size: 11px;
    font-weight: 600;
    color: {CHU_GRAY};
}}

QTextEdit {{
    background-color: {CHU_SURFACE};
    color: {CHU_TEXT};
    border: 1px solid {CHU_BORDER};
    border-radius: 6px;
    font-family: 'IBM Plex Mono', 'Consolas', 'Monospace';
    font-size: 11px;
    padding: 8px;
}}

QTabWidget::pane {{
    border: 1px solid {CHU_BORDER};
    border-radius: 6px;
    background-color: {CHU_SURFACE};
}}
QTabBar::tab {{
    background-color: {CHU_BG};
    color: {CHU_GRAY};
    border: 1px solid {CHU_BORDER};
    border-bottom: none;
    padding: 8px 18px;
    font-size: 12px;
    border-radius: 4px 4px 0 0;
}}
QTabBar::tab:selected {{
    background-color: {CHU_SURFACE};
    color: {CHU_BLUE_DARK};
    font-weight: 600;
    border-color: {CHU_BORDER};
}}

QFrame#separator {{
    color: {CHU_BORDER};
    background-color: {CHU_BORDER};
    max-height: 1px;
}}

QLabel#step_active {{
    color: {CHU_BLUE_DARK};
    font-size: 12px;
    font-weight: 600;
}}
QLabel#step_done {{
    color: {STATUS_GREEN};
    font-size: 12px;
}}
QLabel#step_idle {{
    color: #B7BEC6;
    font-size: 12px;
}}
"""


class StepError(Exception):
    """Erreur bloquante d'une étape : message affiché à l'opérateur."""


class ScanCancelled(Exception):
    """Scan interrompu par l'opérateur."""


def mountpoints(node):
    """Points de montage d'un périphérique lsblk et de tout ce qu'il contient."""
    found = {node.get("mountpoint")}
    for child in node.get("children") or []:
        found |= mountpoints(child)
    return found


def list_block_devices():
    """Clés USB analysables, via `lsblk -J`. Les disques internes ne sont jamais
    renvoyés : l'interface ne doit ni les proposer, ni les démonter.
    Renvoie un dict par clé, avec la liste de ses partitions (« partitions ») : un scan
    les analyse toutes. « name » est la partition s'il n'y en a qu'une, sinon le disque.
    Une clé sans table de partitions (« superfloppy ») est sa propre partition."""
    # errors : une étiquette de volume accentuée n'est pas toujours en UTF-8
    out = subprocess.check_output(
        ["lsblk", "-J", "-p", "-o", LSBLK_COLUMNS], text=True, encoding="utf-8",
        errors="replace", timeout=SYSTEM_CMD_TIMEOUT
    )
    devices = []

    def clean(value):
        return (value or "").strip()

    for disk in json.loads(out).get("blockdevices", []):
        if disk.get("type") != "disk" or clean(disk.get("tran")) != "usb":
            continue
        if mountpoints(disk) & SYSTEM_MOUNTPOINTS:
            continue
        disk_info = {
            "serial": clean(disk.get("serial")),
            "vendor": clean(disk.get("vendor")),
            "model": clean(disk.get("model")),
            "disk": clean(disk.get("name")),
        }
        members = [c for c in disk.get("children") or [] if c.get("type") == "part"
                   and clean(c.get("parttype")) not in EXTENDED_PARTTYPES]
        # Un système de fichiers peut aussi occuper le disque entier, avec ou sans
        # table de partitions (ex. image ISO copiée sur la clé)
        if clean(disk.get("fstype")):
            members.insert(0, disk)
        if not members:
            if clean(disk.get("size")) in ("", "0B"):
                continue  # lecteur de cartes vide
            # Ni partition ni format reconnu (clé entièrement chiffrée, non formatée) :
            # proposée quand même, le scan indiquera qu'elle est illisible
            members = [disk]
        partitions = [{k: clean(m.get(k)) for k in ("name", "size", "fstype", "label", "mountpoint")}
                      for m in members]

        def summary(key, separator=", "):
            return separator.join(dict.fromkeys(p[key] for p in partitions if p[key]))
        whole = partitions[0] if len(partitions) == 1 else {
            "name": disk_info["disk"], "size": clean(disk.get("size")), "fstype": summary("fstype", " + "),
            "label": summary("label"), "mountpoint": summary("mountpoint")}
        devices.append({**disk_info, **whole, "partitions": partitions,
                        "disk_size": clean(disk.get("size")),
                        "disk_partitions": [p["name"] for p in partitions]})
    return devices


def partition_dir(partition, disk):
    """Dossier de mount/ où monter une partition d'une clé qui en a plusieurs. Il
    commence le chemin des fichiers dans le rapport : numéro, puis nom de volume."""
    number = re.search(r"\d+$", partition["name"])
    name = f"partition{number.group()}" if partition["name"] != disk and number else "disque_entier"
    label = re.sub(r"[^\w.-]", "_", partition["label"])[:40]
    return f"{name}_{label}" if label else name


class ScanWorker(QThread):
    log_signal = pyqtSignal(str, str)   # message, level (info/warn/error/ok)
    step_signal = pyqtSignal(int)        # index de l'étape courante
    done_signal = pyqtSignal(str)        # chemin du rapport HTML
    error_signal = pyqtSignal(str)

    def __init__(self, device_info):
        super().__init__()
        self.device_info = device_info
        self.device = device_info["name"]
        self.scan_info = {}
        self._proc = None
        self._cancelled = False
        self._exported = False
        self._lock = threading.Lock()
        self._device_ids = {}    # {partition montée: numéro du périphérique}
        self._errors = []        # sortie d'erreur du dernier run_cmd avec stdout_path

    def emit_log(self, msg, level="info"):
        self.log_signal.emit(affichable(msg), level)

    def warn_operator(self, msg):
        """Avertissement qui limite la portée du scan : affiché dans le log et dans
        le rapport, et envoyé au dashboard."""
        self.emit_log(f"[!] {msg}", "warn")
        self.scan_info.setdefault("warnings", []).append(msg)
        self._write_scan_info()

    # ------------------------------------------------------------------
    # Exécution des processus (timeout + annulation)
    # ------------------------------------------------------------------
    @staticmethod
    def _kill(proc):
        # Le processus est lancé dans sa propre session : on tue tout le groupe
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def cancel(self):
        self._cancelled = True
        with self._lock:
            proc = self._proc
        if proc and proc.poll() is None:
            self._kill(proc)

    def _check_cancel(self):
        if self._cancelled:
            raise ScanCancelled()

    def run_cmd(self, cmd, timeout, stdout_path=None, max_err_lines=50, quiet_on_success=False,
                hide_suffix=None):
        """Lance `cmd`, affiche sa sortie dans le log et renvoie le code retour.
        Si `stdout_path` est donné, stdout y est aussi écrit et stderr est
        gardé à part (affiché à la fin, tronqué à `max_err_lines` lignes).
        Avec `quiet_on_success`, stderr n'est affiché qu'en cas d'échec ; en cas
        de succès, seul le nombre d'avertissements est indiqué.
        Les lignes finissant par `hide_suffix` sont écrites dans `stdout_path`
        sans être affichées."""
        self._check_cancel()
        err_file = tempfile.TemporaryFile() if stdout_path else None
        # --pdeathsig : si l'interface plante, l'étape en cours s'arrête avec elle, au
        # lieu de continuer à écrire dans logs/ pendant le scan de la fenêtre suivante.
        # surrogateescape : les noms de fichiers non UTF-8 sont écrits tels quels.
        proc = subprocess.Popen(
            ["setpriv", "--pdeathsig", "KILL", "--", *cmd], stdout=subprocess.PIPE,
            stderr=err_file if err_file else subprocess.STDOUT,
            text=True, encoding="utf-8", errors="surrogateescape", start_new_session=True
        )
        with self._lock:
            self._proc = proc
        if self._cancelled:
            self._kill(proc)

        timed_out = threading.Event()

        def on_timeout():
            timed_out.set()
            self._kill(proc)

        timer = threading.Timer(timeout, on_timeout)
        timer.daemon = True
        timer.start()
        out = (open(stdout_path, "w", encoding="utf-8", errors="surrogateescape")
               if stdout_path else None)
        try:
            for line in proc.stdout:
                line = line.rstrip()
                if line:
                    if not (hide_suffix and line.endswith(hide_suffix)):
                        self.emit_log(line)
                    if out:
                        out.write(line + "\n")
            proc.wait()
        finally:
            timer.cancel()
            if out:
                out.close()
            with self._lock:
                self._proc = None

        if err_file:
            err_file.seek(0)
            err_lines = [l.rstrip() for l in err_file.read().decode("utf-8", "replace").splitlines() if l.strip()]
            err_file.close()
            self._errors = err_lines
            if quiet_on_success and proc.returncode == 0:
                warnings = sum(1 for l in err_lines if l.lstrip().startswith("warning"))
                if warnings:
                    self.emit_log(f"[~] {warnings} avertissement(s) sans conséquence masqué(s)")
            else:
                if quiet_on_success:
                    # Échec : on montre d'abord les vraies erreurs, pas les avertissements
                    errors = [i for i, l in enumerate(err_lines) if l.lstrip().startswith("error")]
                    if errors:
                        err_lines = err_lines[errors[0]:]
                for l in err_lines[:max_err_lines]:
                    self.emit_log(l, "warn")
                if len(err_lines) > max_err_lines:
                    self.emit_log(f"[~] … {len(err_lines) - max_err_lines} ligne(s) supplémentaire(s) masquée(s)", "warn")

        self._check_cancel()
        if timed_out.is_set():
            raise StepError(f"Délai dépassé ({timeout // 60} min) : {os.path.basename(cmd[0])} interrompu.")
        return proc.returncode

    def run_python(self, script):
        return self.run_cmd(["python3", f"{BIN}/{script}"], PYTHON_TIMEOUT)

    def run_python_step(self, label, script):
        self.step_signal.emit(STEP_IDX[label])
        self.emit_log(f"[+] {label}")
        if self.run_python(script) != 0:
            raise StepError(f"Erreur lors de : {label}")

    # ------------------------------------------------------------------
    # Déroulement du scan
    # ------------------------------------------------------------------
    def run(self):
        try:
            self._run_scan()
        except ScanCancelled:
            self._export_scan("ANNULE", "Scan annulé par l'opérateur.")
            self.error_signal.emit("Scan annulé par l'opérateur.")
        except StepError as e:
            self._export_scan("ERREUR", str(e))
            self.error_signal.emit(str(e))
        except Exception as e:
            self._export_scan("ERREUR", f"Erreur inattendue : {e}")
            self.error_signal.emit(f"Erreur inattendue : {e}")

    def _export_scan(self, status, message=""):
        """Met le scan en file d'envoi vers le dashboard (export_scan.py).
        Jamais bloquant : un échec est signalé dans le log sans faire échouer
        le scan, et l'envoi réseau est fait à part par le service de synchro.
        Volontairement hors de run_cmd : il doit aussi tourner après une
        annulation, pour garder la trace du branchement de la clé."""
        # Pas de scan_info écrit par CE scan : ne pas renvoyer celui d'un scan précédent
        if self._exported or not self.scan_info:
            return
        self._exported = True
        cmd = ["python3", f"{BIN}/export_scan.py", "--statut", status]
        if message:
            cmd.append(f"--message={message}")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                                  timeout=EXPORT_TIMEOUT)
            for line in (proc.stdout + proc.stderr).splitlines():
                if line.strip():
                    self.emit_log(line, "warn" if proc.returncode else "info")
            if proc.returncode != 0:
                self.emit_log("[!] Envoi au dashboard non préparé — le résultat du scan reste valide", "warn")
        except Exception as e:
            self.emit_log(f"[!] Envoi au dashboard non préparé ({e}) — le résultat du scan reste valide", "warn")

    def _write_scan_info(self):
        write_json("scan_info.json", self.scan_info)

    def _run_scan(self):
        os.makedirs(LOGS, exist_ok=True)
        os.makedirs(MOUNT, exist_ok=True)
        os.makedirs(REPORTS, exist_ok=True)

        # Nettoyage logs précédents
        for pattern in ("*.json", "*.log", "*.exitcode", "*.ndjson", "*.txt", "*.tmp"):
            for f in glob.glob(f"{LOGS}/{pattern}"):
                os.remove(f)

        # Le nom choisi (ex. /dev/sdb1) désigne-t-il toujours la même clé ? Après un
        # débranchement, il peut être repris par un autre disque. Les informations
        # inconnues au moment du choix (udev pas encore passé) sont complétées.
        # Comparaison sur le disque : ses partitions apparaissent parfois une à une.
        current = next((d for d in list_block_devices() if d["disk"] == self.device_info["disk"]), None)
        same_key = current is not None and all(
            not self.device_info.get(k) or current[k] == self.device_info[k]
            for k in ("serial", "vendor", "model", "disk_size"))
        if same_key:
            self.device_info = current
            self.device = current["name"]
        partitions = self.device_info["partitions"]

        # Informations de traçabilité reprises dans le rapport
        now = datetime.now()
        ident = self.device_info.get("serial") or os.path.basename(self.device)
        self.scan_info = {
            "scan_id": f"{now:%Y-%m-%d_%H-%M-%S}_{re.sub(r'[^A-Za-z0-9._-]', '_', ident)}",
            "started": now.isoformat(),
            "operator": os.environ.get("SUDO_USER") or "root",
            "device": {k: self.device_info.get(k, "") for k in
                       ("name", "size", "fstype", "label", "serial", "vendor", "model")},
            "disk_partitions": self.device_info.get("disk_partitions", []),
        }
        self._write_scan_info()

        # Fraîcheur des signatures ClamAV
        clam_version, clam_date = clamav_db_info()
        clam_age = age_days(clam_date)
        self.emit_log(f"[~] Base ClamAV : {clam_version}")
        if clam_age is not None and clam_age > CLAMAV_MAX_AGE_DAYS:
            self.emit_log(f"[!] Base ClamAV datant de {clam_age} jours — mettre à jour les signatures", "warn")

        if not same_key:
            raise StepError("La clé sélectionnée n'est plus branchée — actualisez la liste.")

        # Point de montage déjà occupé (scan précédent interrompu)
        self._unmount()

        # Démontage automount existant (un périphérique peut avoir plusieurs points de montage)
        for partition in partitions:
            for existing in self._mountpoints_of(partition["name"]):
                self.emit_log(f"[~] Démontage automount : {existing}")
                subprocess.run(["umount", existing], timeout=SYSTEM_CMD_TIMEOUT)
            if self._mountpoints_of(partition["name"]):
                raise StepError("La clé est utilisée par un autre programme : fermez-le, puis relancez le scan.")

        protected = []  # partitions dont l'état d'origine (écriture permise) est à remettre
        try:
            for partition in partitions:
                if self._write_protect(partition["name"]):
                    protected.append(partition["name"])
            self._mount_all(partitions)
            self._run_pipeline()
        finally:
            # Démontage garanti, puis état d'origine de la clé
            if self._is_mounted():
                self.emit_log("[+] Démontage")
                self._unmount()
            for name in protected:
                subprocess.run(["blockdev", "--setrw", name],
                               stderr=subprocess.DEVNULL, timeout=SYSTEM_CMD_TIMEOUT)

    def _check_still_plugged(self):
        """Une clé retirée laisse des fichiers illisibles, que les étapes sautent :
        le scan échoue alors au lieu de donner un verdict."""
        for name, device_id in self._device_ids.items():
            try:
                unplugged = os.stat(name).st_rdev != device_id
            except OSError:
                unplugged = True
            if unplugged:
                raise StepError("La clé a été retirée pendant l'analyse.")

    @staticmethod
    def _mountpoints_of(name):
        out = subprocess.run(
            ["findmnt", "-n", "-o", "TARGET", "--source", name],
            capture_output=True, text=True, encoding="utf-8", errors="surrogateescape",
            timeout=SYSTEM_CMD_TIMEOUT
        ).stdout
        return [line.strip() for line in out.splitlines() if line.strip()]

    @staticmethod
    def _write_protect(name):
        """Interdit toute écriture sur la partition au niveau du noyau. `mount -o ro` ne
        suffit pas : il rejoue le journal d'une clé mal éjectée, donc la modifie.
        Renvoie True si l'état d'origine (écriture permise) est à remettre."""
        def read_only():
            return subprocess.run(["blockdev", "--getro", name], capture_output=True,
                                  text=True, timeout=SYSTEM_CMD_TIMEOUT).stdout.strip() == "1"
        if read_only():
            return False
        subprocess.run(["blockdev", "--setro", name], timeout=SYSTEM_CMD_TIMEOUT)
        if not read_only():
            raise StepError("Impossible de protéger la clé en écriture.")
        return True

    def _mount_all(self, partitions):
        """Monte la partition dans MOUNT ou, s'il y en a plusieurs, chacune dans un
        sous-dossier : le reste du pipeline les voit comme une seule arborescence. Une
        partition illisible est ajoutée à l'inventaire, suspecte, par list_files.py."""
        several = len(partitions) > 1
        if several:
            self.emit_log(f"[+] {len(partitions)} partitions sur la clé : toutes sont analysées")
            # Sous-dossiers en mémoire : rien ne reste dans MOUNT après le démontage
            subprocess.run(["mount", "-t", "tmpfs", "-o", "size=1M,mode=700,nosuid,nodev,noexec",
                            "station-blanche", MOUNT], check=True, timeout=SYSTEM_CMD_TIMEOUT)
        unreadable = []
        for partition in partitions:
            self._check_cancel()
            name = partition["name"]
            folder = partition_dir(partition, self.device_info["disk"]) if several else ""
            target = os.path.join(MOUNT, folder) if several else MOUNT
            os.makedirs(target, exist_ok=True)
            if self._mount(name, target, folder):
                continue
            if several:
                os.rmdir(target)
            if several and self._is_blank(name):
                self.emit_log(f"[~] {name} : partition vide, ignorée")
                continue
            fstype = self._fstype(name)
            if fstype in ENCRYPTED_FSTYPES:
                reason = f"chiffrée avec {ENCRYPTED_FSTYPES[fstype]}"
            else:
                reason = f"système de fichiers {fstype} illisible" if fstype else "format non reconnu"
            unreadable.append({"name": name, "reason": reason})
        self._check_still_plugged()
        if not self._device_ids:
            details = " ; ".join(f"{u['name']} {u['reason']}" for u in unreadable) or "partitions vides"
            raise StepError(f"Aucune partition lisible, la clé n'a pas été analysée : {details}.")
        if unreadable:
            self.scan_info["unreadable_partitions"] = unreadable
            for u in unreadable:
                self.warn_operator(f"Partition {u['name']} non analysée : {u['reason']}. "
                                   "Son contenu est inconnu, la clé ne peut pas être déclarée propre.")

    @staticmethod
    def _fstype(name):
        return subprocess.run(["blkid", "-p", "-s", "TYPE", "-o", "value", name], capture_output=True,
                              text=True, errors="replace", timeout=SYSTEM_CMD_TIMEOUT).stdout.strip()

    @staticmethod
    def _is_blank(name):
        """Vrai si la partition ne contient que des zéros (petites partitions seulement)."""
        try:
            with open(name, "rb") as f:
                size = f.seek(0, os.SEEK_END)
                f.seek(0)
                return size <= BLANK_CHECK_MAX and not any(
                    chunk.strip(b"\0") for chunk in iter(lambda: f.read(1024 * 1024), b""))
        except OSError:
            return False

    def _mount(self, name, target, folder):
        """Monte une partition en lecture seule. Renvoie False si elle est illisible."""
        def mount(options):
            return subprocess.run(["mount", "-o", options, name, target],
                                  capture_output=True, text=True, errors="replace",
                                  timeout=SYSTEM_CMD_TIMEOUT)

        self.emit_log(f"[+] Montage de {name} en lecture seule{f' ({folder})' if folder else ''}")
        try:
            device_id = os.stat(name).st_rdev
        except OSError:
            raise StepError("La clé a été retirée pendant l'analyse.")
        fstype = self._fstype(name)
        base_options = MOUNT_OPTIONS
        if folder and name == self.device_info["disk"]:
            # Le noyau refuse de monter à la fois un disque et l'une de ses partitions
            base_options += ",loop"
        result = mount(f"{base_options},{FS_OPTIONS[fstype]}" if fstype in FS_OPTIONS else base_options)
        no_journal = NO_JOURNAL_OPTIONS.get(fstype)
        if result.returncode == 0:
            self._device_ids[name] = device_id
            return True
        # Clé protégée en écriture et journal à rejouer : le noyau refuse le montage
        if no_journal and mount(f"{base_options},{no_journal}").returncode == 0:
            self._device_ids[name] = device_id
            # Les derniers fichiers écrits ne sont peut-être que dans le journal, donc
            # invisibles ici : list_files.py ajoute une entrée qui rend la clé suspecte.
            self.scan_info.setdefault("unread_journal", []).append(folder)
            self.warn_operator(
                f"Clé mal éjectée{f' ({folder})' if folder else ''} : des fichiers récents peuvent "
                "manquer à l'analyse. La rebrancher sur son poste d'origine, l'éjecter proprement, "
                "puis relancer un scan.")
            return True
        self.emit_log(result.stderr.strip(), "warn")
        return False

    def _unmount(self):
        """Libère MOUNT et ses sous-dossiers, même occupés ou montés plusieurs fois."""
        while self._is_mounted():
            if subprocess.run(["umount", "-R", MOUNT], timeout=SYSTEM_CMD_TIMEOUT).returncode != 0:
                self.emit_log("[!] Démontage refusé, démontage différé (umount -l)", "warn")
                if subprocess.run(["umount", "-R", "-l", MOUNT], timeout=SYSTEM_CMD_TIMEOUT).returncode != 0:
                    return

    @staticmethod
    def _is_mounted():
        return subprocess.run(["mountpoint", "-q", MOUNT],
                              timeout=SYSTEM_CMD_TIMEOUT).returncode == 0

    def _clamd_usable(self):
        """clamd est utilisé s'il répond et si sa configuration a les limites et les
        alertes attendues (clamav_limites.py) ; sinon on retombe sur clamscan."""
        if not shutil.which("clamdscan"):
            return False
        try:
            with open(CLAMD_CONF) as f:
                conf = f.read()
        except OSError:
            return False
        mismatch = clamd_mismatch(conf)
        if mismatch:
            self.emit_log(f"[~] clamd ignoré : « {mismatch} » absent de {CLAMD_CONF}", "warn")
            return False
        try:
            return subprocess.run(["clamdscan", "--ping=1"], capture_output=True,
                                  timeout=15).returncode == 0
        except Exception:
            return False

    def _run_pipeline(self):
        # Étape : Inventaire
        self.run_python_step("Inventaire", "list_files.py")

        # Étape : ClamAV
        # ClamAV reçoit la liste des fichiers de l'inventaire et répond pour chacun.
        # Sa sortie sert de journal : clamscan n'écrit pas les fichiers « OK » dans --log.
        self.step_signal.emit(STEP_IDX["ClamAV"])
        use_clamd = self._clamd_usable()
        if use_clamd:
            # clamd garde les signatures en mémoire : pas de rechargement à chaque scan.
            # --fdpass : clamd (utilisateur clamav) lit les fichiers via nos descripteurs.
            engine = "clamdscan (démon clamd)"
            cmd = ["clamdscan", "--fdpass", "--stdout", f"--file-list={CLAMAV_FILES}"]
        else:
            engine = "clamscan"
            cmd = ["clamscan", "--stdout", *CLAMSCAN_ARGS, f"--file-list={CLAMAV_FILES}"]
        self.scan_info["clamav_engine"] = engine
        self._write_scan_info()
        self.emit_log(f"[+] Scan ClamAV en cours ({engine})...")
        clam_exit = self.run_cmd(cmd, CLAMAV_TIMEOUT, stdout_path=f"{LOGS}/clamav.log",
                                 hide_suffix=": OK" if use_clamd else None)
        with open(f"{LOGS}/clamav.exitcode", "w") as f:
            f.write(str(clam_exit))
        if clam_exit not in (0, 1, 2):
            # Négatif = tué par un signal (ex. mémoire insuffisante)
            raise StepError(f"ClamAV s'est arrêté avant la fin (code {clam_exit}).")
        if clam_exit == 2:
            # Code 2 = au moins une erreur. Si le scan est allé au bout (résumé
            # présent), ce sont des erreurs par fichier : parse_clamav.py les
            # signale fichier par fichier (verdict SUSPECT). Sinon, échec réel.
            try:
                with open(f"{LOGS}/clamav.log", errors="replace") as f:
                    completed = "SCAN SUMMARY" in f.read()
            except OSError:
                completed = False
            if not completed:
                raise StepError("ClamAV a rencontré une erreur (code 2).")
            # clamdscan écrit son résumé même si le démon s'est arrêté en route
            if use_clamd and not self._clamd_usable():
                raise StepError("Le démon ClamAV (clamd) s'est arrêté pendant l'analyse.")
            self.emit_log("[!] ClamAV n'a pas pu lire certains fichiers — ils seront marqués suspects", "warn")

        # Étape : Vérification archives (mot de passe / chiffrement)
        self.run_python_step("Vérif. archives", "scan_archives.py")

        # Étape : YARA-X
        self.step_signal.emit(STEP_IDX["YARA-X"])
        compiled = self._ensure_compiled_yara_rules()
        self.emit_log("[+] Scan YARA-X en cours...")
        # Liste de l'inventaire plutôt que --recursive : `yr` plante sur un nom de
        # fichier invalide en UTF-8 (cf YARA_LINKS dans common.py).
        yara_exit = self.run_cmd(
            ["yr", "scan", "--scan-list", "--output-format=ndjson",
             "--compiled-rules", compiled, YARA_FILES],
            YARA_TIMEOUT, stdout_path=f"{LOGS}/yara.ndjson"
        )
        with open(f"{LOGS}/yara.exitcode", "w") as f:
            f.write(str(yara_exit))
        if yara_exit != 0:
            # Contrairement à yara classique (exit 1 = matches trouvés), yara-x
            # réserve un code non nul aux erreurs réelles.
            raise StepError(f"YARA-X a rencontré une erreur (code {yara_exit}).")
        if any(line.startswith("error") for line in self._errors):
            # `yr` renvoie 0 même s'il n'a pas pu ouvrir un fichier
            raise StepError("YARA-X n'a pas pu lire certains fichiers (clé retirée ou défectueuse ?).")

        # Étapes Python restantes
        self.run_python_step("Analyse documents", "scan_docs.py")
        self._check_still_plugged()
        self.run_python_step("Parsing ClamAV", "parse_clamav.py")
        self.run_python_step("Parsing YARA", "parse_yara.py")
        self.run_python_step("Corrélation", "correlate.py")
        self.run_python_step("Quarantaine", "quarantine.py")
        self.run_python_step("Rapport", "generate_report.py")

        # Étape : Envoi dashboard (non bloquante, cf _export_scan)
        self.step_signal.emit(STEP_IDX["Envoi dashboard"])
        self.emit_log("[+] Envoi dashboard")
        self._export_scan("TERMINE")

        # Trouver le rapport le plus récent
        reports = sorted(glob.glob(f"{REPORTS}/report_*.html"))
        if not reports:
            raise StepError("Rapport introuvable après génération.")
        self.done_signal.emit(reports[-1])

    def _ensure_compiled_yara_rules(self):
        """Compile les règles une seule fois (`yr compile`) et réutilise le
        résultat tant que les fichiers de règles ne changent pas. Si la compilation
        échoue (règle invalide après une mise à jour), la dernière version compilée
        est utilisée, avec un avertissement.

        Certaines règles de signature-base utilisent des variables externes
        (filename, extension, owner...) non fournies ici : elles font échouer
        la compilation et sont exclues via external-variable-rules.txt. Comme
        `yr` prend un dossier et pas une liste d'exclusion, les règles gardées
        sont liées dans un dossier filtré temporaire."""
        all_rule_files = sorted(glob.glob(f"{YARA_RULES}/**/*.yar", recursive=True))
        if not all_rule_files:
            raise StepError(f"Aucune règle YARA trouvée dans {YARA_RULES}/")

        excluded_list_path = f"{YARA_RULES}/signature-base/yara/external-variable-rules.txt"
        excluded_names = set()
        if os.path.exists(excluded_list_path):
            with open(excluded_list_path) as f:
                excluded_names = {line.strip() for line in f if line.strip()}
        kept_files = [p for p in all_rule_files if os.path.basename(p) not in excluded_names]

        # Empreinte : liste des règles gardées + taille/date + version de yr
        yr_version = subprocess.run(["yr", "--version"], capture_output=True, text=True,
                                    timeout=SYSTEM_CMD_TIMEOUT).stdout.strip()
        digest = hashlib.sha256(yr_version.encode())
        for p in kept_files:
            st = os.stat(p)
            digest.update(f"{p}|{st.st_size}|{st.st_mtime_ns}\n".encode())
        signature = digest.hexdigest()

        try:
            with open(YARA_COMPILED_SIG) as f:
                up_to_date = f.read().strip() == signature and os.path.exists(YARA_COMPILED)
        except OSError:
            up_to_date = False
        if up_to_date:
            self.emit_log(f"[+] {len(kept_files)} fichier(s) de règles YARA (déjà compilés, "
                          f"{len(all_rule_files) - len(kept_files)} exclu(s) car variables externes)")
            return YARA_COMPILED

        self.emit_log(f"[+] Compilation de {len(kept_files)} fichier(s) de règles YARA "
                      f"({len(all_rule_files) - len(kept_files)} exclu(s) car variables externes)...")
        try:
            self._compile_yara_rules(kept_files)
        except (StepError, OSError) as e:
            if not self._compiled_rules_valid():
                raise StepError(f"{e} Aucune version compilée valide à utiliser à la place.")
            date = datetime.fromtimestamp(os.path.getmtime(YARA_COMPILED))
            self.warn_operator(
                f"Règles YARA invalides : compilation impossible, version du {date:%d/%m/%Y} "
                "utilisée à la place. Prévenir l'administrateur.")
            return YARA_COMPILED
        with open(YARA_COMPILED_SIG, "w") as f:
            f.write(signature)
        self.emit_log("[+] Règles YARA compilées")
        return YARA_COMPILED

    def _compiled_rules_valid(self):
        """Vrai si `yr` sait relire YARA_COMPILED (fichier absent, abîmé, ou écrit par
        une autre version de YARA-X : inutilisable)."""
        with tempfile.NamedTemporaryFile() as empty:
            return os.path.exists(YARA_COMPILED) and self.run_cmd(
                ["yr", "scan", "--compiled-rules", YARA_COMPILED, empty.name],
                YARA_COMPILE_TIMEOUT, stdout_path=os.devnull) == 0

    def _compile_yara_rules(self, kept_files):
        # Dossier caché dans yara_rules/ : même système de fichiers (hardlinks
        # possibles) et ignoré par le glob ci-dessus en cas de reliquat.
        filtered_dir = tempfile.mkdtemp(prefix=".yara_filtered_", dir=YARA_RULES)
        tmp_out = f"{YARA_COMPILED}.tmp"
        try:
            for rule_path in kept_files:
                dest = os.path.join(filtered_dir, os.path.relpath(rule_path, YARA_RULES))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                # Hardlink plutôt que symlink : yr pourrait ne pas suivre les
                # liens symboliques et charger silencieusement 0 règle.
                try:
                    os.link(rule_path, dest)
                except OSError:
                    shutil.copy2(rule_path, dest)
            ret = self.run_cmd(["yr", "compile", "--output", tmp_out, filtered_dir],
                               YARA_COMPILE_TIMEOUT, stdout_path=os.devnull,
                               quiet_on_success=True)
        finally:
            shutil.rmtree(filtered_dir, ignore_errors=True)
        if ret != 0 or not os.path.exists(tmp_out):
            raise StepError(f"Échec de la compilation des règles YARA (code {ret}) — voir le log.")
        os.replace(tmp_out, YARA_COMPILED)


class StationBlanche(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Station Blanche")
        self.setMinimumSize(900, 650)
        self.worker = None
        self.scan_running = False
        self._devices = {}
        self._last_usb = set()
        self._build_ui()
        self._refresh_devices()

        # Timer de détection USB
        self.usb_timer = QTimer()
        self.usb_timer.timeout.connect(self._auto_detect_usb)
        self.usb_timer.start(2000)

    def _build_ui(self):
        self.setStyleSheet(STYLE)
        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(24, 20, 24, 20)
        root.setSpacing(0)

        # Header
        header_row = QHBoxLayout()
        header_row.setSpacing(14)

        logo_pixmap = QPixmap(LOGO_PATH)
        if not logo_pixmap.isNull():
            logo_label = QLabel()
            logo_label.setPixmap(
                logo_pixmap.scaledToHeight(40, Qt.SmoothTransformation)
            )
            header_row.addWidget(logo_label)

        title_col = QVBoxLayout()
        title_col.setSpacing(0)

        title = QLabel("Station Blanche")
        title.setObjectName("title")
        title_col.addWidget(title)

        subtitle = QLabel("Analyse de périphériques USB")
        subtitle.setObjectName("subtitle")
        title_col.addWidget(subtitle)

        header_row.addLayout(title_col)
        header_row.addStretch()
        root.addLayout(header_row)

        sep = QFrame()
        sep.setObjectName("separator")
        sep.setFrameShape(QFrame.HLine)
        root.addWidget(sep)
        root.addSpacing(14)

        # Sélection périphérique
        dev_label = QLabel("PÉRIPHÉRIQUE")
        dev_label.setObjectName("section")
        root.addWidget(dev_label)
        root.addSpacing(6)

        dev_row = QHBoxLayout()
        dev_row.setSpacing(8)

        self.combo = QComboBox()
        dev_row.addWidget(self.combo)

        btn_refresh = QPushButton("↻ Actualiser")
        btn_refresh.setObjectName("btn_refresh")
        btn_refresh.clicked.connect(self._refresh_devices)
        dev_row.addWidget(btn_refresh)

        self.btn_scan = QPushButton("Lancer le scan")
        self.btn_scan.setObjectName("btn_scan")
        self.btn_scan.clicked.connect(self._start_scan)
        dev_row.addWidget(self.btn_scan)

        self.btn_cancel = QPushButton("Annuler")
        self.btn_cancel.setObjectName("btn_cancel")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self._cancel_scan)
        dev_row.addWidget(self.btn_cancel)

        dev_row.addStretch()
        root.addLayout(dev_row)
        root.addSpacing(16)

        # Étapes de progression
        steps_label = QLabel("PROGRESSION")
        steps_label.setObjectName("section")
        root.addWidget(steps_label)
        root.addSpacing(8)

        progress_row = QHBoxLayout()
        progress_row.setSpacing(10)

        self.progress = QProgressBar()
        self.progress.setMaximum(len(STEPS))
        self.progress.setValue(0)
        progress_row.addWidget(self.progress, 1)

        self.progress_status = QLabel("0 %")
        self.progress_status.setObjectName("progress_status")
        self.progress_status.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.progress_status.setFixedWidth(50)
        progress_row.addWidget(self.progress_status)

        root.addLayout(progress_row)
        root.addSpacing(10)

        # Status
        self.status_label = QLabel("En attente d'un périphérique")
        self.status_label.setObjectName("status_idle")
        self.status_label.setAlignment(Qt.AlignCenter)
        root.addWidget(self.status_label)
        root.addSpacing(12)

        sep2 = QFrame()
        sep2.setObjectName("separator")
        sep2.setFrameShape(QFrame.HLine)
        root.addWidget(sep2)
        root.addSpacing(10)

        # Onglets logs / rapport
        self.tabs = QTabWidget()
        root.addWidget(self.tabs)

        # Onglet logs
        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.tabs.addTab(self.log_view, "Logs")

        # Onglet rapport — le rapport n'a besoin d'aucun JavaScript : on le
        # désactive (défense en profondeur, l'appli tourne en root et --no-sandbox)
        self.web_view = QWebEngineView()
        settings = self.web_view.settings()
        settings.setAttribute(QWebEngineSettings.JavascriptEnabled, False)
        settings.setAttribute(QWebEngineSettings.LocalContentCanAccessRemoteUrls, False)
        self.web_view.setHtml(f"<body style='background:{CHU_SURFACE};color:{CHU_GRAY};font-family:sans-serif;padding:40px;text-align:center'><p style='margin-top:80px'>Le rapport apparaîtra ici à la fin du scan.</p></body>")
        self.tabs.addTab(self.web_view, "Rapport")

    def _refresh_devices(self):
        if self.scan_running:
            return
        previous = self.combo.currentData()
        self.combo.clear()
        self._devices = {}
        try:
            for dev in list_block_devices():
                self._devices[dev["name"]] = dev
                label = f"{dev['name']}  [{dev['size'] or '?'}]"
                if dev["label"]:
                    label += f"  « {dev['label']} »"
                if len(dev["partitions"]) > 1:
                    label += f"  {len(dev['partitions'])} partitions"
                if dev["mountpoint"]:
                    label += f"  monté sur {dev['mountpoint']}"
                self.combo.addItem(label, dev["name"])
            if not self._devices:
                self.combo.addItem("Aucune clé USB détectée")
        except Exception as e:
            self.combo.addItem(f"Erreur : {e}")
        if previous:
            idx = self.combo.findData(previous)
            if idx >= 0:
                self.combo.setCurrentIndex(idx)

    def _auto_detect_usb(self):
        if self.scan_running:
            return
        try:
            usb = {d["name"] for d in list_block_devices()}
        except Exception:
            return
        if usb == self._last_usb:
            return
        new_devs = usb - self._last_usb
        self._last_usb = usb
        self._refresh_devices()
        if new_devs:
            for i in range(self.combo.count()):
                if self.combo.itemData(i) in new_devs:
                    self.combo.setCurrentIndex(i)
                    break
            self._log("[~] Nouveau périphérique USB détecté — prêt au scan.", "info")

    def _set_running(self, running):
        self.scan_running = running
        self.btn_scan.setEnabled(not running)
        self.btn_cancel.setEnabled(running)

    def _start_scan(self):
        device = self.combo.currentData()
        dev_info = self._devices.get(device) if device else None
        if not dev_info:
            QMessageBox.warning(self, "Station Blanche", "Aucun périphérique sélectionné.")
            return

        self.log_view.clear()
        self._set_running(True)
        self.progress.setValue(0)
        self.progress_status.setText("0 %")
        self.status_label.setText("Scan en cours…")
        self.status_label.setObjectName("status_idle")
        self.status_label.setStyleSheet(f"font-size:13px; color:{CHU_BLUE_DARK}; padding:6px;")
        self.tabs.setCurrentIndex(0)

        self.worker = ScanWorker(dev_info)
        self.worker.log_signal.connect(self._log)
        self.worker.step_signal.connect(self._on_step)
        self.worker.done_signal.connect(self._on_done)
        self.worker.error_signal.connect(self._on_error)
        self.worker.start()

    def _cancel_scan(self):
        if self.worker and self.worker.isRunning():
            self._log("[~] Annulation demandée — arrêt de l'étape en cours…", "warn")
            self.btn_cancel.setEnabled(False)
            self.worker.cancel()

    def closeEvent(self, event):
        # Fermer pendant un scan détruirait le QThread en cours (plantage,
        # clé laissée montée) : on annule proprement et on attend la fin.
        if self.worker and self.worker.isRunning():
            answer = QMessageBox.question(
                self, "Station Blanche",
                "Un scan est en cours. L'annuler et quitter ?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No
            )
            if answer != QMessageBox.Yes:
                event.ignore()
                return
            self.worker.cancel()
            self.worker.wait(120000)
        event.accept()

    def _log(self, msg, level="info"):
        colors = {
            "info":  CHU_GRAY,
            "ok":    STATUS_GREEN,
            "warn":  STATUS_ORANGE,
            "error": STATUS_RED,
        }
        color = colors.get(level, CHU_GRAY)
        if "[+]" in msg or "[✓]" in msg:
            color = STATUS_GREEN
        elif "[-]" in msg:
            color = STATUS_RED
        elif "[!]" in msg or "[~]" in msg:
            color = STATUS_ORANGE

        # Échapper les caractères HTML pour éviter une injection depuis les sorties d'outils
        safe_msg = msg.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self.log_view.append(f'<span style="color:{color}">{safe_msg}</span>')
        self.log_view.moveCursor(QTextCursor.End)

    def _update_progress_status(self):
        total = self.progress.maximum() or 1
        pct = int(round(self.progress.value() / total * 100))
        self.progress_status.setText(f"{pct} %")

    def _on_step(self, idx):
        self.progress.setValue(idx)
        self._update_progress_status()

    def _on_done(self, report_path):
        self._set_running(False)
        self.progress.setValue(len(STEPS))
        self._update_progress_status()

        self._log(f"[✓] Rapport : {report_path}", "ok")

        # Verdict lu dans correlation.json
        verdict = "INCONNU"
        verdict_style = f"font-size:15px; font-weight:bold; color:{CHU_GRAY}; padding:6px;"
        try:
            corr = load_json("correlation.json")
            infected = sum(1 for v in corr.values() if v["verdict"] == "INFECTED")
            suspicious = sum(1 for v in corr.values() if v["verdict"] == "SUSPICIOUS")
            unanalyzed = sum(1 for v in corr.values() if v["verdict"] == "NON_ANALYSE")
            if infected:
                verdict = f"⚠ INFECTÉ — {infected} fichier(s)"
                verdict_style = f"font-size:15px; font-weight:bold; color:{STATUS_RED}; padding:6px;"
            elif suspicious:
                verdict = f"⚠ SUSPECT — {suspicious} fichier(s)"
                verdict_style = f"font-size:15px; font-weight:bold; color:{STATUS_ORANGE}; padding:6px;"
            elif unanalyzed:
                # Ni alerte, ni « PROPRE » : le contenu de ces fichiers est inconnu
                verdict = f"Rien de suspect — {unanalyzed} fichier(s) ne peuvent être analysés"
                verdict_style = f"font-size:15px; font-weight:bold; color:{CHU_BLUE_DARK}; padding:6px;"
            else:
                verdict = "✓ PROPRE"
                verdict_style = f"font-size:15px; font-weight:bold; color:{STATUS_GREEN}; padding:6px;"
            unreadable = len(load_json("scan_info.json", {}).get("unreadable_partitions", []))
            if unreadable:
                verdict += f" — {unreadable} partition(s) non analysée(s)"
        except Exception as e:
            self._log(f"[!] Impossible de lire le verdict (correlation.json) : {e}", "warn")

        self.status_label.setText(verdict)
        self.status_label.setStyleSheet(verdict_style)

        # Afficher le rapport dans l'onglet
        self.web_view.load(QUrl.fromLocalFile(report_path))
        self.tabs.setCurrentIndex(1)

    def _on_error(self, msg):
        self._set_running(False)
        self._log(f"[-] ERREUR : {msg}", "error")
        text = "Erreur lors du scan"
        infected = self._infected_before_stop()
        if infected:
            text = f"⚠ SCAN INTERROMPU — {infected} fichier(s) INFECTÉ(S) déjà trouvé(s)"
            msg += f"\n\n{infected} fichier(s) infecté(s) avaient déjà été trouvés : ne pas utiliser la clé."
            self._log(f"[-] {infected} fichier(s) infecté(s) trouvé(s) avant l'interruption", "error")
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f"font-size:15px; font-weight:bold; color:{STATUS_RED}; padding:6px;")
        if self.isVisible():
            QMessageBox.critical(self, "Erreur — Station Blanche", msg)


    def _infected_before_stop(self):
        """Fichiers infectés trouvés avant l'annulation ou l'erreur (export_scan.py a
        écrit une corrélation partielle)."""
        if not self.worker or not self.worker.scan_info:
            return 0  # logs/ contient encore le scan précédent
        try:
            return sum(1 for v in load_json("correlation.json", {}).values() if v["verdict"] == "INFECTED")
        except (OSError, ValueError):
            return 0


def acquire_instance_lock():
    """Verrou d'instance unique : deux fenêtres partageraient logs/ et mount/, et
    mélangeraient leurs résultats. Renvoie le fichier à garder ouvert, ou None si une
    fenêtre est déjà ouverte. Le noyau libère le verrou à la fin du processus, même
    après un plantage."""
    os.makedirs(LOGS, exist_ok=True)
    lock = open(INSTANCE_LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        return None
    return lock


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[-] Cette application doit être lancée en root (sudo).")
        sys.exit(1)

    # Désactiver le session manager Qt (erreur XSMP quand lancé en root)
    os.environ["SESSION_MANAGER"] = ""

    sys.argv += ["--no-sandbox"]
    app = QApplication(sys.argv)
    app.setApplicationName("Station Blanche")
    instance_lock = acquire_instance_lock()
    if instance_lock is None:
        message = "Station Blanche est déjà ouverte. Utilisez la fenêtre existante."
        print(f"[-] {message}")
        QMessageBox.warning(None, "Station Blanche", message)
        sys.exit(1)
    window = StationBlanche()
    window.show()
    sys.exit(app.exec_())
