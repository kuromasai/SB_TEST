#!/usr/bin/env python3
"""
test_station.py — Vérifie le comportement de la station autour du scan : choix de la
clé, montage sans modification, noms de fichiers inhabituels, gros fichiers, mise à
jour des signatures, instance unique, scan interrompu.

Exécute le vrai code dans un dossier temporaire, sur des images disque montées en
loop (la « clé »), avec le vrai ClamAV et le vrai YARA-X, et des signatures de test
inoffensives. Ne touche ni à /opt/station-blanche, ni au clamd du système, ni à une clé.

À lancer en root sur Debian 13 avec ClamAV, YARA-X et PyQt5 :
    sudo python3 file_test_sb/test_station.py
Pour vérifier qu'un test échoue sur une ancienne version (dossier du dépôt) :
    sudo SB_SOURCE=/chemin/ancienne_version python3 file_test_sb/test_station.py
"""
import glob
import gzip
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

os.environ["QT_QPA_PLATFORM"] = "offscreen"
DEPOT = os.environ.get("SB_SOURCE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="sb_test_")
BASE, OUTILS = f"{TMP}/sb", f"{TMP}/outils"
MOUNT, LOGS, SPOOL = f"{BASE}/mount", f"{BASE}/logs", f"{BASE}/spool/pending"
VIRUS = "SB-TEST-MALWARE-MARKER"          # connu du ClamAV de test
VU_PAR_YARA = "SB-TEST-YARA-MARKER"       # connu de la règle YARA de test
CLAMSCAN, CLAMDSCAN = shutil.which("clamscan"), shutil.which("clamdscan")
CLAMD = shutil.which("clamd", path=os.environ["PATH"] + ":/usr/sbin")
CONF = f"{TMP}/clamd.conf"
REGLE = 'rule SB_Test { strings: $a = "%s" condition: $a }\n' % VU_PAR_YARA


def ecrire(chemin, contenu="contenu normal", executable=False):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, "wb") as f:
        f.write(contenu if isinstance(contenu, bytes) else contenu.encode())
    if executable:
        os.chmod(chemin, os.stat(chemin).st_mode | stat.S_IXUSR)


def lire(chemin):
    with open(chemin, encoding="utf-8", errors="surrogateescape") as f:
        return f.read()


def commande(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout.strip()


def empreinte(chemin):
    with open(chemin, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


shutil.copytree(f"{DEPOT}/bin", f"{BASE}/bin", ignore=shutil.ignore_patterns("__pycache__"))
code = lire(f"{BASE}/bin/common.py")
assert 'BASE = "/opt/station-blanche"' in code
ecrire(f"{BASE}/bin/common.py", code.replace('BASE = "/opt/station-blanche"', f'BASE = "{BASE}"'))
ecrire(f"{TMP}/base/test.ndb", f"SBTest.Malware:0:*:{VIRUS.encode().hex()}\n")
ecrire(f"{OUTILS}/systemctl", "#!/bin/sh\nexit 0\n", True)
os.environ["PATH"] = f"{OUTILS}:{os.environ['PATH']}"
sys.path.insert(0, f"{BASE}/bin")

import station_blanche as sb  # noqa: E402
from PyQt5.QtWidgets import QApplication, QMessageBox  # noqa: E402

sb.CLAMD_CONF = CONF
app = QApplication([sys.argv[0], "--no-sandbox"])


def disque(nom, tran="usb", serial="CLE1", montage=None, **champs):
    """Disque tel que décrit par lsblk, sans table de partitions par défaut."""
    return {"name": nom, "type": "disk", "size": "64M", "mountpoint": montage, "tran": tran,
            "fstype": "ext4", "label": "CLE", "serial": serial, "vendor": "Test", "model": "Cle", **champs}


class Banc(unittest.TestCase):
    def setUp(self):
        self.addCleanup(self.nettoyer)
        self.loops, self.montages, self.clamd = [], [], None
        for d in (MOUNT, LOGS, SPOOL, f"{BASE}/quarantine", f"{BASE}/reports", f"{BASE}/yara_rules"):
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d)
        ecrire(f"{BASE}/yara_rules/test.yar", REGLE)
        self.outil("clamscan", f'exec {CLAMSCAN} --database={TMP}/base "$@"')
        self.outil("clamdscan", "exit 2")  # pas de clamd par défaut
        shutil.rmtree(f"{OUTILS}/yr", ignore_errors=True)
        if os.path.exists(f"{OUTILS}/yr"):
            os.remove(f"{OUTILS}/yr")

    def nettoyer(self):
        if self.clamd:
            self.clamd.kill()
            self.clamd.wait()
        while os.path.ismount(MOUNT):
            subprocess.run(["umount", "-l", MOUNT])
        for m in self.montages:
            subprocess.run(["umount", "-l", m], stderr=subprocess.DEVNULL)
        for loop in self.loops:
            subprocess.run(["blockdev", "--setrw", loop], stderr=subprocess.DEVNULL)
            subprocess.run(["losetup", "-d", loop])

    def outil(self, nom, script):
        ecrire(f"{OUTILS}/{nom}", f"#!/bin/bash\n{script}\n", True)

    # --- clé -------------------------------------------------------------
    def brancher(self, *disques):
        ecrire(f"{TMP}/lsblk.json", json.dumps({"blockdevices": disques}))
        self.outil("lsblk", f"cat {TMP}/lsblk.json")

    def loop(self, image, *options):
        self.loops.append(commande("losetup", "-f", "--show", *options, image))
        return self.loops[-1]

    def monter(self, source, dossier, *options):
        os.makedirs(dossier, exist_ok=True)
        commande("mount", *options, source, dossier)
        self.montages.append(dossier)

    def image(self, mkfs="mkfs.ext4 -q", taille="64M", fichiers=None, mal_ejectee=False, options_montage=()):
        """Image d'une clé contenant `fichiers`. `mal_ejectee` : copie prise pendant
        que la clé est montée, donc avec un journal à rejouer."""
        image = f"{TMP}/cle_{len(self.loops)}.img"
        for reste in (image, image + ".sale"):
            if os.path.exists(reste):
                os.remove(reste)
        commande("truncate", "-s", taille, image)
        subprocess.run([*mkfs.split(), image], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        source = self.loop(image)
        self.monter(source, f"{TMP}/prep", *options_montage)
        for nom, contenu in (fichiers or {}).items():
            ecrire(f"{TMP}/prep/{nom}", contenu)
        if mal_ejectee:
            fd = os.open(f"{TMP}/prep", os.O_RDONLY)
            os.fsync(fd)  # journal écrit sur la clé, mais pas encore reporté
            os.close(fd)
            shutil.copyfile(image, image + ".sale")
        commande("umount", f"{TMP}/prep")
        commande("losetup", "-d", source)
        self.loops.remove(source)
        return image + ".sale" if mal_ejectee else image

    def scanner(self, nom, sur_log=None, **champs):
        """Scan complet de la clé `nom`. Renvoie (erreur, {fichier: verdict})."""
        self.brancher(disque(nom, **champs))
        info = sb.list_block_devices()[0]
        return self.lancer(info, sur_log)

    def lancer(self, info, sur_log=None):
        worker = sb.ScanWorker(info)
        self.worker, self.journal, erreurs, rapports = worker, [], [], []

        def log(message, niveau="info"):
            self.journal.append(message)
            if sur_log:
                sur_log(message)
        worker.log_signal.connect(log)
        worker.error_signal.connect(erreurs.append)
        worker.done_signal.connect(rapports.append)
        worker.run()
        self.rapport = lire(rapports[0]) if rapports else None
        verdicts = {}
        if os.path.exists(f"{LOGS}/correlation.json"):
            verdicts = {k: v["verdict"] for k, v in json.loads(lire(f"{LOGS}/correlation.json")).items()}
        return (erreurs or [None])[0], verdicts

    def envoi(self):
        """Contenu du scan mis en file pour le dashboard."""
        fichiers = glob.glob(f"{SPOOL}/*.json.gz")
        self.assertEqual(len(fichiers), 1, "un envoi au dashboard attendu")
        with gzip.open(fichiers[0]) as f:
            return json.loads(f.read().decode("utf-8"))

    def demarrer_clamd(self, conf):
        ecrire(CONF, re.sub(r"(?m)^(LocalSocket|LogFile|User|Foreground|DatabaseDirectory)\b.*\n", "", conf)
               + f"LocalSocket {TMP}/clamd.sock\nDatabaseDirectory {TMP}/base\nForeground yes\n")
        shutil.copy(CLAMD, f"{TMP}/clamd")  # hors du profil AppArmor de Debian
        self.clamd = subprocess.Popen([f"{TMP}/clamd", f"--config-file={CONF}"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.outil("clamdscan", f'exec {CLAMDSCAN} --config-file={CONF} "$@"')
        for _ in range(100):
            if subprocess.run(["clamdscan", "--ping=1"], capture_output=True).returncode == 0:
                return
            time.sleep(0.1)
        self.fail("clamd de test non démarré")


class Point05DisquesInternes(Banc):
    INTERNES = [
        disque("/dev/sda", "sata", "INT1", children=[
            {"name": "/dev/sda1", "type": "part", "size": "1T", "mountpoint": "/", "fstype": "ext4"},
            {"name": "/dev/sda2", "type": "part", "size": "1T", "mountpoint": None, "fstype": "ntfs"}]),
        disque("/dev/nvme0n1", "nvme", "INT2"),
        disque("/dev/vda", None, "INT3"),
        # Station installée sur un disque USB : le système n'est pas une clé
        disque("/dev/sdc", "usb", "SYS", children=[
            {"name": "/dev/sdc1", "type": "part", "size": "1G", "mountpoint": "/boot", "fstype": "ext4"},
            {"name": "/dev/sdc2", "type": "part", "size": "9G", "mountpoint": None, "fstype": "ext4"}]),
    ]
    CLE = disque("/dev/sdb", "usb", "CLE1", fstype=None, label=None, children=[
        {"name": "/dev/sdb1", "type": "part", "size": "8G", "mountpoint": "/media/x", "fstype": "vfat"}])

    def test_seules_les_cles_usb_sont_proposees(self):
        self.brancher(*self.INTERNES, self.CLE)
        fenetre = sb.StationBlanche()
        self.addCleanup(fenetre.usb_timer.stop)
        self.assertEqual([fenetre.combo.itemData(i) for i in range(fenetre.combo.count())], ["/dev/sdb1"])

    def test_aucune_cle(self):
        self.brancher(*self.INTERNES)
        fenetre = sb.StationBlanche()
        self.addCleanup(fenetre.usb_timer.stop)
        self.assertEqual(sb.list_block_devices(), [])
        messages = []
        original = QMessageBox.warning
        QMessageBox.warning = staticmethod(lambda *a: messages.append(a[2]))
        self.addCleanup(setattr, QMessageBox, "warning", original)
        fenetre._start_scan()
        self.assertEqual(messages, ["Aucun périphérique sélectionné."])
        self.assertIsNone(fenetre.worker)

    def test_nom_repris_par_un_disque_interne(self):
        """Clé retirée après son choix dans la liste, nom repris par un disque interne."""
        interne = self.loop(self.image(fichiers={"donnees.txt": "x"}))
        self.brancher(disque(interne))
        cle = sb.list_block_devices()[0]
        self.monter(interne, f"{TMP}/interne")
        for remplacant in (disque(interne, "sata", "INT1"), disque(interne, "usb", "AUTRE")):
            self.brancher(remplacant)
            erreur, _ = self.lancer(cle)
            self.assertTrue(os.path.ismount(f"{TMP}/interne"), "disque interne démonté")
            self.assertIn("plus branchée", erreur)


    def test_numero_de_serie_connu_apres_coup(self):
        """Clé vue avant qu'udev ait lu son numéro de série : ce n'est pas une autre clé."""
        loop = self.loop(self.image(fichiers={"sain.txt": "x"}))
        self.brancher(disque(loop, serial=None, vendor=None))
        info = sb.list_block_devices()[0]
        self.brancher(disque(loop, serial="CLE1"))
        self.assertEqual(self.lancer(info), (None, {"sain.txt": "CLEAN"}))
        self.assertEqual(self.envoi()["device"]["serial"], "CLE1")


class Point06CleJamaisModifiee(Banc):
    def verifier(self, image, attendu, fstype="ext4"):
        avant = empreinte(image)
        loop = self.loop(image)
        # Pendant l'analyse, la clé doit être protégée en écriture
        self.outil("clamscan", f'blockdev --getro {loop} > {TMP}/getro; '
                               f'exec {CLAMSCAN} --database={TMP}/base "$@"')
        erreur, verdicts = self.scanner(loop, fstype=fstype)
        commande("sync")
        self.assertIsNone(erreur, self.journal)
        self.assertEqual(empreinte(image), avant, "la clé a été modifiée")
        self.assertEqual(lire(f"{TMP}/getro").strip(), "1")
        self.assertEqual(commande("blockdev", "--getro", loop), "0", "état d'origine non remis")
        self.assertFalse(os.path.ismount(MOUNT))
        self.assertEqual({k: v for k, v in verdicts.items() if k != "lost+found"}, attendu)
        return verdicts

    def test_ext4_mal_ejectee(self):
        image = self.image(fichiers={"virus.exe": VIRUS}, mal_ejectee=True)
        self.assertIn("needs_recovery", commande("dumpe2fs", "-h", image))
        # virus.exe n'est que dans le journal : la clé ne doit surtout pas finir PROPRE
        self.verifier(image, {"(clé mal éjectée : des fichiers récents peuvent manquer)": "SUSPICIOUS"})
        self.assertIn("Clé mal éjectée", self.rapport)
        self.assertTrue(any("Clé mal éjectée" in w for w in self.envoi()["warnings"]))

    def test_xfs_mal_ejectee(self):
        if not shutil.which("mkfs.xfs"):
            self.skipTest("xfsprogs absent")
        image = self.image("mkfs.xfs -q", "320M", {"virus.exe": VIRUS}, mal_ejectee=True)
        self.verifier(image, {"(clé mal éjectée : des fichiers récents peuvent manquer)": "SUSPICIOUS"}, "xfs")

    def test_cles_bien_ejectees(self):
        for mkfs in ("mkfs.ext4 -q", "mkfs.ext3 -q", "mkfs.vfat", "mkfs.exfat", "mkfs.ntfs -Q -F"):
            with self.subTest(mkfs):
                try:
                    image = self.image(mkfs, fichiers={"sain.txt": "x", "virus.exe": VIRUS})
                except (OSError, subprocess.CalledProcessError) as e:
                    self.skipTest(f"système de fichiers indisponible ici : {e}")
                self.verifier(image, {"sain.txt": "CLEAN", "virus.exe": "INFECTED"}, "?")

    def test_cle_protegee_par_interrupteur(self):
        """Clé déjà en lecture seule : elle le reste après le scan."""
        loop = self.loop(self.image(fichiers={"sain.txt": "x"}), "-r")
        self.assertEqual(self.scanner(loop), (None, {"sain.txt": "CLEAN"}))
        self.assertEqual(commande("blockdev", "--getro", loop), "1")

    def test_cle_montee_par_le_bureau(self):
        loop = self.loop(self.image(fichiers={"sain.txt": "x"}))
        self.monter(loop, f"{TMP}/média é")
        self.assertEqual(self.scanner(loop), (None, {"sain.txt": "CLEAN"}))
        self.assertFalse(os.path.ismount(f"{TMP}/média é"))

    def test_cle_utilisee_par_un_programme(self):
        loop = self.loop(self.image(fichiers={"sain.txt": "x"}))
        self.monter(loop, f"{TMP}/bureau")
        with open(f"{TMP}/bureau/sain.txt"):
            erreur, verdicts = self.scanner(loop)
        self.assertIn("utilisée par un autre programme", erreur)
        self.assertEqual(verdicts, {})
        self.assertEqual(commande("blockdev", "--getro", loop), "0")

    def test_cle_vide(self):
        loop = self.loop(self.image("mkfs.vfat"))
        self.assertEqual(self.scanner(loop), (None, {}))


class Point07NomsNonUtf8(Banc):
    @staticmethod
    def nom(octets):
        return os.fsdecode(octets)

    def cle(self):
        n = self.nom
        zip_chiffre = bytearray()
        chemin = f"{TMP}/z.zip"
        with zipfile.ZipFile(chemin, "w") as z:
            z.writestr("a.txt", "x")
        zip_chiffre += open(chemin, "rb").read()
        for signature, decalage in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):  # bit « chiffré »
            zip_chiffre[zip_chiffre.index(signature) + decalage] |= 1
        return {
            n(b"sain \xe9t\xe9.txt"): ("contenu normal", "CLEAN"),
            n(b"virus \xe9.exe"): (VIRUS, "INFECTED"),
            n(b"virus \xe8.exe"): (VIRUS, "INFECTED"),
            n(b"yara \xe9.bin"): (VU_PAR_YARA, "SUSPICIOUS"),
            n(b"dossier \xff\xfe/sous/yara.bin"): (VU_PAR_YARA, "SUSPICIOUS"),
            n(b"dossier \xff\xfe/sous/sain.bin"): ("contenu normal", "CLEAN"),
            n(b"js \xe9.pdf"): ("%PDF-1.4\n1 0 obj << /S /JavaScript >> endobj\n", "SUSPICIOUS"),
            n(b"chiffre \xe9.zip"): (bytes(zip_chiffre), "SUSPICIOUS"),
            "macro é.doc": ('Attribute VB_Name = "M"\r\nSub AutoOpen()\r\nShell "cmd"\r\nEnd Sub\r\n', "SUSPICIOUS"),
            n(b"macro \xe9.doc"): ('Attribute VB_Name = "M"\r\nSub AutoOpen()\r\nShell "cmd"\r\nEnd Sub\r\n',
                                   "SUSPICIOUS"),
            "retour\nligne.bin": (VU_PAR_YARA, "SUSPICIOUS"),
            "été.txt": ("contenu normal", "CLEAN"),
        }

    def verifier(self):
        cle = self.cle()
        loop = self.loop(self.image(fichiers={k: v[0] for k, v in cle.items()}))
        erreur, verdicts = self.scanner(loop)
        self.assertIsNone(erreur, self.journal[-5:])
        self.assertEqual(verdicts, {k: v[1] for k, v in cle.items()})
        details = json.loads(lire(f"{LOGS}/correlation.json"))
        for nom in (b"yara \xe9.bin", b"dossier \xff\xfe/sous/yara.bin", b"retour\nligne.bin"):
            self.assertEqual(details[self.nom(nom)]["yara"], ["SB_Test"])
        self.assertEqual(details[self.nom(b"js \xe9.pdf")]["docs"], ["PDF_JAVASCRIPT"])
        self.assertEqual(details[self.nom(b"macro \xe9.doc")], details["macro é.doc"])
        # Quarantaine : copie sous le vrai nom
        copies = {os.path.relpath(os.path.join(d, f), glob.glob(f"{BASE}/quarantine/*")[0])
                  for d, _, noms in os.walk(f"{BASE}/quarantine") for f in noms}
        self.assertEqual(copies, {k for k, v in cle.items() if v[1] != "CLEAN"})
        # Rapport et dashboard : nom lisible, sans confondre deux fichiers
        for nom in ("virus \\xe9.exe", "virus \\xe8.exe", "été.txt"):
            self.assertIn(nom, self.rapport)
        envoyes = {f["path"]: f for f in self.envoi()["files"]}
        self.assertEqual(len(envoyes), len(cle))
        self.assertEqual(envoyes["virus \\xe9.exe"]["verdict"], "INFECTED")
        self.assertEqual(envoyes["dossier \\xff\\xfe/sous/yara.bin"]["yara"], ["SB_Test"])
        self.assertTrue(envoyes["virus \\xe9.exe"]["quarantine_path"].endswith("virus \\xe9.exe"))

    def test_clamscan(self):
        self.verifier()

    def test_clamd(self):
        self.demarrer_clamd("".join(f"{o} {v}\n" for o, _, v in getattr(
            sys.modules.get("clamav_limites"), "OPTIONS", [("AlertExceedsMax", 0, "yes"), ("AlertEncrypted", 0, "yes")])))
        self.verifier()
        self.assertTrue(any("clamdscan" in m for m in self.journal), self.journal)

    def test_etiquette_de_volume_non_utf8(self):
        self.brancher(disque("/dev/sdb", label="ETIQUETTE"))
        ecrire(f"{TMP}/lsblk.json", lire(f"{TMP}/lsblk.json").encode().replace(b"ETIQUETTE", b"CL\x90"))
        self.assertEqual([d["name"] for d in sb.list_block_devices()], ["/dev/sdb"])


class Point08GrosFichiers(Banc):
    # clamd.conf livré par Debian 13 (extrait)
    CONF_DEBIAN = ("#AlertExceedsMax no\nMaxScanTime 120000\nMaxScanSize 100M\nMaxFileSize 25M\nMaxRecursion 16\n"
                   "MaxFiles 10000\nPCREMaxFileSize 25M\nMaxEmbeddedPE 10M\nPCREMatchLimit 10000\n")

    def conf_installee(self):
        """clamd.conf après le passage de la vraie section de l'installeur."""
        ecrire(CONF, self.CONF_DEBIAN)
        script = lire(f"{DEPOT}/install_station_blanche.sh").replace("\r\n", "\n")
        section = script[script.index("set_clamd_option() {"):script.index("# Déploiement Station Blanche")]
        subprocess.run(["bash", "-ec", section], check=True, stdout=subprocess.DEVNULL,
                       env={**os.environ, "CLAMD_CONF": CONF, "SOURCE_DIR": DEPOT})
        return lire(CONF)

    def verifier(self):
        """Fichiers creux : lus en entier par ClamAV, mais rapides à créer."""
        for nom, taille, fin in (("sain_30Mo.bin", 30, ""), ("virus_30Mo.bin", 30, VIRUS), ("sain_110Mo.bin", 110, ""),
                                 ("trop_gros_501Mo.bin", 501, ""), ("trop_gros_3Go.bin", 3072, VIRUS)):
            with open(f"{MOUNT}/{nom}", "wb") as f:
                f.truncate(taille << 20)
                f.seek(0, 2)
                f.write(fin.encode())
        worker = sb.ScanWorker({"name": "/dev/test"})
        worker.scan_info, worker._exported, self.journal = {"scan_id": "test"}, True, []
        worker.emit_log = lambda m, niveau="info": self.journal.append(m)
        worker._run_pipeline()
        verdicts = {k: v["verdict"] for k, v in json.loads(lire(f"{LOGS}/correlation.json")).items()}
        self.assertEqual(verdicts, {"sain_30Mo.bin": "CLEAN", "virus_30Mo.bin": "INFECTED", "sain_110Mo.bin": "CLEAN",
                                    "trop_gros_501Mo.bin": "NON_ANALYSE", "trop_gros_3Go.bin": "NON_ANALYSE"})

    def test_clamscan(self):
        self.verifier()

    def test_clamd_configure_par_l_installeur(self):
        self.demarrer_clamd(self.conf_installee())
        self.verifier()
        self.assertTrue(any("clamdscan" in m for m in self.journal), self.journal)

    def test_installeur_relance(self):
        """Relancer l'installeur ne duplique rien dans clamd.conf."""
        premiere = self.conf_installee()
        self.CONF_DEBIAN = premiere
        self.assertEqual(self.conf_installee(), premiere)
        options = [ligne.split()[0] for ligne in premiere.splitlines()]
        self.assertEqual(len(options), len(set(options)))

    def test_clamd_avec_d_autres_limites_ignore(self):
        self.demarrer_clamd("AlertExceedsMax yes\nAlertEncrypted yes\nMaxFileSize 25M\n")
        self.verifier()
        self.assertTrue(any("clamd ignoré" in m for m in self.journal), self.journal)


class Point09Freshclam(Banc):
    def setUp(self):
        super().setUp()
        self.appels = f"{TMP}/appels.txt"
        ecrire(self.appels, "")
        for nom in ("systemctl", "freshclam", "git"):
            self.outil(nom, f'echo "{nom} $*" >> {self.appels}')
        self.addCleanup(lambda: [os.remove(f"{OUTILS}/{n}") for n in ("freshclam", "git")])
        self.addCleanup(self.outil, "systemctl", "exit 0")

    CTRL_C = "trap - INT; kill -INT 0; sleep 5"  # comme au clavier : tout le groupe le reçoit

    def lancer_script(self, script):
        proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True, start_new_session=True)
        lignes = lire(self.appels).splitlines()
        self.assertIn("systemctl stop clamav-freshclam", lignes)
        self.assertIn("systemctl start clamav-freshclam", lignes[lignes.index("systemctl stop clamav-freshclam"):],
                      "freshclam laissé arrêté")
        return proc, lignes

    def mise_a_jour(self):
        for depot in ("signature-base", "elastic-artifacts"):
            os.makedirs(f"{BASE}/yara_rules/{depot}/.git", exist_ok=True)
        return self.lancer_script(lire(f"{DEPOT}/update_signatures.sh").replace("/opt/station-blanche", BASE))

    def test_mise_a_jour_reussie(self):
        proc, _ = self.mise_a_jour()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_freshclam_en_echec(self):
        self.outil("freshclam", "exit 17")
        proc, lignes = self.mise_a_jour()
        self.assertEqual(sum("pull" in ligne for ligne in lignes), 2, "règles YARA non mises à jour")
        self.assertNotEqual(proc.returncode, 0, "l'échec doit rester visible")

    def test_git_en_echec(self):
        self.outil("git", f'echo "git $*" >> {self.appels}; [[ "$*" == *pull* ]] && exit 1; exit 0')
        proc, lignes = self.mise_a_jour()
        self.assertEqual(sum("pull" in ligne for ligne in lignes), 2)
        self.assertNotEqual(proc.returncode, 0)

    def test_interruption(self):
        """Ctrl+C pendant freshclam : le service est relancé."""
        self.outil("freshclam", self.CTRL_C)
        proc, lignes = self.mise_a_jour()
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(any("pull" in ligne for ligne in lignes), "script non interrompu")

    def test_installeur_freshclam_en_echec(self):
        self.outil("freshclam", "exit 17")
        script = lire(f"{DEPOT}/install_station_blanche.sh").replace("\r\n", "\n")
        nettoyage = script[script.index("TMP_DIR=$(mktemp"):script.index("# Mise à jour système")]
        section = script[script.index('echo "[+] Mise à jour ClamAV"'):script.index("# Configuration du démon clamd")]
        proc, _ = self.lancer_script(f"set -e\n{nettoyage}\n{section}\necho SUITE")
        self.assertIn("SUITE", proc.stdout, "installation interrompue")

    def test_installeur_interrompu(self):
        self.outil("freshclam", self.CTRL_C)
        script = lire(f"{DEPOT}/install_station_blanche.sh").replace("\r\n", "\n")
        nettoyage = script[script.index("TMP_DIR=$(mktemp"):script.index("# Mise à jour système")]
        section = script[script.index('echo "[+] Mise à jour ClamAV"'):script.index("# Configuration du démon clamd")]
        proc, _ = self.lancer_script(f"set -e\n{nettoyage}\n{section}\necho SUITE")
        self.assertNotIn("SUITE", proc.stdout, "script non interrompu")


class Point10RegleYaraInvalide(Banc):
    def setUp(self):
        super().setUp()
        self.loop_cle = self.loop(self.image(fichiers={"yara.bin": VU_PAR_YARA, "sain.txt": "x"}))
        self.attendu = {"yara.bin": "SUSPICIOUS", "sain.txt": "CLEAN"}

    def casser(self):
        ecrire(f"{BASE}/yara_rules/cassee.yar", "rule cassee { condition: inexistant }\n")

    def test_derniere_version_valide_utilisee(self):
        self.assertEqual(self.scanner(self.loop_cle), (None, self.attendu))
        self.assertNotIn("Règles YARA invalides", self.rapport)
        self.casser()
        for _ in range(2):  # le scan suivant aussi
            shutil.rmtree(SPOOL)
            self.assertEqual(self.scanner(self.loop_cle), (None, self.attendu), self.journal)
            self.assertIn("Règles YARA invalides", self.rapport)
            self.assertTrue(any("Règles YARA invalides" in m for m in self.journal))
            self.assertTrue(any("Règles YARA invalides" in w for w in self.envoi()["warnings"]))
        # Règle corrigée : l'avertissement disparaît
        ecrire(f"{BASE}/yara_rules/cassee.yar", "rule reparee { condition: false }\n")
        self.assertEqual(self.scanner(self.loop_cle), (None, self.attendu))
        self.assertNotIn("Règles YARA invalides", self.rapport)

    def test_aucune_version_valide(self):
        self.casser()
        erreur, verdicts = self.scanner(self.loop_cle)
        self.assertIn("compilation des règles YARA", erreur)
        self.assertNotIn("CLEAN", verdicts.values())

    def test_version_compilee_abimee(self):
        self.scanner(self.loop_cle)
        ecrire(f"{BASE}/yara_rules/compiled_rules.yarc", b"\x00" * 100)
        self.casser()
        erreur, verdicts = self.scanner(self.loop_cle)
        self.assertIn("compilation des règles YARA", erreur)
        self.assertNotIn("CLEAN", verdicts.values())


class Point11InstanceUnique(Banc):
    LANCEUR = f"""
import runpy, sys
from PyQt5.QtWidgets import QMessageBox, QMainWindow
QMessageBox.warning = staticmethod(lambda *a: print("MESSAGE", a[2], flush=True))
afficher = QMainWindow.show
QMainWindow.show = lambda self: (afficher(self), print("OUVERTE", flush=True))
sys.argv = ["station_blanche.py"]
sys.path.insert(0, "{BASE}/bin")
runpy.run_path("{BASE}/bin/station_blanche.py", run_name="__main__")
"""

    def ouvrir(self):
        proc = subprocess.Popen([sys.executable, "-c", self.LANCEUR], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(lambda: (proc.kill(), proc.wait(), proc.stdout.close()))
        for ligne in proc.stdout:
            if ligne.startswith(("OUVERTE", "MESSAGE")):
                return proc, ligne.strip()
        self.fail(f"interface arrêtée (code {proc.wait()})")

    def test_deux_fenetres(self):
        self.brancher()
        premiere, etat = self.ouvrir()
        self.assertEqual(etat, "OUVERTE")
        seconde, etat = self.ouvrir()
        self.assertIn("déjà ouverte", etat)
        self.assertEqual(seconde.wait(20), 1)
        self.assertIsNone(premiere.poll(), "la première fenêtre doit rester ouverte")
        premiere.send_signal(signal.SIGKILL)  # plantage
        premiere.wait()
        self.assertEqual(self.ouvrir()[1], "OUVERTE")

    def test_plantage_pendant_une_etape(self):
        """Une étape orpheline écrirait dans logs/ pendant le scan de la fenêtre suivante."""
        marque = "987.654"
        proc = subprocess.Popen([sys.executable, "-c", f"""
import sys; sys.path.insert(0, "{BASE}/bin")
import station_blanche as sb
sb.ScanWorker({{"name": "x"}}).run_cmd(["sleep", "{marque}"], 600)"""])
        self.addCleanup(lambda: subprocess.run(["pkill", "-f", f"sleep {marque}"]))

        def actif():
            return subprocess.run(["pgrep", "-xf", f"sleep {marque}"], capture_output=True).returncode == 0
        for _ in range(100):
            if actif():
                break
            time.sleep(0.1)
        self.assertTrue(actif())
        proc.kill()
        proc.wait()
        time.sleep(0.5)
        self.assertFalse(actif(), "l'étape continue après le plantage de l'interface")


class Point12ScanInterrompu(Banc):
    def test_relance_apres_annulation_avec_clamd_occupe(self):
        """clamd garde ouvert le fichier en cours après l'annulation : le scan suivant doit marcher."""
        self.demarrer_clamd("".join(f"{o} {v}\n" for o, _, v in getattr(
            sys.modules.get("clamav_limites"), "OPTIONS", [("AlertExceedsMax", 0, "yes"), ("AlertEncrypted", 0, "yes")])))
        loop = self.loop(self.image(taille="900M", fichiers={"a_virus.exe": VIRUS, "b_gros.bin": os.urandom(450 << 20)}))
        erreur, _ = self.scanner(loop, self.annuler_sur("FOUND"))
        self.assertIn("annulé", erreur)
        shutil.rmtree(SPOOL)
        self.assertEqual(self.scanner(loop), (None, {"a_virus.exe": "INFECTED", "b_gros.bin": "CLEAN"}))
        self.assertEqual(commande("blockdev", "--getro", loop), "0")

    FICHIERS = {"a_virus.exe": VIRUS, "b_sain.txt": "x", "c_yara.bin": VU_PAR_YARA, "d_sain.txt": "y"}

    def cle(self, fichiers=None):
        return self.loop(self.image(fichiers=fichiers or self.FICHIERS))

    def annuler_sur(self, texte):
        return lambda message: self.worker.cancel() if texte in message else None

    def verifier_envoi(self, statut, attendu):
        envoi = self.envoi()
        self.assertEqual(envoi["status"], statut)
        self.assertEqual({f["path"]: f["verdict"] for f in envoi["files"]}, attendu)
        return envoi

    def test_annule_pendant_clamav(self):
        # Vrai clamscan : la détection doit arriver tout de suite, pas en fin de scan
        self.outil("clamscan", f'{CLAMSCAN} --database={TMP}/base "$@"; [ "$1" = --version ] || sleep 60')
        debut = time.time()
        erreur, _ = self.scanner(self.cle(), self.annuler_sur("SBTest.Malware.UNOFFICIAL FOUND"))
        self.assertLess(time.time() - debut, 30)
        self.assertIn("annulé", erreur)
        self.verifier_envoi("ANNULE", {"a_virus.exe": "INFECTED", "b_sain.txt": "NON_ANALYSE",
                                       "c_yara.bin": "NON_ANALYSE", "d_sain.txt": "NON_ANALYSE"})

    def test_detection_transmise_sans_attendre(self):
        """Virus suivi d'un gros fichier lent : clamscan ne doit pas garder la détection en mémoire."""
        loop = self.loop(self.image(taille="900M", fichiers={"a_virus.exe": VIRUS, "b_gros.bin": os.urandom(400 << 20)}))
        erreur, _ = self.scanner(loop, self.annuler_sur("FOUND"))
        self.assertIn("annulé", erreur)
        self.assertNotIn("SCAN SUMMARY", lire(f"{LOGS}/clamav.log"))
        self.verifier_envoi("ANNULE", {"a_virus.exe": "INFECTED", "b_gros.bin": "NON_ANALYSE"})

    def test_erreur_pendant_yara(self):
        yr = shutil.which("yr")
        self.outil("yr", f'{yr} "$@"; [ "$1" = scan ] && exit 3; exit 0')
        erreur, _ = self.scanner(self.cle())
        self.assertIn("YARA-X a rencontré une erreur", erreur)
        self.verifier_envoi("ERREUR", {"a_virus.exe": "INFECTED", "b_sain.txt": "NON_ANALYSE",
                                       "c_yara.bin": "SUSPICIOUS", "d_sain.txt": "NON_ANALYSE"})

    def test_clamd_arrete_en_route(self):
        """Une erreur de ClamAV sur chaque fichier restant n'en fait pas des suspects."""
        self.outil("clamscan", f'echo "{MOUNT}/a_virus.exe: SBTest FOUND"; '
                               f'echo "{MOUNT}/b_sain.txt: Can\'t connect ERROR"; kill -9 $$')
        self.scanner(self.cle())
        self.verifier_envoi("ERREUR", {"a_virus.exe": "INFECTED", "b_sain.txt": "NON_ANALYSE",
                                       "c_yara.bin": "NON_ANALYSE", "d_sain.txt": "NON_ANALYSE"})

    def test_annule_apres_correlation(self):
        """Tout a été analysé : les verdicts complets sont gardés."""
        self.scanner(self.cle(), self.annuler_sur("[+] Quarantaine"))
        self.verifier_envoi("ANNULE", {"a_virus.exe": "INFECTED", "b_sain.txt": "CLEAN",
                                       "c_yara.bin": "SUSPICIOUS", "d_sain.txt": "CLEAN"})

    def test_annule_pendant_inventaire(self):
        self.scanner(self.cle(), self.annuler_sur("[+] Inventaire"))
        self.verifier_envoi("ANNULE", {})

    def test_cle_retiree(self):
        """Clé retirée pendant YARA-X puis l'analyse des documents : jamais de verdict PROPRE."""
        for etape in ("[+] Scan YARA-X", "[+] Analyse documents"):
            with self.subTest(etape):
                shutil.rmtree(SPOOL)
                loop = self.cle({"a_virus.exe": VIRUS, "b_sain.txt": "x"})
                noeud = f"{TMP}/sdx"
                commande("cp", "-a", loop, noeud)

                def retirer(message):
                    if etape in message and os.path.exists(noeud):
                        os.remove(noeud)
                erreur, _ = self.scanner(noeud, retirer)
                self.assertIn("retirée", erreur or "PROPRE")
                self.assertFalse(os.path.ismount(MOUNT))
                self.verifier_envoi("ERREUR", {"a_virus.exe": "INFECTED", "b_sain.txt": "NON_ANALYSE"})

    def test_yara_ne_peut_pas_ouvrir_un_fichier(self):
        """`yr` renvoie alors 0 : sans contrôle, le fichier finirait PROPRE."""
        yr = shutil.which("yr")
        self.outil("yr", f'echo "error: can\'t open \\`{MOUNT}/b_sain.txt\\`: Input/output error" >&2; {yr} "$@"')
        erreur, verdicts = self.scanner(self.cle())
        self.assertIsNotNone(erreur, "fichier non lu par YARA-X, mais scan réussi")
        self.assertNotIn("CLEAN", verdicts.values())

    def test_operateur_averti(self):
        """L'écran de la station ne doit pas cacher un virus trouvé avant l'annulation."""
        self.brancher(disque("/dev/sdz"))
        fenetre = sb.StationBlanche()
        self.addCleanup(fenetre.usb_timer.stop)
        yr = shutil.which("yr")
        self.outil("yr", f'{yr} "$@"; [ "$1" = scan ] && exit 3; exit 0')
        erreur, _ = self.scanner(self.cle())
        fenetre.worker = self.worker
        fenetre._on_error(erreur)
        self.assertIn("INFECTÉ", fenetre.status_label.text())
        # Scan arrêté avant d'avoir vidé logs/ : ne pas reprendre le résultat précédent
        fenetre.worker = sb.ScanWorker(disque("/dev/sdz"))
        fenetre._on_error("x")
        self.assertEqual(fenetre.status_label.text(), "Erreur lors du scan")


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("[-] À lancer en root (montage d'images disque)")
    try:
        unittest.main(verbosity=2, warnings="ignore")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
