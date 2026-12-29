#!/usr/bin/env python3
"""
test_faux_propre.py — Vérifie qu'un fichier non analysé par ClamAV, ou dont la
détection s'est perdue, ne finit jamais « PROPRE ».

Exécute le vrai pipeline (ScanWorker) dans un dossier temporaire, avec le vrai
ClamAV et une signature de test inoffensive. Seul YARA-X est remplacé par un
programme qui ne trouve rien : sinon il masquerait les oublis de ClamAV.
Ne touche ni à /opt/station-blanche, ni au clamd du système, ni à une clé.

À lancer sur une machine où la station est installée (ClamAV, PyQt5) :
    python3 file_test_sb/test_faux_propre.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
SOURCE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
TMP = tempfile.mkdtemp(prefix="sb_test_")
BASE, OUTILS = f"{TMP}/sb", f"{TMP}/outils"
MOUNT, LOGS = f"{BASE}/mount", f"{BASE}/logs"
MARQUEUR = "SB-TEST-MALWARE-MARKER"
CLAMSCAN, CLAMDSCAN = shutil.which("clamscan"), shutil.which("clamdscan")
CLAMD = shutil.which("clamd", path=os.environ["PATH"] + ":/usr/sbin")


def ecrire(chemin, contenu, executable=False):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, "w") as f:
        f.write(contenu)
    if executable:
        os.chmod(chemin, os.stat(chemin).st_mode | stat.S_IXUSR)


# Copie du code, avec un autre dossier de base
shutil.copytree(SOURCE, f"{BASE}/bin", ignore=shutil.ignore_patterns("__pycache__"))
with open(f"{BASE}/bin/common.py", encoding="utf-8") as f:
    code = f.read()
assert 'BASE = "/opt/station-blanche"' in code
ecrire(f"{BASE}/bin/common.py", code.replace('BASE = "/opt/station-blanche"', f'BASE = "{BASE}"'))
ecrire(f"{BASE}/yara_rules/vide.yar", "")
ecrire(f"{OUTILS}/yr", '#!/bin/sh\n[ "$1" = compile ] && : > "$3"\nexit 0\n', True)
ecrire(f"{TMP}/base/test.ndb", f"SBTest.Malware:0:*:{MARQUEUR.encode().hex()}\n")
CONF = f"{TMP}/clamd.conf"
os.environ["PATH"] = f"{OUTILS}:{os.environ['PATH']}"
sys.path.insert(0, f"{BASE}/bin")

import clamav_limites  # noqa: E402
import station_blanche as sb  # noqa: E402

sb.CLAMD_CONF = CONF
ecrire(CONF, f"LocalSocket {TMP}/clamd.sock\nDatabaseDirectory {TMP}/base\nForeground yes\n"
       + "".join(f"{option} {valeur}\n" for option, _, valeur in clamav_limites.OPTIONS))


class FauxPropre(unittest.TestCase):
    def setUp(self):
        self.clamd = None
        for d in (MOUNT, LOGS, f"{BASE}/quarantine"):
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d)
        self.outil("clamscan", f'exec {CLAMSCAN} --database={TMP}/base "$@"')
        # Pas de clamd par défaut : la station se rabat sur clamscan
        self.outil("clamdscan", "exit 2")

    def tearDown(self):
        if self.clamd:
            self.clamd.kill()
            self.clamd.wait()

    def outil(self, nom, commande):
        ecrire(f"{OUTILS}/{nom}", f"#!/bin/bash\n{commande}\n", True)

    def demarrer_clamd(self, avant_scan=":"):
        """clamd privé ; `avant_scan` est exécuté juste avant l'analyse (pas avant le ping)."""
        # Copié : le profil AppArmor de Debian ne vise que /usr/sbin/clamd
        shutil.copy(CLAMD, f"{TMP}/clamd")
        self.clamd = subprocess.Popen([f"{TMP}/clamd", f"--config-file={CONF}"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.outil("clamdscan", f'[[ "$1" == --ping* ]] || {{ {avant_scan}; }}\n'
                                f'exec {CLAMDSCAN} --config-file={CONF} "$@"')
        for _ in range(100):
            if subprocess.run(["clamdscan", "--ping=1"], capture_output=True).returncode == 0:
                return
            time.sleep(0.1)
        self.fail("clamd de test non démarré")

    def fichier(self, rel, contenu="contenu normal"):
        ecrire(f"{MOUNT}/{rel}", contenu)

    def scanner(self):
        worker = sb.ScanWorker({"name": "/dev/test"})
        worker.scan_info = {"scan_id": "test"}
        worker._exported = True  # pas d'envoi au dashboard
        self.journal = []
        worker.emit_log = lambda msg, level="info": self.journal.append(msg)
        worker._run_pipeline()
        with open(f"{LOGS}/correlation.json") as f:
            return {k: v["verdict"] for k, v in json.load(f).items()}

    def cle_piegee(self):
        profond = "/".join(f"d{i}" for i in range(20)) + "/virus.exe"
        long = "/".join("L" * 200 for _ in range(6)) + "/virus.exe"
        self.fichier("virus.exe", MARQUEUR)
        self.fichier(profond, MARQUEUR)
        self.fichier("fac\nture.exe", MARQUEUR)
        self.fichier("fac\rture.exe", MARQUEUR)
        self.fichier(long, MARQUEUR)
        self.fichier("a: b.exe", MARQUEUR)
        propres = ["a", "sain.txt", "été/Compte rendu n°1 (final).txt", "tab\tulation.txt", "x: OK"]
        for nom in propres:
            self.fichier(nom)
        self.fichier("vide.txt", "")
        attendu = {nom: "CLEAN" for nom in propres + ["vide.txt"]}
        attendu.update({"virus.exe": "INFECTED", profond: "INFECTED", "a: b.exe": "INFECTED",
                        # Impossibles à transmettre à ClamAV : jamais « propres »
                        "fac\nture.exe": "NON_ANALYSE", "fac\rture.exe": "NON_ANALYSE",
                        long: "NON_ANALYSE"})
        return attendu

    def test_cle_piegee_clamscan(self):
        attendu = self.cle_piegee()
        self.assertEqual(self.scanner(), attendu)

    def test_cle_piegee_clamd(self):
        self.demarrer_clamd()
        attendu = self.cle_piegee()
        self.assertEqual(self.scanner(), attendu)
        self.assertTrue(any("clamdscan" in m for m in self.journal))

    def test_cle_vide(self):
        self.assertEqual(self.scanner(), {})
        self.demarrer_clamd()
        self.assertEqual(self.scanner(), {})

    def test_clamscan_tue(self):
        self.fichier("virus.exe", MARQUEUR)
        self.outil("clamscan", 'echo "$0: début"; kill -9 $$')
        with self.assertRaisesRegex(sb.StepError, "avant la fin"):
            self.scanner()

    def test_clamd_arrete_pendant_le_scan(self):
        self.fichier("virus.exe", MARQUEUR)
        self.demarrer_clamd(avant_scan=f"pkill -9 -f ^{TMP}/clamd; sleep 0.2")
        with self.assertRaisesRegex(sb.StepError, "clamd"):
            self.scanner()

    def test_fichier_sans_reponse(self):
        self.fichier("oublie.txt")
        self.fichier("sain.txt")
        self.outil("clamscan", f'{CLAMSCAN} --database={TMP}/base "$@" | grep -v oublie')
        self.assertEqual(self.scanner(), {"oublie.txt": "NON_ANALYSE", "sain.txt": "CLEAN"})

    def test_detection_hors_inventaire(self):
        self.fichier("sain.txt")
        self.outil("clamscan", f'{CLAMSCAN} --database={TMP}/base "$@"; '
                               f'echo "{MOUNT}/inconnu.exe: SBTest FOUND"; exit 1')
        self.assertEqual(self.scanner(), {"sain.txt": "CLEAN", "inconnu.exe": "INFECTED"})


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2, warnings="ignore")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
