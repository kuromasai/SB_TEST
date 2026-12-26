#!/usr/bin/env python3
"""
test_envoi.py — Vérifie la file d'envoi vers le dashboard (sync_dashboard.py) : un scan
qui échoue toujours ne bloque pas les autres, n'est jamais perdu et est signalé ; un
dashboard injoignable ne fait rien perdre ni compter.

Exécute le vrai script dans un dossier temporaire, face à un faux dashboard local. Ne
touche ni à la station ni au réseau. Se lance sous Linux, sans être root :
    python3 file_test_sb/test_envoi.py
Pour vérifier qu'un test échoue sur une ancienne version (dossier du dépôt) :
    SB_SOURCE=/chemin/ancienne_version python3 file_test_sb/test_envoi.py
"""
import gzip
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

DEPOT = os.environ.get("SB_SOURCE") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FauxDashboard(http.server.BaseHTTPRequestHandler):
    """Répond selon `regles` : {scan_id: code HTTP, ou "coupe" pour fermer la connexion}."""
    regles, recus, essais, signaux, signal_code = {}, [], [], [], 200

    def do_POST(self):
        corps = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.endswith("/heartbeat"):
            self.signaux.append(json.loads(corps))
            return self.repondre(type(self).signal_code, {"station": "SB_TEST"})
        scan_id = json.loads(gzip.decompress(corps))["scan_id"]
        self.essais.append(scan_id)
        regle = self.regles.get(scan_id, 201)
        if regle == "coupe":
            self.close_connection = True
            return None
        if regle == 201:
            self.recus.append(scan_id)
        return self.repondre(regle, {"resultat": "enregistré"} if regle == 201 else {"erreur": "test"})

    def repondre(self, code, donnees):
        corps = json.dumps(donnees).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def log_message(self, *args):
        pass


class Envoi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sb_envoi_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.spool = f"{self.tmp}/sb/spool"
        shutil.copytree(f"{DEPOT}/bin", f"{self.tmp}/sb/bin", ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(f"{self.spool}/pending")
        with open(f"{self.tmp}/sb/bin/common.py", encoding="utf-8") as f:
            code = f.read()
        for avant, apres in (('BASE = "/opt/station-blanche"', f'BASE = "{self.tmp}/sb"'),
                             ('"/etc/station-blanche/dashboard.conf"', f'"{self.tmp}/dashboard.conf"')):
            self.assertIn(avant, code)
            code = code.replace(avant, apres)
        with open(f"{self.tmp}/sb/bin/common.py", "w", encoding="utf-8") as f:
            f.write(code)
        for nom in ("regles", "recus", "essais", "signaux"):
            getattr(FauxDashboard, nom).clear()
        FauxDashboard.signal_code = 200
        self.demarrer()

    def demarrer(self, port=0):
        self.serveur = http.server.ThreadingHTTPServer(("127.0.0.1", port), FauxDashboard)
        threading.Thread(target=self.serveur.serve_forever, daemon=True).start()
        self.addCleanup(self.arreter, self.serveur)
        self.port = self.serveur.server_port
        with open(f"{self.tmp}/dashboard.conf", "w", encoding="utf-8") as f:
            f.write(f"[dashboard]\nstation = SB_TEST\nurl = http://127.0.0.1:{self.port}\ntoken = jeton\n")

    @staticmethod
    def arreter(serveur):
        serveur.shutdown()
        serveur.server_close()

    def scans(self, *noms):
        for nom in noms:
            with gzip.open(f"{self.spool}/pending/{nom}.json.gz", "wt", encoding="utf-8") as f:
                json.dump({"format": 1, "scan_id": nom, "status": "TERMINE", "files": []}, f)

    def passage(self):
        """Un passage du timer."""
        proc = subprocess.run([sys.executable, f"{self.tmp}/sb/bin/sync_dashboard.py"],
                              capture_output=True, text=True, timeout=120)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return proc.stdout

    def en_attente(self):
        return sorted(n.removesuffix(".json.gz") for n in os.listdir(f"{self.spool}/pending"))

    # --- point 15 ----------------------------------------------------------
    def scan_fautif(self, regle, texte):
        FauxDashboard.regles["2026-01-01_A"] = regle
        self.scans("2026-01-01_A", "2026-01-02_B", "2026-01-03_C")
        self.passage()
        self.assertEqual(FauxDashboard.recus, [], "les scans gardent leur tour après un seul échec")
        for _ in range(3):
            sortie = self.passage()
        self.assertEqual(FauxDashboard.recus, ["2026-01-02_B", "2026-01-03_C"], "file bloquée par un seul scan")
        self.assertEqual(self.en_attente(), ["2026-01-01_A"], "scan fautif perdu")
        # Signalé : journal et page Stations du dashboard
        self.assertIn("2026-01-01_A", sortie)
        self.assertEqual(FauxDashboard.signaux[-1]["failing"], 1)
        self.assertIn(texte, FauxDashboard.signaux[-1]["failing_error"])
        # Un nouveau scan passe devant, le fautif est toujours réessayé
        self.scans("2026-01-04_D")
        FauxDashboard.essais.clear()
        self.passage()
        self.assertEqual(FauxDashboard.essais, ["2026-01-04_D", "2026-01-01_A"])
        # Dashboard corrigé : il part, et n'est plus signalé
        FauxDashboard.regles.clear()
        self.passage()
        self.assertEqual(self.en_attente(), [])
        self.assertIn("2026-01-01_A", FauxDashboard.recus)
        self.assertEqual(FauxDashboard.signaux[-1]["failing"], 0)

    def test_erreur_500(self):
        self.scan_fautif(500, "HTTP 500")

    def test_connexion_coupee_sur_un_seul_scan(self):
        self.scan_fautif("coupe", "injoignable")

    def test_signale_des_le_passage_concerne(self):
        FauxDashboard.regles["A"] = 500
        self.scans("A")
        for _ in range(3):
            self.passage()
        self.assertEqual(FauxDashboard.signaux[-1].get("failing"), 1, "signalé seulement au passage suivant")

    def test_plusieurs_scans_fautifs(self):
        FauxDashboard.regles.update({"A": 500, "B": 500})
        self.scans("A", "B", "C")
        for _ in range(6):
            self.passage()
        self.assertEqual(FauxDashboard.recus, ["C"])
        self.assertEqual(self.en_attente(), ["A", "B"])
        self.assertEqual(FauxDashboard.signaux[-1]["failing"], 2)

    # --- comportement inchangé ---------------------------------------------
    def test_dashboard_injoignable(self):
        self.scans("A", "B")
        self.arreter(self.serveur)
        for _ in range(5):
            self.assertIn("injoignable", self.passage())
        self.assertEqual(self.en_attente(), ["A", "B"])
        self.assertFalse(os.path.exists(f"{self.spool}/echecs.json"), "panne du dashboard comptée contre un scan")
        self.demarrer(self.port)
        self.passage()
        self.assertEqual(FauxDashboard.recus, ["A", "B"])

    def test_dashboard_tombe_pendant_l_envoi(self):
        """Le scan échoue, et le signal de vie aussi : le scan n'y est pour rien."""
        self.scans("A", "B")
        FauxDashboard.regles["A"] = 503
        original = FauxDashboard.do_POST

        def panne(requete):
            if requete.path.endswith("/scans"):
                FauxDashboard.signal_code = 503
            original(requete)
        FauxDashboard.do_POST = panne
        self.addCleanup(setattr, FauxDashboard, "do_POST", original)
        for _ in range(4):
            FauxDashboard.signal_code = 200
            self.passage()
        self.assertEqual(self.en_attente(), ["A", "B"])
        self.assertFalse(os.path.exists(f"{self.spool}/echecs.json"))
        self.assertEqual(set(FauxDashboard.essais), {"A"})

    def test_scan_invalide_mis_de_cote(self):
        FauxDashboard.regles["A"] = 422
        self.scans("A", "B")
        self.passage()
        self.assertEqual(FauxDashboard.recus, ["B"])
        self.assertEqual(os.listdir(f"{self.spool}/rejected"), ["A.json.gz"])

    def test_jeton_refuse(self):
        self.scans("A")
        FauxDashboard.regles["A"] = 403
        for _ in range(4):
            self.assertIn("jeton refusé", self.passage())
        self.assertEqual(self.en_attente(), ["A"])

    def test_suivi_des_echecs_abime(self):
        for contenu in ("{", "[]", '{"A.json.gz": 3}', '{"A.json.gz": {"echecs": "x"}}', "null"):
            with open(f"{self.spool}/echecs.json", "w", encoding="utf-8") as f:
                f.write(contenu)
            self.scans("A")
            self.passage()
            self.assertEqual(self.en_attente(), [], contenu)


if __name__ == "__main__":
    unittest.main(verbosity=2)
