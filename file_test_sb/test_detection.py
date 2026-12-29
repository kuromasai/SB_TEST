#!/usr/bin/env python3
"""
test_detection.py — Vérifie ce que la station signale, et ce qu'elle ne doit pas signaler :
noms trompeurs et fichiers dangereux, PDF, clés à plusieurs partitions.

Utilise le banc de test_station.py : vrai code dans un dossier temporaire, vrais ClamAV et
YARA-X avec des signatures de test, images disque montées en loop. Ne touche ni à
/opt/station-blanche, ni à une clé.

À lancer en root sur Debian 13 avec ClamAV, YARA-X, PyQt5 et fdisk :
    sudo python3 file_test_sb/test_detection.py
Pour vérifier qu'un test échoue sur une ancienne version (dossier du dépôt) :
    sudo SB_SOURCE=/chemin/ancienne_version python3 file_test_sb/test_detection.py
"""
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import unittest
import zipfile
import zlib

import generer_fichiers_test as jeu
import test_station as banc
from test_station import BASE, LOGS, MOUNT, TMP, VIRUS, VU_PAR_YARA, Banc, commande, disque, empreinte, lire, sb

# lsblk réel, complété : dans un conteneur sans udev, il ne connaît ni les systèmes de
# fichiers, ni les types de partitions ; blkid les lit alors sur la clé, comme udev.
LSBLK = """import json, subprocess, sys
sortie = json.loads(subprocess.check_output(["/usr/bin/lsblk", *sys.argv[2:], sys.argv[1]]))
def completer(noeud):
    for champ, cle in (("fstype", "TYPE"), ("label", "LABEL"), ("parttype", "PART_ENTRY_TYPE")):
        noeud[champ] = noeud.get(champ) or subprocess.run(
            ["blkid", "-p", "-o", "value", "-s", cle, noeud["name"]], capture_output=True, text=True).stdout.strip()
    for enfant in noeud.get("children") or []:
        completer(enfant)
for disque in sortie["blockdevices"]:
    disque.update(type="disk", tran="usb", serial="CLE1")
    completer(disque)
print(json.dumps(sortie))
"""
RLO = "\u202e"


def bruit(taille, graine=0):
    return random.Random(graine).randbytes(taille)


def flux(donnees, filtre=b"/FlateDecode"):
    return b"<< /Filter %s /Length %d >>\nstream\n" % (filtre, len(donnees)) + donnees + b"\nendstream"


class Detection(Banc):
    maxDiff = None

    def analyser(self, fichiers, **options):
        """Scan d'une clé contenant `fichiers`. Renvoie {fichier: (verdict, flags)}."""
        erreur, _ = self.scanner(self.loop(self.image(fichiers=fichiers, **options)))
        self.assertIsNone(erreur, self.journal[-5:])
        return self.resultats()

    @staticmethod
    def resultats():
        return {k: (v["verdict"], v["docs"] + v["archives"] + v["special"])
                for k, v in json.loads(lire(f"{LOGS}/correlation.json")).items()}


class Point21FichiersTrompeurs(Detection):
    SUSPECTS = {
        "facture.pdf.exe": ["DOUBLE_EXTENSION"],
        "Photo.JPG.Scr": ["DOUBLE_EXTENSION", "ECRAN_DE_VEILLE"],
        "Aquarium.scr": ["ECRAN_DE_VEILLE"],
        "facture.pdf" + " " * 60 + ".exe": ["DOUBLE_EXTENSION"],
        "facture.pdf______.exe": ["DOUBLE_EXTENSION"],
        "a/compte rendu.docx.js": ["DOUBLE_EXTENSION", "SCRIPT:.js"],
        "photo.png.lnk": ["DOUBLE_EXTENSION", "RACCOURCI_WINDOWS"],
        f"facture{RLO}fdp.exe": ["NOM_INVERSE"],
        f"facture{RLO}cod.txt": ["NOM_INVERSE"],
        "Dossier.lnk": ["RACCOURCI_WINDOWS"],
        "AutoRun.INF": ["AUTORUN_INF"],
        **{f"s{ext}": [f"SCRIPT:{ext}"] for ext in (".js", ".jse", ".vbs", ".vbe", ".hta", ".ps1", ".bat", ".cmd", ".wsf")},
        "MAJUSCULE.BAT": ["SCRIPT:.bat"],
        **{f"i{ext}": [f"IMAGE_DISQUE:{ext}"] for ext in (".iso", ".img", ".vhd", ".vhdx")},
    }
    NORMAUX = ["setup.exe", "vlc-3.0.20-win64.exe", "pdf.exe", "rapport.v2.pdf", "rapport.docx.pdf", "archive.tar.gz",
               "js", "bat.txt", "lisez-moi.js.txt", "autorun.inf.txt", "vaccin/autorun.inf/fichier.txt", "iso.pdf", ".exe.txt",
               "été 2026.txt", "sans_extension", "עברית.txt"]

    def verifier(self, **options):
        contenus = {n: jeu.mz_bytes() if n.lower().endswith((".exe", ".scr")) else "contenu normal"
                    for n in [*self.SUSPECTS, *self.NORMAUX]}
        resultats = self.analyser(contenus, **options)
        resultats.pop("lost+found", None)
        self.assertEqual({k: (v, [f for f in flags if f != "EXECUTABLE"]) for k, (v, flags) in resultats.items()},
                         {**{n: ("SUSPICIOUS", f) for n, f in self.SUSPECTS.items()},
                          **{n: ("CLEAN", []) for n in self.NORMAUX}})
        return resultats

    def test_ext4(self):
        resultats = self.verifier()
        # Exécutable ordinaire : signalé pour information, verdict inchangé
        self.assertEqual(resultats["setup.exe"], ("CLEAN", ["EXECUTABLE"]))
        envoi = self.envoi()
        self.assertIn("EXECUTABLE", envoi["info_flags"])
        self.assertEqual({f["path"]: f["docs"] for f in envoi["files"]}["setup.exe"], ["EXECUTABLE"])

    def test_fat(self):
        """La plupart des clés : le nom inversé doit y être lu correctement."""
        self.verifier(mkfs="mkfs.vfat -F 32", options_montage=("-o", "utf8=1"))

    def test_nom_inverse_affiche_en_clair(self):
        """L'opérateur et le dashboard ne doivent pas voir « factureexe.pdf »."""
        self.analyser({f"facture{RLO}fdp.exe": jeu.mz_bytes()})
        self.assertNotIn(RLO, self.rapport)
        self.assertIn("facture\\u202efdp.exe", self.rapport)
        self.assertFalse([m for m in self.journal if RLO in sb.affichable(m)])
        self.assertEqual([f["path"] for f in self.envoi()["files"]], ["facture\\u202efdp.exe"])
        self.assertTrue(os.path.exists(f"{BASE}/quarantine/{self.worker.scan_info['scan_id']}/facture{RLO}fdp.exe"))

    def test_jeu_de_test(self):
        """Clé de generer_fichiers_test.py : chaque dossier porte le verdict attendu."""
        dossier = f"{TMP}/jeu"
        shutil.rmtree(dossier, ignore_errors=True)
        jeu.generate(dossier, with_eicar=False, big_file=False)
        fichiers = {}
        for racine, _, noms in os.walk(dossier):
            for nom in noms:
                chemin = os.path.join(racine, nom)
                if os.path.isfile(chemin) and not os.path.islink(chemin):
                    with open(chemin, "rb") as f:
                        fichiers[os.path.relpath(chemin, dossier)] = f.read()
        self.assertGreater(len(fichiers), 35)
        resultats = self.analyser(fichiers)
        self.assertEqual({k: v for k, (v, _) in resultats.items()},
                         {k: "CLEAN" if k.startswith("propre/") or k == "suspect/macro_autoexec.doc"
                          else "NON_ANALYSE" if k.startswith("non_analysable/") else "SUSPICIOUS"
                          for k in fichiers})


class NePeutEtreAnalyse(Detection):
    """Un fichier que la station ne sait pas lire n'est ni suspect, ni propre."""
    ABIME = b"PK\x03\x04" + b"\0" * 10 + b"donnees tronquees"

    def docx_chiffre(self):
        import io
        from msoffcrypto.format.ooxml import OOXMLFile
        clair, chiffre = io.BytesIO(), io.BytesIO()
        with zipfile.ZipFile(clair, "w") as z:
            z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                       'package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>')
            z.writestr("word/document.xml", "<w/>")
        clair.seek(0)
        OOXMLFile(clair).encrypt("secret", chiffre)
        return clair.getvalue(), chiffre.getvalue()

    def ecran(self):
        fenetre = sb.StationBlanche()
        self.addCleanup(fenetre.usb_timer.stop)
        fenetre.worker = self.worker
        fenetre._on_done(f"{BASE}/reports/x.html")
        return fenetre.status_label.text(), fenetre.status_label.styleSheet()

    def test_fichiers_illisibles(self):
        clair, chiffre = self.docx_chiffre()
        resultats = self.analyser({
            "abime.docx": self.ABIME, "abime.zip": self.ABIME, "abime.7z": b"7z\xbc\xaf\x27\x1c" + b"\1" * 40,
            "protege.docx": chiffre, "clair.docx": clair, "sain.txt": "contenu normal",
        })
        self.assertEqual({k: v for k, (v, _) in resultats.items()}, {
            "abime.docx": "NON_ANALYSE", "abime.zip": "NON_ANALYSE", "abime.7z": "NON_ANALYSE",
            "protege.docx": "NON_ANALYSE", "clair.docx": "CLEAN", "sain.txt": "CLEAN"}, resultats)
        self.assertEqual(resultats["protege.docx"][1], ["OFFICE_MOT_DE_PASSE"])
        # Ni alerte ni « PROPRE » à l'écran, pas de copie en quarantaine
        texte, style = self.ecran()
        self.assertIn("4 fichier(s) ne peuvent être analysés", texte)
        self.assertNotIn("PROPRE", texte)
        self.assertNotIn("SUSPECT", texte)
        self.assertIn(sb.CHU_BLUE_DARK, style)
        self.assertIn("Ne peut être analysé", self.rapport)
        self.assertIn("4 fichier(s)", self.rapport)
        self.assertFalse([f for _, _, noms in os.walk(f"{BASE}/quarantine") for f in noms])
        envoi = self.envoi()
        self.assertEqual({f["path"]: f["verdict"] for f in envoi["files"]}["abime.docx"], "NON_ANALYSE")
        self.assertTrue([w for w in envoi["warnings"] if w.startswith("4 fichier(s) n'ont pas pu")], envoi["warnings"])

    def test_cle_propre_inchangee(self):
        self.analyser({"sain.txt": "contenu normal"})
        self.assertIn("PROPRE", self.ecran()[0])
        self.assertNotIn("Ne peut être analysé", self.rapport)

    def test_une_vraie_detection_l_emporte(self):
        """Un fichier illisible où un outil a trouvé quelque chose reste suspect ou infecté."""
        resultats = self.analyser({
            "virus.docx": self.ABIME + VIRUS.encode(), "yara.docx": self.ABIME + VU_PAR_YARA.encode(),
            "abime.docx.js": self.ABIME, "abime.zip": self.ABIME})
        self.assertEqual({k: v for k, (v, _) in resultats.items()}, {
            "virus.docx": "INFECTED", "yara.docx": "SUSPICIOUS", "abime.docx.js": "SUSPICIOUS",
            "abime.zip": "NON_ANALYSE"}, resultats)
        self.assertIn("INFECTÉ", self.ecran()[0])

    def test_fichiers_techniques_d_office_et_de_macos(self):
        verrou, mac = jeu.office_lock_bytes, jeu.apple_double_bytes()
        resultats = self.analyser({
            "~$rapport.docx": verrou(), "~$ancien.doc": verrou(), "~$budget.xlsx": verrou(165),
            "~$cours.pptx": verrou(165, "Éloïse"), "a/~$x.docm": verrou(user="A"), "~$long.docx": verrou(user="n" * 52),
            "._rapport.docx": mac, "._vieux.xls": mac, "._dossier.zip": mac, "._facture.pdf": mac, "._photo.jpg": mac,
        })
        self.assertEqual(resultats, {nom: ("CLEAN", []) for nom in resultats})
        self.assertEqual(len(resultats), 11)

    def test_nom_technique_mais_autre_contenu(self):
        """Renommer un fichier en « ~$ » ou « ._ » ne le fait pas ignorer."""
        verrou, mac = jeu.office_lock_bytes(), jeu.apple_double_bytes()
        macro = 'Attribute VB_Name = "M"\r\nSub AutoOpen()\r\nShell "cmd"\r\nEnd Sub\r\n'
        js = b"%PDF-1.4\n1 0 obj << /S /JavaScript /JS (x) >> endobj\n"
        resultats = self.analyser({
            "~$macro.doc": macro, "._macro.doc": macro, "~$abime.docx": self.ABIME, "._abime.docx": self.ABIME,
            "~$virus.docx": verrou[:-len(VIRUS)] + VIRUS.encode(), "~$allonge.docx": verrou + b"x",
            "~$prog.docx": jeu.mz_bytes(), "._prog.docx": jeu.mz_bytes(), "~$prog.exe.scr": jeu.mz_bytes(),
            "._facture.pdf": mac[:200] + js, "._table.docx": mac[:30] + b"\xff" * 4 + mac[34:],
            "rapport.docx": verrou, "mac.docx": mac, "._virus.docx": mac + VIRUS.encode(),
            "._yara.docx": mac + VU_PAR_YARA.encode(),
            # Archive placée derrière un vrai en-tête de macOS
            "._cache.zip": mac + jeu.encrypted_zip_bytes("x.txt", b"x")})
        self.assertEqual({k: v for k, (v, _) in resultats.items()}, {
            "~$macro.doc": "SUSPICIOUS", "._macro.doc": "SUSPICIOUS", "~$abime.docx": "NON_ANALYSE",
            "._abime.docx": "NON_ANALYSE", "~$virus.docx": "INFECTED", "~$allonge.docx": "NON_ANALYSE",
            "~$prog.docx": "SUSPICIOUS", "._prog.docx": "SUSPICIOUS", "~$prog.exe.scr": "SUSPICIOUS",
            "._facture.pdf": "SUSPICIOUS", "._table.docx": "NON_ANALYSE", "rapport.docx": "NON_ANALYSE",
            "mac.docx": "NON_ANALYSE", "._virus.docx": "INFECTED", "._yara.docx": "SUSPICIOUS",
            "._cache.zip": "SUSPICIOUS"}, resultats)


class Point22Pdf(Detection):
    JS = b"<< /Type /Action /S /JavaScript /JS (app.alert\\(1\\);) >>"

    def test_action_a_l_ouverture(self):
        pdf = jeu.pdf_bytes
        page = b"/OpenAction [3 0 R /XYZ null null 0]"
        resultats = self.analyser({
            "page.pdf": pdf(page),
            "lien.pdf": pdf(page, [b"<< /S /URI /URI (https://www.chu-rouen.fr) >>"]),
            "js.pdf": pdf(b"/OpenAction 4 0 R", [self.JS]),
            "js_cache.pdf": pdf(b"/#4fpenAction 4 0 R", [b"<< /S /J#61vaScript /J#53 (app.alert\\(1\\);) >>"]),
            "launch.pdf": pdf(b"/OpenAction 4 0 R", [b"<< /S /Launch /F (cmd.exe) >>"]),
            # Ouvre un partage réseau à l'ouverture : vol du mot de passe Windows
            "partage.pdf": pdf(b"/OpenAction 4 0 R", [b"<< /S /GoToR /F (\\\\\\\\serveur\\\\x) /D [0 /Fit] >>"]),
            "action_page.pdf": pdf(b"/AA << /WC 4 0 R >>", [b"<< /S /Named /N /Print >>"]),
            "js_seul.pdf": pdf(b"", [self.JS]),
            "piece_jointe.pdf": pdf(b"", [b"<< /Type /EmbeddedFile /Length 1 >>\nstream\nx\nendstream"]),
        })
        self.assertEqual(resultats, {
            "page.pdf": ("CLEAN", ["PDF_AUTO_ACTION"]),
            "lien.pdf": ("CLEAN", ["PDF_AUTO_ACTION"]),
            "js.pdf": ("SUSPICIOUS", ["PDF_JAVASCRIPT", "PDF_AUTO_ACTION"]),
            "js_cache.pdf": ("SUSPICIOUS", ["PDF_JAVASCRIPT", "PDF_AUTO_ACTION"]),
            "launch.pdf": ("SUSPICIOUS", ["PDF_AUTO_ACTION", "PDF_LAUNCH_ACTION"]),
            "partage.pdf": ("SUSPICIOUS", ["PDF_AUTO_ACTION", "PDF_REMOTE_ACTION"]),
            "action_page.pdf": ("SUSPICIOUS", ["PDF_ADDITIONAL_ACTIONS"]),
            "js_seul.pdf": ("SUSPICIOUS", ["PDF_JAVASCRIPT"]),
            "piece_jointe.pdf": ("SUSPICIOUS", ["PDF_EMBEDDED_FILE"]),
        })

    MOTS = (b"/JS ", b"/AA<", b"/JS(", b"/AA/", b"/JS\n", b"/A#41 ")

    def donnees(self):
        """Données binaires contenant les mots-clés, au milieu et aux extrémités."""
        return b"".join(mot + bruit(5000, i) for i, mot in enumerate(self.MOTS)) + b"/AA "

    def test_donnees_compressees(self):
        pdf = jeu.pdf_bytes
        ascii85 = bytes(33 + b % 85 for b in bruit(20000)) + b"\n/JS<</AA(!!/JS/\n" + b"~>"
        resultats = self.analyser({
            "deflate.pdf": pdf(extra_objects=[flux(zlib.compress(self.donnees()))]),
            "jpeg.pdf": pdf(extra_objects=[flux(b"\xff\xd8\xff\xe0" + self.donnees(), b"/DCTDecode")]),
            "plusieurs.pdf": pdf(extra_objects=[flux(b"\xff\xd8\xff" + self.donnees(), b"/DCTDecode")] * 3),
            "fin_crlf.pdf": pdf(extra_objects=[flux(self.donnees(), b"/JPXDecode").replace(b"stream\n", b"stream\r\n", 1)]),
            "ascii85.pdf": pdf(extra_objects=[flux(ascii85, b"[/ASCII85Decode /FlateDecode]")]),
        })
        self.assertEqual(resultats, {nom: ("CLEAN", []) for nom in resultats})

    def test_grand_volume(self):
        """100 Mo de données aléatoires, comme un gros document numérisé."""
        nom = f"{TMP}/gros.pdf"
        with open(nom, "wb") as f:
            f.write(b"%PDF-1.4\n1 0 obj\n<< /Filter /DCTDecode >>\nstream\n")
            for i in range(100):
                f.write(bruit(1 << 20, i))
            f.write(b"\nendstream\nendobj\n")
        import scan_docs
        self.assertEqual(scan_docs.scan_pdf(nom), [])

    def test_rien_n_est_cache_apres_des_donnees(self):
        """Du code malveillant placé autour des données, ou dedans, reste détecté."""
        pdf, attendu = jeu.pdf_bytes, ("SUSPICIOUS", ["PDF_JAVASCRIPT"])
        binaire = b"\xff\xd8\xff" + bruit(3000)
        objet = b"\n9 0 obj\n" + self.JS + b"\nendobj\n"
        cles = {
            "apres.pdf": pdf(extra_objects=[flux(binaire), self.JS]),
            "avant.pdf": pdf(extra_objects=[self.JS, flux(binaire)]),
            # Un lecteur PDF peut lire un objet placé dans les données d'un autre
            "dans_les_donnees.pdf": pdf(extra_objects=[flux(binaire + objet + binaire)]),
            "objet_colle.pdf": pdf(extra_objects=[flux(binaire + b"/A9\x000\x00obj<</S/JavaScript/JS\x00(x)>>" + binaire)]),
            "sans_endstream.pdf": pdf(extra_objects=[b"<< /Filter /FlateDecode >>\nstream\n" + binaire, self.JS]),
            "faux_stream.pdf": pdf(b"/X (>>\nstream\n) /Names << /S /JavaScript /JS (x) >> /Y (\nendstream)"),
            "octet_nul.pdf": pdf(extra_objects=[b"<< /S /JavaScript\x00/JS\x00(x) >>"]),
            "non_compresse.pdf": pdf(extra_objects=[b"<< /Length 99 >>\nstream\n" + self.JS + b"\nendstream"]),
        }
        # Coupures de bloc de lecture (1 Mo) à tous les endroits d'un mot-clé
        for decalage in range(0, 30, 3):
            debut = b"%PDF-1.4\n1 0 obj <</Filter/DCTDecode>>\nstream\n"
            fin = b"\nendstream endobj 2 0 obj <</S/JavaScript/JS(x)>> endobj\n"
            cles[f"bloc_{decalage}.pdf"] = debut + b"\xff" * ((1 << 20) - len(debut) - decalage) + fin
        self.assertEqual(self.analyser(cles), {nom: attendu for nom in cles})

    def test_pdf_limites(self):
        resultats = self.analyser({"vide.pdf": "", "texte.pdf": "pas un pdf", "coupe.pdf": b"%PDF-1.4\nstream\n",
                                   "slash.pdf": b"%PDF-1.4 /" * 3000})
        self.assertEqual({v for v, _ in resultats.values()}, {"CLEAN"}, resultats)


class Point23Partitions(Detection):
    def nettoyer(self):
        super().nettoyer()
        for noeud in getattr(self, "noeuds", []):
            os.remove(noeud)

    def cle(self, *partitions, table="label: gpt", taille=400, disque_entier=None):
        """Clé avec une vraie table de partitions, vue par le vrai lsblk (seuls le type du
        périphérique et sa connexion USB sont simulés).
        partitions : (ligne sfdisk, fonction ou commande mkfs, fichiers). Une ligne sfdisk
        peut commencer par « N : » pour choisir le numéro de la partition."""
        self.image_cle = f"{TMP}/multi.img"
        if os.path.exists(self.image_cle):
            os.remove(self.image_cle)
        commande("truncate", "-s", f"{taille}M", self.image_cle)
        if disque_entier:
            self.remplir(self.image_cle, *disque_entier)
        subprocess.run(["sfdisk", "-q", "--wipe=never", self.image_cle], check=True, text=True,
                       input="\n".join([table, *(p[0] for p in partitions)]) + "\n")
        loop = self.loop(self.image_cle, "-P")
        self.noeuds = getattr(self, "noeuds", [])
        numeros_part = [int(ligne.split(" : ")[0]) if " : " in ligne else i
                        for i, (ligne, _, _) in enumerate(partitions, 1)]
        for i in numeros_part:
            noeud = f"{loop}p{i}"
            if not os.path.exists(noeud):  # conteneur sans udev
                numeros = lire(f"/sys/class/block/{os.path.basename(noeud)}/dev").strip().split(":")
                commande("mknod", noeud, "b", *numeros)
                self.noeuds.append(noeud)
        for i, (_, mkfs, fichiers) in zip(numeros_part, partitions):
            self.remplir(f"{loop}p{i}", mkfs, fichiers)
        banc.ecrire(f"{TMP}/lsblk.py", LSBLK)
        self.outil("lsblk", f'exec python3 {TMP}/lsblk.py {loop} "$@"')
        commande("sync")
        return loop

    def remplir(self, cible, mkfs, fichiers):
        if callable(mkfs):
            mkfs(cible)
        elif mkfs:
            subprocess.run([*mkfs.split(), cible], check=True, capture_output=True)
        if fichiers:
            self.monter(cible, f"{TMP}/prep", *(["-o", "utf8=1"] if "vfat" in str(mkfs) else []))
            for nom, contenu in fichiers.items():
                banc.ecrire(f"{TMP}/prep/{nom}", contenu)
            commande("umount", f"{TMP}/prep")

    @staticmethod
    def bitlocker(cible):
        """En-tête BitLocker (Windows 7 et suivants) suivi de données chiffrées."""
        entete = bytearray(bruit(1 << 20))
        entete[0:11] = b"\xeb\x58\x90-FVE-FS-"
        struct.pack_into("<HBH", entete, 11, 512, 8, 0)
        entete[160:176] = bytes.fromhex("3bd66749292ed84a8399f6a339e3d001")
        struct.pack_into("<3Q", entete, 176, 65536, 131072, 196608)
        entete[510:512] = b"\x55\xaa"
        for decalage in (65536, 131072, 196608):
            entete[decalage:decalage + 76] = Point23Partitions.FVE
        with open(cible, "r+b") as f:
            f.write(entete)

    FVE = b"-FVE-FS-" + struct.pack("<HH", 64, 2) + b"\0" * 52 + struct.pack("<3I", 48, 1, 48)

    @staticmethod
    def bitlocker_to_go(cible):
        """Clé FAT chiffrée par Windows : un petit volume FAT lisible annonce BitLocker, le vrai
        contenu est caché."""
        commande("mkfs.vfat", "-F", "32", "-n", "BITLOCKER", cible)
        with open(cible, "r+b") as f:
            f.write(b"\xeb\x58\x90MSWIN4.1")
            f.seek(424)
            f.write(bytes.fromhex("3bd66749292ed84a8399f6a339e3d001") + struct.pack("<3Q", *[80 << 20] * 3))
            f.seek(80 << 20)
            f.write(Point23Partitions.FVE)

    @staticmethod
    def luks(cible):
        if shutil.which("cryptsetup"):
            subprocess.run(["cryptsetup", "luksFormat", "-q", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
                            cible, "-"], input=b"motdepasse", check=True)
        else:
            with open(cible, "r+b") as f:
                f.write(b"LUKS\xba\xbe\x00\x01" + b"\0" * 584 + bruit(1 << 20))

    @staticmethod
    def inconnue(cible):
        """Données sans en-tête reconnaissable (ex. conteneur VeraCrypt)."""
        with open(cible, "r+b") as f:
            f.write(bruit(1 << 20, 5))

    def lancer_scan(self):
        cles = sb.list_block_devices()
        self.assertEqual(len(cles), 1, "une seule ligne par clé attendue")
        avant = empreinte(self.image_cle)
        self.erreur, _ = self.lancer(cles[0])
        commande("sync")
        self.assertEqual(empreinte(self.image_cle), avant, "la clé a été modifiée")
        self.assertFalse(os.path.ismount(MOUNT))
        self.assertEqual(os.listdir(MOUNT), [], "restes dans le point de montage")
        self.assertNotIn(MOUNT, lire("/proc/mounts"))
        for noeud in cles[0]["disk_partitions"]:
            self.assertEqual(commande("blockdev", "--getro", noeud), "0", "état d'origine non remis")
        return {} if self.erreur else {k: v for k, (v, _) in self.resultats().items() if "lost+found" not in k}

    def ecran(self):
        """Verdict affiché par l'interface à la fin du scan."""
        fenetre = sb.StationBlanche()
        self.addCleanup(fenetre.usb_timer.stop)
        fenetre.worker = self.worker
        if self.erreur:
            fenetre._on_error(self.erreur)
        else:
            fenetre._on_done(f"{BASE}/reports/x.html")
        return fenetre.status_label.text()

    FAT = "mkfs.vfat -F 32 -n CLE_A"

    def test_toutes_analysees_verdict_du_pire(self):
        self.cle(("size=100M", self.FAT, {"été.txt": "x", "a/yara.bin": VU_PAR_YARA}),
                 ("size=100M", "mkfs.ext4 -q -L données", {"virus.exe": VIRUS, "sain.txt": "x"}),
                 ("size=100M", "mkfs.ext4 -q", {"sain.txt": "x"}))
        self.assertEqual(self.lancer_scan(), {
            "partition1_CLE_A/été.txt": "CLEAN", "partition1_CLE_A/a/yara.bin": "SUSPICIOUS",
            "partition2_données/virus.exe": "INFECTED", "partition2_données/sain.txt": "CLEAN",
            "partition3/sain.txt": "CLEAN"})
        self.assertIn("INFECTÉ", self.ecran())
        envoi = self.envoi()
        self.assertEqual(len(envoi["disk_partitions"]), 3)
        self.assertEqual((envoi["device"]["label"], envoi["device"]["fstype"]), ("CLE_A, données", "vfat + ext4"))
        self.assertFalse([a for a in envoi["warnings"] if "partition" in a], "avertissement périmé")
        self.assertIn("partition2_données/virus.exe", self.rapport)
        copies = {os.path.relpath(os.path.join(d, f), f"{BASE}/quarantine/{envoi['scan_id']}")
                  for d, _, noms in os.walk(f"{BASE}/quarantine") for f in noms}
        self.assertEqual(copies, {"partition1_CLE_A/a/yara.bin", "partition2_données/virus.exe"})

    def test_deux_partitions_propres(self):
        self.cle(("size=100M", self.FAT, {"a.txt": "x"}), ("size=100M", "mkfs.ext4 -q", {"a.txt": "x"}))
        self.assertEqual(self.lancer_scan(), {"partition1_CLE_A/a.txt": "CLEAN", "partition2/a.txt": "CLEAN"})
        self.assertEqual(self.ecran(), "✓ PROPRE")

    def test_partition_illisible_jamais_propre(self):
        for nom, creer, raison in (("BitLocker", self.bitlocker, "chiffrée avec BitLocker"),
                                   ("BitLocker To Go", self.bitlocker_to_go, "chiffrée avec BitLocker"),
                                   ("LUKS", self.luks, "chiffrée avec LUKS"),
                                   ("inconnue", self.inconnue, "format non reconnu")):
            for ordre in (1, -1):
                with self.subTest(nom, ordre=ordre):
                    shutil.rmtree(banc.SPOOL)
                    self.cle(*[("size=100M", self.FAT, {"sain.txt": "x"}), ("size=100M", creer, None)][::ordre])
                    noeud = self.worker_partition(2 if ordre == 1 else 1)
                    verdicts = self.lancer_scan()
                    entree = f"(partition {os.path.basename(noeud)} non analysée : {raison})"
                    self.assertEqual(verdicts, {f"partition{1 if ordre == 1 else 2}_CLE_A/sain.txt": "CLEAN",
                                                entree: "SUSPICIOUS"})
                    ecran = self.ecran()
                    print(f"\n    {nom} : écran « {ecran} »")
                    self.assertNotIn("PROPRE", ecran)
                    self.assertIn("1 partition(s) non analysée(s)", ecran)
                    self.assertIn(f"Partition {noeud} non analysée : {raison}", self.rapport)
                    envoi = self.envoi()
                    self.assertTrue(any(raison in a for a in envoi["warnings"]))
                    self.assertEqual({f["path"]: f["special"] for f in envoi["files"]}[entree], ["PARTITION_ILLISIBLE"])

    def worker_partition(self, numero):
        return f"{self.loops[-1]}p{numero}"

    def test_aucune_partition_lisible(self):
        for partitions in ([self.luks], [self.bitlocker, self.luks]):
            with self.subTest(len(partitions)):
                shutil.rmtree(banc.SPOOL)
                self.cle(*[("size=100M", p, None) for p in partitions])
                self.assertEqual(self.lancer_scan(), {})
                self.assertIn("Aucune partition lisible", self.erreur)
                self.assertIn("chiffrée avec LUKS", self.erreur)
                self.assertNotIn("PROPRE", self.ecran())
                self.assertEqual(self.envoi()["status"], "ERREUR")
                self.assertIn("LUKS", self.envoi()["message"])

    def test_disque_chiffre_sans_table_de_partitions(self):
        loop = self.loop(self.image(fichiers={"x": "x"}))
        self.luks(loop)
        erreur, verdicts = self.scanner(loop, fstype="crypto_LUKS")
        self.assertIn("chiffrée avec LUKS", erreur)
        self.assertNotIn("CLEAN", verdicts.values())

    def test_cle_sans_format_reconnu(self):
        """Clé entièrement chiffrée (VeraCrypt) ou non formatée : proposée, et le scan dit
        pourquoi rien n'est analysé. Un lecteur de cartes vide n'est pas proposé."""
        loop = self.loop(self.image(fichiers={"x": "x"}))
        self.inconnue(loop)
        self.brancher(disque(loop, fstype=None, label=None), disque("/dev/sdy", size="0B", fstype=None, serial="LECTEUR"))
        self.assertEqual([c["name"] for c in sb.list_block_devices()], [loop])
        self.erreur, verdicts = self.lancer(sb.list_block_devices()[0])
        self.assertIn("Aucune partition lisible", self.erreur)
        self.assertIn("format non reconnu", self.erreur)
        self.assertEqual(verdicts, {})
        self.assertNotIn("PROPRE", self.ecran())

    def test_plusieurs_partitions_avec_clamd(self):
        import clamav_limites
        self.demarrer_clamd("".join(f"{o} {v}\n" for o, _, v in clamav_limites.OPTIONS))
        self.cle(("size=100M", self.FAT, {"a.txt": "x"}), ("size=100M", "mkfs.ext4 -q", {"virus.exe": VIRUS}))
        self.assertEqual(self.lancer_scan(), {"partition1_CLE_A/a.txt": "CLEAN", "partition2/virus.exe": "INFECTED"})
        self.assertTrue(any("clamdscan" in m for m in self.journal), self.journal)

    def test_partition_reservee_de_windows(self):
        """Partition vide créée par Windows sur les disques GPT : pas de fausse alerte,
        sauf si elle contient quelque chose."""
        reservee = "size=16M, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE"
        self.cle((reservee, None, None), ("size=100M", self.FAT, {"a.txt": "x"}))
        self.assertEqual(self.lancer_scan(), {"partition2_CLE_A/a.txt": "CLEAN"})
        self.assertTrue(any("partition vide, ignorée" in m for m in self.journal))

        def un_octet(cible):
            with open(cible, "r+b") as f:
                f.seek(15 << 20)
                f.write(b"x")
        self.cle((reservee, un_octet, None), ("size=100M", self.FAT, {"a.txt": "x"}))
        self.assertIn("SUSPICIOUS", self.lancer_scan().values())

    def test_partitions_logiques(self):
        """Table MBR : la partition étendue est un contenant, pas une partition illisible."""
        self.cle(("1 : size=100M, type=c", self.FAT, {"a.txt": "x"}), ("2 : size=200M, type=5", None, None),
                 ("5 : size=100M, type=83", "mkfs.ext4 -q", {"virus.exe": VIRUS}), table="label: dos")
        self.assertEqual(self.lancer_scan(), {"partition1_CLE_A/a.txt": "CLEAN", "partition5/virus.exe": "INFECTED"})

    def test_systeme_de_fichiers_sur_le_disque_entier(self):
        """Clé avec à la fois des partitions et un système de fichiers sur tout le disque."""
        self.cle(("start=200M, size=100M", "mkfs.ext4 -q", {"a.txt": "x"}), table="label: dos",
                 disque_entier=(lambda c: commande("mkfs.ext4", "-q", "-F", c, "100M"), {"cache.exe": VIRUS}))
        self.assertEqual(self.lancer_scan(), {"disque_entier/cache.exe": "INFECTED", "partition1/a.txt": "CLEAN"})

    def test_mal_ejectee(self):
        """Une partition dont le journal n'est pas relu : la clé est suspecte, l'autre analysée."""
        sale = self.image(fichiers={"virus.exe": VIRUS}, taille="100M", mal_ejectee=True)
        self.cle(("size=100M", self.FAT, {"a.txt": "x"}),
                 ("size=100M", lambda c: commande("dd", f"if={sale}", f"of={c}", "bs=1M"), None))
        self.assertEqual(self.lancer_scan(), {
            "partition1_CLE_A/a.txt": "CLEAN",
            "partition2/(clé mal éjectée : des fichiers récents peuvent manquer)": "SUSPICIOUS"})
        self.assertIn("Clé mal éjectée (partition2)", self.rapport)

    def test_montee_par_le_bureau(self):
        loop = self.cle(("size=100M", self.FAT, {"a.txt": "x"}), ("size=100M", "mkfs.ext4 -q", {"b.txt": "x"}))
        for i in (1, 2):
            self.monter(f"{loop}p{i}", f"{TMP}/bureau{i}", "-r")
        # Occupée par un programme : rien n'est analysé
        with open(f"{TMP}/bureau2/b.txt"):
            erreur, _ = self.lancer(sb.list_block_devices()[0])
        self.assertIn("utilisée par un autre programme", erreur)
        self.monter(f"{loop}p1", f"{TMP}/bureau1", "-r")
        shutil.rmtree(banc.SPOOL)
        self.assertEqual(set(self.lancer_scan().values()), {"CLEAN"})

    def test_annule(self):
        loop = self.cle(("size=100M", self.FAT, {"virus.exe": VIRUS}), ("size=100M", self.luks, None))
        erreur, _ = self.lancer(sb.list_block_devices()[0],
                                lambda m: self.worker.cancel() if "Vérif. archives" in m else None)
        self.assertIn("annulé", erreur)
        self.assertEqual({f["path"]: f["verdict"] for f in self.envoi()["files"]}, {
            "partition1_CLE_A/virus.exe": "INFECTED",
            f"(partition {os.path.basename(loop)}p2 non analysée : chiffrée avec LUKS)": "SUSPICIOUS"})
        self.assertFalse(os.path.ismount(MOUNT))

    def test_cle_retiree(self):
        self.cle(("size=100M", self.FAT, {"a.txt": "x"}), ("size=100M", "mkfs.ext4 -q", {"b.txt": "x"}))
        noeud = self.worker_partition(2)

        def retirer(message):
            if "[+] Analyse documents" in message and os.path.exists(noeud):
                os.remove(noeud)
                self.noeuds.remove(noeud)
        erreur, verdicts = self.lancer(sb.list_block_devices()[0], retirer)
        self.assertIn("retirée", erreur or "PROPRE")
        self.assertNotIn("CLEAN", verdicts.values())

    def test_scan_interrompu_brutalement(self):
        """Interface plantée pendant un scan : le suivant libère toutes les partitions."""
        loop = self.cle(("size=100M", self.FAT, {"a.txt": "x"}), ("size=100M", "mkfs.ext4 -q", {"b.txt": "x"}))
        self.monter("reste", MOUNT, "-t", "tmpfs")
        self.monter(f"{loop}p1", f"{MOUNT}/partition1_CLE_A", "-r")
        self.assertEqual(set(self.lancer_scan().values()), {"CLEAN"})

    def test_affichage(self):
        self.cle(("size=100M", self.FAT, None), ("size=100M", self.luks, None))
        fenetre = sb.StationBlanche()
        self.addCleanup(fenetre.usb_timer.stop)
        self.assertEqual(fenetre.combo.count(), 1)
        self.assertIn("2 partitions", fenetre.combo.itemText(0))
        self.assertIn("CLE_A", fenetre.combo.itemText(0))


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("[-] À lancer en root (montage d'images disque)")
    try:
        unittest.main(verbosity=2, warnings="ignore")
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
