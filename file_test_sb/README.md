# Jeu de test — Station Blanche

Aucun vrai malware. Les fichiers « infectés » contiennent la chaîne de test **EICAR**
(standard antivirus, inoffensive). Les « suspects » sont des leurres inoffensifs qui
déclenchent chacun un détecteur précis.

`generer_fichiers_test.py` génère le jeu complet. Le générer sous Linux : sous Windows,
Defender supprime les fichiers EICAR (option `--sans-eicar` pour s'en passer).

Ce dossier n'est pas déployé sur la station (exclu du rsync de l'installeur).

## Préparer une clé de test

Sur une machine **Linux** (pour avoir EICAR, le lien symbolique et le FIFO) :

```bash
python3 generer_fichiers_test.py /media/<utilisateur>/<CLE>               # jeu complet
python3 generer_fichiers_test.py /media/<utilisateur>/<CLE> --gros-fichier  # + fichiers de 150 et 501 Mo
```

Le lien symbolique et le FIFO exigent une clé formatée en **ext4** : FAT, exFAT et NTFS
ne les supportent pas, et le script le signale. L'archive 7z exige `py7zr`, déjà installé
sur la station.

## Résultats attendus

**Verdict global attendu : INFECTÉ** (ou SUSPECT pour un jeu généré avec `--sans-eicar`).

| Fichier | Verdict | Détecté par |
|---|---|---|
| `propre/*` (sauf les deux lignes suivantes) | PROPRE | — |
| `propre/programme.exe` | PROPRE | `EXECUTABLE (info)` — exécutable ordinaire |
| `propre/pdf_page_ouverture.pdf` | PROPRE | `PDF_AUTO_ACTION (info)` — `/OpenAction` qui choisit seulement la page affichée |
| `propre/~$rapport.docx`, `propre/~$budget.xlsx`, `propre/._rapport.docx` | PROPRE | — fichiers techniques d'Office et de macOS |
| `non_analysable/archive_corrompue.zip` | NE PEUT ÊTRE ANALYSÉ | `ARCHIVE_CORRUPTED_OR_INVALID` |
| `non_analysable/document_abime.docx` | NE PEUT ÊTRE ANALYSÉ | `OFFICE_PARSE_ERROR:*`, `ARCHIVE_CORRUPTED_OR_INVALID` |
| `non_analysable/~$faux_temporaire.docx` | NE PEUT ÊTRE ANALYSÉ | `OFFICE_PARSE_ERROR:*` — nom d'un fichier temporaire d'Office, mais pas son contenu |
| `infecte/eicar.com` | INFECTÉ | ClamAV + YARA |
| `infecte/eicar_dans_zip.zip` | INFECTÉ | ClamAV (décompresse le zip) |
| `infecte/dossier/tres/profond/eicar.txt` | INFECTÉ | ClamAV + YARA — **vérifie le scan récursif de YARA-X** |
| `suspect/archive_mot_de_passe.zip` | SUSPECT | `ARCHIVE_PASSWORD_PROTECTED` (+ `Heuristics.Encrypted.Zip` côté ClamAV) |
| `suspect/archive_mot_de_passe_eicar.zip` | SUSPECT | `ARCHIVE_PASSWORD_PROTECTED` — EICAR caché par le chiffrement |
| `suspect/archive_mot_de_passe.7z` | SUSPECT | `ARCHIVE_PASSWORD_PROTECTED` |

| `suspect/pdf_javascript.pdf` | SUSPECT | `PDF_JAVASCRIPT`, `PDF_AUTO_ACTION` |
| `suspect/pdf_obfusque.pdf` | SUSPECT | `PDF_JAVASCRIPT`, `PDF_AUTO_ACTION` (+ heuristique ClamAV probable) |
| `suspect/pdf_launch.pdf` | SUSPECT | `PDF_AUTO_ACTION`, `PDF_LAUNCH_ACTION` |
| `suspect/macro_autoexec.doc` | **PROPRE** | `MACRO_AUTOEXEC (info)` — macro lancée à l'ouverture sans action dangereuse, courante dans les fichiers métier |
| `suspect/macro_suspecte.doc` | SUSPECT | `MACRO_AUTOEXEC`, `MACRO_SUSPICIOUS` |
| `suspect/rtf_equation.rtf` | SUSPECT | `RTF_OBJET_EMBARQUE`, `RTF_EQUATION_EDITOR` |
| `suspect/pdf_action_page.pdf` | SUSPECT | `PDF_ADDITIONAL_ACTIONS` |
| `suspect/facture.pdf` | SUSPECT | `EXECUTABLE_DEGUISE:application/x-dosexec` |
| `suspect/facture.pdf.exe` | SUSPECT | `DOUBLE_EXTENSION` |
| `suspect/releve<U+202E>fdp.exe` | SUSPECT | `NOM_INVERSE` — le rapport doit afficher `releve\u202efdp.exe`, pas `releveexe.pdf` |
| `suspect/raccourci.lnk` | SUSPECT | `RACCOURCI_WINDOWS` |
| `suspect/autorun.inf` | SUSPECT | `AUTORUN_INF` |
| `suspect/ecran_veille.scr` | SUSPECT | `ECRAN_DE_VEILLE` |
| `suspect/script.*` (js, jse, vbs, vbe, hta, ps1, bat, cmd, wsf) | SUSPECT | `SCRIPT:*` |
| `suspect/image_disque.*` (iso, img, vhd, vhdx) | SUSPECT | `IMAGE_DISQUE:*` |
| `propre/gros_fichier.bin` (option, 150 Mo) | PROPRE | — |
| `non_analysable/tres_gros_fichier.bin` (option, 501 Mo) | NE PEUT ÊTRE ANALYSÉ | `Heuristics.Limits.Exceeded` (ClamAV, limite de 500 Mo) |
| `suspect/lien_vers_etc_passwd` (ext4) | SUSPECT | `FICHIER_SPECIAL:LIEN_SYMBOLIQUE` — jamais suivi ni copié |
| `suspect/tube_fifo` (ext4) | SUSPECT | `FICHIER_SPECIAL:FIFO` — le scan ne doit pas bloquer |

Points à contrôler en plus des verdicts :
- le rapport affiche le numéro de série de la clé, l'opérateur et la version des signatures ;
- la quarantaine est créée dans `quarantine/<date>_<série>/` et ne contient ni le lien ni le FIFO ;
- la section « Fichiers non analysés » liste les archives chiffrées, l'archive corrompue
  et les fichiers spéciaux.

## Test automatique des faux « PROPRE »

`python3 file_test_sb/test_faux_propre.py` vérifie qu'un fichier non analysé par ClamAV ne
finit jamais PROPRE : ClamAV interrompu, dossiers très profonds, noms de fichiers piégés,
réponse manquante. Il se lance sur une machine avec ClamAV et PyQt5 (la station par exemple),
dure quelques secondes et ne touche ni à la station ni à une clé.

## Test automatique de la station

`sudo python3 file_test_sb/test_station.py` vérifie tout ce qui entoure l'analyse : seules les
clés USB sont proposées, la clé n'est jamais modifiée (même mal éjectée), noms de fichiers non
UTF-8, gros fichiers, mise à jour des signatures en échec, règle YARA invalide, deux fenêtres
ouvertes, scan annulé ou en erreur, clé retirée. Il utilise des images disque montées en loop :
il faut être root, avec ClamAV, YARA-X et PyQt5. Il ne touche ni à la station ni à une clé.

`SB_SOURCE=<dossier d'une ancienne version>` lance les mêmes tests sur un autre code, pour
vérifier qu'un test échoue bien sans la correction.

## Test automatique de la détection

`sudo python3 file_test_sb/test_detection.py` vérifie ce qui est signalé et ce qui ne doit pas
l'être : fichiers que la station ne sait pas lire, noms trompeurs, scripts, images disque, PDF (données compressées, JavaScript caché), clés à
plusieurs partitions (chiffrées BitLocker ou LUKS, vides, logiques, mal éjectées). Mêmes besoins que
`test_station.py`, plus le paquet `fdisk`. `SB_SOURCE` fonctionne aussi.

## Test automatique de l'envoi au dashboard

`python3 file_test_sb/test_envoi.py` vérifie la file d'envoi face à un faux dashboard : un scan qui
échoue toujours ne bloque pas les autres, n'est jamais perdu et est signalé ; un dashboard
injoignable ne fait rien perdre. Linux, sans être root, sans ClamAV. `SB_SOURCE` fonctionne aussi.

## Limites

- Les deux `.doc` à macro sont des **faux documents** : du code VBA en texte brut, qu'olevba
  sait lire. Ils testent la chaîne olevba/mraptor, pas l'extraction depuis un vrai fichier
  Office. Pour ce cas, utiliser un `.docm` créé dans Word avec une macro `AutoOpen`.
- ClamAV peut ajouter ses propres détections sur certains leurres (PDF, RTF). Une détection
  `Heuristics.*` donne SUSPECT ; seule une signature nommée (malware identifié) donne INFECTÉ.
