<div align="center">

<img src="icon/chu_rouen_logo.png" alt="CHU Rouen Normandie" height="80">

# Station Blanche

**Borne d'analyse des clés USB avant leur utilisation sur le réseau du CHU de Rouen,
avec un dashboard de traçabilité centralisé.**

![Debian 13](https://img.shields.io/badge/station-Debian%2013-A81D33?logo=debian&logoColor=white)
![Python 3](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![ClamAV](https://img.shields.io/badge/antivirus-ClamAV-2E9E5B)
![YARA-X](https://img.shields.io/badge/r%C3%A8gles-YARA--X-005EAA)
![Dashboard](https://img.shields.io/badge/dashboard-Flask%20%2B%20SQLite-6E7178?logo=flask)

</div>

---

## Sommaire

1. [Présentation](#1-présentation)
   - [La station blanche](#la-station-blanche)
   - [Le dashboard de traçabilité](#le-dashboard-de-traçabilité)
2. [Architecture et flux réseau](#2-architecture-et-flux-réseau)
3. [Partie technique](#3-partie-technique)
   - [Pipeline d'analyse](#pipeline-danalyse)
   - [Règle de verdict](#règle-de-verdict)
   - [Envoi au dashboard](#envoi-au-dashboard)
   - [Dashboard](#dashboard)
   - [Sécurité](#sécurité)
   - [Arborescence](#arborescence)
4. [Installation](#4-installation)
   - [Prérequis](#prérequis)
   - [Étape 1 : installer le dashboard](#étape-1--installer-le-dashboard)
   - [Étape 2 : déclarer la station dans le dashboard](#étape-2--déclarer-la-station-dans-le-dashboard)
   - [Étape 3 : installer la station blanche](#étape-3--installer-la-station-blanche)
   - [Étape 4 : vérifier](#étape-4--vérifier)
   - [Maintenance](#maintenance)
   - [Dépannage](#dépannage)
5. [Ressources](#5-ressources)

---

## 1. Présentation

### La station blanche

Une **station blanche** est un poste dédié, isolé du domaine, sur lequel on branche une clé
USB **avant** de l'utiliser sur un poste du CHU. La clé est analysée par plusieurs outils de
détection ; l'opérateur obtient un verdict clair et sait s'il peut utiliser la clé.

**Ce que voit l'opérateur :**

1. Il lance l'application `station-blanche` et branche la clé.
2. La clé apparaît dans la liste des périphériques (détection automatique).
3. Il clique sur **Lancer le scan** ; une barre de progression suit les étapes de l'analyse
   (le scan peut être annulé à tout moment).
4. Un rapport s'affiche : nom de la clé, date, nombre de fichiers propres, non
   analysables, suspects et infectés, et la liste des fichiers avec leur verdict.

| Verdict | Signification | Que faire ? |
|:---:|---|---|
| 🟢 **PROPRE** | Aucun outil n'a rien détecté. | La clé peut être utilisée. |
| 🔵 **NE PEUT ÊTRE ANALYSÉ** | La station n'a pas réussi à lire le fichier (document protégé par mot de passe, fichier abîmé, trop gros, format trop ancien…). Rien de suspect n'a été trouvé, mais son contenu n'est pas vérifié. | N'ouvrir le fichier que si son origine est sûre ; en cas de doute, demander à l'équipe sécurité. |
| 🟠 **SUSPECT** | Un élément inhabituel a été repéré (macro dangereuse, PDF avec JavaScript, archive protégée par mot de passe, nom de fichier trompeur, script, image disque, partition chiffrée…). | Ne pas ouvrir le fichier ; le faire vérifier par l'équipe sécurité. |
| 🔴 **INFECTÉ** | Un virus connu a été identifié par l'antivirus. | Ne pas utiliser la clé ; supprimer le fichier et prévenir l'équipe sécurité. |

**Ce que la station garantit :**

- **La clé n'est jamais modifiée** : elle est protégée en écriture par le noyau puis montée en
  lecture seule, sans possibilité d'exécuter quoi que ce soit dessus.
- **Seules les clés USB sont proposées** : un disque interne n'est ni affiché, ni démonté.
- **Toute la clé est analysée** : si elle a plusieurs partitions, elles le sont toutes en un seul
  scan. Une partition illisible (chiffrée par exemple) rend la clé suspecte.
- Les fichiers suspects ou infectés sont **copiés en quarantaine** sur la station (en lecture
  seule) pour analyse ; c'est l'opérateur qui les supprime lui-même de la clé.
- En cas de doute, la station **signale plutôt que de laisser passer** : un fichier que les
  outils ne savent pas lire est affiché « Ne peut être analysé », jamais « Propre ».
- Chaque scan, même annulé ou en erreur, est **tracé** dans le dashboard.

### Le dashboard de traçabilité

Le **dashboard** est une application web installée sur un serveur séparé. Il centralise
l'historique de toutes les stations blanches du CHU et sert à l'équipe sécurité pour suivre
l'activité, retrouver un fichier ou réagir à une alerte. Il se consulte depuis un navigateur
sur un poste d'administration.

Ce sont **les stations qui envoient leurs données** au dashboard ; le dashboard ne contacte
jamais une station. Si le dashboard est injoignable, les scans attendent sur la station et
repartent automatiquement plus tard : l'analyse d'une clé n'est jamais bloquée.

| Page | Contenu |
|---|---|
| **Vue d'ensemble** | Chiffres clés (fichiers propres / suspects / infectés, durée moyenne de scan), scans par semaine, stations à surveiller, comparaison des services, top des menaces, derniers scans |
| **Scans** | Liste filtrable de tous les scans, et rapport complet de chacun (détail de chaque outil) |
| **Recherche** | Par SHA-256 ou nom de fichier : sur quelles clés et quelles stations un fichier est passé |
| **Clés** | Clés scannées plusieurs fois (numéro de série), clés déjà infectées qui reviennent |
| **Quarantaine** | Suivi des fichiers suspects et infectés (en attente, analysé, supprimé), avec commentaire |
| **Stations** | Dernier contact, versions des signatures ClamAV et YARA, écart d'horloge, jetons |
| **Services** | Services du CHU et stations rattachées (une station `SB_RH` est rattachée au service `RH`) |
| **Alertes** | Fichiers infectés reçus, statut du mail d'alerte, prise en compte |

Toutes les pages statistiques se filtrent par période, service et station, et s'exportent en
**CSV** (scans, fichiers suspects/infectés) ou en **PDF** (synthèse). Une **alerte mail** part
automatiquement vers l'équipe sécurité dès qu'un fichier infecté est reçu.

> [!NOTE]
> Seules des **métadonnées** remontent au dashboard (noms de fichiers, empreintes SHA-256,
> verdicts, indicateurs). Les fichiers eux-mêmes ne quittent jamais la station.

---

## 2. Architecture et flux réseau

<p align="center">
  <img src="docs/schemas/architecture_reseau.png" alt="Schéma des machines, zones et flux réseau" width="100%">
</p>

<sub>Source modifiable : [`docs/schemas/architecture_reseau.drawio`](docs/schemas/architecture_reseau.drawio) (à ouvrir avec draw.io / diagrams.net).</sub>

### Machines

| Machine | Système | Domaine AD | Rôle |
|---|---|:---:|---|
| **Station blanche** (`SB_<SERVICE>`) | Debian 13 | ❌ Hors AD | Analyse les clés USB. Compte local, aucun port ouvert en entrée. |
| **Serveur dashboard** | Ubuntu 22.04+ ou Debian 12/13 | ✅ Dans l'AD | Reçoit les scans, les stocke (SQLite) et les affiche. Les comptes de l'application sont locaux (pas d'authentification AD). |
| **Poste d'administration** | Windows | ✅ Dans l'AD | Consulte le dashboard dans un navigateur ; administre le serveur en SSH. |
| **Relais SMTP du CHU** | — | ✅ Dans l'AD | Transmet les mails d'alerte du dashboard. |

### Matrice des flux

| Source | Destination | Port | Protocole | Quand | Usage |
|---|---|:---:|---|---|---|
| Station blanche | Serveur dashboard | **8443/tcp** | HTTPS (TLS, certificat épinglé, jeton) | Après chaque scan + toutes les 10 min | Signal de vie et envoi des scans |
| Poste d'administration | Serveur dashboard | **8443/tcp** | HTTPS | Permanent | Consultation du dashboard |
| Poste d'administration | Serveur dashboard | 22/tcp | SSH | Administration | Copie du dossier d'installation et du certificat |
| Serveur dashboard | Relais SMTP | 25/tcp (ou 587) | SMTP (STARTTLS en option) | Sur alerte | Mail d'alerte (fichier infecté) |
| Station blanche | Internet | 443/tcp, 80/tcp | HTTPS, HTTP | Installation, mises à jour | GitHub, base ClamAV, rustup / crates.io, dépôts apt |
| Serveur dashboard | Internet | 80/tcp, 443/tcp | HTTP, HTTPS | Installation | Dépôts apt |

> [!IMPORTANT]
> - **Aucun port n'est ouvert en entrée sur une station** (pas de serveur SSH).
> - Le seul port à ouvrir en entrée sur le serveur dashboard est **8443/tcp** (plus 22/tcp
>   pour l'administration).
> - En sortie, une station n'a besoin que de l'adresse du dashboard sur 8443/tcp. Les accès
>   Internet ne servent qu'à l'installation et à la mise à jour des signatures.
> - Les règles de pare-feu ne sont **pas** appliquées par les scripts : elles sont à mettre
>   en place à la main.

---

## 3. Partie technique

### Pipeline d'analyse

<p align="center">
  <img src="docs/schemas/pipeline_scan.png" alt="Schéma du pipeline d'analyse" width="100%">
</p>

<sub>Source modifiable : [`docs/schemas/pipeline_scan.drawio`](docs/schemas/pipeline_scan.drawio).</sub>

`bin/station_blanche.py` est l'interface (PyQt5) et l'orchestrateur. Il interroge `lsblk`
toutes les 2 s pour détecter les clés USB. Au lancement d'un scan, un `ScanWorker`
(QThread) :

1. vide les anciens fichiers de `logs/`, écrit `scan_info.json` (clé, opérateur, partitions),
   démonte tout montage automatique, protège la clé en écriture (`blockdev --setro`, état
   d'origine remis à la fin) puis la monte dans `mount/` avec `ro,nosuid,nodev,noexec`. Si la clé
   a plusieurs partitions, chacune est montée dans un sous-dossier (`mount/partition2_DATA/`), qui
   apparaît au début du chemin des fichiers dans le rapport. Une partition illisible (BitLocker,
   LUKS, format inconnu) est ajoutée à l'inventaire comme élément suspect ; si aucune n'est
   lisible, le scan est en erreur.
   Le journal d'une clé mal éjectée n'est pas rejoué (`noload` / `norecovery`), car cela
   écrirait dessus : des fichiers récents peuvent donc être invisibles, et la clé est
   signalée suspecte ;
2. exécute les étapes du pipeline dans l'ordre, chacune avec un délai maximum et annulable
   depuis l'interface (la clé est toujours démontée à la fin, même en cas d'erreur) ;
3. affiche le rapport HTML et lit le verdict dans `logs/correlation.json`.

Une seule fenêtre peut être ouverte à la fois (verrou `logs/interface.lock`, libéré par le
noyau même après un plantage).

Chaque étape est **un processus séparé**. Les étapes communiquent **uniquement par des
fichiers JSON dans `/opt/station-blanche/logs/`**, et les fichiers y sont toujours identifiés
par leur **chemin relatif à `mount/`**, qui sert de clé de jointure.

| # | Étape | Outil / script | Sortie |
|:---:|---|---|---|
| 1 | Inventaire | `list_files.py` | `files.json`, `hashes.json` (SHA-256), `special.json` (liens symboliques, FIFO, fichiers illisibles : jamais ouverts), `clamav_files.txt` et `yara_files.txt` (listes pour ClamAV et YARA-X) |
| 2 | ClamAV | `clamdscan --fdpass` si le démon répond, sinon `clamscan` (alertes fichiers trop gros et chiffrés activées), sur la liste des fichiers de l'inventaire : une réponse est exigée pour chacun | `clamav.log`, `clamav.exitcode` |
| 3 | Vérif. archives | `scan_archives.py` (zip, 7z, rar : archives protégées, corrompues, non analysables) | `archives.json` |
| 4 | YARA-X | `yr scan --scan-list --compiled-rules` sur la liste de l'inventaire (règles compilées et mises en cache) | `yara.ndjson`, `yara.exitcode` |
| 5 | Analyse documents | `scan_docs.py` : oletools / mraptor (Office), rtfobj (RTF), mots-clés PDF, noms trompeurs, scripts, raccourcis, images disque, exécutables | `docs.json` |
| 6 | Parsing | `parse_clamav.py`, `parse_yara.py` | `clamav.json`, `yara.json` |
| 7 | Corrélation | `correlate.py` | `correlation.json` |
| 8 | Quarantaine | `quarantine.py` | copies en lecture seule (0400) dans `quarantine/<scan_id>/`, `quarantine.json` |
| 9 | Rapport | `generate_report.py` | `reports/report_<date>.html` |
| 10 | Envoi dashboard | `export_scan.py` (sans réseau, non bloquant) | `spool/pending/<scan_id>.json.gz` |

Les sorties des détecteurs (`yara.json`, `docs.json`, `archives.json`, `special.json`) ont
toutes la même forme : `{ "chemin/relatif": ["FLAG", ...] }`. Exemples de flags :
`MACRO_SUSPICIOUS`, `PDF_JAVASCRIPT`, `PDF_LAUNCH_ACTION`, `RTF_EQUATION_EDITOR`,
`EXECUTABLE_DEGUISE:*`, `ARCHIVE_PASSWORD_PROTECTED`, `OFFICE_PARSE_ERROR:*`,
`FICHIER_SPECIAL:LIEN_SYMBOLIQUE`, `PARTITION_ILLISIBLE`.

**Fichiers techniques d'Office et de macOS** : `~$rapport.docx` (créé par Office quand un document
est ouvert) et `._rapport.docx` (ajouté par un Mac) ne sont pas des documents. Ils sont reconnus à
leur contenu, pas à leur nom, et restent analysés par ClamAV et YARA.

**Fichiers trompeurs ou dangereux**, suspects d'après leur nom :

| Flag | Cas |
|---|---|
| `DOUBLE_EXTENSION` | Programme ou script qui se fait passer pour un document (`facture.pdf.exe`) |
| `NOM_INVERSE` | Caractère U+202E, qui inverse la fin du nom à l'écran ; affiché `\u202e` dans le rapport et le dashboard |
| `RACCOURCI_WINDOWS` | `.lnk` |
| `AUTORUN_INF` | `autorun.inf` |
| `ECRAN_DE_VEILLE` | `.scr` (un programme comme un autre) |
| `SCRIPT:*` | `.js`, `.jse`, `.vbs`, `.vbe`, `.hta`, `.ps1`, `.bat`, `.cmd`, `.wsf` |
| `IMAGE_DISQUE:*` | `.iso`, `.img`, `.vhd`, `.vhdx` |

**PDF** : JavaScript, `/Launch`, pièce jointe, contenu Flash ou 3D (`/RichMedia`) et actions `/AA`
rendent le fichier suspect. Une action à l'ouverture (`/OpenAction`) seule est informative : elle
sert surtout à choisir la page affichée. Elle redevient suspecte (`PDF_REMOTE_ACTION`) si le PDF
contient aussi une action vers un autre fichier ou un serveur (`/GoToR`, `/GoToE`, `/SubmitForm`,
`/ImportData`). Les mots-clés qui apparaissent par hasard dans des données compressées sont ignorés.

**Règles YARA** : deux jeux publics sont clonés à l'installation dans `yara_rules/`
([Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) et
[elastic/protections-artifacts](https://github.com/elastic/protections-artifacts)), plus la
règle de test `EICAR_test.yar`. Les règles qui exigent des variables externes sont écartées
avant la compilation. Le résultat compilé (`compiled_rules.yarc`) est réutilisé tant que les
règles ne changent pas ; le premier scan est donc plus long que les suivants. Si une mise à
jour apporte une règle invalide, la dernière version compilée valide est utilisée, avec un
avertissement dans le rapport et dans le dashboard ; sans version valide, le scan échoue.

**Limites de ClamAV** (`bin/clamav_limites.py`, communes à `clamd` et à `clamscan`) : 500 Mo par
fichier, 1000 Mo de contenu décompressé, 10 min par fichier. Au-delà, le fichier « ne peut
être analysé ». L'interface n'utilise `clamd` que si `clamd.conf` contient ces valeurs.

**Noms de fichiers non UTF-8** : ils sont analysés comme les autres, et affichés avec leurs octets
invalides sous la forme `\xE9` dans le rapport et le dashboard.

### Règle de verdict

`correlate.py` joint toutes les sources sur le chemin du fichier et applique, dans l'ordre :

| Condition | Verdict |
|---|:---:|
| Détection ClamAV par signature | 🔴 `INFECTED` |
| Détection ClamAV `Heuristics.*`, correspondance YARA, flag document, archive ou fichier spécial, clé mal éjectée, partition illisible | 🟠 `SUSPICIOUS` |
| Seulement des résultats de `UNREADABLE_FLAGS` (`bin/common.py`) : erreur ou aucune réponse de ClamAV (`ERREUR:*`), fichier trop gros, PDF ou document Office protégé par mot de passe, document ou archive abîmé, format non reconnu, fichier illisible | 🔵 `NON_ANALYSE` |
| Aucun des cas ci-dessus | 🟢 `CLEAN` |

Une clé dont un fichier est `NON_ANALYSE` n'est pas affichée « PROPRE », mais aucune alerte n'est
envoyée et le fichier n'est pas copié en quarantaine. Une archive protégée par mot de passe reste
suspecte : c'est un moyen courant de cacher un virus à l'antivirus.

Les flags **informatifs** (`INFO_FLAGS` dans `bin/common.py`) sont affichés « (info) » dans le
dashboard sans changer le verdict : `MACRO_AUTOEXEC` (macro lancée à l'ouverture, courante dans les
classeurs métier du CHU), `PDF_AUTO_ACTION` (`/OpenAction` seul) et `EXECUTABLE` (programme
ordinaire, qui ne cache pas sa nature). Pour les macros, seul `MACRO_SUSPICIOUS` (macro lancée à l'ouverture
**et** qui écrit un fichier ou lance un programme) rend un document suspect.

### Envoi au dashboard

- `export_scan.py` rassemble les JSON du scan dans un seul document compressé, déposé dans
  `spool/pending/`. Il **ne touche jamais au réseau** et ne peut pas faire échouer un scan.
  Il est aussi appelé pour les scans annulés ou en erreur (statut `ANNULE` / `ERREUR`) : ce qui
  a déjà été trouvé est envoyé et déclenche l'alerte, le reste est marqué « non analysé ».
- `sync_dashboard.py` (service systemd `station-blanche-sync`, lancé après chaque scan et
  toutes les 10 min par un timer) envoie un **signal de vie** (versions des signatures,
  heure de la station, nombre d'envois en attente) puis les scans en attente, du plus ancien
  au plus récent.
- Un scan n'est retiré du spool **qu'après l'accusé de réception** du dashboard. Un envoi
  refusé comme invalide est déplacé dans `spool/rejected/` et signalé dans le dashboard.
- Un scan en échec répété (erreur 500, connexion coupée) alors que le dashboard répond au
  signal de vie **ne bloque pas les autres** : après 3 échecs, les scans suivants passent
  devant. Il reste dans `spool/pending/`, est réessayé en dernier à chaque passage et est
  signalé dans la page Stations. Si le dashboard est injoignable, tout attend, sans rien compter.
- API : `POST /api/v1/heartbeat` et `POST /api/v1/scans`, en-tête
  `Authorization: Bearer <jeton>`, format versionné (`PAYLOAD_FORMAT`).
- Configuration : `/etc/station-blanche/dashboard.conf` (hors de `/opt`, conservée lors
  des réinstallations).

### Dashboard

| Élément | Détail |
|---|---|
| Application | Flask, servie en HTTPS par cheroot (`run.py`), service systemd `sb-dashboard` exécuté par le compte `sbdash` |
| Code | `/opt/sb-dashboard` |
| Configuration | `/etc/sb-dashboard/config.ini` (seuils, relais SMTP, destinataires des alertes) |
| Certificat TLS | `/etc/sb-dashboard/tls/dashboard.crt` (auto-signé, généré pour l'IP du serveur) |
| Base | `/var/lib/sb-dashboard/dashboard.db` (SQLite, mode WAL), purge automatique après 365 jours par défaut |
| Journal | `journalctl -u sb-dashboard -f` |

> Le code du dashboard est livré **à part, dans le dossier `dashboard/`** du projet : il n'est
> pas dans ce dépôt et n'est jamais déployé sur une station. Sa documentation détaillée est
> dans `dashboard/README.md`.

### Sécurité

| Côté station | Côté dashboard |
|---|---|
| Clé protégée en écriture (`blockdev --setro`) et montée en `ro,nosuid,nodev,noexec` : jamais modifiée | HTTPS uniquement, certificat épinglé sur chaque station |
| Liens symboliques et fichiers spéciaux jamais suivis ni ouverts | Un jeton par station, stocké haché ; la station est identifiée par son jeton, pas par son nom |
| Quarantaine en copies 0400 ; les fichiers ne quittent jamais la station | Mots de passe hachés (10 caractères min.), sessions de 8 h, protection CSRF, limitation des tentatives de connexion |
| Noms de fichiers et sorties d'outils échappés dans le rapport HTML | Noms de fichiers échappés à l'affichage et neutralisés dans les CSV (pas de formule Excel) |
| Application lancée en root via une commande unique autorisée par sudo | CSP stricte, aucun script externe : fonctionne sans accès Internet |
| Aucun port ouvert en entrée | Service systemd confiné (`ProtectSystem=strict`, `NoNewPrivileges`) |

### Arborescence

```
Station_blanche/                      → déployé dans /opt/station-blanche
├── install_station_blanche.sh        installation complète (Debian 13, root)
├── update_signatures.sh              mise à jour ClamAV + règles YARA sans réinstaller
├── harden_station_blanche.sh         droits, commande station-blanche, règle sudoers
├── bin/
│   ├── station_blanche.py            interface PyQt5 + orchestrateur du pipeline
│   ├── common.py                     chemins, palette, lecture/écriture JSON, signatures
│   ├── clamav_limites.py             limites d'analyse de ClamAV (clamd et clamscan)
│   ├── list_files.py                 inventaire + SHA-256
│   ├── scan_archives.py              vérification des archives
│   ├── scan_docs.py                  analyse Office / RTF / PDF, fichiers trompeurs ou dangereux
│   ├── parse_clamav.py, parse_yara.py
│   ├── correlate.py                  verdict par fichier
│   ├── quarantine.py                 copie des fichiers suspects / infectés
│   ├── generate_report.py            rapport HTML de l'opérateur
│   ├── export_scan.py                mise en file d'envoi vers le dashboard
│   └── sync_dashboard.py             envoi réseau vers le dashboard
├── systemd/                          station-blanche-sync.service / .timer
├── yara_rules/EICAR_test.yar         (+ signature-base et elastic-artifacts clonés à l'installation)
├── icon/                             logo du CHU
├── file_test_sb/                     jeu de test inoffensif (EICAR + leurres), non déployé
└── docs/schemas/                     schémas draw.io (+ export PNG)

Créés sur la station : logs/  mount/  quarantine/  reports/  spool/
```

---

## 4. Installation

L'ordre recommandé est : **dashboard d'abord** (pour obtenir le certificat et le jeton de la
station), **puis la station**.

### Prérequis

| | Station blanche | Serveur dashboard |
|---|---|---|
| Système | **Debian 13** uniquement | Ubuntu 22.04+ (dont 26.04) ou Debian 12/13 |
| Matériel | Écran, ports USB, environnement graphique | Serveur ou VM, IP fixe recommandée |
| Compte | root (sudo) + un compte utilisateur existant pour l'opérateur | root (sudo) |
| Réseau à l'installation | Accès Internet (GitHub, ClamAV, rustup, apt) | Accès aux dépôts apt et à GitHub |
| Réseau en production | Sortie vers `<IP dashboard>:8443` | Entrée sur 8443/tcp, sortie vers le relais SMTP |

> [!WARNING]
> L'installeur de la station **déploie depuis GitHub** (`https://github.com/kuromasai/SB_TEST.git`),
> pas depuis un dossier local : une modification du code n'arrive sur la station qu'après un
> push sur ce dépôt.

### Étape 1 : installer le dashboard

Le code du dashboard est dans un dépôt GitHub privé, séparé de celui-ci. Le cloner sur le
serveur dans `~/sb-dashboard`, avec une clé de déploiement en lecture seule (commandes dans le
README du dashboard, partie 1), puis :

```bash
cd ~/sb-dashboard
sudo ./install_dashboard.sh <IP du serveur>      # ex. 192.168.146.133
sudo ufw allow 8443/tcp                          # si le pare-feu ufw est actif
```

Le script installe les dépendances (`python3-flask`, `python3-cheroot`, `python3-reportlab`),
déploie le code dans `/opt/sb-dashboard`, crée le compte de service `sbdash`, génère le
certificat TLS pour cette IP, crée la configuration et la base, démarre le service
`sb-dashboard` puis demande l'identifiant et le mot de passe du premier compte. Il peut être
relancé pour mettre à jour le code sans toucher à la base, à la configuration ni au
certificat.

**Accès depuis Windows** : récupérer le certificat puis l'importer dans le magasin
**Autorités de certification racines de confiance** (Ordinateur local) :

```powershell
scp <utilisateur>@<IP du serveur>:/etc/sb-dashboard/tls/dashboard.crt $env:USERPROFILE\Downloads
```

Ouvrir ensuite `https://<IP du serveur>:8443` dans le navigateur.

**Alertes mail** (facultatif) : renseigner la section `[alertes]` de
`/etc/sb-dashboard/config.ini` (relais SMTP, destinataires), puis :

```bash
sudo systemctl restart sb-dashboard
sudo -u sbdash SBDASH_CONFIG=/etc/sb-dashboard/config.ini python3 /opt/sb-dashboard/manage.py test-mail
```

### Étape 2 : déclarer la station dans le dashboard

1. Dans le dashboard : **Stations → Ajouter une station**, avec un nom de la forme
   `SB_<CODE SERVICE>` (ex. `SB_RH`). Le service est créé et rattaché automatiquement.
2. **Noter le jeton** : il n'est affiché qu'une seule fois.
3. Autoriser dans le pare-feu la sortie de la station vers `<IP du dashboard>:8443/tcp`.

### Étape 3 : installer la station blanche

Sur la station (Debian 13), récupérer d'abord le certificat du dashboard. La station n'a pas
de serveur SSH : c'est elle qui va le chercher sur le port 8443.

```bash
openssl s_client -showcerts -connect <IP du dashboard>:8443 </dev/null 2>/dev/null | awk '/BEGIN CERT/{c=""; d=1} d{c=c $0 "\n"} /END CERT/{d=0} END{printf "%s", c}' > ~/dashboard.crt
```

**Vérifier l'empreinte** : les deux commandes suivantes doivent afficher la même ligne
`sha256 Fingerprint=…`, sinon ne pas utiliser le fichier.

```bash
openssl x509 -in ~/dashboard.crt -noout -fingerprint -sha256                       # sur la station
openssl x509 -in /etc/sb-dashboard/tls/dashboard.crt -noout -fingerprint -sha256   # sur le serveur
```

Récupérer l'installeur puis le lancer avec les informations de la station :

```bash
git clone https://github.com/kuromasai/SB_TEST.git
cd SB_TEST
sudo SB_NAME=SB_RH \
     DASHBOARD_URL=https://<IP du dashboard>:8443 \
     DASHBOARD_TOKEN=<jeton> \
     DASHBOARD_CA=$HOME/dashboard.crt \
     ./install_station_blanche.sh <utilisateur>
```

`<utilisateur>` est le compte local qui pourra lancer l'application. L'installeur :

- met à jour le système et installe ClamAV, PyQt5 + QtWebEngine, libmagic, git, rsync ;
- installe Rust (rustup, dans `/opt/rustup` et `/opt/cargo`) et compile YARA-X (`yr`) ;
- installe `python-magic`, `oletools`, `py7zr` et `rarfile` (pip) ;
- télécharge les signatures ClamAV (`freshclam`) et configure le démon `clamd` ;
- clone ce dépôt et le déploie dans `/opt/station-blanche`, puis clone les règles YARA ;
- écrit `/etc/station-blanche/dashboard.conf`, installe le certificat et active le timer
  d'envoi `station-blanche-sync` ;
- applique les droits et crée la commande `station-blanche` pour l'utilisateur indiqué.

Variables facultatives pour figer les versions (installation reproductible) : `SB_REF`
(tag ou commit de ce dépôt), `SIGBASE_REF`, `ELASTIC_REF`, `YARA_X_VERSION`.

> [!TIP]
> Les variables `SB_NAME`, `DASHBOARD_*` peuvent être omises : la station fonctionne alors
> seule et garde ses scans en attente. Il suffit ensuite de compléter
> `/etc/station-blanche/dashboard.conf` :
> ```ini
> [dashboard]
> station = SB_RH
> url = https://<IP du dashboard>:8443
> token = <jeton>
> ca = /etc/station-blanche/dashboard-ca.pem
> ```

### Étape 4 : vérifier

```bash
sudo python3 /opt/station-blanche/bin/sync_dashboard.py --test   # la station passe « OK » dans la page Stations
station-blanche                                                  # lance l'interface (utilisateur autorisé)
```

Pour valider la détection, le dossier [`file_test_sb/`](file_test_sb/) génère une clé de test
inoffensive (chaîne EICAR et leurres) avec les résultats attendus pour chaque fichier.

### Maintenance

| Action | Commande |
|---|---|
| Mettre à jour les signatures ClamAV et les règles YARA | `sudo bash /opt/station-blanche/update_signatures.sh` |
| Mettre à jour le code de la station | pousser sur ce dépôt, puis relancer `install_station_blanche.sh` (quarantaine, rapports, logs et spool sont conservés) |
| Mettre à jour le dashboard | sur le serveur : `cd ~/sb-dashboard && git pull && sudo ./install_dashboard.sh` |
| Changer l'adresse IP du dashboard | relancer `sudo ./install_dashboard.sh <nouvelle IP>` sur le serveur, puis suivre les commandes affichées pour chaque station (certificat et jeton inchangés) |
| Journal d'envoi de la station | `journalctl -u station-blanche-sync` |
| Journal du dashboard | `journalctl -u sb-dashboard -f` |
| Créer une station en ligne de commande | `sudo -u sbdash SBDASH_CONFIG=/etc/sb-dashboard/config.ini python3 /opt/sb-dashboard/manage.py add-station SB_RH` |
| Relancer une étape du pipeline à la main | `sudo python3 /opt/station-blanche/bin/<script>.py` (après un scan, clé montée dans `mount/`) |

Le dashboard signale une station dont les signatures sont trop anciennes (ClamAV > 7 jours,
YARA > 30 jours), qui n'a pas donné signe de vie depuis 24 h (« en retard ») ou 7 jours
(« muette »), ou dont l'horloge dérive de plus de 5 minutes (un client NTP est recommandé).

### Dépannage

| Symptôme | Cause probable |
|---|---|
| `sync_dashboard.py --test` : « dashboard injoignable » | Réseau ou pare-feu (sortie de la station, entrée 8443 sur le serveur) |
| « jeton refusé » | Jeton mal copié dans `dashboard.conf`, ou régénéré entre-temps dans le dashboard |
| « certificate verify failed » | Mauvais certificat, ou dashboard installé avec une autre IP (relancer `install_dashboard.sh` avec l'adresse utilisée) |
| « envoi(s) en échec » dans la page Stations | Le dashboard n'arrive pas à enregistrer ce scan : cause dans `journalctl -u sb-dashboard` sur le serveur |
| « Date incohérente » sur un scan | Horloge de la station fausse au moment du scan : la corriger (client NTP recommandé) |
| `~/dashboard.crt` vide après `openssl s_client` | La station ne joint pas le dashboard sur 8443 |
| Le navigateur affiche un avertissement de sécurité | Certificat du dashboard non importé dans les autorités racines du poste Windows |
| « Station Blanche est déjà ouverte » | Une autre fenêtre est ouverte (éventuellement réduite) |
| « Clé mal éjectée » | Clé retirée sans éjection : la rebrancher sur son poste d'origine, l'éjecter, puis relancer le scan |
| « Partition … non analysée » | Partition chiffrée (BitLocker, LUKS) ou format inconnu : la station ne peut pas la lire, la clé reste suspecte même si le reste est propre |
| « Aucune partition lisible » | Clé entièrement chiffrée ou non formatée : rien n'a été analysé |
| « Règles YARA invalides » | Règle publiée avec une erreur : relancer `update_signatures.sh` plus tard ; en attendant, la version précédente est utilisée |
| « clamd ignoré » dans le log | `clamd.conf` n'a pas les limites attendues : relancer l'installeur (le scan se fait avec `clamscan`, plus lent) |
| Clé absente de la liste | Seuls les périphériques USB sont proposés |
| Premier scan très long | Compilation initiale des règles YARA (mise en cache pour les scans suivants) |
| L'application refuse de démarrer | Elle doit être lancée par la commande `station-blanche` (droits root) |

---

## 5. Ressources

- [`docs/schemas/`](docs/schemas/) : schémas d'architecture au format draw.io, modifiables
  sur [app.diagrams.net](https://app.diagrams.net) (Fichier → Ouvrir depuis → Appareil).
- [`file_test_sb/README.md`](file_test_sb/README.md) : jeu de test et résultats attendus.

<div align="center">
<sub>CHU Rouen Normandie — Station Blanche</sub>
</div>
