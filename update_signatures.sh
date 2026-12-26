#!/bin/bash
# update_signatures.sh — Met à jour les signatures ClamAV et les règles YARA
# sans réinstaller la station. À lancer en root :
#   sudo bash /opt/station-blanche/update_signatures.sh
# Les règles YARA sont recompilées automatiquement au scan suivant (l'interface
# détecte que les fichiers de règles ont changé).
# Un échec n'arrête pas les mises à jour suivantes ; le code retour est alors 1.
set -e

if [ "$EUID" -ne 0 ]; then
  echo "[-] Ce script doit être exécuté en root"
  exit 1
fi

BASE="/opt/station-blanche"

FAILED=0

echo "[+] Mise à jour des signatures ClamAV"
# Le service est relancé quoi qu'il arrive (échec, Ctrl+C) : arrêté, la base ne
# serait plus jamais mise à jour automatiquement.
trap 'systemctl start clamav-freshclam || true' EXIT
systemctl stop clamav-freshclam || true
if ! freshclam; then
  FAILED=1
  echo "[!] Signatures ClamAV non mises à jour — nouvel essai automatique par clamav-freshclam"
fi
# clamd recharge sa base de lui-même (SelfCheck) ; on force pour ne pas attendre
systemctl restart clamav-daemon 2>/dev/null || true
echo "[+] $(clamscan --version)"

for repo in signature-base elastic-artifacts; do
  dir="$BASE/yara_rules/$repo"
  if [ -d "$dir/.git" ]; then
    echo "[+] Mise à jour des règles YARA : $repo"
    if ! git -C "$dir" symbolic-ref -q HEAD >/dev/null; then
      # HEAD détachée : dépôt figé sur un commit précis par l'installeur
      echo "[~] $repo : version figée — changer la référence et relancer l'installeur pour la mettre à jour"
    elif git -C "$dir" pull --ff-only; then
      echo "[+] $repo : $(git -C "$dir" log -1 --format='%h (%cs)')"
    else
      FAILED=1
      echo "[!] $repo : mise à jour impossible (réseau ou dépôt modifié)"
    fi
  else
    FAILED=1
    echo "[!] $repo absent de $BASE/yara_rules — relancer l'installeur"
  fi
done

# Signal de vie immédiat : le dashboard voit tout de suite les nouvelles versions
systemctl start --no-block station-blanche-sync.service 2>/dev/null || true

if [ "$FAILED" -ne 0 ]; then
  echo "[!] Mise à jour incomplète — voir les messages ci-dessus"
  exit 1
fi
echo "[✓] Mise à jour terminée — les règles YARA seront recompilées au prochain scan"
