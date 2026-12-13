# AI_IDS_Project

## Machine Learning supervisé

### Installer et vérifier les modèles finaux

Après publication de la livraison sur GitHub, lancer `git pull` sur la branche
qui la contient. Les quatre modèles finaux et `metadata.json` seront dans
`models/`, avec les trois PKL de prétraitement dans `data/`. Depuis la racine
du dépôt, préparer l'environnement sous PowerShell avec Python 3.12.

```powershell
if (-not (Test-Path .\.venv\Scripts\python.exe)) {
    py -3.12 -m venv .venv
}
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe .\scripts\verify_ml_final.py
```

La vérification recharge les quatre modèles et teste leur inférence. Elle utilise
64 flux de `data/test.csv` si le fichier est présent, ou une entrée synthétique pour
vérifier le chargement et la prédiction. Pour vérifier une copie extraite ailleurs, passer
`--root CHEMIN_DU_DOSSIER_EXTRAIT`. Charger les fichiers Joblib et PKL provenant
du dépôt de confiance de l'équipe.

### Prédire sur de nouveaux flux

Exemple depuis la racine avec un fichier `mes_flux.csv` contenant les 63
caractéristiques CICFlowMeter **avant standardisation**. Choisir le nom du modèle
dans `models/` et utiliser l'ordre indiqué dans ses métadonnées.

```python
import json
from pathlib import Path

import joblib
import pandas as pd
from xgboost import XGBClassifier

model_dir = Path("models")
metadata = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))
columns = metadata["feature_columns"]
flows = pd.read_csv("mes_flux.csv", usecols=columns, dtype="float32")[columns]
X = joblib.load("data/scaler.pkl").transform(flows).astype("float32")

model_path = model_dir / "xgboost.json"
if model_path.suffix == ".json":
    model = XGBClassifier()
    model.load_model(model_path)
else:
    model = joblib.load(model_path)

print([metadata["classes"][str(code)] for code in model.predict(X)])
```

Pour `data/train.csv`, `data/test.csv` ou tout flux déjà standardisé avec le
scaler du projet, utiliser directement `flows.to_numpy(dtype="float32")`.
Les trois autres noms de modèle sont `knn.joblib`,
`logistic_regression.joblib` et `random_forest.joblib`.

### Consulter ou reproduire les résultats

Les résultats publiés sont sous [reports/machine_learning/](reports/machine_learning/).
Pour reproduire l'évaluation sans correspondances exactes sous Windows, obtenir les
CSV prétraités de l'équipe et les placer dans `data/`, puis utiliser un **nouveau**
dossier de sortie.

```powershell
& .\.venv\Scripts\python.exe .\scripts\validate_ml_overlap.py --output-dir .\reports\machine_learning\reproduction_sans_chevauchement
```

Le script recharge les modèles et compare les nouvelles prédictions aux résultats
finaux archivés. Le notebook `notebooks/03_machine_learning.ipynb` documente
l'entraînement et la reprise. Les modèles rapides, les points de reprise, les CSV du
dataset, les fichiers temporaires et l'environnement virtuel restent locaux.
`AI_IDS_Project_modeles_finaux.zip` est conservé comme sauvegarde locale.

## Agent de détection

Le script `scripts/detection_agent.py` réutilise un des modèles finaux et les
métadonnées du dépôt. Il accepte un CSV CICFlowMeter contenant les caractéristiques
du modèle avant standardisation, applique `data/scaler.pkl`, prédit la classe et
produit un score de confiance, une probabilité globale d'attaque, un type d'attaque
et une gravité. Le traitement s'effectue par lots et conserve les identifiants de
flux présents dans le CSV.

Depuis la racine du dépôt, lancer l'agent sur un nouveau fichier :

```powershell
& .\.venv\Scripts\python.exe .\scripts\detection_agent.py .\mes_flux.csv
```

Par défaut, le rapport est créé dans
`reports/detection_alerts/mes_flux_detections.csv`. Pour un CSV déjà standardisé
avec le scaler du projet, ajouter `--already-scaled`. Le modèle peut être choisi
avec `--model`, par exemple `--model random_forest.joblib`.

Les statuts `ALERTE`, `À_VÉRIFIER` et `SUSPICION` signalent des flux à examiner;
`AUCUNE` indique qu'aucune alerte n'a été produite. Les niveaux de gravité sont
`CRITIQUE`, `ÉLEVÉE` et `MOYENNE`. Les probabilités sont les scores du modèle et
ne constituent pas une garantie de détection.

## Dashboard Cybershield IDS

Le dashboard React communique avec une API FastAPI et utilise exclusivement le
modèle entraîné `models/xgboost.json`, avec les colonnes et le scaler du projet.
Depuis Windows, lancer les deux services à la racine du dépôt :

```powershell
py -3.12 .\dashboard\start.py
```

Au premier démarrage, le script installe les dépendances Python et Node.js. Ouvrir
`http://localhost:3000` pour le dashboard et `http://localhost:8000/docs` pour l'API.

Le simulateur rejoue des flux étiquetés de `data/test.csv` et affiche la classe
attendue, la prédiction XGBoost et le taux de détection. Ce fichier doit contenir
les 63 caractéristiques déjà standardisées et la colonne `Label`. Pour capturer
le trafic réel de Kali, utiliser le script intégré ci-dessous. Il capture les
paquets, agrège les flux, calcule les 63 caractéristiques sélectionnées, puis les
envoie à l'API. Le backend applique le scaler du projet et prédit avec
`models/xgboost.json`.

### Capture live depuis Kali vers Windows

Sur Windows, démarrer le dashboard avec `py -3.12 .\dashboard\start.py` et
autoriser le port TCP 8000 depuis l'adresse de Kali dans le pare-feu. Le sniffer
peut tourner dans Kali ou sur Windows. Sur Windows, installer Scapy avec
`py -3.12 -m pip install scapy`, puis installer Npcap depuis
<https://npcap.com/#download>. Ouvrir PowerShell en administrateur et lister les
interfaces Scapy :

```powershell
py -3.12 -c "from scapy.all import show_interfaces; show_interfaces()"
```

Le script utilise par défaut l'interface Windows Scapy `3`, qui porte ici
l'adresse `172.20.10.6`, et l'API sur le port `8000`. Depuis la racine du projet,
lancer PowerShell en administrateur et exécuter :

```powershell
py -3.12 .\scripts\sniffer_DDOS.py
```

Ce lanceur envoie les caractéristiques calculées à l'API FastAPI, qui applique le
scaler du projet puis prédit avec `models/xgboost.json`. Pour surveiller uniquement
SSH sur TCP/22, lancer `py -3.12 .\scripts\sniffer_SSH.py`. Le premier lanceur
observe tous les ports de service entre les deux hôtes; les prédictions ne sont
jamais étiquetées manuellement comme DDoS ou SSH-Patator.

Les options `--iface`, `--target` et `--api` restent disponibles pour remplacer
ces valeurs par défaut.

Si le sniffer tourne dans Kali, installer Scapy avec `sudo apt install
python3-scapy`, copier `scripts/live_flow_capture.py` et le lanceur voulu dans
Kali, puis utiliser l'interface indiquée par `ip -br link` :

```bash
sudo python3 sniffer_DDOS.py --iface eth0 --target 172.20.10.6 --api http://172.20.10.6:8000/api/v1
```

Pour SSH, remplacer `sniffer_DDOS.py` par `sniffer_SSH.py`.


Lancer le sniffer avant le trafic de test. Par defaut, il capture les echanges entre Kali (`172.20.10.2`) et Windows (`172.20.10.6`). Les paquets sont regroupes par protocole, IP source, port source, IP destination et port destination (5-tuple). La duree maximale d un flux et son expiration apres inactivite sont fixees a 120 secondes, comme les valeurs par defaut CICFlowMeter; les connexions TCP se terminent aussi sur FIN/RST. Pour un autre Kali, passer `--attacker-ip IP`; pour limiter a un service, passer `--service-port PORT`. Le port API `8000` est ignore. Utiliser un service de test controle sur Windows et ne pas diriger un test de charge vers le port du dashboard.

Les caractéristiques extraites en direct suivent les conventions CICFlowMeter
pour les colonnes retenues, mais restent une implémentation Scapy approchée. Le
modèle prédit parmi ses classes entraînées (par exemple `DDoS`, `DoS Hulk`,
`SSH-Patator` et `FTP-Patator`) ; la détection d'un trafic Kali réel doit être
validée dans le réseau de laboratoire, car les outils, services et durées de flux
peuvent différer des données d'entraînement.

