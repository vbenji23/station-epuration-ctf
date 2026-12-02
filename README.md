# 💧 Station d'Épuration — CTF ICS/SCADA

> Une station de traitement d'eau a dosé 60 fois trop de chlore dans le réseau en pleine nuit.
> Personne de l'astreinte n'a touché aux consignes. À toi de comprendre ce qui s'est passé.

CTF web sur la **sécurité des systèmes industriels** (ICS/SCADA) : supervision, automate programmable, protocole Modbus/TCP et logique ladder. Tout tourne dans le navigateur, sans serveur ni installation.

**▶ Jouer :** `https://vbenji23.github.io/station-epuration-ctf/`

---

## 🎯 Contenu

| Chapitre | Thème | Flags |
|---|---|---|
| 01 — Reconnaissance | code source, identifiants en clair, bannières, en-têtes HTTP | 4 |
| 02 — Le protocole | décodage de trames Modbus/TCP, lecture de registres sans authentification | 3 |
| 03 — L'automate | mot de passe d'usine, `strings` sur un firmware, lecture d'un programme ladder | 3 |
| 04 — L'incident | analyse de logs, ROT13, logs effacés, simulation physique, remise en service | 5 |

**15 flags — 2 400 points.** Format : `EAU{...}`

## 🧰 Ce que contient le jeu

- **Supervision (IHM)** : un synoptique animé de l'usine avec pompes, vanne, réservoir, pression et alarmes. La physique est simplifiée mais cohérente : une erreur de manœuvre déclenche un arrêt d'urgence.
- **Poste d'ingénierie** : un terminal simulé (`ls`, `cat`, `nmap`, `nc`, `curl`, `strings`, `zcat`, `modbus read/write/coil`…)
- **Capture réseau** : 14 trames Modbus/TCP de l'incident, avec un détail de l'en-tête MBAP
- **Automate** : le serveur web de l'automate fictif AQUALOGIC AQL-300, son programme ladder et ses registres en direct
- **Tableau des flags** : vérification par SHA-256 côté client, progression sauvegardée dans le navigateur

## 🧠 Ce qu'on apprend

- Modbus/TCP n'a **aucune authentification** : n'importe qui sur le réseau peut lire et écrire.
- Les **mots de passe par défaut** et les réseaux OT non segmentés restent le problème n°1 en industrie.
- Comment lire une **trame Modbus** (MBAP + PDU) et un **programme ladder**
- La **persistance** dans un automate : une ligne de programme qui réécrit une valeur à chaque cycle
- La **sécurité physique** : en ICS, une mauvaise action ne fait pas planter un serveur, elle fait monter la pression dans une conduite.

## 🚀 Lancer en local

```bash
git clone https://github.com/vbenji23/station-epuration-ctf.git
cd station-epuration-ctf
# ouvrir index.html, ou :
python3 -m http.server 8000
```

## 📁 Structure

```
station-epuration-ctf/
├── index.html          # interface (6 onglets)
├── style.css           # thème IHM industrielle
└── app.js              # simulation : IHM, terminal, automate, flags
```

## ⚠️ Avertissement

Tout est **fictif et simulé** : l'usine, l'automate AQUALOGIC, le prestataire HydroServ et le réseau. Aucune connexion réseau réelle n'est effectuée. Ce projet est pédagogique : n'interagis jamais avec un vrai système industriel sans autorisation écrite.

Le jeu étant 100 % côté client, lire `app.js` permet de tricher. Les flags y sont encodés pour ne pas apparaître en clair, mais ce n'est pas une protection.

---

Projet réalisé par **Benjamin Vincenti** — étudiant en cybersécurité à Guardia Cyber School.
[LinkedIn](https://linkedin.com/in/benjamin-vincenti-835630387) · [TryHackMe](https://tryhackme.com/p/bvincenti)
