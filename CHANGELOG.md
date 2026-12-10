# Changelog — RIMWALL

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.0.0/) ; le versionnage suit [SemVer](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-10 — durcissement de l'agent A2A

### Corrigé (sécurité de l'agent A2A, relevé à la relecture du code après la publication de 0.1.0)
- **Les en-têtes `Host` et `Origin` n'étaient pas contrôlés** : une page web hostile, ouverte dans un navigateur de la même machine, pouvait viser l'agent par « DNS rebinding » (la requête portait `Host: evil.example` et recevait un rapport, réponse 200). Un nom d'hôte non local (comparé en entier, jamais par préfixe) ou une `Origin` non locale (y compris `null`) est désormais refusé en **403**, avant toute analyse.
- **Aucun plafond de connexions** : un fil était créé par connexion, sans limite. Au plus **64 connexions simultanées** ; la suivante reçoit **503**.
- **Aucun délai total** : le délai de 10 s s'appliquait à chaque lecture, donc un client envoyant un octet toutes les 2 s retenait un fil sans fin. Une connexion est coupée **15 s** après son ouverture (408), la ligne en cours de lecture comprise.
- Ce qui ne change pas : boucle locale seulement, jeton facultatif, corps borné à 1 Mio, lecture seule, une seule compétence.
- Preuves : 3 épreuves nouvelles (`tests/agents.rs`), écrites d'abord rouges sur le code de 0.1.0, puis vertes ; 5 mutants nouveaux (21 au total) ; la première correction du délai a été mise en échec par l'épreuve (la lecture d'une ligne ne revenait qu'à son terme) et refaite.
- Les guides PDF (`docs/*.pdf`) restent ceux de 0.1.0 : ils ne décrivent pas ces trois gardes ; le README, lui, les dit.

## [0.1.0] - 2026-12-09 — première version

### Ajouté
- **Analyse en lecture seule** : hiérarchie de cgroups v1, v2 ou hybride ; limites de mémoire, de processeur et de processus lues **à chaque niveau** de la chaîne ; vue de la mémoire (`/proc/meminfo`) confrontée à la limite du cgroup.
- **Quatre verdicts** — fiable, illisible (avec la cause exacte), absent, fausse probable — chacun avec les **lectures brutes** qui le fondent.
- **Détection d'enceinte** : Snap, Flatpak, conteneur (Podman, Docker, CRI-O, Kubernetes), profil AppArmor ou SELinux.
- **Sept règles** `RIMWALL-001` à `-007`, textes en français et en anglais (`--lang`).
- **Rapport scellé** (SHA-256 du corps canonique, JSON Schema `rimwall schema`), `rimwall report` vérifie le sceau.
- **Verbes** : `sonde`, `enceintes`, `rules`, `explain`, `report`, `schema`, `doctor`, `init`, `tour`, `describe`, `version`, `mcp`, `a2a` ; codes de sortie 0 à 5.
- **Surfaces d'agent en lecture seule** : MCP (stdio, quatre outils marqués `readOnlyHint`) et A2A (HTTP, boucle locale seulement, jeton facultatif) ; périmètre fixé au démarrage, entrées bornées à 1 Mio, journal d'appels sans aucune valeur lue.
- **Cinq jeux enregistrés** embarqués : `snap-strict` (enregistrement assaini d'un vrai Snap), `hote-nu`, `conteneur-limite`, `cgroup-v1`, `flatpak` (reconstitutions).
- **Prise en main** : `tour`, `doctor`, `init` (sans jamais écraser), « Prochaine étape » à chaque pas, mise en scène sur stderr (dégradation propre hors terminal, `NO_COLOR`, `TERM=dumb`, moins de 72 colonnes).
- **Garde de lecture** : liste blanche de chemins comparés par composantes ; tout le reste est refusé avant toute lecture.
- Aucune dépendance Cargo ; binaire statique (cible musl).
- Guides illustrés FR/EN (`docs/*.pdf`) ; CI épinglée ; banc de 16 mutants (`tests/mutants.sh`).

### Corrigé après l'épreuve en direct (banc d'hôte, vrai noyau)
- Dans un **vrai Snap strict**, la lecture de `/proc/self/attr/current` (l'étiquette de sécurité) est **refusée** : RIMWALL la passait sous silence. Elle est désormais dite (`limits` : « non lu : … » ; règle `RIMWALL-006` : « signe d'un confinement »), sans déclarer AppArmor sans l'avoir lu.

### Éprouvé en direct (banc d'hôte, machine virtuelle Ubuntu 24.04, 2026-12-09)
Hôte nu, **Snap strict réel** (`hello-world`), **Podman rootless**, **cgroup hybride** avec limite posée, MCP et A2A, 100 sondes identiques, **lecture seule prouvée par `strace`** ; verdicts identiques à un oracle indépendant.

### Non prouvé (dit)
Flatpak (reconstitution), cgroup v1 pur (la machine était hybride), un Snap volumineux (seul `hello-world`), un client d'agent externe, d'autres noyaux ou distributions.
