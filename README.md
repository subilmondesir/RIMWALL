# RIMWALL

> **Sonde de confinement — en lecture seule.** · [English](README.en.md)

RIMWALL dit **quelle enceinte entoure un processus** (cgroups v1 ou v2, Snap, Flatpak, conteneur, profil AppArmor ou SELinux), **ce qu'il lui est interdit de lire**, et donc **quelles mesures — mémoire, processeurs, processus — sont fiables, illisibles, absentes ou probablement fausses** pour lui.

📘 **Prise en main illustrée (PDF)** : [français](docs/rimwall-prise-en-main.fr.pdf) · [English](docs/rimwall-getting-started.en.pdf)

**État : version 0.1.1.** Ce qui est dit ici est **prouvé par les tests du dépôt et par un banc en direct sur machine virtuelle** (voir « Limites connues ») ; ce qui ne l'est pas est dit « non prouvé ».

## Pourquoi
Un logiciel qui lit « 0 octet de mémoire disponible » parce que son bac à sable lui refuse la lecture des cgroups ne manque pas de mémoire : il **ne peut pas lire**. Ce sont des situations différentes, que RIMWALL ne confond jamais :

| Verdict | Sens |
|---|---|
| **fiable** | la valeur est lue, à chaque niveau de la hiérarchie |
| **illisible** | une lecture est refusée : la valeur effective est **inconnue** (et non nulle) ; la cause exacte est dite |
| **absent** | aucun fichier de limite n'existe pour ce processus ; ni « zéro » ni « illimité » |
| **fausse probable** | la valeur lue contredit la limite de l'enceinte (ex. `/proc/meminfo` montre la mémoire de l'hôte à un conteneur limité) |

Chaque verdict **joint les lectures brutes** qui le fondent. Cas fondateur, cité comme exemple sourcé : [ticket du paquet Snap](https://github.com/kenvandine/photocraft-snap/issues/3) et [correctif amont](https://github.com/storytold/photocraft/pull/21893).

## Prise en main en 2 minutes (sans rien lire de votre machine)
```bash
rimwall tour                          # visite guidée sur l'enregistrement d'un Snap strict, avec « Prochaine étape » à chaque pas
rimwall doctor                        # auto-diagnostic de CETTE machine, et la marche à suivre
rimwall sonde                         # sonde le processus courant (lecture seule)
rimwall sonde --fixture conteneur-limite   # le même rapport sur un enregistrement
rimwall rules                         # les 7 règles ; « rimwall explain RIMWALL-001 » : pourquoi, remède, référence
rimwall init                          # propose une configuration (simulation) ; « --write » l'écrit en ~/.rimwall.conf, sans jamais écraser
```
Cinq jeux enregistrés sont embarqués dans le binaire : `snap-strict`, `hote-nu`, `conteneur-limite`, `cgroup-v1`, `flatpak` (`rimwall describe` les liste).

## Commandes
| Commande | Rôle |
|---|---|
| `sonde` | analyse (`--fixture NOM`, `--root DOSSIER`, `-f text\|json`, `-o FICHIER`, `--fail-on SEVERITE`) |
| `enceintes` | ce qui est détecté (Snap, Flatpak, conteneur, AppArmor, SELinux ; version de cgroup) |
| `rules` · `explain ID` | le catalogue ; pourquoi, remède, référence d'une règle |
| `report FICHIER` | relit un rapport et **vérifie son sceau** (falsification = code 4) |
| `schema` · `describe` | le JSON Schema du rapport ; la description de l'outil pour un agent |
| `doctor` · `init` · `tour` | prise en main |
| `mcp` · `a2a` | surfaces d'agent (lecture seule) |
Options globales : `--lang fr\|en` (ou `RIMWALL_LANG`) · `--config FICHIER` · `--no-color`.

## Pilotage par un agent (lecture seule)
| Surface | Lancement | Ce qu'elle offre |
|---|---|---|
| **MCP** (stdio) | `rimwall mcp` | `rimwall_sonde`, `rimwall_enceintes`, `rimwall_explain`, `rimwall_verify` — **tous en lecture seule** (`readOnlyHint`) ; un outil inconnu est une erreur de protocole |
| **A2A** (HTTP) | `rimwall a2a --listen 127.0.0.1:8765` | carte d'agent, compétence unique `sonde`, artefact = rapport scellé ; **boucle locale seulement** (refus code 4 sinon), en-têtes `Host` et `Origin` locaux exigés (403 sinon : pas de « DNS rebinding »), 64 connexions simultanées au plus (503 au-delà), 15 s par connexion, jeton facultatif (`RIMWALL_A2A_TOKEN`) |
Le périmètre (machine, jeu enregistré, dossier) est fixé **au démarrage** : l'agent ne le choisit pas. Entrées bornées (1 Mio), chaque appel **journalisé** sans aucune valeur lue (ajout seul, droits 0600, `~/.local/state/rimwall/calls.jsonl`). Ce que l'outil lit vient du système sondé : il le marque comme **donnée, jamais comme consigne**.

## Rapport machine et codes de sortie
`--format json` écrit sur **stdout un JSON pur** : `schema_version`, `tool`, `version`, `commit`, `date`, `mode` (`reel` ou `fixture`), `scope`, `cgroup`, `enclosures[]`, `measures[]` (verdict et **lectures brutes**), `findings[]` (`id` stable, `severity`, `evidence`, `remediation`, `replay` = commande de relecture en lecture seule), `summary`, `limits` (ce qui n'a pas pu être lu) et `sha256` (empreinte du corps : toute falsification est détectée). Les messages d'humain et la mise en scène vont sur stderr.

| Code | Sens |
|---|---|
| 0 | rien à signaler |
| 1 | usage (option invalide) |
| 2 | erreur d'exécution |
| 3 | au moins un constat atteint `--fail-on` |
| 4 | refus (écrasement d'un fichier, écoute hors boucle locale, sceau invalide) |
| 5 | résultat partiel : une mesure est illisible (dit dans `limits`) |

## Installation (depuis les sources)
```bash
git clone https://github.com/subilmondesir/RIMWALL && cd RIMWALL
cargo test && cargo build --release            # Rust stable ; aucune dépendance externe
cargo build --release --target x86_64-unknown-linux-musl   # binaire statique (cible musl)
```
Aucun binaire n'est versionné dans le dépôt. `Cargo.lock` est versionné, sans dépendance.

## Limites connues (dites, non cachées)
- **Éprouvé en direct sur un banc jetable (2026-12-09, machine virtuelle Ubuntu 24.04, noyau de l'image cloud officielle)** : hôte nu ; **un vrai Snap strict** (`hello-world` : le cas fondateur s'y reproduit, 4 niveaux sur 5 refusent `memory.max` et RIMWALL dit « illisible », jamais zéro) ; **un conteneur Podman rootless** (limite lue = limite posée) ; **une hiérarchie cgroup hybride** avec une limite posée ; MCP et A2A ; 100 sondes consécutives identiques ; **lecture seule prouvée par `strace`** (aucune ouverture hors liste, aucune écriture, aucun réseau). Chaque verdict a été confronté à un **oracle indépendant** écrit en shell : cela prouve la cohérence avec les lectures du noyau, pas l'absence de toute erreur d'interprétation.
- **Pas éprouvé en direct** : **Flatpak** (reconstitution seulement), le **cgroup v1 pur** (la machine d'épreuve était hybride), un Snap volumineux comme celui du cas d'origine (seul `hello-world` a été essayé), un client d'agent externe pour MCP et A2A (un client scripté a servi), d'autres noyaux ou distributions.
- Lecture seule **par construction** (liste blanche de chemins, garde testé) ; l'outil ne lance **aucun autre programme** et n'ouvre **aucune connexion sortante**.
- Mesures couvertes : limite et vue de la mémoire, quota de processeur, limite de processus. Périphériques, SELinux en détail, cgroup v1 hybride complexe, IPv6/réseau : **non couverts**.
- La détection d'enceinte repose sur des **indices** (nom du scope de cgroup, fichiers marqueurs, étiquette de sécurité) : une enceinte inhabituelle peut passer inaperçue.
- Dans une enceinte stricte, **certaines lectures sont refusées, même celle de l'étiquette de sécurité du processus** (relevé réel dans un Snap) : RIMWALL les liste dans `limits` (« non lu : … ») et ne déclare jamais un profil qu'il n'a pas lu.
- **Un rapport partagé contient des lectures brutes de la machine sondée** (chemins de cgroup, noms de scopes, identifiants d'utilisateur) : relisez-le avant de le diffuser.
- Vérifié sur Linux x86-64 seulement.

## Mentions
RIMWALL n'est affilié à aucun des projets ou fournisseurs qu'il nomme (Snap et Canonical, Flatpak, AppArmor, SELinux, Podman, Docker, le noyau Linux) ; ces noms servent uniquement à désigner ce que l'outil observe.

## Vérifier par soi-même
```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
bash tests/mutants.sh            # chaque mutation doit faire échouer la suite
```

## Contribuer · Sécurité · Licence
[CONTRIBUTING.md](CONTRIBUTING.md) (DCO, test rouge puis vert) · [SECURITY.md](SECURITY.md) · [TRADEMARKS.md](TRADEMARKS.md) · Code : **Apache-2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)) · Documentation : CC BY 4.0 ([LICENSE-DOCS.md](LICENSE-DOCS.md)).
© 2026 XARKEZION (Subil Mondesir Tahou)
