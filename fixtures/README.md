# Jeux enregistrés
Chaque dossier est une **racine simulée** : on y retrouve `/proc` et `/sys/fs/cgroup` tels qu'ils seraient lus. Convention : `X.denied` = lecture refusée de `X` (le fichier contient le message d'erreur).
Ces jeux sont **embarqués dans le binaire** (`rimwall tour`, `--fixture <nom>`) : `build.rs` les lit ici, source unique. Ce sont des **enregistrements ou des reconstitutions**, pas des essais en direct : voir `snap-strict/PROVENANCE.md`.
**Valeurs de mémoire.** Les cinq jeux partagent le même `/proc/meminfo`, celui relevé avec l'enregistrement du Snap : les quatre reconstitutions n'ont pas leurs propres relevés, elles empruntent cette valeur.

| Dossier | Enceinte |
|---|---|
| `snap-strict` | Snap strict, cgroup v2, hiérarchie illisible (cas fondateur, structure relevée sur un vrai Snap, identifiants assainis) |
| `hote-nu` | processus ordinaire, cgroup v2, tout lisible, aucune limite |
| `conteneur-limite` | conteneur Podman, limite mémoire à 512 Mio, quota processeur, `/proc/meminfo` montrant l'hôte (reconstitution) |
| `cgroup-v1` | hiérarchie v1 : limite mémoire de 1 Gio posée au service, sentinelles « illimité » (reconstitution) |
| `flatpak` | Flatpak : `/.flatpak-info` présent, aucun montage cgroup visible (reconstitution d'après le cas amont documenté) |
