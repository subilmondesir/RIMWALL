# Provenance
Structure relevée sur un Snap strict réel (Ubuntu 24.04, cgroup v2) : 26 lectures de fichiers de cgroup dans le bac à sable, **25 refusées** (`Permission denied`), une seule réussie (`memory.max` = `max` du scope propre). Identifiants de machine, de scope et d'utilisateur **assainis** ; la mémoire de l'hôte est celle relevée.
Convention : `X.denied` = lecture refusée de `X` (le fichier contient le message d'erreur). Ce jeu est un **enregistrement**, pas un essai en direct.

**Relevé en direct (banc d'hôte, 2026-12-09, Snap `hello-world`, Ubuntu 24.04)** : dans le Snap, la lecture de `/proc/self/attr/current` (l'étiquette de sécurité du processus) est elle-même **refusée** (`Permission denied`). Le jeu enregistré le reflète (`proc/self/attr/current.denied`).
