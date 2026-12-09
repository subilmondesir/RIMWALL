// SPDX-License-Identifier: Apache-2.0
//! Détection de l'enceinte : Snap, Flatpak, conteneur, profil AppArmor ou SELinux. Uniquement par lectures de la liste blanche.
use crate::garde::Refus;
use crate::racine::{Lecture, Racine};
use crate::verdict::{Hierarchie, Preuve};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enceinte {
    /// `snap`, `flatpak`, `conteneur`, `apparmor`, `selinux`.
    pub genre: &'static str,
    pub detail: String,
    pub preuve: Preuve,
}

fn p(chemin: &str, extrait: &str) -> Preuve {
    Preuve {
        chemin: chemin.to_string(),
        resultat: format!("valeur : {extrait}"),
    }
}

/// Une lecture de la liste blanche que l'enceinte a REFUSÉE : dite, jamais passée sous silence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonLu {
    pub chemin: String,
    pub cause: String,
}

pub fn detecter(racine: &Racine, h: &Hierarchie) -> Result<(Vec<Enceinte>, Vec<NonLu>), Refus> {
    let mut v = vec![];
    let mut non_lus = vec![];
    // Chemin de cgroup : scope de Snap, de conteneur, de Flatpak
    let chemins: Vec<String> = match h {
        Hierarchie::V2 { chemin } => vec![chemin.clone()],
        Hierarchie::V1 { lignes, .. } => lignes.iter().map(|(_, c)| c.clone()).collect(),
        Hierarchie::Aucune => vec![],
    };
    for c in &chemins {
        let feuille = c.rsplit('/').next().unwrap_or("");
        if let Some(r) = feuille.strip_prefix("snap.") {
            v.push(Enceinte {
                genre: "snap",
                detail: format!("paquet {}", r.split('.').next().unwrap_or("?")),
                preuve: p("/proc/self/cgroup", c),
            });
            break;
        }
    }
    for c in &chemins {
        let bas = c.to_lowercase();
        let moteur = if bas.contains("libpod-") || bas.contains("/podman") {
            Some("Podman")
        } else if bas.contains("docker-") || bas.contains("/docker/") {
            Some("Docker")
        } else if bas.contains("crio-") {
            Some("CRI-O")
        } else if bas.contains("kubepods") {
            Some("Kubernetes")
        } else {
            None
        };
        if let Some(m) = moteur {
            v.push(Enceinte {
                genre: "conteneur",
                detail: m.to_string(),
                preuve: p("/proc/self/cgroup", c),
            });
            break;
        }
        if bas.contains("flatpak") {
            v.push(Enceinte {
                genre: "flatpak",
                detail: "scope d'application".into(),
                preuve: p("/proc/self/cgroup", c),
            });
            break;
        }
    }
    if let Lecture::Valeur(t) = racine.lire("/.flatpak-info")? {
        if !v.iter().any(|e| e.genre == "flatpak") {
            v.push(Enceinte {
                genre: "flatpak",
                detail: t
                    .lines()
                    .find_map(|l| l.strip_prefix("name="))
                    .unwrap_or("application")
                    .to_string(),
                preuve: p("/.flatpak-info", "présent"),
            });
        }
    }
    if let Lecture::Valeur(t) = racine.lire("/run/.containerenv")? {
        if !v.iter().any(|e| e.genre == "conteneur") {
            v.push(Enceinte {
                genre: "conteneur",
                detail: t
                    .lines()
                    .find_map(|l| l.strip_prefix("engine="))
                    .map(|e| e.trim_matches('"').to_string())
                    .unwrap_or_else(|| "moteur inconnu".into()),
                preuve: p("/run/.containerenv", "présent"),
            });
        }
    }
    if let Lecture::Valeur(_) = racine.lire("/.dockerenv")? {
        if !v.iter().any(|e| e.genre == "conteneur") {
            v.push(Enceinte {
                genre: "conteneur",
                detail: "Docker".into(),
                preuve: p("/.dockerenv", "présent"),
            });
        }
    }
    // Profil de sécurité : AppArmor « label (mode) » ou contexte SELinux « u:r:t:s ». Dans une enceinte stricte (Snap), la lecture de sa propre étiquette peut être REFUSÉE : on le dit.
    match racine.lire("/proc/self/attr/current")? {
        Lecture::Valeur(t) => {
            let t = t.trim().trim_end_matches('\0').trim();
            if !t.is_empty()
                && !t.ends_with("(unconfined)")
                && t != "unconfined"
                && !t.starts_with("kernel")
            {
                if t.matches(':').count() >= 3 {
                    v.push(Enceinte {
                        genre: "selinux",
                        detail: t.to_string(),
                        preuve: p("/proc/self/attr/current", t),
                    });
                } else if t.ends_with("(enforce)") {
                    v.push(Enceinte {
                        genre: "apparmor",
                        detail: t.to_string(),
                        preuve: p("/proc/self/attr/current", t),
                    });
                }
            }
        }
        Lecture::Refusee(cause) => non_lus.push(NonLu {
            chemin: "/proc/self/attr/current".into(),
            cause,
        }),
        Lecture::Absente => {}
    }
    Ok((v, non_lus))
}
