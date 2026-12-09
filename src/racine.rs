// SPDX-License-Identifier: Apache-2.0
//! Lecture sur la machine réelle (`/`), sur une racine simulée (dossier enregistré) ou sur un jeu embarqué en mémoire.
//! Toute lecture passe par le garde. Convention des jeux : `X.denied` = lecture refusée de `X` (le fichier contient le message d'erreur).
use crate::garde::{autorise, Refus};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

include!(concat!(env!("OUT_DIR"), "/demo.rs"));

/// Résultat d'une lecture : trois cas distincts, jamais confondus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lecture {
    Valeur(String),
    /// Lecture refusée : le message d'erreur exact.
    Refusee(String),
    Absente,
}

#[derive(Debug, Clone)]
enum Source {
    Disque(PathBuf),
    Memoire(BTreeMap<String, String>),
}

#[derive(Debug, Clone)]
pub struct Racine {
    source: Source,
    simulee: bool,
}

impl Racine {
    pub fn reelle() -> Self {
        Racine {
            source: Source::Disque(PathBuf::from("/")),
            simulee: false,
        }
    }
    pub fn simulee(base: impl Into<PathBuf>) -> Self {
        Racine {
            source: Source::Disque(base.into()),
            simulee: true,
        }
    }
    /// Jeu embarqué par nom (`snap-strict`, `hote-nu`, …) ; `demo` désigne `snap-strict`.
    pub fn embarquee(nom: &str) -> Option<Self> {
        let nom = if nom == "demo" { "snap-strict" } else { nom };
        DEMO.iter().find(|(n, _)| *n == nom).map(|(_, f)| Racine {
            source: Source::Memoire(
                f.iter()
                    .map(|(c, v)| (c.to_string(), v.to_string()))
                    .collect(),
            ),
            simulee: true,
        })
    }
    pub fn noms_embarques() -> Vec<&'static str> {
        DEMO.iter().map(|(n, _)| *n).collect()
    }

    /// Lit un chemin de la liste blanche. `Err` seulement si le garde refuse (rien n'est alors lu).
    pub fn lire(&self, chemin: &str) -> Result<Lecture, Refus> {
        autorise(chemin)?;
        Ok(match &self.source {
            Source::Memoire(m) => {
                if let Some(msg) = m.get(&format!("{chemin}.denied")) {
                    Lecture::Refusee(msg.trim().to_string())
                } else if let Some(v) = m.get(chemin) {
                    Lecture::Valeur(v.clone())
                } else {
                    Lecture::Absente
                }
            }
            Source::Disque(base) => {
                let p = base.join(chemin.trim_start_matches('/'));
                if self.simulee {
                    let mut refus = p.clone().into_os_string();
                    refus.push(".denied");
                    if let Ok(msg) = fs::read_to_string(PathBuf::from(refus)) {
                        return Ok(Lecture::Refusee(msg.trim().to_string()));
                    }
                }
                match fs::read_to_string(&p) {
                    Ok(v) => Lecture::Valeur(v),
                    Err(e) if e.kind() == ErrorKind::NotFound => Lecture::Absente,
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                        Lecture::Refusee("Permission denied".to_string())
                    }
                    Err(e) => Lecture::Refusee(e.to_string()),
                }
            }
        })
    }
}
