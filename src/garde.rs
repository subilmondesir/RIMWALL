// SPDX-License-Identifier: Apache-2.0
//! Garde de lecture : seule la liste blanche est lisible. Refus AVANT toute lecture, par comparaison de composantes de chemin
//! (jamais par préfixe de texte : `/sys/fs/cgroupevil` n'est pas `/sys/fs/cgroup`).

/// Pourquoi un chemin est refusé.
#[derive(Debug, PartialEq, Eq)]
pub enum Refus {
    /// Chemin mal formé : relatif, vide, caractère nul, remontée `..`.
    Malforme(String),
    /// Chemin bien formé mais hors liste blanche.
    HorsListe(String),
}

const FICHIERS: &[&str] = &[
    "/proc/self/cgroup",
    "/proc/meminfo",
    "/proc/self/attr/current",
    "/proc/self/status",
    "/.flatpak-info",
    "/run/.containerenv",
    "/.dockerenv",
];
const ARBRES: &[&str] = &["/sys/fs/cgroup"];

fn composantes(chemin: &str) -> Vec<&str> {
    chemin.split('/').filter(|c| !c.is_empty()).collect()
}

/// Autorise un chemin absolu normalisé de la liste blanche ; refuse tout le reste.
pub fn autorise(chemin: &str) -> Result<(), Refus> {
    if chemin.is_empty() || !chemin.starts_with('/') || chemin.contains('\0') {
        return Err(Refus::Malforme(chemin.to_string()));
    }
    let c = composantes(chemin);
    if c.iter().any(|x| *x == ".." || *x == ".") {
        return Err(Refus::Malforme(chemin.to_string()));
    }
    let ok_fichier = FICHIERS.iter().any(|f| composantes(f) == c);
    let ok_arbre = ARBRES.iter().any(|a| {
        let base = composantes(a);
        c.len() >= base.len() && c[..base.len()] == base[..]
    });
    if ok_fichier || ok_arbre {
        Ok(())
    } else {
        Err(Refus::HorsListe(chemin.to_string()))
    }
}
