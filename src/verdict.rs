// SPDX-License-Identifier: Apache-2.0
//! Verdict par mesure. « Absent », « illisible » et « zéro » sont trois choses différentes : l'outil ne les confond jamais.
//! Chaque verdict porte les lectures brutes qui le fondent (`Preuve`) : jamais d'affirmation sans lecture.
use crate::garde::Refus;
use crate::racine::{Lecture, Racine};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Limite {
    Illimitee,
    /// Limite en octets (mémoire).
    Octets(u64),
    /// Limite en nombre (processus).
    Nombre(u64),
    /// Quota de temps processeur : (quota, période) en microsecondes.
    Quota(u64, u64),
}

impl Limite {
    pub fn texte(&self) -> String {
        match self {
            Limite::Illimitee => "illimitée".into(),
            Limite::Octets(o) => format!("{o} octets"),
            Limite::Nombre(n) => format!("{n}"),
            Limite::Quota(q, p) => {
                format!("{q}/{p} µs ({:.2} processeur(s))", *q as f64 / *p as f64)
            }
        }
    }
    /// Plus petit des deux (la contrainte la plus stricte de la chaîne l'emporte).
    fn min(self, autre: Limite) -> Limite {
        match (self, autre) {
            (Limite::Illimitee, l) | (l, Limite::Illimitee) => l,
            (Limite::Octets(a), Limite::Octets(b)) => Limite::Octets(a.min(b)),
            (Limite::Nombre(a), Limite::Nombre(b)) => Limite::Nombre(a.min(b)),
            (Limite::Quota(q1, p1), Limite::Quota(q2, p2)) => {
                if (q1 as u128) * (p2 as u128) <= (q2 as u128) * (p1 as u128) {
                    Limite::Quota(q1, p1)
                } else {
                    Limite::Quota(q2, p2)
                }
            }
            (a, _) => a,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Chaque niveau de la chaîne a été lu : la limite effective est établie.
    Fiable(Limite),
    /// Au moins un niveau n'a pas pu être lu : la limite effective est **inconnue** (et non nulle).
    Illisible {
        refusees: usize,
        premiere: String,
        cause: String,
    },
    /// Aucune limite lisible nulle part (pas de hiérarchie de cgroups visible).
    Absent,
}

/// Une lecture brute : le chemin et ce qui en est sorti (« valeur : … », « refusée : … », « absente »).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preuve {
    pub chemin: String,
    pub resultat: String,
}

fn preuve(chemin: &str, l: &Lecture) -> Preuve {
    let resultat = match l {
        Lecture::Valeur(v) => format!(
            "valeur : {}",
            v.trim().chars().take(120).collect::<String>()
        ),
        Lecture::Refusee(m) => format!("refusée : {m}"),
        Lecture::Absente => "absente".to_string(),
    };
    Preuve {
        chemin: chemin.to_string(),
        resultat,
    }
}

/// Organisation de la hiérarchie de cgroups du processus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hierarchie {
    V2 {
        chemin: String,
    },
    /// v1 : (contrôleurs, chemin) par ligne ; `hybride` si une ligne unifiée `0::` coexiste.
    V1 {
        lignes: Vec<(String, String)>,
        hybride: bool,
    },
    Aucune,
}

pub fn hierarchie(racine: &Racine) -> Result<(Hierarchie, Vec<Preuve>), Refus> {
    let l = racine.lire("/proc/self/cgroup")?;
    let p = preuve("/proc/self/cgroup", &l);
    let Lecture::Valeur(t) = l else {
        return Ok((Hierarchie::Aucune, vec![p]));
    };
    let (mut v1, mut v2) = (vec![], None);
    for ligne in t.lines() {
        let mut c = ligne.splitn(3, ':');
        let (_, ctrl, chemin) = (c.next(), c.next(), c.next());
        match (ctrl, chemin) {
            (Some(""), Some(ch)) => v2 = Some(ch.to_string()),
            (Some(k), Some(ch)) => v1.push((k.to_string(), ch.to_string())),
            _ => {}
        }
    }
    let h = if !v1.is_empty() {
        Hierarchie::V1 {
            lignes: v1,
            hybride: v2.is_some(),
        }
    } else if let Some(c) = v2 {
        Hierarchie::V2 { chemin: c }
    } else {
        Hierarchie::Aucune
    };
    Ok((h, vec![p]))
}

fn niveaux(chemin: &str) -> Vec<String> {
    let mut v = vec![String::new()];
    let mut courant = String::new();
    for c in chemin.split('/').filter(|c| !c.is_empty()) {
        courant = format!("{courant}/{c}");
        v.push(courant.clone());
    }
    v
}

/// Parcourt la chaîne (racine → feuille) en lisant `fichier` à chaque niveau ; le minimum des limites lues est la limite effective.
fn chaine(
    racine: &Racine,
    base: &str,
    chemin: &str,
    fichier: &str,
    analyse: &dyn Fn(&str) -> Option<Limite>,
) -> Result<(Verdict, Vec<Preuve>), Refus> {
    let (mut refusees, mut premiere, mut cause) = (0usize, String::new(), String::new());
    let mut minimum: Option<Limite> = None;
    let mut preuves = vec![];
    for n in niveaux(chemin) {
        let f = format!("{base}{n}/{fichier}");
        let l = racine.lire(&f)?;
        preuves.push(preuve(&f, &l));
        match l {
            Lecture::Refusee(m) => {
                if refusees == 0 {
                    premiere = f;
                    cause = m;
                }
                refusees += 1;
            }
            Lecture::Absente => {}
            Lecture::Valeur(v) => match analyse(v.trim()) {
                Some(lim) => {
                    minimum = Some(match minimum {
                        None => lim,
                        Some(m) => m.min(lim),
                    })
                }
                None => {
                    return Ok((
                        Verdict::Illisible {
                            refusees: refusees + 1,
                            premiere: f,
                            cause: format!("valeur inattendue : {:?}", v.trim()),
                        },
                        preuves,
                    ))
                }
            },
        }
    }
    Ok((
        if refusees > 0 {
            Verdict::Illisible {
                refusees,
                premiere,
                cause,
            }
        } else {
            match minimum {
                Some(l) => Verdict::Fiable(l),
                None => Verdict::Absent,
            }
        },
        preuves,
    ))
}

fn v2_max(octets: bool) -> impl Fn(&str) -> Option<Limite> {
    move |v| {
        if v == "max" {
            Some(Limite::Illimitee)
        } else {
            v.parse::<u64>().ok().map(|n| {
                if octets {
                    Limite::Octets(n)
                } else {
                    Limite::Nombre(n)
                }
            })
        }
    }
}
fn v1_octets(v: &str) -> Option<Limite> {
    v.parse::<u64>().ok().map(|n| {
        if n >= 1 << 62 {
            Limite::Illimitee
        } else {
            Limite::Octets(n)
        }
    })
}
fn cpu_v2(v: &str) -> Option<Limite> {
    let mut m = v.split_whitespace();
    let (q, p) = (m.next()?, m.next().unwrap_or("100000"));
    if q == "max" {
        return Some(Limite::Illimitee);
    }
    Some(Limite::Quota(
        q.parse().ok()?,
        p.parse().ok().filter(|p| *p > 0)?,
    ))
}

fn chemin_v1(lignes: &[(String, String)], ctrl: &str) -> Option<String> {
    lignes
        .iter()
        .find(|(k, _)| k.split(',').any(|c| c == ctrl))
        .map(|(_, c)| c.clone())
}

/// Limite mémoire effective du processus courant.
pub fn memoire_limite(racine: &Racine) -> Result<Verdict, Refus> {
    Ok(memoire_limite_preuves(racine)?.0)
}

pub fn memoire_limite_preuves(racine: &Racine) -> Result<(Verdict, Vec<Preuve>), Refus> {
    let (h, mut pr) = hierarchie(racine)?;
    let (v, p2) = match h {
        Hierarchie::Aucune => return Ok((Verdict::Absent, pr)),
        Hierarchie::V2 { chemin } => chaine(
            racine,
            "/sys/fs/cgroup",
            &chemin,
            "memory.max",
            &v2_max(true),
        )?,
        Hierarchie::V1 { lignes, .. } => match chemin_v1(&lignes, "memory") {
            Some(c) => chaine(
                racine,
                "/sys/fs/cgroup/memory",
                &c,
                "memory.limit_in_bytes",
                &v1_octets,
            )?,
            None => (Verdict::Absent, vec![]),
        },
    };
    pr.extend(p2);
    Ok((v, pr))
}

/// Quota de processeur effectif.
pub fn cpu_quota(racine: &Racine) -> Result<(Verdict, Vec<Preuve>), Refus> {
    let (h, mut pr) = hierarchie(racine)?;
    let (v, p2) = match h {
        Hierarchie::Aucune => return Ok((Verdict::Absent, pr)),
        Hierarchie::V2 { chemin } => chaine(racine, "/sys/fs/cgroup", &chemin, "cpu.max", &cpu_v2)?,
        Hierarchie::V1 { lignes, .. } => match chemin_v1(&lignes, "cpu") {
            Some(c) => {
                // v1 : le quota et la période sont deux fichiers ; la période est lue au même niveau.
                let periode_lue =
                    racine.lire(&format!("/sys/fs/cgroup/cpu{c}/cpu.cfs_period_us"))?;
                let periode = if let Lecture::Valeur(p) = &periode_lue {
                    p.trim().parse::<u64>().unwrap_or(100_000)
                } else {
                    100_000
                };
                let f = move |v: &str| -> Option<Limite> {
                    let q: i64 = v.parse().ok()?;
                    if q < 0 {
                        Some(Limite::Illimitee)
                    } else {
                        Some(Limite::Quota(q as u64, periode))
                    }
                };
                chaine(racine, "/sys/fs/cgroup/cpu", &c, "cpu.cfs_quota_us", &f)?
            }
            None => (Verdict::Absent, vec![]),
        },
    };
    pr.extend(p2);
    Ok((v, pr))
}

/// Limite de processus effective.
pub fn pids_limite(racine: &Racine) -> Result<(Verdict, Vec<Preuve>), Refus> {
    let (h, mut pr) = hierarchie(racine)?;
    let (v, p2) = match h {
        Hierarchie::Aucune => return Ok((Verdict::Absent, pr)),
        Hierarchie::V2 { chemin } => chaine(
            racine,
            "/sys/fs/cgroup",
            &chemin,
            "pids.max",
            &v2_max(false),
        )?,
        Hierarchie::V1 { lignes, .. } => match chemin_v1(&lignes, "pids") {
            Some(c) => chaine(
                racine,
                "/sys/fs/cgroup/pids",
                &c,
                "pids.max",
                &v2_max(false),
            )?,
            None => (Verdict::Absent, vec![]),
        },
    };
    pr.extend(p2);
    Ok((v, pr))
}

/// Ce que `/proc/meminfo` annonce, confronté à la limite du cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VueMemoire {
    /// Valeur cohérente avec l'enceinte (ou rien ne permet de la contredire).
    Fiable {
        total_ko: u64,
    },
    /// `MemTotal` dépasse la limite du cgroup : c'est la mémoire de l'hôte, pas celle du processus.
    FausseProbable {
        total_ko: u64,
        limite_octets: u64,
    },
    Illisible {
        cause: String,
    },
    Absente,
}

pub fn vue_memoire(racine: &Racine, limite: &Verdict) -> Result<(VueMemoire, Vec<Preuve>), Refus> {
    let l = racine.lire("/proc/meminfo")?;
    let p = vec![preuve("/proc/meminfo", &l)];
    Ok(match l {
        Lecture::Absente => (VueMemoire::Absente, p),
        Lecture::Refusee(c) => (VueMemoire::Illisible { cause: c }, p),
        Lecture::Valeur(t) => {
            let total = t
                .lines()
                .find_map(|x| x.strip_prefix("MemTotal:"))
                .and_then(|x| x.trim().strip_suffix("kB"))
                .and_then(|x| x.trim().parse::<u64>().ok());
            match (total, limite) {
                (None, _) => (
                    VueMemoire::Illisible {
                        cause: "MemTotal absent ou illisible".into(),
                    },
                    p,
                ),
                (Some(t), Verdict::Fiable(Limite::Octets(l))) if t.saturating_mul(1024) > *l => (
                    VueMemoire::FausseProbable {
                        total_ko: t,
                        limite_octets: *l,
                    },
                    p,
                ),
                (Some(t), _) => (VueMemoire::Fiable { total_ko: t }, p),
            }
        }
    })
}
