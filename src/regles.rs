// SPDX-License-Identifier: Apache-2.0
//! Catalogue des règles (`RIMWALL-001` à `-007`) et passage de l'analyse aux constats. Textes bilingues ; identifiants stables.
use crate::analyse::{Analyse, Etat};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Fr,
    En,
}

impl Lang {
    pub fn depuis(t: &str) -> Option<Lang> {
        match t.to_lowercase().get(..2)? {
            "fr" => Some(Lang::Fr),
            "en" => Some(Lang::En),
            _ => None,
        }
    }
    pub fn pick(self, fr: &'static str, en: &'static str) -> &'static str {
        if self == Lang::Fr {
            fr
        } else {
            en
        }
    }
    pub fn id(self) -> &'static str {
        if self == Lang::Fr {
            "fr"
        } else {
            "en"
        }
    }
}

pub struct Regle {
    pub id: &'static str,
    pub severite: &'static str,
    pub titre: (&'static str, &'static str),
    pub pourquoi: (&'static str, &'static str),
    pub remede: (&'static str, &'static str),
    pub reference: &'static str,
}

pub const REGLES: &[Regle] = &[
    Regle { id: "RIMWALL-001", severite: "high",
        titre: ("Limite mémoire du cgroup illisible", "Cgroup memory limit unreadable"),
        pourquoi: ("L'enceinte refuse la lecture de memory.max sur un ou plusieurs niveaux de la hiérarchie : la limite effective est INCONNUE. Un programme qui lit cela comme « zéro » ou comme une limite invalide croit manquer de mémoire alors qu'il ne peut simplement pas lire.", "The enclosure denies reading memory.max on one or more levels of the hierarchy: the effective limit is UNKNOWN. A program that reads this as \"zero\" or as an invalid limit believes it is out of memory when it merely cannot read."),
        remede: ("Côté logiciel : traiter « illisible » comme « inconnu » (repli sur une autre source, jamais sur zéro). Côté paquet : accorder l'interface d'observation du système adaptée à l'enceinte.", "Software side: treat \"unreadable\" as \"unknown\" (fall back to another source, never to zero). Package side: grant the system-observation interface suited to the enclosure."),
        reference: "https://docs.kernel.org/admin-guide/cgroup-v2.html#memory" },
    Regle { id: "RIMWALL-002", severite: "medium",
        titre: ("La mémoire annoncée par /proc/meminfo est celle de l'hôte", "Memory advertised by /proc/meminfo is the host's"),
        pourquoi: ("MemTotal dépasse la limite du cgroup : un conteneur limité voit la mémoire de la machine. Dimensionner un cache sur cette valeur mène à l'arrêt par manque de mémoire.", "MemTotal exceeds the cgroup limit: a limited container sees the machine's memory. Sizing a cache on that value ends in an out-of-memory kill."),
        remede: ("Lire la limite du cgroup (memory.max) avant MemTotal et prendre le plus petit des deux.", "Read the cgroup limit (memory.max) before MemTotal and take the smaller of the two."),
        reference: "https://docs.kernel.org/admin-guide/cgroup-v2.html#memory" },
    Regle { id: "RIMWALL-003", severite: "medium",
        titre: ("Quota de processeur illisible", "CPU quota unreadable"),
        pourquoi: ("cpu.max n'est pas lisible : le nombre de processeurs réellement utilisables est inconnu ; le nombre de processeurs visibles (nproc) peut être très supérieur.", "cpu.max is not readable: the number of usable processors is unknown; the visible processor count (nproc) may be far higher."),
        remede: ("Ne pas déduire le parallélisme du seul nombre de processeurs visibles ; prévoir un réglage manuel.", "Do not derive parallelism from the visible processor count alone; provide a manual setting."),
        reference: "https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu" },
    Regle { id: "RIMWALL-004", severite: "low",
        titre: ("Limite de processus illisible", "Process limit unreadable"),
        pourquoi: ("pids.max n'est pas lisible : le nombre de processus ou de fils autorisés est inconnu.", "pids.max is not readable: the number of processes or threads allowed is unknown."),
        remede: ("Borner soi-même le nombre de fils créés ; traiter l'échec de création comme une limite, pas comme une panne.", "Bound the number of threads yourself; treat a creation failure as a limit, not as a fault."),
        reference: "https://docs.kernel.org/admin-guide/cgroup-v2.html#pid" },
    Regle { id: "RIMWALL-005", severite: "medium",
        titre: ("Aucune hiérarchie de cgroups lisible", "No readable cgroup hierarchy"),
        pourquoi: ("Aucun fichier de limite n'existe pour ce processus (pas de montage cgroup visible, comme dans certaines enceintes Flatpak). « Absent » n'est ni « zéro » ni « illimité » : il faut le dire tel quel.", "No limit file exists for this process (no visible cgroup mount, as in some Flatpak enclosures). \"Absent\" is neither \"zero\" nor \"unlimited\": it must be reported as such."),
        remede: ("Traiter l'absence comme « non contraint de ce côté » et ne jamais la convertir en 0.", "Treat absence as \"unconstrained from this side\" and never convert it to 0."),
        reference: "https://docs.kernel.org/admin-guide/cgroup-v2.html" },
    Regle { id: "RIMWALL-006", severite: "info",
        titre: ("Enceinte à lecture restreinte détectée", "Restricted-read enclosure detected"),
        pourquoi: ("Le processus s'exécute dans une enceinte (Snap, Flatpak, conteneur, profil AppArmor ou SELinux) qui peut lui refuser des lectures que l'hôte permet. Les autres constats s'interprètent à la lumière de cette enceinte.", "The process runs inside an enclosure (Snap, Flatpak, container, AppArmor or SELinux profile) that may deny reads the host allows. The other findings are to be read in light of it."),
        remede: ("Aucune action : information. Vérifier les interfaces ou permissions accordées au paquet.", "No action: information. Check the interfaces or permissions granted to the package."),
        reference: "https://docs.kernel.org/admin-guide/LSM/index.html" },
    Regle { id: "RIMWALL-007", severite: "info",
        titre: ("Hiérarchie cgroup v1 ou hybride", "cgroup v1 or hybrid hierarchy"),
        pourquoi: ("Les fichiers et les valeurs « illimité » diffèrent de la v2 (memory.limit_in_bytes, nombre très grand au lieu de « max »). Un programme écrit pour la v2 seule lit de travers.", "Files and \"unlimited\" values differ from v2 (memory.limit_in_bytes, a huge number instead of \"max\"). A program written for v2 only reads it wrongly."),
        remede: ("Gérer les deux versions, en reconnaissant la valeur sentinelle de la v1.", "Handle both versions, recognising the v1 sentinel value."),
        reference: "https://docs.kernel.org/admin-guide/cgroup-v1/index.html" },
];

pub fn regle(id: &str) -> Option<&'static Regle> {
    REGLES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

pub fn rang(sev: &str) -> u8 {
    match sev {
        "info" => 1,
        "low" => 2,
        "medium" => 3,
        "high" => 4,
        "critical" => 5,
        _ => 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Constat {
    pub id: &'static str,
    pub severity: &'static str,
    pub title: String,
    pub resource: String,
    pub evidence: String,
    pub remediation: String,
    /// Commande de relecture, en lecture seule.
    pub replay: String,
}

fn nouveau(
    id: &'static str,
    lang: Lang,
    ressource: &str,
    preuve: String,
    replay: String,
) -> Constat {
    let r = regle(id).expect("règle du catalogue");
    Constat {
        id: r.id,
        severity: r.severite,
        title: lang.pick(r.titre.0, r.titre.1).to_string(),
        resource: ressource.to_string(),
        evidence: preuve,
        remediation: lang.pick(r.remede.0, r.remede.1).to_string(),
        replay,
    }
}

/// Constats d'une analyse, dans l'ordre du catalogue.
pub fn constats(a: &Analyse, lang: Lang) -> Vec<Constat> {
    let mut v = vec![];
    let fr = lang == Lang::Fr;
    if let Some(m) = a.mesure("memoire_limite") {
        match m.etat {
            Etat::Illisible => v.push(nouveau(
                "RIMWALL-001",
                lang,
                "memoire_limite",
                format!(
                    "{} {} ; {} : {} — {}",
                    m.refusees,
                    if fr {
                        "lecture(s) refusée(s)"
                    } else {
                        "read(s) denied"
                    },
                    if fr { "première" } else { "first" },
                    m.chemin.as_deref().unwrap_or("?"),
                    m.cause.as_deref().unwrap_or("?")
                ),
                format!(
                    "cat {}",
                    m.chemin.as_deref().unwrap_or("/sys/fs/cgroup/memory.max")
                ),
            )),
            Etat::Absent if a.cgroup != "absent" => v.push(nouveau(
                "RIMWALL-005",
                lang,
                "memoire_limite",
                (if fr {
                    "aucun fichier de limite mémoire n'existe pour ce processus"
                } else {
                    "no memory limit file exists for this process"
                })
                .to_string(),
                "cat /proc/self/cgroup".to_string(),
            )),
            _ => {}
        }
    }
    if let Some(m) = a.mesure("memoire_vue") {
        if m.etat == Etat::FausseProbable {
            v.push(nouveau(
                "RIMWALL-002",
                lang,
                "memoire_vue",
                format!(
                    "MemTotal = {} ; {}",
                    m.valeur.as_deref().unwrap_or("?"),
                    m.cause.as_deref().unwrap_or("")
                ),
                "head -1 /proc/meminfo".to_string(),
            ));
        }
    }
    if let Some(m) = a.mesure("cpu_quota") {
        if m.etat == Etat::Illisible {
            v.push(nouveau(
                "RIMWALL-003",
                lang,
                "cpu_quota",
                format!(
                    "{} {} : {}",
                    m.chemin.as_deref().unwrap_or("?"),
                    if fr { "illisible" } else { "unreadable" },
                    m.cause.as_deref().unwrap_or("?")
                ),
                format!(
                    "cat {}",
                    m.chemin.as_deref().unwrap_or("/sys/fs/cgroup/cpu.max")
                ),
            ));
        }
    }
    if let Some(m) = a.mesure("pids_limite") {
        if m.etat == Etat::Illisible {
            v.push(nouveau(
                "RIMWALL-004",
                lang,
                "pids_limite",
                format!(
                    "{} {} : {}",
                    m.chemin.as_deref().unwrap_or("?"),
                    if fr { "illisible" } else { "unreadable" },
                    m.cause.as_deref().unwrap_or("?")
                ),
                format!(
                    "cat {}",
                    m.chemin.as_deref().unwrap_or("/sys/fs/cgroup/pids.max")
                ),
            ));
        }
    }
    if a.cgroup == "absent" {
        v.push(nouveau(
            "RIMWALL-005",
            lang,
            "cgroup",
            (if fr {
                "/proc/self/cgroup illisible ou sans hiérarchie"
            } else {
                "/proc/self/cgroup unreadable or without hierarchy"
            })
            .to_string(),
            "cat /proc/self/cgroup".to_string(),
        ));
    }
    if !a.enceintes.is_empty() || !a.non_lus.is_empty() {
        let mut preuve: Vec<String> = a
            .enceintes
            .iter()
            .map(|e| format!("{} : {}", e.genre, e.detail))
            .collect();
        for n in &a.non_lus {
            preuve.push(format!(
                "{} {} ({}) : {}",
                n.chemin,
                if fr { "illisible" } else { "unreadable" },
                n.cause,
                if fr {
                    "signe d'un confinement"
                } else {
                    "a sign of confinement"
                }
            ));
        }
        v.push(nouveau(
            "RIMWALL-006",
            lang,
            "enceinte",
            preuve.join(" ; "),
            "cat /proc/self/attr/current /proc/self/cgroup".to_string(),
        ));
    }
    if a.cgroup == "v1" || a.cgroup == "hybride" {
        v.push(nouveau(
            "RIMWALL-007",
            lang,
            "cgroup",
            format!("cgroup {}", a.cgroup),
            "cat /proc/self/cgroup".to_string(),
        ));
    }
    v.sort_by_key(|c| REGLES.iter().position(|r| r.id == c.id).unwrap_or(99));
    v
}
