// SPDX-License-Identifier: Apache-2.0
//! Analyse complète d'une racine : hiérarchie, enceintes, quatre mesures avec leur verdict et leurs preuves.
use crate::enceinte::{detecter, Enceinte, NonLu};
use crate::garde::Refus;
use crate::racine::Racine;
use crate::verdict::{
    cpu_quota, hierarchie, memoire_limite_preuves, pids_limite, vue_memoire, Hierarchie, Preuve,
    Verdict, VueMemoire,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Etat {
    Fiable,
    Illisible,
    Absent,
    FausseProbable,
}

impl Etat {
    pub fn id(&self) -> &'static str {
        match self {
            Etat::Fiable => "fiable",
            Etat::Illisible => "illisible",
            Etat::Absent => "absent",
            Etat::FausseProbable => "fausse_probable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mesure {
    pub id: &'static str,
    pub etat: Etat,
    pub valeur: Option<String>,
    pub cause: Option<String>,
    /// Premier chemin refusé (pour la commande de relecture).
    pub chemin: Option<String>,
    pub refusees: usize,
    pub preuves: Vec<Preuve>,
}

#[derive(Debug, Clone)]
pub struct Analyse {
    pub cgroup: &'static str,
    pub enceintes: Vec<Enceinte>,
    /// Lectures de la liste blanche refusées par l'enceinte, hors mesures (ex. l'étiquette de sécurité).
    pub non_lus: Vec<NonLu>,
    pub mesures: Vec<Mesure>,
}

impl Analyse {
    pub fn mesure(&self, id: &str) -> Option<&Mesure> {
        self.mesures.iter().find(|m| m.id == id)
    }
}

fn depuis(id: &'static str, v: Verdict, preuves: Vec<Preuve>) -> Mesure {
    match v {
        Verdict::Fiable(l) => Mesure {
            id,
            etat: Etat::Fiable,
            valeur: Some(l.texte()),
            cause: None,
            chemin: None,
            refusees: 0,
            preuves,
        },
        Verdict::Illisible {
            refusees,
            premiere,
            cause,
        } => Mesure {
            id,
            etat: Etat::Illisible,
            valeur: None,
            cause: Some(cause),
            chemin: Some(premiere),
            refusees,
            preuves,
        },
        Verdict::Absent => Mesure {
            id,
            etat: Etat::Absent,
            valeur: None,
            cause: None,
            chemin: None,
            refusees: 0,
            preuves,
        },
    }
}

pub fn analyser(racine: &Racine) -> Result<Analyse, Refus> {
    let (h, _) = hierarchie(racine)?;
    let cgroup = match &h {
        Hierarchie::V2 { .. } => "v2",
        Hierarchie::V1 { hybride: true, .. } => "hybride",
        Hierarchie::V1 { .. } => "v1",
        Hierarchie::Aucune => "absent",
    };
    let (enceintes, non_lus) = detecter(racine, &h)?;
    let (vm, pm) = memoire_limite_preuves(racine)?;
    let (vc, pc) = cpu_quota(racine)?;
    let (vp, pp) = pids_limite(racine)?;
    let (vue, pv) = vue_memoire(racine, &vm)?;
    let mem = depuis("memoire_limite", vm, pm);
    let vue_m = match vue {
        VueMemoire::Fiable { total_ko } => Mesure { id: "memoire_vue", etat: Etat::Fiable, valeur: Some(format!("{total_ko} kB")), cause: None, chemin: None, refusees: 0, preuves: pv },
        VueMemoire::FausseProbable { total_ko, limite_octets } => Mesure { id: "memoire_vue", etat: Etat::FausseProbable, valeur: Some(format!("{total_ko} kB")), cause: Some(format!("MemTotal dépasse la limite du cgroup ({limite_octets} octets) : c'est la mémoire de l'hôte")), chemin: Some("/proc/meminfo".into()), refusees: 0, preuves: pv },
        VueMemoire::Illisible { cause } => Mesure { id: "memoire_vue", etat: Etat::Illisible, valeur: None, cause: Some(cause), chemin: Some("/proc/meminfo".into()), refusees: 1, preuves: pv },
        VueMemoire::Absente => Mesure { id: "memoire_vue", etat: Etat::Absent, valeur: None, cause: None, chemin: None, refusees: 0, preuves: pv },
    };
    Ok(Analyse {
        cgroup,
        enceintes,
        non_lus,
        mesures: vec![
            mem,
            vue_m,
            depuis("cpu_quota", vc, pc),
            depuis("pids_limite", vp, pp),
        ],
    })
}
