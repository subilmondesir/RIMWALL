// SPDX-License-Identifier: Apache-2.0
//! Cœur partagé par la ligne de commande, MCP et A2A : un périmètre FIXÉ au démarrage, une analyse, un rapport scellé, un code de sortie.
use crate::analyse::{analyser, Etat};
use crate::garde::Refus;
use crate::json::Json;
use crate::racine::Racine;
use crate::rapport::{construire, sceller, Contexte};
use crate::regles::{constats, rang, Constat, Lang};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const COMMIT: &str = match option_env!("RIMWALL_COMMIT") {
    Some(c) => c,
    None => "none",
};

/// Codes de sortie (contrat) : 0 rien à signaler · 1 usage · 2 erreur d'exécution · 3 constat au seuil `--fail-on` · 4 refus · 5 résultat partiel (mesure illisible).
pub mod code {
    pub const OK: i32 = 0;
    pub const USAGE: i32 = 1;
    pub const EXEC: i32 = 2;
    pub const CONSTATS: i32 = 3;
    pub const REFUS: i32 = 4;
    pub const PARTIEL: i32 = 5;
}

#[derive(Clone)]
pub struct Perimetre {
    pub racine: Racine,
    /// `reel` ou `fixture`.
    pub mode: &'static str,
    pub scope: String,
}

impl Perimetre {
    pub fn reel() -> Self {
        Perimetre {
            racine: Racine::reelle(),
            mode: "reel",
            scope: "machine : processus courant (/proc, /sys/fs/cgroup)".into(),
        }
    }
    pub fn embarque(nom: &str) -> Option<Self> {
        Racine::embarquee(nom).map(|r| Perimetre {
            racine: r,
            mode: "fixture",
            scope: format!("jeu enregistré : {nom}"),
        })
    }
    pub fn dossier(chemin: &str) -> Self {
        Perimetre {
            racine: Racine::simulee(chemin),
            mode: "fixture",
            scope: format!("racine simulée : {chemin}"),
        }
    }
}

pub struct Resultat {
    pub rapport: Json,
    pub constats: Vec<Constat>,
    pub partiel: bool,
}

pub fn sonder(p: &Perimetre, lang: Lang) -> Result<Resultat, Refus> {
    let a = analyser(&p.racine)?;
    let c = constats(&a, lang);
    let partiel = a.mesures.iter().any(|m| m.etat == Etat::Illisible);
    let ctx = Contexte {
        version: VERSION.into(),
        commit: COMMIT.into(),
        date: crate::horloge::maintenant(),
        mode: p.mode.into(),
        scope: p.scope.clone(),
    };
    Ok(Resultat {
        rapport: sceller(construire(&a, &c, &ctx)),
        constats: c,
        partiel,
    })
}

pub fn code_sortie(r: &Resultat, fail_on: Option<&str>) -> i32 {
    if let Some(s) = fail_on {
        let seuil = rang(s);
        if seuil > 0 && r.constats.iter().any(|c| rang(c.severity) >= seuil) {
            return code::CONSTATS;
        }
    }
    if r.partiel {
        code::PARTIEL
    } else {
        code::OK
    }
}

pub fn sha_du_rapport(r: &Json) -> String {
    r.get("sha256")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string()
}
