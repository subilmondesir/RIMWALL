// SPDX-License-Identifier: Apache-2.0
//! Rapport machine scellé : corps canonique (JSON compact, clés dans l'ordre d'insertion) + `sha256` de ce corps.
use crate::analyse::Analyse;
use crate::json::Json;
use crate::regles::Constat;
use crate::sha256;

pub const SCHEMA_VERSION: &str = "1.0.0";
pub const SCHEMA: &str = include_str!("../report.schema.json");

pub struct Contexte {
    pub version: String,
    pub commit: String,
    pub date: String,
    /// `reel` ou `fixture`.
    pub mode: String,
    pub scope: String,
}

fn preuves(v: &[crate::verdict::Preuve]) -> Json {
    Json::Arr(
        v.iter()
            .map(|p| {
                Json::obj(vec![
                    ("path", Json::s(&p.chemin)),
                    ("result", Json::s(&p.resultat)),
                ])
            })
            .collect(),
    )
}

/// Corps du rapport, sans sceau.
pub fn construire(a: &Analyse, c: &[Constat], ctx: &Contexte) -> Json {
    let mut par_sev = vec![];
    for s in ["critical", "high", "medium", "low", "info"] {
        let n = c.iter().filter(|x| x.severity == s).count();
        if n > 0 {
            par_sev.push((s.to_string(), Json::Int(n as i64)));
        }
    }
    let comptes = |e: crate::analyse::Etat| {
        Json::Int(a.mesures.iter().filter(|m| m.etat == e).count() as i64)
    };
    let mut limits = vec![];
    for m in &a.mesures {
        match m.etat {
            crate::analyse::Etat::Illisible => limits.push(Json::s(format!(
                "non lu : {} : {}",
                m.chemin.as_deref().unwrap_or(m.id),
                m.cause.as_deref().unwrap_or("?")
            ))),
            crate::analyse::Etat::Absent => limits.push(Json::s(format!(
                "absent : {} (aucun fichier de limite visible)",
                m.id
            ))),
            _ => {}
        }
    }
    for n in &a.non_lus {
        limits.push(Json::s(format!("non lu : {} : {}", n.chemin, n.cause)));
    }
    Json::obj(vec![
        ("schema_version", Json::s(SCHEMA_VERSION)),
        ("tool", Json::s("rimwall")),
        ("version", Json::s(&ctx.version)),
        ("commit", Json::s(&ctx.commit)),
        ("date", Json::s(&ctx.date)),
        ("mode", Json::s(&ctx.mode)),
        ("scope", Json::s(&ctx.scope)),
        ("cgroup", Json::s(a.cgroup)),
        (
            "enclosures",
            Json::Arr(
                a.enceintes
                    .iter()
                    .map(|e| {
                        Json::obj(vec![
                            ("kind", Json::s(e.genre)),
                            ("detail", Json::s(&e.detail)),
                            (
                                "evidence",
                                Json::obj(vec![
                                    ("path", Json::s(&e.preuve.chemin)),
                                    ("result", Json::s(&e.preuve.resultat)),
                                ]),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "measures",
            Json::Arr(
                a.mesures
                    .iter()
                    .map(|m| {
                        Json::obj(vec![
                            ("id", Json::s(m.id)),
                            ("state", Json::s(m.etat.id())),
                            (
                                "value",
                                m.valeur.as_ref().map(Json::s).unwrap_or(Json::Null),
                            ),
                            ("cause", m.cause.as_ref().map(Json::s).unwrap_or(Json::Null)),
                            ("reads", preuves(&m.preuves)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "findings",
            Json::Arr(
                c.iter()
                    .map(|x| {
                        Json::obj(vec![
                            ("id", Json::s(x.id)),
                            ("severity", Json::s(x.severity)),
                            ("title", Json::s(&x.title)),
                            ("resource", Json::s(&x.resource)),
                            ("evidence", Json::s(&x.evidence)),
                            ("remediation", Json::s(&x.remediation)),
                            ("replay", Json::s(&x.replay)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "summary",
            Json::obj(vec![
                ("findings", Json::Int(c.len() as i64)),
                ("by_severity", Json::Obj(par_sev)),
                (
                    "measures",
                    Json::obj(vec![
                        ("reliable", comptes(crate::analyse::Etat::Fiable)),
                        ("unreadable", comptes(crate::analyse::Etat::Illisible)),
                        ("absent", comptes(crate::analyse::Etat::Absent)),
                        (
                            "probably_wrong",
                            comptes(crate::analyse::Etat::FausseProbable),
                        ),
                    ]),
                ),
            ]),
        ),
        ("limits", Json::Arr(limits)),
    ])
}

/// Ajoute le sceau : SHA-256 du corps compact.
pub fn sceller(corps: Json) -> Json {
    let h = sha256::hex(corps.compact().as_bytes());
    if let Json::Obj(mut m) = corps {
        m.push(("sha256".into(), Json::Str(h)));
        Json::Obj(m)
    } else {
        corps
    }
}

/// Recalcule le sceau d'un rapport relu ; toute modification du corps est détectée.
pub fn verifier(rapport: &Json) -> Result<(), String> {
    let Json::Obj(m) = rapport else {
        return Err("le rapport doit être un objet".into());
    };
    let sceau = m
        .iter()
        .find(|(k, _)| k == "sha256")
        .and_then(|(_, v)| v.as_str())
        .ok_or("sceau sha256 absent")?;
    let corps = Json::Obj(m.iter().filter(|(k, _)| k != "sha256").cloned().collect());
    let calcule = sha256::hex(corps.compact().as_bytes());
    if calcule == sceau {
        Ok(())
    } else {
        Err(format!(
            "sceau invalide : calculé {calcule}, annoncé {sceau}"
        ))
    }
}
