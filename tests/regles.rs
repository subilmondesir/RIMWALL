// SPDX-License-Identifier: Apache-2.0
//! Les règles sur les jeux enregistrés : chaque enceinte donne exactement les constats attendus (et l'hôte nu n'en donne aucun).
use rimwall::analyse::{analyser, Etat};
use rimwall::racine::Racine;
use rimwall::rapport::{construire, sceller, verifier, Contexte};
use rimwall::regles::{constats, Lang};

fn ids(nom: &str) -> Vec<String> {
    let a = analyser(&Racine::embarquee(nom).unwrap()).unwrap();
    constats(&a, Lang::Fr)
        .into_iter()
        .map(|c| c.id.to_string())
        .collect()
}

#[test]
fn snap_strict_donne_memoire_illisible_cpu_pids_et_enceinte() {
    assert_eq!(
        ids("snap-strict"),
        ["RIMWALL-001", "RIMWALL-003", "RIMWALL-004", "RIMWALL-006"]
    );
}

#[test]
fn hote_nu_ne_donne_aucun_constat() {
    assert!(ids("hote-nu").is_empty(), "{:?}", ids("hote-nu"));
}

#[test]
fn conteneur_limite_montre_la_memoire_de_l_hote() {
    assert_eq!(ids("conteneur-limite"), ["RIMWALL-002", "RIMWALL-006"]);
    let a = analyser(&Racine::embarquee("conteneur-limite").unwrap()).unwrap();
    assert_eq!(a.mesure("memoire_vue").unwrap().etat, Etat::FausseProbable);
    assert_eq!(a.mesure("memoire_limite").unwrap().etat, Etat::Fiable);
}

#[test]
fn cgroup_v1_est_lu_et_signale() {
    assert_eq!(ids("cgroup-v1"), ["RIMWALL-002", "RIMWALL-007"]); // limite de 1 Gio, MemTotal de l'hôte : la règle 002 s'applique aussi
    let a = analyser(&Racine::embarquee("cgroup-v1").unwrap()).unwrap();
    assert_eq!(a.cgroup, "v1");
    assert_eq!(
        a.mesure("memoire_limite").unwrap().valeur.as_deref(),
        Some("1073741824 octets")
    );
}

#[test]
fn flatpak_sans_montage_cgroup_est_absent_et_non_zero() {
    let a = analyser(&Racine::embarquee("flatpak").unwrap()).unwrap();
    assert_eq!(a.mesure("memoire_limite").unwrap().etat, Etat::Absent);
    assert_eq!(ids("flatpak"), ["RIMWALL-005", "RIMWALL-006"]);
}

#[test]
fn le_rapport_est_scelle_et_toute_falsification_est_detectee() {
    let a = analyser(&Racine::embarquee("snap-strict").unwrap()).unwrap();
    let c = constats(&a, Lang::Fr);
    let ctx = Contexte {
        version: "0.1.0".into(),
        commit: "test".into(),
        date: "2026-12-09T00:00:00Z".into(),
        mode: "fixture".into(),
        scope: "jeu enregistré : snap-strict".into(),
    };
    let r = sceller(construire(&a, &c, &ctx));
    assert!(verifier(&r).is_ok());
    let texte = r.compact();
    assert!(
        verifier(&rimwall::json::Json::parse(&texte).unwrap()).is_ok(),
        "le rapport relu doit se vérifier"
    );
    let falsifie = texte.replace("RIMWALL-001", "RIMWALL-999");
    assert!(
        verifier(&rimwall::json::Json::parse(&falsifie).unwrap()).is_err(),
        "une falsification doit être détectée"
    );
}

#[test]
fn le_rapport_ne_porte_jamais_de_valeur_secrete_ni_de_chemin_hors_liste() {
    let a = analyser(&Racine::embarquee("snap-strict").unwrap()).unwrap();
    let t = sceller(construire(
        &a,
        &constats(&a, Lang::En),
        &Contexte {
            version: "0".into(),
            commit: "x".into(),
            date: "d".into(),
            mode: "fixture".into(),
            scope: "s".into(),
        },
    ))
    .compact();
    for chemin in t.split('"').filter(|s| s.starts_with('/')) {
        assert!(
            rimwall::garde::autorise(chemin.split(' ').next().unwrap()).is_ok(),
            "chemin hors liste dans le rapport : {chemin}"
        );
    }
}

#[test]
fn etiquette_de_securite_illisible_est_dite_et_non_passee_sous_silence() {
    // Relevé réel (Snap strict) : /proc/self/attr/current est refusée dans l'enceinte. « Illisible » ne doit pas devenir « rien à signaler ».
    let a = analyser(&Racine::embarquee("snap-strict").unwrap()).unwrap();
    assert!(a.non_lus.iter().any(|n| n.chemin == "/proc/self/attr/current" && n.cause.contains("Permission denied")), "{:?}", a.non_lus);
    assert!(
        !a.enceintes.iter().any(|e| e.genre == "apparmor"),
        "on ne déclare pas AppArmor sans l'avoir lu"
    );
    let c = constats(&a, Lang::Fr);
    let f006 = c.iter().find(|x| x.id == "RIMWALL-006").expect("006");
    assert!(f006.evidence.contains("illisible"), "{}", f006.evidence);
    let ctx = Contexte {
        version: "0".into(),
        commit: "x".into(),
        date: "d".into(),
        mode: "fixture".into(),
        scope: "s".into(),
    };
    let r = construire(&a, &c, &ctx).compact();
    assert!(
        r.contains("non lu : /proc/self/attr/current : Permission denied"),
        "le rapport doit le dire dans limits"
    );
    // un hôte nu, lui, n'a rien d'illisible
    assert!(analyser(&Racine::embarquee("hote-nu").unwrap())
        .unwrap()
        .non_lus
        .is_empty());
}
