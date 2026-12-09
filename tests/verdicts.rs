// SPDX-License-Identifier: Apache-2.0
//! Trois situations que l'outil ne confond jamais : valeur fiable, lecture illisible (avec sa cause), chemin absent.
use rimwall::racine::{Lecture, Racine};
use rimwall::verdict::{memoire_limite, Limite, Verdict};

fn racine(nom: &str) -> Racine {
    Racine::simulee(format!("{}/fixtures/{}", env!("CARGO_MANIFEST_DIR"), nom))
}

#[test]
fn snap_strict_cgroup_illisible_n_est_pas_une_limite_de_zero() {
    // Cas fondateur : 4 ancêtres refusent la lecture de memory.max, le scope propre dit « max ».
    match memoire_limite(&racine("snap-strict")).unwrap() {
        Verdict::Illisible {
            refusees, cause, ..
        } => {
            assert_eq!(refusees, 4);
            assert!(cause.contains("Permission denied"), "cause : {cause}");
        }
        autre => panic!("attendu Illisible, obtenu {autre:?}"),
    }
}

#[test]
fn hote_nu_sans_limite_est_fiable_et_illimite() {
    assert_eq!(
        memoire_limite(&racine("hote-nu")).unwrap(),
        Verdict::Fiable(Limite::Illimitee)
    );
}

#[test]
fn conteneur_limite_donne_la_limite_posee() {
    assert_eq!(
        memoire_limite(&racine("conteneur-limite")).unwrap(),
        Verdict::Fiable(Limite::Octets(536_870_912))
    );
}

#[test]
fn la_lecture_distingue_valeur_refus_et_absence() {
    let r = racine("snap-strict");
    assert!(
        matches!(r.lire("/sys/fs/cgroup/user.slice/memory.max").unwrap(), Lecture::Refusee(m) if m.contains("Permission denied"))
    );
    assert!(matches!(
        r.lire("/sys/fs/cgroup/n-existe-pas/memory.max").unwrap(),
        Lecture::Absente
    ));
    assert!(
        matches!(r.lire("/proc/meminfo").unwrap(), Lecture::Valeur(v) if v.starts_with("MemTotal"))
    );
}

#[test]
fn la_racine_refuse_un_chemin_hors_liste_sans_le_lire() {
    assert!(racine("hote-nu").lire("/etc/passwd").is_err());
}
