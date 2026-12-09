// SPDX-License-Identifier: Apache-2.0
//! Le binaire de bout en bout : codes de sortie, stdout pur, refus nets, boucle init → lecture, lecture seule.
mod common;
use common::{home, lancer};
use rimwall::json::Json;
use rimwall::rapport::verifier;

#[test]
fn version_et_rules() {
    let h = home();
    let v = lancer(&h, &["version"], &[]);
    assert_eq!(v.code, 0);
    assert!(v.out.contains("0.1.0"), "{}", v.out);
    let r = lancer(&h, &["rules"], &[]);
    assert_eq!(r.code, 0);
    assert_eq!(r.out.matches("RIMWALL-0").count(), 7, "{}", r.out);
}

#[test]
fn sonde_json_est_pur_scelle_et_code_5_quand_une_mesure_est_illisible() {
    let h = home();
    let s = lancer(
        &h,
        &["sonde", "--fixture", "snap-strict", "--format", "json"],
        &[],
    );
    assert_eq!(s.code, 5, "stderr : {}", s.err);
    let j = Json::parse(&s.out).expect("stdout doit être du JSON pur");
    assert!(verifier(&j).is_ok());
    assert_eq!(j.get("tool").and_then(|v| v.as_str()), Some("rimwall"));
    assert_eq!(j.get("mode").and_then(|v| v.as_str()), Some("fixture"));
    assert!(
        !s.out.contains('\u{1b}') && !s.err.contains('\u{1b}'),
        "aucun ANSI hors terminal"
    );
}

#[test]
fn fail_on_l_emporte_et_hote_nu_est_propre() {
    let h = home();
    assert_eq!(
        lancer(
            &h,
            &[
                "sonde",
                "--fixture",
                "snap-strict",
                "--fail-on",
                "high",
                "--format",
                "json"
            ],
            &[]
        )
        .code,
        3
    );
    assert_eq!(
        lancer(
            &h,
            &[
                "sonde",
                "--fixture",
                "snap-strict",
                "--fail-on",
                "critical",
                "--format",
                "json"
            ],
            &[]
        )
        .code,
        5
    );
    let n = lancer(
        &h,
        &["sonde", "--fixture", "hote-nu", "--fail-on", "info"],
        &[],
    );
    assert_eq!(n.code, 0, "{}{}", n.out, n.err);
}

#[test]
fn texte_en_francais_et_en_anglais() {
    let h = home();
    let fr = lancer(&h, &["sonde", "--fixture", "snap-strict"], &[]);
    assert!(
        fr.out.contains("Limite mémoire du cgroup illisible"),
        "{}",
        fr.out
    );
    let en = lancer(
        &h,
        &["--lang", "en", "sonde", "--fixture", "snap-strict"],
        &[],
    );
    assert!(
        en.out.contains("Cgroup memory limit unreadable"),
        "{}",
        en.out
    );
}

#[test]
fn usages_invalides_sont_des_refus_nets_code_1() {
    let h = home();
    for a in [
        &["inconnu"][..],
        &["sonde", "--format", "xml"],
        &["sonde", "--fail-on", "enorme"],
        &["sonde", "--fixture", "nexiste-pas"],
        &["explain", "RIMWALL-999"],
        &["sonde", "--option-inconnue"],
        &[],
    ] {
        let s = lancer(&h, a, &[]);
        assert_eq!(s.code, 1, "{a:?} : {}{}", s.out, s.err);
        assert!(!s.err.is_empty(), "{a:?} : un refus doit dire sa cause");
    }
}

#[test]
fn explain_schema_describe_enceintes_tour() {
    let h = home();
    let e = lancer(&h, &["explain", "RIMWALL-001"], &[]);
    assert_eq!(e.code, 0);
    assert!(e.out.contains("memory.max"));
    assert!(e.err.contains("Prochaine étape"));
    assert!(Json::parse(&lancer(&h, &["schema"], &[]).out).is_ok());
    let d = Json::parse(&lancer(&h, &["describe"], &[]).out).unwrap();
    assert!(d.get("verbs").is_some() && d.get("exit_codes").is_some() && d.get("tools").is_some());
    let en = lancer(&h, &["enceintes", "--fixture", "snap-strict"], &[]);
    assert_eq!(en.code, 0);
    assert!(en.out.contains("snap"));
    let t = lancer(&h, &["tour"], &[]);
    assert_eq!(t.code, 0, "{}", t.err);
    assert!(t.err.contains("Prochaine étape"));
}

#[test]
fn report_verifie_le_sceau_et_refuse_la_falsification() {
    let h = home();
    let s = lancer(
        &h,
        &[
            "sonde",
            "--fixture",
            "snap-strict",
            "--format",
            "json",
            "-o",
            h.join("r.json").to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(s.code, 5, "{}", s.err);
    assert!(s.out.is_empty(), "avec -o, rien sur stdout");
    let ok = lancer(&h, &["report", h.join("r.json").to_str().unwrap()], &[]);
    assert_eq!(ok.code, 0, "{}{}", ok.out, ok.err);
    let t = std::fs::read_to_string(h.join("r.json"))
        .unwrap()
        .replace("RIMWALL-001", "RIMWALL-002");
    std::fs::write(h.join("f.json"), t).unwrap();
    let ko = lancer(&h, &["report", h.join("f.json").to_str().unwrap()], &[]);
    assert_eq!(ko.code, 4, "{}{}", ko.out, ko.err);
    assert!(ko.err.contains("sceau"));
}

#[test]
fn init_propose_puis_ecrit_sans_jamais_ecraser_et_la_config_est_lue() {
    let h = home();
    let cible = h.join(".rimwall.conf");
    let sim = lancer(&h, &["init"], &[]);
    assert_eq!(sim.code, 0);
    assert!(!cible.exists(), "la simulation n'écrit rien");
    assert!(sim.err.contains("--write"));
    assert_eq!(lancer(&h, &["init", "--write"], &[]).code, 0);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&cible).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let avant = std::fs::read_to_string(&cible).unwrap();
    let encore = lancer(&h, &["init", "--write"], &[]);
    assert_eq!(encore.code, 4);
    assert_eq!(
        std::fs::read_to_string(&cible).unwrap(),
        avant,
        "jamais d'écrasement"
    );
    // la configuration est relue : format json demandé par le fichier
    std::fs::write(&cible, "format = json\n").unwrap();
    let s = lancer(&h, &["sonde", "--fixture", "hote-nu"], &[]);
    assert!(
        Json::parse(&s.out).is_ok(),
        "le fichier de configuration doit être honoré : {}",
        s.out
    );
    let txt = lancer(
        &h,
        &["sonde", "--fixture", "hote-nu", "--format", "text"],
        &[],
    );
    assert!(
        Json::parse(&txt.out).is_err(),
        "l'option l'emporte sur le fichier"
    );
    std::fs::write(&cible, "format = oups\n").unwrap();
    assert_eq!(
        lancer(&h, &["sonde", "--fixture", "hote-nu"], &[]).code,
        1,
        "valeur absurde refusée, pas ignorée"
    );
}

#[test]
fn racine_dossier_doctor_et_machine_reelle() {
    let h = home();
    let racine = format!("{}/fixtures/snap-strict", env!("CARGO_MANIFEST_DIR"));
    let s = lancer(&h, &["sonde", "--root", &racine, "--format", "json"], &[]);
    assert_eq!(s.code, 5, "{}", s.err);
    assert!(s.out.contains("RIMWALL-001"));
    let d = lancer(&h, &["doctor"], &[]);
    assert!(d.code == 0 || d.code == 2, "{}{}", d.out, d.err);
    assert!(d.out.contains("cgroup"), "{}", d.out);
    let r = lancer(&h, &["sonde", "--format", "json"], &[]);
    assert!(
        r.code == 0 || r.code == 5 || r.code == 3,
        "{}{}",
        r.out,
        r.err
    );
    assert_eq!(
        Json::parse(&r.out)
            .unwrap()
            .get("mode")
            .and_then(|v| v.as_str()),
        Some("reel")
    );
}
