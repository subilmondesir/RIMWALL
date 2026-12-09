// SPDX-License-Identifier: Apache-2.0
//! Ligne de commande : verbes, options, codes de sortie. `stdout` ne porte que la donnée ; la mise en scène et les « Prochaine étape » vont sur stderr.
use crate::config::{self, Config};
use crate::json::Json;
use crate::regles::{regle, Lang, REGLES};
use crate::scene::Scene;
use crate::service::{code, code_sortie, sha_du_rapport, sonder, Perimetre, VERSION};
use std::io::Write;

const VERBES: &[&str] = &[
    "sonde",
    "enceintes",
    "rules",
    "explain",
    "report",
    "schema",
    "doctor",
    "init",
    "tour",
    "describe",
    "version",
    "mcp",
    "a2a",
];

struct Opts {
    lang: Lang,
    format: Option<String>,
    sortie: Option<String>,
    fixture: Option<String>,
    root: Option<String>,
    fail_on: Option<String>,
    config: Option<String>,
    listen: Option<String>,
    ecrire: bool,
    sans_couleur: bool,
    positionnels: Vec<String>,
}

fn refus(msg: &str) -> i32 {
    eprintln!("rimwall : {msg}");
    code::USAGE
}

fn analyser_args(args: &[String]) -> Result<(String, Opts), String> {
    let mut o = Opts {
        lang: Lang::Fr,
        format: None,
        sortie: None,
        fixture: None,
        root: None,
        fail_on: None,
        config: None,
        listen: None,
        ecrire: false,
        sans_couleur: false,
        positionnels: vec![],
    };
    let mut verbe: Option<String> = None;
    let mut lang_explicite: Option<String> = None;
    let mut i = 0;
    let valeur = |i: &mut usize, nom: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| format!("{nom} attend une valeur"))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-f" | "--format" => o.format = Some(valeur(&mut i, a)?),
            "-o" | "--output" => o.sortie = Some(valeur(&mut i, a)?),
            "--fixture" => o.fixture = Some(valeur(&mut i, a)?),
            "--root" => o.root = Some(valeur(&mut i, a)?),
            "--fail-on" => o.fail_on = Some(valeur(&mut i, a)?),
            "--config" => o.config = Some(valeur(&mut i, a)?),
            "--listen" => o.listen = Some(valeur(&mut i, a)?),
            "--lang" => lang_explicite = Some(valeur(&mut i, a)?),
            "--write" => o.ecrire = true,
            "--no-color" => o.sans_couleur = true,
            "-v" | "--verbose" => {}
            "-h" | "--help" => {
                verbe = Some("aide".into());
            }
            "--version" => {
                verbe = Some("version".into());
            }
            x if x.starts_with('-') && x.len() > 1 => return Err(format!("option inconnue : {x}")),
            x => {
                if verbe.is_none() {
                    verbe = Some(x.to_string())
                } else {
                    o.positionnels.push(x.to_string())
                }
            }
        }
        i += 1;
    }
    let l = lang_explicite
        .or_else(|| std::env::var("RIMWALL_LANG").ok())
        .or_else(|| std::env::var("LANG").ok().filter(|l| l.starts_with("en")));
    if let Some(l) = l {
        o.lang = Lang::depuis(&l).ok_or_else(|| format!("langue « {l} » inconnue (fr ou en)"))?;
    }
    Ok((verbe.unwrap_or_default(), o))
}

fn perimetre(o: &Opts, c: &Config) -> Result<Perimetre, String> {
    if o.fixture.is_some() && o.root.is_some() {
        return Err("--fixture et --root s'excluent".into());
    }
    if let Some(f) = &o.fixture {
        return Perimetre::embarque(f).ok_or_else(|| {
            format!(
                "jeu « {f} » inconnu ; jeux : {}",
                crate::racine::Racine::noms_embarques().join(", ")
            )
        });
    }
    if let Some(r) = o.root.as_ref().or(c.root.as_ref()) {
        if !std::path::Path::new(r).is_dir() {
            return Err(format!("racine simulée introuvable : {r}"));
        }
        return Ok(Perimetre::dossier(r));
    }
    Ok(Perimetre::reel())
}

fn aide(lang: Lang) -> String {
    format!("RIMWALL {VERSION} — {}\n\n{}\n  rimwall sonde [--fixture NOM | --root DIR] [-f text|json] [-o FICHIER] [--fail-on SEVERITE]\n  rimwall enceintes | rules | explain ID | report FICHIER | schema | doctor | init [--write] | tour | describe | version\n  rimwall mcp [--fixture NOM | --root DIR]     {}\n  rimwall a2a [--listen 127.0.0.1:8765]         {}\n\n{}\n",
        lang.pick("sonde de confinement en lecture seule", "read-only confinement probe"),
        lang.pick("USAGE", "USAGE"),
        lang.pick("serveur MCP (stdio), lecture seule", "MCP server (stdio), read-only"),
        lang.pick("agent A2A (HTTP, boucle locale seulement)", "A2A agent (HTTP, loopback only)"),
        lang.pick("Codes de sortie : 0 rien à signaler · 1 usage · 2 erreur d'exécution · 3 constat au seuil --fail-on · 4 refus · 5 résultat partiel (mesure illisible)\nOptions globales : --lang fr|en · --config FICHIER · --no-color", "Exit codes: 0 nothing to report · 1 usage · 2 runtime error · 3 finding at the --fail-on threshold · 4 refusal · 5 partial result (unreadable measure)\nGlobal options: --lang fr|en · --config FILE · --no-color"))
}

fn texte_rapport(r: &Json, lang: Lang) -> String {
    let t = |fr: &'static str, en: &'static str| lang.pick(fr, en);
    let s = |j: Option<&Json>| j.and_then(|x| x.as_str()).unwrap_or("?").to_string();
    let mut o = String::new();
    o.push_str(&format!("{}\n", "=".repeat(70)));
    o.push_str(&format!(
        "▥  RIMWALL — {}\n{}\n\n",
        t(
            "RAPPORT DE SONDE DE CONFINEMENT",
            "CONFINEMENT PROBE REPORT"
        ),
        "=".repeat(70)
    ));
    o.push_str(&format!(
        "{} {}   {} {}   {} {}\n{} {}\n\n",
        t("Version :", "Version:"),
        s(r.get("version")),
        t("Date :", "Date:"),
        s(r.get("date")),
        t("Mode :", "Mode:"),
        s(r.get("mode")),
        t("Périmètre :", "Scope:"),
        s(r.get("scope"))
    ));
    o.push_str(&format!(
        "{} cgroup {}\n",
        t("Hiérarchie :", "Hierarchy:"),
        s(r.get("cgroup"))
    ));
    let enc = r.get("enclosures").and_then(|e| e.as_arr()).unwrap_or(&[]);
    if enc.is_empty() {
        o.push_str(&format!(
            "{} {}\n",
            t("Enceinte :", "Enclosure:"),
            t("aucune détectée (hôte nu)", "none detected (bare host)")
        ));
    }
    for e in enc {
        o.push_str(&format!(
            "{} {} — {}\n",
            t("Enceinte :", "Enclosure:"),
            s(e.get("kind")),
            s(e.get("detail"))
        ));
    }
    o.push_str(&format!("\n{}\n", t("── Mesures ──", "── Measures ──")));
    for m in r.get("measures").and_then(|m| m.as_arr()).unwrap_or(&[]) {
        let etat = s(m.get("state"));
        let symbole = match etat.as_str() {
            "fiable" => "✔",
            "illisible" => "✘",
            "fausse_probable" => "▲",
            _ => "·",
        };
        let detail = match (
            m.get("value").and_then(|v| v.as_str()),
            m.get("cause").and_then(|v| v.as_str()),
        ) {
            (Some(v), Some(c)) => format!("{v} — {c}"),
            (Some(v), None) => v.to_string(),
            (None, Some(c)) => c.to_string(),
            _ => String::new(),
        };
        o.push_str(&format!(
            "  {symbole} {:<16} {:<16} {detail}\n",
            s(m.get("id")),
            etat
        ));
    }
    let f = r.get("findings").and_then(|f| f.as_arr()).unwrap_or(&[]);
    o.push_str(&format!(
        "\n{} ({})\n",
        t("── Constats ──", "── Findings ──"),
        f.len()
    ));
    for (n, c) in f.iter().enumerate() {
        o.push_str(&format!(
            "\n[{}] {} — {}\n    {} {}\n    {} {}\n    {} {}\n    {} {}\n",
            n + 1,
            s(c.get("id")),
            s(c.get("title")),
            t("Gravité :", "Severity:"),
            s(c.get("severity")),
            t("Preuve :", "Evidence:"),
            s(c.get("evidence")),
            t("Remède :", "Remedy:"),
            s(c.get("remediation")),
            t("Relire :", "Replay:"),
            s(c.get("replay"))
        ));
    }
    let l = r.get("limits").and_then(|l| l.as_arr()).unwrap_or(&[]);
    if !l.is_empty() {
        o.push_str(&format!(
            "\n{}\n",
            t(
                "── Ce qui n'a pas pu être lu ──",
                "── What could not be read ──"
            )
        ));
        for x in l {
            o.push_str(&format!("  - {}\n", x.as_str().unwrap_or("?")));
        }
    }
    o.push_str(&format!("\nsha256 {}\n", s(r.get("sha256"))));
    o
}

fn ecrire_sortie(texte: &str, sortie: &Option<String>) -> Result<(), i32> {
    match sortie {
        Some(f) => std::fs::write(f, texte).map_err(|e| {
            eprintln!("rimwall : écriture impossible : {f} : {e}");
            code::EXEC
        }),
        None => {
            let mut so = std::io::stdout().lock();
            so.write_all(texte.as_bytes())
                .and_then(|_| so.flush())
                .map_err(|_| code::EXEC)
        }
    }
}

fn prochaine(lang: Lang, texte: &str) {
    eprintln!(
        "\n➜ {} : {texte}",
        lang.pick("Prochaine étape", "Next step")
    );
}

fn cmd_sonde(o: &Opts, c: &Config, enceintes: bool) -> i32 {
    let p = match perimetre(o, c) {
        Ok(p) => p,
        Err(e) => return refus(&e),
    };
    let format = o
        .format
        .clone()
        .or_else(|| c.format.clone())
        .unwrap_or_else(|| "text".into());
    if !matches!(format.as_str(), "text" | "json") {
        return refus(&format!(
            "format non supporté : {format} (utilisez : text, json)"
        ));
    }
    if let Some(s) = &o.fail_on {
        if !matches!(
            s.as_str(),
            "none" | "info" | "low" | "medium" | "high" | "critical"
        ) {
            return refus(&format!(
                "--fail-on invalide : {s} (none, info, low, medium, high, critical)"
            ));
        }
    }
    let scene = Scene::detecter(o.sans_couleur);
    scene.banniere(
        VERSION,
        o.lang.pick(
            "lecture seule · rien n'est modifié",
            "read-only · nothing is changed",
        ),
    );
    scene.etape(
        1,
        2,
        o.lang.pick(
            "lecture de la hiérarchie et des enceintes",
            "reading the hierarchy and enclosures",
        ),
    );
    let r = match sonder(&p, o.lang) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rimwall : refus du garde de lecture : {e:?}");
            return code::REFUS;
        }
    };
    scene.etape(
        2,
        2,
        o.lang.pick("verdict par mesure", "verdict per measure"),
    );
    scene.sceau(&sha_du_rapport(&r.rapport));
    let sortie = if enceintes {
        let v = Json::obj(vec![
            (
                "cgroup",
                r.rapport.get("cgroup").cloned().unwrap_or(Json::Null),
            ),
            (
                "enclosures",
                r.rapport.get("enclosures").cloned().unwrap_or(Json::Null),
            ),
        ]);
        if format == "json" {
            v.joli()
        } else {
            let mut t = format!(
                "cgroup {}\n",
                r.rapport
                    .get("cgroup")
                    .and_then(|x| x.as_str())
                    .unwrap_or("?")
            );
            let e = r
                .rapport
                .get("enclosures")
                .and_then(|e| e.as_arr())
                .unwrap_or(&[]);
            if e.is_empty() {
                t.push_str(&format!(
                    "{}\n",
                    o.lang.pick(
                        "aucune enceinte détectée (hôte nu)",
                        "no enclosure detected (bare host)"
                    )
                ));
            }
            for x in e {
                t.push_str(&format!(
                    "{} : {}\n",
                    x.get("kind").and_then(|k| k.as_str()).unwrap_or("?"),
                    x.get("detail").and_then(|k| k.as_str()).unwrap_or("?")
                ));
            }
            t
        }
    } else if format == "json" {
        r.rapport.joli()
    } else {
        texte_rapport(&r.rapport, o.lang)
    };
    if let Err(c) = ecrire_sortie(&sortie, &o.sortie) {
        return c;
    }
    if !enceintes {
        match r.constats.first() {
            Some(f) => prochaine(
                o.lang,
                &format!(
                    "rimwall explain {}   ({})",
                    f.id,
                    o.lang
                        .pick("pourquoi, remède, référence", "why, remedy, reference")
                ),
            ),
            None => prochaine(
                o.lang,
                "rimwall tour   (voir l'outil à l'œuvre sur un enregistrement)",
            ),
        }
    }
    if enceintes {
        code::OK
    } else {
        code_sortie(&r, o.fail_on.as_deref())
    }
}

fn cmd_explain(o: &Opts) -> i32 {
    let Some(id) = o.positionnels.first() else {
        return refus("explain attend un identifiant (ex. RIMWALL-001)");
    };
    let Some(r) = regle(id) else {
        return refus(&format!(
            "règle inconnue : {id} ; règles : {}",
            REGLES.iter().map(|r| r.id).collect::<Vec<_>>().join(", ")
        ));
    };
    let l = o.lang;
    println!(
        "{} — {} ({})\n\n{} {}\n{} {}\n{} {}",
        r.id,
        l.pick(r.titre.0, r.titre.1),
        r.severite,
        l.pick("Pourquoi :", "Why:     "),
        l.pick(r.pourquoi.0, r.pourquoi.1),
        l.pick("Remède   :", "Remedy:  "),
        l.pick(r.remede.0, r.remede.1),
        l.pick("Référence:", "Reference:"),
        r.reference
    );
    prochaine(l, "rimwall tour   |   rimwall sonde --fixture snap-strict");
    code::OK
}

fn cmd_rules(o: &Opts) -> i32 {
    for r in REGLES {
        println!(
            "{:<12} {:<8} {}",
            r.id,
            r.severite,
            o.lang.pick(r.titre.0, r.titre.1)
        );
    }
    prochaine(o.lang, "rimwall explain RIMWALL-001");
    code::OK
}

fn cmd_report(o: &Opts) -> i32 {
    let Some(f) = o.positionnels.first() else {
        return refus("report attend un fichier de rapport");
    };
    let t = match std::fs::read_to_string(f) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("rimwall : lecture impossible : {f} : {e}");
            return code::EXEC;
        }
    };
    let j = match Json::parse(&t) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("rimwall : rapport illisible (JSON invalide : {e})");
            return code::REFUS;
        }
    };
    if let Err(e) = crate::rapport::verifier(&j) {
        eprintln!("rimwall : {e} — le rapport a été modifié ou n'est pas un rapport scellé");
        return code::REFUS;
    }
    print!("{}", texte_rapport(&j, o.lang));
    eprintln!(
        "✔ {}",
        o.lang.pick(
            "sceau vérifié : le rapport est intact",
            "seal verified: the report is intact"
        )
    );
    code::OK
}

fn cmd_doctor(o: &Opts, c: &Config) -> i32 {
    let l = o.lang;
    let p = match perimetre(o, c) {
        Ok(p) => p,
        Err(e) => return refus(&e),
    };
    println!(
        "RIMWALL — {}",
        l.pick(
            "auto-diagnostic (lecture seule)",
            "self-diagnosis (read-only)"
        )
    );
    let mut essentiel = true;
    let (h, _) = match crate::verdict::hierarchie(&p.racine) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("rimwall : refus du garde : {e:?}");
            return code::REFUS;
        }
    };
    let nom = match &h {
        crate::verdict::Hierarchie::V2 { .. } => "v2",
        crate::verdict::Hierarchie::V1 { hybride: true, .. } => "hybride",
        crate::verdict::Hierarchie::V1 { .. } => "v1",
        crate::verdict::Hierarchie::Aucune => "absente",
    };
    if matches!(h, crate::verdict::Hierarchie::Aucune) {
        essentiel = false;
        println!("  ✘ {:<34} {}\n      → {}", "/proc/self/cgroup", l.pick("illisible ou sans hiérarchie", "unreadable or without hierarchy"), l.pick("lancer sur Linux ; dans un conteneur très restreint, /proc peut être masqué (essayez « rimwall tour »)", "run on Linux; in a very restricted container /proc may be masked (try \"rimwall tour\")"));
    } else {
        println!("  ✔ {:<34} cgroup {nom}", "/proc/self/cgroup");
    }
    match crate::analyse::analyser(&p.racine) {
        Ok(a) => {
            for m in &a.mesures {
                println!(
                    "  {} {:<34} {}",
                    if m.etat == crate::analyse::Etat::Fiable {
                        "✔"
                    } else {
                        "▲"
                    },
                    m.id,
                    m.etat.id()
                );
            }
            if a.enceintes.is_empty() {
                println!(
                    "  ✔ {:<34} {}",
                    l.pick("enceinte", "enclosure"),
                    l.pick("aucune (hôte nu)", "none (bare host)")
                );
            } else {
                for e in &a.enceintes {
                    println!(
                        "  ✔ {:<34} {} — {}",
                        l.pick("enceinte", "enclosure"),
                        e.genre,
                        e.detail
                    );
                }
            }
        }
        Err(e) => {
            eprintln!("rimwall : refus du garde : {e:?}");
            return code::REFUS;
        }
    }
    use std::io::IsTerminal;
    println!(
        "  ✔ {:<34} {}",
        l.pick("terminal", "terminal"),
        if std::io::stderr().is_terminal() {
            l.pick("oui : mise en scène sur stderr", "yes: staging on stderr")
        } else {
            l.pick(
                "non : sortie texte ou --format json",
                "no: text output or --format json",
            )
        }
    );
    prochaine(l, "rimwall tour   |   rimwall sonde");
    if essentiel {
        code::OK
    } else {
        code::EXEC
    }
}

fn cmd_init(o: &Opts) -> i32 {
    let cible = match o
        .config
        .as_ref()
        .map(std::path::PathBuf::from)
        .or_else(config::chemin_defaut)
    {
        Some(c) => c,
        None => return refus("HOME inconnu : indiquez --config FICHIER"),
    };
    if !o.ecrire {
        print!("{}", config::MODELE);
        eprintln!(
            "\n{} {}",
            o.lang.pick(
                "Simulation : rien n'est écrit. Cible :",
                "Simulation: nothing is written. Target:"
            ),
            cible.display()
        );
        prochaine(
            o.lang,
            &format!(
                "rimwall init --write   ({})",
                o.lang.pick(
                    "écrit ce fichier, droits 0600, sans jamais écraser",
                    "writes this file, mode 0600, never overwrites"
                )
            ),
        );
        return code::OK;
    }
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&cible)
    {
        Ok(mut f) => {
            if f.write_all(config::MODELE.as_bytes()).is_err() {
                let _ = std::fs::remove_file(&cible);
                eprintln!("rimwall : écriture impossible : {}", cible.display());
                return code::EXEC;
            }
            eprintln!(
                "✔ {} {}",
                o.lang.pick("écrit :", "written:"),
                cible.display()
            );
            prochaine(o.lang, "rimwall doctor");
            code::OK
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            eprintln!("rimwall : {} existe déjà — jamais écrasé ; supprimez-le ou choisissez --config AUTRE", cible.display());
            code::REFUS
        }
        Err(e) => {
            eprintln!("rimwall : écriture impossible : {} : {e}", cible.display());
            code::EXEC
        }
    }
}

fn cmd_tour(o: &Opts) -> i32 {
    let l = o.lang;
    let p = Perimetre::embarque("snap-strict").expect("jeu embarqué");
    let scene = Scene::detecter(o.sans_couleur);
    scene.banniere(
        VERSION,
        l.pick(
            "visite guidée · enregistrement, rien n'est lu sur votre machine",
            "guided tour · recording, nothing is read on your machine",
        ),
    );
    println!(
        "{}",
        l.pick(
            "🗺️  Visite guidée — ENREGISTREMENT d'un Snap strict (aucune lecture de votre machine)",
            "🗺️  Guided tour — RECORDING of a strict Snap (nothing is read from your machine)"
        )
    );
    let r = match sonder(&p, l) {
        Ok(r) => r,
        Err(_) => return code::EXEC,
    };
    println!("\n[1/4] {}", l.pick("On rejoue ce qu'un programme verrait dans ce bac à sable : /proc/self/cgroup et les fichiers de limite.", "We replay what a program would see in this sandbox: /proc/self/cgroup and the limit files."));
    let n_ill = r
        .rapport
        .get("summary")
        .and_then(|s| s.get("measures"))
        .and_then(|m| m.get("unreadable"))
        .and_then(|n| n.as_i64())
        .unwrap_or(0);
    if l == Lang::Fr {
        println!(
            "[2/4] Résultat : {} constat(s) ; {n_ill} mesure(s) illisible(s).",
            r.constats.len()
        );
    } else {
        println!(
            "[2/4] Result: {} finding(s); {n_ill} unreadable measure(s).",
            r.constats.len()
        );
    }
    println!(
        "[3/4] {}",
        l.pick("Le plus important :", "The most important:")
    );
    for c in r.constats.iter().take(3) {
        println!("   • {} {:<7} {}", c.id, c.severity, c.title);
    }
    println!("[4/4] {}\n      {} {}\n      {} {}…", l.pick("Chaque constat a un identifiant stable, un remède et une commande de relecture en lecture seule.", "Each finding has a stable id, a remedy and a read-only replay command."), l.pick("Exemple :", "Example:"), r.constats.first().map(|c| c.replay.clone()).unwrap_or_default(), l.pick("Le rapport est scellé : sha256", "The report is sealed: sha256"), &sha_du_rapport(&r.rapport)[..16]);
    println!("\n{}", l.pick("Point clé : ici, la limite mémoire est ILLISIBLE — elle n'est pas égale à zéro. C'est toute la différence.", "Key point: here the memory limit is UNREADABLE — it is not zero. That is the whole difference."));
    prochaine(
        l,
        "rimwall explain RIMWALL-001   →   rimwall sonde --fixture snap-strict --format json",
    );
    code::OK
}

fn cmd_describe() -> i32 {
    let v = Json::obj(vec![
        ("name", Json::s("rimwall")), ("version", Json::s(VERSION)), ("schema_version", Json::s(crate::rapport::SCHEMA_VERSION)), ("read_only", Json::Bool(true)),
        ("purpose", Json::s("Tell which enclosure surrounds a process and which measurements (memory, processors, processes) are reliable, unreadable, absent or probably wrong inside it.")),
        ("verbs", Json::Arr(VERBES.iter().map(|v| Json::s(*v)).collect())),
        ("tools", Json::Arr(vec![Json::s("rimwall_sonde"), Json::s("rimwall_enceintes"), Json::s("rimwall_explain"), Json::s("rimwall_verify")])),
        ("rules", Json::Arr(REGLES.iter().map(|r| Json::obj(vec![("id", Json::s(r.id)), ("severity", Json::s(r.severite))])).collect())),
        ("fixtures", Json::Arr(crate::racine::Racine::noms_embarques().into_iter().map(Json::s).collect())),
        ("exit_codes", Json::obj(vec![("0", Json::s("nothing to report")), ("1", Json::s("usage")), ("2", Json::s("runtime error")), ("3", Json::s("finding at the --fail-on threshold")), ("4", Json::s("refusal")), ("5", Json::s("partial result: a measure is unreadable"))])),
        ("surfaces", Json::obj(vec![("cli", Json::s("rimwall sonde --format json")), ("mcp", Json::s("rimwall mcp")), ("a2a", Json::s("rimwall a2a --listen 127.0.0.1:8765"))])),
    ]);
    print!("{}", v.joli());
    code::OK
}

/// Point d'entrée : rend le code de sortie du processus.
pub fn run(args: Vec<String>) -> i32 {
    let (verbe, o) = match analyser_args(&args) {
        Ok(x) => x,
        Err(e) => return refus(&format!("{e}\n         {}", "rimwall --help")),
    };
    let c = match config::charger(o.config.as_deref().map(std::path::Path::new)) {
        Ok(c) => c,
        Err(e) => return refus(&e),
    };
    let mut o = o;
    if args.iter().all(|a| a != "--lang") && std::env::var("RIMWALL_LANG").is_err() {
        if let Some(l) = c.lang.as_deref().and_then(Lang::depuis) {
            o.lang = l;
        }
    }
    match verbe.as_str() {
        "aide" => {
            print!("{}", aide(o.lang));
            code::OK
        }
        "" => {
            eprintln!("rimwall : aucun verbe indiqué\n\n{}", aide(o.lang));
            code::USAGE
        }
        "version" => {
            println!("rimwall {VERSION} ({})", crate::service::COMMIT);
            code::OK
        }
        "sonde" | "scan" => cmd_sonde(&o, &c, false),
        "enceintes" => cmd_sonde(&o, &c, true),
        "rules" => cmd_rules(&o),
        "explain" => cmd_explain(&o),
        "report" => cmd_report(&o),
        "schema" => {
            print!("{}", crate::rapport::SCHEMA);
            code::OK
        }
        "doctor" => cmd_doctor(&o, &c),
        "init" => cmd_init(&o),
        "tour" => cmd_tour(&o),
        "describe" => cmd_describe(),
        "mcp" => {
            let p = match perimetre(&o, &c) {
                Ok(p) => p,
                Err(e) => return refus(&e),
            };
            let stdin = std::io::stdin();
            crate::mcp::servir(&p, o.lang, &mut stdin.lock(), &mut std::io::stdout().lock())
        }
        "a2a" => {
            let p = match perimetre(&o, &c) {
                Ok(p) => p,
                Err(e) => return refus(&e),
            };
            let addr = o.listen.clone().unwrap_or_else(|| "127.0.0.1:8765".into());
            match crate::a2a::servir(&addr, &p, o.lang) {
                Ok(()) => code::OK,
                Err(e) if e.starts_with("refus") => {
                    eprintln!("rimwall : {e}");
                    code::REFUS
                }
                Err(e) => {
                    eprintln!("rimwall : {e}");
                    code::EXEC
                }
            }
        }
        autre => refus(&format!(
            "verbe inconnu : {autre} ; verbes : {}",
            VERBES.join(", ")
        )),
    }
}
