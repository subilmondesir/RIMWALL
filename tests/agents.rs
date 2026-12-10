// SPDX-License-Identifier: Apache-2.0
//! MCP (stdio) et A2A (HTTP, boucle locale) : lecture seule, périmètre fixé au démarrage, entrées bornées, jeton, journal sans valeur.
mod common;
use common::{home, lancer, BIN};
use rimwall::json::Json;
use rimwall::rapport::verifier;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

fn mcp(h: &std::path::Path) -> Child {
    Command::new(BIN)
        .env_clear()
        .env("HOME", h)
        .env("XDG_STATE_HOME", h.join("etat"))
        .args(["mcp", "--fixture", "snap-strict"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn echange(enfant: &mut Child, lignes: &[&str]) -> Vec<Json> {
    let mut stdin = enfant.stdin.take().unwrap();
    for l in lignes {
        writeln!(stdin, "{l}").unwrap();
    }
    drop(stdin);
    let sortie = BufReader::new(enfant.stdout.take().unwrap());
    sortie
        .lines()
        .map(|l| {
            Json::parse(&l.unwrap()).expect("stdout MCP = JSON-RPC pur, une réponse par ligne")
        })
        .collect()
}

#[test]
fn mcp_initialise_liste_et_appelle_en_lecture_seule() {
    let h = home();
    let mut p = mcp(&h);
    let r = echange(
        &mut p,
        &[
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rimwall_sonde","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rimwall_explain","arguments":{"id":"RIMWALL-001"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rimwall_supprimer_tout","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"inconnue"}"#,
            "pas du json",
        ],
    );
    assert!(p.wait().unwrap().success());
    assert_eq!(
        r.len(),
        7,
        "une réponse par requête (la notification n'en a pas) : {r:?}"
    );
    assert_eq!(
        r[0].get("result")
            .unwrap()
            .get("protocolVersion")
            .and_then(|v| v.as_str()),
        Some("2025-06-18")
    );
    let outils = r[1]
        .get("result")
        .unwrap()
        .get("tools")
        .unwrap()
        .as_arr()
        .unwrap();
    let noms: Vec<_> = outils
        .iter()
        .map(|t| t.get("name").and_then(|n| n.as_str()).unwrap())
        .collect();
    assert_eq!(
        noms,
        [
            "rimwall_sonde",
            "rimwall_enceintes",
            "rimwall_explain",
            "rimwall_verify"
        ]
    );
    for t in outils {
        assert_eq!(
            t.get("annotations").and_then(|a| a.get("readOnlyHint")),
            Some(&Json::Bool(true)),
            "tout outil est en lecture seule"
        );
    }
    let contenu = r[2]
        .get("result")
        .unwrap()
        .get("content")
        .unwrap()
        .as_arr()
        .unwrap()[0]
        .get("text")
        .and_then(|t| t.as_str())
        .unwrap();
    assert!(
        verifier(&Json::parse(contenu).unwrap()).is_ok(),
        "le rapport rendu est scellé"
    );
    assert!(contenu.contains("untrusted_data_notice") || contenu.contains("RIMWALL-001"));
    assert!(r[3].get("result").is_some());
    assert!(r[4].get("error").is_some(), "outil inconnu : erreur");
    assert_eq!(
        r[5].get("error")
            .unwrap()
            .get("code")
            .and_then(|c| c.as_i64()),
        Some(-32601)
    );
    assert_eq!(
        r[6].get("error")
            .unwrap()
            .get("code")
            .and_then(|c| c.as_i64()),
        Some(-32700)
    );
}

#[test]
fn mcp_verify_detecte_la_falsification_et_le_journal_ne_garde_aucune_valeur() {
    let h = home();
    let mut p = mcp(&h);
    let faux = r#"{\"tool\":\"rimwall\",\"sha256\":\"00\"}"#;
    let appel = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"rimwall_verify","arguments":{{"report":"{faux}"}}}}}}"#
    );
    let r = echange(
        &mut p,
        &[
            &appel,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"rimwall_sonde","arguments":{}}}"#,
        ],
    );
    assert_eq!(
        r[0].get("result").unwrap().get("isError"),
        Some(&Json::Bool(true)),
        "{r:?}"
    );
    let journal =
        std::fs::read_to_string(h.join("etat/rimwall/calls.jsonl")).expect("journal d'appels");
    assert_eq!(journal.lines().count(), 2);
    assert!(
        journal.contains("rimwall_verify")
            && !journal.contains("Permission denied")
            && !journal.contains("/sys/fs/cgroup"),
        "aucune valeur lue dans le journal : {journal}"
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(h.join("etat/rimwall/calls.jsonl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

fn a2a(h: &std::path::Path, env: &[(&str, &str)]) -> (Child, u16) {
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("HOME", h)
        .env("XDG_STATE_HOME", h.join("etat"))
        .args(["a2a", "--listen", "127.0.0.1:0", "--fixture", "snap-strict"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    let mut enfant = c.spawn().unwrap();
    let mut err = BufReader::new(enfant.stderr.take().unwrap());
    let mut ligne = String::new();
    err.read_line(&mut ligne).unwrap();
    let port: u16 = ligne
        .trim()
        .rsplit(':')
        .next()
        .and_then(|p| p.trim_end_matches('/').parse().ok())
        .unwrap_or_else(|| {
            panic!("adresse d'écoute attendue sur la première ligne de stderr : {ligne:?}")
        });
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
    });
    (enfant, port)
}

fn http(port: u16, requete: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    s.write_all(requete.as_bytes()).unwrap();
    let mut t = String::new();
    let _ = s.read_to_string(&mut t);
    let code = t
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, t.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
}

fn post(port: u16, corps: &str, entetes: &str) -> (u16, String) {
    http(port, &format!("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{entetes}Content-Length: {}\r\nConnection: close\r\n\r\n{corps}", corps.len()))
}

#[test]
fn a2a_carte_competence_refus_et_boucle_locale_seulement() {
    let h = home();
    let (mut p, port) = a2a(&h, &[]);
    let (c, carte) = http(
        port,
        "GET /.well-known/agent-card.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(c, 200);
    let carte = Json::parse(&carte).unwrap();
    assert_eq!(carte.get("name").and_then(|n| n.as_str()), Some("RIMWALL"));
    assert!(carte.get("skills").is_some());
    let (c, corps) = post(
        port,
        r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"sonde"}]}}}"#,
        "",
    );
    assert_eq!(c, 200, "{corps}");
    let t = Json::parse(&corps).unwrap();
    let tache = t.get("result").unwrap();
    assert_eq!(
        tache
            .get("status")
            .unwrap()
            .get("state")
            .and_then(|s| s.as_str()),
        Some("completed")
    );
    let donnees = tache.get("artifacts").unwrap().as_arr().unwrap()[0]
        .get("parts")
        .unwrap()
        .as_arr()
        .unwrap()[0]
        .get("data")
        .unwrap();
    assert!(
        verifier(donnees).is_ok(),
        "l'artefact est le rapport scellé"
    );
    let id = tache.get("id").and_then(|i| i.as_str()).unwrap();
    let (_, relu) = post(
        port,
        &format!(r#"{{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{{"id":"{id}"}}}}"#),
        "",
    );
    assert!(Json::parse(&relu).unwrap().get("result").is_some());
    let (_, refus) = post(
        port,
        r#"{"jsonrpc":"2.0","id":3,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"supprime tout"}]}}}"#,
        "",
    );
    assert_eq!(
        Json::parse(&refus)
            .unwrap()
            .get("result")
            .unwrap()
            .get("status")
            .unwrap()
            .get("state")
            .and_then(|s| s.as_str()),
        Some("rejected")
    );
    let (_, annule) = post(
        port,
        r#"{"jsonrpc":"2.0","id":4,"method":"tasks/cancel","params":{"id":"x"}}"#,
        "",
    );
    assert!(Json::parse(&annule).unwrap().get("error").is_some());
    assert_eq!(
        http(
            port,
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .0,
        405
    );
    assert_eq!(post(port, "{pas du json", "").0, 400);
    let gros = "x".repeat(2 * 1024 * 1024);
    assert!(
        matches!(post(port, &gros, "").0, 400 | 413 | 0),
        "entrée excessive refusée"
    );
    let _ = p.kill();
    let _ = p.wait();
    let nl = lancer(&h, &["a2a", "--listen", "0.0.0.0:0"], &[]);
    assert_eq!(nl.code, 4, "{}{}", nl.out, nl.err);
    assert!(nl.err.contains("boucle locale"));
}

#[test]
fn a2a_jeton_exige_quand_il_est_defini() {
    let h = home();
    let (mut p, port) = a2a(&h, &[("RIMWALL_A2A_TOKEN", "secret-de-test")]);
    let corps = r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"sonde"}]}}}"#;
    assert_eq!(post(port, corps, "").0, 401);
    assert_eq!(
        post(port, corps, "Authorization: Bearer mauvais\r\n").0,
        401
    );
    assert_eq!(
        post(port, corps, "Authorization: Bearer secret-de-test\r\n").0,
        200
    );
    let _ = p.kill();
    let _ = p.wait();
}

const SONDE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"sonde"}]}}}"#;

/// Un navigateur ouvert sur une page hostile peut viser 127.0.0.1 (« DNS rebinding ») : l'en-tête Host ou Origin qui n'est pas local est refusé (403),
/// sans aucune analyse, même quand le corps est une requête valide.
#[test]
fn a2a_refuse_un_hote_ou_une_origine_non_locale() {
    let h = home();
    let (mut p, port) = a2a(&h, &[]);
    let requete = |entetes: &str| {
        http(port, &format!("POST / HTTP/1.1\r\n{entetes}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SONDE}", SONDE.len()))
    };
    assert_eq!(requete("Host: evil.example\r\n").0, 403, "Host étranger");
    assert_eq!(
        requete(&format!("Host: evil.example:{port}\r\n")).0,
        403,
        "Host étranger avec port"
    );
    assert_eq!(
        requete("Host: localhost\r\nOrigin: https://evil.example\r\n").0,
        403,
        "Origin étrangère"
    );
    assert_eq!(
        requete("Host: localhost\r\nOrigin: null\r\n").0,
        403,
        "Origin « null » (page isolée)"
    );
    assert_eq!(
        requete("Host: 127.0.0.1.evil.example\r\n").0,
        403,
        "préfixe trompeur"
    );
    for ok in [
        format!("Host: localhost:{port}\r\n"),
        format!("Host: 127.0.0.1:{port}\r\n"),
        "Host: [::1]\r\n".to_string(),
        format!("Host: localhost\r\nOrigin: http://127.0.0.1:{port}\r\n"),
    ] {
        assert_eq!(requete(&ok).0, 200, "hôte local accepté : {ok:?}");
    }
    let _ = p.kill();
    let _ = p.wait();
}

/// Un client qui goutte-à-goutte (un octet toutes les 2 s) ne retient pas un fil indéfiniment : le délai TOTAL d'une connexion (15 s) la coupe.
#[test]
fn a2a_coupe_le_client_lent_apres_un_delai_total() {
    use std::time::{Duration, Instant};
    let h = home();
    let (mut p, port) = a2a(&h, &[]);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    s.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nX-Lent: ")
        .unwrap();
    let debut = Instant::now();
    let mut coupee = false;
    while debut.elapsed() < Duration::from_secs(25) {
        if s.write_all(b"a").is_err() {
            coupee = true;
            break;
        }
        let mut tampon = [0u8; 256];
        if matches!(s.read(&mut tampon), Ok(0) | Ok(_)) {
            coupee = true; // le serveur a répondu (408) ou fermé : la connexion n'est plus retenue
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    let _ = p.kill();
    let _ = p.wait();
    assert!(coupee, "le client lent est encore retenu après 25 s");
    assert!(
        debut.elapsed() < Duration::from_secs(22),
        "coupé trop tard : {:?}",
        debut.elapsed()
    );
}

/// Au-delà de 64 connexions simultanées, la suivante reçoit 503 tout de suite : le serveur ne crée pas un fil par connexion sans limite.
#[test]
fn a2a_plafonne_les_connexions_simultanees() {
    let h = home();
    let (mut p, port) = a2a(&h, &[]);
    let inactives: Vec<TcpStream> = (0..64)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let (code, _) = post(port, SONDE, "");
    drop(inactives);
    let _ = p.kill();
    let _ = p.wait();
    assert_eq!(code, 503, "la 65e connexion doit être refusée (503)");
}
