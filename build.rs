// SPDX-License-Identifier: Apache-2.0
// Embarque les jeux enregistrés (`fixtures/*/`) dans le binaire : une seule source de vérité pour les tests, `tour` et `--fixture`.
use std::{env, fs, path::Path};

fn visite(dir: &Path, racine: &Path, sortie: &mut Vec<(String, String)>) {
    let mut entrees: Vec<_> = fs::read_dir(dir).unwrap().flatten().collect();
    entrees.sort_by_key(|e| e.file_name());
    for e in entrees {
        let p = e.path();
        if p.is_dir() {
            visite(&p, racine, sortie);
        } else if p.file_name().is_some_and(|n| n != "PROVENANCE.md") {
            let rel = format!("/{}", p.strip_prefix(racine).unwrap().to_string_lossy());
            sortie.push((rel, fs::read_to_string(&p).unwrap()));
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=fixtures");
    let mut src = String::from("/// Jeux embarqués : (nom, [(chemin absolu, contenu)]).\npub const DEMO: &[(&str, &[(&str, &str)])] = &[\n");
    let mut noms: Vec<_> = fs::read_dir("fixtures")
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .collect();
    noms.sort_by_key(|e| e.file_name());
    for n in noms {
        let mut fichiers = vec![];
        visite(&n.path(), &n.path(), &mut fichiers);
        src.push_str(&format!("    ({:?}, &[\n", n.file_name().to_string_lossy()));
        for (c, v) in fichiers {
            src.push_str(&format!("        ({c:?}, {v:?}),\n"));
        }
        src.push_str("    ]),\n");
    }
    src.push_str("];\n");
    fs::write(
        Path::new(&env::var("OUT_DIR").unwrap()).join("demo.rs"),
        src,
    )
    .unwrap();
}
