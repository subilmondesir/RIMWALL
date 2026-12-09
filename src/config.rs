// SPDX-License-Identifier: Apache-2.0
//! Fichier de configuration `~/.rimwall.conf` : lignes `clé = valeur`, `#` pour commenter. Priorité : option > fichier. Toute valeur absurde est REFUSÉE avec sa cause.
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Config {
    pub format: Option<String>,
    pub lang: Option<String>,
    pub root: Option<String>,
}

pub fn chemin_defaut() -> Option<PathBuf> {
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".rimwall.conf"))
}

pub fn analyser(texte: &str) -> Result<Config, String> {
    let mut c = Config::default();
    for (n, l) in texte.lines().enumerate() {
        let l = l.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| format!("ligne {} : « clé = valeur » attendu", n + 1))?;
        let (k, v) = (k.trim(), v.trim().trim_matches('"').to_string());
        match k {
            "format" => {
                if !matches!(v.as_str(), "text" | "json") {
                    return Err(format!(
                        "ligne {} : format « {v} » invalide (text ou json)",
                        n + 1
                    ));
                }
                c.format = Some(v);
            }
            "lang" => {
                if !matches!(v.as_str(), "fr" | "en") {
                    return Err(format!(
                        "ligne {} : lang « {v} » invalide (fr ou en)",
                        n + 1
                    ));
                }
                c.lang = Some(v);
            }
            "root" => c.root = Some(v),
            _ => {
                return Err(format!(
                    "ligne {} : clé inconnue « {k} » (format, lang, root)",
                    n + 1
                ))
            }
        }
    }
    Ok(c)
}

/// Charge la configuration : un fichier désigné explicitement doit exister ; le fichier par défaut peut être absent.
pub fn charger(explicite: Option<&Path>) -> Result<Config, String> {
    match explicite {
        Some(p) => analyser(
            &std::fs::read_to_string(p)
                .map_err(|e| format!("configuration illisible : {} : {e}", p.display()))?,
        ),
        None => match chemin_defaut() {
            Some(p) if p.exists() => analyser(
                &std::fs::read_to_string(&p)
                    .map_err(|e| format!("configuration illisible : {} : {e}", p.display()))?,
            )
            .map_err(|e| format!("{} : {e}", p.display())),
            _ => Ok(Config::default()),
        },
    }
}

pub const MODELE: &str = "# Configuration de RIMWALL — générée par « rimwall init ». Une option de la ligne de commande l'emporte sur ce fichier.\nformat = text   # text | json\nlang = fr       # fr | en\n# root = /chemin/d/une/racine/simulee   # analyser un dossier enregistré au lieu de la machine\n";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lit_et_refuse() {
        assert_eq!(
            analyser("format = json\nlang=en # x\n").unwrap(),
            Config {
                format: Some("json".into()),
                lang: Some("en".into()),
                root: None
            }
        );
        for t in [
            "format = xml",
            "inconnue = 1",
            "pas de signe egal",
            "lang = de",
        ] {
            assert!(analyser(t).is_err(), "{t}");
        }
        assert!(analyser(MODELE).is_ok());
    }
}
