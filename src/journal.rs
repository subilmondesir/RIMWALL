// SPDX-License-Identifier: Apache-2.0
//! Journal d'appels des surfaces d'agent : ajout seul, droits 0600, JAMAIS de valeur lue (ni chemin, ni message) — seulement qui, quoi, résultat, empreinte.
use crate::json::Json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

pub struct Journal {
    chemin: Option<PathBuf>,
}

impl Journal {
    pub fn ouvrir() -> Journal {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")));
        Journal {
            chemin: base.map(|b| b.join("rimwall/calls.jsonl")),
        }
    }

    pub fn noter(
        &self,
        surface: &str,
        outil: &str,
        ok: bool,
        code: i32,
        sha256: &str,
        duree_ms: u128,
    ) {
        let Some(p) = &self.chemin else { return };
        if let Some(d) = p.parent() {
            let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(d);
        }
        let ligne = Json::obj(vec![
            ("time", Json::Int(crate::horloge::secondes() as i64)),
            ("surface", Json::s(surface)),
            ("tool", Json::s(outil)),
            ("ok", Json::Bool(ok)),
            ("code", Json::Int(code as i64)),
            ("sha256", Json::s(sha256)),
            ("duration_ms", Json::Int(duree_ms as i64)),
        ])
        .compact();
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(p)
        {
            let _ = writeln!(f, "{ligne}");
        }
    }
}
