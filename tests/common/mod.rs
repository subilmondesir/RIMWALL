// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]
use std::process::{Command, Stdio};

pub const BIN: &str = env!("CARGO_BIN_EXE_rimwall");

pub struct Sortie {
    pub out: String,
    pub err: String,
    pub code: i32,
}

/// Lance le binaire dans un environnement propre (HOME jetable, rien d'hérité).
pub fn lancer(home: &std::path::Path, args: &[&str], env: &[(&str, &str)]) -> Sortie {
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("HOME", home)
        .env("PATH", "/nonexistent")
        .args(args)
        .stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().expect("lancement");
    Sortie {
        out: String::from_utf8_lossy(&o.stdout).into(),
        err: String::from_utf8_lossy(&o.stderr).into(),
        code: o.status.code().unwrap_or(-1),
    }
}

pub fn home() -> std::path::PathBuf {
    let n = format!(
        "{}/rimwall-test-{}-{}",
        std::env::temp_dir().display(),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    std::fs::create_dir_all(&n).unwrap();
    n.into()
}
