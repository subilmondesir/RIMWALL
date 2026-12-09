// SPDX-License-Identifier: Apache-2.0
//! Mise en scène du terminal : logo, progression, sceau. RÈGLE : tout va sur STDERR, et seulement sur un terminal ; `stdout` ne porte jamais que la donnée.
//! Dégradation propre : hors terminal → rien ; `NO_COLOR`, `TERM=dumb` ou moins de 72 colonnes → texte brut, sans ANSI.
use std::io::{IsTerminal, Write};

/// Logotype (constante de référence : un test d'égalité la garde).
pub const LOGO: &str = "▥  R I M W A L L";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Plain,
    Color,
}

// Une couleur = un sens : bleu = information, sauge = sceau vérifié.
const SAUGE: &str = "\x1b[38;2;111;154;107m";
const BLEU: &str = "\x1b[38;2;0;104;189m";
const RAZ: &str = "\x1b[0m";

pub struct Scene {
    pub mode: Mode,
}

impl Scene {
    pub fn detecter(sans_couleur: bool) -> Scene {
        Scene {
            mode: Self::mode(
                std::io::stderr().is_terminal(),
                sans_couleur,
                std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty()),
                std::env::var("TERM").ok().as_deref(),
                std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok()),
            ),
        }
    }

    /// Choix du mode, isolé pour être testé sans terminal.
    pub fn mode(
        terminal: bool,
        sans_couleur: bool,
        no_color: bool,
        term: Option<&str>,
        colonnes: Option<u32>,
    ) -> Mode {
        if !terminal {
            return Mode::Off;
        }
        if sans_couleur || no_color || term == Some("dumb") || colonnes.is_some_and(|c| c < 72) {
            Mode::Plain
        } else {
            Mode::Color
        }
    }

    fn peint(&self, c: &str, t: &str) -> String {
        if self.mode == Mode::Color {
            format!("{c}{t}{RAZ}")
        } else {
            t.to_string()
        }
    }
    fn ecrit(&self, t: String) {
        if self.mode != Mode::Off {
            let _ = writeln!(std::io::stderr(), "{t}");
        }
    }

    pub fn banniere(&self, version: &str, devise: &str) {
        self.ecrit(format!(
            "{}  {}\n   {}",
            self.peint(BLEU, LOGO),
            self.peint(BLEU, &format!("v{version}")),
            devise
        ));
    }
    pub fn etape(&self, n: usize, total: usize, texte: &str) {
        self.ecrit(format!("{} {n}/{total} {texte}", self.peint(BLEU, "▸")));
    }
    pub fn sceau(&self, sha: &str) {
        self.ecrit(format!(
            "{} sha256 {}…",
            self.peint(SAUGE, "◆"),
            &sha[..16.min(sha.len())]
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn logo_de_reference() {
        assert_eq!(LOGO, "▥  R I M W A L L");
    }
    #[test]
    fn degradation_propre() {
        assert_eq!(
            Scene::mode(false, false, false, Some("xterm"), Some(120)),
            Mode::Off
        );
        assert_eq!(
            Scene::mode(true, false, false, Some("xterm"), Some(120)),
            Mode::Color
        );
        assert_eq!(
            Scene::mode(true, true, false, Some("xterm"), Some(120)),
            Mode::Plain
        );
        assert_eq!(
            Scene::mode(true, false, true, Some("xterm"), Some(120)),
            Mode::Plain
        );
        assert_eq!(
            Scene::mode(true, false, false, Some("dumb"), Some(120)),
            Mode::Plain
        );
        assert_eq!(
            Scene::mode(true, false, false, Some("xterm"), Some(71)),
            Mode::Plain
        );
    }
}
