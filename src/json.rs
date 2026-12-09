// SPDX-License-Identifier: Apache-2.0
//! JSON minimal, bibliothèque standard seule : analyse stricte et bornée (profondeur, taille), sérialisation compacte déterministe.
//! L'ordre des clés d'un objet est CELUI D'INSERTION : c'est ce qui rend le sceau du rapport reproductible.
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

const PROFONDEUR_MAX: usize = 32;

impl Json {
    pub fn obj(paires: Vec<(&str, Json)>) -> Json {
        Json::Obj(
            paires
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }
    pub fn s(t: impl Into<String>) -> Json {
        Json::Str(t.into())
    }
    pub fn get(&self, cle: &str) -> Option<&Json> {
        if let Json::Obj(v) = self {
            v.iter().find(|(k, _)| k == cle).map(|(_, v)| v)
        } else {
            None
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        if let Json::Str(s) = self {
            Some(s)
        } else {
            None
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        if let Json::Int(i) = self {
            Some(*i)
        } else {
            None
        }
    }
    pub fn as_arr(&self) -> Option<&[Json]> {
        if let Json::Arr(a) = self {
            Some(a)
        } else {
            None
        }
    }

    /// Sérialisation compacte (`:` et `,` sans espace).
    pub fn compact(&self) -> String {
        let mut s = String::new();
        self.ecrire(&mut s, None, 0);
        s
    }
    /// Sérialisation indentée de deux espaces.
    pub fn joli(&self) -> String {
        let mut s = String::new();
        self.ecrire(&mut s, Some(2), 0);
        s.push('\n');
        s
    }

    fn ecrire(&self, o: &mut String, indent: Option<usize>, niveau: usize) {
        let saut = |o: &mut String, n: usize| {
            if let Some(i) = indent {
                o.push('\n');
                o.push_str(&" ".repeat(i * n));
            }
        };
        match self {
            Json::Null => o.push_str("null"),
            Json::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
            Json::Int(i) => {
                let _ = write!(o, "{i}");
            }
            Json::Num(n) => {
                if n.is_finite() {
                    let _ = write!(o, "{n}");
                } else {
                    o.push_str("null");
                }
            }
            Json::Str(t) => echappe(t, o),
            Json::Arr(a) => {
                if a.is_empty() {
                    o.push_str("[]");
                    return;
                }
                o.push('[');
                for (k, v) in a.iter().enumerate() {
                    if k > 0 {
                        o.push(',');
                    }
                    saut(o, niveau + 1);
                    v.ecrire(o, indent, niveau + 1);
                }
                saut(o, niveau);
                o.push(']');
            }
            Json::Obj(m) => {
                if m.is_empty() {
                    o.push_str("{}");
                    return;
                }
                o.push('{');
                for (k, (c, v)) in m.iter().enumerate() {
                    if k > 0 {
                        o.push(',');
                    }
                    saut(o, niveau + 1);
                    echappe(c, o);
                    o.push(':');
                    if indent.is_some() {
                        o.push(' ');
                    }
                    v.ecrire(o, indent, niveau + 1);
                }
                saut(o, niveau);
                o.push('}');
            }
        }
    }

    /// Analyse stricte d'un document complet ; refuse le texte résiduel, la profondeur excessive et les entrées trop grandes.
    pub fn parse(texte: &str) -> Result<Json, String> {
        if texte.len() > 4 * 1024 * 1024 {
            return Err("document trop grand".into());
        }
        let mut p = Parseur {
            b: texte.as_bytes(),
            i: 0,
        };
        p.blancs();
        let v = p.valeur(0)?;
        p.blancs();
        if p.i != p.b.len() {
            return Err(format!("texte résiduel à l'octet {}", p.i));
        }
        Ok(v)
    }
}

fn echappe(t: &str, o: &mut String) {
    o.push('"');
    for c in t.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
}

struct Parseur<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parseur<'_> {
    fn blancs(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn attend(&mut self, c: u8) -> Result<(), String> {
        if self.peek() == Some(c) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("« {} » attendu à l'octet {}", c as char, self.i))
        }
    }
    fn mot(&mut self, m: &str, v: Json) -> Result<Json, String> {
        if self.b[self.i..].starts_with(m.as_bytes()) {
            self.i += m.len();
            Ok(v)
        } else {
            Err(format!("jeton invalide à l'octet {}", self.i))
        }
    }
    fn valeur(&mut self, prof: usize) -> Result<Json, String> {
        if prof > PROFONDEUR_MAX {
            return Err("profondeur excessive".into());
        }
        match self.peek().ok_or("fin inattendue")? {
            b'n' => self.mot("null", Json::Null),
            b't' => self.mot("true", Json::Bool(true)),
            b'f' => self.mot("false", Json::Bool(false)),
            b'"' => Ok(Json::Str(self.chaine()?)),
            b'[' => {
                self.i += 1;
                let mut v = vec![];
                self.blancs();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Json::Arr(v));
                }
                loop {
                    self.blancs();
                    v.push(self.valeur(prof + 1)?);
                    self.blancs();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Arr(v));
                        }
                        _ => return Err(format!("« , » ou « ] » attendu à l'octet {}", self.i)),
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut m: Vec<(String, Json)> = vec![];
                self.blancs();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Json::Obj(m));
                }
                loop {
                    self.blancs();
                    if self.peek() != Some(b'"') {
                        return Err(format!("clé attendue à l'octet {}", self.i));
                    }
                    let k = self.chaine()?;
                    self.blancs();
                    self.attend(b':')?;
                    self.blancs();
                    let v = self.valeur(prof + 1)?;
                    m.push((k, v));
                    self.blancs();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Obj(m));
                        }
                        _ => return Err(format!("« , » ou « }} » attendu à l'octet {}", self.i)),
                    }
                }
            }
            b'-' | b'0'..=b'9' => self.nombre(),
            c => Err(format!(
                "caractère inattendu « {} » à l'octet {}",
                c as char, self.i
            )),
        }
    }
    fn nombre(&mut self) -> Result<Json, String> {
        let d = self.i;
        while self.i < self.b.len()
            && matches!(
                self.b[self.i],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.i += 1;
        }
        let t = std::str::from_utf8(&self.b[d..self.i]).map_err(|e| e.to_string())?;
        if let Ok(i) = t.parse::<i64>() {
            return Ok(Json::Int(i));
        }
        t.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| format!("nombre invalide « {t} »"))
    }
    fn chaine(&mut self) -> Result<String, String> {
        self.attend(b'"')?;
        let mut o = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or("chaîne non terminée")?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(o).map_err(|_| "UTF-8 invalide".to_string()),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("échappement incomplet")?;
                    self.i += 1;
                    match e {
                        b'"' => o.push(b'"'),
                        b'\\' => o.push(b'\\'),
                        b'/' => o.push(b'/'),
                        b'n' => o.push(b'\n'),
                        b'r' => o.push(b'\r'),
                        b't' => o.push(b'\t'),
                        b'b' => o.push(8),
                        b'f' => o.push(12),
                        b'u' => {
                            let h = self.b.get(self.i..self.i + 4).ok_or("\\u incomplet")?;
                            self.i += 4;
                            let n = u32::from_str_radix(
                                std::str::from_utf8(h).map_err(|e| e.to_string())?,
                                16,
                            )
                            .map_err(|_| "\\u invalide")?;
                            let ch = char::from_u32(n).unwrap_or('\u{fffd}');
                            let mut t = [0u8; 4];
                            o.extend_from_slice(ch.encode_utf8(&mut t).as_bytes());
                        }
                        _ => return Err("échappement inconnu".into()),
                    }
                }
                c if c < 0x20 => return Err("caractère de contrôle dans une chaîne".into()),
                c => o.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aller_retour_et_ordre_des_cles() {
        let v = Json::obj(vec![
            ("b", Json::Int(1)),
            ("a", Json::arr_s(&["x", "y\n\"z"])),
            ("c", Json::Null),
        ]);
        assert_eq!(
            v.compact(),
            "{\"b\":1,\"a\":[\"x\",\"y\\n\\\"z\"],\"c\":null}"
        );
        assert_eq!(Json::parse(&v.compact()).unwrap(), v);
    }
    #[test]
    fn refus_nets() {
        for t in ["", "{", "[1,]", "{\"a\":1} x", "\"\\q\"", "tru", "{1:2}"] {
            assert!(Json::parse(t).is_err(), "{t:?}");
        }
        assert!(Json::parse(&"[".repeat(100)).is_err());
        // profondeur excessive mais document bien formé : seul le garde de profondeur peut le refuser
        assert!(Json::parse(&format!("{}{}", "[".repeat(100), "]".repeat(100))).is_err());
        assert!(Json::parse(&format!("{}{}", "[".repeat(20), "]".repeat(20))).is_ok());
    }
    impl Json {
        fn arr_s(v: &[&str]) -> Json {
            Json::Arr(v.iter().map(|s| Json::s(*s)).collect())
        }
    }
}
