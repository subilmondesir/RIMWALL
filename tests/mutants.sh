#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Mutants : chaque mutation doit faire ÉCHOUER la suite ; sinon le test ne prouve rien. Travaille sur une copie jetable (le dépôt n'est jamais modifié).
# Une mutation qui fait bloquer la suite (ex. écoute hors boucle locale acceptée) est tuée par le délai.
set -u
ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; T="$(mktemp -d)"; trap 'find "$T" -delete' EXIT
# RUST_ENV : fichier facultatif à sourcer pour trouver la chaîne Rust (sinon « cargo » doit être dans le PATH)
[ -n "${RUST_ENV:-}" ] && [ -f "$RUST_ENV" ] && . "$RUST_ENV"
cp -r "$ICI/Cargo.toml" "$ICI/build.rs" "$ICI/report.schema.json" "$ICI/src" "$ICI/tests" "$ICI/fixtures" "$T/"; cd "$T" || exit 1
export CARGO_TARGET_DIR="${MUTANTS_TARGET:-$T/cible}"
base() { timeout 600 cargo test --offline >/dev/null 2>&1; }
base || { echo "ROUGE : la suite n'est pas verte avant mutation"; exit 1; }
tues=0; vivants=0
mutant() { # <nom> <fichier> <sed>
  cp "src/$2" "$T/orig"; sed -i "$3" "src/$2"
  if cmp -s "src/$2" "$T/orig"; then echo "  [?] $1 : mutation sans effet (motif introuvable)"; vivants=$((vivants+1))
  elif timeout 120 cargo test --offline >/dev/null 2>&1; then echo "  [✗] $1 : SURVIT"; vivants=$((vivants+1)); else echo "  [✓] $1 : tué"; tues=$((tues+1)); fi
  cp "$T/orig" "src/$2"
}
mutant "illisible ignoré (un refus devient « pas de limite »)" verdict.rs 's/^        if refusees > 0 {/        if false {/'
mutant "garde par préfixe de texte (cgroupevil passe)" garde.rs 's/c.len() >= base.len() \&\& c\[..base.len()\] == base\[..\]/chemin.starts_with(a)/'
mutant "remontée « .. » acceptée" garde.rs 's/if c.iter().any(|x| \*x == ".." || \*x == ".") {/if false {/'
mutant "le garde ne s'applique plus avant la lecture" racine.rs 's/^        autorise(chemin)?;/        let _ = autorise(chemin);/'
mutant "mémoire de l'hôte jamais comparée à la limite" verdict.rs 's/if t.saturating_mul(1024) > \*l =>/if false =>/'
mutant "« absent » n'est plus signalé" regles.rs 's/Etat::Absent if a.cgroup != "absent" =>/Etat::Absent if false =>/'
mutant "sceau jamais refusé" rapport.rs 's/if calcule == sceau {/if true {/'
mutant "profondeur JSON non bornée" json.rs 's/if prof > PROFONDEUR_MAX {/if false {/'
mutant "écoute hors boucle locale acceptée" a2a.rs 's/\.ip()\.is_loopback()/.ip().is_loopback() || true/g'
mutant "en-tête Host jamais contrôlé (DNS rebinding)" a2a.rs 's/"host" => hote = Some(v.trim().to_string()),/"host" => {}/'
mutant "en-tête Origin jamais contrôlé" a2a.rs 's/"origin" => origine = Some(v.trim().to_string()),/"origin" => {}/'
mutant "nom d'hôte comparé par préfixe (127.0.0.1.evil.example passe)" a2a.rs 's/nom == "localhost" || nom == "127.0.0.1"/nom.starts_with("localhost") || nom.starts_with("127.0.0.1")/'
mutant "délai total d'une connexion jamais épuisé" a2a.rs 's/DELAI_TOTAL.checked_sub(debut.elapsed())/DELAI_TOTAL.checked_sub(Duration::ZERO)/'
mutant "plafond de connexions simultanées levé" a2a.rs 's/>= MAX_CONNEXIONS {/>= usize::MAX {/'
mutant "jeton jamais refusé" a2a.rs 's/^fn egal_en_temps_constant(a: &\[u8\], b: &\[u8\]) -> bool {$/&\n    return true;/'
mutant "un outil MCP n'est plus en lecture seule" mcp.rs 's/("readOnlyHint", Json::Bool(true)),/("readOnlyHint", Json::Bool(false)),/'
mutant "résultat partiel non signalé (code 5)" service.rs 's/if r.partiel {/if false {/'
mutant "valeur absurde de configuration acceptée" config.rs 's/if !matches!(v.as_str(), "text" | "json") {/if false {/'
mutant "init écrase un fichier existant" cli.rs 's/\.create_new(true)/.create(true).truncate(true)/'
mutant "étiquette de sécurité illisible passée sous silence" enceinte.rs 's/Lecture::Refusee(cause) => non_lus.push(NonLu {/Lecture::Refusee(cause) => drop(NonLu {/'
mutant "journal d'appels lisible par tous" journal.rs 's/\.mode(0o600)/.mode(0o644)/'
echo; echo "$tues mutant(s) tué(s), $vivants vivant(s)"; [ "$vivants" -eq 0 ] && echo "VERT — les tests de RIMWALL tuent leurs mutants" || { echo "ROUGE"; exit 1; }
