// SPDX-License-Identifier: Apache-2.0
//! Le garde impose la liste blanche : tout chemin hors liste est refusé AVANT toute lecture.
use rimwall::garde::{autorise, Refus};

#[test]
fn chemins_de_la_liste_blanche_acceptes() {
    for p in [
        "/proc/self/cgroup",
        "/proc/meminfo",
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/user.slice/user-1000.slice/memory.max",
    ] {
        assert_eq!(autorise(p), Ok(()), "{p} devrait être autorisé");
    }
}

#[test]
fn chemins_hors_liste_refuses() {
    for p in [
        "/etc/passwd",
        "/etc/shadow",
        "/home/u/.ssh/id_rsa",
        "/proc/1/environ",
        "/proc/self/environ",
        "/sys/kernel/debug/x",
        "/",
    ] {
        assert!(
            matches!(autorise(p), Err(Refus::HorsListe(_))),
            "{p} devrait être refusé hors liste"
        );
    }
}

#[test]
fn remontee_et_formes_piegees_refusees() {
    for p in [
        "/sys/fs/cgroup/../../etc/passwd",
        "/proc/self/cgroup/../environ",
        "relatif/chemin",
        "",
        "/sys/fs/cgroup/a\0b",
        "/sys/fs/cgroupevil/x",
        "/proc/meminfo2",
    ] {
        assert!(autorise(p).is_err(), "{p:?} devrait être refusé");
    }
}
