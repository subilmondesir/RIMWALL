// SPDX-License-Identifier: Apache-2.0
//! RIMWALL — sonde de confinement en lecture seule.
//! Modules : `garde` (liste blanche de chemins), `racine` (lecture sur la machine ou sur une racine simulée), `verdict` (fiable · illisible · absent).
pub mod a2a;
pub mod analyse;
pub mod cli;
pub mod config;
pub mod enceinte;
pub mod garde;
pub mod horloge;
pub mod journal;
pub mod json;
pub mod mcp;
pub mod racine;
pub mod rapport;
pub mod regles;
pub mod scene;
pub mod service;
pub mod sha256;
pub mod verdict;
