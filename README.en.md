# RIMWALL

> **Confinement probe — read-only.** · [Français](README.md)

RIMWALL tells you **which enclosure surrounds a process** (cgroups v1 or v2, Snap, Flatpak, container, AppArmor or SELinux profile), **what it is forbidden to read**, and therefore **which measurements — memory, processors, processes — are reliable, unreadable, absent or probably wrong** for it.

📘 **Illustrated getting-started guide (PDF)**: [English](docs/rimwall-getting-started.en.pdf) · [Français](docs/rimwall-prise-en-main.fr.pdf)

**Status: version 0.1.1.** What is said here is **proven by the repository's tests and by a live bench on a virtual machine** (see "Known limits"); what is not is said to be "not proven".

## Why
Software that reads "0 bytes of available memory" because its sandbox denies it access to cgroups is not short of memory: it **cannot read**. Those are different situations, which RIMWALL never confuses:

| Verdict | Meaning |
|---|---|
| **reliable** | the value is read, at every level of the hierarchy |
| **unreadable** | a read is denied: the effective value is **unknown** (not zero); the exact cause is stated |
| **absent** | no limit file exists for this process; neither "zero" nor "unlimited" |
| **probably wrong** | the value read contradicts the enclosure's limit (e.g. `/proc/meminfo` shows the host's memory to a limited container) |

Each verdict **attaches the raw reads** that support it. Founding case, cited as a sourced example: [the Snap package issue](https://github.com/kenvandine/photocraft-snap/issues/3) and [the upstream fix](https://github.com/storytold/photocraft/pull/21893).

## Getting started in 2 minutes (reading nothing from your machine)
```bash
rimwall tour                          # guided tour on a recorded strict Snap, with a "Next step" at every stage
rimwall doctor                        # self-diagnosis of THIS machine, and what to do next
rimwall sonde                         # probe the current process (read-only)
rimwall sonde --fixture conteneur-limite   # the same report on a recording
rimwall rules                         # the 7 rules; "rimwall explain RIMWALL-001": why, remedy, reference
rimwall init                          # proposes a configuration (simulation); "--write" writes ~/.rimwall.conf, never overwriting
```
Five recorded data sets are embedded in the binary: `snap-strict`, `hote-nu`, `conteneur-limite`, `cgroup-v1`, `flatpak` (`rimwall describe` lists them). Verbs keep their French names (`sonde` = probe, `enceintes` = enclosures); messages follow `--lang`.

## Commands
| Command | Role |
|---|---|
| `sonde` | analysis (`--fixture NAME`, `--root DIR`, `-f text\|json`, `-o FILE`, `--fail-on SEVERITY`) |
| `enceintes` | what is detected (Snap, Flatpak, container, AppArmor, SELinux; cgroup version) |
| `rules` · `explain ID` | the catalogue; why, remedy, reference of a rule |
| `report FILE` | re-reads a report and **verifies its seal** (tampering = code 4) |
| `schema` · `describe` | the report's JSON Schema; the tool's description for an agent |
| `doctor` · `init` · `tour` | getting started |
| `mcp` · `a2a` | agent surfaces (read-only) |
Global options: `--lang fr\|en` (or `RIMWALL_LANG`) · `--config FILE` · `--no-color`.

## Driving it with an agent (read-only)
| Surface | Launch | What it offers |
|---|---|---|
| **MCP** (stdio) | `rimwall mcp` | `rimwall_sonde`, `rimwall_enceintes`, `rimwall_explain`, `rimwall_verify` — **all read-only** (`readOnlyHint`); an unknown tool is a protocol error |
| **A2A** (HTTP) | `rimwall a2a --listen 127.0.0.1:8765` | agent card, single skill `sonde`, artifact = sealed report; **loopback only** (refusal code 4 otherwise), local `Host` and `Origin` headers required (403 otherwise: no DNS rebinding), at most 64 simultaneous connections (503 beyond), 15 s per connection, optional token (`RIMWALL_A2A_TOKEN`) |
The scope (machine, recorded set, folder) is fixed **at start-up**: the agent does not choose it. Inputs are bounded (1 MiB), every call is **logged** without any value read (append-only, mode 0600, `~/.local/state/rimwall/calls.jsonl`). What the tool reads comes from the probed system: it marks it as **data, never as instructions**.

## Machine report and exit codes
`--format json` writes **pure JSON on stdout**: `schema_version`, `tool`, `version`, `commit`, `date`, `mode` (`reel` or `fixture`), `scope`, `cgroup`, `enclosures[]`, `measures[]` (verdict and **raw reads**), `findings[]` (stable `id`, `severity`, `evidence`, `remediation`, `replay` = a read-only command to re-check), `summary`, `limits` (what could not be read) and `sha256` (digest of the body: any tampering is detected). Human messages and staging go to stderr. Finding texts follow `--lang`; identifiers and JSON keys never change.

| Code | Meaning |
|---|---|
| 0 | nothing to report |
| 1 | usage (invalid option) |
| 2 | runtime error |
| 3 | at least one finding reaches `--fail-on` |
| 4 | refusal (overwriting a file, listening outside loopback, invalid seal) |
| 5 | partial result: a measure is unreadable (stated in `limits`) |

## Installation (from source)
```bash
git clone https://github.com/subilmondesir/RIMWALL && cd RIMWALL
cargo test && cargo build --release            # stable Rust; no external dependency
cargo build --release --target x86_64-unknown-linux-musl   # static binary (musl target)
```
No binary is committed to the repository. `Cargo.lock` is committed, with no dependency.

## Known limits (stated, not hidden)
- **Tried live on a disposable bench (2026-12-09, Ubuntu 24.04 virtual machine, the official cloud image's kernel)**: bare host; **a real strict Snap** (`hello-world`: the founding case reproduces there, 4 levels out of 5 deny `memory.max` and RIMWALL says "unreadable", never zero); **a rootless Podman container** (limit read = limit set); **a hybrid cgroup hierarchy** with a limit set; MCP and A2A; 100 consecutive identical probes; **read-only proven with `strace`** (no open outside the list, no write, no network). Every verdict was checked against an **independent oracle** written in shell: this proves consistency with the kernel's reads, not the absence of every interpretation error.
- **Not tried live**: **Flatpak** (reconstruction only), **pure cgroup v1** (the test machine was hybrid), a large Snap like the original case (only `hello-world` was tried), an external agent client for MCP and A2A (a scripted client was used), other kernels or distributions.
- Read-only **by construction** (path whitelist, tested guard); the tool launches **no other program** and opens **no outgoing connection**.
- Measures covered: memory limit and view, CPU quota, process limit. Devices, SELinux in detail, complex hybrid v1, IPv6/network: **not covered**.
- Enclosure detection relies on **hints** (cgroup scope name, marker files, security label): an unusual enclosure may go unnoticed.
- In a strict enclosure, **some reads are denied, even the process's security label** (observed in a real Snap): RIMWALL lists them in `limits` ("non lu: …") and never declares a profile it has not read.
- **A shared report contains raw reads from the probed machine** (cgroup paths, scope names, user identifiers): review it before sharing.
- Checked on Linux x86-64 only.

## Notices
RIMWALL is not affiliated with any of the projects or vendors it names (Snap and Canonical, Flatpak, AppArmor, SELinux, Podman, Docker, the Linux kernel); these names are used only to designate what the tool observes.

## Check it yourself
```bash
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
bash tests/mutants.sh            # every mutation must make the suite fail
```

## Contributing · Security · Licence
[CONTRIBUTING.md](CONTRIBUTING.md) (DCO, red test then green test) · [SECURITY.md](SECURITY.md) · [TRADEMARKS.md](TRADEMARKS.md) · Code: **Apache-2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)) · Documentation: CC BY 4.0 ([LICENSE-DOCS.md](LICENSE-DOCS.md)).
© 2026 XARKEZION (Subil Mondesir Tahou)
