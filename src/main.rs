// SPDX-License-Identifier: Apache-2.0
fn main() {
    std::process::exit(rimwall::cli::run(std::env::args().skip(1).collect()));
}
