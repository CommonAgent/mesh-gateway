//! Print a new nkey seed on standard output, for the host's `ROOT_SEED` and
//! `GATEWAY_SEED`. Pipe it straight into a secret store; do not keep it in a file.

fn main() {
    let (_public, seed) = agent_messaging_envelope::create_agent_identity().expect("a new key");
    println!("{seed}");
}
