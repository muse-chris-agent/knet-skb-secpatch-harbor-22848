Zero external crates. The workspace depends only on the Rust standard
library, so there is nothing to vendor and `cargo test --offline`
never touches the network. Cargo.lock is committed for determinism.
