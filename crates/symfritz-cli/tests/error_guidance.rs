#![deny(unsafe_code)]

//! A failed command names its real cause and what to do next.

use std::{
    net::TcpListener,
    path::PathBuf,
    process::{Command, Output},
};

struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("symfritz-guidance-{}", hex::encode(nonce)));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn run(&self, host: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_symfritz"))
            .args(args)
            .current_dir(&self.0)
            .env_clear()
            .env("HOME", &self.0)
            .env("SYMFRITZ_HOST", host)
            .env("SYMFRITZ_PASSWORD", "fixture-password")
            .env("SYMFRITZ_BOX_USE_TLS", "false")
            .output()
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn an_unreachable_box_is_not_reported_as_a_wrong_password() {
    let home = Home::new();
    // Nothing listens on a port that was released a moment ago.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    for (host, cause, next_step) in [
        (closed.as_str(), "Connection refused", "symfritz doctor"),
        ("box.invalid", "cannot find the box", "symfritz detect"),
    ] {
        for args in [
            &["auth", "test"][..],
            &["auth", "login", "--symvault", "unused"],
        ] {
            let output = home.run(host, args);
            let error = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(1), "{args:?}: {error}");
            assert!(error.contains(cause), "{args:?}: {error}");
            assert!(error.contains(next_step), "{args:?}: {error}");
            assert!(!error.contains("rejected"), "{args:?}: {error}");
        }
        // The report must be complete exactly when something is wrong.
        let output = home.run(host, &["doctor", "--json"]);
        let error = String::from_utf8(output.stderr).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["checks"].as_array().map(Vec::len), Some(7), "{host}");
        assert!(error.contains("symfritz detect"), "doctor: {error}");
    }
}
