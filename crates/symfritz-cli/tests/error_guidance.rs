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

#[test]
fn wrong_input_names_the_problem_and_the_usage() {
    let home = Home::new();
    let port = "Usage: symfritz diagnose <host> [flags]";
    for (args, problem, more) in [
        (
            &["staus"][..],
            "unknown command \"staus\" for \"symfritz\"",
            "status",
        ),
        (
            &["hosts", "lst"],
            "unknown command \"lst\" for \"symfritz hosts\"",
            "list",
        ),
        (
            &["home", "temp", "12345"],
            "accepts 2 arg(s), received 1",
            "Usage: symfritz home temp [OPTIONS] <ain> <celsius|on|off>",
        ),
        (
            &["--output", "json", "dial", "1", "2", "3"],
            "accepts 1 arg(s), received 3",
            "Usage: symfritz dial [OPTIONS] <number>",
        ),
        (
            &["status", "--wat"],
            "unknown flag: --wat",
            "Usage: symfritz status [OPTIONS]",
        ),
        (
            &["status", "--wat", "extra"],
            "unknown flag: --wat",
            "Usage: symfritz status [OPTIONS]",
        ),
        (
            &["traffic", "--interval", "5"],
            "invalid argument \"5\" for \"--interval\" flag: time: missing unit in duration \"5\"",
            "Usage: symfritz traffic [OPTIONS]",
        ),
        (
            &["diagnose", "nas", "--port", "abc"],
            "invalid argument \"abc\" for \"--port\" flag: strconv.Atoi: parsing \"abc\": invalid syntax",
            port,
        ),
        (
            &["diagnose", "nas", "--port", "99999"],
            "invalid argument \"99999\" for \"--port\" flag: want a port from 1 to 65535",
            port,
        ),
        (
            &["log", "--filter", "wifi"],
            "invalid argument \"wifi\" for \"--filter\" flag: want all, sys, net, fon, wlan, usb",
            "Usage: symfritz log [OPTIONS]",
        ),
    ] {
        let output = home.run("127.0.0.1:9", args);
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {error}");
        assert_eq!(
            error.lines().next(),
            Some(format!("Error: {problem}").as_str()),
            "{args:?}"
        );
        assert!(error.contains(more), "{args:?}: {error}");
    }
    for group in ["hosts", "home"] {
        let output = home.run("127.0.0.1:9", &[group]);
        assert_eq!(output.status.code(), Some(0), "{group}");
        assert!(output.stderr.is_empty(), "{group}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("list"));
    }
}

#[test]
fn a_port_flag_takes_one_value_and_leaves_the_host_alone() {
    let parse = |args: &[&str]| {
        let args: Vec<_> = args.iter().map(ToString::to_string).collect();
        match symfritz_cli::cli::parse_args(&args).unwrap().command {
            Some(symfritz_cli::cli::Command::Diagnose(args)) => (args.host, args.ports),
            other => panic!("unexpected command {other:?}"),
        }
    };
    let expected = (Some("nas".to_owned()), vec![22, 80]);
    for args in [
        &[
            "symfritz", "diagnose", "--port", "22", "--port", "80", "nas",
        ][..],
        &["symfritz", "diagnose", "--port", "22,80", "nas"],
        &[
            "symfritz",
            "diagnose",
            "nas",
            "--port=22",
            "--port",
            "80",
            "--json",
        ],
    ] {
        assert_eq!(parse(args), expected, "{args:?}");
    }
}
