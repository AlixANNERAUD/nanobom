//! The built binary, run as a script would run it.

use std::process::Command;

use nanobom_domain::{database, organizations};

use crate::common::user;

/// `TOKEN=$(nanobom token create …)` must capture the secret alone: logs go to standard error.
/// Runs the real binary, since which stream the logs use is decided when it starts.
#[tokio::test]
async fn token_create_prints_the_secret_alone_on_standard_output() {
    let directory =
        std::env::temp_dir().join(format!("nanobom-command-line-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a temporary directory");
    let url = format!("sqlite://{}/nanobom.sqlite3", directory.display());
    {
        let connection = database::connect(&url).await.expect("open the database");
        database::migrate(&connection).await.expect("migrate");
        let owner = user(&connection, "owner").await;
        organizations::create(&connection, &owner, "acme", "Acme")
            .await
            .expect("an organization");
    }

    let output = Command::new(env!("CARGO_BIN_EXE_nanobom"))
        .args(["--database-url", &url, "token", "create"])
        .args(["--organization", "acme", "--name", "CI"])
        .env_remove("NANOBOM_LOG_LEVEL")
        .env_remove("NANOBOM_LOG_FORMAT")
        .output()
        .expect("run the nanobom binary");
    std::fs::remove_dir_all(&directory).ok();

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 output");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 output");
    assert!(output.status.success(), "token create failed: {stderr}");
    let secret = stdout.trim_end_matches('\n');
    assert!(
        secret.starts_with("nanobom_") && !secret.contains(char::is_whitespace),
        "standard output holds more than the secret: {stdout:?}"
    );
    assert!(
        stderr.contains("token created"),
        "the log line is expected on standard error: {stderr:?}"
    );
    assert!(!stderr.contains(secret), "the secret must not be logged");
}

/// `nanobom project create` prints the new project's upload token alone, `project token` prints
/// it again, and `--renew` replaces it.
#[tokio::test]
async fn project_commands_print_the_project_token() {
    let directory = std::env::temp_dir().join(format!(
        "nanobom-command-line-project-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("a temporary directory");
    let url = format!("sqlite://{}/nanobom.sqlite3", directory.display());
    {
        let connection = database::connect(&url).await.expect("open the database");
        database::migrate(&connection).await.expect("migrate");
        let owner = user(&connection, "owner").await;
        organizations::create(&connection, &owner, "acme", "Acme")
            .await
            .expect("an organization");
    }
    let run = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_nanobom"))
            .args(["--database-url", &url])
            .args(arguments)
            .env_remove("NANOBOM_LOG_LEVEL")
            .env_remove("NANOBOM_LOG_FORMAT")
            .output()
            .expect("run the nanobom binary");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 output");
        assert!(output.status.success(), "{arguments:?} failed: {stderr}");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 output");
        let secret = stdout.trim_end_matches('\n').to_owned();
        assert!(
            secret.starts_with("nanobom_") && !secret.contains(char::is_whitespace),
            "standard output holds more than the secret: {stdout:?}"
        );
        assert!(!stderr.contains(&secret), "the secret must not be logged");
        secret
    };

    let created = run(&[
        "project",
        "create",
        "--organization",
        "acme",
        "--project",
        "web",
    ]);
    let shown = run(&[
        "project",
        "token",
        "--organization",
        "acme",
        "--project",
        "web",
    ]);
    assert_eq!(shown, created);
    let renewed = run(&[
        "project",
        "token",
        "--organization",
        "acme",
        "--project",
        "web",
        "--renew",
    ]);
    assert_ne!(renewed, created);

    let connection = database::connect(&url).await.expect("open the database");
    assert!(
        nanobom_domain::tokens::authenticate(&connection, &created)
            .await
            .unwrap()
            .is_none()
    );
    let token = nanobom_domain::tokens::authenticate(&connection, &renewed)
        .await
        .unwrap()
        .expect("the renewed token works");
    assert!(token.project_id.is_some());
    drop(connection);
    std::fs::remove_dir_all(&directory).ok();
}

/// The advance notice steps are a list of days, and a step beyond ten years is refused.
#[test]
fn support_notice_steps_are_a_bounded_list() {
    use getargs_derive::GetArgs;
    use nanobom::command_line::ServeOptions;

    #[derive(GetArgs)]
    struct Options {
        #[command(flatten)]
        serve: ServeOptions,
    }

    let steps = |argument: &str| {
        Options::from_args(["--support-notice-days", argument].into_iter())
            .map(|options| options.serve.support_notice_days)
            .map_err(|error| error.to_string())
    };
    assert_eq!(steps("90,30,7").unwrap(), [90, 30, 7]);
    assert_eq!(steps("0").unwrap(), [0]);
    assert_eq!(steps("3650").unwrap(), [3650]);
    assert!(steps("3651").is_err());
    assert!(steps("soon").is_err());
    assert!(steps("-1").is_err());
    assert_eq!(
        Options::from_args(std::iter::empty())
            .unwrap()
            .serve
            .support_notice_days,
        [30]
    );
}

/// A blank CSAF publisher name and a namespace that is not an http or https URL stop the
/// server at startup, not at the first document.
#[test]
fn csaf_publisher_options_are_checked_at_startup() {
    use getargs_derive::GetArgs;
    use nanobom::command_line::ServeOptions;

    #[derive(GetArgs)]
    struct Options {
        #[command(flatten)]
        serve: ServeOptions,
    }

    let parse = |option: &str, value: &str| {
        Options::from_args([option, value].into_iter())
            .map(|options| options.serve)
            .map_err(|error| error.to_string())
    };
    assert!(parse("--csaf-publisher-name", "Acme PSIRT").is_ok());
    assert!(parse("--csaf-publisher-name", "").is_err());
    assert!(parse("--csaf-publisher-name", "   ").is_err());
    assert!(
        parse(
            "--csaf-publisher-namespace",
            "https://security.acme.example"
        )
        .is_ok()
    );
    assert!(parse("--csaf-publisher-namespace", "http://acme.example/psirt").is_ok());
    for namespace in ["mailto:psirt@acme.example", "urn:acme:psirt", "not a URL"] {
        assert!(
            parse("--csaf-publisher-namespace", namespace).is_err(),
            "{namespace}"
        );
    }
}

/// Runs the binary with only the given `NANOBOM_` variables; the others stay, since the coverage
/// tool needs its own. The database cannot be opened, so a server that accepts a wrong option by
/// mistake stops instead of blocking the test.
fn run(
    arguments: &[impl AsRef<std::ffi::OsStr>],
    environment: &[(&str, &str)],
) -> (Option<i32>, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nanobom"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("NANOBOM_") {
            command.env_remove(name);
        }
    }
    let output = command
        .args(arguments)
        .env("NANOBOM_DATABASE_URL", "unknown://")
        .envs(environment.iter().copied())
        .output()
        .expect("run the nanobom binary");
    (
        output.status.code(),
        String::from_utf8(output.stdout).expect("UTF-8 output"),
        String::from_utf8(output.stderr).expect("UTF-8 output"),
    )
}

#[test]
fn help_and_version_go_to_standard_output() {
    let (code, stdout, stderr) = run(&["--version"], &[]);
    assert_eq!(code, Some(0));
    assert_eq!(
        stdout.trim_end(),
        concat!("nanobom ", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(stderr, "");

    let (code, stdout, stderr) = run(&["--help"], &[]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("create-administrator"), "{stdout}");
    assert_eq!(stderr, "");
}

/// The help shows the names of the variables, never the values, which can be secrets.
#[test]
fn help_does_not_show_the_value_of_a_variable() {
    let (code, stdout, _) = run(
        &["serve", "--help"],
        &[("NANOBOM_OIDC_CLIENT_SECRET", "hunter2")],
    );
    assert_eq!(code, Some(0));
    assert!(stdout.contains("NANOBOM_OIDC_CLIENT_SECRET"), "{stdout}");
    assert!(!stdout.contains("hunter2"), "{stdout}");
}

#[test]
fn a_wrong_command_line_exits_with_2_on_standard_error() {
    let command_lines: [&[&str]; 4] = [&["serve", "--unknown"], &["unknown"], &["token"], &[]];
    for arguments in command_lines {
        let (code, stdout, stderr) = run(arguments, &[]);
        assert_eq!(code, Some(2), "{arguments:?}: {stderr}");
        assert_eq!(stdout, "", "{arguments:?}");
        assert!(stderr.starts_with("error: "), "{arguments:?}: {stderr}");
    }
}

/// The operator must know which setting to correct.
#[test]
fn a_wrong_variable_is_named_in_the_error() {
    for (name, value) in [
        ("NANOBOM_LISTEN_ADDRESS", "nowhere"),
        ("NANOBOM_RUN_AFTER_UPLOAD", "maybe"),
        ("NANOBOM_MAX_WAITING_UPLOADS", "0"),
        ("NANOBOM_LOG_FORMAT", "xml"),
        ("NANOBOM_PUBLIC_URL", "nanobom.example.org"),
        ("NANOBOM_SITE_ROOT", ""),
    ] {
        let (code, _, stderr) = run(&["serve"], &[(name, value)]);
        assert_eq!(code, Some(2), "{name}: {stderr}");
        assert!(stderr.contains(name), "{name}: {stderr}");
    }
}

/// SQLite accepts an empty destination and writes no file: the backup would report success.
#[test]
fn an_empty_backup_destination_is_refused() {
    for (arguments, environment, name) in [
        (&["backup", ""][..], &[][..], "'<DESTINATION>'"),
        (
            &["backup"],
            &[("NANOBOM_BACKUP_DESTINATION", "")],
            "'<DESTINATION> [env: NANOBOM_BACKUP_DESTINATION]'",
        ),
    ] {
        let (code, _, stderr) = run(arguments, environment);
        assert_eq!(code, Some(2), "{stderr}");
        assert!(
            stderr.contains(&format!("a value is required for {name}")),
            "{stderr}"
        );
    }
}

/// The last value would win without a word, here with password sign-in on.
#[test]
fn an_option_given_two_times_is_refused() {
    let (code, _, stderr) = run(
        &[
            "serve",
            "--local-accounts",
            "false",
            "--local-accounts",
            "true",
        ],
        &[],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("'--local-accounts "), "{stderr}");
    assert!(stderr.contains("cannot be used multiple times"), "{stderr}");
}

/// A password in another encoding must not reach the log of the service.
#[cfg(unix)]
#[test]
fn a_value_that_is_not_utf8_is_not_shown() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let (code, _, stderr) = run(
        &[
            OsStr::new("serve"),
            OsStr::new("--smtp-url"),
            OsStr::from_bytes(b"smtps://user:hunter2\xe9@smtp.example.org"),
        ],
        &[],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("--smtp-url"), "{stderr}");
    assert!(!stderr.contains("hunter2"), "{stderr}");
}

/// The global options are accepted after a nested subcommand too. The error of the connection
/// shows which database address applied.
#[test]
fn global_options_are_accepted_after_a_nested_subcommand() {
    let options = ["--database-url", "other://"];
    let command = ["token", "list", "--organization", "acme"];
    for arguments in [
        [&options[..], &command].concat(),
        [&command[..], &options].concat(),
    ] {
        let (code, _, stderr) = run(&arguments, &[]);
        assert_eq!(code, Some(1), "{arguments:?}: {stderr}");
        assert!(stderr.contains("other://"), "{arguments:?}: {stderr}");
    }
}
