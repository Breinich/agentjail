//! Real-jail tests. Require rootless podman and the local base image, so they
//! are `#[ignore]`d and never run in the cheap PR pipeline. Run them with:
//!
//! ```sh
//! cargo test -p agentjail --test run_podman -- --ignored --test-threads=1
//! ```
//!
//! They are the evidence that the run path is real: a container is created and
//! reaped, the agent runs as uid 10000, host environment and paths are absent,
//! limits are enforced, and a secret never appears in `podman inspect`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const IMAGE: &str = "localhost/agentjail-base:1";

fn podman(args: &[&str]) -> Output {
    Command::new("podman")
        .args(args)
        .env_remove("AGENTJAIL_PODMAN")
        .output()
        .expect("run podman")
}

fn podman_ok(args: &[&str]) -> String {
    let output = podman(args);
    assert!(
        output.status.success(),
        "podman {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn agentjail(args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentjail"))
        .args(args)
        .env_remove("AGENTJAIL_PODMAN")
        .envs(env.iter().copied())
        .output()
        .expect("run agentjail")
}

fn network_name(label: &str) -> String {
    format!("agentjail-test-{}-{label}", std::process::id())
}

fn create_network(name: &str, internal: bool) {
    // Let podman choose a free subnet: hard-coded ranges collide with whatever
    // else the host already uses.
    let mut args = vec!["network", "create"];
    if internal {
        args.push("--internal");
    }
    args.push(name);
    podman_ok(&args);
}

fn remove_network(name: &str) {
    let _ = podman(&["network", "rm", "-f", name]);
}

fn tmpdir(label: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("run-podman-{label}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn image_digest() -> String {
    podman_ok(&["image", "inspect", "--format", "{{.Digest}}", IMAGE])
}

fn profile(dir: &Path, label: &str, network: &str, body: &str) -> PathBuf {
    let digest = image_digest();
    let text = format!(
        r#"version = 1
workdir = "/work"
home = "/home/agent"

[image]
name = "localhost/agentjail-base:1"
digest = "{digest}"

[network]
name = "{network}"
mode = "none"
dns = "none"

[agent]
{body}
"#
    );
    let path = dir.join(format!("{label}.toml"));
    std::fs::write(&path, text).expect("write profile");
    path
}

fn wait_for_containers(prefix: &str, count: usize, timeout: Duration) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    loop {
        let names: Vec<String> = podman_ok(&["ps", "--format", "{{.Names}}"])
            .lines()
            .filter(|name| name.starts_with(prefix))
            .map(str::to_string)
            .collect();
        if names.len() >= count {
            return names;
        }
        if Instant::now() > deadline {
            return names;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_container(prefix: &str, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        let names = podman_ok(&["ps", "--format", "{{.Names}}"]);
        if let Some(name) = names.lines().find(|name| name.starts_with(prefix)) {
            return Some(name.to_string());
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn no_agentjail_containers(prefix: &str) -> bool {
    podman_ok(&["ps", "-a", "--format", "{{.Names}}"])
        .lines()
        .all(|name| !name.starts_with(prefix))
}

fn remove_secrets(prefix: &str) {
    if let Ok(list) = std::process::Command::new("podman")
        .args(["secret", "ls", "--format", "{{.Name}}"])
        .output()
    {
        for name in String::from_utf8_lossy(&list.stdout).lines() {
            if name.starts_with(prefix) {
                let _ = podman(&["secret", "rm", name]);
            }
        }
    }
}

#[test]
#[ignore = "requires rootless podman and the local base image"]
fn jail_runs_as_uid_10000_without_host_env_paths_or_sockets_and_with_limits() {
    let dir = tmpdir("hardening");
    let network = network_name("hardening");
    create_network(&network, true);

    let host_secret = dir.join("host-only-secret");
    std::fs::write(&host_secret, b"host-secret-value").expect("write host secret");

    let profile_path = profile(
        &dir,
        "hardening",
        &network,
        r#"command = "sh"
args = ["-lc", "echo uid=$(id -u); echo hostvar=$(printenv HOST_SECRET_VAR || echo unset); echo socket=$(ls /run/podman/podman.sock 2>&1); echo hostfile=$(cat PLACEHOLDER 2>&1); echo mem=$(cat /sys/fs/cgroup/memory.max); echo pids=$(cat /sys/fs/cgroup/pids.max); echo nofile=$(ulimit -n); echo home=$HOME; echo home-mode=$(stat -c '%a %u' $HOME); touch $HOME/probe && echo home-writable=yes; echo ok"]"#,
    );
    let text = std::fs::read_to_string(&profile_path)
        .expect("read")
        .replace("PLACEHOLDER", host_secret.to_str().expect("path"))
        .replace(
            "[agent]",
            "[resources]\nmemory = \"256m\"\npids = 128\nnofile = 2048\ncpus = 1\n\n[agent]",
        );
    std::fs::write(&profile_path, text).expect("write profile");

    let output = agentjail(
        &["run", profile_path.to_str().expect("path")],
        &[("HOST_SECRET_VAR", "fake-host-value")],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(stdout.contains("uid=10000"), "{stdout}");
    assert!(
        stdout.contains("hostvar=unset"),
        "host env leaked: {stdout}"
    );
    assert!(
        stdout.contains("No such file or directory"),
        "host path or socket visible: {stdout}"
    );
    assert!(
        stdout.contains("mem=268435456"),
        "memory limit not enforced: {stdout}"
    );
    assert!(
        stdout.contains("pids=128"),
        "pids limit not enforced: {stdout}"
    );
    assert!(
        stdout.contains("nofile=2048"),
        "nofile limit not enforced: {stdout}"
    );
    assert!(stdout.contains("home=/home/agent"), "{stdout}");
    assert!(
        stdout.contains("home-mode=700 10000"),
        "home is not 0700 owned by the jail uid: {stdout}"
    );
    assert!(stdout.contains("home-writable=yes"), "{stdout}");
    assert!(stdout.contains("ok"), "{stdout}");
    assert!(
        no_agentjail_containers("agentjail-hardening-"),
        "the jail was not reaped"
    );

    remove_network(&network);
}

#[test]
#[ignore = "requires rootless podman and the local base image"]
fn secret_is_injected_at_start_and_absent_from_podman_inspect() {
    let dir = tmpdir("secret");
    let network = network_name("secret");
    create_network(&network, true);

    let profile_path = profile(
        &dir,
        "hardening",
        &network,
        r#"command = "sh"
args = ["-lc", "printf 'started\n'; sleep 30"]"#,
    );
    let text = std::fs::read_to_string(&profile_path).expect("read").replace(
        "[agent]",
        "[[secrets]]\nname = \"example\"\nsource = \"env\"\nref = \"EXAMPLE_TOKEN\"\ntarget = \"EXAMPLE_TOKEN\"\n\n[agent]",
    );
    std::fs::write(&profile_path, text).expect("write profile");

    let mut child = Command::new(env!("CARGO_BIN_EXE_agentjail"))
        .args(["run", profile_path.to_str().expect("path")])
        .env_remove("AGENTJAIL_PODMAN")
        .env("EXAMPLE_TOKEN", "fake-token-value-for-inspect")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentjail");

    let container =
        wait_for_container("agentjail-", Duration::from_secs(15)).expect("container did not start");
    let inspect = podman_ok(&["inspect", &container]);
    assert!(
        !inspect.contains("fake-token-value-for-inspect"),
        "secret value leaked into podman inspect: {inspect}"
    );
    assert!(
        !inspect.contains("EXAMPLE_TOKEN=fake"),
        "secret value leaked into container Env: {inspect}"
    );

    let _ = podman(&["rm", "-f", &container]);
    let _ = child.wait();
    // The store entry is a reference that survives the `--rm` container; the
    // next run prunes it. Prune here so the test leaves no state behind.
    remove_secrets("agentjail-secret-");
    remove_network(&network);
}

#[test]
#[ignore = "requires rootless podman and the local base image"]
fn no_secrets_runs_with_nothing_at_all() {
    let dir = tmpdir("no-secrets");
    let network = network_name("no-secrets");
    create_network(&network, true);

    let profile_path = profile(
        &dir,
        "hardening",
        &network,
        r#"command = "sh"
args = ["-lc", "echo token=$(printenv EXAMPLE_TOKEN || echo unset); echo ok"]"#,
    );
    let text = std::fs::read_to_string(&profile_path).expect("read").replace(
        "[agent]",
        "[[secrets]]\nname = \"example\"\nsource = \"env\"\nref = \"EXAMPLE_TOKEN\"\ntarget = \"EXAMPLE_TOKEN\"\n\n[agent]",
    );
    std::fs::write(&profile_path, text).expect("write profile");

    let output = agentjail(
        &["run", "--no-secrets", profile_path.to_str().expect("path")],
        &[("EXAMPLE_TOKEN", "fake-token-value")],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("token=unset"), "{stdout}");
    assert!(stdout.contains("ok"), "{stdout}");
    remove_network(&network);
}

#[test]
#[ignore = "requires rootless podman and the local base image"]
fn a_bridged_network_is_refused_before_any_container_exists() {
    let dir = tmpdir("bridged");
    let network = network_name("bridged");
    create_network(&network, false);

    let profile_path = profile(
        &dir,
        "hardening",
        &network,
        r#"command = "sh"
args = ["-lc", "echo should-not-run"]"#,
    );
    let output = agentjail(&["run", profile_path.to_str().expect("path")], &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("refusing to launch"), "{stderr}");
    assert!(stderr.contains("not internal"), "{stderr}");
    assert!(
        no_agentjail_containers("agentjail-bridged-"),
        "a refusal created a container"
    );

    remove_network(&network);
}

#[test]
#[ignore = "requires rootless podman and the local base image"]
fn the_base_image_is_required_and_pinned() {
    // `--pull=never` is in the argv: an absent image must fail instead of
    // silently pulling a tag.
    let dir = tmpdir("missing-image");
    let network = network_name("missing-image");
    create_network(&network, true);
    let profile_path = profile(
        &dir,
        "hardening",
        &network,
        r#"command = "sh"
args = ["-lc", "true"]"#,
    );
    let text = std::fs::read_to_string(&profile_path)
        .expect("read")
        .replace(IMAGE, "localhost/agentjail-base-does-not-exist:1");
    std::fs::write(&profile_path, text).expect("write profile");
    let output = agentjail(&["run", profile_path.to_str().expect("path")], &[]);
    assert_ne!(output.status.code(), Some(0));
    remove_network(&network);
}

#[test]
#[ignore = "requires rootless podman and the local base image"]
fn concurrent_runs_of_one_profile_keep_their_own_secret_entries() {
    let dir = tmpdir("concurrent");
    let network = network_name("concurrent");
    create_network(&network, true);

    let profile_path = profile(
        &dir,
        "concurrent",
        &network,
        r#"command = "sh"
args = ["-lc", "printf 'started\n'; sleep 30"]"#,
    );
    let text = std::fs::read_to_string(&profile_path).expect("read").replace(
        "[agent]",
        "[[secrets]]\nname = \"example\"\nsource = \"env\"\nref = \"EXAMPLE_TOKEN\"\ntarget = \"EXAMPLE_TOKEN\"\n\n[agent]",
    );
    std::fs::write(&profile_path, text).expect("write profile");

    let spawn = |value: &'static str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_agentjail"))
            .args(["run", profile_path.to_str().expect("path")])
            .env_remove("AGENTJAIL_PODMAN")
            .env("EXAMPLE_TOKEN", value)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn agentjail")
    };
    let mut first = spawn("fake-value-a");
    let mut second = spawn("fake-value-b");

    let containers = wait_for_containers("agentjail-concurrent-", 2, Duration::from_secs(20));
    assert_eq!(
        containers.len(),
        2,
        "expected two concurrent jails: {containers:?}"
    );
    let first_name = format!("agentjail-concurrent-{}", first.id());
    let second_name = format!("agentjail-concurrent-{}", second.id());
    assert!(containers.contains(&first_name), "{containers:?}");
    assert!(containers.contains(&second_name), "{containers:?}");

    // Distinct store entries, and both still present while both runs live:
    // neither run pruned the other's entry.
    let secrets: Vec<String> = podman_ok(&["secret", "ls", "--format", "{{.Name}}"])
        .lines()
        .filter(|name| name.starts_with("agentjail-concurrent-"))
        .map(str::to_string)
        .collect();
    assert_eq!(secrets.len(), 2, "expected one entry per run: {secrets:?}");
    for (container, expected_value) in [
        (&first_name, "fake-value-a"),
        (&second_name, "fake-value-b"),
    ] {
        let run_id = container
            .strip_prefix("agentjail-concurrent-")
            .expect("container name carries the pid");
        assert!(
            secrets
                .iter()
                .any(|secret| secret == &format!("agentjail-concurrent-{run_id}-EXAMPLE_TOKEN")),
            "container {container} has no matching entry in {secrets:?}"
        );
        // Each jail sees its own value, so neither picked up the other's entry.
        let value = podman_ok(&["exec", container, "sh", "-lc", "printenv EXAMPLE_TOKEN"]);
        assert_eq!(
            value, expected_value,
            "container {container} saw the wrong value"
        );
    }

    // SIGTERM (not SIGKILL): the supervisor forwards it, waits for podman, and
    // removes the entries on the way out.
    for child in [&first, &second] {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(child.id() as i32),
            nix::sys::signal::Signal::SIGTERM,
        )
        .expect("send SIGTERM");
    }
    for child in [&mut first, &mut second] {
        let _ = child.wait();
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let leftover: Vec<String> = podman_ok(&["secret", "ls", "--format", "{{.Name}}"])
            .lines()
            .filter(|name| name.starts_with("agentjail-concurrent-"))
            .map(str::to_string)
            .collect();
        if leftover.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "secret entries survived a signal-terminated run: {leftover:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    for container in &containers {
        let _ = podman(&["rm", "-f", container]);
    }
    remove_network(&network);
}

/// Four concurrent runs of one allowlist profile: four distinct class networks,
/// four gateways, all cleaned up. `#[ignore]`d because it needs rootless podman,
/// the base image, the gateway image, and about a minute of wall clock; the same
/// ground is covered without podman by the fake-podman tests, and the lifecycle
/// cases run in ci via scripts/prove-egress-classes.sh.
///
/// ```sh
/// cargo test -p agentjail --test run_podman -- --ignored --test-threads=1
/// ```
#[test]
#[ignore = "requires rootless podman, the base and gateway images, ~1 min"]
fn four_way_concurrent_runs_create_distinct_networks_and_clean_all_of_them() {
    let dir = tmpdir("fourway");
    let digest = image_digest();
    let class_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../gateway/classes");
    let class_digest = agentjail_core::class::file_digest(&class_dir.join("model.toml"))
        .expect("digest the committed model class");
    let profile_path = dir.join("fourway.toml");
    std::fs::write(
        &profile_path,
        format!(
            r#"version = 1
workdir = "/work"
home = "/home/agent"

[image]
name = "localhost/agentjail-base:1"
digest = "{digest}"

[network]
class = "model"
class_dir = "{class_dir}"
class_digest = "{class_digest}"
mode = "allowlist"
dns = "gateway"

[[network.egress]]
host = "api.anthropic.com"
port = 443

[agent]
command = "sh"
args = ["-lc", "printf 'started\n'; sleep 60"]
"#,
            class_dir = class_dir.display(),
            class_digest = class_digest,
        ),
    )
    .expect("write profile");

    let spawn = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_agentjail"))
            .args(["run", profile_path.to_str().expect("path")])
            .env_remove("AGENTJAIL_PODMAN")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn agentjail")
    };
    let mut children: Vec<std::process::Child> = (0..4).map(|_| spawn()).collect();

    let prefix = "agentjail-fourway-";
    let deadline = Instant::now() + Duration::from_secs(60);
    let networks = loop {
        let networks: Vec<String> = podman_ok(&["network", "ls", "--format", "{{.Name}}"])
            .lines()
            .filter(|name| name.starts_with(prefix) && name.ends_with("-model"))
            .map(str::to_string)
            .collect();
        if networks.len() >= 4 {
            break networks;
        }
        assert!(
            Instant::now() < deadline,
            "expected four class networks, saw {networks:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let mut distinct = networks.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        4,
        "the four runs share a network: {networks:?}"
    );

    for child in &mut children {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(child.id() as i32),
            nix::sys::signal::Signal::SIGTERM,
        )
        .expect("send SIGTERM");
    }
    let mut stderr = String::new();
    for child in &mut children {
        let output = child.stderr.take().map(|mut pipe| {
            use std::io::Read;
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            text
        });
        if let Some(text) = output {
            stderr.push_str(&text);
        }
        let _ = child.wait();
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let left: Vec<String> = podman_ok(&["network", "ls", "--format", "{{.Name}}"])
            .lines()
            .filter(|name| name.starts_with(prefix))
            .map(str::to_string)
            .collect();
        let containers: Vec<String> = podman_ok(&["ps", "-a", "--format", "{{.Names}}"])
            .lines()
            .filter(|name| name.starts_with(prefix))
            .map(str::to_string)
            .collect();
        if left.is_empty() && containers.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a signal-terminated run left {left:?} {containers:?}; stderr:\n{stderr}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The finding's reproduction, against the fixed build.
///
/// `mounts[].target` used to be compared as a plain string (`"/proc" == target`)
/// and handed to podman verbatim by `podman_args`. So `//proc`, `/proc/` and
/// `/work/../proc` all validated, and the jail's own `/proc` was replaced by the
/// host's: the pid-namespace count inside the jail became the host's. `source =
/// "/proc"` did the same at any target, and a `,` in a path went straight into
/// podman's `--mount` option parser.
///
/// Every one of those spellings must now be refused by validation, before a
/// container exists, and the ordinary jail must still see only its own
/// processes.
#[test]
#[ignore = "requires rootless podman and the local base image"]
fn every_spelling_of_a_runtime_path_mount_is_refused_before_a_container_exists() {
    let dir = tmpdir("mount-canon");
    let network = network_name("mount-canon");
    create_network(&network, true);
    let host_source = dir.to_str().expect("host path").to_string();

    let cases = [
        (
            "proc-source",
            "/proc",
            "//proc",
            "refusing to bind the host's",
        ),
        (
            "proc-target",
            &host_source,
            "/work/../proc",
            "refusing to mount over",
        ),
        (
            "dev-source",
            "/dev",
            "/work/dev",
            "refusing to bind the host's",
        ),
        (
            "home-target",
            &host_source,
            "/home/agent/",
            "is the jail home",
        ),
        (
            "option-syntax",
            &host_source,
            "/work/x,bind-propagation=shared",
            "podman reads as --mount option syntax",
        ),
    ];
    for (label, source, target, expected) in cases {
        let path = profile(
            &dir,
            label,
            &network,
            &format!(
                "command = \"sh\"\nargs = [\"-lc\", \"echo should-not-run\"]\n\n\
                 [[mounts]]\nsource = \"{source}\"\ntarget = \"{target}\"\n"
            ),
        );
        let output = agentjail(&["run", path.to_str().expect("path")], &[]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{label}: {stderr}");
        assert!(stderr.contains(expected), "{label}: {stderr}");
        assert!(
            no_agentjail_containers(&format!("agentjail-{label}-")),
            "{label}: the refusal created a container"
        );
        println!(
            "refused {label}: source={source} target={target} -> {}",
            stderr.lines().find(|l| l.contains(expected)).unwrap_or("-")
        );
    }

    // The number the reproduction turned on. Under the old build the first case
    // produced a jail whose count equalled the host's, because /proc was the
    // host's /proc.
    let host_pids = numeric_proc_entries(Path::new("/proc"));
    let path = profile(
        &dir,
        "pid-count",
        &network,
        r#"command = "sh"
args = ["-lc", "ls -d /proc/[0-9]* | wc -l"]"#,
    );
    let output = agentjail(&["run", path.to_str().expect("path")], &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let jail_pids: usize = stdout
        .trim()
        .lines()
        .last()
        .and_then(|line| line.trim().parse().ok())
        .unwrap_or_else(|| panic!("no pid count from the jail: {stdout}"));
    println!("pid count: jail={jail_pids} host={host_pids}");
    assert!(
        jail_pids < host_pids,
        "the jail saw the host's process table: jail={jail_pids} host={host_pids}"
    );

    remove_network(&network);
}

fn numeric_proc_entries(path: &Path) -> usize {
    std::fs::read_dir(path)
        .expect("read /proc")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name.to_string_lossy().chars().all(|c| c.is_ascii_digit()))
        .count()
}

/// A finished run's audit trail is readable with the documented command.
///
/// The class config ships `audit_log = "-"`, and the gateway container runs with
/// `--rm`, so `agentjail audit --class model` used to print zero lines once the
/// run was over. `run` now gives every run two files in the profile state
/// directory and the gateway writes them through a writable bind mount.
///
/// This is the acceptance test, not a file-existence test: it makes one allowed
/// and one denied CONNECT plus a DNS query outside the grant, lets the run finish,
/// confirms the containers are gone, and only then runs the command an operator
/// would type.
#[test]
#[ignore = "requires rootless podman, the base and gateway images, ~1 min"]
fn audit_class_returns_both_streams_after_the_run_and_gateway_are_gone() {
    let dir = tmpdir("audit-readback");
    let digest = image_digest();
    let target_net = network_name("audit-target");
    let target_name = format!("audit-target-{}", std::process::id());
    create_network(&target_net, true);

    // A target that answers one CONNECT and closes. The gateway reaches it over
    // the egress leg the test pins below, so the allowed name resolves.
    let target = podman(&[
        "run",
        "-d",
        "--rm",
        "--name",
        &target_name,
        "--network",
        &target_net,
        IMAGE,
        "node",
        "-e",
        "const net=require('net');net.createServer(s=>s.end('hello\\n')).listen(9001,'0.0.0.0')",
    ]);
    assert!(
        target.status.success(),
        "target container failed: {}",
        String::from_utf8_lossy(&target.stderr)
    );

    let class = "audit-readback";
    let class_dir = dir.join("classes");
    std::fs::create_dir_all(&class_dir).expect("class dir");
    let class_path = class_dir.join(format!("{class}.toml"));
    std::fs::write(
        &class_path,
        format!(
            r#"class = "{class}"
listen = "0.0.0.0:3128"
dns = "0.0.0.0:53"
max_bytes = 268435456
max_connections = 8
address_policy = "lan"
allow = ["{target_name}:9001"]
"#
        ),
    )
    .expect("class config");
    let class_digest =
        agentjail_core::class::file_digest(&class_path).expect("digest the class config");

    let profile_path = dir.join("audit-readback.toml");
    std::fs::write(
        &profile_path,
        format!(
            r#"version = 1
workdir = "/work"
home = "/home/agent"

[image]
name = "localhost/agentjail-base:1"
digest = "{digest}"

[network]
class = "{class}"
class_dir = "{class_dir}"
class_digest = "{class_digest}"
mode = "allowlist"
dns = "gateway"

[[network.egress]]
host = "{target_name}"
port = 9001

[agent]
command = "bash"
"#,
            class_dir = class_dir.display(),
            class_digest = class_digest,
        ),
    )
    .expect("write profile");

    // The script is passed after `--`, not through the profile: `${...}` is a
    // profile placeholder and would be refused there.
    let script = format!(
        r#"proxy=${{HTTPS_PROXY#http://}}
ph=${{proxy%%:*}}
pp=${{proxy##*:}}
connect() {{
  exec 3<>/dev/tcp/$ph/$pp
  printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "$1" "$1" >&3
  head -1 <&3
  exec 3<&- 3>&- 2>/dev/null || true
}}
connect {target_name}:9001
connect denied.example.invalid:443
python3 -c 'import socket; socket.gethostbyname("outside.example.invalid")' 2>/dev/null || true
echo done"#
    );
    let state = dir.join("state");
    std::fs::create_dir_all(&state).expect("state dir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_agentjail"))
        .args([
            "run",
            profile_path.to_str().expect("path"),
            "--",
            "bash",
            "-lc",
            &script,
        ])
        .env_remove("AGENTJAIL_PODMAN")
        .env("AGENTJAIL_EGRESS_NETWORK", &target_net)
        .env("AGENTJAIL_STATE_DIR", &state)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentjail");
    let run_id = child.id();
    let status = child.wait().expect("wait for agentjail");
    let mut stdout = String::new();
    let mut stderr = String::new();
    {
        use std::io::Read;
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_string(&mut stdout);
        }
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
    }
    assert!(
        status.success(),
        "run failed: stdout={stdout}\nstderr={stderr}"
    );
    assert!(stdout.contains("done"), "jail output: {stdout}");

    // The container is gone before the audit read: this is the part the finding
    // was about, not the files on disk.
    let jail_prefix = format!("agentjail-audit-readback-{run_id}");
    assert!(
        no_agentjail_containers(&jail_prefix),
        "the run left a container behind"
    );

    let audit = Command::new(env!("CARGO_BIN_EXE_agentjail"))
        .args([
            "audit",
            "--class",
            class,
            "--class-dir",
            class_dir.to_str().expect("class dir path"),
            "--class-digest",
            &class_digest,
        ])
        .env_remove("AGENTJAIL_PODMAN")
        .env("AGENTJAIL_STATE_DIR", &state)
        .output()
        .expect("run agentjail audit");
    let audit_out = String::from_utf8_lossy(&audit.stdout);
    let audit_err = String::from_utf8_lossy(&audit.stderr);
    assert!(
        audit.status.success(),
        "audit failed: stdout={audit_out}\nstderr={audit_err}"
    );

    let jail_id = format!("audit-readback-{run_id}");
    for expected in [
        format!("dest={target_name}:9001 decision=allow"),
        "dest=denied.example.invalid:443 decision=deny".to_string(),
        format!("class={class} jail={jail_id}"),
        "qname=outside.example.invalid".to_string(),
        "decision=nxdomain".to_string(),
    ] {
        assert!(
            audit_out.contains(&expected),
            "missing {expected:?} after the run; stdout=\n{audit_out}\nstderr=\n{audit_err}"
        );
    }
    assert!(
        audit_out.contains("stream=dns"),
        "the DNS stream is missing from the view:\n{audit_out}"
    );

    println!("audit after a finished run:\n{audit_out}");
    let _ = podman(&["rm", "-f", &target_name]);
    remove_network(&target_net);
}

fn network_exists(name: &str) -> bool {
    podman(&["network", "exists", name]).status.success()
}

fn started_at(container: &str) -> String {
    podman_ok(&[
        "container",
        "inspect",
        "--format",
        "{{.State.StartedAt}}",
        container,
    ])
}

/// Every container configured on one network, running or not: that is what
/// "attached" means for a network's lifecycle.
fn containers_on_network(network: &str) -> Vec<String> {
    podman_ok(&[
        "ps",
        "-a",
        "--filter",
        &format!("network={network}"),
        "--format",
        "{{.Names}}",
    ])
    .lines()
    .map(str::trim)
    .filter(|line| !line.is_empty())
    .map(str::to_string)
    .collect()
}

fn wait_for_exact_container(name: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if podman_ok(&["ps", "--format", "{{.Names}}"])
            .lines()
            .any(|line| line == name)
        {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_container_gone(name: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let listed = podman_ok(&["ps", "-a", "--format", "{{.Names}}"]);
        if !listed.lines().any(|line| line == name) {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A named network is borrowed.
///
/// The defect this locks down: a run used to create the network its gateway
/// reached the outside world on, so the network's rootless netns belonged to the
/// run and went with it when the run ended -- taking every container that merely
/// shared the network. The fleet's broker and relay containers live on one shared
/// egress network; a run attaches to that leg by **borrowing** it. The run never
/// creates it, never modifies it and never removes it, and leaves nothing behind
/// on it.
///
/// Asserted, explicitly and by name: a long-running peer container on the shared
/// network keeps its `StartedAt`, the network still exists, the borrowed network
/// ends with the peer as its only attached container -- after a normal run, after
/// a run whose launcher is SIGKILLed, and after the next run prunes what the
/// killed one left behind.
#[test]
#[ignore = "requires rootless podman, the base and gateway images, ~2 min"]
fn a_borrowed_egress_network_and_its_peer_survive_a_finished_and_a_killed_run() {
    let dir = tmpdir("borrowed-network");
    let digest = image_digest();
    let shared = network_name("borrowed-shared");
    let peer_name = format!("borrowed-peer-{}", std::process::id());
    create_network(&shared, false);

    // A long-running peer on the shared network: the thing whose start time must
    // not move and which must still be running at the end.
    let peer = podman(&[
        "run",
        "-d",
        "--rm",
        "--name",
        &peer_name,
        "--network",
        &shared,
        IMAGE,
        "node",
        "-e",
        "const net=require('net');net.createServer(s=>s.end('hello\\n')).listen(9001,'0.0.0.0')",
    ]);
    assert!(
        peer.status.success(),
        "peer container failed: {}",
        String::from_utf8_lossy(&peer.stderr)
    );
    assert!(
        wait_for_exact_container(&peer_name, Duration::from_secs(30)),
        "the peer container never started"
    );
    let peer_started = started_at(&peer_name);
    println!("peer {peer_name} on {shared} started at {peer_started}");

    // An operator class whose one destination is the peer, and a profile that
    // asks for it. The gateway reaches the peer over the borrowed leg, so a
    // bypass of that leg would show up as the CONNECT failing.
    let class = "borrowed";
    let class_dir = dir.join("classes");
    std::fs::create_dir_all(&class_dir).expect("class dir");
    let class_path = class_dir.join(format!("{class}.toml"));
    std::fs::write(
        &class_path,
        format!(
            r#"class = "{class}"
listen = "0.0.0.0:3128"
dns = "0.0.0.0:53"
max_bytes = 268435456
max_connections = 8
address_policy = "lan"
allow = ["{peer_name}:9001"]
"#
        ),
    )
    .expect("class config");
    let class_digest =
        agentjail_core::class::file_digest(&class_path).expect("digest the class config");

    let profile_path = dir.join("borrowed-egress.toml");
    std::fs::write(
        &profile_path,
        format!(
            r#"version = 1
workdir = "/work"
home = "/home/agent"

[image]
name = "localhost/agentjail-base:1"
digest = "{digest}"

[network]
class = "{class}"
class_dir = "{class_dir}"
class_digest = "{class_digest}"
mode = "allowlist"
dns = "gateway"

[[network.egress]]
host = "{peer_name}"
port = 9001

[agent]
command = "bash"
"#,
            class_dir = class_dir.display(),
        ),
    )
    .expect("write profile");

    let connect = format!(
        r#"proxy=${{HTTPS_PROXY#http://}}
ph=${{proxy%%:*}}
pp=${{proxy##*:}}
exec 3<>/dev/tcp/$ph/$pp
printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "{peer_name}:9001" "{peer_name}:9001" >&3
head -1 <&3
echo done"#
    );
    let state = dir.join("state");
    std::fs::create_dir_all(&state).expect("state dir");
    fn run(args: &[&str], state: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agentjail"));
        command
            .args(args)
            .env_remove("AGENTJAIL_PODMAN")
            .env("AGENTJAIL_STATE_DIR", state)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }
    let profile_arg = profile_path.to_str().expect("path").to_string();

    // 1. A normal run that borrows the network.
    let output = run(
        &[
            "run",
            &profile_arg,
            "--network",
            &shared,
            "--",
            "bash",
            "-lc",
            &connect,
        ],
        &state,
    )
    .output()
    .expect("run agentjail");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the borrowing run failed: stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("200") && stdout.contains("done"),
        "the gateway did not reach the peer over the borrowed leg: {stdout}\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("borrowed network {shared:?}")),
        "the run did not say it was borrowing the network: {stderr}"
    );
    assert!(
        network_exists(&shared),
        "the finished run removed the borrowed network {shared:?}"
    );
    let peer_after = started_at(&peer_name);
    assert_eq!(
        peer_after, peer_started,
        "the finished run restarted or replaced the peer container"
    );
    let attached = containers_on_network(&shared);
    assert_eq!(
        attached,
        vec![peer_name.clone()],
        "after a finished run the borrowed network must carry its own container only, found {attached:?}"
    );
    println!("after a finished run: network {shared} exists, peer {peer_name} still at {peer_after}, attached {attached:?}");

    // 2. A run whose launcher is SIGKILLed: nothing cleans up, and the borrowed
    // network and its peer must still be intact.
    let mut child = run(
        &[
            "run",
            &profile_arg,
            "--network",
            &shared,
            "--",
            "bash",
            "-lc",
            "sleep 5",
        ],
        &state,
    )
    .spawn()
    .expect("spawn agentjail");
    let killed_pid = child.id();
    let jail_name = format!("agentjail-borrowed-egress-{killed_pid}");
    let class_network = format!("agentjail-borrowed-egress-{killed_pid}-{class}");
    assert!(
        wait_for_exact_container(&jail_name, Duration::from_secs(90)),
        "the killed run's jail never started"
    );
    let killed = Command::new("kill")
        .args(["-9", &killed_pid.to_string()])
        .status()
        .expect("kill the launcher");
    assert!(killed.success(), "cannot SIGKILL the launcher");
    let _ = child.wait();

    // The jail container is `--rm`, so it goes when its command ends; the run's
    // own class network and gateway are what a killed run leaves behind for the
    // next run of the same profile to prune.
    assert!(
        wait_for_container_gone(&jail_name, Duration::from_secs(60)),
        "the killed run's jail container never went away"
    );
    assert!(
        network_exists(&shared),
        "a SIGKILLed run took the borrowed network {shared:?} with it"
    );
    let peer_after_kill = started_at(&peer_name);
    assert_eq!(
        peer_after_kill, peer_started,
        "a SIGKILLed run restarted or replaced the peer container"
    );
    let attached_after_kill = containers_on_network(&shared);
    println!(
        "after a SIGKILLed run: network {shared} exists, peer {peer_name} still at \
         {peer_after_kill}, attached {attached_after_kill:?} (the killed run's gateway is the \
         documented leftover the next run prunes)"
    );
    assert!(
        attached_after_kill.contains(&peer_name),
        "the peer came off the borrowed network: {attached_after_kill:?}"
    );

    // 3. The next run of the same profile is the documented backstop: it prunes
    // the killed run's leftovers, and again leaves the borrowed network as it
    // found it.
    let output = run(
        &[
            "run",
            &profile_arg,
            "--network",
            &shared,
            "--",
            "bash",
            "-lc",
            &connect,
        ],
        &state,
    )
    .output()
    .expect("run agentjail");
    assert!(
        output.status.success(),
        "the run after the SIGKILL failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !network_exists(&class_network),
        "the killed run's own class network {class_network:?} was not pruned"
    );
    assert!(
        network_exists(&shared),
        "a run after the SIGKILL removed the borrowed network"
    );
    let peer_final = started_at(&peer_name);
    assert_eq!(
        peer_final, peer_started,
        "the peer was restarted across the whole sequence"
    );
    let attached_final = containers_on_network(&shared);
    assert_eq!(
        attached_final,
        vec![peer_name.clone()],
        "the borrowed network must end with its own container only, found {attached_final:?}"
    );
    println!(
        "after the backstop run: network {shared} exists, peer {peer_name} still at {peer_final}, \
         attached {attached_final:?}"
    );

    let _ = podman(&["rm", "-f", &peer_name]);
    remove_network(&shared);
}
