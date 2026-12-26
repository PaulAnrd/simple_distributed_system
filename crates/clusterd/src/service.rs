//! Running the agent as a service: started now, restarted if it stops, and
//! started again when the machine boots.
//!
//! This is delegated to systemd, as a *user* service — a unit in the
//! user's own `~/.config/systemd/user`, managed with `systemctl --user` —
//! rather than a system one. That is what lets `clusterd init` and
//! `clusterd join` set a machine up completely without root: the agent
//! needs no privilege to run, so it should need none to be installed. The
//! one thing a user service does not do by itself is start at boot before
//! anyone has logged in; "lingering" does that, and a user may switch it on
//! for themselves.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Context;

/// Name of the systemd unit.
pub const UNIT: &str = "clusterd.service";

/// Where the executable is installed for the service to run it from: a
/// stable place, unlike wherever it happened to be built or copied to.
pub fn installed_binary_path() -> anyhow::Result<PathBuf> {
    Ok(home()?.join(".local/bin/clusterd"))
}

fn home() -> anyhow::Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .context("the HOME environment variable is not set")
}

fn unit_path() -> anyhow::Result<PathBuf> {
    let config_home = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => home()?.join(".config"),
    };
    Ok(config_home.join("systemd/user").join(UNIT))
}

/// Quotes `path` as one argument of a systemd `ExecStart=` line.
fn systemd_quote(path: &Path) -> anyhow::Result<String> {
    let path = path
        .to_str()
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    anyhow::ensure!(
        !path.chars().any(char::is_control),
        "{path:?} contains control characters"
    );
    // Within double quotes systemd unescapes `\\` and `\"`; `%` and `$`
    // are doubled to stop them being expanded.
    let escaped = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    Ok(format!("\"{escaped}\""))
}

/// The unit file for an agent run from `binary` on `data_dir`.
pub fn unit_file(binary: &Path, data_dir: &Path) -> anyhow::Result<String> {
    Ok(format!(
        "\
# Written by `clusterd service install`; changes are lost when it runs again.
[Unit]
Description=clusterd agent
# Keep trying for as long as it takes: an agent that cannot start now
# (the head's port still in use, say) may be able to in a minute.
StartLimitIntervalSec=0

[Service]
ExecStart={binary} --data-dir {data_dir} agent run
Restart=always
# Soon: a machine whose agent is away for long is taken for lost, and its
# services are started elsewhere.
RestartSec=2
# Jobs run in scopes of their own, where the system has them to give. Where
# it has not they run in here, and are not to end with the agent, nor the
# agent with one of them that the kernel kills for want of memory.
KillMode=process
OOMPolicy=continue
NoNewPrivileges=yes

[Install]
WantedBy=default.target
",
        binary = systemd_quote(binary)?,
        data_dir = systemd_quote(data_dir)?,
    ))
}

/// Runs `systemctl --user` with `args`; fails with its output if it does.
fn systemctl(args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .output()
        .context("running systemctl")?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    anyhow::ensure!(
        output.status.success(),
        "`systemctl --user {}` failed: {}",
        args.join(" "),
        text(&output.stderr)
    );
    Ok(text(&output.stdout))
}

/// Fails, saying why, if this machine cannot run user services.
fn ensure_available() -> anyhow::Result<()> {
    anyhow::ensure!(
        cfg!(target_os = "linux"),
        "services are managed with systemd, which this system does not have. Run the agent \
         yourself instead: `clusterd agent run` (under tmux or screen to keep it running)"
    );
    systemctl(&["show-environment"]).map(drop).context(
        "this machine's systemd cannot manage services for this user (no user session). Run \
         the agent yourself instead: `clusterd agent run`",
    )
}

/// What [`install`] did.
pub struct Installed {
    pub binary: PathBuf,
    /// Whether the service will start at boot without anyone logging in,
    /// and if not, why.
    pub starts_at_boot: Result<(), String>,
}

/// Installs the agent for `data_dir` as a service and (re)starts it. Safe
/// to run again: it then replaces the executable and the unit and restarts
/// the agent, which is also how a new version is put into service.
pub fn install(data_dir: &Path) -> anyhow::Result<Installed> {
    // Tests exercise `init` and `join`, and must never install anything on
    // the machine they happen to run on.
    anyhow::ensure!(
        !cfg!(test),
        "refusing to install a service for {} from a test",
        data_dir.display()
    );
    ensure_available()?;
    let data_dir = std::fs::canonicalize(data_dir)
        .with_context(|| format!("resolving {}", data_dir.display()))?;

    // The executable, to its stable place — unless it is running from
    // there already.
    let binary = installed_binary_path()?;
    let running = std::env::current_exe().context("finding this executable")?;
    if std::fs::canonicalize(&running).ok() != std::fs::canonicalize(&binary).ok() {
        let dir = binary.parent().expect("has a parent");
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        // As an upgrade does: also while the old one is running, which is
        // kept beside it, as `clusterd.previous`.
        clusterd_core::upgrade::put_in_place(&running, &binary)
            .with_context(|| format!("copying {} to {}", running.display(), binary.display()))?;
    }

    let unit = unit_path()?;
    let unit_dir = unit.parent().expect("has a parent");
    std::fs::create_dir_all(unit_dir)
        .with_context(|| format!("creating {}", unit_dir.display()))?;
    std::fs::write(&unit, unit_file(&binary, &data_dir)?)
        .with_context(|| format!("writing {}", unit.display()))?;

    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", UNIT])?;
    // Restart rather than start, so that an agent already running picks up
    // the new executable and unit.
    systemctl(&["restart", UNIT])?;

    Ok(Installed {
        binary,
        starts_at_boot: enable_linger(),
    })
}

/// Lets this user's services run without the user being logged in, which
/// is what makes the agent start at boot.
fn enable_linger() -> Result<(), String> {
    match Command::new("loginctl").arg("enable-linger").output() {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(String::from_utf8_lossy(&output.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Stops the service and removes its unit. The executable and the data
/// directory are left alone.
pub fn uninstall() -> anyhow::Result<()> {
    ensure_available()?;
    let unit = unit_path()?;
    anyhow::ensure!(
        unit.exists(),
        "no clusterd service is installed for this user"
    );
    systemctl(&["disable", "--now", UNIT])?;
    std::fs::remove_file(&unit).with_context(|| format!("removing {}", unit.display()))?;
    systemctl(&["daemon-reload"])?;
    Ok(())
}

/// One line describing the service's state, for `clusterd service status`.
pub fn status() -> anyhow::Result<String> {
    ensure_available()?;
    if !unit_path()?.exists() {
        return Ok("not installed (see `clusterd service install`)".to_string());
    }
    // These exit non-zero for "inactive" or "disabled", which is an answer
    // rather than a failure.
    let query = |verb: &str| {
        Command::new("systemctl")
            .args(["--user", verb, UNIT])
            .output()
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string())
    };
    Ok(format!(
        "{}, {} (logs: journalctl -t clusterd)",
        query("is-active"),
        query("is-enabled")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_runs_the_agent_on_the_given_directory_and_keeps_it_running() {
        let unit = unit_file(
            Path::new("/home/ann/.local/bin/clusterd"),
            Path::new("/home/ann/.local/share/clusterd"),
        )
        .unwrap();
        assert!(unit.contains(
            "ExecStart=\"/home/ann/.local/bin/clusterd\" --data-dir \
             \"/home/ann/.local/share/clusterd\" agent run\n"
        ));
        assert!(unit.contains("Restart=always"));
        // Regression test: where jobs could not have scopes of their own, a
        // restart of the agent ended them.
        assert!(unit.contains("\nKillMode=process\n"));
        assert!(unit.contains("\nOOMPolicy=continue\n"));
        assert!(unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn paths_are_quoted_so_that_systemd_reads_them_as_one_argument() {
        let quoted = |path: &str| systemd_quote(Path::new(path)).unwrap();
        assert_eq!(quoted("/plain/path"), "\"/plain/path\"");
        assert_eq!(quoted("/with space/x"), "\"/with space/x\"");
        assert_eq!(quoted("/a\"b"), "\"/a\\\"b\"");
        assert_eq!(quoted("/a\\b"), "\"/a\\\\b\"");
        // Would otherwise be expanded by systemd.
        assert_eq!(quoted("/50%/$HOME"), "\"/50%%/$$HOME\"");
        assert!(systemd_quote(Path::new("/new\nline")).is_err());
    }

    #[test]
    fn installing_is_refused_in_tests() {
        assert!(install(Path::new("/nonexistent")).is_err());
    }
}
