//! Keeping the user's Kerberos ticket valid, for hosts that log in with GSSAPI.
//!
//! A ticket lasts about a day, and the first anyone hears of its running out
//! is a login that falls back to asking for a password. With
//! `kerberos_principal` set, the daemon gets a new one when the old one is
//! gone: on a timer, and again right before a GSSAPI login.
//!
//! tty7 never holds the password. On macOS `kinit --keychain` reads the one
//! the system's own `kinit --keychain` saved; elsewhere only a renewable
//! ticket can be extended (`kinit -R`). Neither can prompt from here, so a
//! missing password is a failure, logged once and left alone for a while.

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How often the timer looks at the ticket.
const CHECK_EVERY: Duration = Duration::from_secs(5 * 60);
/// How long a failed `kinit` is left alone. A stored password that has gone
/// stale must not be sent to the KDC every few minutes: accounts lock.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(30 * 60);
const KINIT_TIMEOUT: Duration = Duration::from_secs(20);

#[cfg(target_os = "macos")]
const KINIT: &str = "/usr/bin/kinit";
#[cfg(target_os = "macos")]
const KLIST: &str = "/usr/bin/klist";
#[cfg(not(target_os = "macos"))]
const KINIT: &str = "kinit";
#[cfg(not(target_os = "macos"))]
const KLIST: &str = "klist";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ticket {
    /// No principal is configured; tickets are the user's business.
    NotManaged,
    Valid,
    Renewed,
    /// No valid ticket, and none could be had (or it is too soon to retry).
    Missing,
}

/// The principal the last failure was for, and when. One `kinit` at a time:
/// the timer and a login can both want one.
static LAST_FAILURE: Mutex<Option<(String, Instant)>> = Mutex::new(None);

/// Make sure there is a valid ticket, getting one if there is not.
pub fn ensure_ticket(principal: &str) -> Ticket {
    let principal = principal.trim();
    if principal.is_empty() {
        return Ticket::NotManaged;
    }
    let mut last_failure = LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner());
    if has_valid_ticket() {
        return Ticket::Valid;
    }
    if !may_try(last_failure.as_ref(), principal, Instant::now()) {
        return Ticket::Missing;
    }
    match kinit(principal) {
        Ok(()) => {
            log::info!("kerberos: got a new ticket for {principal}");
            *last_failure = None;
            Ticket::Renewed
        }
        Err(e) => {
            log::warn!(
                "kerberos: could not get a ticket for {principal}: {e}; \
                 not trying again for {} minutes",
                RETRY_AFTER_FAILURE.as_secs() / 60
            );
            *last_failure = Some((principal.to_string(), Instant::now()));
            Ticket::Missing
        }
    }
}

/// Whether a `kinit` is worth running: not while the last failure for the
/// same principal is recent. A changed principal is a new question.
fn may_try(last_failure: Option<&(String, Instant)>, principal: &str, now: Instant) -> bool {
    match last_failure {
        Some((failed, at)) if failed == principal => {
            now.saturating_duration_since(*at) >= RETRY_AFTER_FAILURE
        }
        _ => true,
    }
}

fn has_valid_ticket() -> bool {
    // Heimdal (macOS) spells it `--test`, MIT `-s`. Both exit 0 on a ticket
    // that has not expired and print nothing.
    let flag = if cfg!(target_os = "macos") {
        "--test"
    } else {
        "-s"
    };
    Command::new(KLIST)
        .arg(flag)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn kinit(principal: &str) -> Result<(), String> {
    let mut cmd = Command::new(KINIT);
    if cfg!(target_os = "macos") {
        cmd.arg("--keychain");
    } else {
        cmd.arg("-R");
    }
    let mut child = cmd
        .arg(principal)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run {KINIT}: {e}"))?;

    // With no password to be had it may sit waiting for one nobody can type.
    let deadline = Instant::now() + KINIT_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("kinit did not finish (is the password in the keychain?)".into());
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    if status.success() {
        return Ok(());
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        use std::io::Read as _;
        let _ = pipe.read_to_string(&mut stderr);
    }
    Err(match stderr.lines().next().map(str::trim) {
        Some(line) if !line.is_empty() => line.to_string(),
        _ => format!("kinit exited with {status}"),
    })
}

/// Look at the ticket every few minutes for as long as the process lives.
/// The principal is read each time, so setting or clearing it takes effect
/// without a restart.
pub fn spawn_keeper() {
    let spawned = std::thread::Builder::new()
        .name("kerberos-keeper".into())
        .spawn(|| {
            loop {
                let principal = crate::core::config::Config::load().kerberos_principal;
                ensure_ticket(&principal);
                std::thread::sleep(CHECK_EVERY);
            }
        });
    if let Err(e) = spawned {
        log::warn!("kerberos: could not start the ticket keeper: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_principal_means_tickets_are_left_alone() {
        assert_eq!(ensure_ticket(""), Ticket::NotManaged);
        assert_eq!(ensure_ticket("  "), Ticket::NotManaged);
    }

    #[test]
    fn a_failed_kinit_is_not_repeated_until_it_has_been_a_while() {
        let now = Instant::now();
        let failed = ("me@EXAMPLE.EDU".to_string(), now);
        assert!(may_try(None, "me@EXAMPLE.EDU", now));
        assert!(!may_try(Some(&failed), "me@EXAMPLE.EDU", now));
        assert!(!may_try(
            Some(&failed),
            "me@EXAMPLE.EDU",
            now + RETRY_AFTER_FAILURE - Duration::from_secs(1)
        ));
        assert!(may_try(
            Some(&failed),
            "me@EXAMPLE.EDU",
            now + RETRY_AFTER_FAILURE
        ));
        // Someone fixed the setting: that is a different question.
        assert!(may_try(Some(&failed), "other@EXAMPLE.EDU", now));
    }
}
