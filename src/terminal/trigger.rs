//! Triggers: type text into a pane when what is before its cursor matches a
//! pattern, e.g. to answer a `Password:` prompt. See [`Trigger`].
//!
//! The grid only exists in this process, so matching happens in the reader
//! thread right after a batch of output is fed to it.

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use alacritty_terminal::event::EventListener;
use alacritty_terminal::grid::Dimensions as _;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::Term;
use alacritty_terminal::term::cell::Flags;
use regex::Regex;

use crate::core::config::Trigger;
use crate::daemon::protocol::AuthAnswer;

/// The compiled triggers of the current config, shared between the pane (which
/// swaps it on a config change) and its reader thread.
pub type SharedTriggers = Arc<RwLock<Arc<TriggerSet>>>;

#[derive(Default)]
pub struct TriggerSet {
    rules: Vec<(Regex, String)>,
}

impl TriggerSet {
    /// Disabled and empty triggers are dropped; one that doesn't compile is
    /// logged and dropped, so a typo can't take the others down with it.
    pub fn compile(triggers: &[Trigger]) -> Self {
        let rules = triggers
            .iter()
            .filter(|t| t.enabled && !t.regex.is_empty())
            .filter_map(|t| match Regex::new(&t.regex) {
                Ok(re) => Some((re, t.text.clone())),
                Err(e) => {
                    log::warn!("ignoring trigger {:?}: {e}", t.regex);
                    None
                }
            })
            .collect();
        Self { rules }
    }

    /// A pane's set, which [`config_changed`] keeps current from then on.
    pub fn shared(triggers: &[Trigger]) -> SharedTriggers {
        let shared = Arc::new(RwLock::new(Arc::new(Self::compile(triggers))));
        PANES.add(&shared);
        shared
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

static AUTH_ANSWERS: RwLock<Vec<AuthAnswer>> = RwLock::new(Vec::new());

/// Keep the enabled triggers where an SSH connection about to be made can
/// find them. The questions a server asks before there is a shell are never
/// drawn in a pane, so the connection answers them itself.
pub fn set_auth_answers(triggers: &[Trigger]) {
    let answers = triggers
        .iter()
        .filter(|t| t.enabled && !t.regex.is_empty())
        .map(|t| AuthAnswer {
            regex: t.regex.clone(),
            text: t.text.clone(),
        })
        .collect();
    if let Ok(mut current) = AUTH_ANSWERS.write() {
        *current = answers;
    }
}

pub fn current_auth_answers() -> Vec<AuthAnswer> {
    AUTH_ANSWERS.read().map(|a| a.clone()).unwrap_or_default()
}

/// Every live pane's set, so a config change reaches all of them.
///
/// Handing the new config to panes one by one missed the ones the caller did
/// not have in hand: panes of another window or workspace, and every pane when
/// the change came from the config file rather than the settings page. A
/// trigger added there did nothing until the pane was reopened.
#[derive(Default)]
struct Panes(std::sync::Mutex<Vec<std::sync::Weak<RwLock<Arc<TriggerSet>>>>>);

static PANES: Panes = Panes(std::sync::Mutex::new(Vec::new()));

impl Panes {
    fn add(&self, shared: &SharedTriggers) {
        let mut panes = self.0.lock().unwrap_or_else(|e| e.into_inner());
        panes.retain(|p| p.strong_count() > 0);
        panes.push(Arc::downgrade(shared));
    }

    fn replace_all(&self, triggers: &[Trigger]) {
        let set = Arc::new(TriggerSet::compile(triggers));
        let panes = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for pane in panes.iter().filter_map(std::sync::Weak::upgrade) {
            if let Ok(mut current) = pane.write() {
                *current = set.clone();
            }
        }
    }
}

/// The config's triggers changed, however that happened: hand them to every
/// open pane and to the SSH logins still to come.
pub fn config_changed(triggers: &[Trigger]) {
    // The config changes for every setting there is. Swapping the set re-arms
    // every trigger, so one whose prompt is still on screen would answer it a
    // second time: only do it when the triggers themselves are different.
    static LAST: std::sync::Mutex<Option<Vec<Trigger>>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.as_deref() == Some(triggers) {
        return;
    }
    *last = Some(triggers.to_vec());
    PANES.replace_all(triggers);
    set_auth_answers(triggers);
}

/// Swap in the triggers of a new config.
pub fn replace(shared: &SharedTriggers, triggers: &[Trigger]) {
    if let Ok(mut set) = shared.write() {
        *set = Arc::new(TriggerSet::compile(triggers));
    }
}

/// One pane's trigger state: which triggers already fired for the line the
/// cursor is on.
pub struct Matcher {
    shared: SharedTriggers,
    set: Arc<TriggerSet>,
    fired: Vec<Fired>,
}

/// Where one trigger stands for the line it last matched.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fired {
    No,
    /// Sent its text, and the line still matches.
    Yes,
    /// Sent its text, and the line stopped matching at this moment.
    Gone(Instant),
}

/// How long a line must have stopped matching before the same trigger may
/// answer it again.
///
/// The cursor does not only leave a prompt when the prompt is answered. A
/// terminal multiplexer repaints its status line every few seconds, moving the
/// cursor there and back, and a batch of output can end in the middle of that:
/// the prompt reads as gone for an instant and then is back. Re-arming at once
/// typed the password a second time, into whatever came after the prompt.
const REARM_AFTER: Duration = Duration::from_millis(400);

impl Matcher {
    pub fn new(shared: SharedTriggers) -> Self {
        Self {
            shared,
            set: Arc::default(),
            fired: Vec::new(),
        }
    }

    /// Whether any trigger is configured. Cheap enough to ask per batch, and
    /// it lets the reader skip locking the grid when there are none.
    pub fn active(&mut self) -> bool {
        self.refresh();
        !self.set.is_empty()
    }

    fn refresh(&mut self) {
        let Ok(current) = self.shared.read() else {
            return;
        };
        if !Arc::ptr_eq(&current, &self.set) {
            self.set = current.clone();
            self.fired = vec![Fired::No; self.set.rules.len()];
        }
    }

    /// The texts to send now, given the line before the cursor (`None` when
    /// there is none).
    pub fn check(&mut self, line: Option<&str>) -> Vec<String> {
        self.check_at(line, Instant::now())
    }

    fn check_at(&mut self, line: Option<&str>, now: Instant) -> Vec<String> {
        let mut out = Vec::new();
        for ((re, text), fired) in self.set.rules.iter().zip(&mut self.fired) {
            let matched = line.is_some_and(|l| re.is_match(l));
            let gone_long_enough =
                |since: Instant| now.saturating_duration_since(since) >= REARM_AFTER;
            *fired = match (*fired, matched) {
                (Fired::No, true) => {
                    out.push(text.clone());
                    Fired::Yes
                }
                (Fired::Gone(since), true) if gone_long_enough(since) => {
                    out.push(text.clone());
                    Fired::Yes
                }
                // Still there, or back after a flicker.
                (_, true) => Fired::Yes,
                (Fired::Yes, false) => Fired::Gone(now),
                (Fired::Gone(since), false) if gone_long_enough(since) => Fired::No,
                (state, false) => state,
            };
        }
        out
    }
}

/// A trigger's text the way the settings page shows it: control characters
/// spelled as escapes, so a trailing Return is a visible `\r`.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The inverse of [`escape`], for what was typed into the settings page.
/// `None` when a backslash is followed by something that isn't an escape.
pub fn unescape(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'e' => out.push('\x1b'),
            'x' => {
                let hex: String = chars.by_ref().take(2).collect();
                if hex.len() != 2 {
                    return None;
                }
                out.push(char::from(u8::from_str_radix(&hex, 16).ok()?));
            }
            _ => return None,
        }
    }
    Some(out)
}

/// How many soft-wrapped rows above the cursor's are read as part of its line.
const MAX_WRAPPED_ROWS: i32 = 8;

/// Writes the logical line up to the cursor into `out` and says whether there
/// is any. A prompt that soft-wrapped is read from where it starts.
///
/// The alternate screen is read like any other: a shell inside tmux or screen
/// lives there, and its prompts are as real as any. In a split, the row holds
/// the neighbouring pane's text too, so a pattern anchored with `$` still
/// finds a prompt and one anchored with `^` may not.
///
/// `out` is the caller's so that a batch doesn't cost an allocation.
pub fn text_before_cursor<T: EventListener>(term: &Term<T>, out: &mut String) -> bool {
    out.clear();
    let grid = term.grid();
    let cursor = grid.cursor.point;
    let columns = grid.columns();
    // With a wrap pending the cursor sits on the cell it last wrote.
    let end = (cursor.column.0 + usize::from(grid.cursor.input_needs_wrap)).min(columns);

    let wraps = |line: i32| {
        grid[Line(line)][Column(columns - 1)]
            .flags
            .contains(Flags::WRAPLINE)
    };
    let mut first = cursor.line.0;
    while first > grid.topmost_line().0
        && cursor.line.0 - first < MAX_WRAPPED_ROWS
        && wraps(first - 1)
    {
        first -= 1;
    }

    for line in first..=cursor.line.0 {
        let row = &grid[Line(line)];
        let cols = if line == cursor.line.0 { end } else { columns };
        out.extend(
            (0..cols)
                .map(|c| &row[Column(c)])
                .filter(|cell| {
                    !cell
                        .flags
                        .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                })
                .map(|cell| cell.c),
        );
    }
    !out.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trigger(regex: &str, text: &str) -> Trigger {
        Trigger {
            regex: regex.into(),
            text: text.into(),
            ..Trigger::default()
        }
    }

    fn matcher(triggers: &[Trigger]) -> Matcher {
        let mut m = Matcher::new(TriggerSet::shared(triggers));
        assert_eq!(m.active(), triggers.iter().any(|t| t.enabled));
        m
    }

    #[test]
    fn a_config_change_reaches_every_open_pane_and_forgets_closed_ones() {
        let panes = Panes::default();
        let pane = |triggers: &[Trigger]| {
            let shared = Arc::new(RwLock::new(Arc::new(TriggerSet::compile(triggers))));
            panes.add(&shared);
            shared
        };
        let open = pane(&[]);
        let closed = pane(&[]);
        let mut m = Matcher::new(open.clone());
        assert!(!m.active());
        drop(closed);

        panes.replace_all(&[trigger("Password: $", "hunter2\r")]);
        assert!(m.active());
        assert_eq!(m.check(Some("Password: ")), ["hunter2\r"]);

        // The dead entry goes the next time a pane opens.
        let _other = pane(&[]);
        assert_eq!(panes.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn an_ssh_login_is_handed_the_enabled_triggers_and_a_secretless_one_none() {
        use crate::core::keychain::{CredentialStore as _, NoCredentials, OsCredentialStore};
        let off = Trigger {
            enabled: false,
            ..trigger("Token: $", "nope")
        };
        set_auth_answers(&[trigger("Password: $", "hunter2\r"), off, trigger("", "x")]);

        let answers = OsCredentialStore.auth_answers();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].regex, "Password: $");
        assert_eq!(answers[0].text, "hunter2\r");
        assert!(NoCredentials.auth_answers().is_empty());
    }

    #[test]
    fn fires_once_per_match_and_rearms_when_the_line_stops_matching() {
        let mut m = matcher(&[trigger(r"(?i)password:\s*$", "hunter2\r")]);
        let t = Instant::now();
        let later = |ms| t + Duration::from_millis(ms);
        assert!(m.check_at(Some("ls"), t).is_empty());
        assert_eq!(m.check_at(Some("Password: "), t), ["hunter2\r"]);
        // More output with the same line on screen must not answer twice.
        assert!(m.check_at(Some("Password: "), later(10)).is_empty());
        // Enter was pressed: the cursor is on a fresh line.
        assert!(m.check_at(None, later(20)).is_empty());
        // The same prompt, asked again a while later, is a new question.
        assert_eq!(m.check_at(Some("Password: "), later(2_000)), ["hunter2\r"]);
    }

    /// tmux repaints its status line with the cursor parked there for a
    /// moment. A batch that ends mid-repaint shows the prompt gone and the
    /// next shows it back: that is not a second prompt.
    #[test]
    fn a_prompt_that_only_flickered_away_is_not_answered_twice() {
        let mut m = matcher(&[trigger("Password: $", "hunter2\r")]);
        let t = Instant::now();
        let later = |ms| t + Duration::from_millis(ms);
        assert_eq!(m.check_at(Some("Password: "), t), ["hunter2\r"]);
        assert!(
            m.check_at(Some(" 0:bash  CPU:15%"), later(5_000))
                .is_empty()
        );
        assert!(m.check_at(Some("Password: "), later(5_003)).is_empty());
        // And again, however many times.
        assert!(
            m.check_at(Some(" 0:bash  CPU:16%"), later(10_000))
                .is_empty()
        );
        assert!(m.check_at(Some("Password: "), later(10_002)).is_empty());
    }

    #[test]
    fn skips_disabled_and_invalid_triggers() {
        let mut off = trigger("a", "x");
        off.enabled = false;
        let set = TriggerSet::compile(&[off, trigger("(", "x"), trigger("", "x")]);
        assert!(set.is_empty());
    }

    #[test]
    fn a_config_change_swaps_the_rules() {
        let shared = TriggerSet::shared(&[trigger("a$", "1")]);
        let mut m = Matcher::new(shared.clone());
        assert_eq!(
            m.check(Some("a")),
            Vec::<String>::new(),
            "not refreshed yet"
        );
        assert!(m.active());
        assert_eq!(m.check(Some("a")), ["1"]);
        replace(&shared, &[trigger("b$", "2")]);
        assert!(m.active());
        assert_eq!(m.check(Some("b")), ["2"]);
    }

    fn line_after(bytes: &[u8]) -> Option<String> {
        use alacritty_terminal::event::VoidListener;
        use alacritty_terminal::vte::ansi;

        let size = crate::terminal::size::TermSize::new(10, 4);
        let mut term = Term::new(
            alacritty_terminal::term::Config::default(),
            &size,
            VoidListener,
        );
        let mut processor: ansi::Processor = ansi::Processor::new();
        processor.advance(&mut term, bytes);
        let mut out = String::new();
        text_before_cursor(&term, &mut out).then_some(out)
    }

    #[test]
    fn reads_the_line_up_to_the_cursor() {
        assert_eq!(line_after(b"ls\r\nPass: ").as_deref(), Some("Pass: "));
        assert_eq!(line_after(b"done\r\n"), None);
    }

    #[test]
    fn a_line_that_fills_the_row_keeps_its_last_cell() {
        // Ten columns, ten characters: the wrap is pending, not taken.
        assert_eq!(line_after(b"Password: ").as_deref(), Some("Password: "));
        assert_eq!(line_after(b"Passphrase").as_deref(), Some("Passphrase"));
    }

    #[test]
    fn a_soft_wrapped_prompt_is_read_from_its_start() {
        assert_eq!(
            line_after(b"x\r\nEnter password: ").as_deref(),
            Some("Enter password: ")
        );
    }

    #[test]
    fn a_prompt_inside_a_full_screen_multiplexer_is_read_too() {
        assert_eq!(
            line_after(b"\x1b[?1049h\x1b[2;1HPassword: ").as_deref(),
            Some("Password: ")
        );
    }

    #[test]
    fn escapes_round_trip() {
        let text = "pass\\word\r\n\t\x1b[A";
        assert_eq!(escape(text), r"pass\\word\r\n\t\x1b[A");
        assert_eq!(unescape(&escape(text)).as_deref(), Some(text));
        assert_eq!(unescape(r"a\e\x41").as_deref(), Some("a\x1bA"));
        assert_eq!(unescape(r"a\q"), None);
        assert_eq!(unescape(r"a\x4"), None);
        assert_eq!(unescape("a\\"), None);
    }
}
