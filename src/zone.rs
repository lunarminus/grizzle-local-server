//! Time zones by IANA name ("America/Denver").
//!
//! A zone's rules come from the system's time zone database (`/usr/share/zoneinfo`, or `$TZDIR`)
//! if it has that zone, as they did for the Python server, and otherwise from the copy built into
//! the binary (a system may have no database, or one without the older names such as
//! "US/Mountain"). Governments change these rules with little notice (British Columbia stopped
//! changing its clocks in 2026), and a server that switches a charger by the clock is an hour out
//! the moment its rules are stale: the system's copy is updated with the operating system, the
//! built-in one with the `jiff-tzdb` crate.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use jiff::tz::{TimeZone, TimeZoneDatabase};

/// The zone this machine keeps its own clock in: what `TZ` says, in any of the spellings the
/// system takes, else `/etc/localtime`; UTC if neither says anything. (For the times in the
/// log. Schedules go by the zone that is configured, and never by where the server happens
/// to run.)
pub fn local() -> TimeZone {
    let rules = TimeZone::try_system().ok().or_else(|| {
        // "CET-1CEST": summer time, but not from when to when. The C library then goes
        // by the rule the United States use, and so did every earlier version's log.
        let zone = std::env::var("TZ").ok()?;
        let zone = zone.trim_start_matches(':');
        (!zone.is_empty() && !zone.contains(',')).then(|| TimeZone::posix(&format!("{zone},M3.2.0,M11.1.0")).ok())?
    });
    rules.unwrap_or(TimeZone::UTC)
}

/// Every zone asked for so far. A zone is kept for as long as the process runs, so its rules
/// are read once; only names the database knows get in, so there are a few hundred at most.
static KNOWN: Mutex<Option<HashMap<String, TimeZone>>> = Mutex::new(None);

/// The zone with this name, spelled exactly as the database has it.
pub fn named(name: &str) -> Result<TimeZone, String> {
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    let known = known.get_or_insert_with(HashMap::new);
    if let Some(rules) = known.get(name) {
        return Ok(rules.clone());
    }
    static BUILT_IN: OnceLock<TimeZoneDatabase> = OnceLock::new();
    let built_in = BUILT_IN.get_or_init(TimeZoneDatabase::bundled);
    // A database looks names up without regard to case; the name is stored as it was given,
    // and "america/denver" is not something another reader of the file would know.
    let rules = [jiff::tz::db(), built_in]
        .into_iter()
        .filter_map(|database| database.get(name).ok())
        .find(|rules| rules.iana_name() == Some(name))
        .ok_or_else(|| format!("unknown time zone {name:?}"))?;
    known.insert(name.to_string(), rules.clone());
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;

    fn offset_hours(tz: &TimeZone, y: i16, m: i8, d: i8, h: i8) -> f64 {
        let instant = date(y, m, d).at(h, 0, 0, 0).to_zoned_datetime(TimeZone::UTC).unwrap().timestamp();
        f64::from(tz.to_offset(instant).seconds()) / 3600.0
    }

    #[test]
    fn zones_are_found_by_their_exact_name() {
        assert_eq!(named("America/Denver").unwrap().iana_name(), Some("America/Denver"));
        assert_eq!(named("UTC").unwrap().iana_name(), Some("UTC"));
        assert_eq!(named("Etc/UTC").unwrap().iana_name(), Some("Etc/UTC"));
        assert_eq!(named("US/Mountain").unwrap().iana_name(), Some("US/Mountain")); // an old name not every system keeps
        for name in ["", "america/denver", "Mars/Olympus", "America/Denver ", "../etc/passwd", "/etc/localtime"] {
            assert!(named(name).is_err(), "{name:?}");
            assert!(!KNOWN.lock().unwrap().as_ref().unwrap().contains_key(name), "{name:?} is not kept");
        }
        // Asked for twice, it is the same zone and nothing more is kept.
        assert_eq!(named("Europe/Berlin"), named("Europe/Berlin"));
        assert_eq!(TimeZone::UTC.iana_name(), Some("UTC"));
    }

    #[test]
    fn offsets_follow_the_clock_changes() {
        let denver = named("America/Denver").unwrap();
        assert_eq!(offset_hours(&denver, 2026, 1, 15, 12), -7.0);
        assert_eq!(offset_hours(&denver, 2026, 7, 15, 12), -6.0);
        assert_eq!(offset_hours(&named("Asia/Kolkata").unwrap(), 2026, 7, 15, 12), 5.5);
        assert_eq!(offset_hours(&TimeZone::UTC, 2026, 7, 15, 12), 0.0);
        // Rules that only exist as "from now on" in the database still apply decades out.
        let berlin = named("Europe/Berlin").unwrap();
        assert_eq!(offset_hours(&berlin, 2090, 7, 15, 12), 2.0);
        assert_eq!(offset_hours(&berlin, 2090, 1, 15, 12), 1.0);
    }

    /// The rules must not be older than what the Python server used (tzdata 2026): since
    /// November 2026 British Columbia, Alberta and Manitoba no longer set their clocks back.
    #[test]
    fn the_rules_are_recent() {
        for (name, hours) in [("America/Vancouver", -7.0), ("America/Edmonton", -6.0), ("America/Winnipeg", -5.0)] {
            assert_eq!(offset_hours(&named(name).unwrap(), 2026, 12, 1, 12), hours, "{name}");
        }
        // The copy built into the binary, which is what a system without a database gets.
        let built_in = TimeZoneDatabase::bundled().get("America/Vancouver").unwrap();
        assert_eq!(offset_hours(&built_in, 2026, 12, 1, 12), -7.0);
    }
}
