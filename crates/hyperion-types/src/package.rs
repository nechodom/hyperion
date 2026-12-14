//! Care-package ("balíček péče") DTOs — the paid entitlement layer.
//!
//! Sibling of `profile.rs`, with two deliberate differences. A profile is a
//! TEMPLATE whose values are copied onto a hosting once and then forgotten;
//! a package is an ENTITLEMENT that stays bound to the hosting — it records
//! that the customer paid for a set of features, and it is re-asserted
//! continuously, so a paid feature switched off by hand comes back. And a
//! hosting carries exactly one profile but may hold several packages at
//! once, which is why every feature below is tri-state instead of a bool.
//!
//! Nothing here charges anyone: pricing is display text plus the reminder
//! clock the existing billing sweep already reads.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::HostingId;

/// Tri-state intent a package expresses about ONE boolean feature.
///
/// `Leave` — not `Off` — is the default, and it is what makes packages
/// composable: a "Backup" package and a "Monitoring" package can be active
/// on the same hosting without each switching the other's feature off.
/// Only `On`/`Off` are enforced; `Leave` means the package has no opinion,
/// so whatever the customer set themselves survives.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum FeatureToggle {
    #[default]
    Leave,
    On,
    Off,
}

impl FeatureToggle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Leave => "leave",
            Self::On => "on",
            Self::Off => "off",
        }
    }

    /// What this package forces the feature to, or `None` when it does not
    /// care. Enforcement and restore code should branch on THIS rather than
    /// on the string — the tri-state only buys anything if "no opinion" is
    /// impossible to confuse with "off".
    pub fn forces(self) -> Option<bool> {
        match self {
            Self::Leave => None,
            Self::On => Some(true),
            Self::Off => Some(false),
        }
    }

    pub fn is_leave(self) -> bool {
        matches!(self, Self::Leave)
    }

    /// Lenient parse of a value read back from the DB or an older agent.
    /// Anything unrecognised becomes `Leave`, the fail-safe direction: a
    /// garbled value makes the package ignore the feature rather than force
    /// a state nobody asked for.
    pub fn from_stored(s: &str) -> Self {
        Self::from_str(s.trim()).unwrap_or(Self::Leave)
    }

    /// Resolve what two packages on the SAME hosting say about one feature.
    /// `On` wins over `Off`, and `Leave` never overrides anything: a
    /// customer paying for a feature must not lose it because another
    /// package they also hold pins it off or says nothing.
    pub fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::On, _) | (_, Self::On) => Self::On,
            (Self::Off, _) | (_, Self::Off) => Self::Off,
            _ => Self::Leave,
        }
    }
}

impl fmt::Display for FeatureToggle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FeatureToggle {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "leave" => Ok(Self::Leave),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            other => Err(format!("unknown feature toggle: {other}")),
        }
    }
}

/// The backup feature — the one that is not a boolean. A package either
/// leaves the site's cadence alone or pins it to one of the values the
/// per-node scheduled-backup driver understands (`hosting_kv` key
/// `backup_cadence`). `Custom` pins the cadence to "every N days", where N
/// travels alongside in [`PackageFeatures::backup_interval_days`] — exactly
/// the shape a profile carries (migration 070).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum BackupCadence {
    #[default]
    Leave,
    Off,
    Daily,
    Weekly,
    Monthly,
    /// "Every N days" — the period is `PackageFeatures::backup_interval_days`,
    /// not encoded here, so this stays `Copy` and one lowercase word on the
    /// wire like the presets.
    Custom,
}

impl BackupCadence {
    /// Does this package say nothing about backups, or say "off"?
    ///
    /// The question "is this customer OWED backups?" — which is not the same
    /// as "is the toggle non-default". `Leave` means the package has no
    /// opinion and `Off` means it actively sells their absence; neither is a
    /// promise the panel has to keep.
    pub fn is_leave_or_off(self) -> bool {
        matches!(self, Self::Leave | Self::Off)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Leave => "leave",
            Self::Off => "off",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
            Self::Custom => "custom",
        }
    }

    /// The value to write into `hosting_kv` `backup_cadence`, or `None`
    /// when the package leaves the cadence alone. `Off` is a real value
    /// here ("this package pins backups off"), which is precisely what
    /// `Leave` is not.
    pub fn kv_value(self) -> Option<&'static str> {
        match self {
            Self::Leave => None,
            other => Some(other.as_str()),
        }
    }

    pub fn is_leave(self) -> bool {
        matches!(self, Self::Leave)
    }

    /// See [`FeatureToggle::from_stored`] — same fail-safe to `Leave`.
    pub fn from_stored(s: &str) -> Self {
        Self::from_str(s.trim()).unwrap_or(Self::Leave)
    }

    /// Backup period in seconds for resolving two packages, given the custom
    /// interval that rides with the cadence. `None` = "runs no backup to
    /// compare": `Leave` (no opinion), `Off` (sells their absence), or a
    /// `Custom` whose interval is out of the 1..=365 range the scheduler
    /// honours. A shorter period is more backup, so it wins.
    fn effective_secs(self, interval_days: i64) -> Option<i64> {
        match self {
            Self::Leave | Self::Off => None,
            Self::Daily => Some(86_400),
            Self::Weekly => Some(7 * 86_400),
            Self::Monthly => Some(30 * 86_400),
            Self::Custom => (1..=365)
                .contains(&interval_days)
                .then_some(interval_days * 86_400),
        }
    }

    /// Resolve two packages on the same hosting where NEITHER runs a
    /// schedule (both `Leave`/`Off`): `Off` beats `Leave`, `Leave` never
    /// overrides. Two running schedules are ranked by period in
    /// [`PackageFeatures::combine_backup`] instead, which is the only path
    /// that can see the custom interval — `Custom` therefore ranks below
    /// every real preset here and this method is never asked to compare it.
    pub fn combine(self, other: Self) -> Self {
        fn rank(c: BackupCadence) -> u8 {
            match c {
                BackupCadence::Leave => 0,
                BackupCadence::Off => 1,
                BackupCadence::Custom => 2,
                BackupCadence::Monthly => 3,
                BackupCadence::Weekly => 4,
                BackupCadence::Daily => 5,
            }
        }
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

impl fmt::Display for BackupCadence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BackupCadence {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "leave" => Ok(Self::Leave),
            "off" => Ok(Self::Off),
            "daily" => Ok(Self::Daily),
            "weekly" => Ok(Self::Weekly),
            "monthly" => Ok(Self::Monthly),
            "custom" => Ok(Self::Custom),
            other => Err(format!("unknown backup cadence: {other}")),
        }
    }
}

/// How often the customer receives the CARE REPORT — the periodic e-mail
/// that tells them, in plain language, what the package actually did for
/// their site: attacks blocked, updates applied, backups taken, uptime.
///
/// Modelled on [`BackupCadence`] rather than on [`FeatureToggle`] because
/// it is the same kind of feature: not a boolean, and part of the same
/// tri-state bundle. `Leave` means the package has no opinion, `Off` is a
/// real instruction ("this package pins reports off"), and the three
/// cadences are the values written to `hosting_kv` (`report_cadence`).
///
/// `Monthly` is the cadence to sell: it lines up with the usual billing
/// interval, so the report lands next to the invoice it justifies.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ReportCadence {
    #[default]
    Leave,
    Off,
    Weekly,
    Monthly,
    Quarterly,
}

impl ReportCadence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Leave => "leave",
            Self::Off => "off",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
            Self::Quarterly => "quarterly",
        }
    }

    /// The value to write into `hosting_kv` `report_cadence`, or `None`
    /// when the package leaves the cadence alone. Same split as
    /// [`BackupCadence::kv_value`]: `Off` is a value, `Leave` is not.
    pub fn kv_value(self) -> Option<&'static str> {
        match self {
            Self::Leave => None,
            other => Some(other.as_str()),
        }
    }

    pub fn is_leave(self) -> bool {
        matches!(self, Self::Leave)
    }

    /// See [`FeatureToggle::from_stored`] — same fail-safe to `Leave`.
    pub fn from_stored(s: &str) -> Self {
        Self::from_str(s.trim()).unwrap_or(Self::Leave)
    }

    /// How much reporting this cadence buys. Only used to resolve two
    /// packages that both pin a cadence.
    fn frequency_rank(self) -> u8 {
        match self {
            Self::Leave => 0,
            Self::Off => 1,
            Self::Quarterly => 2,
            Self::Monthly => 3,
            Self::Weekly => 4,
        }
    }

    /// Resolve two packages on the same hosting: the more frequent
    /// cadence wins, for the same reason it does for backups — a customer
    /// who bought a weekly report keeps it while also holding a package
    /// that only promises quarterly.
    pub fn combine(self, other: Self) -> Self {
        if other.frequency_rank() > self.frequency_rank() {
            other
        } else {
            self
        }
    }
}

impl fmt::Display for ReportCadence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReportCadence {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "leave" => Ok(Self::Leave),
            "off" => Ok(Self::Off),
            "weekly" => Ok(Self::Weekly),
            "monthly" => Ok(Self::Monthly),
            "quarterly" => Ok(Self::Quarterly),
            other => Err(format!("unknown report cadence: {other}")),
        }
    }
}

/// What a package says about the OWASP Core Rule Set tier of the site's
/// firewall (ModSecurity v3, `hostings.crs_mode`). Same tri-state idea as
/// [`FeatureToggle`] with two "on" strengths: `Detect` evaluates and logs,
/// `Block` refuses. `Leave` = no opinion.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum CrsPin {
    #[default]
    Leave,
    Off,
    Detect,
    Block,
}

impl CrsPin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Leave => "leave",
            Self::Off => "off",
            Self::Detect => "detect",
            Self::Block => "block",
        }
    }

    /// The site mode this package forces, or `None` when it does not care.
    pub fn forces(self) -> Option<crate::crs::CrsMode> {
        match self {
            Self::Leave => None,
            Self::Off => Some(crate::crs::CrsMode::Off),
            Self::Detect => Some(crate::crs::CrsMode::Detect),
            Self::Block => Some(crate::crs::CrsMode::Block),
        }
    }

    pub fn is_leave(self) -> bool {
        matches!(self, Self::Leave)
    }

    /// See [`FeatureToggle::from_stored`] — same fail-safe to `Leave`.
    pub fn from_stored(s: &str) -> Self {
        Self::from_str(s.trim()).unwrap_or(Self::Leave)
    }

    fn rank(self) -> u8 {
        match self {
            Self::Leave => 0,
            Self::Off => 1,
            Self::Detect => 2,
            Self::Block => 3,
        }
    }

    /// Two packages on one hosting: the stronger protection wins, as `On`
    /// beats `Off` for the booleans — a customer paying for blocking keeps
    /// it while also holding a package that only asks for detection.
    pub fn combine(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

impl fmt::Display for CrsPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CrsPin {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "leave" => Ok(Self::Leave),
            "off" => Ok(Self::Off),
            "detect" => Ok(Self::Detect),
            "block" => Ok(Self::Block),
            other => Err(format!("unknown core rule set setting: {other}")),
        }
    }
}

/// The firewall level one select in the package form stands for, folded from
/// [`PackageFeatures::hardening`] + [`PackageFeatures::firewall_strict`].
pub const FIREWALL_CHOICES: [(&str, &str); 4] = [
    ("leave", "Leave as is"),
    ("off", "Off"),
    ("standard", "Standard"),
    ("strict", "Strict"),
];

/// The bundle of capabilities a package sells.
///
/// Each field names a feature hyperion already has, and each lives
/// somewhere different — which is exactly why the package layer exists.
/// Activation must go through the existing setter/RPC for each one (they do
/// real work: rewriting vhosts, seeding schedules); this struct only says
/// WHAT the package wants, never how to get there.
///
/// Everything defaults to `Leave`, so a freshly created package is a no-op
/// until the admin turns something on.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PackageFeatures {
    /// Keyless WP minor/patch auto-updates — `hosting_kv` `wp_auto_update`
    /// on the owning node.
    #[serde(default)]
    pub wp_auto_update: FeatureToggle,
    /// Core/plugin checksum + malware scanning — `hosting_kv`
    /// `integrity_scan` on the owning node.
    #[serde(default)]
    pub integrity_scan: FeatureToggle,
    /// Uptime monitoring — `hostings.monitor_enabled`, set via the monitor
    /// RPC.
    #[serde(default)]
    pub monitoring: FeatureToggle,
    /// The per-site firewall (WAF): On puts it on Standard (or keeps a
    /// stricter level) — Strict when [`Self::firewall_strict`] — Off turns it
    /// off; `hostings.waf_level`, set via the vhost-options RPC. The wp-admin
    /// lock is never a package's to set. The field keeps its historical name
    /// on the wire so an older node still reads the on/off half.
    #[serde(default)]
    pub hardening: FeatureToggle,
    /// With `hardening = On`: the firewall is held at Strict, not merely at
    /// least Standard. Ignored otherwise. An older node does not know it and
    /// enforces Standard — the safe degradation.
    #[serde(default)]
    pub firewall_strict: bool,
    /// The OWASP Core Rule Set tier of the same firewall
    /// (`hostings.crs_mode`). Needs the ModSecurity engine on the owning
    /// node; without it the setting is stored and the operator is told.
    #[serde(default)]
    pub crs: CrsPin,
    /// Brute-force protection: the per-site HTTP brute-force scan
    /// (`hosting_kv` `http_bruteforce_scan_enabled` on the owning node). With
    /// `On`, the drift tick also checks the node actually runs it (fail2ban on,
    /// fresh scanner evidence) and tells the operator when it does not.
    #[serde(default)]
    pub bruteforce: FeatureToggle,
    /// Recurring backups — `hosting_kv` `backup_cadence` on the owning
    /// node.
    #[serde(default)]
    pub backup_cadence: BackupCadence,
    /// Custom backup period in days, used ONLY when `backup_cadence ==
    /// Custom` (the presets carry their own fixed schedule). Seeded into
    /// `hosting_kv` `backup_interval_days` on the owning node. 0 = none.
    #[serde(default)]
    pub backup_interval_days: i64,
    /// Retention overrides seeded onto the hosting (`hosting_kv`
    /// `backup_keep_days` / `backup_keep_last`): keep archives this many
    /// days / keep at least this many. They ride with the cadence — a
    /// package that leaves backups alone (`Leave`) contributes none — and 0
    /// means "no opinion", so the node-wide `[backup_retention]` rule
    /// stands. Same shape a profile seeds (migration 070).
    #[serde(default)]
    pub backup_keep_days: i64,
    #[serde(default)]
    pub backup_keep_last: i64,
    /// Periodic care report to the customer — `hosting_kv`
    /// `report_cadence` on the owning node. The only feature here the
    /// customer SEES; the other five are invisible when they work, which
    /// is precisely what the report exists to fix.
    #[serde(default)]
    pub report_cadence: ReportCadence,
}

impl PackageFeatures {
    /// True when the package forces nothing at all — it sells no
    /// capability, which is worth warning the admin about before they
    /// charge for it.
    pub fn is_noop(&self) -> bool {
        self.forced_count() == 0
    }

    /// How many features this package actually forces. Drives the
    /// "N features" badge.
    pub fn forced_count(&self) -> usize {
        [
            self.wp_auto_update.is_leave(),
            self.integrity_scan.is_leave(),
            self.monitoring.is_leave(),
            self.hardening.is_leave(),
            self.crs.is_leave(),
            self.bruteforce.is_leave(),
            self.backup_cadence.is_leave(),
            self.report_cadence.is_leave(),
        ]
        .iter()
        .filter(|left_alone| !**left_alone)
        .count()
    }

    /// Fold the bundles of two packages held by the SAME hosting into the
    /// single state to enforce. Per-field rules in [`FeatureToggle::combine`]
    /// and [`Self::combine_backup`]; the short version is that the customer
    /// keeps the most they paid for.
    pub fn combine(self, other: Self) -> Self {
        let (backup_cadence, backup_interval_days, backup_keep_days, backup_keep_last) =
            self.combine_backup(other);
        let hardening = self.hardening.combine(other.hardening);
        Self {
            wp_auto_update: self.wp_auto_update.combine(other.wp_auto_update),
            integrity_scan: self.integrity_scan.combine(other.integrity_scan),
            monitoring: self.monitoring.combine(other.monitoring),
            hardening,
            // Strict is the stronger promise: either package holding the
            // firewall on at Strict makes it Strict.
            firewall_strict: hardening == FeatureToggle::On
                && ((self.hardening == FeatureToggle::On && self.firewall_strict)
                    || (other.hardening == FeatureToggle::On && other.firewall_strict)),
            crs: self.crs.combine(other.crs),
            bruteforce: self.bruteforce.combine(other.bruteforce),
            backup_cadence,
            backup_interval_days,
            backup_keep_days,
            backup_keep_last,
            report_cadence: self.report_cadence.combine(other.report_cadence),
        }
    }

    /// The firewall level as the package form's one select names it:
    /// `leave` | `off` | `standard` | `strict`.
    pub fn firewall_choice(&self) -> &'static str {
        match (self.hardening, self.firewall_strict) {
            (FeatureToggle::Leave, _) => "leave",
            (FeatureToggle::Off, _) => "off",
            (FeatureToggle::On, false) => "standard",
            (FeatureToggle::On, true) => "strict",
        }
    }

    /// Set [`Self::hardening`] + [`Self::firewall_strict`] from the form's
    /// select. Anything unrecognised is `leave` — the package then has no
    /// opinion, never a forced state nobody chose.
    pub fn set_firewall_choice(&mut self, choice: &str) {
        let (h, strict) = match choice.trim() {
            "off" => (FeatureToggle::Off, false),
            "standard" | "on" => (FeatureToggle::On, false),
            "strict" => (FeatureToggle::On, true),
            _ => (FeatureToggle::Leave, false),
        };
        self.hardening = h;
        self.firewall_strict = strict;
    }

    /// The WAF level this bundle holds the site at, or `None` when it leaves
    /// the firewall alone. `On` without Strict is "at least Standard": the
    /// caller keeps a stricter level the operator set by hand.
    pub fn firewall_level(&self) -> Option<crate::waf::WafLevel> {
        match (self.hardening, self.firewall_strict) {
            (FeatureToggle::Leave, _) => None,
            (FeatureToggle::Off, _) => Some(crate::waf::WafLevel::Off),
            (FeatureToggle::On, false) => Some(crate::waf::WafLevel::Standard),
            (FeatureToggle::On, true) => Some(crate::waf::WafLevel::Strict),
        }
    }

    /// Resolve the backup half of two bundles: the cadence, the custom
    /// interval that travels with it, and the two retention overrides. The
    /// customer keeps the most they paid for — the more frequent schedule
    /// and the longer / deeper history — the same principle as `On` beating
    /// `Off` for the booleans.
    fn combine_backup(self, other: Self) -> (BackupCadence, i64, i64, i64) {
        // Cadence and its interval move together, ranked by how often each
        // side actually runs a backup: a `custom every 3 days` is not
        // overridden by a coarser `weekly`, nor a `daily` by a `custom every
        // 90 days` — comparing enum ranks alone could not tell those apart.
        let a = self
            .backup_cadence
            .effective_secs(self.backup_interval_days);
        let b = other
            .backup_cadence
            .effective_secs(other.backup_interval_days);
        let (cadence, interval) = match (a, b) {
            (Some(sa), Some(sb)) if sb < sa => (other.backup_cadence, other.backup_interval_days),
            (Some(_), Some(_)) => (self.backup_cadence, self.backup_interval_days),
            // One side runs backups, the other does not (`Off`, or a `Custom`
            // with no usable interval): the running one wins.
            (Some(_), None) => (self.backup_cadence, self.backup_interval_days),
            (None, Some(_)) => (other.backup_cadence, other.backup_interval_days),
            // Neither runs a schedule. `Off` beats `Leave`, `Leave` never
            // overrides (the enum combine encodes that), and there is no
            // interval to keep.
            (None, None) => (self.backup_cadence.combine(other.backup_cadence), 0),
        };
        // Retention is a promise ABOUT backups, so a package that leaves the
        // cadence alone contributes none — it must not silently lengthen a
        // history another package is responsible for. Among packages that do
        // speak, the longer / deeper wins.
        let retention = |b: Self| {
            if b.backup_cadence.is_leave() {
                (0, 0)
            } else {
                (b.backup_keep_days, b.backup_keep_last)
            }
        };
        let (ad, al) = retention(self);
        let (bd, bl) = retention(other);
        (cadence, interval, ad.max(bd), al.max(bl))
    }
}

/// Lifecycle of one activation. Two states on purpose: a package is either
/// being enforced and carrying a reminder clock, or it is history. Anything
/// richer (past-due, suspended) would be billing-system machinery this
/// feature deliberately does not have.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PackageState {
    #[default]
    Active,
    Cancelled,
}

impl PackageState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Lenient parse of a stored value. Unlike the feature toggles this
    /// fails safe to `Cancelled`: a state we cannot read must not be
    /// enforced or billed. The column's CHECK constraint makes it
    /// unreachable in practice.
    pub fn from_stored(s: &str) -> Self {
        Self::from_str(s.trim()).unwrap_or(Self::Cancelled)
    }
}

impl fmt::Display for PackageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PackageState {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(format!("unknown package state: {other}")),
        }
    }
}

/// Shape version written into `hosting_packages.prior_state_json`. Bump
/// only for a change an older reader would misinterpret.
pub const PRIOR_STATE_VERSION: u32 = 1;

fn default_prior_state_version() -> u32 {
    PRIOR_STATE_VERSION
}

/// The live values of the five package features for one hosting, read from
/// the owning node immediately before an activation writes to it. Input to
/// [`PackagePriorState::capture`].
///
/// No `Default`: every field must be a value actually observed on the node.
/// A guessed "prior" state is worse than none, because cancellation will
/// faithfully restore it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveFeatureState {
    pub wp_auto_update: bool,
    pub integrity_scan: bool,
    pub monitoring: bool,
    pub hardening: bool,
    /// The site's WAF level right now (`off` | `standard` | `strict`), so a
    /// Strict package sees a Standard site as drifted and a cancel puts back
    /// the exact level, not just "on".
    pub waf_level: crate::waf::WafLevel,
    /// The Core Rule Set mode right now.
    pub crs: crate::crs::CrsMode,
    /// The per-site HTTP brute-force scan is on (absent key = on).
    pub bruteforce: bool,
    /// Concrete cadence currently in `hosting_kv` — never `Leave`, which is
    /// a package intent, not a site state ("no cadence" is `Off`).
    pub backup_cadence: BackupCadence,
    /// The custom period and retention overrides currently in `hosting_kv`
    /// (`backup_interval_days` / `backup_keep_days` / `backup_keep_last`), 0
    /// when unset. Read so the drift tick writes only where a value moved
    /// and a cancel restores exactly what was there before.
    pub backup_interval_days: i64,
    pub backup_keep_days: i64,
    pub backup_keep_last: i64,
}

/// What each feature a package FORCES was set to immediately before the
/// activation touched it — the exact thing cancellation restores.
///
/// A field is `Some` only when the package forced that feature. `None`
/// means "this package left the feature alone", and deactivation must leave
/// it alone too. Without that distinction a cancel has only bad options:
/// leave every paid feature switched on forever, or switch off a feature
/// the customer had enabled themselves long before they bought anything.
///
/// Persisted on the ACTIVATION row, never on the definition, so a cancel
/// still restores correctly after the definition was edited or deleted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagePriorState {
    #[serde(rename = "v", default = "default_prior_state_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wp_auto_update: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_scan: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitoring: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardening: Option<bool>,
    /// The exact WAF level before the package forced the firewall
    /// (`off` | `standard` | `strict`), so a cancel can put a Standard site
    /// back to Standard after a Strict package. `None` on rows written before
    /// it existed — those restore through `hardening` as they always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_level: Option<String>,
    /// Core Rule Set mode before the package forced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crs: Option<String>,
    /// The per-site brute-force scan before the package forced it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bruteforce: Option<bool>,
    /// Prior cadence, e.g. `Weekly`. `None` is the "wasn't forced" case —
    /// `Leave` never appears here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_cadence: Option<BackupCadence>,
    /// Prior custom period + retention overrides in `hosting_kv`, captured
    /// alongside the cadence whenever the package forced backups (0 = the
    /// key was unset). `None` = the package left backups alone, so a cancel
    /// touches none of them. `#[serde(default)]` so a row written before
    /// these keys existed still restores its cadence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_interval_days: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_keep_days: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_keep_last: Option<i64>,
}

impl Default for PackagePriorState {
    fn default() -> Self {
        Self {
            version: PRIOR_STATE_VERSION,
            wp_auto_update: None,
            integrity_scan: None,
            monitoring: None,
            hardening: None,
            waf_level: None,
            crs: None,
            bruteforce: None,
            backup_cadence: None,
            backup_interval_days: None,
            backup_keep_days: None,
            backup_keep_last: None,
        }
    }
}

impl PackagePriorState {
    /// Record the pre-activation value of ONLY the features `features`
    /// forces. `live` is what the owning node reports right now.
    pub fn capture(features: &PackageFeatures, live: &LiveFeatureState) -> Self {
        // The custom interval and retention ride with the cadence: a package
        // that pins backups (cadence not `Leave`) also owns those three keys,
        // so their prior values are captured together and restored together.
        let touches_backups = !features.backup_cadence.is_leave();
        Self {
            version: PRIOR_STATE_VERSION,
            // `.forces().map(...)` rather than a match on on/off: the value
            // recorded is the SITE's, the toggle only decides whether we
            // record it at all.
            wp_auto_update: features
                .wp_auto_update
                .forces()
                .map(|_| live.wp_auto_update),
            integrity_scan: features
                .integrity_scan
                .forces()
                .map(|_| live.integrity_scan),
            monitoring: features.monitoring.forces().map(|_| live.monitoring),
            hardening: features.hardening.forces().map(|_| live.hardening),
            waf_level: features
                .hardening
                .forces()
                .map(|_| live.waf_level.as_str().to_string()),
            crs: features.crs.forces().map(|_| live.crs.as_str().to_string()),
            bruteforce: features.bruteforce.forces().map(|_| live.bruteforce),
            backup_cadence: touches_backups.then_some(live.backup_cadence),
            backup_interval_days: touches_backups.then_some(live.backup_interval_days),
            backup_keep_days: touches_backups.then_some(live.backup_keep_days),
            backup_keep_last: touches_backups.then_some(live.backup_keep_last),
        }
    }

    /// Nothing to restore — either the package forced nothing, or the row
    /// predates the field.
    pub fn is_empty(&self) -> bool {
        self.wp_auto_update.is_none()
            && self.integrity_scan.is_none()
            && self.monitoring.is_none()
            && self.hardening.is_none()
            && self.waf_level.is_none()
            && self.crs.is_none()
            && self.bruteforce.is_none()
            && self.backup_cadence.is_none()
            && self.backup_interval_days.is_none()
            && self.backup_keep_days.is_none()
            && self.backup_keep_last.is_none()
    }
}

/// A package DEFINITION as shown in the panel / returned by the API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServicePackage {
    pub id: i64,
    pub name: String,
    /// URL/API handle derived from the name ("pece-plus"); unique.
    pub slug: String,
    /// Customer-facing text — what the customer is buying, not an operator
    /// note.
    pub description: String,
    /// `false` hides the package from the "activate" picker without
    /// touching existing activations.
    pub enabled: bool,
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
    /// Default language for the CUSTOMER letters of every site on this
    /// package. Empty = no opinion, so the site's own setting or the cluster
    /// default decides. `#[serde(default)]` so an older client or a saved
    /// payload without the field still deserialises.
    #[serde(default)]
    pub letters_lang: String,
    /// The monthly checklist this plan promises, as a JSON array of
    /// `{id,label,detail}`. Empty = the built-in four, which is what every
    /// package meant before the list was editable. `#[serde(default)]` so an
    /// older agent that doesn't send it still deserialises.
    #[serde(default)]
    pub check_items: String,
    /// Care-report sections this plan LEAVES OUT, as a comma list of
    /// [`crate::report_sections::ReportSection`] ids. Empty = every section
    /// is sent, which is what every plan meant before the choice existed.
    /// `#[serde(default)]` so an older agent that doesn't send it still
    /// deserialises.
    #[serde(default)]
    pub report_omit: String,
    #[serde(default)]
    pub features: PackageFeatures,
    /// How many hostings currently hold this package (active activations).
    /// Computed at list/get time — drives the "N sites" badge and the
    /// delete-confirm warning. `#[serde(default)]` so an older agent that
    /// doesn't send it deserialises with 0.
    #[serde(default)]
    pub active_count: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ServicePackage {
    /// Pretty price like "490.00 Kč/month" or "—" when free/unpriced.
    pub fn pretty_price(&self) -> String {
        pretty_price(
            self.price_minor,
            self.price_currency.as_deref(),
            self.price_interval.as_deref(),
        )
    }
}

/// Create/update form for a package definition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageInput {
    pub name: String,
    /// Empty = derive it from `name` at the web layer.
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub enabled: bool,
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
    /// Default language for this package's customers' letters. Empty = no
    /// opinion. `#[serde(default)]` so a client that predates the field still
    /// deserialises rather than failing the whole request.
    #[serde(default)]
    pub letters_lang: String,
    /// The monthly checklist for this plan, as a JSON array of
    /// `{id,label,detail}`. Empty = the built-in four.
    #[serde(default)]
    pub check_items: String,
    /// Care-report sections to leave out (comma list). Empty = send them all.
    #[serde(default)]
    pub report_omit: String,
    #[serde(default)]
    pub features: PackageFeatures,
}

impl Default for PackageInput {
    /// `enabled` defaults to TRUE — a package the admin just created should
    /// be offerable. Hand-written rather than derived, because
    /// `#[derive(Default)]` would silently make every new package hidden.
    fn default() -> Self {
        Self {
            name: String::new(),
            slug: String::new(),
            description: String::new(),
            enabled: true,
            price_minor: None,
            price_currency: None,
            price_interval: None,
            features: PackageFeatures::default(),
            // No opinion: a package that says nothing about language must not
            // quietly override the cluster setting.
            letters_lang: String::new(),
            // Empty = the built-in four. Same reasoning: a plan that says
            // nothing must not silently shrink what it promises.
            check_items: String::new(),
            // Nothing left out: a plan that says nothing must not quietly
            // shorten the letter its customers already receive.
            report_omit: String::new(),
        }
    }
}

/// One ACTIVATION — this hosting holds this package.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostingPackage {
    pub id: i64,
    pub hosting_id: HostingId,
    /// `None` once the definition was deleted: the record and its price
    /// survive, but there is no bundle left to enforce.
    pub package_id: Option<i64>,
    /// Name of the definition, filled in by the panel/API for display.
    /// Empty when the definition is gone. `#[serde(default)]` so an older
    /// agent still deserialises.
    #[serde(default)]
    pub package_name: String,
    /// Letter language snapshotted from the definition at activation. Empty =
    /// no opinion. Snapshotted, not looked up: this row is read on the node
    /// that owns the hosting, where the definitions table is empty.
    #[serde(default)]
    pub letters_lang: String,
    /// Monthly checklist snapshotted from the definition at activation, same
    /// reasoning as the language above: the checklist is rendered and ticked
    /// on the OWNING node, which has no `service_packages` rows to resolve.
    #[serde(default)]
    pub check_items: String,
    /// Care-report sections this activation leaves out, snapshotted from the
    /// definition (and re-pushed when the plan is edited, like the checklist).
    /// Empty = every section. Read on the OWNING node, which has no
    /// `service_packages` rows, so it cannot be resolved through `package_id`.
    #[serde(default)]
    pub report_omit: String,
    /// When this activation's term begins, set by the operator. `None` = the
    /// moment it was activated, which is what every row before this existed
    /// means. Backdated, it is where the first care report and the billing
    /// clock start counting from; in the future, nothing is enforced and no
    /// report is sent until it arrives.
    #[serde(default)]
    pub valid_from: Option<i64>,
    /// False while the activation is waiting for its `valid_from`: its
    /// features have not been captured or forced yet, so there is no prior
    /// state to restore and nothing the site is "supposed" to be doing.
    /// `#[serde(default = ...)]` is TRUE: an older node that predates the
    /// field only ever wrote activations that were enforced at once.
    #[serde(default = "default_true")]
    pub enforcement_started: bool,
    /// Price the customer agreed to, snapshotted at activation — a later
    /// re-price or delete of the definition never rewrites it.
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
    /// `true` when the operator gave this site a price of its own instead of
    /// the plan's. Re-pricing the plan for the sites on it skips such rows.
    /// `#[serde(default)]`: an older node never stored one.
    #[serde(default)]
    pub price_custom: bool,
    /// Reminder clock, same meaning as `ProfileApply::next_billing_at`.
    pub next_billing_at: Option<i64>,
    pub state: PackageState,
    pub activated_at: i64,
    pub cancelled_at: Option<i64>,
    /// See [`PackagePriorState`]. Carried as raw JSON so a shape the panel
    /// does not understand still round-trips to the node that wrote it.
    #[serde(default)]
    pub prior_state_json: Option<String>,
}

fn default_true() -> bool {
    true
}

/// A price of its own for one site's activation. The currency is not here on
/// purpose: it stays the plan's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CustomPrice {
    pub price_minor: Option<i64>,
    pub price_interval: Option<String>,
}

/// The plan's own price, passed by the master when a site goes back to it: a
/// worker node has no definitions table to look it up in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PlanPrice {
    pub price_minor: Option<i64>,
    pub price_currency: Option<String>,
    pub price_interval: Option<String>,
}

impl HostingPackage {
    /// When the term begins: the operator's date, else the activation moment.
    pub fn effective_start(&self) -> i64 {
        self.valid_from.unwrap_or(self.activated_at)
    }

    /// Waiting for its start date — nothing is enforced and no report is sent.
    pub fn is_pending(&self) -> bool {
        !self.enforcement_started
    }

    /// The sections this activation leaves out of the customer letter.
    pub fn report_omit_set(&self) -> crate::report_sections::ReportOmit {
        crate::report_sections::ReportOmit::parse(&self.report_omit)
    }

    /// Pretty snapshot price like "490.00 Kč/month" or "—".
    pub fn pretty_price(&self) -> String {
        pretty_price(
            self.price_minor,
            self.price_currency.as_deref(),
            self.price_interval.as_deref(),
        )
    }
}

/// Shared price formatter for definitions and activations, so an edit to
/// the wording can't make the two disagree.
fn pretty_price(minor: Option<i64>, currency: Option<&str>, interval: Option<&str>) -> String {
    match (minor, currency, interval) {
        (Some(m), Some(c), Some(iv)) => {
            let major = m as f64 / 100.0;
            let iv_word = match iv {
                "monthly" => "/month",
                "quarterly" => "/quarter",
                "yearly" => "/year",
                other => other,
            };
            format!("{major:.2} {c}{iv_word}")
        }
        _ => "—".into(),
    }
}

// =====================================================================
//  The care report — what the customer gets for the money.
//
//  A well-run site is invisible: nothing breaks, so nothing is noticed.
//  These are the numbers that make the work visible, and every one of
//  them is OPTIONAL BY MEASUREMENT. `None` means "we did not measure
//  this"; `Some(0)` means "we measured, and nothing happened". Collapsing
//  the two would turn the report into a written overstatement to a paying
//  customer — 100 % uptime for a site nobody ever monitored, "clean" for
//  a scan that never ran. The distinction is produced by
//  `hyperion_state::reports` from the rows themselves; a renderer must
//  never infer it.
// =====================================================================

/// Traffic and footprint over the period, as observed by the hourly
/// stats sampler.
///
/// Absent entirely (the field is `Option<CareUsage>`) when the sampler
/// produced no row for this site in the period — a site that was never
/// sampled has no traffic figure, which is not the same as no traffic.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CareUsage {
    /// Inbound bytes. `None` when the node's nginx log format carries no
    /// request size (the default one does not), which is indistinguishable
    /// in the data from a real zero — and "0 B received" on a site serving
    /// traffic is a claim we cannot make.
    #[serde(default)]
    pub bw_in_bytes: Option<i64>,
    pub bw_out_bytes: i64,
    pub requests: i64,
    /// Peak disk footprint seen in the period. A level, not a flow: it is
    /// the MAX of the samples, never their sum.
    pub disk_peak_bytes: i64,
    /// Days of the period that actually carry a sample, and how many days
    /// the period has. The traffic figures cover `days_counted` days —
    /// print both, so a month with a four-day gap in sampling says so
    /// instead of quietly reporting 26 days of traffic as a month.
    pub days_counted: i64,
    pub days_in_period: i64,
}

impl CareUsage {
    /// True when every day of the period carries a sample — the only case
    /// where the traffic numbers may be presented as the period's total
    /// without a coverage caveat.
    pub fn is_complete(&self) -> bool {
        self.days_counted >= self.days_in_period
    }
}

/// Uptime checks over the period.
///
/// Both counts travel together and the ratio is derived, never stored:
/// the whole point is that a period with zero samples can produce no
/// percentage at all rather than a 0/0 that renders as a flattering
/// 100 %.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CareUptime {
    pub samples: i64,
    pub successes: i64,
    /// Days of the period that carry at least one check, and how many days
    /// the period has — the same coverage pair [`CareUsage`] carries, and
    /// for the same reason.
    ///
    /// Zero samples already means "not monitored", but PARTIAL monitoring
    /// used to be invisible: a node offline for five days records no
    /// checks for them, and the surviving 25 days were divided among
    /// themselves into "100.00 %, no outage" — a perfect score computed
    /// from the days the site was up, printed beside a traffic section
    /// that admitted the same five days were missing.
    #[serde(default)]
    pub days_counted: i64,
    #[serde(default)]
    pub days_in_period: i64,
}

impl CareUptime {
    /// Success ratio in hundredths of a percent (9995 = 99.95 %), or
    /// `None` when there is nothing to divide by.
    pub fn success_ratio_x100(&self) -> Option<i64> {
        (self.samples > 0).then(|| self.successes * 10_000 / self.samples)
    }

    /// True when every day of the period carries at least one check — the
    /// only case where the percentage may be presented as the period's
    /// availability without a coverage caveat.
    ///
    /// `days_in_period == 0` is the pre-coverage wire shape (an older node
    /// serialising without these fields). Treating it as complete keeps
    /// the sentence it used to print rather than inventing a caveat about
    /// a denominator we did not receive.
    pub fn is_complete(&self) -> bool {
        self.days_in_period == 0 || self.days_counted >= self.days_in_period
    }

    /// How many checks failed. Named the way the customer thinks about
    /// it: outages, not "non-successes".
    pub fn failures(&self) -> i64 {
        (self.samples - self.successes).max(0)
    }
}

/// Backups over the period.
///
/// Absent entirely when the site has no backup history AT ALL — backups
/// were evidently never running, and "0 backups" would read as a failure
/// rather than as a feature the customer never bought. Present with
/// `taken == 0` is the genuinely alarming case: this site does take
/// backups, and none happened in this period.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CareBackups {
    pub taken: i64,
    pub failed: i64,
    /// Finish time of the last successful backup IN THE PERIOD. `None`
    /// when none succeeded — the report must not reach outside the period
    /// for a comforting older date.
    #[serde(default)]
    pub last_success_at: Option<i64>,
}

/// Outcome of the file-integrity + malware scan.
///
/// Absent entirely when no scan ran inside the period. The two `*_ran`
/// flags carry the same honesty inside a scan that did happen: zero
/// malware hits with `malware_scan_ran == false` means "not looked for",
/// never "none found".
///
/// A live native scan sets `malware_scan_ran` itself (it is a malware check
/// of its own) and fills the three fields at the end, which a record from
/// before it, or from its silent pilot, leaves at zero.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CareIntegrity {
    pub scanned_at: i64,
    /// Whether the core/plugin checksum comparison actually ran. For a site with
    /// no upstream to compare (`no_upstream`) it is true when the scan covered it.
    pub checksums_ran: bool,
    /// Whether a malware scanner actually walked the docroot. False is a
    /// normal state (no scanner installed on the node), not an error.
    pub malware_scan_ran: bool,
    pub core_issues: i64,
    /// Plugin and theme files that differ from their reference copy.
    pub plugin_issues: i64,
    pub malware_hits: i64,
    /// Files the native scan's rules objected to.
    #[serde(default)]
    pub rule_hits: i64,
    /// Changes the scan couldn't judge and we haven't confirmed. Not findings:
    /// the check ran, and they keep it from reading as clean.
    #[serde(default)]
    pub review_pending: i64,
    /// Not WordPress, so there was no release to compare with. Wording only.
    #[serde(default)]
    pub no_upstream: bool,
}

impl CareIntegrity {
    pub fn total_findings(&self) -> i64 {
        self.core_issues + self.plugin_issues + self.malware_hits + self.rule_hits
    }

    /// True only when BOTH signals ran and both came back empty, with nothing
    /// waiting for review — the same rule as `WpIntegrityScanResult::is_clean`.
    /// A scan half of which could not run is "unknown", and the report must say so.
    pub fn is_clean(&self) -> bool {
        self.checksums_ran
            && self.malware_scan_ran
            && self.total_findings() == 0
            && self.review_pending == 0
    }
}

/// One hosting's care report for ONE period.
///
/// `[period_start, period_end)` is half-open, so two adjacent reports can
/// never both claim the same event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CareReport {
    pub hosting_id: HostingId,
    pub domain: String,
    pub period_start: i64,
    pub period_end: i64,
    /// Ban events attributed to THIS site. `None` when the ban subsystem
    /// was not running at all for the period (`[fail2ban] enabled =
    /// false`), which the database cannot see and the caller must supply:
    /// with the scanner off, zero bans means nobody was watching.
    #[serde(default)]
    pub attacks_blocked: Option<i64>,
    /// When protection demonstrably started watching THIS site, if that
    /// is later than `period_start`.
    ///
    /// `attacks_blocked` alone cannot tell a quiet month from a month
    /// nobody watched for, and the enabled/disabled flags behind it are
    /// present-tense: a site protected only since the 29th still reported
    /// "0 — protection ran for the whole period". This is the evidence
    /// that bounds the claim, stamped by the scanner itself rather than
    /// inferred from a toggle, so it survives the toggle being flipped
    /// back and forth. `None` means the whole period is covered.
    #[serde(default)]
    pub attacks_covered_since: Option<i64>,
    /// Plugin/theme updates applied. `None` when the audit log cannot
    /// account for the whole period (retention purged part of it, or the
    /// node is younger than the period) — an incomplete count presented
    /// as a total would understate the work done.
    #[serde(default)]
    pub updates_applied: Option<i64>,
    #[serde(default)]
    pub usage: Option<CareUsage>,
    #[serde(default)]
    pub uptime: Option<CareUptime>,
    #[serde(default)]
    pub backups: Option<CareBackups>,
    #[serde(default)]
    pub integrity: Option<CareIntegrity>,
    /// The monthly service checks an OPERATOR ticked inside the period.
    ///
    /// Unlike every other field here this is not a measurement — it is a
    /// person saying they looked, and the letter has to describe it that
    /// way. It is in the report because it is the part of a care plan the
    /// customer is paying for and can least see: a backup announces itself
    /// by existing, but "we opened your site and clicked through it" leaves
    /// no trace anywhere unless somebody records it.
    ///
    /// `None` when the checklist could not be read at all, which is a
    /// different statement from "nothing was ticked" and is worded as one.
    #[serde(default)]
    pub service_work: Option<CareServiceWork>,
    /// Page performance: whether the site still renders, how fast the server
    /// answers, and its Core Web Vitals. `None` when nothing was measured for
    /// the period.
    #[serde(default)]
    pub performance: Option<crate::perf::CarePerformance>,
}

/// Which monthly service checks were done inside a report period.
///
/// Item ids, not labels: the wording belongs to the letter's language pack,
/// so a Czech report names them in Czech. Both halves are carried because
/// the report's whole doctrine is that a gap is stated rather than left to
/// be inferred from a short list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CareServiceWork {
    /// Ticked at least once inside the period.
    #[serde(default)]
    pub done: Vec<String>,
    /// Not ticked in any month the period touches.
    #[serde(default)]
    pub missing: Vec<String>,
    /// Operator wording for the ids above that the letter pack cannot name.
    ///
    /// The built-in four are translated by the pack, so a Czech report names
    /// them in Czech. An item the operator added has no translation anywhere —
    /// only the label they typed — and without carrying it here the letter
    /// would print the lookup key (`care.service.item.gdpr`) at a paying
    /// customer. Absent for a built-in id, and `#[serde(default)]` so a report
    /// from an older node still deserialises.
    #[serde(default)]
    pub labels: std::collections::BTreeMap<String, String>,
}

impl CareServiceWork {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty() && !self.done.is_empty()
    }

    /// Nothing was ticked at all — which for a site that has only just
    /// started on a plan is ordinary, and for one that has not is the
    /// point of printing this section.
    pub fn is_empty(&self) -> bool {
        self.done.is_empty()
    }
}

impl CareReport {
    /// An empty report for a period, with every metric unmeasured. The
    /// honest starting point: a caller that fails to fill a section
    /// leaves it saying "not measured", never zero.
    pub fn empty(
        hosting_id: HostingId,
        domain: String,
        period_start: i64,
        period_end: i64,
    ) -> Self {
        Self {
            hosting_id,
            domain,
            period_start,
            period_end,
            attacks_blocked: None,
            // No count ⇒ nothing to bound. The caller sets this only
            // alongside a count it is about to qualify.
            attacks_covered_since: None,
            updates_applied: None,
            usage: None,
            uptime: None,
            backups: None,
            integrity: None,
            service_work: None,
            performance: None,
        }
    }

    /// True when not a single section could be measured. Worth checking
    /// before sending: a report that says "not measured" six times tells
    /// the customer nothing and invites the question of what they pay
    /// for.
    pub fn is_entirely_unmeasured(&self) -> bool {
        self.is_entirely_unmeasured_for(crate::report_sections::ReportOmit::NONE)
    }

    /// [`Self::is_entirely_unmeasured`] for a letter that leaves some sections
    /// out. Only the sections actually SENT count: a plan that sends just
    /// "Availability" and has no uptime samples is a letter of nothing, even
    /// if the (unsent) traffic section would have had figures.
    pub fn is_entirely_unmeasured_for(&self, omit: crate::report_sections::ReportOmit) -> bool {
        use crate::report_sections::ReportSection as S;
        (omit.contains(S::Attacks) || self.attacks_blocked.is_none())
            && (omit.contains(S::Updates) || self.updates_applied.is_none())
            && (omit.contains(S::Traffic) || self.usage.is_none())
            && (omit.contains(S::Uptime) || self.uptime.is_none())
            && (omit.contains(S::Backups) || self.backups.is_none())
            && (omit.contains(S::Integrity) || self.integrity.is_none())
            && (omit.contains(S::Performance) || self.performance.is_none())
        // `service_work` is deliberately NOT part of this. It is a person
        // saying they looked, not a measurement, and a report carrying only
        // that would still be a report with nothing measured in it — which
        // is exactly the state this guard exists to stop going out.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_str_round_trip() {
        for t in [FeatureToggle::Leave, FeatureToggle::On, FeatureToggle::Off] {
            assert_eq!(FeatureToggle::from_str(t.as_str()).unwrap(), t);
            assert_eq!(FeatureToggle::from_stored(t.as_str()), t);
        }
    }

    #[test]
    fn cadence_str_round_trip() {
        for c in [
            BackupCadence::Leave,
            BackupCadence::Off,
            BackupCadence::Daily,
            BackupCadence::Weekly,
            BackupCadence::Monthly,
            BackupCadence::Custom,
        ] {
            assert_eq!(BackupCadence::from_str(c.as_str()).unwrap(), c);
            assert_eq!(BackupCadence::from_stored(c.as_str()), c);
        }
        // Custom is a real backup promise, not "no opinion" and not "off":
        // `backups_are_sold_to` keys on this, so a wrong answer would stop
        // taking backups a customer pays for.
        assert!(!BackupCadence::Custom.is_leave_or_off());
        assert_eq!(BackupCadence::Custom.kv_value(), Some("custom"));
    }

    #[test]
    fn report_cadence_str_round_trip() {
        for c in [
            ReportCadence::Leave,
            ReportCadence::Off,
            ReportCadence::Weekly,
            ReportCadence::Monthly,
            ReportCadence::Quarterly,
        ] {
            assert_eq!(ReportCadence::from_str(c.as_str()).unwrap(), c);
            assert_eq!(ReportCadence::from_stored(c.as_str()), c);
        }
        // Same fail-safe as every other stored feature value: unreadable ⇒
        // the package has no opinion, so nobody starts getting mail they
        // did not buy.
        assert_eq!(ReportCadence::from_stored("daily"), ReportCadence::Leave);
        assert_eq!(ReportCadence::from_stored(""), ReportCadence::Leave);
        assert_eq!(
            ReportCadence::from_stored(" monthly "),
            ReportCadence::Monthly
        );
        assert_eq!(ReportCadence::Off.kv_value(), Some("off"));
        assert_eq!(ReportCadence::Leave.kv_value(), None);
    }

    #[test]
    fn report_cadence_combine_keeps_the_more_frequent() {
        assert_eq!(
            ReportCadence::Quarterly.combine(ReportCadence::Monthly),
            ReportCadence::Monthly
        );
        assert_eq!(
            ReportCadence::Monthly.combine(ReportCadence::Quarterly),
            ReportCadence::Monthly
        );
        assert_eq!(
            ReportCadence::Weekly.combine(ReportCadence::Monthly),
            ReportCadence::Weekly
        );
        // A package that pins reports off cannot silence one that sells
        // them, and `Leave` never overrides anything.
        assert_eq!(
            ReportCadence::Off.combine(ReportCadence::Quarterly),
            ReportCadence::Quarterly
        );
        assert_eq!(
            ReportCadence::Leave.combine(ReportCadence::Off),
            ReportCadence::Off
        );
    }

    #[test]
    fn firewall_choice_round_trips_and_older_on_means_standard() {
        for c in ["leave", "off", "standard", "strict"] {
            let mut f = PackageFeatures::default();
            f.set_firewall_choice(c);
            assert_eq!(f.firewall_choice(), c);
        }
        let mut f = PackageFeatures::default();
        f.set_firewall_choice("on");
        assert_eq!(f.firewall_choice(), "standard");
        f.set_firewall_choice("garbage");
        assert_eq!(f.firewall_choice(), "leave", "unknown is no opinion");
        // Strict without the firewall on is meaningless and reads as such.
        let f = PackageFeatures {
            hardening: FeatureToggle::Off,
            firewall_strict: true,
            ..Default::default()
        };
        assert_eq!(f.firewall_level(), Some(crate::waf::WafLevel::Off));
    }

    #[test]
    fn combine_keeps_the_stronger_protection() {
        let mut strict = PackageFeatures::default();
        strict.set_firewall_choice("strict");
        let mut standard = PackageFeatures::default();
        standard.set_firewall_choice("standard");
        let mut off = PackageFeatures::default();
        off.set_firewall_choice("off");
        assert_eq!(standard.combine(strict).firewall_choice(), "strict");
        assert_eq!(strict.combine(off).firewall_choice(), "strict");
        assert_eq!(
            off.combine(PackageFeatures::default()).firewall_choice(),
            "off"
        );
        // A Strict flag on a package that turns the firewall OFF must not
        // leak into a combine where another package turns it on.
        let odd = PackageFeatures {
            hardening: FeatureToggle::Off,
            firewall_strict: true,
            ..Default::default()
        };
        assert_eq!(odd.combine(standard).firewall_choice(), "standard");

        assert_eq!(CrsPin::Detect.combine(CrsPin::Block), CrsPin::Block);
        assert_eq!(CrsPin::Off.combine(CrsPin::Detect), CrsPin::Detect);
        assert_eq!(CrsPin::Leave.combine(CrsPin::Off), CrsPin::Off);
        assert_eq!(CrsPin::from_stored("nonsense"), CrsPin::Leave);
        let bf = PackageFeatures {
            bruteforce: FeatureToggle::On,
            ..Default::default()
        };
        assert_eq!(bf.forced_count(), 1);
        assert_eq!(
            bf.combine(PackageFeatures {
                bruteforce: FeatureToggle::Off,
                ..Default::default()
            })
            .bruteforce,
            FeatureToggle::On
        );
    }

    /// An activation snapshot from an older master carries none of the new
    /// fields: it must still decode, with no opinion about any of them.
    #[test]
    fn features_from_an_older_master_decode_with_no_firewall_opinion() {
        let f: PackageFeatures =
            serde_json::from_str(r#"{"wp_auto_update":"on","hardening":"on"}"#).expect("de");
        assert_eq!(f.firewall_choice(), "standard");
        assert_eq!(f.crs, CrsPin::Leave);
        assert_eq!(f.bruteforce, FeatureToggle::Leave);
    }

    #[test]
    fn features_serde_round_trip() {
        let f = PackageFeatures {
            wp_auto_update: FeatureToggle::On,
            integrity_scan: FeatureToggle::Off,
            monitoring: FeatureToggle::Leave,
            hardening: FeatureToggle::On,
            firewall_strict: true,
            crs: CrsPin::Detect,
            bruteforce: FeatureToggle::On,
            backup_cadence: BackupCadence::Custom,
            backup_interval_days: 3,
            backup_keep_days: 90,
            backup_keep_last: 10,
            report_cadence: ReportCadence::Monthly,
        };
        let s = serde_json::to_string(&f).expect("ser");
        let back: PackageFeatures = serde_json::from_str(&s).expect("de");
        assert_eq!(f, back);
        // The wire form is the same lowercase vocabulary the DB stores, so
        // a value can move between column and JSON without translation.
        assert!(s.contains("\"wp_auto_update\":\"on\""), "{s}");
        assert!(s.contains("\"backup_cadence\":\"custom\""), "{s}");
        assert!(s.contains("\"backup_interval_days\":3"), "{s}");
        assert!(s.contains("\"backup_keep_days\":90"), "{s}");
        assert!(s.contains("\"backup_keep_last\":10"), "{s}");
        assert!(s.contains("\"report_cadence\":\"monthly\""), "{s}");
    }

    #[test]
    fn missing_backup_numbers_default_to_zero() {
        // An older agent that sends a bundle without the retention keys must
        // read as "no opinion" (0), never as some forced retention.
        let f: PackageFeatures =
            serde_json::from_str(r#"{"backup_cadence":"weekly"}"#).expect("de");
        assert_eq!(f.backup_cadence, BackupCadence::Weekly);
        assert_eq!(f.backup_interval_days, 0);
        assert_eq!(f.backup_keep_days, 0);
        assert_eq!(f.backup_keep_last, 0);
    }

    #[test]
    fn combine_backup_keeps_the_shortest_period_and_deepest_retention() {
        let daily = PackageFeatures {
            backup_cadence: BackupCadence::Daily,
            backup_keep_days: 30,
            backup_keep_last: 5,
            ..Default::default()
        };
        // Custom every 90 days is LESS backup than daily, even though the
        // enum has no way to know that on its own.
        let sparse_custom = PackageFeatures {
            backup_cadence: BackupCadence::Custom,
            backup_interval_days: 90,
            backup_keep_days: 365,
            backup_keep_last: 2,
            ..Default::default()
        };
        let merged = daily.combine(sparse_custom);
        assert_eq!(
            merged.backup_cadence,
            BackupCadence::Daily,
            "daily is more frequent"
        );
        assert_eq!(
            merged.backup_interval_days, 0,
            "daily has no custom interval"
        );
        // …but the customer keeps the longer history and the deeper floor,
        // whichever package carried them.
        assert_eq!(merged.backup_keep_days, 365);
        assert_eq!(merged.backup_keep_last, 5);
        assert_eq!(
            merged,
            sparse_custom.combine(daily),
            "order must not matter"
        );

        // Custom every 2 days beats weekly, and carries its own interval.
        let dense_custom = PackageFeatures {
            backup_cadence: BackupCadence::Custom,
            backup_interval_days: 2,
            ..Default::default()
        };
        let weekly = PackageFeatures {
            backup_cadence: BackupCadence::Weekly,
            ..Default::default()
        };
        let merged = weekly.combine(dense_custom);
        assert_eq!(merged.backup_cadence, BackupCadence::Custom);
        assert_eq!(merged.backup_interval_days, 2);
    }

    #[test]
    fn a_package_leaving_backups_alone_contributes_no_retention() {
        // Retention is a promise ABOUT backups. A monitoring-only package
        // that happens to carry a stray keep_days must not lengthen the
        // history of a backup package it is stacked with.
        let backups = PackageFeatures {
            backup_cadence: BackupCadence::Weekly,
            backup_keep_days: 14,
            ..Default::default()
        };
        let monitoring_with_stray = PackageFeatures {
            monitoring: FeatureToggle::On,
            backup_keep_days: 999, // cadence Leave → ignored
            ..Default::default()
        };
        let merged = backups.combine(monitoring_with_stray);
        assert_eq!(merged.backup_cadence, BackupCadence::Weekly);
        assert_eq!(
            merged.backup_keep_days, 14,
            "the leave-cadence package's retention is ignored"
        );
    }

    #[test]
    fn missing_features_default_to_leave() {
        // An older agent sending a partial bundle must not be read as
        // "force everything off".
        let f: PackageFeatures = serde_json::from_str("{}").expect("de");
        assert_eq!(f, PackageFeatures::default());
        assert!(f.is_noop());
        assert_eq!(f.wp_auto_update.forces(), None);
        assert_eq!(f.backup_cadence.kv_value(), None);
        assert_eq!(f.report_cadence.kv_value(), None);
    }

    #[test]
    fn leave_is_not_off() {
        assert_eq!(FeatureToggle::Off.forces(), Some(false));
        assert_eq!(FeatureToggle::Leave.forces(), None);
        assert_eq!(BackupCadence::Off.kv_value(), Some("off"));
        assert_eq!(BackupCadence::Leave.kv_value(), None);
    }

    #[test]
    fn garbage_stored_value_falls_back_to_leave() {
        assert_eq!(FeatureToggle::from_stored(""), FeatureToggle::Leave);
        assert_eq!(FeatureToggle::from_stored("ON"), FeatureToggle::Leave);
        assert_eq!(BackupCadence::from_stored("hourly"), BackupCadence::Leave);
        // Whitespace is not garbage — a padded column value still parses.
        assert_eq!(FeatureToggle::from_stored(" on "), FeatureToggle::On);
    }

    #[test]
    fn combining_two_packages_keeps_the_most_paid_for() {
        let backups = PackageFeatures {
            backup_cadence: BackupCadence::Daily,
            ..Default::default()
        };
        let monitoring = PackageFeatures {
            monitoring: FeatureToggle::On,
            backup_cadence: BackupCadence::Monthly,
            ..Default::default()
        };
        let merged = backups.combine(monitoring);
        assert_eq!(merged.monitoring, FeatureToggle::On);
        assert_eq!(merged.backup_cadence, BackupCadence::Daily);
        // The feature neither package speaks about stays untouched.
        assert_eq!(merged.hardening, FeatureToggle::Leave);
        // On beats Off, whichever side it comes from.
        let on = PackageFeatures {
            hardening: FeatureToggle::On,
            ..Default::default()
        };
        let off = PackageFeatures {
            hardening: FeatureToggle::Off,
            ..Default::default()
        };
        assert_eq!(on.combine(off).hardening, FeatureToggle::On);
        assert_eq!(off.combine(on).hardening, FeatureToggle::On);
    }

    #[test]
    fn forced_count_counts_only_non_leave() {
        let f = PackageFeatures {
            wp_auto_update: FeatureToggle::On,
            hardening: FeatureToggle::Off,
            backup_cadence: BackupCadence::Daily,
            report_cadence: ReportCadence::Monthly,
            ..Default::default()
        };
        assert_eq!(f.forced_count(), 4);
        assert!(!f.is_noop());
        // A package that sells only the report is still a real package.
        let report_only = PackageFeatures {
            report_cadence: ReportCadence::Monthly,
            ..Default::default()
        };
        assert_eq!(report_only.forced_count(), 1);
        assert!(!report_only.is_noop());
    }

    #[test]
    fn prior_state_records_only_forced_features() {
        let features = PackageFeatures {
            wp_auto_update: FeatureToggle::On,
            backup_cadence: BackupCadence::Daily,
            ..Default::default()
        };
        let live = LiveFeatureState {
            wp_auto_update: false,
            integrity_scan: true,
            monitoring: true,
            hardening: false,
            waf_level: crate::waf::WafLevel::Off,
            crs: crate::crs::CrsMode::Off,
            bruteforce: true,
            backup_cadence: BackupCadence::Weekly,
            backup_interval_days: 0,
            backup_keep_days: 45,
            backup_keep_last: 3,
        };
        let prior = PackagePriorState::capture(&features, &live);
        // Forced → the SITE's prior value is recorded, not the package's.
        assert_eq!(prior.wp_auto_update, Some(false));
        assert_eq!(prior.backup_cadence, Some(BackupCadence::Weekly));
        // The retention keys ride with the cadence: forcing backups captures
        // the site's prior retention too, so a cancel puts it back.
        assert_eq!(prior.backup_interval_days, Some(0));
        assert_eq!(prior.backup_keep_days, Some(45));
        assert_eq!(prior.backup_keep_last, Some(3));
        // Left alone → absent, so a cancel never touches it. `monitoring`
        // is the load-bearing case: the customer had it on themselves and
        // must keep it.
        assert_eq!(prior.monitoring, None);
        assert_eq!(prior.integrity_scan, None);
        assert_eq!(prior.hardening, None);
        assert!(!prior.is_empty());

        let s = serde_json::to_string(&prior).expect("ser");
        assert!(!s.contains("monitoring"), "absent keys stay absent: {s}");
        let back: PackagePriorState = serde_json::from_str(&s).expect("de");
        assert_eq!(prior, back);
    }

    #[test]
    fn prior_state_of_a_noop_package_is_empty() {
        let live = LiveFeatureState {
            wp_auto_update: true,
            integrity_scan: true,
            monitoring: true,
            hardening: true,
            waf_level: crate::waf::WafLevel::Standard,
            crs: crate::crs::CrsMode::Off,
            bruteforce: true,
            backup_cadence: BackupCadence::Daily,
            backup_interval_days: 7,
            backup_keep_days: 30,
            backup_keep_last: 5,
        };
        let prior = PackagePriorState::capture(&PackageFeatures::default(), &live);
        assert!(prior.is_empty());
        // A no-op package captures nothing, retention keys included: the
        // skip-if-none serde attrs must keep them out of the JSON entirely.
        assert_eq!(serde_json::to_string(&prior).expect("ser"), r#"{"v":1}"#);
    }

    #[test]
    fn prior_state_without_version_still_parses() {
        // Rows written before the tag existed must remain restorable.
        let back: PackagePriorState = serde_json::from_str(r#"{"monitoring":true}"#).expect("de");
        assert_eq!(back.version, PRIOR_STATE_VERSION);
        assert_eq!(back.monitoring, Some(true));
        assert_eq!(back.wp_auto_update, None);
    }

    #[test]
    fn package_state_round_trip_and_fallback() {
        for s in [PackageState::Active, PackageState::Cancelled] {
            assert_eq!(PackageState::from_str(s.as_str()).unwrap(), s);
            assert_eq!(PackageState::from_stored(s.as_str()), s);
        }
        // Unreadable state ⇒ not enforced, not billed.
        assert_eq!(PackageState::from_stored("paused"), PackageState::Cancelled);
    }

    #[test]
    fn pretty_price_needs_all_three_parts() {
        let mut p = ServicePackage {
            id: 1,
            name: "Péče Plus".into(),
            slug: "pece-plus".into(),
            description: String::new(),
            enabled: true,
            price_minor: Some(49_000),
            price_currency: Some("Kč".into()),
            price_interval: Some("monthly".into()),
            letters_lang: String::new(),
            check_items: String::new(),
            report_omit: String::new(),
            features: PackageFeatures::default(),
            active_count: 0,
            created_at: 0,
            updated_at: 0,
        };
        assert_eq!(p.pretty_price(), "490.00 Kč/month");
        p.price_interval = None;
        assert_eq!(p.pretty_price(), "—");
    }

    #[test]
    fn unmeasured_guard_only_counts_the_sections_that_are_sent() {
        use crate::report_sections::{ReportOmit, ReportSection as S};
        let mut r = CareReport::empty(HostingId("h".into()), "a.cz".into(), 0, 86_400);
        assert!(r.is_entirely_unmeasured());
        // Only traffic has figures.
        r.usage = Some(CareUsage::default());
        assert!(!r.is_entirely_unmeasured());
        // A plan that sends everything BUT traffic has nothing to say.
        assert!(r.is_entirely_unmeasured_for(ReportOmit::from_sections([S::Traffic])));
        // A plan that sends traffic still does.
        assert!(!r.is_entirely_unmeasured_for(ReportOmit::from_sections([S::Attacks])));
    }

    #[test]
    fn activation_without_the_new_fields_reads_as_started_and_unbackdated() {
        // A row an older node wrote: no valid_from, no enforcement_started.
        let json = r#"{"id":1,"hosting_id":"h","package_id":1,"price_minor":null,
            "price_currency":null,"price_interval":null,"next_billing_at":null,
            "state":"active","activated_at":500,"cancelled_at":null}"#;
        let a: HostingPackage = serde_json::from_str(json).expect("de");
        assert!(a.enforcement_started, "older rows were enforced at once");
        assert!(!a.is_pending());
        assert_eq!(a.valid_from, None);
        assert_eq!(a.effective_start(), 500);
        assert!(a.report_omit_set().is_empty());
    }

    #[test]
    fn new_package_input_is_offerable() {
        assert!(
            PackageInput::default().enabled,
            "a package created from the default form must not be born hidden"
        );
    }

    #[test]
    fn activation_serde_round_trip() {
        let a = HostingPackage {
            id: 7,
            hosting_id: HostingId("h1".into()),
            package_id: Some(3),
            package_name: "Péče Plus".into(),
            letters_lang: "cs".into(),
            check_items: r#"[{"id":"render","label":"Vzhled"}]"#.into(),
            report_omit: "attacks,uptime".into(),
            valid_from: Some(1_699_000_000),
            enforcement_started: false,
            price_minor: Some(49_000),
            price_currency: Some("Kč".into()),
            price_interval: Some("monthly".into()),
            // Non-default on purpose, so the round trip proves it is carried.
            price_custom: true,
            next_billing_at: Some(1_800_000_000),
            state: PackageState::Active,
            activated_at: 1_700_000_000,
            cancelled_at: None,
            prior_state_json: Some(r#"{"v":1,"monitoring":false}"#.into()),
        };
        let s = serde_json::to_string(&a).expect("ser");
        let back: HostingPackage = serde_json::from_str(&s).expect("de");
        assert_eq!(a, back);
        assert_eq!(back.pretty_price(), "490.00 Kč/month");
    }

    // ---------------------------------------------------------- report

    #[test]
    fn an_empty_report_measures_nothing() {
        // The load-bearing default: a section the assembler never filled
        // says "not measured", so a bug upstream can only ever cost the
        // customer information — never invent a reassuring number.
        let r = CareReport::empty(HostingId("h1".into()), "a.cz".into(), 100, 200);
        assert!(r.is_entirely_unmeasured());
        assert_eq!(r.attacks_blocked, None);
        assert_eq!(r.uptime, None);
        assert_eq!(r.integrity, None);
    }

    #[test]
    fn zero_is_not_the_same_as_unmeasured() {
        let mut r = CareReport::empty(HostingId("h1".into()), "a.cz".into(), 100, 200);
        r.attacks_blocked = Some(0);
        assert!(
            !r.is_entirely_unmeasured(),
            "'we watched, nothing happened' is a measurement"
        );
        // …and it survives the wire as such: `null` and `0` must not
        // collapse into each other on the way to the node that renders.
        let s = serde_json::to_string(&r).expect("ser");
        assert!(s.contains("\"attacks_blocked\":0"), "{s}");
        assert!(s.contains("\"uptime\":null"), "{s}");
        let back: CareReport = serde_json::from_str(&s).expect("de");
        assert_eq!(back, r);
    }

    #[test]
    fn uptime_without_samples_yields_no_percentage() {
        // The exact failure this type exists to prevent: 0/0 rendered as
        // a flattering 100 %.
        let none = CareUptime::default();
        assert_eq!(none.success_ratio_x100(), None);
        let good = CareUptime {
            samples: 2000,
            successes: 1999,
            days_counted: 30,
            days_in_period: 30,
        };
        assert_eq!(good.success_ratio_x100(), Some(9995));
        assert_eq!(good.failures(), 1);
        assert!(good.is_complete());
    }

    /// A perfect score computed from part of the period is still only a
    /// score for that part. The five days a node spent offline record no
    /// checks, so they cannot fail any — and dividing the survivors among
    /// themselves yields exactly 100 %.
    #[test]
    fn uptime_with_a_sampling_gap_is_not_complete() {
        let gappy = CareUptime {
            samples: 7200,
            successes: 7200,
            days_counted: 25,
            days_in_period: 30,
        };
        assert_eq!(gappy.success_ratio_x100(), Some(10_000));
        assert!(
            !gappy.is_complete(),
            "25 of 30 days must not present as the period's availability"
        );

        // Wire compatibility: a node that predates these fields sends no
        // denominator. Inventing a caveat from a zero would be its own
        // kind of lie, so the letter keeps the sentence it always printed.
        let old_wire: CareUptime =
            serde_json::from_str(r#"{"samples":100,"successes":100}"#).expect("de");
        assert_eq!(old_wire.days_in_period, 0);
        assert!(old_wire.is_complete());
    }

    #[test]
    fn integrity_is_clean_only_when_both_signals_ran() {
        // No findings, but the malware scanner never ran ⇒ "unknown".
        let half = CareIntegrity {
            scanned_at: 10,
            checksums_ran: true,
            malware_scan_ran: false,
            ..Default::default()
        };
        assert!(!half.is_clean(), "an absent scanner never means clean");
        assert_eq!(half.total_findings(), 0);

        let full = CareIntegrity {
            malware_scan_ran: true,
            ..half
        };
        assert!(full.is_clean());

        let dirty = CareIntegrity {
            malware_hits: 1,
            ..full
        };
        assert!(!dirty.is_clean());
        assert_eq!(dirty.total_findings(), 1);
    }

    /// Changes waiting for review and rule hits stand between a report and
    /// "clean", and a report stored before they existed reads as it did.
    #[test]
    fn integrity_counts_what_the_native_scan_adds() {
        let full = CareIntegrity {
            scanned_at: 10,
            checksums_ran: true,
            malware_scan_ran: true,
            ..Default::default()
        };
        assert!(full.is_clean());
        let hit = CareIntegrity {
            rule_hits: 2,
            ..full
        };
        assert!(!hit.is_clean());
        assert_eq!(hit.total_findings(), 2);
        let review = CareIntegrity {
            review_pending: 1,
            ..full
        };
        assert!(!review.is_clean(), "changes to review are not a pass");
        assert_eq!(review.total_findings(), 0, "and not a finding either");
        let old: CareIntegrity = serde_json::from_str(
            r#"{"scanned_at":10,"checksums_ran":true,"malware_scan_ran":true,
                "core_issues":0,"plugin_issues":0,"malware_hits":0}"#,
        )
        .expect("old record");
        assert!(old.is_clean());
        assert!(!old.no_upstream);
    }

    #[test]
    fn usage_coverage_is_explicit() {
        let full = CareUsage {
            days_counted: 31,
            days_in_period: 31,
            ..Default::default()
        };
        assert!(full.is_complete());
        let gappy = CareUsage {
            days_counted: 26,
            ..full
        };
        assert!(
            !gappy.is_complete(),
            "26 sampled days must not be presented as a month"
        );
    }
}
