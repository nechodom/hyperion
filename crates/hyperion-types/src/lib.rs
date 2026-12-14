//! Shared serde-friendly types for the hyperion workspace.
//!
//! No I/O, no system calls — just newtype IDs, enums, and DTOs that
//! cross crate boundaries and the RPC wire.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
// Wire DTOs/tuples are intentionally "complex"/"many-argument"; aliasing each
// adds noise without clarity. Doc-list + test-builder style nits are tolerated.
#![allow(
    clippy::type_complexity,
    clippy::too_many_arguments,
    clippy::doc_lazy_continuation,
    clippy::field_reassign_with_default
)]
#![forbid(unsafe_code)]

pub mod acme_dns;
pub mod antivirus;
pub mod billing;
pub mod calendar_entry;
pub mod care_check;
pub mod cert;
pub mod clock;
pub mod content;
pub mod crs;
pub mod db;
pub mod dkim;
pub mod dns;
pub mod docker;
pub mod formguard;
pub mod fpm_own;
pub mod gitsync;
pub mod hosting;
pub mod ids;
pub mod import;
pub mod jobs;
pub mod limits;
pub mod log_retention;
pub mod migration;
pub mod package;
pub mod perf;
pub mod php;
pub mod php_security;
pub mod phpmem;
pub mod phpworkers;
pub mod pma;
pub mod profile;
pub mod regguard;
pub mod report_sections;
pub mod sitecheck;
pub mod spf;
pub mod stats;
pub mod url_monitor;
pub mod waf;
pub mod wp;
pub mod wpcron;
pub mod wplogin;

pub use acme_dns::{AcmeDnsConfig, AcmeDnsLabel};
pub use billing::{
    billing_interval_secs, billing_occurrences, BillingCharge, BillingOverviewRow, BillingPrice,
};
pub use calendar_entry::{CalendarEntriesOp, CalendarEntry, CalendarEntryInput};
pub use cert::{CertInfo, CertOverviewItem, CertRenewOutcome, CertRenewResult, PanelCertProgress};
pub use db::{DbProvision, DbSummary};
pub use dkim::DkimStatus;
pub use dns::{CertIssueRequest, DnsCheckResult};
pub use hosting::{
    HostingDetail, HostingSearchTerm, HostingState, HostingSummary, SftpStatus, VhostOptions,
    WpExtras, WpRedisConfig,
};
pub use ids::{AgentId, HostingId, SecretId};
pub use import::{ImportTokenInfo, ImportTokenOp, ImportTokenResult};
pub use jobs::{
    ApiKeyCreated, ApiKeyResolved, ApiKeyView, BackupTargetProbe, BackupTargetView,
    HostingQuotaReport, HostingQuotaView, JobView, QuotaEnableSummary, S3BackupTarget,
    SessionStanding, WebSessionView,
};
pub use limits::next_anniversary;
pub use limits::{
    BackupRestoreMode, BackupRunWire, ExpiringHosting, HostingExpiry, HostingLimits,
    HostingUsageBucket, IpBanWire, JobSubstep, NodeInviteMint, NodeInviteSummary,
    OffsiteBackfillResult, OffsiteFile, OffsiteFolderListing, OffsiteListing, OffsiteOrphanCensus,
    OverBwPolicy, ProtectionMode, SuspendReason,
};
pub use migration::{HostingImportResult, HostingMigrationBundle, HostingMigrationManifest};
pub use package::{
    BackupCadence, CrsPin, CustomPrice, FeatureToggle, HostingPackage, LiveFeatureState,
    PackageFeatures, PackageInput, PackagePriorState, PackageState, PlanPrice, ServicePackage,
    FIREWALL_CHOICES,
};
pub use perf::{
    CarePerformance, CwvMetrics, CwvResult, PerformanceConfigView, PerformanceView, Vital,
};
pub use php::PhpVersion;
pub use profile::{HostingProfile, ProfileApply, ProfileInput, WpAssetSummary};
pub use sitecheck::{SiteCheckFinding, SiteCheckPage, SiteCheckReport};
pub use spf::SpfCheckResult;
pub use stats::{decode_mime_header, render_html_shell, CountryTraffic};
pub use stats::{
    monitor_hour_strip, monitor_strip_since, MonitorHour, MonitorHourState, MONITOR_SLOW_MS,
    MONITOR_STRIP_HOURS,
};
pub use stats::{
    notification_replaces, notification_topic, AcmeConfigView, AgentConfigView, BackupConfigView,
    BackupRemoteConfigView, BackupRetentionConfigView, BackupStorageRow, ClusterConfigView,
    ClusterStats, CpuBreakdown, CustomRoleSummary, DashboardAlert, EffectiveRoleWire,
    EmailConfigView, EmailLogEntry, FirewallPort, FirewallView, FsDiagnostics, FsFixStep,
    FtpAccountSummary, FtpCheckItem, FtpCheckReport, FtpExtraAccount, HostingFileContent,
    HostingFileEntry, HostingStats, HostingUsageRange, MonitorConfigView, MonitorHistory,
    MonitorOverviewItem, MonitorSamplePoint, MtaDiagnostics, MtaPortProbe, NetHistory,
    NetSamplePoint, NodeEndpointReport, NodeMetricPoint, NodeMetricsHistory, NodeStats,
    NodeSummary, NodeUpdateStatus, NotificationCounts, NotificationFeed, NotificationOutboxItem,
    NotificationSearchFilter, NotificationSearchResult, NotificationTemplatesView,
    NotificationTopicCount, NotificationView, OsPendingPackage, OsUpdateStatus, PendingEmailChange,
    ServiceHealth, ServiceInstallStatus, ServicesHealth, SetupComponentProgress, SetupStackStatus,
    SiteEmailLogEntry, SlackConfigView, SmtpAutodetect, SnapshotDiff, SnapshotOverview,
    SnapshotRestoreOutcome, SnapshotRetention, SnapshotSummary, TrashEntry, UpdateStatus,
    Web2faEnrollment, WebHostingAccess, WebLoginResult, WebUserSummary, WebVerify2faResult,
    WpRegistrationView, NOTIFICATION_TOPICS, SNAPSHOT_TAG_WITH_DB,
};
pub use stats::{CARE_REPORT_DEFAULT_BODY_TEMPLATE, EXPIRY_WARNING_DEFAULT_BODY_TEMPLATE};
pub use wp::{
    FindingKind, HostingIntegritySummary, HostingVulnSummary, QuarantineList, QuarantinedFile,
    ScanCoverage, ScanVerdict, SiteFileFinding, VendorPackageInfo, WpCoreUpdate, WpFatalReport,
    WpInstallRequest, WpInstallStatus, WpIntegrityFileIssue, WpIntegrityPluginResult,
    WpIntegrityScanResult, WpMalwareHit, WpPlugin, WpPluginAction, WpPluginActionResult,
    WpPluginListResponse, WpTheme, WpThemeAction, WpThemeActionResult, WpThemeListResponse,
    WpVulnFinding, WpVulnScanResult, HARD_LINKED_SNIPPET, PACKAGES_DISAGREE_LABEL,
    VENDOR_PACKAGE_LABEL,
};

/// Leads the DNS-01 "TXT not on the authoritative nameservers yet"
/// refusal. Let's Encrypt was never asked, so the order is still pending
/// and its values still good — the panel keeps the records page up rather
/// than sending the operator off to start over.
pub const DNS01_NOT_READY: &str = "DNS-01 records not visible on the authoritative nameservers yet";

/// Current Unix epoch seconds. Centralized so tests can replace it if needed.
pub fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}
