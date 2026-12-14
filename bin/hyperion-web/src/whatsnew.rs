//! What's new: the short list of added features behind the icon next to
//! the notification bell.
//!
//! A user-visible feature adds one [`Entry`] at the END of [`ENTRIES`], in
//! the same pull request. Ids rise and are never reused: a browser
//! remembers the highest id it has shown, so a reused or lowered id would
//! never be announced.

use hyperion_state::capabilities::Capability;

pub struct Entry {
    pub id: u32,
    /// Day the feature was merged, `YYYY-MM-DD`.
    pub date: &'static str,
    pub title: &'static str,
    /// One or two plain sentences. No markup.
    pub body: &'static str,
    /// Panel path the reader is sent to.
    pub link: &'static str,
    pub link_label: &'static str,
    /// Capability the link needs. An entry is left out of the feed of a
    /// session that lacks it, so nobody is sent to a 403.
    pub needs: Option<Capability>,
    /// The linked page covers every site (the scanner, Docker), so it also
    /// refuses a session scoped to some hostings only.
    pub all_sites: bool,
}

/// How many entries the panel shows.
pub const FEED_LIMIT: usize = 10;

/// Oldest first. Add new entries at the end.
pub const ENTRIES: &[Entry] = &[
    Entry {
        id: 1,
        date: "2026-11-05",
        title: "Site scanner",
        body: "Hyperion now scans site files itself, without wp-cli or a per-site ClamAV, \
               and watches for new or changed PHP. The newer rules stay quiet until they \
               are switched on for a server.",
        link: "/antivirus",
        link_label: "Open the scanner",
        needs: Some(Capability::SecurityManage),
        all_sites: true,
    },
    Entry {
        id: 2,
        date: "2026-11-11",
        title: "Docker tab on reverse-proxy sites",
        body: "With the Docker module on, a reverse-proxy site has a Docker tab on its page \
               with the containers behind it. The Docker page lists every stack.",
        link: "/docker",
        link_label: "Open Docker",
        needs: Some(Capability::DockerView),
        all_sites: true,
    },
    Entry {
        id: 3,
        date: "2026-11-12",
        title: "Contact form guard",
        body: "Refuses Elementor Pro form submissions nobody can act on: empty, repeated \
               or sent in bulk. Switch it on per site, on the WordPress tab.",
        link: "/hostings",
        link_label: "Pick a site",
        // The switch itself asks for this one, not WpManage.
        needs: Some(Capability::HostingEditConfig),
        all_sites: false,
    },
    Entry {
        id: 4,
        date: "2026-11-17",
        title: "Contact form guard can ask a sum",
        body: "An optional \"What is 3 + 4?\" field on every Elementor Pro form of a site. \
               It is a second switch on the Contact form guard card, on the WordPress tab.",
        link: "/hostings",
        link_label: "Pick a site",
        // The switch itself asks for this one, not WpManage.
        needs: Some(Capability::HostingEditConfig),
        all_sites: false,
    },
    Entry {
        id: 5,
        date: "2026-11-18",
        title: "File manager rework",
        body: "The Files tab of a site was rebuilt: it looks like the rest of the panel \
               and keeps what you save.",
        link: "/hostings",
        link_label: "Pick a site",
        needs: Some(Capability::HostingFiles),
        all_sites: false,
    },
    Entry {
        id: 6,
        date: "2026-11-30",
        title: "Payments calendar",
        body: "The Overview has a Calendar tab: which hosting and care payments fall in each \
               month and what every website costs, with CSV export. Add or import your own \
               entries, such as websites hosted elsewhere.",
        link: "/calendar",
        link_label: "Open the calendar",
        needs: Some(Capability::ProfilesManage),
        all_sites: true,
    },
    Entry {
        id: 7,
        date: "2026-11-30",
        title: "The dashboard says what to do first",
        body: "The dashboard now opens with one sentence and a list of what to do, \
               most urgent first. The load and network graphs moved to Stats.",
        link: "/",
        link_label: "Open the dashboard",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 8,
        date: "2026-11-30",
        title: "Each website opens with its state",
        body: "A website's page follows the new design: one sentence about its state, \
               four facts, common tasks and details. Settings is a list of rows that \
               show what is set now.",
        link: "/hostings",
        link_label: "Open a website",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 9,
        date: "2026-11-30",
        title: "Security has an overview",
        body: "One page says whether certificates, updates, attack protection and \
               the virus scan are in order, and opens the one that is not.",
        link: "/security",
        link_label: "Open Security",
        needs: Some(Capability::SecurityManage),
        all_sites: true,
    },
    Entry {
        id: 10,
        date: "2026-11-30",
        title: "Services, Servers and Stats were rebuilt",
        body: "Services is one table of every service on every server. A server is a card \
               with its state and facts. Stats shows where the disk space goes.",
        link: "/services",
        link_label: "Open Services",
        needs: Some(Capability::ServicesView),
        all_sites: true,
    },
    Entry {
        id: 11,
        date: "2026-11-30",
        title: "Requests per day on a website",
        body: "The Activity tab of a website draws its requests for the last 14 days. \
               A website with a care package shows this month's check on its Overview.",
        link: "/hostings",
        link_label: "Open a website",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 12,
        date: "2026-12-09",
        title: "Files without FTP",
        body: "On a website's Files tab you can tick several files or folders and move or \
               delete them at once. Every row now names what you can do with it.",
        link: "/hostings",
        link_label: "Open a website",
        needs: Some(Capability::HostingFiles),
        all_sites: false,
    },
    Entry {
        id: 13,
        date: "2026-12-09",
        title: "Simpler website settings",
        body: "A website's Settings show the everyday choices first. Developer settings appear \
               when you turn on Show advanced options. E-mail moved under Activity and the \
               logins under Settings.",
        link: "/hostings",
        link_label: "Open a website",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 14,
        date: "2026-12-09",
        title: "Redirect websites work",
        body: "A website added as a redirect now sends its visitors on. Until now it stayed an \
               empty static website. The address it leads to is the first row of its Settings.",
        link: "/hostings/new",
        link_label: "Add a website",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 15,
        date: "2026-12-09",
        title: "Copy, unpack and download folders in Files",
        body: "A website's Files tab can now make a copy of a file or folder, download a folder \
               or the ticked rows as one .zip, unpack an archive where it sits, and set who may \
               change a file.",
        link: "/hostings",
        link_label: "Open a website",
        needs: Some(Capability::HostingFiles),
        all_sites: false,
    },
    Entry {
        id: 16,
        date: "2026-12-09",
        title: "Log in to WordPress without a password",
        body: "A WordPress website has a Log in to WordPress button in its Common tasks and on its \
               WordPress tab. It opens the admin in a new tab, signed in as an administrator, with no \
               password. The link works once and for one minute.",
        link: "/hostings",
        link_label: "Open a website",
        needs: Some(Capability::WpManage),
        all_sites: false,
    },
    Entry {
        id: 17,
        date: "2026-12-09",
        title: "Requests by the day or by the hour",
        body: "A website's Activity tab draws its requests for the last 14 days or the last 24 \
               hours. Point at a bar for its figure. The same numbers are a table one click away.",
        link: "/hostings",
        link_label: "Open a website",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 18,
        date: "2026-12-09",
        title: "Monitoring shows the last 24 hours",
        body: "Every watched address on Monitoring has one bar per hour of the last day: answered, \
               slow, did not answer, or no check. Point at a bar to read what happened in that \
               hour.",
        link: "/monitoring",
        link_label: "Open Monitoring",
        needs: Some(Capability::MonitoringView),
        all_sites: true,
    },
    Entry {
        id: 19,
        date: "2026-12-09",
        title: "One list of what happened to a website",
        body: "A website's Activity tab lists what happened to it, newest first: problems found, \
               e-mails, backups, changes and logins made from the panel. Each line links to where \
               it can be looked at.",
        link: "/hostings",
        link_label: "Open a website",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 20,
        date: "2026-12-09",
        title: "Alerts in plain words",
        body: "Notifications, alert e-mails and the dashboard's list now open with a plain sentence \
               such as The website stopped answering. The technical detail follows it. Older \
               notifications keep their wording.",
        link: "/notifications",
        link_label: "Open notifications",
        needs: None,
        all_sites: false,
    },
    Entry {
        id: 21,
        date: "2026-12-09",
        title: "Clearer guided pages",
        body: "Add a website, Move or copy, Import and the first-run setup now ask one plain \
               question at a time, with the choices as cards and a short list of what happens \
               next.",
        link: "/hostings/new",
        link_label: "Add a website",
        needs: Some(Capability::HostingCreate),
        all_sites: false,
    },
    Entry {
        id: 22,
        date: "2026-12-09",
        title: "WordPress library in the menu",
        body: "Your WordPress library now has its own place under Products. Plugins and themes \
               are listed by kind, and Replace opens right in the row.",
        link: "/profiles/wp-assets",
        link_label: "Open the library",
        needs: Some(Capability::ProfilesManage),
        all_sites: false,
    },
    Entry {
        id: 23,
        date: "2026-12-09",
        title: "Simpler Settings pages",
        body: "Each Settings page is now a list of rows that show what is set. Change opens one \
               row at a time, and a save that fails stays open with the reason. Antivirus opens \
               with one sentence on what was found.",
        link: "/settings",
        link_label: "Open Settings",
        needs: Some(Capability::SettingsManage),
        all_sites: false,
    },
    Entry {
        id: 24,
        date: "2026-12-14",
        title: "A price of its own for one site's care plan",
        body: "A website's care plan can now have its own price, set when you activate it or \
               later with Change price. A new price for the plan leaves that site as it is.",
        link: "/packages",
        link_label: "Open Care packages",
        needs: Some(Capability::ProfilesManage),
        all_sites: false,
    },
];

/// The entries a session may see: newest first, at most [`FEED_LIMIT`],
/// without those whose link it could not open.
pub fn visible(
    entries: &'static [Entry],
    scope_all: bool,
    can: impl Fn(Capability) -> bool,
) -> Vec<&'static Entry> {
    entries
        .iter()
        .rev()
        .filter(|e| (scope_all || !e.all_sites) && e.needs.map_or(true, &can))
        .take(FEED_LIMIT)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_rise_and_dates_do_not_go_back() {
        for w in ENTRIES.windows(2) {
            assert!(w[0].id < w[1].id, "id {} not above {}", w[1].id, w[0].id);
            assert!(
                w[0].date <= w[1].date,
                "entry {} is dated before {}",
                w[1].id,
                w[0].id
            );
        }
    }

    #[test]
    fn every_entry_is_complete() {
        assert!(!ENTRIES.is_empty());
        for e in ENTRIES {
            assert!(
                e.link.starts_with('/') && !e.link.starts_with("//"),
                "entry {} link",
                e.id
            );
            assert!(!e.title.is_empty() && !e.body.is_empty() && !e.link_label.is_empty());
            assert_eq!(e.date.len(), 10, "entry {} date is YYYY-MM-DD", e.id);
            assert!(
                e.body.len() <= 240,
                "entry {} body is one or two sentences",
                e.id
            );
        }
    }

    const fn sample(id: u32, needs: Option<Capability>) -> Entry {
        sample_scoped(id, needs, false)
    }

    const fn sample_scoped(id: u32, needs: Option<Capability>, all_sites: bool) -> Entry {
        Entry {
            id,
            date: "2026-01-01",
            title: "t",
            body: "b",
            link: "/x",
            link_label: "l",
            needs,
            all_sites,
        }
    }

    const SCOPED: &[Entry] = &[sample(1, None), sample_scoped(2, None, true)];

    #[test]
    fn visible_drops_all_site_pages_for_a_session_scoped_to_some_sites() {
        assert_eq!(ids(visible(SCOPED, false, |_| true)), vec![1]);
        assert_eq!(ids(visible(SCOPED, true, |_| true)), vec![2, 1]);
    }

    const SAMPLE: &[Entry] = &[
        sample(1, None),
        sample(2, Some(Capability::DockerView)),
        sample(3, None),
    ];

    const THIRTEEN: &[Entry] = &[
        sample(1, None),
        sample(2, None),
        sample(3, None),
        sample(4, None),
        sample(5, None),
        sample(6, None),
        sample(7, None),
        sample(8, None),
        sample(9, None),
        sample(10, None),
        sample(11, None),
        sample(12, None),
        sample(13, Some(Capability::DockerView)),
    ];

    fn ids(v: Vec<&'static Entry>) -> Vec<u32> {
        v.iter().map(|e| e.id).collect()
    }

    #[test]
    fn visible_is_newest_first_and_drops_what_the_session_cannot_open() {
        assert_eq!(ids(visible(SAMPLE, true, |_| false)), vec![3, 1]);
        assert_eq!(ids(visible(SAMPLE, true, |_| true)), vec![3, 2, 1]);
    }

    #[test]
    fn visible_stops_at_the_limit_after_filtering() {
        assert_eq!(
            ids(visible(THIRTEEN, true, |_| false)),
            (3..=12).rev().collect::<Vec<u32>>()
        );
    }
}
