# Dashboard redesign: say what needs doing first

## Why

New users find the panel confusing: too much information with no order. The
dashboard showed five number tiles, three graphs, up to three coloured banners,
a care card, the newest websites and an activity feed, all with the same
weight. It answered "how is the server" and left "what should I do" to the
reader.

## Goal

The dashboard answers one question first: does anything need me? One sentence,
then the things themselves, most urgent first, each with a way to the place
where it is fixed. Everything else is quieter and below.

## Not in this change

- Plain-language alert titles with a separate explanation, and buttons that act
  from the queue ("Restart PHP"). An alert today is one finished sentence from
  the agent with a severity and at most a link. Splitting it needs an agent
  change on every node.
- Restyling the other pages. They get the new shell and keep their content.

A change that removed information without saying where it went would be a
failure even if the page looked calmer. Every block that leaves the dashboard
keeps a link to the page that has it.

## Approaches considered

1. **Status and work queue** (chosen). A verdict sentence, a prioritised list
   of problems, four quiet facts, then care checks and recent changes. A new
   user sees at once whether to act; an experienced one reads nothing when all
   is well.
2. **Organised by questions.** Four sections titled as questions with a short
   explanation of each term. Teaches the most, but is long and slows down
   anyone past their first week.
3. **Websites first.** The dashboard as a list of websites with a filter for
   the ones needing attention. Duplicates the websites page.

The owner compared mock-ups of all three on a design canvas and picked the
first.

## What changes

- **Shell.** The owner asked for the whole design, so the shell changed with
  the dashboard: the new mark (sidebar, login, setup, error page, favicon), a
  search button that opens the command palette, and navigation groups that
  stay folded until their page is open. A folded group borrows the badges its
  links already carry, so nothing is polled twice. The running-jobs panel in
  the corner became one foldable panel that follows the theme.

- **Verdict.** `verdict(attention)` gives "Everything is running.",
  "1 thing needs you." or "N things need you.". `attention_count` counts
  services down as one row (one fix page) plus every alert of severity
  `error` or `warn`. A notice (`info`, "update available") is not a problem
  and does not count.
- **Queue.** Services first, then node alerts in the order the handler already
  sorts them. Five alerts are shown, the rest sit behind an expander. A row
  carries the agent's message, the node or site it is about, and the existing
  links (site page, PHP versions).
- **Facts.** Websites, services, backups and traffic, each a link to its page.
  They replace the five tiles. Disk use is one sentence under them.
- **Graphs.** Load, bandwidth and network sparklines leave the dashboard; the
  note under the facts links to Stats, which has the same graphs with more
  range. The handler no longer fetches `NodeMetricsHistory` or `NetHistory`
  for this page, two calls fewer per load.
- **Care checks.** Same data and the same sort as before, drawn as a list:
  domain, package and report countdown, what is still to check, and how many
  checks are left.
- **Coming up.** Replaces the activity feed, which showed what had already
  happened and asked nothing of the reader (the audit log keeps the full
  trail and is one link away). A lazy panel, `/dashboard/upcoming-panel`,
  lists what is scheduled in the next 31 days from dates the panel already
  holds: care reports leaving, billing reminders, certificates on their last
  days. Events of one kind on one day are one row. A row is a warning only
  when the event will not go as planned by itself. Nightly backups and
  automatic updates are not listed: the panel has no single place that knows
  their next run. Tenant roles get their own websites in that place.
- **Styles.** New `.dash-*` rules at the end of `app.css`, built on the
  existing tokens so both themes work. Colour stays state-only and sits on the
  icon; text stays in ink.

## Left to the builder

Exact spacing and the wording of the short helper lines.

## The rest of the panel (27 November)

The owner asked for the whole panel to follow the dashboard. The first line of
"Not in this change" above no longer holds for the pages below; the alert
wording from the agent is still out.

- **One vocabulary.** A hosting is a *website* and a node is a *server* in
  every page, flash message, verdict and job name. The API, its documentation
  and the letters to customers keep their words: scripts and customers read
  those. Page names follow: Servers, Services, Users, Plans, Your WordPress
  library, Keys for scripts, E-mail log; in Settings: The panel, Letters to
  customers, Records, Who gets in, Wrong passwords and countries, Shared
  between servers.
- **One sentence on top.** The line that pages already had (`.svc-verdict`)
  is drawn like the dashboard's. Certificates, Monitoring and Firewall got one
  from counts they already held; their number tiles are gone.
- **States are a dot and a word.** `.pill` lost its fill everywhere; the
  colour is in the dot, the word is ink. Card heads lost their icons.
- **A lead under every title** says in plain words what the page is for.
- **A website's page.** Tabs: Overview, WordPress, Files, Domains, E-mail,
  Backups, Access, Activity, Settings. Access holds FTP and the people;
  Activity holds the uptime check, the logs and where visitors come from;
  Settings holds the danger zone. Old deep links still open the right place.
  - *Overview*: verdict and a queue from the health checks, the checklist
    behind an expander, common tasks as a list.
  - *WordPress*: the verdict is written in the browser from the lazy check
    rows, so it says "Checking" until they answer. Plugins and themes with an
    update come first.
  - *Domains*: one row per address with whether the certificate covers it
    (`cert_covers`, a wildcard covers one label), the certificate as a
    sentence (`cert_verdict`), issuing as two numbered steps, the rare ways
    folded.
  - *E-mail*, *Backups*, *Activity*: a sentence first, then the existing
    blocks under plain titles.
  - *Settings*: every card is a folded row with its name, what it is and
    what is set now. A deep link into a row opens it.

### Not built

- A Security overview page: the mock-up has one, the panel has no handler
  that gathers certificates, updates, protection and the virus scan together.
- The event feed and the visits chart on Activity; "Log in to WordPress".
- Add a website, Move or copy, Import, the settings pages and the lists under
  Products, Logs and Administration keep their layout; they got the new
  vocabulary, lead and states only.

## Matching the mock-ups by eye (27 November, second pass)

The first pass was built from the text of the mock-ups and kept the old
scale, so pages had the right blocks and the wrong look. This pass compared
each page with its mock-up side by side.

- **Scale.** One block at the end of `app.css` ("Design A metrics") sets what
  the mock-ups use everywhere: 14px text, 44px controls with an 8px corner,
  boxes with a 10px corner, content 1120px wide, section titles above their
  box, tabs as a row of words with a line under the open one, table headers
  in sentence case, a state as a dot and a word in its colour.
- **Websites list.** Columns are Website, Status, Certificate, Last backup,
  Server. Status says what is wrong in words; websites that need attention
  come first when no column is picked. Deleting moved to the tick boxes and
  the website's own page.
- **A website's page.** The head is the address, one line of state and two
  buttons. Overview holds the sentence and its queue, four facts, common
  tasks and details, and nothing else. The page check, speed, file integrity
  and resources moved to Activity; PHP version, where a proxy leads, notes,
  the care package, deploy from GitHub and banned addresses became rows in
  Settings; Access is rows for logins and the database.
- **One row.** Checks, tools and settings are the same line: a name with one
  line of what it is, the value, and the way in.
- **Breadcrumbs** on pages that sit inside a menu group.

## Third pass: the remaining pages (27 November, night)

The owner asked for every page to follow its mock-up. Each page below was
compared with its mock-up side by side, in light, dark and at phone width.

- **Servers.** One card per machine: name, role, one line of state, links to
  Stats, Services and Settings, four facts, then the actions. Everything the
  old expandable row held (updates, placement, connection, removal) opens
  from "Update, rename or remove". Add a server is three numbered steps;
  commands not yet run are "Waiting to connect".
- **Services.** What needs you comes first as a queue. Then one table per
  group, a row per service and a column per server (`matrix`), each cell a
  link to that service on that server. `unit_plain` names a service in plain
  words. The row per server stays underneath as the way to restart and
  install.
- **Stats.** Servers are picked with buttons, not a select. Processor, load,
  memory and network are four chart cards. "Where the disk space goes" is a
  bar per server from figures the agent already sends (`disk_split`).
- **Monitoring.** All, Not answering and Answering filter the table in the
  browser.
- **A website.** Overview shows the month's care check as a band
  (`/hostings/:id/care-band`, empty without a care package). Activity draws
  requests per day for 14 days (`/hostings/:id/daily-panel`): fourteen
  `HostingUsageRange` questions, a day is the difference of two neighbours,
  a day before the history starts is drawn as unknown, not as zero.
- **Lists as rows.** Plans, Care packages, Background jobs, Audit log,
  E-mail log, Roles, Keys for scripts, Trash and Notifications share one
  row (`.list-row`): a name with one line of what it is, a state in the
  middle, the way in at the end.
- **My profile.** Rows that open: e-mail, password, two-step login, picture;
  then the devices; then light or dark.
- **Import.** "Where is the website now?" as four cards.
- **Firewall.** Open ports first, then the on switch, in plain words.
- **Settings.** The overview row says what the page is for and what is set.
- **Sign in.** One card under the mark.

### Settings pages as rows (8 December)

Every card on a Settings page folds into a row: its name, one line of what
it is for, the state it already printed beside its name, and "Change". The
folding is done in the browser by the script in `settings_base.html`, which
also holds the one-line texts by card id; the templates and the save
redirects are unchanged, and without scripts every card stays open. A link
or a save to `#<card>` opens that row, a card that reports an error opens by
itself, and a page with a single card starts open. The panel address, the
certificate contact and the preview address show their value instead of
"Set" or "On".

### Still to match

- Settings rows show a state word for most cards, not always the value the
  mock-ups print (for example the time zone or the number of copies kept).
- Antivirus, Move or copy, the Import forms, Add a website's side note and
  the first-run setup have the new scale and words only.
- Docker could not be looked at: the module is off in the demo panel.
- Monitoring has no bar per hour and Activity has no feed of e-mails and
  problems: no server sends that history yet, so both need an agent change.
- "Log in to WordPress" from the website's head is not built.

## Simpler website settings (9 December)

Built from the canvas page "Jednodušší detail webu".

- Seven tabs. E-mail is a panel under Activity; the FTP logins, the database and "People in this panel" are blocks in Settings under "People and notes". The old `#emails`, `#ftp` and `#access` links still land there.
- Settings groups: Plan and payment, Protection, What visitors get, People and notes, For developers.
- "Show advanced options" (remembered in the browser) shows the developer rows and the developer fields inside the Limits and Protection forms. They carry `data-adv`. A hidden field is still sent with its form, so no handler changed.
- Plan, Price and Paid until are one row, `#plan-pay`, with the three old forms as sections under their old ids.
- The protection level and the three visitor switches sit in the row. They set the real field and submit its form.

The disk limit is a section of the Limits row. "Workers and database connections" and "Your own web server rules" are developer rows of their own; their fields belong to the limits and web server forms through the `form` attribute, so each still saves with its form. Saving in Plan and payment redraws the whole row, summary included.
