//! Every word the two CUSTOMER LETTERS can say, in one place, so an
//! operator can translate ALL of it.
//!
//! # Why this module exists
//!
//! The care report is assembled from six sections, and each section picks
//! one of three to seven wordings depending on what was actually measured
//! ("ATTACKS BLOCKED: 12" vs "…: not monitored" vs "…: 12 (since 15 Jun)").
//! Those branches cannot be expressed in a flat `{placeholder}` template,
//! so for a long time the only way to get a section into a letter was the
//! `{attacks}`-style placeholder that expands to the whole rendered
//! English paragraph. An operator who translated the letter got their own
//! Czech prose with English blocks embedded in it, and no field anywhere
//! to fix them: the wording was in Rust.
//!
//! Bare-value placeholders (`{attacks_count}` and friends) softened that
//! but could not solve it, because a bare value cannot carry the branch.
//! "—" is the honest value when nothing was measured, and the sentence
//! that explains WHY there is a dash is exactly the sentence that was
//! unreachable.
//!
//! So the branches themselves became data. Every literal the letters can
//! emit is a keyed string here with an English default and a Czech
//! translation, and the operator may override any of them from Settings.
//! Nothing customer-facing is left in Rust.
//!
//! # The rule that survives translation
//!
//! Wording is the operator's; WHICH wording is used is not. The branch is
//! still chosen by the same measured/unmeasured tests as before, so a
//! translated letter cannot promote "not monitored" into a percentage —
//! it can only say "nesledováno" instead of "not monitored". That is the
//! property the whole report is built on and the one thing an editable
//! string must not be able to take away.

use std::collections::BTreeMap;

/// Which built-in pack a letter starts from.
///
/// Not a locale in the CLDR sense — it selects one column of
/// [`STRINGS`] and one plural rule, nothing more. Adding a language is
/// adding a column, which is deliberately more work than adding a
/// config value: a half-translated pack would ship English sentences to
/// paying customers under a Czech heading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LetterLang {
    #[default]
    En,
    Cs,
}

impl LetterLang {
    pub fn as_str(self) -> &'static str {
        match self {
            LetterLang::En => "en",
            LetterLang::Cs => "cs",
        }
    }

    /// Unknown values fall back to English rather than erroring: a typo in
    /// `agent.toml` must not stop a customer's report going out.
    pub fn parse(s: &str) -> LetterLang {
        // `to_lowercase`, not `to_ascii_lowercase`: the alias list contains
        // "česky", and ASCII lowercasing leaves `Č` alone — so an operator who
        // wrote `lang = "Česky"` matched nothing and silently got ENGLISH, which
        // is the one outcome this function must never reach by accident.
        match s.trim().to_lowercase().as_str() {
            "cs" | "cz" | "cesky" | "česky" => LetterLang::Cs,
            _ => LetterLang::En,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LetterLang::En => "English",
            LetterLang::Cs => "Čeština",
        }
    }

    /// Which form of a `one|few|many` string a count selects.
    ///
    /// English has two forms and Czech three (1 / 2–4 / 0 and 5+), which
    /// is the whole reason plural units are strings here rather than a
    /// `plural(n, "day", "days")` call in Rust: a two-form helper cannot
    /// produce "2 dny" and "5 dní" from the same pair.
    fn plural_index(self, n: i64) -> usize {
        let n = n.unsigned_abs();
        match self {
            LetterLang::En => usize::from(n != 1),
            LetterLang::Cs => match n {
                1 => 0,
                2..=4 => 1,
                _ => 2,
            },
        }
    }
}

/// One translatable string.
///
/// Both languages sit on the same line so a new string cannot be added in
/// English alone — `every_string_is_translated` fails the build if `cs` is
/// ever left empty, which is the failure mode that would otherwise reach a
/// customer as a paragraph of English in the middle of a Czech letter.
pub struct LetterString {
    pub id: &'static str,
    /// Which card the Settings editor files it under.
    pub group: &'static str,
    /// What the string is for, and which `{tokens}` it may use — shown
    /// beside the field so an operator is not guessing.
    pub note: &'static str,
    pub en: &'static str,
    pub cs: &'static str,
}

impl LetterString {
    pub fn built_in(&self, lang: LetterLang) -> &'static str {
        match lang {
            LetterLang::En => self.en,
            LetterLang::Cs => self.cs,
        }
    }
}

/// Look one string up in the table.
pub fn lookup(id: &str) -> Option<&'static LetterString> {
    STRINGS.iter().find(|s| s.id == id)
}

/// The groups, in the order the Settings editor should show them.
pub fn groups() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for s in STRINGS {
        if !out.contains(&s.group) {
            out.push(s.group);
        }
    }
    out
}

/// A language plus the operator's per-string overrides: everything the two
/// letters need in order to be rendered in somebody's own words.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LetterCatalog {
    pub lang: LetterLang,
    /// `id -> replacement`. Only ids present in [`STRINGS`] are ever
    /// stored (the settings write path rejects the rest), so an override
    /// left behind by a removed string is inert rather than a panic.
    pub overrides: BTreeMap<String, String>,
    /// The language the overrides above were WRITTEN in, when the operator has
    /// said so (`[letters] overrides_lang`).
    ///
    /// `None` means nobody declared it — every install before this field — and
    /// it is deliberately NOT inferred. It used to be: the overrides were
    /// assumed to be in the cluster's `lang`, which defaults to English. A
    /// Czech operator who never touched that default, whose sites write Czech
    /// through their care package, had every sentence they rewrote silently
    /// thrown away — the preview kept showing the built-in Czech letter no
    /// matter what they saved, and nothing on screen said why.
    pub overrides_lang: Option<LetterLang>,
    /// Language for OPERATOR-facing messages — the notification-bell alerts and
    /// the admin-addressed mail — separate from `lang`, which is the customer's.
    /// A Czech-customer operator can keep their own alerts in English. Defaults
    /// to English (`[letters] operator_lang`).
    pub operator_lang: LetterLang,
    /// Language for the billing reminder (the "invoice this client" mail + its
    /// Slack line). `None` follows the customer `lang`, because the reminder is
    /// about that customer's invoice; set `[letters] billing_lang` to pin it.
    pub billing_lang: Option<LetterLang>,
}

impl LetterCatalog {
    pub fn new(lang: LetterLang) -> Self {
        Self {
            lang,
            overrides: BTreeMap::new(),
            overrides_lang: None,
            operator_lang: LetterLang::En,
            billing_lang: None,
        }
    }

    /// The catalogue rebased to a different language: the overrides are kept
    /// only when they were written in that same language (else the built-in
    /// pack speaks for it), which is exactly what `drop_foreign_overrides`
    /// enforces. Used to render operator or billing text in a language that is
    /// not the customer's.
    pub fn in_language(&self, lang: LetterLang) -> LetterCatalog {
        let mut c = self.clone();
        if c.lang != lang {
            c.lang = lang;
            // Overrides written in the old customer language must not leak into
            // the new one; keep them only if they match.
            if c.overrides_lang != Some(lang) {
                c.overrides.clear();
            }
        }
        c
    }

    /// The operator's wording, else the pack's.
    ///
    /// A blank override reads as "no override" for the same reason a blank
    /// letter template does: clearing a field in the UI is how you go back
    /// to the built-in wording, and a letter with an empty paragraph in it
    /// is nobody's intent.
    pub fn get<'a>(&'a self, id: &'a str) -> &'a str {
        if let Some(v) = self.overrides.get(id) {
            if !v.trim().is_empty() {
                return v.as_str();
            }
        }
        match lookup(id) {
            Some(s) => s.built_in(self.lang),
            // An id that is not in the table is a programming error, not an
            // operator one. Returning the id keeps it visible in the letter
            // (and in the Settings preview) instead of silently deleting a
            // paragraph, which is the same contract `render_template` gives
            // an unknown `{token}`.
            None => id,
        }
    }

    /// [`Self::get`] with `{token}` substitution.
    pub fn render(&self, id: &str, args: &[(&str, &str)]) -> String {
        render_template(self.get(id), args)
    }

    /// Pick the plural form of a `one|few|many` string for `n`.
    ///
    /// Forms past the end fall back to the LAST one, so a pack that gives
    /// two forms to a three-form language degrades to "2 dní" rather than
    /// to an empty word.
    pub fn plural<'a>(&'a self, id: &'a str, n: i64) -> &'a str {
        let raw = self.get(id);
        let want = self.lang.plural_index(n);
        let mut last = raw;
        for (i, form) in raw.split('|').enumerate() {
            last = form;
            if i == want {
                return form;
            }
        }
        last
    }

    /// Thousands-grouped integer in this language's convention: `34,500`
    /// in English, `34 500` in Czech.
    pub fn group_int(&self, n: i64) -> String {
        let sep = self.get("num_group_sep");
        let digits = n.unsigned_abs().to_string();
        let mut out = String::with_capacity(digits.len() * 2);
        if n < 0 {
            out.push('-');
        }
        for (i, ch) in digits.chars().enumerate() {
            // Group from the LEFT by counting how many digits remain.
            if i > 0 && (digits.len() - i) % 3 == 0 {
                out.push_str(sep);
            }
            out.push(ch);
        }
        out
    }

    /// Re-point a Rust-formatted decimal at this language's separator.
    /// Czech writes "34,5 MB" and "99,93 %"; a full stop there reads as a
    /// different number to the customer being invoiced.
    pub fn decimal(&self, formatted: &str) -> String {
        let sep = self.get("num_decimal_sep");
        if sep == "." {
            return formatted.to_string();
        }
        formatted.replacen('.', sep, 1)
    }

    /// The twelve month abbreviations, from the single comma-separated
    /// `date_months` string. Short of twelve, the missing tail falls back
    /// to the pack's own list rather than printing an empty month.
    pub fn months(&self) -> Vec<String> {
        let names: Vec<String> = self
            .get("date_months")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if names.len() == 12 {
            return names;
        }
        lookup("date_months")
            .map(|s| s.built_in(self.lang))
            .unwrap_or("")
            .split(',')
            .map(|s| s.trim().to_string())
            .collect()
    }

    /// Every id whose wording this catalog actually changes — what the
    /// per-node parity check compares, and what gets written to
    /// `agent.toml`.
    pub fn effective_overrides(&self) -> BTreeMap<String, String> {
        self.overrides
            .iter()
            .filter(|(k, v)| !v.trim().is_empty() && lookup(k).is_some())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// Substitute `{key}` tokens in `tmpl` with the matching value. Single
/// pass (substituted values are NOT re-scanned, so a value containing
/// `{time}` won't itself get expanded), UTF-8 safe, and unknown `{tokens}`
/// are left verbatim so an operator's typo is visible in the output
/// rather than silently dropped.
pub fn render_template(tmpl: &str, fields: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(tmpl.len() + 32);
    let mut rest = tmpl;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let key = &after[..close];
            if let Some((_, val)) = fields.iter().find(|(k, _)| *k == key) {
                out.push_str(val);
                rest = &after[close + 1..];
                continue;
            }
        }
        // Not a closed, known placeholder — emit the literal '{' and move on.
        out.push('{');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Every literal the two customer letters can emit.
///
/// Adding a string here is the ONLY way to put words in a letter. The
/// `care_section_*` renderers hold no prose of their own any more — they
/// choose an id and hand it the measured values, which is what keeps
/// "which wording" a decision of the code and "what it says" a decision of
/// the operator.
///
/// `note` is shown beside the field in Settings. It names the `{tokens}`
/// the string may use, because an operator cannot be expected to guess
/// them and a typo'd token survives into the customer's letter verbatim.
pub static STRINGS: &[LetterString] = &[
    // ── Numbers, dates and units ───────────────────────────────────────
    //
    // Not decoration. A Czech letter that writes "34,500 requests" has
    // said thirty-four and a half, and a customer reading an invoice
    // beside it will believe the smaller number.
    LetterString {
        id: "num_group_sep",
        group: "Numbers and dates",
        note: "Thousands separator. English groups with a comma, Czech with a space.",
        en: ",",
        cs: " ",
    },
    LetterString {
        id: "num_decimal_sep",
        group: "Numbers and dates",
        note: "Decimal separator, used by sizes and percentages.",
        en: ".",
        cs: ",",
    },
    LetterString {
        id: "date_months",
        group: "Numbers and dates",
        note: "Twelve month abbreviations, comma-separated, January first.",
        en: "Jan,Feb,Mar,Apr,May,Jun,Jul,Aug,Sep,Oct,Nov,Dec",
        cs: "led,úno,bře,dub,kvě,čvn,čvc,srp,zář,říj,lis,pro",
    },
    LetterString {
        id: "date_fmt",
        group: "Numbers and dates",
        note: "How one date is written. Tokens: {day} {month} {year}.",
        en: "{day} {month} {year}",
        cs: "{day}. {month} {year}",
    },
    LetterString {
        id: "date_time_fmt",
        group: "Numbers and dates",
        note: "Date with a clock time. Tokens: {date} {time}. Keep the zone — the customer may not be in UTC.",
        en: "{date} {time} UTC",
        cs: "{date} {time} UTC",
    },
    LetterString {
        id: "date_unknown",
        group: "Numbers and dates",
        note: "Stands in for a date the server could not make sense of.",
        en: "unknown date",
        cs: "neznámé datum",
    },
    LetterString {
        id: "time_unknown",
        group: "Numbers and dates",
        note: "Stands in for a time the server could not make sense of.",
        en: "unknown time",
        cs: "neznámý čas",
    },
    LetterString {
        id: "unit_day",
        group: "Numbers and dates",
        note: "Plural forms of \"day\", separated by |. English takes two (1 / other), Czech three (1 / 2–4 / 5+).",
        en: "day|days",
        cs: "den|dny|dní",
    },
    LetterString {
        id: "unit_check",
        group: "Numbers and dates",
        note: "Plural forms of \"check\" (an uptime probe), separated by |.",
        en: "check|checks",
        cs: "kontrola|kontroly|kontrol",
    },
    LetterString {
        id: "unit_request",
        group: "Numbers and dates",
        note: "Plural forms of \"request\" (one page, image or file load), separated by |.",
        en: "request|requests",
        cs: "požadavek|požadavky|požadavků",
    },
    LetterString {
        id: "unit_update",
        group: "Numbers and dates",
        note: "Plural forms of \"update\", separated by |.",
        en: "update|updates",
        cs: "aktualizace|aktualizace|aktualizací",
    },
    LetterString {
        id: "unit_copy",
        group: "Numbers and dates",
        note: "Plural forms of \"copy\" (a stored backup), separated by |.",
        en: "copy|copies",
        cs: "kopie|kopie|kopií",
    },
    LetterString {
        id: "unit_finding",
        group: "Numbers and dates",
        note: "Plural forms of \"finding\" (something the file check flagged), separated by |.",
        en: "finding|findings",
        cs: "nález|nálezy|nálezů",
    },
    LetterString {
        id: "list_sep",
        group: "Numbers and dates",
        note: "Joins items listed inside one sentence.",
        en: ", ",
        cs: ", ",
    },
    // ── The care report's own frame ────────────────────────────────────
    LetterString {
        id: "care.subject",
        group: "Care report — frame",
        note: "Subject line. Takes every token the body does; the built-in uses {domain} {period_start} {period_end}.",
        en: "Care report for {domain} ({period_start} – {period_end})",
        cs: "Report údržby pro {domain} ({period_start} – {period_end})",
    },
    LetterString {
        id: "care.body",
        group: "Care report — frame",
        note: "The whole letter. Section tokens {attacks} {updates} {traffic} {uptime} {backups} {integrity} expand to the wording set below; bare values are {domain} {period_start} {period_end} {days} and the *_count / *_iso forms.",
        en: "CARE REPORT\n\
             Site:    {domain}\n\
             Period:  {period_start} – {period_end} ({days})\n\
             \n\
             Here is what happened on your site during this period. We only quote\n\
             figures we actually measured. Where something was not being measured,\n\
             we say so — rather than print a zero that would claim something other\n\
             than \"we were not looking\".\n\
             \n\
             {attacks}\n\
             \n\
             {updates}\n\
             \n\
             {traffic}\n\
             \n\
             {uptime}\n\
             \n\
             {backups}\n\
             \n\
             {integrity}\n\
             \n\
             {performance}\n\
             \n\
             {service}\n\
             \n\
             --\n\
             You receive this report because {domain} is on a care plan.\n\
             The figures come straight from the server the site runs on; times are UTC.\n\
             If anything here needs explaining, just reply to this e-mail.\n",
        cs: "REPORT ÚDRŽBY\n\
             Web:     {domain}\n\
             Období:  {period_start} – {period_end} ({days})\n\
             \n\
             Zde je přehled toho, co se na vašem webu za toto období událo. Uvádíme\n\
             pouze hodnoty, které jsme skutečně naměřili. Pokud jsme něco neměřili,\n\
             výslovně to píšeme — místo nuly, která by tvrdila něco jiného než\n\
             „nedívali jsme se\".\n\
             \n\
             {attacks}\n\
             \n\
             {updates}\n\
             \n\
             {traffic}\n\
             \n\
             {uptime}\n\
             \n\
             {backups}\n\
             \n\
             {integrity}\n\
             \n\
             {performance}\n\
             \n\
             {service}\n\
             \n\
             --\n\
             Tento report dostáváte, protože web {domain} má aktivní plán údržby.\n\
             Údaje pocházejí přímo ze serveru, na kterém web běží; časy jsou v UTC.\n\
             Pokud potřebujete cokoliv vysvětlit, stačí odpovědět na tento e-mail.\n",
    },
    // ── Attacks ────────────────────────────────────────────────────────
    //
    // Four wordings, and which one is used is decided by the data, never
    // by the template. `none` is the branch that must never be allowed to
    // read as a quiet month: no protection was running, so nobody knows.
    LetterString {
        id: "care.attacks.none",
        group: "Care report — attacks",
        note: "Attack protection was not running at all. Must not read as \"zero attacks\".",
        en: "ATTACKS BLOCKED: not monitored\n  \
             Automatic attack protection was not running on this server during\n  \
             the period. We do not print a zero here — it would mean nobody was\n  \
             watching.",
        cs: "ZABLOKOVANÉ ÚTOKY: nesledováno\n  \
             Automatická ochrana proti útokům na tomto serveru v daném období\n  \
             neběžela. Neuvádíme zde nulu — znamenala by, že se nikdo nedíval.",
    },
    LetterString {
        id: "care.attacks.zero",
        group: "Care report — attacks",
        note: "Protection ran the whole period and never had to act.",
        en: "ATTACKS BLOCKED: 0\n  \
             Protection ran for the whole period and never had to step in. That\n  \
             is good news, not a missing figure.",
        cs: "ZABLOKOVANÉ ÚTOKY: 0\n  \
             Ochrana běžela po celé období a ani jednou nemusela zasáhnout. To je\n  \
             dobrá zpráva, ne chybějící údaj.",
    },
    LetterString {
        id: "care.attacks.some",
        group: "Care report — attacks",
        note: "Attacks were blocked across the whole period. Token: {count}.",
        en: "ATTACKS BLOCKED: {count}\n  \
             That is how many times we cut off an address that kept trying to\n  \
             guess an admin password or otherwise abuse the site. A blocked\n  \
             address cannot reach the site at all for several hours.",
        cs: "ZABLOKOVANÉ ÚTOKY: {count}\n  \
             Tolikrát jsme odstřihli adresu, která se opakovaně pokoušela uhodnout\n  \
             administrátorské heslo nebo web jinak zneužít. Zablokovaná adresa se\n  \
             na web několik hodin vůbec nedostane.",
    },
    LetterString {
        id: "care.attacks.since",
        group: "Care report — attacks",
        note: "Protection started part-way through the period, so the count is not a period total. Tokens: {count} {since}.",
        en: "ATTACKS BLOCKED: {count} (since {since})\n  \
             Automatic attack protection has been watching this site since\n  \
             {since}, not for the whole period, so this figure covers only that\n  \
             part of it. We cannot say what reached the site beforehand.",
        cs: "ZABLOKOVANÉ ÚTOKY: {count} (od {since})\n  \
             Automatická ochrana tento web hlídá od {since}, tedy ne po celé\n  \
             období, takže tento údaj pokrývá jen jeho část. Co se na web dostalo\n  \
             předtím, nedokážeme říct.",
    },
    // ── Updates ────────────────────────────────────────────────────────
    LetterString {
        id: "care.updates.none",
        group: "Care report — updates",
        note: "The operational log does not span the period, so no count can be given.",
        en: "PLUGIN AND THEME UPDATES: not determined\n  \
             Our operational records do not cover this whole period, so we\n  \
             cannot give you an exact count. We will not pass an incomplete\n  \
             number off as a complete one.",
        cs: "AKTUALIZACE PLUGINŮ A ŠABLON: nezjištěno\n  \
             Naše provozní záznamy nepokrývají celé toto období, takže vám\n  \
             nemůžeme dát přesný počet. Neúplné číslo nebudeme vydávat za úplné.",
    },
    LetterString {
        id: "care.updates.zero",
        group: "Care report — updates",
        note: "Nothing needed updating in the period.",
        en: "PLUGIN AND THEME UPDATES: 0\n  \
             There was nothing to apply — plugins and themes were up to date\n  \
             throughout the period.",
        cs: "AKTUALIZACE PLUGINŮ A ŠABLON: 0\n  \
             Nebylo co instalovat — pluginy i šablony byly po celé období\n  \
             aktuální.",
    },
    LetterString {
        id: "care.updates.some",
        group: "Care report — updates",
        note: "Updates were applied. Tokens: {count} {unit}. The figure covers plugins and themes only — say so.",
        en: "PLUGIN AND THEME UPDATES: {count}\n  \
             We applied {count} {unit} to the site. We count only the ones that\n  \
             actually installed. WordPress core updates are not in this figure —\n  \
             we do not track those separately yet.",
        cs: "AKTUALIZACE PLUGINŮ A ŠABLON: {count}\n  \
             Na webu jsme provedli {count} {unit}. Počítáme jen ty, které se\n  \
             skutečně nainstalovaly. Aktualizace jádra WordPressu v tomto čísle\n  \
             nejsou — ty zatím nesledujeme zvlášť.",
    },
    // ── Traffic ────────────────────────────────────────────────────────
    LetterString {
        id: "care.traffic.none",
        group: "Care report — traffic",
        note: "Traffic was not being measured. \"0 requests\" would claim nobody visited.",
        en: "TRAFFIC: not measured\n  \
             Traffic measurement was not running for this site during the\n  \
             period. \"0 requests\" would claim nobody visited the site, and we\n  \
             do not know that.",
        cs: "NÁVŠTĚVNOST: neměřeno\n  \
             Měření návštěvnosti pro tento web v daném období neběželo. „0\n  \
             požadavků\" by tvrdilo, že web nikdo nenavštívil, a to nevíme.",
    },
    LetterString {
        id: "care.traffic.head",
        group: "Care report — traffic",
        note: "Opening line of the traffic section. Tokens: {requests} {unit} {sent}.",
        en: "TRAFFIC: {requests} {unit}, {sent} sent\n  \
             A request is one load of a page, an image or a file.",
        cs: "NÁVŠTĚVNOST: {requests} {unit}, odesláno {sent}\n  \
             Jeden požadavek je jedno načtení stránky, obrázku nebo souboru.",
    },
    LetterString {
        id: "care.traffic.received",
        group: "Care report — traffic",
        note: "Appended when inbound bytes are known. Token: {received}.",
        en: "\n  Data received: {received}.",
        cs: "\n  Přijatá data: {received}.",
    },
    LetterString {
        id: "care.traffic.received_unknown",
        group: "Care report — traffic",
        note: "Appended when the server does not log inbound bytes. A zero there would be ambiguous.",
        en: "\n  The server does not record how much data was received, so we do\n  \
             not quote it.",
        cs: "\n  Server nezaznamenává, kolik dat bylo přijato, proto tento údaj\n  \
             neuvádíme.",
    },
    LetterString {
        id: "care.traffic.disk_peak",
        group: "Care report — traffic",
        note: "Peak disk use during the period. Token: {disk}.",
        en: "\n  Peak disk use during the period: {disk}.",
        cs: "\n  Nejvyšší obsazení disku za období: {disk}.",
    },
    LetterString {
        id: "care.traffic.complete",
        group: "Care report — traffic",
        note: "The figures cover every day of the period. Tokens: {counted} {total} {unit}.",
        en: "\n  These figures cover the whole period ({counted} of {total} {unit}).",
        cs: "\n  Tyto údaje pokrývají celé období ({counted} z {total} {unit}).",
    },
    LetterString {
        id: "care.traffic.partial",
        group: "Care report — traffic",
        note: "Sampling had a gap. Tokens: {counted} {total} {unit}. Say \"may have been higher\", not \"was\" — the unmeasured days may have been quiet.",
        en: "\n  Note: these figures cover only {counted} of the period's {total} {unit}\n  \
             — the rest was not measured, so real traffic may have been higher.",
        cs: "\n  Pozn.: tyto údaje pokrývají jen {counted} z {total} {unit} tohoto\n  \
             období — zbytek jsme neměřili, takže skutečná návštěvnost mohla být\n  \
             vyšší.",
    },
    // ── Availability ───────────────────────────────────────────────────
    //
    // THE section this whole design exists for. With no samples there is
    // no percentage, and "100 %" for a site nobody watched is the exact
    // lie the report must never tell — in any language.
    LetterString {
        id: "care.uptime.none",
        group: "Care report — availability",
        note: "Uptime checks were not running. Never replace this with a percentage.",
        en: "AVAILABILITY: not monitored (uptime checks were not active)\n  \
             We were not checking this site regularly during the period, so we\n  \
             cannot say whether it stayed reachable. A figure of 100 % would be\n  \
             invented.",
        cs: "DOSTUPNOST: nesledováno (kontroly dostupnosti nebyly aktivní)\n  \
             Web jsme v tomto období pravidelně nekontrolovali, takže nemůžeme\n  \
             říct, zda byl stále dostupný. Údaj 100 % by byl vymyšlený.",
    },
    LetterString {
        id: "care.uptime.perfect",
        group: "Care report — availability",
        note: "Every check answered. Tokens: {pct} {samples} {unit}.",
        en: "AVAILABILITY: {pct} ({samples} {unit}, no outage)\n  \
             We checked the site automatically and it answered every time.",
        cs: "DOSTUPNOST: {pct} ({samples} {unit}, žádný výpadek)\n  \
             Web jsme automaticky kontrolovali a pokaždé odpověděl.",
    },
    LetterString {
        id: "care.uptime.failures",
        group: "Care report — availability",
        note: "Some checks failed. Tokens: {pct} {samples} {unit} {failures} {failures_unit}.",
        en: "AVAILABILITY: {pct} ({samples} {unit}, {failures} of them failed)\n  \
             The site did not answer on {failures} {failures_unit}. One or two failed\n  \
             checks are usually a brief outage or a restart; if they repeat, we\n  \
             look into it.",
        cs: "DOSTUPNOST: {pct} ({samples} {unit}, z toho {failures} neúspěšných)\n  \
             Web neodpověděl při {failures} {failures_unit}. Jedna dvě neúspěšné\n  \
             kontroly bývají krátký výpadek nebo restart; pokud se opakují,\n  \
             prověříme to.",
    },
    LetterString {
        id: "care.uptime.partial",
        group: "Care report — availability",
        note: "Checks ran on only part of the period, so the percentage describes that part. Tokens: {counted} {total} {total_unit} {counted_unit}.",
        en: "\n  Note: checks ran on only {counted} of the period's {total} {total_unit},\n  \
             so this percentage describes those {counted_unit} — not the whole period.",
        cs: "\n  Pozn.: kontroly proběhly jen {counted} z {total} {total_unit} tohoto\n  \
             období, takže procento popisuje těchto {counted} {counted_unit} — ne\n  \
             celé období.",
    },
    // ── Performance ─────────────────────────────────────
    //
    // Two claims a care plan makes and the report never checked: does the
    // site still render, and is it fast. "Not measured" stays a distinct line.
    LetterString {
        id: "care.performance.none",
        group: "Care report — performance",
        note: "Nothing measured: no site fetch and no Core Web Vitals.",
        en: "PERFORMANCE: not measured\n  We did not measure this site's speed or rendering during the period.",
        cs: "VÝKON: neměřeno\n  Rychlost ani zobrazení webu jsme v tomto období neměřili.",
    },
    LetterString {
        id: "care.performance.header",
        group: "Care report — performance",
        note: "Heading line only.",
        en: "PERFORMANCE:",
        cs: "VÝKON A RYCHLOST:",
    },
    LetterString {
        id: "care.performance.render_ok",
        group: "Care report — performance",
        note: "Pages fetched cleanly. Tokens: {pages}.",
        en: "\n  Rendering: OK — we fetched {pages} of the main pages and every one loaded, with its links and images resolving.",
        cs: "\n  Zobrazení: v pořádku — načetli jsme {pages} hlavních stránek a každá se zobrazila, včetně odkazů a obrázků.",
    },
    LetterString {
        id: "care.performance.render_issues",
        group: "Care report — performance",
        note: "Broken things found. Tokens: {errors} {pages}.",
        en: "\n  Rendering: {errors} problem(s) found while fetching {pages} of the main pages — a dead page, a broken link or a missing image. Details are in the panel; we look into anything that breaks the page itself.",
        cs: "\n  Zobrazení: při načtení {pages} hlavních stránek jsme našli {errors} problém(ů) — nefunkční stránku, rozbitý odkaz nebo chybějící obrázek. Podrobnosti jsou v panelu; cokoli, co rozbíjí samotnou stránku, řešíme.",
    },
    LetterString {
        id: "care.performance.speed",
        group: "Care report — performance",
        note: "Server think time. Tokens: {median} {slowest}.",
        en: "\n  Server response: {median} ms typical, {slowest} ms on the slowest page (measured on the server, so this is its own thinking time).",
        cs: "\n  Odezva serveru: obvykle {median} ms, nejpomalejší stránka {slowest} ms (měřeno na serveru, jde tedy o čas samotného serveru).",
    },
    LetterString {
        id: "care.performance.cwv_field",
        group: "Care report — performance",
        note: "Field CWV (real visitors). Tokens: {lcp} {cls} {inp}.",
        en: "\n  Core Web Vitals (from real visitors): LCP {lcp}, CLS {cls}, INP {inp}. These are Google's page-experience metrics; lower is better.",
        cs: "\n  Core Web Vitals (od skutečných návštěvníků): LCP {lcp}, CLS {cls}, INP {inp}. Jsou to metriky dojmu ze stránky od Googlu; nižší je lepší.",
    },
    LetterString {
        id: "care.performance.cwv_lab",
        group: "Care report — performance",
        note: "Lab CWV (synthetic). Tokens: {lcp} {cls} {score}.",
        en: "\n  Core Web Vitals (lab test, performance score {score}/100): LCP {lcp}, CLS {cls}. A synthetic load — Google's page-experience metrics; lower is better.",
        cs: "\n  Core Web Vitals (laboratorní test, skóre výkonu {score}/100): LCP {lcp}, CLS {cls}. Syntetické načtení — metriky dojmu ze stránky od Googlu; nižší je lepší.",
    },
    LetterString {
        id: "care.performance.cwv_pending",
        group: "Care report — performance",
        note: "CWV source on but no data yet.",
        en: "\n  Core Web Vitals: no data yet for this period.",
        cs: "\n  Core Web Vitals: pro toto období zatím bez dat.",
    },
    // ── Backups ────────────────────────────────────────────────────────
    //
    // Three genuinely different states, and the middle one is the alarming
    // one: a site that DOES take backups and took none this period must not
    // read like a site that never had any.
    LetterString {
        id: "care.backups.none",
        group: "Care report — backups",
        note: "Backups were never switched on for this site. Different from \"0 this period\".",
        en: "BACKUPS: not monitored\n  \
             Not a single backup has ever run for this site — automatic backups\n  \
             were never switched on for it. \"0 backups\" would look like a\n  \
             failure; this is the state where backups were never enabled.",
        cs: "ZÁLOHY: nesledováno\n  \
             Pro tento web nikdy neproběhla ani jedna záloha — automatické zálohy\n  \
             pro něj nebyly nikdy zapnuté. „0 záloh\" by vypadalo jako selhání;\n  \
             tohle je stav, kdy zálohy nebyly nikdy zapnuté.",
    },
    LetterString {
        id: "care.backups.zero",
        group: "Care report — backups",
        note: "Backups ARE configured and none ran. This is a problem and should read like one.",
        en: "BACKUPS: 0 in this period\n  \
             This site does have backups configured, but none ran during the\n  \
             period. That needs looking into — please get in touch.",
        cs: "ZÁLOHY: 0 za toto období\n  \
             Tento web má zálohy nastavené, ale v tomto období žádná neproběhla.\n  \
             To je potřeba prověřit — ozvěte se nám prosím.",
    },
    LetterString {
        id: "care.backups.some",
        group: "Care report — backups",
        note: "Backups were stored. Tokens: {count} {unit}.",
        en: "BACKUPS: {count}\n  \
             We stored {count} complete {unit} of the site (files and database).",
        cs: "ZÁLOHY: {count}\n  \
             Uložili jsme {count} kompletní {unit} webu (soubory i databáze).",
    },
    LetterString {
        id: "care.backups.last",
        group: "Care report — backups",
        note: "Appended when a successful backup happened inside the period. Token: {when}.",
        en: "\n  Last successful backup: {when}.",
        cs: "\n  Poslední úspěšná záloha: {when}.",
    },
    LetterString {
        id: "care.backups.failed",
        group: "Care report — backups",
        note: "Appended when some attempts failed. Token: {count}.",
        en: "\n  Failed attempts: {count} (these retry automatically).",
        cs: "\n  Neúspěšné pokusy: {count} (opakují se automaticky).",
    },
    // ── File integrity and malware ─────────────────────────────────────
    //
    // "Clean" requires BOTH halves to have run. Zero malware hits from a
    // scanner that was never installed means "not looked for".
    LetterString {
        id: "care.integrity.none",
        group: "Care report — file integrity",
        note: "No file check ran at all. \"We did not look\" is not \"it is clean\".",
        en: "FILE INTEGRITY AND MALWARE: not checked\n  \
             No file check ran on the site during this period. So we cannot say\n  \
             it is clean — only that we did not look.",
        cs: "INTEGRITA SOUBORŮ A MALWARE: nekontrolováno\n  \
             V tomto období na webu neproběhla žádná kontrola souborů. Nemůžeme\n  \
             tedy říct, že je čistý — jen to, že jsme se nedívali.",
    },
    LetterString {
        id: "care.integrity.clean",
        group: "Care report — file integrity",
        note: "Both halves ran and found nothing. Token: {when}.",
        en: "FILE INTEGRITY AND MALWARE: nothing found\n  \
             Check on {when}: the WordPress files match what wordpress.org\n  \
             published, and the malware scan found nothing.",
        cs: "INTEGRITA SOUBORŮ A MALWARE: nic nenalezeno\n  \
             Kontrola {when}: soubory WordPressu odpovídají tomu, co vydala\n  \
             wordpress.org, a sken na malware nic nenašel.",
    },
    LetterString {
        id: "care.integrity.partial",
        group: "Care report — file integrity",
        note: "The check found nothing but only ran in part, so \"clean\" cannot be written. Token: {when}.",
        en: "FILE INTEGRITY AND MALWARE: only partly checked\n  \
             The check on {when} found nothing, but it only ran in part — so we\n  \
             cannot write \"clean\".",
        cs: "INTEGRITA SOUBORŮ A MALWARE: zkontrolováno jen zčásti\n  \
             Kontrola {when} nic nenašla, ale proběhla jen zčásti — nemůžeme tedy\n  \
             napsat „čisté\".",
    },
    LetterString {
        id: "care.integrity.clean_no_upstream",
        group: "Care report — file integrity",
        note: "A live scan of a site with no CMS release to compare with: clean on the scan alone. Must never name where WordPress files come from. Token: {when}.",
        en: "FILE INTEGRITY AND MALWARE: nothing found\n  \
             Check on {when}: the site's files were scanned for suspicious code and\n  \
             for unexpected changes, and nothing was found. The database is not\n  \
             part of this check.",
        cs: "INTEGRITA SOUBORŮ A MALWARE: nic nenalezeno\n  \
             Kontrola {when}: soubory webu byly zkontrolovány, zda neobsahují\n  \
             podezřelý kód ani neočekávané změny, a nic se nenašlo. Databáze součástí\n  \
             této kontroly není.",
    },
    LetterString {
        id: "care.integrity.review",
        group: "Care report — file integrity",
        note: "The check ran in full and found nothing wrong, but some changes still wait for us to confirm them. Not \"partly checked\": the check did run. Tokens: {when} {count}.",
        en: "FILE INTEGRITY AND MALWARE: changes awaiting confirmation\n  \
             The check on {when} ran in full and found nothing suspicious. Changed\n  \
             files that we still have to confirm as expected: {count}. Until we\n  \
             have, we do not write \"clean\".",
        cs: "INTEGRITA SOUBORŮ A MALWARE: změny čekají na potvrzení\n  \
             Kontrola {when} proběhla celá a nenašla nic podezřelého. Změněné\n  \
             soubory, které ještě musíme potvrdit jako očekávané: {count}. Dokud to\n  \
             neuděláme, nepíšeme „čisté\".",
    },
    LetterString {
        id: "care.integrity.what_rule",
        group: "Care report — file integrity",
        note: "One item in the findings list: files the scan's rules objected to. Token: {count}.",
        en: "suspicious or unexpected files ({count})",
        cs: "podezřelé nebo neočekávané soubory ({count})",
    },
    LetterString {
        id: "care.integrity.findings",
        group: "Care report — file integrity",
        note: "The check flagged something. Tokens: {count} {unit} {when} {what}.",
        en: "FILE INTEGRITY AND MALWARE: {count} {unit}\n  \
             The check on {when} found: {what}.\n  \
             Not every finding means an attack — a hand-edited file looks the\n  \
             same. If you are unsure about a finding, get in touch.",
        cs: "INTEGRITA SOUBORŮ A MALWARE: {count} {unit}\n  \
             Kontrola {when} našla: {what}.\n  \
             Ne každý nález znamená útok — ručně upravený soubor vypadá stejně.\n  \
             Pokud si nějakým nálezem nejste jistí, ozvěte se.",
    },
    LetterString {
        id: "care.integrity.what_core",
        group: "Care report — file integrity",
        note: "One item in the findings list. Token: {count}.",
        en: "modified WordPress core files ({count})",
        cs: "změněné soubory jádra WordPressu ({count})",
    },
    LetterString {
        id: "care.integrity.what_plugin",
        group: "Care report — file integrity",
        note: "One item in the findings list. Token: {count}.",
        en: "modified plugin files ({count})",
        cs: "změněné soubory pluginů ({count})",
    },
    LetterString {
        id: "care.integrity.what_malware",
        group: "Care report — file integrity",
        note: "One item in the findings list. Token: {count}.",
        en: "suspicious code ({count})",
        cs: "podezřelý kód ({count})",
    },
    LetterString {
        id: "care.integrity.no_checksums",
        group: "Care report — file integrity",
        note: "Appended when the checksum half did not run — in every branch, because the customer is owed it.",
        en: "\n  We could not verify the file checksums, so that part is unknown.",
        cs: "\n  Kontrolní součty souborů se nám ověřit nepodařilo, tato část tedy\n  \
             zůstává neznámá.",
    },
    LetterString {
        id: "care.integrity.no_malware_scan",
        group: "Care report — file integrity",
        note: "Appended when the malware scanner was not running.",
        en: "\n  The malware scanner was not running on the server, so we say\n  \
             nothing about suspicious code.",
        cs: "\n  Skener malwaru na serveru neběžel, o podezřelém kódu tedy nic\n  \
             netvrdíme.",
    },
    // ── The monthly service check ───────────────────────────────────────
    //
    // The only section that is not a measurement: it reports what a PERSON
    // did, and every wording below says so. That distinction is the whole
    // reason it is worded separately from "we measured" — a customer must
    // not read "we opened your site and clicked through it" as something a
    // machine verified.
    LetterString {
        id: "care.service.unknown",
        group: "Care report — service check",
        note: "The checklist could not be read at all. NOT the same as \"nothing was done\".",
        en: "CHECKS BY HAND: no record\n  \
             We could not read our own record of the manual checks for this\n  \
             period, so this letter does not claim they happened.",
        cs: "RUČNÍ KONTROLY: bez záznamu\n  \
             Nepodařilo se nám načíst vlastní záznam o ručních kontrolách za\n  \
             toto období, proto v tomto dopise netvrdíme, že proběhly.",
    },
    LetterString {
        id: "care.service.none",
        group: "Care report — service check",
        note: "The record is readable and empty — nothing was ticked in this period.",
        en: "CHECKS BY HAND: none recorded\n  \
             Nobody recorded going through the site by hand during this\n  \
             period. If that is wrong, the record is what is wrong — and we\n  \
             would rather tell you than quietly leave the line out.",
        cs: "RUČNÍ KONTROLY: nezaznamenány\n  \
             Za toto období nikdo nezaznamenal, že by webem prošel ručně.\n  \
             Pokud to tak nebylo, je špatně ten záznam — a raději vám to\n  \
             řekneme, než abychom tenhle řádek potichu vynechali.",
    },
    LetterString {
        id: "care.service.all",
        group: "Care report — service check",
        note: "Everything on the checklist was done. Token: {done} — a list, one item per line.",
        en: "CHECKS BY HAND: all done\n  \
             Somebody went through the site personally this period:{done}\n  \
             These are the parts no automatic check can do for you.",
        cs: "RUČNÍ KONTROLY: vše hotovo\n  \
             Někdo za toto období prošel web osobně:{done}\n  \
             To jsou věci, které za vás žádná automatická kontrola neudělá.",
    },
    LetterString {
        id: "care.service.partial",
        group: "Care report — service check",
        note: "Some items were done and some were not. Tokens: {done} {missing} — each is a list, one item per line.",
        en: "CHECKS BY HAND: partly done\n  \
             Done this period:{done}\n  \
             Not done:{missing}\n  \
             We list what we missed rather than only what we managed.",
        cs: "RUČNÍ KONTROLY: částečně hotovo\n  \
             Za toto období hotovo:{done}\n  \
             Neprovedeno:{missing}\n  \
             Uvádíme i to, co jsme nestihli, ne jen to, co se povedlo.",
    },
    LetterString {
        id: "care.service.item_sep",
        group: "Care report — service check",
        note: "Put before EACH item in the lists above. The default starts a new indented line; the item names contain commas, so a comma-joined list reads as one run-on sentence.",
        en: "\n  • ",
        cs: "\n  • ",
    },
    LetterString {
        id: "care.service.item.render",
        group: "Care report — service check",
        note: "Name of the pages/navigation check inside the lists above.",
        en: "pages, navigation, links and the gallery",
        cs: "stránky, navigace, odkazy a galerie",
    },
    LetterString {
        id: "care.service.item.forms",
        group: "Care report — service check",
        note: "Name of the form check inside the lists above.",
        en: "forms, including that the message arrives",
        cs: "formuláře včetně doručení zprávy",
    },
    LetterString {
        id: "care.service.item.speed",
        group: "Care report — service check",
        note: "Name of the speed check inside the lists above.",
        en: "loading speed and the cache settings",
        cs: "rychlost načítání a nastavení cache",
    },
    LetterString {
        id: "care.service.item.post_update",
        group: "Care report — service check",
        note: "Name of the post-update check inside the lists above.",
        en: "that the site still works after the updates",
        cs: "funkčnost webu po aktualizacích",
    },
    // ── The disclosure a custom letter cannot delete ────────────────────
    //
    // Omitting a MEASURED section is the operator's editorial choice.
    // Omitting an UNMEASURED one removes a disclosure, so it is re-attached
    // here — in the operator's own language, which is the whole point.
    LetterString {
        id: "care.unmeasured.note",
        group: "Care report — frame",
        note: "Added automatically when a custom letter leaves out a section that would have said \"not measured\". Tokens: {list} {pronoun}.",
        en: "\n\nNOT MEASURED THIS PERIOD: {list}.\n  \
             We were not measuring {pronoun} during this period, so this letter makes\n  \
             no claim about {pronoun}. This note is added automatically — a report may\n  \
             leave a figure out, but never a gap in what was watched.",
        cs: "\n\nV TOMTO OBDOBÍ NEMĚŘENO: {list}.\n  \
             Tyto věci jsme v daném období neměřili, takže o nich tento dopis nic\n  \
             netvrdí. Tato poznámka se přidává automaticky — report může vynechat\n  \
             údaj, ale nikdy ne mezeru v tom, co bylo sledováno.",
    },
    LetterString {
        id: "care.unmeasured.pronoun",
        group: "Care report — frame",
        note: "Plural forms of \"it / them\" used by the note above, separated by |.",
        en: "it|them",
        cs: "to|je|je",
    },
    LetterString {
        id: "care.unmeasured.attacks",
        group: "Care report — frame",
        note: "Name of the attacks section in the \"not measured\" list.",
        en: "attacks blocked",
        cs: "zablokované útoky",
    },
    LetterString {
        id: "care.unmeasured.updates",
        group: "Care report — frame",
        note: "Name of the updates section in the \"not measured\" list.",
        en: "updates applied",
        cs: "provedené aktualizace",
    },
    LetterString {
        id: "care.unmeasured.traffic",
        group: "Care report — frame",
        note: "Name of the traffic section in the \"not measured\" list.",
        en: "traffic",
        cs: "návštěvnost",
    },
    LetterString {
        id: "care.unmeasured.uptime",
        group: "Care report — frame",
        note: "Name of the availability section in the \"not measured\" list.",
        en: "availability",
        cs: "dostupnost",
    },
    LetterString {
        id: "care.unmeasured.backups",
        group: "Care report — frame",
        note: "Name of the backups section in the \"not measured\" list.",
        en: "backups",
        cs: "zálohy",
    },
    LetterString {
        id: "care.unmeasured.service",
        group: "Care report — frame",
        note: "Name of the manual-check section in the \"not measured\" list.",
        en: "checks by hand",
        cs: "ruční kontroly",
    },
    LetterString {
        id: "care.unmeasured.integrity",
        group: "Care report — frame",
        note: "Name of the file-integrity section in the \"not measured\" list.",
        en: "file integrity and malware",
        cs: "integrita souborů a malware",
    },
    // ── Operator alerts ─────────────────────────────────────────────────
    //
    // These leave hyperion: they are e-mailed to every administrator
    // address, and since profiles gained their own alert list that can
    // include a client's own IT contact. The notification centre shows the
    // same text, so the panel row and the mail cannot drift apart.
    //
    // Same rule as the customer letters: an operator owns every word, and
    // owns none of the decision about WHICH alert fires or how severe it is.
    LetterString {
        id: "ops.trash.title",
        group: "Operator alerts — hostings",
        note: "A site was moved to the trash.",
        en: "A website was moved to the trash",
        cs: "Web byl přesunut do koše",
    },
    LetterString {
        id: "ops.trash.body",
        group: "Operator alerts — hostings",
        note: "Token: {domain}.",
        en: "{domain} will be deleted for good after the trash retention window.",
        cs: "{domain} bude po uplynutí lhůty koše nenávratně smazán.",
    },
    LetterString {
        id: "ops.site_down.title",
        group: "Operator alerts — hostings",
        note: "The uptime monitor decided the site is down.",
        en: "The website stopped answering",
        cs: "Web přestal odpovídat",
    },
    LetterString {
        id: "ops.site_down.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {error}.",
        en: "{domain} failed its uptime checks — last error: {error}",
        cs: "{domain} neprošel kontrolami dostupnosti — poslední chyba: {error}",
    },
    LetterString {
        id: "ops.site_up.title",
        group: "Operator alerts — hostings",
        note: "The uptime monitor saw the site recover.",
        en: "The website is answering again",
        cs: "Web znovu odpovídá",
    },
    LetterString {
        id: "ops.site_up.body",
        group: "Operator alerts — hostings",
        note: "Token: {domain}.",
        en: "{domain} passes its uptime checks again.",
        cs: "{domain} opět prochází kontrolami dostupnosti.",
    },
    LetterString {
        id: "ops.quota_over.title",
        group: "Operator alerts — hostings",
        note: "A site went over its disk quota.",
        en: "The website has used up its disk space",
        cs: "Web vyčerpal své místo na disku",
    },
    LetterString {
        id: "ops.quota_over.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {used} {cap} (MiB) {action} (a quota.action_* fragment).",
        en: "{domain} uses {used} MiB of {cap} MiB — {action}.",
        cs: "{domain} používá {used} MiB z {cap} MiB — {action}.",
    },
    LetterString {
        id: "ops.quota_resolved.title",
        group: "Operator alerts — hostings",
        note: "A site suspended for its quota dropped back under it and was resumed.",
        en: "The website fits in its disk space again",
        cs: "Web se znovu vejde do svého místa na disku",
    },
    LetterString {
        id: "ops.quota_resolved.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {used} {cap} (MiB).",
        en: "{domain} uses {used} MiB of {cap} MiB and was resumed.",
        cs: "{domain} používá {used} MiB z {cap} MiB a byl znovu spuštěn.",
    },
    LetterString {
        id: "ops.signup_flood.title",
        group: "Operator alerts — hostings",
        note: "Far more WordPress registrations than normal.",
        en: "Unusually many new sign-ups on the website",
        cs: "Na webu je nezvykle mnoho nových registrací",
    },
    LetterString {
        id: "ops.signup_flood.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {count} {ips}.",
        en: "{domain} — {count} WordPress sign-ups in the last scan window from {ips} address(es). \
             If the site does not need public registration, switch it off on its Security card.",
        cs: "{domain} — {count} registrací do WordPressu za poslední interval z {ips} adres. \
             Pokud web veřejnou registraci nepotřebuje, vypněte ji na kartě Security.",
    },
    LetterString {
        id: "ops.pages_broken.title",
        group: "Operator alerts — hostings",
        note: "The weekly page walk found pages that do not work.",
        en: "Some pages of the website do not work",
        cs: "Některé stránky webu nefungují",
    },
    LetterString {
        id: "ops.pages_broken.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {count} {urls}.",
        en: "{domain} — the automatic page check found {count} page(s) that do not work: {urls}",
        cs: "{domain} — automatická kontrola stránek našla {count} nefunkčních stránek: {urls}",
    },
    LetterString {
        id: "ops.php_workers_full.title",
        group: "Operator alerts — hostings",
        note: "Visitors were affected by a full PHP-FPM pool, and the automatic max_children \
               cannot help.",
        en: "Visitors had to wait: the website was too busy",
        cs: "Návštěvníci museli čekat: web byl příliš vytížený",
    },
    LetterString {
        id: "ops.php_workers_full.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {children} (max_children) {errors} (502/504 answers lately) \
               {waits} (pages over 10 s lately) {today} (pool full, last 24 hours).",
        en: "With all {children} PHP workers of {domain} busy, visitors lately got {errors} \
             502/504 errors and waited over 10 seconds {waits}×. The pool was full {today}× in \
             the last 24 hours.",
        cs: "Když bylo obsazeno všech {children} PHP procesů webu {domain}, návštěvníci poslední \
             dobou dostali {errors}× chybu 502/504 a {waits}× čekali přes 10 sekund. Za \
             posledních 24 hodin byl pool plný {today}×.",
    },
    LetterString {
        id: "ops.php_workers_full.why_off",
        group: "Operator alerts — hostings",
        note: "Why nothing was done: the automatic max_children is off for this site.",
        en: "Automatic max_children is off for this site.",
        cs: "Automatické max_children je u tohoto webu vypnuté.",
    },
    LetterString {
        id: "ops.php_workers_full.why_ceiling",
        group: "Operator alerts — hostings",
        note: "Why nothing was done: the site is at its own ceiling.",
        en: "Automatic max_children has reached this site's ceiling, so more workers are not \
             the answer without looking at what holds them.",
        cs: "Automatické max_children narazilo na strop tohoto webu, takže bez zjištění, co \
             procesy blokuje, další procesy nepomůžou.",
    },
    LetterString {
        id: "ops.php_workers_full.why_ram",
        group: "Operator alerts — hostings",
        note: "Why nothing was done: the server has no memory to spare for more workers.",
        en: "The server has no memory to spare for more workers.",
        cs: "Server nemá volnou paměť na další procesy.",
    },
    LetterString {
        id: "ops.php_workers_full.why_share",
        group: "Operator alerts — hostings",
        note: "Why nothing was done: the site already uses its maximum share of the server.",
        en: "This site already uses its maximum share of the server, so it gets no more \
             workers: the other sites need the rest.",
        cs: "Tento web už využívá svůj maximální podíl na serveru, takže další procesy nedostane: \
             zbytek potřebují ostatní weby.",
    },
    LetterString {
        id: "ops.php_workers_full.why_cpu",
        group: "Operator alerts — hostings",
        note: "Why nothing was done: the server is short of CPU, more workers would make it worse.",
        en: "The server is short of CPU, and more workers would only slow every request down.",
        cs: "Serveru dochází CPU a další procesy by jen zpomalily všechny požadavky.",
    },
    LetterString {
        id: "ops.php_workers_full.slow",
        group: "Operator alerts — hostings",
        note: "Appended to the body when the slow-request log has entries. Tokens: {scripts} \
               (e.g. \"wp-cron.php 14× (curl_exec), index.php 3×\").",
        en: "Most often in the slow-request log lately: {scripts}.",
        cs: "V logu pomalých požadavků se poslední dobou nejčastěji objevuje: {scripts}.",
    },
    LetterString {
        id: "ops.php_workers_full.cache",
        group: "Operator alerts — hostings",
        note: "Appended to the body when the site's page cache is off.",
        en: "The page cache is off for this site; turning it on spares workers for anonymous \
             visitors.",
        cs: "Cache stránek je u tohoto webu vypnutá; její zapnutí ušetří procesy u nepřihlášených \
             návštěvníků.",
    },
    LetterString {
        id: "ops.php_mem_raised.title",
        group: "Operator alerts — hostings",
        note: "The automatic memory_limit raised a site's PHP memory.",
        en: "The website was given more memory",
        cs: "Web dostal více paměti",
    },
    LetterString {
        id: "ops.php_mem_raised.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {from} {to} {ceiling} (MiB).",
        en: "{domain} ran out of PHP memory at {from} MB, so Hyperion raised its memory_limit \
             to {to} MB (ceiling {ceiling} MB). It steps back down after two weeks without \
             running out.",
        cs: "{domain} došla paměť PHP při {from} MB, takže Hyperion zvýšil memory_limit na \
             {to} MB (strop {ceiling} MB). Po dvou týdnech bez nedostatku paměti se sníží \
             zpět.",
    },
    LetterString {
        id: "ops.php_mem_capped.title",
        group: "Operator alerts — hostings",
        note: "A site keeps running out of PHP memory at its automatic ceiling.",
        en: "The website keeps running out of memory",
        cs: "Webu opakovaně dochází paměť",
    },
    LetterString {
        id: "ops.php_mem_capped.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {limit} (MiB).",
        en: "{domain} keeps running out of PHP memory at {limit} MB, the ceiling set for it. \
             That much is rarely a real need: look for a plugin or theme leaking memory, or \
             raise the ceiling on the site's PHP-FPM & DB limits card if it is deliberate.",
        cs: "{domain} dochází paměť PHP i při {limit} MB, což je jeho nastavený strop. Tolik \
             paměti je skutečně potřeba jen výjimečně: hledejte plugin nebo šablonu, která \
             paměť plýtvá, nebo strop vědomě zvyšte v kartě PHP-FPM & DB limity.",
    },
    LetterString {
        id: "ops.php_mem_capped_ram.title",
        group: "Operator alerts — hostings",
        note: "A site runs out of PHP memory but the node's RAM stops a further raise.",
        en: "The website keeps running out of memory and the server has none to spare",
        cs: "Webu opakovaně dochází paměť a server už žádnou volnou nemá",
    },
    LetterString {
        id: "ops.php_mem_capped_ram.body",
        group: "Operator alerts — hostings",
        note: "Tokens: {domain} {limit} (MiB).",
        en: "{domain} keeps running out of PHP memory at {limit} MB. Its ceiling allows more, \
             but every PHP worker the site may run at once would then not fit in three \
             quarters of this server's RAM. Lower the site's max_children, add RAM, or find \
             what is using the memory.",
        cs: "{domain} dochází paměť PHP při {limit} MB. Strop by dovolil víc, ale všechny \
             PHP procesy, které web smí spustit najednou, by se pak nevešly do tří čtvrtin \
             RAM serveru. Snižte webu max_children, přidejte RAM, nebo zjistěte, co paměť \
             spotřebovává.",
    },
    LetterString {
        id: "ops.mail_override.title",
        group: "Operator alerts — WordPress",
        note: "Hyperion took mail off a failing SMTP plugin.",
        en: "Hyperion now sends the website's e-mail",
        cs: "E-maily webu teď odesílá Hyperion",
    },
    LetterString {
        id: "ops.mail_override.body",
        group: "Operator alerts — WordPress",
        note: "Tokens: {domain} {plugins}.",
        en: "{domain} — sends through {plugins} have been failing, so Hyperion is now sending \
             this site's mail through the server's own mail path instead. Fix the plugin's \
             credentials and turn the override off on the site's Mail card to hand it back.",
        cs: "{domain} — odesílání přes {plugins} opakovaně selhávalo, takže poštu tohoto webu \
             nyní posílá Hyperion vlastní cestou serveru. Opravte přihlašovací údaje pluginu a \
             na kartě Mail u webu převzetí vypněte, tím se vrátí zpět.",
    },
    LetterString {
        id: "ops.mail_failing.title",
        group: "Operator alerts — WordPress",
        note: "Mail is still failing after Hyperion took it over — nothing further is automatic.",
        en: "The website's e-mail is still not being delivered",
        cs: "E-maily webu se stále nedaří doručit",
    },
    LetterString {
        id: "ops.mail_failing.body",
        group: "Operator alerts — WordPress",
        note: "Token: {domain}.",
        en: "{domain} — Hyperion already moved this site's mail onto the server's own mail path \
             and sends are still failing. Nothing further is automatic: see the site's Mail card \
             for the recorded errors.",
        cs: "{domain} — Hyperion už poštu tohoto webu přesunul na vlastní cestu serveru a \
             odesílání stále selhává. Dál už automaticky nic nezmůže: zaznamenané chyby najdete \
             na kartě Mail u webu.",
    },
    LetterString {
        id: "ops.update_paused.title",
        group: "Operator alerts — WordPress",
        note: "A plugin's auto-update kept failing and was paused.",
        en: "Automatic updates of one plugin were paused",
        cs: "Automatické aktualizace jednoho pluginu byly pozastaveny",
    },
    LetterString {
        id: "ops.update_paused.body",
        group: "Operator alerts — WordPress",
        note: "Tokens: {domain} {slug}.",
        en: "{domain} — auto-update of plugin '{slug}' keeps failing, so Hyperion paused it. \
             This is almost always a commercial plugin whose update needs a license key. Add \
             the key, then click Resume on the hosting's WordPress panel.",
        cs: "{domain} — automatická aktualizace pluginu „{slug}\" opakovaně selhává, proto ji \
             Hyperion pozastavil. Skoro vždy jde o placený plugin, jehož aktualizace vyžaduje \
             licenční klíč. Doplňte klíč a na kartě WordPress u webu klikněte na Resume.",
    },
    LetterString {
        id: "ops.core_failed.title",
        group: "Operator alerts — WordPress",
        note: "A minor core release could not be applied — the site stays on a known-vulnerable core.",
        en: "A WordPress update could not be installed",
        cs: "Aktualizaci WordPressu se nepodařilo nainstalovat",
    },
    LetterString {
        id: "ops.core_failed.body",
        group: "Operator alerts — WordPress",
        note: "Tokens: {domain} {version} {error}.",
        en: "{domain} — the {version} security release could not be applied automatically, so \
             the site is still on the older core. A full backup was taken first and is kept \
             until you delete it, so nothing is lost. Error: {error}",
        cs: "{domain} — bezpečnostní vydání {version} se nepodařilo nasadit automaticky, web \
             tedy stále běží na starším jádře. Předtím byla pořízena úplná záloha, která zůstane \
             uložená, dokud ji nesmažete, takže se nic neztratilo. Chyba: {error}",
    },
    LetterString {
        id: "ops.package_protection.title",
        group: "Operator alerts — protection",
        note: "A care plan sells protection that is not actually running on the site.",
        en: "Protection the care plan promises is not running",
        cs: "Ochrana slíbená v balíčku péče neběží",
    },
    LetterString {
        id: "ops.package_protection.body",
        group: "Operator alerts — protection",
        note: "Tokens: {domain} {plan} {reason}. {reason} is one or more of the ops.protection_reason.* sentences.",
        en: "{domain} — the care plan {plan} includes protection this site does not have right \
             now. {reason}",
        cs: "{domain} — balíček péče {plan} zahrnuje ochranu, kterou tento web teď nemá. {reason}",
    },
    LetterString {
        id: "ops.protection_reason.fail2ban_off",
        group: "Operator alerts — protection",
        note: "One reason sentence inside ops.package_protection.body.",
        en: "Brute-force protection is switched off on this server (Settings → Brute-force & GeoIP).",
        cs: "Ochrana proti brute-force je na tomto serveru vypnutá (Nastavení → Brute-force & GeoIP).",
    },
    LetterString {
        id: "ops.protection_reason.scan_off",
        group: "Operator alerts — protection",
        note: "One reason sentence inside ops.package_protection.body.",
        en: "The brute-force scan is switched off for this site and could not be switched back on.",
        cs: "Kontrola brute-force útoků je u tohoto webu vypnutá a nepodařilo se ji znovu zapnout.",
    },
    LetterString {
        id: "ops.protection_reason.no_scan",
        group: "Operator alerts — protection",
        note: "One reason sentence inside ops.package_protection.body.",
        en: "The brute-force scanner has not checked this site's access log for over two hours.",
        cs: "Kontrola brute-force útoků neprošla přístupový log tohoto webu déle než dvě hodiny.",
    },
    LetterString {
        id: "ops.protection_reason.no_modsec",
        group: "Operator alerts — protection",
        note: "One reason sentence inside ops.package_protection.body.",
        en: "ModSecurity is not installed on this server, so the OWASP Core Rule Set is not \
             running — install it from the site's Protection card.",
        cs: "Na tomto serveru není nainstalovaný ModSecurity, takže OWASP Core Rule Set neběží — \
             nainstalujte ho z karty Ochrana u webu.",
    },
    LetterString {
        id: "ops.preupdate_backup_failed.title",
        group: "Operator alerts — WordPress",
        note: "The backup before an automatic update batch failed, so no update was applied.",
        en: "Updates were skipped because the backup before them failed",
        cs: "Aktualizace byly vynechány, protože se nepodařila záloha před nimi",
    },
    LetterString {
        id: "ops.preupdate_backup_failed.body",
        group: "Operator alerts — WordPress",
        note: "Tokens: {domain} {error}.",
        en: "{domain} — the full backup taken before automatic updates failed, so no update was \
             applied. The next run tries again. Error: {error}",
        cs: "{domain} — úplná záloha před automatickými aktualizacemi selhala, proto se žádná \
             aktualizace nenasadila. Příští běh to zkusí znovu. Chyba: {error}",
    },
    LetterString {
        id: "ops.major_update.title",
        group: "Operator alerts — WordPress",
        note: "A major update is available and is deliberately not applied unattended.",
        en: "A big update is waiting for your decision",
        cs: "Velká aktualizace čeká na vaše rozhodnutí",
    },
    LetterString {
        id: "ops.major_update.body",
        group: "Operator alerts — WordPress",
        note: "Tokens: {domain} {kind} {name} {from} {to}.",
        en: "{domain} — {kind} {name} {from} → {to} (major; review before applying)",
        cs: "{domain} — {kind} {name} {from} → {to} (velká verze; před nasazením prověřte)",
    },
    LetterString {
        id: "ops.integrity.title",
        group: "Operator alerts — WordPress",
        note: "The file check found files that differ from what should be there.",
        en: "Files of the website were changed unexpectedly",
        cs: "Soubory webu byly nečekaně změněny",
    },
    LetterString {
        id: "ops.integrity.body",
        group: "Operator alerts — WordPress",
        note: "Tokens: {domain} {core} {plugins} {malware} {rules} {new}. {plugins} counts plugin and theme files; {rules} the files the scan's rules objected to.",
        en: "{domain} — {core} core file(s), {plugins} plugin or theme file(s), {malware} malware \
             hit(s) and {rules} other suspicious file(s) differ from what should be there \
             ({new} new since the last check).",
        cs: "{domain} — {core} souborů jádra, {plugins} souborů pluginů či šablon, {malware} \
             nálezů malwaru a {rules} dalších podezřelých souborů se liší od toho, co tam má být \
             ({new} nových od poslední kontroly).",
    },
    LetterString {
        id: "ops.integrity_review.title",
        group: "Operator alerts — WordPress",
        note: "The file check left changes that need a person to say whether they are expected.",
        en: "Changed files of the website are waiting for you to look at them",
        cs: "Změněné soubory webu čekají, až se na ně podíváte",
    },
    LetterString {
        id: "ops.integrity_review.body",
        group: "Operator alerts — WordPress",
        note: "One message per site per sweep. Tokens: {domain} {review} {new}.",
        en: "{domain} — {review} changed file(s) wait for review, {new} of them new since the \
             last check. Nothing matched a rule; trust the expected ones or look at the rest.",
        cs: "{domain} — k posouzení čeká změněných souborů: {review}, z toho nových od poslední \
             kontroly: {new}. Nic neodpovídá žádnému pravidlu; očekávané potvrďte, ostatní \
             prověřte.",
    },
    LetterString {
        id: "ops.content.title",
        group: "Operator alerts — WordPress",
        note: "The content monitor found hidden links, a suspicious script or content shown only to search engines.",
        en: "Foreign content was found in the website's pages",
        cs: "Na stránkách webu byl nalezen cizí obsah",
    },
    LetterString {
        id: "ops.content.body",
        group: "Operator alerts — WordPress",
        note: "One message per site per sweep. Tokens: {domain} {findings} {new}.",
        en: "{domain} — {findings} item(s) in the site's database or on its pages look injected \
             (hidden links, an encoded script, or content shown only to search engines), {new} \
             new since the last check. No file needs to have changed for this.",
        cs: "{domain} — v databázi webu nebo na jeho stránkách je {findings} položek, které \
             vypadají jako vložené (skryté odkazy, zakódovaný skript nebo obsah zobrazený jen \
             vyhledávačům), z toho nových od poslední kontroly: {new}. Žádný soubor se kvůli \
             tomu změnit nemusel.",
    },
    LetterString {
        id: "ops.content_review.title",
        group: "Operator alerts — WordPress",
        note: "The content monitor saw a script, frame or redirect host the site didn't have before.",
        en: "The website's pages load something from a new address",
        cs: "Stránky webu načítají něco z nové adresy",
    },
    LetterString {
        id: "ops.content_review.body",
        group: "Operator alerts — WordPress",
        note: "One message per site per sweep. Tokens: {domain} {review} {new}.",
        en: "{domain} — {review} script, frame or redirect host(s) wait for review, {new} new \
             since the last check. Trust the expected ones (a new tag or embed) or look at the rest.",
        cs: "{domain} — k posouzení čeká adres skriptů, rámců či přesměrování: {review}, z toho \
             nových od poslední kontroly: {new}. Očekávané (nová značka či vložený obsah) \
             potvrďte, ostatní prověřte.",
    },
    LetterString {
        id: "ops.cert_failed.title",
        group: "Operator alerts — certificates",
        note: "Renewal failed. Red only once the certificate has actually expired.",
        en: "The website's certificate could not be renewed",
        cs: "Certifikát webu se nepodařilo obnovit",
    },
    LetterString {
        id: "ops.cert_failed.body",
        group: "Operator alerts — certificates",
        note: "Tokens: {domain} {error} {days}.",
        en: "{domain} — {error} ({days} day(s) until expiry)",
        cs: "{domain} — {error} (do vypršení zbývá dnů: {days})",
    },
    LetterString {
        id: "ops.cert_renewed_late.title",
        group: "Operator alerts — certificates",
        note: "Renewal worked, but only just — worth knowing the margin was thin.",
        en: "The certificate was renewed at the last moment",
        cs: "Certifikát byl obnoven na poslední chvíli",
    },
    LetterString {
        id: "ops.cert_renewed_late.body",
        group: "Operator alerts — certificates",
        note: "Tokens: {domain} {days}.",
        en: "{domain} — was {days} day(s) from expiry, now renewed.",
        cs: "{domain} — do vypršení zbývalo dnů: {days}, nyní je obnoven.",
    },
    LetterString {
        id: "ops.cert_wildcard_manual.title",
        group: "Operator alerts — certificates",
        note: "A wildcard cert cannot be renewed unattended (DNS-01 needs a token).",
        en: "A certificate is waiting for you to renew it by hand",
        cs: "Certifikát čeká, až ho ručně obnovíte",
    },
    LetterString {
        id: "ops.cert_wildcard_manual.body",
        group: "Operator alerts — certificates",
        note: "Tokens: {domain} {reason} {days}.",
        en: "{domain} — {reason} ({days} day(s) until expiry)",
        cs: "{domain} — {reason} (do vypršení zbývá dnů: {days})",
    },
    LetterString {
        id: "ops.cert_wildcard_delegated_skip",
        group: "Operator alerts — certificates",
        note: "The renewal tick's skip reason for a delegated wildcard (no tokens).",
        en: "wildcard cert with a delegated _acme-challenge — the master renews it over the \
             panel's acme zone, nothing to do here",
        cs: "wildcard certifikát s delegovaným _acme-challenge — obnovuje ho master přes \
             acme zónu panelu, tady není co dělat",
    },
    LetterString {
        id: "ops.cert_wildcard_auto_failed.title",
        group: "Operator alerts — certificates",
        note: "Automatic wildcard renewal over the delegated acme zone failed.",
        en: "A certificate for all subdomains could not be renewed",
        cs: "Certifikát pro všechny subdomény se nepodařilo obnovit",
    },
    LetterString {
        id: "ops.cert_wildcard_auto_failed.body",
        group: "Operator alerts — certificates",
        note: "Tokens: {domain} {reason} {days}.",
        en: "{domain} — {reason} ({days} day(s) until expiry)",
        cs: "{domain} — {reason} (do vypršení zbývá dnů: {days})",
    },
    LetterString {
        id: "ops.acme_dns_zone_broken.title",
        group: "Operator alerts — certificates",
        note: "The delegated acme zone no longer reaches the responder.",
        en: "Automatic renewal of certificates for all subdomains stopped working",
        cs: "Automatická obnova certifikátů pro všechny subdomény přestala fungovat",
    },
    LetterString {
        id: "ops.acme_dns_zone_broken.body",
        group: "Operator alerts — certificates",
        note: "Token: {reason}.",
        en: "Automatic wildcard renewal is paused: {reason}",
        cs: "Automatická obnova wildcard certifikátů je pozastavena: {reason}",
    },
    LetterString {
        id: "ops.docker_project_down.title",
        group: "Operator alerts — Docker",
        note: "A compose project has had a problem for several minutes.",
        en: "An app in Docker has a problem",
        cs: "Aplikace v Dockeru má problém",
    },
    LetterString {
        id: "ops.docker_project_down.body",
        group: "Operator alerts — Docker",
        note: "Tokens: {project} {summary}. The summary is service, exit code and cause; never log text.",
        en: "{project}: {summary}",
        cs: "{project}: {summary}",
    },
    LetterString {
        id: "ops.docker_project_up.title",
        group: "Operator alerts — Docker",
        note: "A compose project that was alerting is healthy again.",
        en: "The app in Docker works again",
        cs: "Aplikace v Dockeru znovu funguje",
    },
    LetterString {
        id: "ops.docker_project_up.body",
        group: "Operator alerts — Docker",
        note: "Token: {project}.",
        en: "{project} is running normally again.",
        cs: "{project} opět běží bez problémů.",
    },
    LetterString {
        id: "ops.docker_project_gone.title",
        group: "Operator alerts — Docker",
        note: "A compose project this node knew has no containers left.",
        en: "An app in Docker is no longer there",
        cs: "Aplikace v Dockeru už neexistuje",
    },
    LetterString {
        id: "ops.docker_project_gone.body",
        group: "Operator alerts — Docker",
        note: "Token: {project}.",
        en: "None of the containers of {project} exist any more. If that was intended, forget the project on the Docker page.",
        cs: "Žádný z kontejnerů projektu {project} už neexistuje. Pokud je to záměr, zapomeňte projekt na stránce Docker.",
    },
    LetterString {
        id: "ops.docker_daemon_down.title",
        group: "Operator alerts — Docker",
        note: "The Docker daemon has not answered for several minutes.",
        en: "Docker stopped answering",
        cs: "Docker přestal odpovídat",
    },
    LetterString {
        id: "ops.docker_daemon_down.body",
        group: "Operator alerts — Docker",
        note: "Token: {error}. Docker's own error line; never container log text.",
        en: "Docker has not answered for several minutes: {error}",
        cs: "Docker několik minut neodpovídá: {error}",
    },
    LetterString {
        id: "ops.docker_daemon_up.title",
        group: "Operator alerts — Docker",
        note: "The Docker daemon answers again.",
        en: "Docker is answering again",
        cs: "Docker znovu odpovídá",
    },
    LetterString {
        id: "ops.docker_daemon_up.body",
        group: "Operator alerts — Docker",
        note: "No tokens.",
        en: "Docker answers again.",
        cs: "Docker zase odpovídá.",
    },
    LetterString {
        id: "ops.docker_node_silent.title",
        group: "Operator alerts — Docker",
        note: "A server with the Docker module has not answered the master for several minutes.",
        en: "A server with Docker stopped answering",
        cs: "Server s Dockerem přestal odpovídat",
    },
    LetterString {
        id: "ops.docker_node_silent.body",
        group: "Operator alerts — Docker",
        note: "Token: {node}, the server's label.",
        en: "{node} has not answered the master for several minutes, so its Docker containers are not being watched.",
        cs: "{node} několik minut neodpovídá masteru, takže se jeho Docker kontejnery nesledují.",
    },
    LetterString {
        id: "ops.docker_node_back.title",
        group: "Operator alerts — Docker",
        note: "A server that had gone silent answers the master again.",
        en: "The server with Docker is answering again",
        cs: "Server s Dockerem znovu odpovídá",
    },
    LetterString {
        id: "ops.docker_node_back.body",
        group: "Operator alerts — Docker",
        note: "Token: {node}, the server's label.",
        en: "{node} answers the master again, and its Docker containers are watched again.",
        cs: "{node} opět odpovídá masteru a jeho Docker kontejnery se zase sledují.",
    },
    LetterString {
        id: "ops.docker_updates.title",
        group: "Operator alerts — Docker",
        note: "Bell only, never Slack or mail. One card per server, replaced when there is news again.",
        en: "Newer versions of apps in Docker are available",
        cs: "Pro aplikace v Dockeru jsou dostupné novější verze",
    },
    LetterString {
        id: "ops.docker_updates.body",
        group: "Operator alerts — Docker",
        note: "Tokens: {node} {count}. {count} is how many images have a newer version under the same tag.",
        en: "{node}: images with a newer version under the tag they run: {count}. Hyperion only reports this; it never pulls an image or recreates a container.",
        cs: "{node}: obrazy s novější verzí pod stejným tagem, který běží: {count}. Hyperion to jen hlásí, nikdy nestahuje obraz ani nevytváří kontejner znovu.",
    },
    LetterString {
        id: "ops.docker_alert.title",
        group: "Operator alerts — Docker",
        note: "Slack and mail subject of a Docker alert. Tokens: {title} {node}, the server's label (\"master\" for the master itself).",
        en: "{title} ({node})",
        cs: "{title} ({node})",
    },
    LetterString {
        id: "ops.docker_alert.body",
        group: "Operator alerts — Docker",
        note: "Slack and mail text of a Docker alert. Tokens: {node} {body}. The panel link is added on its own line, and only when the panel address is set.",
        en: "Server: {node}\n{body}",
        cs: "Server: {node}\n{body}",
    },
    LetterString {
        id: "ops.docker_more.title",
        group: "Operator alerts — Docker",
        note: "Sent instead of the Docker alerts of one batch that are past the sending cap.",
        en: "More problems with apps in Docker",
        cs: "Další problémy s aplikacemi v Dockeru",
    },
    LetterString {
        id: "ops.docker_more.body",
        group: "Operator alerts — Docker",
        note: "Tokens: {count} {node}. The panel link is added on its own line, and only when the panel address is set.",
        en: "{count} more Docker alerts from {node} arrived at once. See the Docker page in the panel.",
        cs: "Ze serveru {node} najednou dorazilo dalších {count} Docker upozornění. Podívejte se na stránku Docker v panelu.",
    },
    LetterString {
        id: "ops.url_down.title",
        group: "Operator alerts — URL checks",
        note: "A URL check failed enough times in a row.",
        en: "A watched address stopped answering",
        cs: "Sledovaná adresa přestala odpovídat",
    },
    LetterString {
        id: "ops.url_down.body",
        group: "Operator alerts — URL checks",
        note: "Tokens: {url} {error} {extra}. The error is the probe's own line. {extra} is empty, or one of the two notes below.",
        en: "{url} is not answering properly: {error}{extra}",
        cs: "{url} neodpovídá správně: {error}{extra}",
    },
    LetterString {
        id: "ops.url_down.node_note",
        group: "Operator alerts — URL checks",
        note: "Added on a new line of the failing-check text when the server behind the address does not answer either. No tokens.",
        en: "The server it runs on does not answer either.",
        cs: "Server, na kterém běží, také neodpovídá.",
    },
    LetterString {
        id: "ops.url_down.stack_note",
        group: "Operator alerts — URL checks",
        note: "Added on a new line of the failing-check text when the Docker stack behind the address is known. Token: {summary}, a short state of the stack; never log text.",
        en: "Docker: {summary}",
        cs: "Docker: {summary}",
    },
    LetterString {
        id: "ops.url_check_changed.title",
        group: "Operator alerts — URL checks",
        note: "Replaces the open failing-check card when the check is pointed at another address.",
        en: "A watched address was changed",
        cs: "Sledovaná adresa byla změněna",
    },
    LetterString {
        id: "ops.url_check_changed.body",
        group: "Operator alerts — URL checks",
        note: "Token: {url}, the OLD address. Bell only; no outage was resolved.",
        en: "The check for {url} now points at another address, so the alert for it no longer applies.",
        cs: "Kontrola pro {url} nyní míří na jinou adresu, takže upozornění na ni už neplatí.",
    },
    LetterString {
        id: "ops.url_check_removed.title",
        group: "Operator alerts — URL checks",
        note: "Replaces the open failing-check card when the check is deleted.",
        en: "An address is no longer watched",
        cs: "Adresa se už nesleduje",
    },
    LetterString {
        id: "ops.url_check_removed.body",
        group: "Operator alerts — URL checks",
        note: "Token: {url}. Bell only; no outage was resolved.",
        en: "The check for {url} was removed, so the alert for it no longer applies.",
        cs: "Kontrola pro {url} byla odstraněna, takže upozornění na ni už neplatí.",
    },
    LetterString {
        id: "ops.url_up.title",
        group: "Operator alerts — URL checks",
        note: "A URL check that was failing answers properly again.",
        en: "The watched address is answering again",
        cs: "Sledovaná adresa znovu odpovídá",
    },
    LetterString {
        id: "ops.url_up.body",
        group: "Operator alerts — URL checks",
        note: "Token: {url}.",
        en: "{url} answers again.",
        cs: "{url} opět odpovídá.",
    },
    LetterString {
        id: "ops.url_cert.title",
        group: "Operator alerts — URL checks",
        note: "The https certificate behind a URL check is close to expiring.",
        en: "The certificate of a watched address runs out soon",
        cs: "Certifikát sledované adresy brzy vyprší",
    },
    LetterString {
        id: "ops.url_cert.body",
        group: "Operator alerts — URL checks",
        note: "Tokens: {url} {left} {date}. {left} is a number and its unit, such as 3 days.",
        en: "The certificate of {url} expires in {left} ({date}). Renew it before then.",
        cs: "Certifikát {url} vyprší za {left} ({date}). Obnovte ho do té doby.",
    },
    LetterString {
        id: "ops.url_cert_expired.title",
        group: "Operator alerts — URL checks",
        note: "The https certificate behind a URL check has expired.",
        en: "The certificate of a watched address has run out",
        cs: "Certifikát sledované adresy vypršel",
    },
    LetterString {
        id: "ops.url_cert_expired.body",
        group: "Operator alerts — URL checks",
        note: "Tokens: {url} {date}.",
        en: "The certificate of {url} expired on {date}.",
        cs: "Certifikát {url} vypršel {date}.",
    },
    LetterString {
        id: "ops.rofs_by_design.title",
        group: "Operator alerts — this server",
        note: "The node runs an immutable image; hyperion cannot manage packages on it.",
        en: "The server's system disk cannot be written to",
        cs: "Na systémový disk serveru nelze zapisovat",
    },
    LetterString {
        id: "ops.rofs_by_design.body",
        group: "Operator alerts — this server",
        note: "Token: {image}.",
        en: "This node runs a {image} image whose root filesystem is immutable. Hyperion cannot \
             install packages or write outside its data directories here; pick a standard \
             (non-immutable) base image.",
        cs: "Tento node běží na image {image}, jehož kořenový systém souborů je neměnný. \
             Hyperion zde nemůže instalovat balíčky ani zapisovat mimo své datové adresáře; \
             zvolte běžný (neneměnný) základní image.",
    },
    LetterString {
        id: "ops.rofs_stood_down.title",
        group: "Operator alerts — this server",
        note: "The watchdog stopped remounting — repeating it can make corruption worse.",
        en: "The server's disk keeps locking itself and Hyperion stopped unlocking it",
        cs: "Disk serveru se opakovaně zamyká a Hyperion ho přestal odemykat",
    },
    LetterString {
        id: "ops.rofs_stood_down.body",
        group: "Operator alerts — this server",
        note: "Token: {attempts}.",
        en: "The rootfs flipped to read-only again after {attempts} automatic repairs this boot. \
             The watchdog has stopped remounting: a filesystem that keeps doing this usually \
             means failing storage, and remounting in a loop can make corruption worse. Check \
             `dmesg` and the disk's SMART data, then repair by hand from Services → Read-only \
             rootfs.",
        cs: "Kořenový systém souborů se po {attempts} automatických opravách od startu znovu \
             přepnul jen pro čtení. Watchdog přestal připojovat znovu: systém souborů, který to \
             dělá opakovaně, obvykle znamená selhávající úložiště, a opakované připojování může \
             poškození ještě zhoršit. Zkontrolujte `dmesg` a SMART data disku, pak opravte ručně \
             přes Services → Read-only rootfs.",
    },
    LetterString {
        id: "ops.rofs_repeats.title",
        group: "Operator alerts — this server",
        note: "Repairs are working, but a filesystem only does this in response to I/O errors.",
        en: "The server's disk keeps locking itself against changes",
        cs: "Disk serveru se opakovaně zamyká proti změnám",
    },
    LetterString {
        id: "ops.rofs_repeats.body",
        group: "Operator alerts — this server",
        note: "Token: {repairs}.",
        en: "Hyperion has remounted the rootfs read-write {repairs} times since this node booted. \
             Each repair worked, so services are running — but a filesystem only does this in \
             response to I/O errors, and a repeat means the underlying storage is failing. Check \
             `dmesg` and SMART data now; the repairs are buying time, not fixing anything.",
        cs: "Hyperion od startu tohoto nodu připojil kořenový systém souborů pro zápis \
             {repairs}×. Každá oprava zabrala, služby tedy běží — ale systém souborů tohle dělá \
             jen jako reakci na I/O chyby a opakování znamená, že úložiště selhává. Zkontrolujte \
             hned `dmesg` a SMART data; opravy jen kupují čas, nic neřeší.",
    },
    LetterString {
        id: "ops.rofs_repair_failed.title",
        group: "Operator alerts — this server",
        note: "The remount itself was refused. Needs a person.",
        en: "The server's disk is locked against changes and could not be unlocked",
        cs: "Disk serveru je zamčený proti změnám a nepodařilo se ho odemknout",
    },
    LetterString {
        id: "ops.rofs_repair_failed.body",
        group: "Operator alerts — this server",
        note: "No tokens.",
        en: "Hyperion detected a read-only rootfs and tried to remount it read-write, but the \
             mount refused. This needs a human: see Services → Read-only rootfs for the full \
             diagnostic.",
        cs: "Hyperion zjistil kořenový systém souborů jen pro čtení a pokusil se ho připojit pro \
             zápis, ale připojení bylo odmítnuto. Tohle vyžaduje člověka: úplnou diagnostiku \
             najdete v Services → Read-only rootfs.",
    },
    // ── The dashboard's "needs you" list ─────────────────────────────────
    //
    // One plain title per kind of row, shown above the row's own detail. The
    // detail stays technical on purpose; the title is what a person who does
    // not run servers reads first. A new kind of row gets its title here: the
    // test `every_dashboard_alert_kind_has_a_plain_title` reads the sources
    // and fails without one.
    LetterString {
        id: "dash.care_report_blocked.title",
        group: "Operator alerts — dashboard",
        note: "A care report is paid for but has nowhere to go.",
        en: "A care report has nowhere to be sent",
        cs: "Zprávu o péči není kam poslat",
    },
    LetterString {
        id: "dash.hosting_failed.title",
        group: "Operator alerts — dashboard",
        note: "A site's set-up did not finish; its state is Failed.",
        en: "A website could not be set up",
        cs: "Web se nepodařilo zprovoznit",
    },
    LetterString {
        id: "dash.cert_expired.title",
        group: "Operator alerts — dashboard",
        note: "A site's certificate is past its last day.",
        en: "The certificate has run out",
        cs: "Certifikát vypršel",
    },
    LetterString {
        id: "dash.cert_self_signed.title",
        group: "Operator alerts — dashboard",
        note: "A site still serves the temporary self-signed certificate.",
        en: "The website has only a temporary certificate",
        cs: "Web má jen dočasný certifikát",
    },
    LetterString {
        id: "dash.cert_expiring.title",
        group: "Operator alerts — dashboard",
        note: "A site's certificate is inside its last 30 days. Tokens: {days} {unit} (the word for day in the right form).",
        en: "The certificate runs out in {days} {unit}",
        cs: "Certifikát vyprší za {days} {unit}",
    },
    LetterString {
        id: "dash.cert_expiring_today.title",
        group: "Operator alerts — dashboard",
        note: "As above, on the last day.",
        en: "The certificate runs out today",
        cs: "Certifikát vyprší dnes",
    },
    LetterString {
        id: "dash.backup_stale.title",
        group: "Operator alerts — dashboard",
        note: "The newest good backup of a site is over a week old.",
        en: "The last backup is more than a week old",
        cs: "Poslední záloha je starší než týden",
    },
    LetterString {
        id: "dash.backup_failing.title",
        group: "Operator alerts — dashboard",
        note: "A site has backup runs on record and none of them finished.",
        en: "A backup did not finish",
        cs: "Záloha se nedokončila",
    },
    LetterString {
        id: "dash.high_load.title",
        group: "Operator alerts — dashboard",
        note: "The node's one-minute load is high.",
        en: "The server is very busy",
        cs: "Server je velmi vytížený",
    },
    LetterString {
        id: "dash.high_memory.title",
        group: "Operator alerts — dashboard",
        note: "Over 90 % of the node's memory is in use.",
        en: "The server is almost out of memory",
        cs: "Serveru téměř došla paměť",
    },
    LetterString {
        id: "dash.disk_critical.title",
        group: "Operator alerts — dashboard",
        note: "A disk is 95 % full or more.",
        en: "The server's disk is almost full",
        cs: "Disk serveru je téměř plný",
    },
    LetterString {
        id: "dash.disk_warn.title",
        group: "Operator alerts — dashboard",
        note: "A disk is 80 % full or more.",
        en: "The server's disk is filling up",
        cs: "Disk serveru se zaplňuje",
    },
    LetterString {
        id: "dash.os_security_updates.title",
        group: "Operator alerts — dashboard",
        note: "Security updates of the operating system have been waiting past the grace time.",
        en: "Security updates for the server are waiting",
        cs: "Na serveru čekají bezpečnostní aktualizace",
    },
    LetterString {
        id: "dash.os_reboot_required.title",
        group: "Operator alerts — dashboard",
        note: "Installed updates take effect only after a restart.",
        en: "The server has to be restarted to finish its updates",
        cs: "Server je potřeba restartovat, aby se dokončily aktualizace",
    },
    LetterString {
        id: "dash.os_index_stale.title",
        group: "Operator alerts — dashboard",
        note: "The package index has not refreshed for days.",
        en: "The server has not looked for updates for days",
        cs: "Server už několik dní nehledal aktualizace",
    },
    LetterString {
        id: "dash.php_unfixable.title",
        group: "Operator alerts — dashboard",
        note: "A PHP branch past end of life with known holes is installed.",
        en: "A version of PHP on the server can no longer be made safe",
        cs: "Jednu verzi PHP na serveru už nelze zabezpečit",
    },
    LetterString {
        id: "dash.php_outdated.title",
        group: "Operator alerts — dashboard",
        note: "A PHP build is behind a published security fix.",
        en: "A security update for PHP on the server is waiting",
        cs: "Pro PHP na serveru čeká bezpečnostní aktualizace",
    },
    // ── Slack, and the quota letters that go with it ────────────────────
    //
    // Composed from fragments rather than written as whole messages,
    // because the price line and the plan line have to read identically in
    // the new-hosting announcement, the care-plan announcement and the
    // billing reminder — three messages about one site that must never
    // disagree about what it costs.
    LetterString {
        id: "slack.new_hosting",
        group: "Slack",
        note: "Announced once, after the profile is applied. Tokens: {domain} {price} {plan} {total} {next} {node}.",
        en: ":sparkles: *New hosting*\n• address: `{domain}`\n{price}\n{plan}{total}\n{next}\n• node: {node}",
        cs: ":sparkles: *Nový hosting*\n• adresa: `{domain}`\n{price}\n{plan}{total}\n{next}\n• node: {node}",
    },
    LetterString {
        id: "slack.care_activated",
        group: "Slack",
        note: "A care plan was activated on a site. Tokens: {domain} {price} {plan} {total} {next}.",
        en: ":package: *Care plan activated*\n• address: `{domain}`\n{plan}\n{price}{total}\n{next}",
        cs: ":package: *Aktivován plán údržby*\n• adresa: `{domain}`\n{plan}\n{price}{total}\n{next}",
    },
    LetterString {
        id: "billing.email_subject",
        group: "Billing",
        note: "Subject of the billing reminder e-mail (reminds YOU to invoice the client). Token: {domain}.",
        en: "Billing reminder — {domain}",
        cs: "Připomenutí platby — {domain}",
    },
    LetterString {
        id: "billing.email_body",
        group: "Billing",
        note: "Body of the billing reminder for a hosting. Tokens: {domain} {price} {days}.",
        en: "Hosting: {domain}\nPrice:   {price}\nDue in:  {days} day(s)\n",
        cs: "Web:      {domain}\nCena:     {price}\nZbývá dnů: {days}\n",
    },
    LetterString {
        id: "billing.email_body_package",
        group: "Billing",
        note: "Body of the billing reminder for a care package. Tokens: {domain} {package} {price} {days}.",
        en: "Hosting: {domain}\nPackage: {package}\nPrice:   {price}\nDue in:  {days} day(s)\n",
        cs: "Web:      {domain}\nBalíček:  {package}\nCena:     {price}\nZbývá dnů: {days}\n",
    },
    LetterString {
        id: "slack.hosting_due",
        group: "Slack",
        note: "Billing reminder for the hosting itself. Tokens: {domain} {price} {days} {action}.",
        en: ":calendar: *Hosting due*\n• site: `{domain}`\n• price: {price}\n• due in {days} day(s)\n{action}",
        cs: ":calendar: *Blíží se platba za hosting*\n• web: `{domain}`\n• cena: {price}\n• zbývá dnů: {days}\n{action}",
    },
    LetterString {
        id: "slack.package_due",
        group: "Slack",
        note: "Billing reminder for a care package. Tokens: {domain} {package} {price} {days} {action}.",
        en: ":package: *Care package due*\n• site: `{domain}`\n• package: {package}\n• price: {price}\n• due in {days} day(s)\n{action}",
        cs: ":package: *Blíží se platba za plán údržby*\n• web: `{domain}`\n• balíček: {package}\n• cena: {price}\n• zbývá dnů: {days}\n{action}",
    },
    LetterString {
        id: "slack.price_line",
        group: "Slack",
        note: "The hosting's own price, from its profile — labelled as the HOSTING so it is never read as the care plan's. Token: {price}. The pointer to Hyperion is the point of the line — a price edited on the invoice instead is the one that drifts.",
        en: "• hosting: *{price}* — to change it, edit the profile or the price in Hyperion, not in the invoice",
        cs: "• hosting: *{price}* — pokud cenu chcete změnit, upravte profil nebo cenu v Hyperionu, ne na faktuře",
    },
    LetterString {
        id: "slack.price_unset",
        group: "Slack",
        note: "The site has no price at all.",
        en: "• hosting: *no price set* — apply a profile in Hyperion to set one",
        cs: "• hosting: *cena nenastavena* — nastavíte ji použitím profilu v Hyperionu",
    },
    LetterString {
        id: "slack.plan_none",
        group: "Slack",
        note: "The site is on no care plan.",
        en: "• care plan: none",
        cs: "• plán údržby: žádný",
    },
    LetterString {
        id: "slack.plan_some",
        group: "Slack",
        note: "Token: {names} — the plans held, with their own prices.",
        en: "• care plan: *{names}*",
        cs: "• plán údržby: *{names}*",
    },
    LetterString {
        id: "slack.total",
        group: "Slack",
        note: "Hosting plus plans. Token: {total}. Prices on different cycles are added up per YEAR (12 months, 4 quarters). Absent entirely when the prices cannot be added up — a total that quietly omits an unpriced plan is worse than none.",
        en: "\n• total: *{total}*",
        cs: "\n• celkem: *{total}*",
    },
    LetterString {
        id: "slack.next_reminder",
        group: "Slack",
        note: "One billing clock. Tokens: {what} (the hosting, or the plan's name) {due} (the date the next period starts — the date to invoice for) {when} (when the reminder actually arrives, a few days earlier).",
        en: "• next invoice ({what}): {due} — reminder {when}",
        cs: "• příští fakturace ({what}): {due} — připomenutí {when}",
    },
    LetterString {
        id: "slack.next_reminder_none",
        group: "Slack",
        note: "No billing clock is running for this site.",
        en: "• next invoice: none scheduled",
        cs: "• příští fakturace: žádná naplánovaná",
    },
    LetterString {
        id: "slack.what_hosting",
        group: "Slack",
        note: "Names the hosting's own billing clock in the next-invoice line, beside a plan's.",
        en: "hosting",
        cs: "hosting",
    },
    LetterString {
        id: "price.per.monthly",
        group: "Slack",
        note: "Follows an amount: \"1,500.00 CZK per month\".",
        en: "per month",
        cs: "měsíčně",
    },
    LetterString {
        id: "price.per.quarterly",
        group: "Slack",
        note: "Follows an amount: \"1,500.00 CZK per quarter\".",
        en: "per quarter",
        cs: "čtvrtletně",
    },
    LetterString {
        id: "price.per.yearly",
        group: "Slack",
        note: "Follows an amount: \"1,500.00 CZK per year\".",
        en: "per year",
        cs: "ročně",
    },
    LetterString {
        id: "slack.node_unknown",
        group: "Slack",
        note: "Stands in for the node name on a single-server install.",
        en: "this node",
        cs: "tento server",
    },
    LetterString {
        id: "slack.invoice_action",
        group: "Slack",
        note: "What to DO about the reminder. Tokens: {amount} {interval} (the cycle in words, e.g. \"per month\"). \"Due in 2 days\" is a fact; this is the instruction.",
        en: "*Invoice {amount}* for the next period ({interval}).",
        cs: "*Vyfakturovat {amount}* na další období ({interval}).",
    },
    LetterString {
        id: "slack.no_price_hosting",
        group: "Slack",
        note: "A reminder fired for a site with no price — there is nothing to invoice.",
        en: "*No price is set on this hosting* — nothing to invoice. Apply a profile in Hyperion to set one.",
        cs: "*U tohoto hostingu není nastavena cena* — není co fakturovat. Nastavíte ji použitím profilu v Hyperionu.",
    },
    LetterString {
        id: "slack.no_price_package",
        group: "Slack",
        note: "Same, for a care package — and nobody is being charged for it.",
        en: "*No price is set on this package* — nothing to invoice, and nobody is being charged for it. Set one in Hyperion.",
        cs: "*U tohoto balíčku není nastavena cena* — není co fakturovat a nikomu se nic neúčtuje. Nastavte ji v Hyperionu.",
    },
    LetterString {
        id: "slack.price_not_set",
        group: "Slack",
        note: "Stands in for a price in a reminder that has none.",
        en: "not set",
        cs: "nenastavena",
    },
    LetterString {
        id: "quota.over.slack",
        group: "Disk quota",
        note: "Tokens: {domain} {used} {cap} {action}.",
        en: ":floppy_disk: *The website has used up its disk space*\n• site: `{domain}`\n• usage: {used} MiB / {cap} MiB cap\n• action: {action}",
        cs: ":floppy_disk: *Web vyčerpal své místo na disku*\n• web: `{domain}`\n• využito: {used} MiB z {cap} MiB\n• akce: {action}",
    },
    LetterString {
        id: "quota.over.subject",
        group: "Disk quota",
        note: "Token: {domain}.",
        en: "[Hyperion] The website has used up its disk space — {domain}",
        cs: "[Hyperion] Web vyčerpal své místo na disku — {domain}",
    },
    LetterString {
        id: "quota.over.body",
        group: "Disk quota",
        note: "Tokens: {domain} {used} {cap} {action}.",
        en: "Hosting:  {domain}\nUsage:    {used} MiB\nDisk cap: {cap} MiB\nAction:   {action}\n\n--\nHyperion\n",
        cs: "Hosting:  {domain}\nVyužito:  {used} MiB\nKvóta:    {cap} MiB\nAkce:     {action}\n\n--\nHyperion\n",
    },
    LetterString {
        id: "quota.action_suspended",
        group: "Disk quota",
        note: "Fills {action} when the site was suspended for it.",
        en: "suspended (over disk quota)",
        cs: "pozastaveno (překročena disková kvóta)",
    },
    LetterString {
        id: "quota.action_over",
        group: "Disk quota",
        note: "Fills {action} when the site is over the cap but still serving.",
        en: "over its disk quota",
        cs: "překračuje diskovou kvótu",
    },
    LetterString {
        id: "quota.resolved.slack",
        group: "Disk quota",
        note: "Tokens: {domain} {used} {cap}.",
        en: ":white_check_mark: *The website fits in its disk space again*\n• site: `{domain}`\n• usage: {used} MiB / {cap} MiB cap\n• action: resumed",
        cs: ":white_check_mark: *Web se znovu vejde do svého místa na disku*\n• web: `{domain}`\n• využito: {used} MiB z {cap} MiB\n• akce: obnoveno",
    },
    LetterString {
        id: "quota.resolved.subject",
        group: "Disk quota",
        note: "Token: {domain}.",
        en: "[Hyperion] The website fits in its disk space again — {domain}",
        cs: "[Hyperion] Web se znovu vejde do svého místa na disku — {domain}",
    },
    LetterString {
        id: "quota.resolved.body",
        group: "Disk quota",
        note: "Tokens: {domain} {used} {cap}.",
        en: "Hosting:  {domain}\nUsage:    {used} MiB\nDisk cap: {cap} MiB\nAction:   resumed automatically\n\n--\nHyperion\n",
        cs: "Hosting:  {domain}\nVyužito:  {used} MiB\nKvóta:    {cap} MiB\nAkce:     obnoveno automaticky\n\n--\nHyperion\n",
    },
    // ── Expiry warning ─────────────────────────────────────────────────
    LetterString {
        id: "expiry.subject.today",
        group: "Expiry warning",
        note: "Subject on the day the hosting expires. Takes every token the body does, plus {days} {unit}.",
        en: "[Hyperion] Hosting for {domain} expires today",
        cs: "[Hyperion] Hosting pro {domain} vyprší dnes",
    },
    LetterString {
        id: "expiry.subject.days",
        group: "Expiry warning",
        note: "Subject while days remain. Takes every token the body does, plus {days} (the count) and {unit} (its word).",
        en: "[Hyperion] Hosting for {domain} expires in {days} {unit}",
        cs: "[Hyperion] Hosting pro {domain} vyprší za {days} {unit}",
    },
    LetterString {
        id: "expiry.when.today",
        group: "Expiry warning",
        note: "Fills {when} in the body when the hosting expires today.",
        en: "expires today",
        cs: "vyprší dnes",
    },
    LetterString {
        id: "expiry.when.days",
        group: "Expiry warning",
        note: "Fills {when} in the body. Tokens: {date} {days} {unit}.",
        en: "expires on {date} — {days} {unit} left",
        cs: "vyprší {date} — zbývá {days} {unit}",
    },
    LetterString {
        id: "expiry.body",
        group: "Expiry warning",
        note: "The whole letter. Tokens: {domain} {when} {expires_at} {grace_days} {delete_at}, plus {days_left} and the *_count / *_iso bare values.",
        en: "Hello,\n\
             \n\
             hosting for {domain} {when}.\n\
             \n\
             If it is not renewed before then:\n\
             - on {expires_at} the hosting will be suspended and visitors will see an information page instead of the site,\n\
             - after a grace period of {grace_days}, on {delete_at}, the hosting and its data will be deleted.\n\
             \n\
             To renew, please get in touch.\n\
             \n\
             --\n\
             Hyperion\n",
        cs: "Dobrý den,\n\
             \n\
             hosting pro {domain} {when}.\n\
             \n\
             Pokud nebude do té doby obnoven:\n\
             - {expires_at} bude hosting pozastaven a návštěvníkům se místo webu zobrazí informační stránka,\n\
             - po ochranné lhůtě {grace_days}, tedy {delete_at}, bude hosting i jeho data smazán.\n\
             \n\
             Pro obnovení nás prosím kontaktujte.\n\
             \n\
             --\n\
             Hyperion\n",
    },
];

#[cfg(test)]
mod tests {
    /// `Česky` must reach the Czech pack.
    ///
    /// It did not: the alias list holds "česky" and the match lowercased with
    /// `to_ascii_lowercase`, which leaves `Č` untouched — so a capitalised
    /// Czech alias fell through to English, silently, for every letter.
    #[test]
    fn a_capitalised_czech_alias_is_not_english() {
        for v in [
            "česky",
            "Česky",
            "ČESKY",
            "Cesky",
            "CS",
            " cz ",
            "Czech".to_lowercase().as_str(),
        ] {
            let got = LetterLang::parse(v);
            if v.trim().eq_ignore_ascii_case("czech") {
                continue;
            }
            assert_eq!(got, LetterLang::Cs, "{v:?} should reach the Czech pack");
        }
        assert_eq!(
            LetterLang::parse("sk"),
            LetterLang::En,
            "unknown falls back"
        );
    }

    use super::*;

    /// The failure this guards against reaches a paying customer: a string
    /// added in English only renders an English paragraph in the middle of
    /// a Czech letter, and nobody notices until the customer asks.
    #[test]
    fn every_string_is_translated() {
        for s in STRINGS {
            // Not `trim()`: a separator is allowed to BE whitespace — Czech
            // groups thousands with a space — and rejecting that would push
            // the one string the language actually needs out of the table.
            assert!(!s.en.is_empty(), "{} has no English text", s.id);
            assert!(!s.cs.is_empty(), "{} has no Czech text", s.id);
            if !s.id.ends_with("_sep") {
                assert!(!s.en.trim().is_empty(), "{} is blank in English", s.id);
                assert!(!s.cs.trim().is_empty(), "{} is blank in Czech", s.id);
            }
            assert!(!s.note.trim().is_empty(), "{} has no note", s.id);
            assert!(!s.group.trim().is_empty(), "{} has no group", s.id);
        }
    }

    /// Every `*.rs` directly in `src/service` (the tests live a directory
    /// down and are left out), as `(file name, source)`.
    fn service_sources() -> Vec<(String, String)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/service");
        let mut out = Vec::new();
        for e in std::fs::read_dir(&dir).expect("src/service") {
            let p = e.expect("entry").path();
            if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                out.push((
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string(),
                    std::fs::read_to_string(&p).expect("source"),
                ));
            }
        }
        assert!(out.len() > 30, "found only {} service sources", out.len());
        out
    }

    /// Every string literal in `src` that starts `prefix` and is made of
    /// lower-case letters, digits, `_` and `.` up to its closing quote.
    fn id_literals(src: &str, prefix: &str) -> Vec<String> {
        let needle = format!("\"{prefix}");
        let mut out = Vec::new();
        let mut rest = src;
        while let Some(i) = rest.find(&needle) {
            let tail = &rest[i + 1..];
            let end = tail.find('"').unwrap_or(tail.len());
            let lit = &tail[..end];
            if lit
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
            {
                out.push(lit.to_string());
            }
            rest = &tail[end..];
        }
        out
    }

    /// The guard for "a new alert without a title". The node's code names an
    /// alert by its stem (`"ops.site_down"`) and the sender adds `.title` and
    /// `.body`. So every `"ops.…"` literal in the service sources must either
    /// be an id of its own or have BOTH halves in the catalogue. Add an
    /// alert, forget its title, and this fails with the stem.
    #[test]
    fn every_alert_kind_has_a_title_and_a_body() {
        let mut stems = 0;
        for (file, src) in service_sources() {
            for lit in id_literals(&src, "ops.") {
                if lookup(&lit).is_some() {
                    continue;
                }
                stems += 1;
                for half in ["title", "body"] {
                    assert!(
                        lookup(&format!("{lit}.{half}")).is_some(),
                        "{file} raises the alert {lit:?}, but the catalogue has no \
                         \"{lit}.{half}\". Add it to STRINGS with a plain title."
                    );
                }
            }
        }
        // The scan itself must keep finding the alerts, or it guards nothing.
        assert!(stems >= 40, "only {stems} alert stems found in the sources");
    }

    /// The same guard for the dashboard's list: a row is made with
    /// `kind: "…".into()` inside a `DashboardAlert { … }`, and its title is
    /// `dash.<kind>.title`.
    #[test]
    fn every_dashboard_alert_kind_has_a_plain_title() {
        let mut kinds: Vec<String> = Vec::new();
        for (file, src) in service_sources() {
            let mut rest = src.as_str();
            while let Some(i) = rest.find("DashboardAlert {") {
                let body = &rest[i..];
                let body = &body[..body.len().min(600)];
                if let Some(k) = body.find("kind: \"") {
                    let tail = &body[k + 7..];
                    let kind = &tail[..tail.find('"').unwrap_or(0)];
                    assert!(
                        lookup(&format!("dash.{kind}.title")).is_some(),
                        "{file} puts a {kind:?} row on the dashboard, but the catalogue \
                         has no \"dash.{kind}.title\". Add a plain title to STRINGS."
                    );
                    kinds.push(kind.to_string());
                }
                rest = &rest[i + 16..];
            }
        }
        kinds.sort();
        kinds.dedup();
        assert!(kinds.len() >= 16, "only found {kinds:?}");
    }

    /// A title is for the person who owns the website, not the one who runs
    /// the server: no abbreviations and no names of server parts. The detail
    /// belongs in the body.
    #[test]
    fn alert_titles_are_plain_language() {
        const JARGON: &[&str] = &[
            "cert",
            "certs",
            "quota",
            "rootfs",
            "filesystem",
            "wildcard",
            "acme",
            "url",
            "fpm",
            "daemon",
            "node",
            "hosting",
            "core",
            "integrity",
            "dns",
            "site",
            "cron",
            "smtp",
            "ssl",
            "tls",
            "http",
            "https",
            "oom",
            "ram",
            "cpu",
            "workers",
            "pool",
        ];
        let mut seen = 0;
        for s in STRINGS {
            let ops = s.id.starts_with("ops.");
            if !(s.id.ends_with(".title") && (ops || s.id.starts_with("dash."))) {
                continue;
            }
            // The frame around a Docker alert carries another title inside.
            if s.id == "ops.docker_alert.title" {
                continue;
            }
            seen += 1;
            for word in
                s.en.split(|c: char| !c.is_ascii_alphanumeric())
                    .map(str::to_ascii_lowercase)
            {
                assert!(
                    !JARGON.contains(&word.as_str()) && !(ops && word == "php"),
                    "{}: {:?} uses the technical word {word:?}",
                    s.id,
                    s.en
                );
            }
            assert!(
                s.en.chars().next().is_some_and(char::is_uppercase),
                "{} does not start a sentence",
                s.id
            );
            assert!(!s.en.ends_with('.'), "{} is a title, not a sentence", s.id);
            assert!(s.en.len() <= 80, "{} is too long for a title", s.id);
        }
        assert!(seen >= 60, "only {seen} titles checked");

        let en = LetterCatalog::default();
        assert_eq!(
            en.get("ops.site_down.title"),
            "The website stopped answering"
        );
        assert_eq!(
            en.get("ops.site_up.title"),
            "The website is answering again"
        );
        assert_eq!(
            en.get("ops.cert_failed.title"),
            "The website's certificate could not be renewed"
        );
        assert_eq!(
            en.get("dash.backup_failing.title"),
            "A backup did not finish"
        );
        assert_eq!(
            en.render(
                "dash.cert_expiring.title",
                &[("days", "5"), ("unit", "days")]
            ),
            "The certificate runs out in 5 days"
        );
    }

    #[test]
    fn letters_have_cs_for_new_keys() {
        for id in [
            "ops.cert_wildcard_auto_failed.title",
            "ops.cert_wildcard_auto_failed.body",
            "ops.acme_dns_zone_broken.title",
            "ops.acme_dns_zone_broken.body",
            "ops.cert_wildcard_delegated_skip",
        ] {
            let s = lookup(id).unwrap_or_else(|| panic!("{id} missing"));
            assert!(!s.en.is_empty() && !s.cs.is_empty(), "{id}");
            assert_ne!(s.en, s.cs, "{id} cs looks untranslated");
        }
    }

    #[test]
    fn letters_exist_in_en_and_cs() {
        for id in [
            "care.integrity.review",
            "care.integrity.clean_no_upstream",
            "care.integrity.what_rule",
            "ops.integrity_review.title",
            "ops.integrity_review.body",
            "ops.content.title",
            "ops.content.body",
            "ops.content_review.title",
            "ops.content_review.body",
        ] {
            let s = lookup(id).unwrap_or_else(|| panic!("{id} missing"));
            assert!(!s.en.is_empty() && !s.cs.is_empty(), "{id}");
            assert_ne!(s.en, s.cs, "{id} cs looks untranslated");
        }
    }

    #[test]
    fn ids_are_unique() {
        let mut seen: Vec<&str> = Vec::new();
        for s in STRINGS {
            assert!(!seen.contains(&s.id), "duplicate id {}", s.id);
            seen.push(s.id);
        }
    }

    /// A plural string must offer at least as many forms as its language
    /// has, or "5 dny" goes out to a customer.
    #[test]
    fn plural_strings_carry_enough_forms() {
        for s in STRINGS {
            if !s.id.starts_with("unit_") && !s.id.ends_with(".pronoun") {
                continue;
            }
            assert_eq!(
                s.en.split('|').count(),
                2,
                "{} needs two English forms",
                s.id
            );
            assert_eq!(
                s.cs.split('|').count(),
                3,
                "{} needs three Czech forms",
                s.id
            );
        }
    }

    #[test]
    fn czech_picks_the_right_plural_form() {
        let c = LetterCatalog::new(LetterLang::Cs);
        assert_eq!(c.plural("unit_day", 1), "den");
        assert_eq!(c.plural("unit_day", 2), "dny");
        assert_eq!(c.plural("unit_day", 4), "dny");
        assert_eq!(c.plural("unit_day", 5), "dní");
        assert_eq!(c.plural("unit_day", 0), "dní");
        assert_eq!(c.plural("unit_day", 30), "dní");
    }

    #[test]
    fn english_picks_the_right_plural_form() {
        let c = LetterCatalog::new(LetterLang::En);
        assert_eq!(c.plural("unit_day", 1), "day");
        assert_eq!(c.plural("unit_day", 0), "days");
        assert_eq!(c.plural("unit_day", 30), "days");
    }

    /// A two-form override on a three-form language must degrade to a real
    /// word, never to an empty one.
    #[test]
    fn missing_plural_form_falls_back_to_the_last() {
        let mut c = LetterCatalog::new(LetterLang::Cs);
        c.overrides.insert("unit_day".into(), "den|dnů".into());
        assert_eq!(c.plural("unit_day", 1), "den");
        assert_eq!(c.plural("unit_day", 2), "dnů");
        assert_eq!(c.plural("unit_day", 9), "dnů");
    }

    #[test]
    fn overrides_win_but_blank_ones_do_not() {
        let mut c = LetterCatalog::new(LetterLang::Cs);
        c.overrides
            .insert("care.unmeasured.traffic".into(), "provoz".into());
        c.overrides
            .insert("care.unmeasured.backups".into(), "   ".into());
        assert_eq!(c.get("care.unmeasured.traffic"), "provoz");
        // Blank means "no override" — clearing the field in Settings is how
        // an operator goes back to the built-in wording.
        assert_eq!(c.get("care.unmeasured.backups"), "zálohy");
    }

    #[test]
    fn numbers_follow_the_language() {
        let en = LetterCatalog::new(LetterLang::En);
        let cs = LetterCatalog::new(LetterLang::Cs);
        assert_eq!(en.group_int(1_234_567), "1,234,567");
        assert_eq!(cs.group_int(1_234_567), "1 234 567");
        assert_eq!(en.group_int(-1_000), "-1,000");
        assert_eq!(en.decimal("34.5 MB"), "34.5 MB");
        assert_eq!(cs.decimal("34.5 MB"), "34,5 MB");
        // Only the FIRST full stop moves: "1.5 GB. Next sentence." must not
        // lose its sentence break.
        assert_eq!(cs.decimal("1.5 GB. x"), "1,5 GB. x");
    }

    #[test]
    fn months_fall_back_when_an_override_is_short() {
        let mut c = LetterCatalog::new(LetterLang::Cs);
        c.overrides
            .insert("date_months".into(), "leden,únor".into());
        assert_eq!(c.months().len(), 12);
        assert_eq!(c.months()[0], "led");
    }

    #[test]
    fn unknown_id_stays_visible() {
        let c = LetterCatalog::new(LetterLang::En);
        assert_eq!(c.get("care.no.such.string"), "care.no.such.string");
    }

    #[test]
    fn unknown_token_is_left_literal() {
        assert_eq!(render_template("a {x} b", &[("y", "1")]), "a {x} b");
        assert_eq!(render_template("a {x} b", &[("x", "1")]), "a 1 b");
        // A value carrying a brace is not re-scanned.
        assert_eq!(render_template("{x}", &[("x", "{x}")]), "{x}");
    }

    #[test]
    fn effective_overrides_drop_blanks_and_strangers() {
        let mut c = LetterCatalog::new(LetterLang::Cs);
        c.overrides.insert("unit_day".into(), "den|dny|dní".into());
        c.overrides.insert("unit_check".into(), "  ".into());
        c.overrides.insert("not_a_string".into(), "x".into());
        let eff = c.effective_overrides();
        assert_eq!(eff.len(), 1);
        assert!(eff.contains_key("unit_day"));
    }

    #[test]
    fn lang_parse_is_forgiving_and_defaults_to_english() {
        assert_eq!(LetterLang::parse("cs"), LetterLang::Cs);
        assert_eq!(LetterLang::parse(" CZ "), LetterLang::Cs);
        assert_eq!(LetterLang::parse("klingon"), LetterLang::En);
        assert_eq!(LetterLang::parse(""), LetterLang::En);
    }
}
