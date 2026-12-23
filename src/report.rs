use std::fmt::Write as _;

use crate::apps::{match_app, AppEntry, Verdict};
use crate::scan::{BitLocker, Firmware, PcInfo, ScanResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Fr,
}

impl Lang {
    pub fn from_windows_lang(value: Option<&str>) -> Self {
        let Some(raw) = value else {
            return Lang::En;
        };
        let lower = raw.trim().to_ascii_lowercase();
        if lower == "fr"
            || lower.starts_with("fr-")
            || lower.starts_with("fr_")
            || lower.starts_with("french")
            || lower.starts_with("fran")
        {
            Lang::Fr
        } else {
            Lang::En
        }
    }

    fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Fr => "fr",
        }
    }

    fn pick<'a>(self, en: &'a str, fr: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::Fr => fr,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Unknown,
}

impl Status {
    fn css_class(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Warn => "warn",
            Status::Fail => "fail",
            Status::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckItem {
    pub id: &'static str,
    pub label: String,
    pub value: String,
    pub note: String,
    pub status: Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcEvaluation {
    pub overall: Status,
    pub verdict_sentence: String,
    pub checks: Vec<CheckItem>,
}

pub fn evaluate_pc(pc: &PcInfo, lang: Lang) -> PcEvaluation {
    let arch_check = check_arch(pc.arch.as_deref(), lang);
    let ram_check = check_ram(pc.ram_mb, lang);
    let disk_check = check_free_space(pc.free_gb, pc.disk_gb, lang);
    let bitlocker_check = check_bitlocker(pc.bitlocker, lang);
    let firmware_check = check_firmware(pc.firmware, lang);

    let checks = vec![
        arch_check,
        ram_check,
        disk_check,
        bitlocker_check,
        firmware_check,
    ];

    let has_fail = checks.iter().any(|c| c.status == Status::Fail);
    let has_warn = checks.iter().any(|c| c.status == Status::Warn);
    let has_unknown = checks.iter().any(|c| c.status == Status::Unknown);

    let (overall, verdict_sentence) = if has_fail {
        (
            Status::Fail,
            lang.pick(
                "This PC is not ready for DionysOS.",
                "Ce PC n'est pas prêt pour DionysOS.",
            ),
        )
    } else if has_unknown {
        (
            Status::Unknown,
            lang.pick(
                "Some details could not be checked, so review the points below before installing DionysOS.",
                "Certaines informations n'ont pas pu être vérifiées : vérifiez les points ci-dessous avant d'installer DionysOS.",
            ),
        )
    } else if has_warn {
        (
            Status::Warn,
            lang.pick(
                "This PC can run DionysOS, with a few points to check first.",
                "Ce PC peut faire tourner DionysOS, avec quelques points à vérifier avant.",
            ),
        )
    } else {
        (
            Status::Ok,
            lang.pick(
                "This PC is ready for DionysOS.",
                "Ce PC est prêt pour DionysOS.",
            ),
        )
    };

    PcEvaluation {
        overall,
        verdict_sentence: verdict_sentence.to_string(),
        checks,
    }
}

fn check_arch(arch: Option<&str>, lang: Lang) -> CheckItem {
    let label = lang.pick("Processor type", "Type de processeur").to_string();
    let Some(raw) = arch else {
        return CheckItem {
            id: "arch",
            label,
            value: unknown_word(lang).to_string(),
            note: lang.pick("Not known.", "Inconnu.").to_string(),
            status: Status::Unknown,
        };
    };

    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("arm") || lower.contains("aarch") {
        CheckItem {
            id: "arch",
            label,
            value: raw.to_string(),
            note: lang
                .pick(
                    "ARM processor: not supported.",
                    "Processeur ARM : non pris en charge.",
                )
                .to_string(),
            status: Status::Fail,
        }
    } else if matches!(
        lower.as_str(),
        "amd64" | "x64" | "x86_64" | "64-bit" | "64 bit" | "64-bits" | "64 bits"
    ) || (lower.contains("64") && !lower.contains("arm"))
    {
        CheckItem {
            id: "arch",
            label,
            value: raw.to_string(),
            note: lang
                .pick(
                    "64-bit Intel or AMD processor required: ready.",
                    "Processeur Intel ou AMD 64 bits requis : c'est bon.",
                )
                .to_string(),
            status: Status::Ok,
        }
    } else if matches!(
        lower.as_str(),
        "x86" | "32-bit" | "32 bit" | "32-bits" | "32 bits" | "i386" | "i686"
    ) || lower.contains("32")
    {
        CheckItem {
            id: "arch",
            label,
            value: raw.to_string(),
            note: lang
                .pick(
                    "32-bit processor: 64-bit Intel or AMD is required.",
                    "Processeur 32 bits : il faut un Intel ou AMD 64 bits.",
                )
                .to_string(),
            status: Status::Fail,
        }
    } else {
        CheckItem {
            id: "arch",
            label,
            value: raw.to_string(),
            note: lang.pick("Not known.", "Inconnu.").to_string(),
            status: Status::Unknown,
        }
    }
}

fn check_ram(ram_mb: Option<u64>, lang: Lang) -> CheckItem {
    let label = lang.pick("Memory", "Mémoire").to_string();
    let Some(mb) = ram_mb else {
        return CheckItem {
            id: "ram",
            label,
            value: unknown_word(lang).to_string(),
            note: lang.pick("Not known.", "Inconnu.").to_string(),
            status: Status::Unknown,
        };
    };

    let gb = mb as f64 / 1024.0;
    let value = format_gb(gb, lang);
    let (status, note) = if mb >= 8192 {
        (
            Status::Ok,
            lang.pick(
                "8 GB or more of memory is recommended.",
                "8 Go de mémoire ou plus sont recommandés.",
            ),
        )
    } else if mb >= 4096 {
        (
            Status::Warn,
            lang.pick(
                "4 GB minimum met; 8 GB is recommended.",
                "Minimum de 4 Go atteint ; 8 Go sont recommandés.",
            ),
        )
    } else {
        (
            Status::Fail,
            lang.pick(
                "At least 4 GB of memory is required.",
                "Il faut au moins 4 Go de mémoire.",
            ),
        )
    };

    CheckItem {
        id: "ram",
        label,
        value,
        note: note.to_string(),
        status,
    }
}

fn check_free_space(free_gb: Option<f64>, disk_gb: Option<f64>, lang: Lang) -> CheckItem {
    let label = lang.pick("Free space on C:", "Espace libre sur C:").to_string();
    let Some(free) = free_gb else {
        return CheckItem {
            id: "disk",
            label,
            value: unknown_word(lang).to_string(),
            note: lang.pick("Not known.", "Inconnu.").to_string(),
            status: Status::Unknown,
        };
    };

    let value = match disk_gb {
        Some(total) => format!(
            "{} {} {}",
            format_gb(free, lang),
            lang.pick("free of", "libres sur"),
            format_gb(total, lang)
        ),
        None => format!("{} {}", format_gb(free, lang), lang.pick("free", "libres")),
    };

    let (status, note) = if free >= 40.0 {
        (
            Status::Ok,
            lang.pick(
                "40 GB free or more is enough to keep Windows beside DionysOS.",
                "40 Go libres ou plus suffisent pour garder Windows à côté de DionysOS.",
            ),
        )
    } else {
        (
            Status::Warn,
            lang.pick(
                "40 GB free is recommended to keep Windows beside DionysOS.",
                "40 Go libres sont recommandés pour garder Windows à côté de DionysOS.",
            ),
        )
    };

    CheckItem {
        id: "disk",
        label,
        value,
        note: note.to_string(),
        status,
    }
}

fn check_bitlocker(bitlocker: Option<BitLocker>, lang: Lang) -> CheckItem {
    let label = "BitLocker".to_string();
    let Some(state) = bitlocker else {
        return CheckItem {
            id: "bitlocker",
            label,
            value: unknown_word(lang).to_string(),
            note: lang.pick("Not known.", "Inconnu.").to_string(),
            status: Status::Unknown,
        };
    };

    let value = match state {
        BitLocker::On => lang.pick("On", "Actif"),
        BitLocker::Off => lang.pick("Off", "Désactivé"),
        BitLocker::Encrypting => lang.pick("Encrypting", "Chiffrement en cours"),
        BitLocker::Decrypting => lang.pick("Decrypting", "Déchiffrement en cours"),
        BitLocker::Suspended => lang.pick("Suspended", "Suspendu"),
        BitLocker::Locked => lang.pick("Locked", "Verrouillé"),
    };

    if state.needs_recovery_key() {
        CheckItem {
            id: "bitlocker",
            label,
            value: value.to_string(),
            note: lang
                .pick(
                    "BitLocker is on: write down the recovery key before anything.",
                    "BitLocker est actif : notez la clé de récupération avant toute chose.",
                )
                .to_string(),
            status: Status::Warn,
        }
    } else {
        CheckItem {
            id: "bitlocker",
            label,
            value: value.to_string(),
            note: lang
                .pick("BitLocker is off.", "BitLocker est désactivé.")
                .to_string(),
            status: Status::Ok,
        }
    }
}

fn check_firmware(firmware: Option<Firmware>, lang: Lang) -> CheckItem {
    let label = lang.pick("Startup mode", "Mode de démarrage").to_string();
    match firmware {
        Some(Firmware::Uefi) => CheckItem {
            id: "firmware",
            label,
            value: "UEFI".to_string(),
            note: lang
                .pick(
                    "UEFI startup is supported.",
                    "Le démarrage UEFI est pris en charge.",
                )
                .to_string(),
            status: Status::Ok,
        },
        Some(Firmware::Bios) => CheckItem {
            id: "firmware",
            label,
            value: "BIOS".to_string(),
            note: lang
                .pick(
                    "BIOS without UEFI: not supported.",
                    "BIOS sans UEFI : non pris en charge.",
                )
                .to_string(),
            status: Status::Fail,
        },
        None => CheckItem {
            id: "firmware",
            label,
            value: unknown_word(lang).to_string(),
            note: lang.pick("Not known.", "Inconnu.").to_string(),
            status: Status::Unknown,
        },
    }
}

fn unknown_word(lang: Lang) -> &'static str {
    lang.pick("Not known", "Inconnu")
}

fn format_gb(value: f64, lang: Lang) -> String {
    let num = if (value - value.round()).abs() < 0.05 {
        format!("{:.0}", value.round())
    } else {
        let formatted = format!("{value:.1}");
        if lang == Lang::Fr {
            formatted.replace('.', ",")
        } else {
            formatted
        }
    };
    let unit = lang.pick("GB", "Go");
    format!("{num} {unit}")
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn status_icon(status: Status) -> &'static str {
    match status {
        Status::Ok => {
            r#"<svg class="icon" viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><circle cx="10" cy="10" r="8.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M6.2 10.3l2.5 2.5 5.1-5.4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>"#
        }
        Status::Warn => {
            r#"<svg class="icon" viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><path d="M10 2.5l8 14.5H2L10 2.5z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M10 7.6v4.4M10 14.3h.01" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>"#
        }
        Status::Fail => {
            r#"<svg class="icon" viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><circle cx="10" cy="10" r="8.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M7 7l6 6M13 7l-6 6" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>"#
        }
        Status::Unknown => {
            r#"<svg class="icon" viewBox="0 0 20 20" width="18" height="18" aria-hidden="true"><circle cx="10" cy="10" r="8.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M7.8 7.6a2.3 2.3 0 113.4 2c-.9.5-1.2 1-1.2 2M10 14.2h.01" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>"#
        }
    }
}

struct AppRow {
    name: String,
    publisher: Option<String>,
    detail: Option<String>,
    web_url: Option<String>,
    is_later: bool,
}

pub fn render_html(scan: &ScanResult, table: &[AppEntry]) -> String {
    let lang = Lang::from_windows_lang(scan.pc.lang.as_deref());
    let eval = evaluate_pc(&scan.pc, lang);

    let mut same_apps = Vec::new();
    let mut instead_apps = Vec::new();
    let mut web_apps = Vec::new();
    let mut no_apps = Vec::new();
    let mut unknown_apps = Vec::new();

    for app in &scan.apps {
        match match_app(table, &app.name, app.publisher.as_deref()) {
            Some(m) => {
                let row = AppRow {
                    name: app.name.clone(),
                    publisher: app.publisher.clone(),
                    detail: m.replacement.map(str::to_string),
                    web_url: m
                        .target
                        .filter(|url| url.starts_with("https://"))
                        .map(str::to_string),
                    is_later: m.verdict == Verdict::Later,
                };
                match m.verdict {
                    Verdict::Same => same_apps.push(row),
                    Verdict::Instead => instead_apps.push(row),
                    Verdict::Web => web_apps.push(row),
                    Verdict::No | Verdict::Later => no_apps.push(row),
                }
            }
            None => unknown_apps.push(AppRow {
                name: app.name.clone(),
                publisher: app.publisher.clone(),
                detail: None,
                web_url: None,
                is_later: false,
            }),
        }
    }

    sort_rows(&mut same_apps);
    sort_rows(&mut instead_apps);
    sort_rows(&mut web_apps);
    sort_rows(&mut no_apps);
    sort_rows(&mut unknown_apps);

    let mut html = String::with_capacity(8192);
    let _ = write!(
        html,
        r#"<!doctype html>
<html lang="{}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{}</title>
<style>{}</style>
</head>
<body>
<main class="page">
<header class="top">
  <p class="eyebrow">Argo &middot; DionysOS</p>
  <h1>{}</h1>
</header>
<section class="verdict {}" aria-label="{}">
  <span class="verdict-icon">{}</span>
  <p>{}</p>
</section>
<section class="block" aria-labelledby="pc-heading">
  <h2 id="pc-heading">{}</h2>
  <ul class="checks">
"#,
        lang.code(),
        escape_html(lang.pick("Argo - DionysOS check", "Argo - Vérification DionysOS")),
        CSS,
        escape_html(lang.pick("Is this PC ready?", "Ce PC est-il prêt ?")),
        eval.overall.css_class(),
        escape_html(lang.pick("Overall verdict", "Verdict général")),
        status_icon(eval.overall),
        &eval.verdict_sentence,
        escape_html(lang.pick("PC checks", "Vérifications du PC")),
    );

    for check in &eval.checks {
        let _ = write!(
            html,
            r#"    <li class="check {}">
      <span class="check-icon">{}</span>
      <div class="check-body">
        <div class="check-row"><span class="check-label">{}</span><span class="check-value">{}</span></div>
        <p class="check-note">{}</p>
      </div>
    </li>
"#,
            check.status.css_class(),
            status_icon(check.status),
            escape_html(&check.label),
            escape_html(&check.value),
            &check.note,
        );
    }

    html.push_str("  </ul>\n");
    write_pc_details(&mut html, &scan.pc, lang);
    html.push_str("</section>\n");

    let _ = write!(
        html,
        "<section class=\"block\" aria-labelledby=\"apps-heading\">\n  <h2 id=\"apps-heading\">{}</h2>\n",
        escape_html(lang.pick("Your apps", "Vos programmes"))
    );

    write_app_group(
        &mut html,
        "group-same",
        "ok",
        lang.pick("Works here", "Marche ici"),
        &same_apps,
        AppGroupKind::Same,
        lang,
    );
    write_app_group(
        &mut html,
        "group-instead",
        "accent",
        lang.pick(
            "Another app does the same",
            "Un autre programme fait pareil",
        ),
        &instead_apps,
        AppGroupKind::Instead,
        lang,
    );
    write_app_group(
        &mut html,
        "group-web",
        "accent",
        lang.pick("In the browser", "Dans le navigateur"),
        &web_apps,
        AppGroupKind::Web,
        lang,
    );
    write_app_group(
        &mut html,
        "group-no",
        "fail",
        lang.pick("Does not work here", "Ne marche pas ici"),
        &no_apps,
        AppGroupKind::No,
        lang,
    );

    let _ = write!(
        html,
        r#"  <details class="unknown-apps">
    <summary><span class="summary-title"><svg class="chevron" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M6 3.5L10.5 8 6 12.5" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg><span>{}</span></span><span class="count">{}</span></summary>
    <p class="unknown-note">{}</p>
"#,
        lang.pick("Not known yet", "Pas encore vérifié"),
        unknown_apps.len(),
        lang.pick(
            "Nobody checked these programs yet.",
            "Personne n'a encore vérifié ces programmes.",
        ),
    );
    if unknown_apps.is_empty() {
        let _ = writeln!(
            html,
            r#"    <p class="empty">{}</p>"#,
            escape_html(lang.pick("None.", "Aucun."))
        );
    } else {
        html.push_str("    <ul class=\"app-list\">\n");
        for row in &unknown_apps {
            let pub_html = match &row.publisher {
                Some(p) => format!(r#" <span class="app-meta">{}</span>"#, escape_html(p)),
                None => String::new(),
            };
            let _ = writeln!(
                html,
                "      <li><span class=\"app-name\">{}</span>{}</li>",
                escape_html(&row.name),
                pub_html
            );
        }
        html.push_str("    </ul>\n");
    }
    html.push_str("  </details>\n</section>\n");

    let _ = write!(
        html,
        r#"<footer class="foot">
  <p>{}</p>
</footer>
</main>
</body>
</html>
"#,
        lang.pick(
            "Nothing was changed on this PC and nothing was sent.",
            "Rien n'a été modifié sur ce PC et rien n'a été envoyé.",
        )
    );

    html
}

fn sort_rows(rows: &mut [AppRow]) {
    rows.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn write_pc_details(html: &mut String, pc: &PcInfo, lang: Lang) {
    let wifi_display = match pc.wifi.as_deref() {
        Some(w) if w.eq_ignore_ascii_case("none") => {
            lang.pick("None found", "Aucun détecté").to_string()
        }
        Some(w) => w.to_string(),
        None => unknown_word(lang).to_string(),
    };
    let battery_display = match pc.battery {
        Some(true) => lang.pick("Yes", "Oui"),
        Some(false) => lang.pick("No", "Non"),
        None => unknown_word(lang),
    };

    let details = [
        (
            "Windows",
            pc.windows.as_deref().unwrap_or_else(|| unknown_word(lang)),
        ),
        (
            lang.pick("Processor", "Processeur"),
            pc.cpu.as_deref().unwrap_or_else(|| unknown_word(lang)),
        ),
        (
            lang.pick("Graphics", "Carte graphique"),
            pc.gpu.as_deref().unwrap_or_else(|| unknown_word(lang)),
        ),
        ("Wi-Fi", wifi_display.as_str()),
        (lang.pick("Battery", "Batterie"), battery_display),
    ];

    html.push_str("  <dl class=\"details\">\n");
    for (k, v) in details {
        let _ = write!(
            html,
            "    <div class=\"detail-row\"><dt>{}</dt><dd>{}</dd></div>\n",
            escape_html(k),
            escape_html(v)
        );
    }
    html.push_str("  </dl>\n");
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppGroupKind {
    Same,
    Instead,
    Web,
    No,
}

fn write_app_group(
    html: &mut String,
    id: &str,
    tone: &str,
    title: &str,
    rows: &[AppRow],
    kind: AppGroupKind,
    lang: Lang,
) {
    let _ = write!(
        html,
        r#"  <section class="app-group {}" aria-labelledby="{}">
    <h3 id="{}"><span>{}</span><span class="count">{}</span></h3>
"#,
        tone,
        id,
        id,
        escape_html(title),
        rows.len()
    );

    if rows.is_empty() {
        let _ = writeln!(
            html,
            r#"    <p class="empty">{}</p>"#,
            escape_html(lang.pick("None.", "Aucun."))
        );
        html.push_str("  </section>\n");
        return;
    }

    html.push_str("    <ul class=\"app-list\">\n");
    for row in rows {
        let meta = match kind {
            AppGroupKind::Same => match &row.detail {
                Some(alt) if !alt.eq_ignore_ascii_case(&row.name) => {
                    format!(
                        r#"<span class="app-meta">{} {}</span>"#,
                        escape_html(lang.pick("Use", "Avec")),
                        escape_html(alt)
                    )
                }
                _ => String::new(),
            },
            AppGroupKind::Instead => match &row.detail {
                Some(alt) => format!(
                    r#"<span class="app-meta">{} {}</span>"#,
                    escape_html(lang.pick("Use", "Remplacé par")),
                    escape_html(alt)
                ),
                None => String::new(),
            },
            AppGroupKind::Web => match &row.web_url {
                Some(url) => {
                    let display = url.strip_prefix("https://").unwrap_or(url);
                    format!(
                        r#"<a class="app-link" href="{}" rel="noopener noreferrer">{}</a>"#,
                        escape_html(url),
                        escape_html(display)
                    )
                }
                None => String::new(),
            },
            AppGroupKind::No => {
                if row.is_later {
                    format!(
                        r#"<span class="badge">{}</span>"#,
                        escape_html(lang.pick("Not yet", "Pas encore"))
                    )
                } else {
                    String::new()
                }
            }
        };

        let _ = writeln!(
            html,
            r#"      <li><span class="app-name">{}</span>{}</li>"#,
            escape_html(&row.name),
            meta
        );
    }
    html.push_str("    </ul>\n  </section>\n");
}

const CSS: &str = r#"
:root {
  --bg: #f5f6f8;
  --surface: #ffffff;
  --border: #d6dbe2;
  --ink: #161b22;
  --muted: #4e5968;
  --accent: #1d4f91;
  --ok: #1b6e44;
  --ok-bg: #eef6f1;
  --warn: #945400;
  --warn-bg: #fbf4e8;
  --fail: #a62626;
  --fail-bg: #fbeeee;
  --unknown: #4e5968;
  --unknown-bg: #eceff3;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #11151b;
    --surface: #191f28;
    --border: #2d3644;
    --ink: #e6ebf2;
    --muted: #9aa6b8;
    --accent: #6b9fe4;
    --ok: #4fc084;
    --ok-bg: #16261f;
    --warn: #e5a44c;
    --warn-bg: #292115;
    --fail: #ef7373;
    --fail-bg: #2a1919;
    --unknown: #9aa6b8;
    --unknown-bg: #202733;
  }
}
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 16px;
  line-height: 1.5;
  background: var(--bg);
  color: var(--ink);
}
.page {
  max-width: 720px;
  margin: 0 auto;
  padding: 24px 16px 40px;
}
.top { margin-bottom: 16px; }
.eyebrow {
  margin: 0 0 4px;
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0.04em;
  color: var(--accent);
}
h1 {
  margin: 0;
  font-size: 28px;
  line-height: 1.2;
  font-weight: 700;
}
h2 {
  margin: 0 0 12px;
  font-size: 18px;
  line-height: 1.3;
  font-weight: 700;
}
h3 {
  margin: 0;
  padding: 10px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 15px;
  font-weight: 600;
  border-bottom: 1px solid var(--border);
}
.verdict {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 16px;
  margin-bottom: 24px;
  border: 1px solid var(--border);
  border-left-width: 4px;
  border-radius: 6px;
  background: var(--surface);
}
.verdict p { margin: 0; font-size: 17px; font-weight: 600; }
.verdict-icon, .check-icon { display: inline-flex; flex-shrink: 0; margin-top: 2px; }
.verdict.ok { border-left-color: var(--ok); background: var(--ok-bg); }
.verdict.ok .verdict-icon { color: var(--ok); }
.verdict.warn { border-left-color: var(--warn); background: var(--warn-bg); }
.verdict.warn .verdict-icon { color: var(--warn); }
.verdict.fail { border-left-color: var(--fail); background: var(--fail-bg); }
.verdict.fail .verdict-icon { color: var(--fail); }
.verdict.unknown { border-left-color: var(--unknown); background: var(--unknown-bg); }
.verdict.unknown .verdict-icon { color: var(--unknown); }
.block { margin-bottom: 28px; }
.checks {
  list-style: none;
  margin: 0 0 12px;
  padding: 0;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
}
.check {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 12px 14px;
  border-top: 1px solid var(--border);
}
.check:first-child { border-top: 0; }
.check.ok .check-icon { color: var(--ok); }
.check.warn .check-icon { color: var(--warn); }
.check.fail .check-icon { color: var(--fail); }
.check.unknown .check-icon { color: var(--unknown); }
.check-body { flex: 1; min-width: 0; }
.check-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 4px 12px;
}
.check-label { font-weight: 600; }
.check-value { color: var(--muted); font-size: 14px; overflow-wrap: anywhere; }
.check-note { margin: 2px 0 0; font-size: 14px; color: var(--muted); }
.details {
  margin: 0;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
}
.detail-row {
  display: grid;
  grid-template-columns: 140px 1fr;
  gap: 4px 12px;
  padding: 8px 14px;
  border-top: 1px solid var(--border);
  font-size: 14px;
}
.detail-row:first-child { border-top: 0; }
.detail-row dt { color: var(--muted); font-weight: 500; }
.detail-row dd { margin: 0; overflow-wrap: anywhere; }
.app-group {
  margin-bottom: 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-left-width: 3px;
  border-radius: 6px;
}
.app-group.ok { border-left-color: var(--ok); }
.app-group.accent { border-left-color: var(--accent); }
.app-group.fail { border-left-color: var(--fail); }
.count {
  font-size: 13px;
  font-weight: 600;
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.app-list { list-style: none; margin: 0; padding: 0; }
.app-list li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 4px 12px;
  padding: 8px 14px;
  border-top: 1px solid var(--border);
  font-size: 15px;
}
.app-list li:first-child { border-top: 0; }
.app-name { overflow-wrap: anywhere; }
.app-meta { font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
.app-link { font-size: 13px; color: var(--accent); text-decoration: underline; overflow-wrap: anywhere; }
.badge {
  font-size: 12px;
  font-weight: 600;
  color: var(--warn);
  background: var(--warn-bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 1px 6px;
}
.empty { margin: 0; padding: 10px 14px; font-size: 14px; color: var(--muted); }
.unknown-apps {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
}
.unknown-apps summary {
  cursor: pointer;
  padding: 10px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 15px;
  font-weight: 600;
  list-style: none;
}
.unknown-apps summary::-webkit-details-marker { display: none; }
.summary-title { display: inline-flex; align-items: center; gap: 6px; }
.chevron { color: var(--muted); transition: transform 0.15s ease; }
.unknown-apps[open] .chevron { transform: rotate(90deg); }
.unknown-apps[open] summary { border-bottom: 1px solid var(--border); }
.unknown-note { margin: 0; padding: 10px 14px 4px; font-size: 14px; color: var(--muted); }
.foot {
  margin-top: 28px;
  padding-top: 14px;
  border-top: 1px solid var(--border);
  font-size: 14px;
  color: var(--muted);
}
.foot p { margin: 0; }
@media (max-width: 480px) {
  .page { padding: 16px 12px 32px; }
  h1 { font-size: 24px; }
  .detail-row { grid-template-columns: 1fr; }
}
@media print {
  :root {
    --bg: #ffffff;
    --surface: #ffffff;
    --border: #c8cdd4;
    --ink: #000000;
    --muted: #333333;
    --accent: #1d4f91;
    --ok: #1b6e44;
    --ok-bg: #ffffff;
    --warn: #945400;
    --warn-bg: #ffffff;
    --fail: #a62626;
    --fail-bg: #ffffff;
    --unknown: #333333;
    --unknown-bg: #ffffff;
  }
  .page { max-width: none; padding: 0; }
  .verdict, .checks, .details, .app-group, .unknown-apps { break-inside: avoid; }
  .app-link { color: #000000; text-decoration: none; }
}
"#;
