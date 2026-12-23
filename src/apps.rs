const APPS_TSV: &str = include_str!("../data/apps.tsv");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Same,
    Instead,
    Web,
    Later,
    No,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEntry {
    pub aliases: Vec<Vec<String>>,
    pub verdict: Verdict,
    pub replacement: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMatch<'a> {
    pub app_name: &'a str,
    pub verdict: Verdict,
    pub replacement: Option<&'a str>,
    pub target: Option<&'a str>,
}

const KNOWN_VENDOR_PREFIXES: &[&[&str]] = &[
    &["microsoft", "corporation"],
    &["microsoft"],
    &["ms"],
    &["adobe", "systems"],
    &["adobe"],
    &["google"],
    &["videolan"],
    &["meta"],
    &["bytedance"],
    &["valve"],
    &["electronic", "arts"],
    &["epic", "games"],
    &["riot", "games"],
    &["rockstar", "games"],
    &["amazon"],
];

const PUBLISHER_LEGAL_SUFFIXES: &[&str] = &[
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "gmbh",
    "sas",
    "sa",
    "ab",
    "bv",
    "co",
    "limited",
    "technologies",
    "software",
    "studios",
    "studio",
    "foundation",
];

const BENIGN_SUFFIXES: &[&str] = &[
    "media",
    "player",
    "desktop",
    "workplace",
    "classic",
    "new",
    "work",
    "or",
    "school",
    "home",
    "student",
    "famille",
    "etudiant",
    "et",
    "and",
    "family",
    "business",
    "pro",
    "professional",
    "professionnel",
    "plus",
    "standard",
    "enterprise",
    "entreprise",
    "apps",
    "for",
    "pour",
    "ltsc",
    "cc",
    "free",
    "launcher",
    "client",
    "app",
    "lang",
    "pack",
    "mui",
    "update",
    "365",
];

const LOCALE_PAIRS: &[(&str, &str)] = &[
    ("en", "us"),
    ("en", "gb"),
    ("fr", "fr"),
    ("fr", "be"),
    ("fr", "ca"),
    ("fr", "ch"),
    ("de", "de"),
    ("es", "es"),
    ("it", "it"),
    ("nl", "nl"),
    ("pl", "pl"),
    ("pt", "br"),
    ("pt", "pt"),
];

pub fn load_table() -> Vec<AppEntry> {
    parse_table(APPS_TSV)
}

pub fn parse_table(tsv: &str) -> Vec<AppEntry> {
    let mut entries = Vec::new();
    for raw_line in tsv.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut cols = line.splitn(4, '\t');
        let raw_aliases = match cols.next() {
            Some(v) => v,
            None => continue,
        };
        let raw_verdict = match cols.next() {
            Some(v) => v.trim(),
            None => continue,
        };
        let verdict = match raw_verdict {
            "same" => Verdict::Same,
            "instead" => Verdict::Instead,
            "web" => Verdict::Web,
            "later" => Verdict::Later,
            "no" => Verdict::No,
            _ => continue,
        };
        let replacement = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let target = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let aliases: Vec<Vec<String>> = raw_aliases
            .split('|')
            .map(normalize_tokens)
            .filter(|tokens| !tokens.is_empty())
            .collect();
        if aliases.is_empty() {
            continue;
        }

        entries.push(AppEntry {
            aliases,
            verdict,
            replacement,
            target,
        });
    }
    entries
}

pub fn match_app<'a>(
    entries: &'a [AppEntry],
    name: &'a str,
    publisher: Option<&str>,
) -> Option<AppMatch<'a>> {
    let base = normalize_tokens(name);
    if base.is_empty() {
        return None;
    }

    let mut candidates = Vec::with_capacity(3);
    candidates.push(base.clone());

    if let Some(pub_name) = publisher {
        if let Some(stripped) = strip_publisher_prefix(&base, pub_name) {
            if !candidates.contains(&stripped) {
                candidates.push(stripped);
            }
        }
    }

    for prefix in KNOWN_VENDOR_PREFIXES {
        if base.len() > prefix.len()
            && base
                .iter()
                .zip(prefix.iter())
                .all(|(tok, pre)| tok.as_str() == *pre)
        {
            let stripped = base[prefix.len()..].to_vec();
            if !candidates.contains(&stripped) {
                candidates.push(stripped);
            }
        }
    }

    let mut best_exact: Option<(usize, &AppEntry)> = None;
    let mut best_prefix: Option<(usize, &AppEntry)> = None;

    for candidate in &candidates {
        for entry in entries {
            for alias in &entry.aliases {
                if candidate == alias {
                    let score = alias.len();
                    if best_exact.is_none_or(|(best, _)| score > best) {
                        best_exact = Some((score, entry));
                    }
                } else if is_benign_prefix_match(candidate, alias) {
                    let score = alias.len();
                    if best_prefix.is_none_or(|(best, _)| score > best) {
                        best_prefix = Some((score, entry));
                    }
                }
            }
        }
    }

    let (_, entry) = best_exact.or(best_prefix)?;
    Some(AppMatch {
        app_name: name,
        verdict: entry.verdict,
        replacement: entry.replacement.as_deref(),
        target: entry.target.as_deref(),
    })
}

fn is_benign_prefix_match(candidate: &[String], alias: &[String]) -> bool {
    if candidate.len() <= alias.len() {
        return false;
    }
    if &candidate[..alias.len()] != alias {
        return false;
    }
    let rest = &candidate[alias.len()..];
    // Reject non-edition suffixes like "Paint 3D" or "Edge WebView2 Runtime".
    rest.iter().all(|tok| is_benign_suffix(tok, alias))
}

fn is_benign_suffix(token: &str, alias: &[String]) -> bool {
    if BENIGN_SUFFIXES.contains(&token) {
        return true;
    }
    // Allow 2-digit seasonal editions (e.g. "FIFA 23", "EA Sports FC 25").
    if matches!(alias.last().map(String::as_str), Some("fifa" | "fc"))
        && token.len() == 2
        && token.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn strip_publisher_prefix(tokens: &[String], publisher: &str) -> Option<Vec<String>> {
    let mut pub_tokens = normalize_tokens(publisher);
    while let Some(last) = pub_tokens.last() {
        if PUBLISHER_LEGAL_SUFFIXES.contains(&last.as_str()) {
            pub_tokens.pop();
        } else {
            break;
        }
    }
    if pub_tokens.is_empty() || tokens.len() <= pub_tokens.len() {
        return None;
    }
    if tokens[..pub_tokens.len()] == pub_tokens[..] {
        Some(tokens[pub_tokens.len()..].to_vec())
    } else {
        None
    }
}

pub fn normalize_tokens(input: &str) -> Vec<String> {
    let folded = fold_ascii_lowercase(input);
    let raw = split_tokens(&folded);
    strip_noise_tokens(raw)
}

fn split_tokens(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();

    for (i, &ch) in chars.iter().enumerate() {
        let keep_dot = ch == '.'
            && i > 0
            && i + 1 < chars.len()
            && chars[i - 1].is_ascii_alphanumeric()
            && chars[i + 1].is_ascii_alphanumeric();
        let keep_plus = ch == '+' && !current.is_empty();

        if ch.is_ascii_alphanumeric() || keep_dot || keep_plus {
            current.push(ch);
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    tokens
}

fn strip_noise_tokens(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;

    while i < raw.len() {
        let tok = raw[i].as_str();
        let next = raw.get(i + 1).map(String::as_str);

        if matches!(tok, "64" | "32") && next == Some("bit") {
            i += 2;
            continue;
        }
        if matches!(tok, "version" | "ver" | "build" | "rev")
            && next.is_some_and(is_number_or_version)
        {
            i += 2;
            continue;
        }
        if is_arch_token(tok) || is_version_token(tok) {
            i += 1;
            continue;
        }

        out.push(raw[i].clone());
        i += 1;
    }

    while out.len() >= 2 {
        let a = out[out.len() - 2].as_str();
        let b = out[out.len() - 1].as_str();
        if LOCALE_PAIRS.contains(&(a, b)) {
            out.truncate(out.len() - 2);
        } else {
            break;
        }
    }

    out
}

fn is_arch_token(tok: &str) -> bool {
    matches!(
        tok,
        "x64" | "x86" | "amd64" | "arm64" | "win64" | "win32" | "64bit" | "32bit" | "bit"
    )
}

fn is_number_or_version(tok: &str) -> bool {
    is_version_token(tok) || (!tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()))
}

fn is_version_token(tok: &str) -> bool {
    // Strip dotted versions ("3.0.21"), v-prefixed numbers ("v2"), and years ("2024").
    let without_v = tok.strip_prefix('v').unwrap_or(tok);
    if tok.starts_with('v')
        && tok.len() > 1
        && without_v
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit())
    {
        return without_v
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.' || b.is_ascii_lowercase());
    }

    if without_v.contains('.') {
        let mut parts = without_v.split('.');
        let first_ok = parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        let rest_ok = parts.all(|p| {
            !p.is_empty()
                && p.bytes()
                    .take_while(|b| b.is_ascii_digit())
                    .count()
                    > 0
                && p.bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        });
        return first_ok && rest_ok;
    }

    if tok.len() == 4 && tok.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(year) = tok.parse::<u16>() {
            return (1990..=2099).contains(&year);
        }
    }

    false
}

fn fold_ascii_lowercase(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            'a'..='z' | '0'..='9' | '.' | '+' => out.push(ch),
            'A'..='Z' => out.push(ch.to_ascii_lowercase()),
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'À' | 'Á' | 'Â' | 'Ã' | 'Ä' | 'Å' => {
                out.push('a')
            }
            'ç' | 'Ç' => out.push('c'),
            'è' | 'é' | 'ê' | 'ë' | 'È' | 'É' | 'Ê' | 'Ë' => out.push('e'),
            'ì' | 'í' | 'î' | 'ï' | 'Ì' | 'Í' | 'Î' | 'Ï' => out.push('i'),
            'ñ' | 'Ñ' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'Ò' | 'Ó' | 'Ô' | 'Õ' | 'Ö' | 'Ø' => {
                out.push('o')
            }
            'ù' | 'ú' | 'û' | 'ü' | 'Ù' | 'Ú' | 'Û' | 'Ü' => out.push('u'),
            'ý' | 'ÿ' | 'Ý' | 'Ÿ' => out.push('y'),
            'æ' | 'Æ' => out.push_str("ae"),
            'œ' | 'Œ' => out.push_str("oe"),
            'ß' => out.push_str("ss"),
            _ => out.push(' '),
        }
    }
    out
}
