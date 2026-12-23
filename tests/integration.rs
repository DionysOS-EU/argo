use std::fs;
use std::process::Command;

use argo::apps::{load_table, match_app, Verdict};
use argo::report::{escape_html, evaluate_pc, render_html, Lang, Status};
use argo::scan::{parse_scan, BitLocker, Firmware, InstalledApp, PcInfo, ScanResult, SCAN_SCRIPT};

const GOOD_TSV: &str = include_str!("good.tsv");
const OLD_TSV: &str = include_str!("old.tsv");

#[test]
fn scan_script_is_embedded_and_ascii() {
    assert!(!SCAN_SCRIPT.is_empty());
    assert!(
        SCAN_SCRIPT.is_ascii(),
        "scan.ps1 must stay ASCII for Windows PowerShell 5.1 stdin"
    );
    assert!(SCAN_SCRIPT.contains("System.Volume.BitLockerProtection"));
    assert!(SCAN_SCRIPT.contains("Get-AppxPackage"));
}

#[test]
fn parse_good_and_old_fixtures() {
    let good = parse_scan(GOOD_TSV);
    assert_eq!(good.pc.lang.as_deref(), Some("en-US"));
    assert_eq!(good.pc.arch.as_deref(), Some("AMD64"));
    assert_eq!(good.pc.ram_mb, Some(16384));
    assert_eq!(good.pc.free_gb, Some(180.0));
    assert_eq!(good.pc.disk_gb, Some(512.0));
    assert_eq!(good.pc.firmware, Some(Firmware::Uefi));
    assert_eq!(good.pc.bitlocker, Some(BitLocker::Off));
    assert_eq!(good.pc.battery, Some(true));
    assert_eq!(good.apps.len(), 18);

    let old = parse_scan(OLD_TSV);
    assert_eq!(old.pc.lang.as_deref(), Some("fr-FR"));
    assert_eq!(old.pc.arch.as_deref(), Some("ARM64"));
    assert_eq!(old.pc.ram_mb, Some(3072));
    assert_eq!(old.pc.free_gb, Some(18.0));
    assert_eq!(old.pc.firmware, Some(Firmware::Bios));
    assert_eq!(old.pc.bitlocker, Some(BitLocker::On));
    assert_eq!(old.pc.wifi, None);
    assert_eq!(old.pc.battery, Some(false));
}

#[test]
fn parser_handles_bom_duplicates_and_unknown_values() {
    let raw = "\u{feff}pc\tram_mb\tnotanumber\r\n\
               pc\tfree_gb\t42,5\r\n\
               pc\tbitlocker\t5\r\n\
               pc\tfirmware\tmaybe\r\n\
               pc\tbattery\tunknown\r\n\
               malformed line\r\n\
               app\tDiscord\t\r\n\
               app\tdiscord\tDiscord Inc.\r\n\
               app\t\tEmpty Name\r\n";

    let parsed = parse_scan(raw);
    assert_eq!(parsed.pc.ram_mb, None);
    assert_eq!(parsed.pc.free_gb, Some(42.5));
    assert_eq!(parsed.pc.bitlocker, Some(BitLocker::Suspended));
    assert_eq!(parsed.pc.firmware, None);
    assert_eq!(parsed.pc.battery, None);
    assert_eq!(parsed.apps.len(), 1);
    assert_eq!(parsed.apps[0].name, "Discord");
    assert_eq!(parsed.apps[0].publisher.as_deref(), Some("Discord Inc."));
}

#[test]
fn exact_group_of_at_least_ten_apps() {
    let table = load_table();
    let cases = [
        ("Google Chrome 131.0.6778.140", Some("Google LLC"), Some(Verdict::Same)),
        ("Discord", Some("Discord Inc."), Some(Verdict::Same)),
        ("Steam", Some("Valve Corporation"), Some(Verdict::Same)),
        ("VLC media player 3.0.21", Some("VideoLAN"), Some(Verdict::Same)),
        ("Épic Games Launcher", Some("Epic Games"), Some(Verdict::Same)),
        ("Roblox Player", Some("Roblox Corporation"), Some(Verdict::Same)),
        ("Word", Some("Microsoft Corporation"), Some(Verdict::Instead)),
        ("Adobe Photoshop 2024", Some("Adobe Inc."), Some(Verdict::Instead)),
        ("Microsoft Edge", Some("Microsoft Corporation"), Some(Verdict::Instead)),
        ("Pàint", Some("Microsoft Corporation"), Some(Verdict::Instead)),
        ("Microsoft Office Famille et Étudiant 2021", Some("Microsoft Corporation"), Some(Verdict::Instead)),
        ("Microsoft Teams", Some("Microsoft Corporation"), Some(Verdict::Web)),
        ("WhatsApp", Some("WhatsApp Inc."), Some(Verdict::Web)),
        ("Disney+", Some("Disney"), Some(Verdict::Web)),
        ("Fortnite", Some("Epic Games"), Some(Verdict::Later)),
        ("Valorant", Some("Riot Games"), Some(Verdict::No)),
        ("EA Sports FC 25", Some("Electronic Arts"), Some(Verdict::No)),
        ("Acme Photoshop 2025", Some("Acme Inc."), Some(Verdict::Instead)),
        ("Paint.NET", Some("dotPDN LLC"), None),
        ("Paint 3D", Some("Microsoft Corporation"), None),
        ("Microsoft Edge WebView2 Runtime", Some("Microsoft Corporation"), None),
        ("SteamVR", Some("Valve Corporation"), None),
        ("TeamViewer", Some("TeamViewer"), None),
        ("WordPad", None, None),
        ("RustDesk", Some("RustDesk"), None),
        ("WPS Office", Some("Kingsoft"), None),
        ("Battlefield 1", Some("Electronic Arts"), None),
        ("Destiny", Some("Bungie"), None),
    ];

    for (name, publisher, expected) in cases {
        let actual = match_app(&table, name, publisher).map(|m| m.verdict);
        assert_eq!(actual, expected, "unexpected verdict for {name:?}");
    }
}

#[test]
fn pc_rules_cover_pass_warn_fail_and_unknown() {
    let good = parse_scan(GOOD_TSV);
    let eval_good = evaluate_pc(&good.pc, Lang::En);
    assert_eq!(eval_good.overall, Status::Ok);
    assert_eq!(eval_good.checks.len(), 5);
    assert!(eval_good.checks.iter().all(|c| c.status == Status::Ok));

    let old = parse_scan(OLD_TSV);
    let eval_old = evaluate_pc(&old.pc, Lang::Fr);
    assert_eq!(eval_old.overall, Status::Fail);
    let by_id = |id: &str| eval_old.checks.iter().find(|c| c.id == id).unwrap();
    assert_eq!(by_id("arch").status, Status::Fail);
    assert_eq!(by_id("ram").status, Status::Fail);
    assert_eq!(by_id("disk").status, Status::Warn);
    assert_eq!(by_id("bitlocker").status, Status::Warn);
    assert!(by_id("bitlocker").note.contains("clé de récupération"));
    assert_eq!(by_id("firmware").status, Status::Fail);

    let warn_pc = PcInfo {
        arch: Some("x64".to_string()),
        ram_mb: Some(4096),
        free_gb: Some(30.0),
        disk_gb: Some(256.0),
        firmware: Some(Firmware::Uefi),
        bitlocker: Some(BitLocker::On),
        ..PcInfo::default()
    };
    let eval_warn = evaluate_pc(&warn_pc, Lang::En);
    assert_eq!(eval_warn.overall, Status::Warn);
    assert!(eval_warn
        .checks
        .iter()
        .find(|c| c.id == "bitlocker")
        .unwrap()
        .note
        .contains("recovery key"));

    let unknown_eval = evaluate_pc(&PcInfo::default(), Lang::En);
    assert_eq!(unknown_eval.overall, Status::Unknown);
    assert!(unknown_eval.checks.iter().all(|c| c.status == Status::Unknown));
    assert!(unknown_eval.checks.iter().all(|c| c.value == "Not known"));
}

#[test]
fn html_escapes_all_untrusted_scan_values() {
    let payload = r#"<script>alert("x")</script> & 'test'"#;
    let scan = ScanResult {
        pc: PcInfo {
            lang: Some("en-US".to_string()),
            windows: Some(payload.to_string()),
            arch: Some(payload.to_string()),
            cpu: Some(payload.to_string()),
            wifi: Some(payload.to_string()),
            gpu: Some(payload.to_string()),
            ..PcInfo::default()
        },
        apps: vec![InstalledApp {
            name: payload.to_string(),
            publisher: Some(payload.to_string()),
        }],
    };

    let html = render_html(&scan, &load_table());
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<script"));
    assert!(html.contains(&escape_html(payload)));
}

#[test]
fn report_renders_english_and_french_structure() {
    let table = load_table();

    let good_html = render_html(&parse_scan(GOOD_TSV), &table);
    assert!(good_html.contains(r#"<html lang="en">"#));
    assert!(good_html.contains("prefers-color-scheme: dark"));
    assert!(good_html.contains("@media print"));
    assert!(good_html.contains("Works here"));
    assert!(good_html.contains("Another app does the same"));
    assert!(good_html.contains("In the browser"));
    assert!(good_html.contains("Does not work here"));
    assert!(good_html.contains("Not known yet"));
    assert!(good_html.contains("Nobody checked these programs yet."));
    assert!(good_html.contains("Nothing was changed on this PC and nothing was sent."));
    assert!(good_html.contains("Not yet"));
    assert!(!good_html.contains("<script"));

    let pos_same = good_html.find("Works here").unwrap();
    let pos_instead = good_html.find("Another app does the same").unwrap();
    let pos_web = good_html.find("In the browser").unwrap();
    let pos_no = good_html.find("Does not work here").unwrap();
    let pos_unknown = good_html.find("Not known yet").unwrap();
    assert!(pos_same < pos_instead && pos_instead < pos_web && pos_web < pos_no && pos_no < pos_unknown);

    let old_html = render_html(&parse_scan(OLD_TSV), &table);
    assert!(old_html.contains(r#"<html lang="fr">"#));
    assert!(old_html.contains("Marche ici"));
    assert!(old_html.contains("Un autre programme fait pareil"));
    assert!(old_html.contains("Dans le navigateur"));
    assert!(old_html.contains("Ne marche pas ici"));
    assert!(old_html.contains("Pas encore vérifié"));
    assert!(old_html.contains("Rien n'a été modifié sur ce PC et rien n'a été envoyé."));
    assert!(old_html.contains("Inconnu"));
    assert!(old_html.contains("Tom &amp; Jerry Viewer"));
}

#[test]
fn cli_generates_report_from_saved_scan() {
    let out_path = std::env::temp_dir().join(format!("argo-test-{}.html", std::process::id()));
    let _ = fs::remove_file(&out_path);

    let status = Command::new(env!("CARGO_BIN_EXE_argo"))
        .args(["--from", "tests/good.tsv", "--out"])
        .arg(&out_path)
        .status()
        .expect("run argo binary");

    assert!(status.success());
    let html = fs::read_to_string(&out_path).expect("read generated html");
    assert!(html.contains("This PC is ready for DionysOS."));
    assert!(html.contains("Nothing was changed on this PC and nothing was sent."));
    let _ = fs::remove_file(&out_path);
}
