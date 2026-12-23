<img src="https://raw.githubusercontent.com/DionysOS-EU/branding/main/icons/argo.png" width="96" alt="">

# Argo

**Is this PC ready for [DionysOS](https://github.com/DionysOS-EU/DionysOS)?** Argo runs on Windows, before the change. It checks the PC, looks at the installed programs, and says for each one what to use afterwards.

It writes one page, in French or English, and opens it in the browser. Nothing is sent.

State: first version. Each change is built and run on the Windows machines of GitHub Actions. It has not been tried on a home PC yet, and there is no download.

## What it reads

Argo embeds a read-only PowerShell script (`src/scan.ps1`) and runs it with:

`powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -`

It reads:

- Windows display language (`Get-UICulture`, fallback `Get-Culture`)
- Windows edition and version (`Win32_OperatingSystem`)
- Processor name and architecture (`Win32_Processor`, fallback `OSArchitecture`)
- Memory size (`Win32_ComputerSystem`)
- Free space and total size of `C:` (`Win32_LogicalDisk`)
- Firmware type (`UEFI` or `BIOS`) via `firmware_type`, `PEFirmwareType`, `SecureBoot\State`, or `Confirm-SecureBootUEFI` when readable without administrator rights
- BitLocker status of `C:` without administrator rights via `Shell.Application` (`System.Volume.BitLockerProtection`)
- Wi-Fi adapter names (`Get-NetAdapter`, fallback `Win32_NetworkAdapter`)
- Graphics adapter names (`Win32_VideoController`)
- Battery presence (`Win32_Battery`)
- Installed programs from the three Uninstall registry keys (`HKLM`, `HKLM\...\WOW6432Node`, `HKCU`), skipping system components, updates, and duplicates
- Store apps from `Get-AppxPackage`, skipping frameworks and resource packages

Each part runs in its own `try` block: if a value cannot be read, it is left out and shown as not known.

## What it never does

- Never modifies files, settings, registry keys, or installed apps (it only writes `Argo.html` in the temporary folder, or the path passed to `--out`).
- Never asks for administrator rights.
- Never sends data over the network and has no telemetry.
- Never guesses an unknown value.
- Never promises that every program works on DionysOS.

## Usage

On Windows, run `argo.exe`. It scans the PC, writes `Argo.html` to the temporary folder, and opens it with `cmd /C start`.

To test with a saved scan on any system:

```sh
cargo run -- --from tests/good.tsv --out target/good.html
```

Passing `--out FILE` skips opening the browser.

## Build for Windows

Argo uses only the Rust standard library (no external crates, no `unsafe`).

```sh
cargo build --release --target x86_64-pc-windows-gnu
```

## License

EUPL-1.2
