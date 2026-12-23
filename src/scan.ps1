# Read-only Windows inventory script for Argo.
# Kept pure ASCII because Windows PowerShell 5.1 reads stdin using the OEM code page.
# No blank lines inside blocks so `powershell -Command -` parses every statement intact.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
try {
  $utf8 = New-Object System.Text.UTF8Encoding($false)
  [Console]::OutputEncoding = $utf8
  $OutputEncoding = $utf8
} catch {}
function Clean-Field([object]$Value) {
  if ($null -eq $Value) { return '' }
  return ([string]$Value -replace '[\t\r\n]+', ' ').Trim()
}
function Emit-Row([string]$Kind, [object]$First, [object]$Second) {
  $a = Clean-Field $First
  $b = Clean-Field $Second
  if ($a.Length -eq 0) { return }
  [Console]::Out.WriteLine("$Kind`t$a`t$b")
}
try {
  $lang = (Get-UICulture).Name
  if (-not $lang) { $lang = (Get-Culture).Name }
  if ($lang) { Emit-Row 'pc' 'lang' $lang }
} catch {}
try {
  $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
  if ($os.Caption) {
    $win = [string]$os.Caption
    if ($os.Version) { $win = "$win ($($os.Version))" }
    Emit-Row 'pc' 'windows' $win
  }
  if ($os.OSArchitecture) {
    Emit-Row 'pc' 'arch' $os.OSArchitecture
  }
} catch {}
try {
  $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
  if ($cs.TotalPhysicalMemory -gt 0) {
    $ramMb = [math]::Floor([double]$cs.TotalPhysicalMemory / 1MB)
    Emit-Row 'pc' 'ram_mb' $ramMb
  }
} catch {}
try {
  $cpus = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
  $cpuNames = @($cpus | ForEach-Object { Clean-Field $_.Name } | Where-Object { $_ } | Select-Object -Unique)
  if ($cpuNames.Count -gt 0) {
    Emit-Row 'pc' 'cpu' ($cpuNames -join ', ')
  }
  # Prefer native hardware architecture over OSArchitecture string when available.
  if ($cpus.Count -gt 0 -and $null -ne $cpus[0].Architecture) {
    $archName = switch ([int]$cpus[0].Architecture) {
      0 { 'x86' }
      5 { 'ARM' }
      9 { 'AMD64' }
      12 { 'ARM64' }
      default { '' }
    }
    if ($archName) { Emit-Row 'pc' 'arch' $archName }
  }
} catch {}
try {
  $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop
  if ($null -ne $disk.FreeSpace) {
    $freeGb = [math]::Floor([double]$disk.FreeSpace / 1GB)
    Emit-Row 'pc' 'free_gb' $freeGb
  }
  if ($null -ne $disk.Size -and [double]$disk.Size -gt 0) {
    $diskGb = [math]::Round([double]$disk.Size / 1GB)
    Emit-Row 'pc' 'disk_gb' $diskGb
  }
} catch {}
try {
  $fw = ''
  if ($env:firmware_type -eq 'UEFI') { $fw = 'uefi' }
  elseif ($env:firmware_type -eq 'Legacy') { $fw = 'bios' }
  if (-not $fw) {
    $pe = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name 'PEFirmwareType' -ErrorAction SilentlyContinue).PEFirmwareType
    if ($pe -eq 2) { $fw = 'uefi' }
    elseif ($pe -eq 1) { $fw = 'bios' }
  }
  if (-not $fw -and (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State')) {
    $fw = 'uefi'
  }
  if (-not $fw) {
    try {
      $null = Confirm-SecureBootUEFI -ErrorAction Stop
      $fw = 'uefi'
    } catch {
      if ($_.Exception.Message -match 'not supported on this platform') {
        $fw = 'bios'
      }
    }
  }
  if ($fw) { Emit-Row 'pc' 'firmware' $fw }
} catch {}
try {
  $shell = New-Object -ComObject Shell.Application -ErrorAction Stop
  $drive = $shell.NameSpace('C:')
  if ($null -ne $drive) {
    $bl = $drive.Self.ExtendedProperty('System.Volume.BitLockerProtection')
    $blState = switch ([string]$bl) {
      '1' { 'on' }
      '2' { 'off' }
      '3' { 'encrypting' }
      '4' { 'decrypting' }
      '5' { 'suspended' }
      '6' { 'locked' }
      default { '' }
    }
    if ($blState) { Emit-Row 'pc' 'bitlocker' $blState }
  }
} catch {}
try {
  $wifiNames = @()
  $wifiOk = $false
  try {
    $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop)
    $wifiOk = $true
    $wifiNames = @(
      $adapters |
        Where-Object { ($_.PhysicalMediaType -match '802\.11') -or ($_.MediaType -match '802\.11') -or ($_.Name -match 'Wi-?Fi|Wireless|WLAN') } |
        ForEach-Object { Clean-Field $_.InterfaceDescription } |
        Where-Object { $_ } |
        Select-Object -Unique
    )
  } catch {}
  if (-not $wifiOk) {
    $netAdapters = @(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter 'PhysicalAdapter = TRUE' -ErrorAction Stop)
    $wifiOk = $true
    $wifiNames = @(
      $netAdapters |
        Where-Object { ($_.Name -match 'Wi-?Fi|Wireless|802\.11|WLAN') -or ($_.NetConnectionID -match 'Wi-?Fi|Wireless|WLAN') } |
        ForEach-Object { Clean-Field $_.Name } |
        Where-Object { $_ } |
        Select-Object -Unique
    )
  }
  if ($wifiOk) {
    if ($wifiNames.Count -gt 0) {
      Emit-Row 'pc' 'wifi' ($wifiNames -join ', ')
    } else {
      Emit-Row 'pc' 'wifi' 'none'
    }
  }
} catch {}
try {
  $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction Stop | ForEach-Object { Clean-Field $_.Name } | Where-Object { $_ } | Select-Object -Unique)
  if ($gpus.Count -gt 0) {
    Emit-Row 'pc' 'gpu' ($gpus -join ', ')
  }
} catch {}
try {
  $batteries = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction Stop)
  if ($batteries.Count -gt 0) {
    Emit-Row 'pc' 'battery' 'yes'
  } else {
    Emit-Row 'pc' 'battery' 'no'
  }
} catch {}
$seenApps = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$frUpdate = 'Mise ' + [char]0x00e0 + ' jour'
$updatePattern = "^(Update|Security Update|Hotfix|$frUpdate) (for|pour)\b|\(KB\d{6,}\)"
$regPaths = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($regPath in $regPaths) {
  try {
    $entries = Get-ItemProperty -Path $regPath -ErrorAction Stop
    foreach ($entry in $entries) {
      $name = Clean-Field $entry.DisplayName
      if ($name.Length -eq 0) { continue }
      if ($entry.SystemComponent -eq 1) { continue }
      if (-not [string]::IsNullOrWhiteSpace([string]$entry.ParentKeyName)) { continue }
      if ([string]$entry.ReleaseType -match '^(Security |Critical )?Update|Hotfix') { continue }
      if ($name -match $updatePattern) { continue }
      if ($seenApps.Add($name)) {
        Emit-Row 'app' $name $entry.Publisher
      }
    }
  } catch {}
}
try {
  $packages = Get-AppxPackage -ErrorAction Stop | Where-Object { (-not $_.IsFramework) -and (-not $_.IsResourcePackage) }
  foreach ($pkg in $packages) {
    $displayName = ''
    $publisher = ''
    try {
      $manifest = Get-AppxPackageManifest -Package $pkg -ErrorAction Stop
      $rawDisplay = Clean-Field $manifest.Package.Properties.DisplayName
      if ($rawDisplay.Length -gt 0 -and -not $rawDisplay.StartsWith('ms-resource:')) {
        $displayName = $rawDisplay
      }
      $publisher = Clean-Field $manifest.Package.Properties.PublisherDisplayName
    } catch {}
    if ($displayName.Length -eq 0) {
      $displayName = Clean-Field $pkg.Name
    }
    if ($displayName.Length -eq 0) { continue }
    if ($seenApps.Add($displayName)) {
      Emit-Row 'app' $displayName $publisher
    }
  }
} catch {}
