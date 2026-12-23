[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AppPath,
    [ValidatePattern('^[a-zA-Z][a-zA-Z0-9_]{0,15}$')][string]$Name = 'MyApp',
    [ValidateRange(1024, 49151)][int]$ProxyPort = 21873,
    [string]$InterfaceAlias,
    [string[]]$LoopbackTcpPorts = @(),
    [switch]$Chromium,
    [uri]$HealthUrl = 'https://example.com/'
)

. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'Connection.ps1')

function Install-SingBox {
    param([string]$Destination)

    $version = '1.14.11'
    $release = "sing-box-$version-windows-amd64"
    $url = "https://github.com/SagerNet/sing-box/releases/download/v$version/$release.zip"
    $sha256 = '8CCCFC8E6C8F1FE5C52095F62140B86C0B507A94B94010DB4281B7DEC7C27405'
    $archive = [IO.Path]::GetTempFileName()
    $staged = "$Destination.new"

    try {
        Write-Host "Downloading sing-box $version and checking SHA-256..."
        Invoke-WebRequest -Uri $url -OutFile $archive -UseBasicParsing -TimeoutSec 120
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $sha256) { throw 'sing-box archive SHA-256 mismatch.' }

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $entry = $zip.GetEntry("$release/sing-box.exe")
            if (-not $entry) { throw 'The pinned sing-box archive has an unexpected layout.' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $staged, $true)
        } finally {
            $zip.Dispose()
        }
        Move-Item -LiteralPath $staged -Destination $Destination -Force
    } finally {
        Remove-Item -LiteralPath @($archive, $staged) -Force -ErrorAction SilentlyContinue
    }
}

if ((Get-CimInstance -ClassName Win32_Processor | Select-Object -First 1).Architecture -ne 9) {
    throw 'This package targets Windows x64.'
}
Assert-Sandboxie
$app = Get-Item -LiteralPath $AppPath
if ($app.PSIsContainer -or $app.Extension -ne '.exe' -or $app.FullName -notmatch '^[A-Z]:\\') {
    throw 'Select a Windows .exe on a local drive.'
}
$appFolder = $app.Directory.FullName
$appDataDirs = @($env:LOCALAPPDATA, $env:APPDATA, (Join-Path $env:LOCALAPPDATA 'Programs'), $env:ProgramData)
$sharedFolders = @($app.PSDrive.Root, $env:USERPROFILE, (Join-Path $env:USERPROFILE 'Downloads'),
    [Environment]::GetFolderPath('DesktopDirectory'), $env:ProgramFiles, ${env:ProgramFiles(x86)}) + $appDataDirs
if ($appFolder -in $sharedFolders -or $appFolder -eq $env:WINDIR -or $appFolder.StartsWith("$env:WINDIR\", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Select an executable in the application own folder, since Sandboxie will force all programs in that folder.'
}
if (@(Get-Process -Name $app.BaseName -ErrorAction SilentlyContinue | Where-Object Path -EQ $app.FullName).Count) {
    throw 'Close the target application before running setup.'
}
if (-not $HealthUrl.IsAbsoluteUri -or $HealthUrl.Scheme -ne 'https' -or $HealthUrl.UserInfo) {
    throw 'HealthUrl must be a public HTTPS URL without credentials.'
}

$ports = foreach ($entry in $LoopbackTcpPorts) {
    $range = [regex]::Match($entry, '^(?<first>\d{1,5})(?:-(?<last>\d{1,5}))?$')
    if (-not $range.Success) { throw 'LoopbackTcpPorts takes port numbers or ranges such as 49152-65535.' }
    $first = [int]$range.Groups['first'].Value
    $last = if ($range.Groups['last'].Success) { [int]$range.Groups['last'].Value } else { $first }
    if ($first -lt 1 -or $last -gt 65535 -or $first -gt $last) { throw 'Invalid local TCP port or range.' }
    if ($ProxyPort -ge $first -and $ProxyPort -le $last) { throw 'The proxy port must be separate from application loopback ports.' }
    if ($first -eq $last) { "$first" } else { "$first-$last" }
}
$adapter = Get-PhysicalAdapter -InterfaceAlias $InterfaceAlias
$profileDir = Get-ProfileDirectory $Name
$profileFile = Join-Path $profileDir 'profile.json'
$box = "AppProxy_$Name"
if (Test-Path -LiteralPath $profileFile -PathType Leaf) {
    $previous = Get-Content -LiteralPath $profileFile -Raw | ConvertFrom-Json
    if ($previous.AppPath -ne $app.FullName) { throw 'This profile belongs to another executable. Choose a different -Name.' }
    if (Get-TunnelProcess $previous.ProxyPort (Join-Path $profileDir 'sing-box.exe')) {
        throw 'Stop this profile tunnel before changing it (Start.ps1 -Mode Stop).'
    }
} elseif (@(& $sandboxieIni query $box Enabled | Where-Object { $_ }).Count) {
    throw 'A Sandboxie profile with this name already exists. Choose a different -Name.'
}
if (Get-TunnelProcess $ProxyPort (Join-Path $profileDir 'sing-box.exe')) { throw 'The selected proxy port is already in use.' }

$secret = Read-Host 'Paste your hysteria2:// or vless:// connection link' -AsSecureString
try {
    $link = [Net.NetworkCredential]::new('', $secret).Password
    $outbound = ConvertFrom-ProxyLink $link
    $connection = ConvertFrom-SecureString -SecureString $secret
} finally {
    $link = $null
    $secret.Dispose()
}

$null = New-Item -ItemType Directory -Path $profileDir -Force
$engine = Join-Path $profileDir 'sing-box.exe'
Install-SingBox $engine
$validator = Start-EngineProcess $engine (New-TunnelConfiguration $outbound $ProxyPort $adapter.Name) 'check'
try {
    if (-not $validator.WaitForExit(10000)) { $validator.Kill(); throw 'The sing-box configuration check timed out.' }
    if ($validator.ExitCode -ne 0) { throw 'sing-box rejected the connection settings.' }
} finally {
    $validator.Dispose()
    $outbound = $null
}

foreach ($file in @('Start.ps1', 'Common.ps1', 'Connection.ps1')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $profileDir -Force
}
$profile = @{
    AppPath = $app.FullName; Box = $box; ProxyPort = $ProxyPort; InterfaceId = $adapter.InterfaceGuid.ToString()
    LoopbackTcpPorts = @($ports | Where-Object { $_ }); Chromium = [bool]$Chromium
    HealthUrl = $HealthUrl.AbsoluteUri; Connection = $connection
}
$pending = "$profileFile.new"
[IO.File]::WriteAllText($pending, ($profile | ConvertTo-Json -Depth 5))
Move-Item -LiteralPath $pending -Destination $profileFile -Force

if (@(& $sandboxieIni query 'GlobalSettings' 'NetworkEnableWFP') -notcontains 'y') {
    Set-BoxSetting 'GlobalSettings' 'NetworkEnableWFP' @('y')
}
Set-BoxSetting $box 'ConfigLevel' @('10')
Set-BoxSetting $box 'DropAdminRights' @('y')
Set-BoxSetting $box 'AutoDelete' @('n')
Set-BoxSetting $box 'BlockNetworkFiles' @('y')
Set-BoxSetting $box 'ClosedIpcPath' @($dnsIpc)
Set-BoxSetting $box 'ClosedFilePath' @($profileFile, $pending)
Set-BoxSetting $box 'NetworkAccess' @(Get-BoxNetworkRules $ProxyPort @($ports | Where-Object { $_ }))
Set-BoxSetting $box 'ForceFolder' @($appFolder)
Set-BoxSetting $box 'Enabled' @('y')
Assert-NetworkPolicy ([pscustomobject]$profile) $profileFile

$shell = New-Object -ComObject WScript.Shell
$menu = [Environment]::GetFolderPath('Programs')
$shortcut = $shell.CreateShortcut((Join-Path $menu "AppProxy - $Name.lnk"))
$shortcut.TargetPath = $windowsPowerShell
$shortcut.Arguments = Join-NativeArguments @('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', (Join-Path $profileDir 'Start.ps1'))
$shortcut.WorkingDirectory = $profileDir
$shortcut.IconLocation = "$($app.FullName),0"
$shortcut.Save()
Write-Host "Installed. Open AppProxy - $Name in the Start menu."
