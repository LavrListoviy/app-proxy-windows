$ErrorActionPreference = 'Stop'
$windowsPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$sandboxieDir = Join-Path $env:ProgramFiles 'Sandboxie-Plus'
$sandboxieStart = Join-Path $sandboxieDir 'Start.exe'
$sandboxieIni = Join-Path $sandboxieDir 'SbieIni.exe'
$dnsIpc = '\RPC Control\DNSResolver'

function Assert-Sandboxie {
    if (-not (Test-Path -LiteralPath $sandboxieStart -PathType Leaf) -or
        -not (Test-Path -LiteralPath $sandboxieIni -PathType Leaf)) {
        throw 'Install Sandboxie Plus in its default Program Files directory first.'
    }
    foreach ($name in @('SbieDrv', 'SbieSvc')) {
        if ((Get-Service -Name $name).Status -ne 'Running') { throw "Sandboxie service $name is not running." }
    }
}

function Join-NativeArguments {
    param([string[]]$Values)

    ($Values | ForEach-Object {
        if ($_ -match '["\r\n]') { throw 'A native command argument contains an unsupported character.' }
        if (-not $_ -or $_ -match '\s') { '"' + ($_ -replace '(\\+)$', '$1$1') + '"' } else { $_ }
    }) -join ' '
}

function Get-ProfileDirectory {
    param([string]$Name)

    Join-Path (Join-Path $env:LOCALAPPDATA 'AppProxy\profiles') $Name
}

function Get-BoxNetworkRules {
    param([int]$ProxyPort, [string[]]$LoopbackTcpPorts)

    '*,Block;Protocol=Any'
    "*,Allow;Port=$ProxyPort;Address=127.0.0.1;Protocol=TCP"
    if ($LoopbackTcpPorts.Count) {
        '*,Allow;Port=' + ($LoopbackTcpPorts -join ',') + ';Address=127.0.0.1,::1;Protocol=TCP'
    }
}

function Set-BoxSetting {
    param([string]$Section, [string]$Key, [string[]]$Values)

    for ($index = 0; $index -lt $Values.Count; $index++) {
        $verb = if ($index -eq 0) { 'set' } else { 'append' }
        $arguments = Join-NativeArguments @($verb, $Section, $Key, $Values[$index])
        $change = Start-Process -FilePath $sandboxieIni -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
        if ($change.ExitCode -ne 0) { throw "Could not change Sandboxie setting $Section/$Key." }
    }
}

function Assert-BoxSetting {
    param([string]$Section, [string]$Key, [string[]]$Expected)

    $actual = @(& $sandboxieIni query $Section $Key | ForEach-Object { $_.Trim() })
    if ($LASTEXITCODE -ne 0 -or $actual.Count -ne $Expected.Count -or (Compare-Object $Expected $actual)) {
        throw "Sandboxie setting $Section/$Key differs from the profile. Run Setup.ps1 again."
    }
}

function Assert-NetworkPolicy {
    param($Profile, [string]$ProfileFile)

    Assert-Sandboxie
    Assert-BoxSetting 'GlobalSettings' 'NetworkEnableWFP' @('y')
    Assert-BoxSetting $Profile.Box 'Enabled' @('y')
    Assert-BoxSetting $Profile.Box 'ForceFolder' @((Split-Path -Parent $Profile.AppPath))
    Assert-BoxSetting $Profile.Box 'BlockNetworkFiles' @('y')
    Assert-BoxSetting $Profile.Box 'ClosedIpcPath' @($dnsIpc)
    Assert-BoxSetting $Profile.Box 'ClosedFilePath' @($ProfileFile, "$ProfileFile.new")
    $rules = @(Get-BoxNetworkRules $Profile.ProxyPort @($Profile.LoopbackTcpPorts | Where-Object { $_ }))
    Assert-BoxSetting $Profile.Box 'NetworkAccess' $rules
}

function Get-PhysicalAdapter {
    param([string]$InterfaceAlias, [string]$InterfaceId)

    $adapters = @(Get-NetAdapter -Physical | Where-Object Status -EQ 'Up')
    if ($InterfaceId) {
        $adapter = $adapters | Where-Object { [guid]$_.InterfaceGuid -eq [guid]$InterfaceId } | Select-Object -First 1
    } elseif ($InterfaceAlias) {
        $adapter = $adapters | Where-Object Name -EQ $InterfaceAlias | Select-Object -First 1
    } else {
        $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
            Where-Object InterfaceIndex -In $adapters.ifIndex | Sort-Object RouteMetric)
        if ($routes) { $adapter = $adapters | Where-Object ifIndex -EQ $routes[0].InterfaceIndex | Select-Object -First 1 }
    }
    if (-not $adapter) { throw 'No matching active physical adapter. Run setup with -InterfaceAlias if needed.' }
    return $adapter
}

function Get-TunnelProcess {
    param([int]$Port, [string]$Engine)

    $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    if (-not $listeners) { return }
    $process = Get-Process -Id $listeners[0].OwningProcess -ErrorAction SilentlyContinue
    if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne '127.0.0.1' -or $process.Path -ne $Engine) {
        throw 'The selected loopback port is occupied by another process.'
    }
    return $process
}

function Test-TcpConnection {
    param([string]$Address, [int]$Port)

    $ip = [Net.IPAddress]::Parse($Address)
    $tcp = [Net.Sockets.TcpClient]::new($ip.AddressFamily)
    try {
        return $tcp.ConnectAsync($ip, $Port).Wait(2500) -and $tcp.Connected
    } catch {
        return $false
    } finally {
        $tcp.Dispose()
    }
}

function Assert-ProxyReachable {
    param([int]$Port, [string]$Url)

    $curl = Join-Path $env:WINDIR 'System32\curl.exe'
    $status = & $curl --silent --connect-timeout 7 --max-time 12 --proxy "http://127.0.0.1:$Port" --noproxy '""' --output NUL --write-out '%{http_code}' $Url
    if ($LASTEXITCODE -ne 0 -or $status -notmatch '^[23]\d\d$') { throw 'The HTTPS check through the selected proxy failed.' }
}

function Start-EngineProcess {
    param([string]$Engine, [hashtable]$Config, [ValidateSet('check', 'run')][string]$Action)

    $process = $null
    try {
        $start = [Diagnostics.ProcessStartInfo]::new($Engine, "$Action --disable-color -c stdin")
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardError = $true
        $process = [Diagnostics.Process]::Start($start)
        # Drain diagnostics without logging connection details or credentials.
        $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null) | Out-Null
        $process.StandardInput.Write(($Config | ConvertTo-Json -Depth 12 -Compress))
        $process.StandardInput.Close()
        return $process
    } catch {
        if ($process) {
            if (-not $process.HasExited) { $process.Kill() }
            $process.Dispose()
        }
        throw 'Could not start the sing-box process.'
    }
}
