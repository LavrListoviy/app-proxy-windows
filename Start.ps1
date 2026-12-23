[CmdletBinding()]
param(
    [ValidateSet('Launch', 'Check', 'Stop', 'Tunnel', 'BoxedLaunch', 'BoxedCheck')][string]$Mode = 'Launch',
    [string]$AppPath,
    [int]$ProxyPort,
    [string]$HealthUrl,
    [string]$ProbeAddress,
    [int]$ProbePort,
    [switch]$Chromium
)

. (Join-Path $PSScriptRoot 'Common.ps1')

if ($Mode -in @('BoxedLaunch', 'BoxedCheck')) {
    if ((Get-Process -Id $PID).Modules.ModuleName -notcontains 'SbieDll.dll') { throw 'Sandboxie must start this process.' }
    if ($Mode -eq 'BoxedCheck') {
        if (Test-TcpConnection $ProbeAddress $ProbePort) { throw 'A direct connection was allowed from inside the sandbox.' }
        Assert-ProxyReachable $ProxyPort $HealthUrl
        return
    }

    $localProxy = "127.0.0.1:$ProxyPort"
    $env:HTTP_PROXY = "http://$localProxy"
    $env:HTTPS_PROXY = $env:HTTP_PROXY
    $env:ALL_PROXY = $env:HTTP_PROXY
    $env:NO_PROXY = '127.0.0.1,localhost,::1'

    # Sandboxie virtualizes these per-user WinINet settings for the box.
    $settings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    New-ItemProperty -Path $settings -Name ProxyEnable -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $settings -Name ProxyServer -Value $localProxy -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $settings -Name ProxyOverride -Value '<local>;127.0.0.1;[::1]' -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $settings -Name AutoDetect -Value 0 -PropertyType DWord -Force | Out-Null
    Remove-ItemProperty -Path $settings -Name AutoConfigURL -ErrorAction SilentlyContinue

    $appArgs = @{}
    if ($Chromium) {
        $appArgs.ArgumentList = @("--proxy-server=http://$localProxy", '--proxy-bypass-list=localhost;127.0.0.1;[::1]', '--disable-quic')
    }
    Start-Process -FilePath $AppPath -WorkingDirectory (Split-Path -Parent $AppPath) @appArgs
    return
}

$profileFile = Join-Path $PSScriptRoot 'profile.json'
if (-not (Test-Path -LiteralPath $profileFile -PathType Leaf)) {
    throw 'Run the installed Start menu shortcut, or run Start.ps1 from the installed profile directory.'
}
$profile = Get-Content -LiteralPath $profileFile -Raw | ConvertFrom-Json
if ($profile.Box -notmatch '^AppProxy_[a-zA-Z][a-zA-Z0-9_]{0,15}$' -or
    $profile.ProxyPort -lt 1024 -or $profile.ProxyPort -ge 49152) { throw 'Invalid installed profile.' }
$engine = Join-Path $PSScriptRoot 'sing-box.exe'

if ($Mode -eq 'Stop') {
    $running = Get-TunnelProcess $profile.ProxyPort $engine
    if ($running) {
        $running.Kill()
        if (-not $running.WaitForExit(4000)) { throw 'The proxy process did not stop.' }
    }
    Write-Host 'Tunnel stopped.'
    return
}

Assert-NetworkPolicy $profile $profileFile
if (-not (Test-Path -LiteralPath $profile.AppPath -PathType Leaf)) { throw 'The target application executable is missing.' }
if (-not (Test-Path -LiteralPath $engine -PathType Leaf)) { throw 'sing-box is missing. Run setup again.' }

$adapter = Get-PhysicalAdapter -InterfaceId $profile.InterfaceId
if ($Mode -eq 'Tunnel') {
    . (Join-Path $PSScriptRoot 'Connection.ps1')
    $mutex = [Threading.Mutex]::new($false, "Local\$($profile.Box)")
    $owns = $false
    $worker = $null
    try {
        try { $owns = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owns = $true }
        if (-not $owns) { return }

        $secret = ConvertTo-SecureString $profile.Connection
        try {
            $link = [Net.NetworkCredential]::new('', $secret).Password
            $outbound = ConvertFrom-ProxyLink $link
            $worker = Start-EngineProcess $engine (New-TunnelConfiguration $outbound $profile.ProxyPort $adapter.Name) 'run'
        } finally {
            $link = $null
            $outbound = $null
            $secret.Dispose()
        }
        $worker.WaitForExit()
        exit $worker.ExitCode
    } finally {
        if ($worker) {
            if (-not $worker.HasExited) { $worker.Kill() }
            $worker.Dispose()
        }
        if ($owns) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

$boxPids = @(& $sandboxieStart "/box:$($profile.Box)" /listpids | Select-Object -Skip 1 | ForEach-Object { [int]$_ })
$appName = [IO.Path]::GetFileNameWithoutExtension($profile.AppPath)
$outside = @(Get-Process -Name $appName -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $profile.AppPath -and $_.Id -notin $boxPids })
if ($outside) { throw 'Close the already-running copy outside the protected profile before continuing.' }

if (-not (Get-TunnelProcess $profile.ProxyPort $engine)) {
    $bridgeArgs = Join-NativeArguments @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $PSCommandPath, '-Mode', 'Tunnel')
    Start-Process -FilePath $windowsPowerShell -ArgumentList $bridgeArgs -WindowStyle Hidden
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Get-TunnelProcess $profile.ProxyPort $engine)) {
        if ($timer.Elapsed.TotalSeconds -ge 12) { throw 'The dedicated proxy did not start.' }
        Start-Sleep -Milliseconds 300
    }
}

# Prove the live box blocks even a working direct socket before launching the app.
$addresses = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object AddressState -EQ 'Preferred')
if (-not $addresses) { throw 'The physical adapter has no IPv4 address for the network isolation check.' }
$probeIp = [Net.IPAddress]::Parse($addresses[0].IPAddress)
$listener = [Net.Sockets.TcpListener]::new($probeIp, 0)
try {
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    if (-not (Test-TcpConnection $probeIp.IPAddressToString $port)) { throw 'The direct-check listener is unreachable from Windows.' }

    $checkArgs = Join-NativeArguments @("/box:$($profile.Box)", '/wait', '/silent', $windowsPowerShell,
        '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'RemoteSigned', '-File', $PSCommandPath,
        '-Mode', 'BoxedCheck', '-ProxyPort', $profile.ProxyPort, '-HealthUrl', $profile.HealthUrl,
        '-ProbeAddress', $probeIp.IPAddressToString, '-ProbePort', $port)
    $check = Start-Process -FilePath $sandboxieStart -ArgumentList $checkArgs -WindowStyle Hidden -PassThru
    if (-not $check.WaitForExit(35000)) { $check.Kill(); throw 'The check inside Sandboxie timed out.' }
    if ($check.ExitCode -ne 0) { throw 'Sandboxie network isolation or the HTTPS proxy check failed.' }
} finally {
    $listener.Stop()
}

if ($Mode -eq 'Check') {
    Write-Host 'Direct TCP is blocked and HTTPS through the dedicated proxy works.'
    return
}

$boxedArgs = @("/box:$($profile.Box)", $windowsPowerShell, '-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden',
    '-ExecutionPolicy', 'RemoteSigned', '-File', $PSCommandPath, '-Mode', 'BoxedLaunch', '-AppPath', $profile.AppPath,
    '-ProxyPort', $profile.ProxyPort)
if ($profile.Chromium) { $boxedArgs += '-Chromium' }
Start-Process -FilePath $sandboxieStart -ArgumentList (Join-NativeArguments $boxedArgs) -WindowStyle Hidden
