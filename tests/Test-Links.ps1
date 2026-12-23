param([string]$SingBoxPath, [string]$InterfaceAlias = 'Ethernet')

$source = Split-Path -Parent $PSScriptRoot
. (Join-Path $source 'Common.ps1')
. (Join-Path $source 'Connection.ps1')

function Assert-Equal($Expected, $Actual, [string]$Label) {
    if ($Expected -cne $Actual) { throw "Unexpected result for $Label." }
}

function Assert-Rejected([scriptblock]$Operation, [string]$Label) {
    try { & $Operation | Out-Null } catch { return }
    throw "Expected rejection for $Label."
}

$testId = 'a471e941-4607-490a-9832-589b59bba424'
$hysteria = ConvertFrom-ProxyLink 'hy2://fake%40secret+%26@203.0.113.8?sni=proxy.example&obfs=salamander&obfs-password=fake-mask#Example'
Assert-Equal 'fake@secret+&' $hysteria.password 'Hysteria percent encoding'
Assert-Equal 443 $hysteria.server_port 'Hysteria default port'
Assert-Equal 'salamander' $hysteria.obfs.type 'Hysteria obfuscation'
Assert-Equal '2001:db8::1' (ConvertFrom-ProxyLink 'hysteria2://fake@[2001:db8::1]:444').server 'IPv6 server'

$tls = ConvertFrom-ProxyLink "vless://$testId@proxy.example:443?security=tls&type=raw&encryption=none"
Assert-Equal $testId $tls.uuid 'VLESS UUID'
Assert-Equal 'proxy.example' $tls.tls.server_name 'VLESS default SNI'
Assert-Equal $null $tls.transport 'VLESS raw TCP'
$ws = ConvertFrom-ProxyLink "vless://$testId@proxy.example:443?security=tls&type=ws&host=cdn.example&path=%2Fws%3Fkey%3Da%26b%3Dc"
Assert-Equal '/ws?key=a&b=c' $ws.transport.path 'WebSocket path'
Assert-Equal 'cdn.example' $ws.transport.headers.Host 'WebSocket Host header'
$grpc = ConvertFrom-ProxyLink "vless://$testId@proxy.example:443?security=tls&type=grpc&serviceName=Tunnel&mode=gun"
Assert-Equal 'Tunnel' $grpc.transport.service_name 'gRPC service name'
$upgrade = ConvertFrom-ProxyLink "vless://$testId@proxy.example:443?security=tls&type=httpupgrade&path=%2Fedge&host=cdn.example"
Assert-Equal 'httpupgrade' $upgrade.transport.type 'HTTPUpgrade'

# A fixed public test vector for parser/configuration checks only.
$publicKey = '09xCDnQorTTSyEG9mIz3j-1njZqdLX5pWOclCsVM8wo'
$reality = ConvertFrom-ProxyLink "vless://$testId@203.0.113.9:443?security=reality&type=tcp&sni=proxy.example&pbk=$publicKey&sid=abcd&flow=xtls-rprx-vision&spx=%2F"
Assert-Equal 'chrome' $reality.tls.utls.fingerprint 'REALITY default fingerprint'
Assert-Equal 'abcd' $reality.tls.reality.short_id 'REALITY short ID'
Assert-Equal 'xtls-rprx-vision' $reality.flow 'Vision flow'

Assert-Rejected { ConvertFrom-ProxyLink 'hysteria2://fake@proxy.example:443?insecure=1' } 'disabled TLS validation'
Assert-Rejected { ConvertFrom-ProxyLink 'hysteria2://fake@proxy.example:443?sni=a.example&sni=b.example' } 'duplicate query keys'
Assert-Rejected { ConvertFrom-ProxyLink "vless://$testId@proxy.example:443?security=tls&type=xhttp" } 'unsupported VLESS transport'
Assert-Rejected { ConvertFrom-ProxyLink "vless://$testId@proxy.example:443?security=none" } 'VLESS without TLS'
Assert-Rejected { ConvertFrom-ProxyLink "vless://$testId@proxy.example?security=tls" } 'missing VLESS port'
Assert-Rejected { ConvertFrom-ProxyLink 'vless://bad-id@proxy.example:443?security=tls' } 'invalid VLESS UUID'

$hostnameConfig = New-TunnelConfiguration $tls 21873 $InterfaceAlias
Assert-Equal 'bootstrap' $hostnameConfig.outbounds[0].domain_resolver 'hostname bootstrap'
Assert-Equal $InterfaceAlias $hostnameConfig.dns.servers[0].bind_interface 'bootstrap physical interface'
Assert-Equal 'vpn' $hostnameConfig.route.final 'no fallback outbound'
Assert-Equal 1 $hostnameConfig.outbounds.Count 'single outbound'
Assert-Equal $null (New-TunnelConfiguration $hysteria 21873 $InterfaceAlias).dns 'no bootstrap for an IP server'
$rules = @(Get-BoxNetworkRules 21873 @('49152-65535'))
Assert-Equal 3 $rules.Count 'network allow list size'
Assert-Equal '*,Block;Protocol=Any' $rules[0] 'default network deny'
Assert-Equal '*,Allow;Port=21873;Address=127.0.0.1;Protocol=TCP' $rules[1] 'dedicated proxy allow rule'
Assert-Equal '*,Allow;Port=49152-65535;Address=127.0.0.1,::1;Protocol=TCP' $rules[2] 'local helper allow rule'

if ($SingBoxPath) {
    $validated = 0
    foreach ($configuration in @($hysteria, $tls, $ws, $grpc, $upgrade, $reality)) {
        $process = Start-EngineProcess $SingBoxPath (New-TunnelConfiguration $configuration 21873 $InterfaceAlias) 'check'
        try {
            if (-not $process.WaitForExit(10000)) { $process.Kill(); throw 'sing-box check timed out.' }
            if ($process.ExitCode -ne 0) { throw "sing-box rejected test configuration $($validated + 1)." }
            $validated++
        } finally {
            $process.Dispose()
        }
    }
    Write-Host "sing-box accepted $validated synthetic configurations."
}
Write-Host 'Link, policy and configuration checks passed.'
