function ConvertFrom-ProxyLink {
    param([Parameter(Mandatory)][string]$Link)

    $parts = [regex]::Match($Link.Trim(), '^(?<scheme>hysteria2|hy2|vless)://(?<auth>[^@/?#]+)@(?<server>\[[^\]]+\]|[^:/?#@]+)(?::(?<port>\d{1,5}))?/?(?:\?(?<query>[^#]*))?(?:#.*)?$', 'IgnoreCase')
    if (-not $parts.Success) { throw 'Enter a single hysteria2://, hy2:// or vless:// link.' }

    $scheme = $parts.Groups['scheme'].Value.ToLowerInvariant()
    $server = $parts.Groups['server'].Value.Trim([char[]]'[]')
    if ([Uri]::CheckHostName($server) -eq 'Unknown') { throw 'Invalid proxy server host.' }
    $portText = $parts.Groups['port'].Value
    if ($scheme -eq 'vless' -and -not $portText) { throw 'A VLESS link must specify the server port.' }
    $port = if ($portText) { [int]$portText } else { 443 }
    if ($port -lt 1 -or $port -gt 65535) { throw 'Invalid proxy server port.' }

    $options = @{}
    foreach ($item in ($parts.Groups['query'].Value -split '&')) {
        if (-not $item) { continue }
        $pair = $item -split '=', 2
        if ($pair.Count -ne 2 -or $pair[0] -notmatch '^[A-Za-z][A-Za-z0-9_-]*$' -or $options.ContainsKey($pair[0])) {
            throw 'Invalid or duplicate query parameter in the proxy link.'
        }
        $options[$pair[0]] = [Uri]::UnescapeDataString($pair[1])
    }
    foreach ($key in @('insecure', 'allowInsecure')) {
        if ($options.ContainsKey($key) -and $options[$key] -notin @('', '0', 'false')) {
            throw 'The link requires disabling TLS verification. Use a profile with verified TLS.'
        }
    }

    $auth = [Uri]::UnescapeDataString($parts.Groups['auth'].Value)
    $sni = if ($options.sni) { $options.sni } else { $server }
    if ([Uri]::CheckHostName($sni) -eq 'Unknown') { throw 'Invalid TLS server name.' }
    $outbound = @{
        tag = 'vpn'; server = $server; server_port = $port
        tls = @{ enabled = $true; server_name = $sni; insecure = $false }
    }

    if ($scheme -ne 'vless') {
        $supported = @('sni', 'insecure', 'allowInsecure', 'obfs', 'obfs-password')
        if (@($options.Keys | Where-Object { $_ -notin $supported }).Count) {
            throw 'This Hysteria 2 link has unsupported options. Use a standard single-port link with TLS and optional Salamander.'
        }
        $outbound.type = 'hysteria2'
        $outbound.password = $auth
        if ($options.obfs -or $options['obfs-password']) {
            if ($options.obfs -ne 'salamander' -or -not $options['obfs-password']) {
                throw 'Only Salamander with an obfuscation password is supported.'
            }
            $outbound.obfs = @{ type = 'salamander'; password = $options['obfs-password'] }
        }
        return $outbound
    }

    $transport = if ($options.type) { $options.type.ToLowerInvariant() } else { 'tcp' }
    if ($transport -eq 'raw') { $transport = 'tcp' }
    if ($transport -notin @('tcp', 'ws', 'grpc', 'httpupgrade')) {
        throw 'Unsupported VLESS transport. Use TCP (RAW), WebSocket, gRPC or HTTPUpgrade.'
    }
    if ($options.security -notin @('tls', 'reality')) { throw 'VLESS requires security=tls or security=reality.' }
    if (($options.encryption -and $options.encryption -ne 'none') -or
        ($options.headerType -and $options.headerType -ne 'none')) { throw 'Unsupported VLESS encryption or TCP header.' }
    if ($options.flow -and ($options.flow -ne 'xtls-rprx-vision' -or $transport -ne 'tcp')) {
        throw 'The supported VLESS flow is xtls-rprx-vision with TCP.'
    }

    $supported = @('type', 'security', 'encryption', 'flow', 'sni', 'fp', 'alpn', 'insecure', 'allowInsecure', 'headerType')
    if ($options.security -eq 'reality') { $supported += @('pbk', 'sid', 'spx') }
    switch ($transport) {
        'ws' { $supported += @('host', 'path', 'ed', 'eh') }
        'grpc' { $supported += @('serviceName', 'mode') }
        'httpupgrade' { $supported += @('host', 'path') }
    }
    if (@($options.Keys | Where-Object { $_ -notin $supported }).Count) { throw 'This VLESS link has unsupported options.' }

    $id = [guid]::Empty
    if (-not [guid]::TryParse($auth, [ref]$id) -or $id -eq [guid]::Empty) { throw 'VLESS requires a valid UUID.' }
    $outbound.type = 'vless'
    $outbound.uuid = $id.ToString('D')
    if ($options.flow) { $outbound.flow = $options.flow }
    if ($options.alpn) { $outbound.tls.alpn = @($options.alpn -split ',') }
    $fingerprint = $options.fp

    if ($options.security -eq 'reality') {
        if ($options.pbk -cnotmatch '^[A-Za-z0-9_-]{43}$' -or ($options.sid -and $options.sid -notmatch '^(?:[0-9a-f]{2}){1,8}$')) {
            throw 'Invalid REALITY public key or short ID.'
        }
        if ($options.spx -and $options.spx -ne '/') { throw 'Non-default REALITY spider paths are unsupported.' }
        if (-not $fingerprint) { $fingerprint = 'chrome' }
        $outbound.tls.reality = @{ enabled = $true; public_key = $options.pbk; short_id = [string]$options.sid }
    }
    if ($fingerprint) { $outbound.tls.utls = @{ enabled = $true; fingerprint = $fingerprint } }

    switch ($transport) {
        'ws' {
            $ws = @{ type = 'ws'; path = if ($options.path) { $options.path } else { '/' } }
            if ($options.host) { $ws.headers = @{ Host = $options.host } }
            if ($options.ed) {
                $earlyData = 0
                if (-not [int]::TryParse($options.ed, [ref]$earlyData) -or $earlyData -lt 0) { throw 'Invalid WebSocket early data size.' }
                $ws.max_early_data = $earlyData
            }
            if ($options.eh) { $ws.early_data_header_name = $options.eh }
            $outbound.transport = $ws
        }
        'grpc' {
            if ($options.mode -and $options.mode -ne 'gun') { throw 'Only the default gRPC mode is supported.' }
            $outbound.transport = @{ type = 'grpc'; service_name = [string]$options.serviceName }
        }
        'httpupgrade' {
            $outbound.transport = @{ type = 'httpupgrade'; host = [string]$options.host; path = if ($options.path) { $options.path } else { '/' } }
        }
    }
    return $outbound
}

function New-TunnelConfiguration {
    param([hashtable]$Outbound, [int]$Port, [string]$InterfaceAlias)

    $proxy = $Outbound.Clone()
    $proxy.bind_interface = $InterfaceAlias
    $config = @{
        log = @{ level = 'error' }
        inbounds = @(@{ type = 'mixed'; listen = '127.0.0.1'; listen_port = $Port; set_system_proxy = $false })
        outbounds = @($proxy)
        route = @{ final = 'vpn' }
    }
    if ([Uri]::CheckHostName($proxy.server) -eq 'Dns') {
        $proxy.domain_resolver = 'bootstrap'
        $config.dns = @{
            servers = @(@{
                type = 'https'; tag = 'bootstrap'; server = '1.1.1.1'; path = '/dns-query'
                bind_interface = $InterfaceAlias
                tls = @{ enabled = $true; server_name = 'cloudflare-dns.com'; insecure = $false }
            })
        }
    }
    return $config
}
