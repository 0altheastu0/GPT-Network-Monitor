@echo off
setlocal DisableDelayedExpansion
set "GNM_SELF=%~f0"
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command "$s=[IO.File]::ReadAllText($env:GNM_SELF,[Text.Encoding]::UTF8); $m=[char]10+'# GNM_V2_PAYLOAD'; $i=$s.IndexOf($m,[StringComparison]::Ordinal); if($i -lt 0){exit 2}; & ([scriptblock]::Create($s.Substring($i+$m.Length)))"
exit /b %errorlevel%
# GNM_V2_PAYLOAD
param(
    [switch]$Library,
    [ValidateSet('quick','ip','latency','monitor','reuse','openai','exit-ip','validation')][string]$Autorun,
    [string]$LogDirectory,
    [string]$Label = '',
    [int]$DurationSeconds = 3600,
    [int]$IntervalSeconds = 30,
    [ValidateSet(0,10,20,30,60,120)][int]$IdleSeconds = 0
)

$ErrorActionPreference = 'Stop'
$script:Version = '2.1.1'
$script:Schema = 'gnm-2'
$script:Bench = 'https://cp.cloudflare.com/generate_204'
$script:Chat = 'https://chatgpt.com/'
$script:Api = 'https://api.openai.com/v1/models'
$script:Status = 'https://status.openai.com/api/v2/summary.json'
$script:IpSources = [ordered]@{
    'ipify' = 'https://api.ipify.org/'
    'AWS Check IP' = 'https://checkip.amazonaws.com/'
    'icanhazip' = 'https://ipv4.icanhazip.com/'
}
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Invariant = [Globalization.CultureInfo]::InvariantCulture
$script:MonitorStarted = $false

function Say([string]$Message, [string]$Color = 'Gray') {
    if ($null -ne $script:ViewCapture) {
        $state = switch($Color) {'Red'{'FAIL'}; 'Yellow'{'WARN'}; 'Green'{'PASS'}; 'Gray'{'UNKNOWN'}; default{'INFO'}}
        $script:ViewCapture.Add((View-Line $Message $state))
        if ($script:ViewCapture.Count -gt 120) { $script:ViewCapture.RemoveAt(0) }
        return
    }
    if ((Use-ViewColor) -and $Color -in @('Red','Yellow','Green')) { Write-Host $Message -ForegroundColor $Color } else { Write-Host $Message }
}

function Stamp { [DateTimeOffset]::UtcNow.ToString('o') }

function Digest([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($script:Utf8.GetBytes($Text))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Safe-Text([string]$Text, [int]$Length = 100) {
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $s = ($Text -replace '[\p{Cc}\p{Cf}]',' ').Trim()
    $s = $s -replace '(?i)\b[a-z][a-z0-9+.-]*://[^\s]+','[URL]'
    $s = $s -replace '(?i)\b(?:bearer|basic)\s+\S+|(?:authorization|cookie|password|passwd|token|secret|api[-_ ]?key)\s*[:=].*','[已脱敏]'
    $s = $s -replace '(?i)\b[\w.%+\-]+@[\w.\-]+\b|[^\s:/]+:[^\s@]+@','[已脱敏]'
    $s = $s -replace '(?i)\b(?:sk-|gh[pousr]_|eyJ)[\w.\-]{8,}|\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b','[已脱敏]'
    $s = $s -replace '\b[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b','[IPv4]'
    $s.Substring(0, [Math]::Min($s.Length, $Length))
}

function Read-IPv4([string]$Text) {
    $value = $Text.Trim()
    if ($value -notmatch '^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$') { return }
    foreach ($octet in $value.Split('.')) { if ([int]$octet -gt 255) { return } }
    $value
}

function Read-PublicIPv4([string]$Text) {
    $ip = Read-IPv4 $Text
    if (!$ip) { return }
    $parts = @($ip.Split('.') | ForEach-Object { [int]$_ })
    $a, $b, $c, $d = $parts
    if ($a -in 0,10,127 -or $a -ge 224 -or ($a -eq 100 -and $b -ge 64 -and $b -le 127) -or
        ($a -eq 169 -and $b -eq 254) -or ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or
        ($a -eq 192 -and $b -eq 168) -or ($a -eq 192 -and $b -eq 0 -and $c -in 0,2) -or
        ($a -eq 198 -and ($b -in 18,19 -or ($b -eq 51 -and $c -eq 100))) -or ($a -eq 203 -and $b -eq 0 -and $c -eq 113)) { return }
    $ip
}

function Mask-IPv4([string]$IP) {
    if (!$IP) { return $null }
    $IP.Substring(0, $IP.LastIndexOf('.') + 1) + 'x'
}

function Initialize-NativeProxy {
    if ('MonitorWindowsProxy' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class MonitorWindowsProxy {
    [StructLayout(LayoutKind.Sequential)] struct Ie { public int Auto; public IntPtr Pac, Proxy, Bypass; }
    [StructLayout(LayoutKind.Sequential)] struct Http { public int Mode; public IntPtr Proxy, Bypass; }
    [DllImport("winhttp.dll", SetLastError=true)] static extern bool WinHttpGetIEProxyConfigForCurrentUser(out Ie data);
    [DllImport("winhttp.dll", SetLastError=true)] static extern bool WinHttpGetDefaultProxyConfiguration(out Http data);
    [DllImport("kernel32.dll")] static extern IntPtr GlobalFree(IntPtr mem);
    static string Text(IntPtr p) { return p == IntPtr.Zero ? "" : Marshal.PtrToStringUni(p); }
    static void Free(IntPtr p) { if (p != IntPtr.Zero) GlobalFree(p); }
    public static string[] CurrentUser() {
        Ie i; if (!WinHttpGetIEProxyConfigForCurrentUser(out i)) return null;
        try { return new string[] {i.Auto.ToString(), Text(i.Pac), Text(i.Proxy), Text(i.Bypass)}; }
        finally { Free(i.Pac); Free(i.Proxy); Free(i.Bypass); }
    }
    public static string[] WinHttpDefault() {
        Http h; if (!WinHttpGetDefaultProxyConfiguration(out h)) return null;
        try { return new string[] {h.Mode.ToString(), Text(h.Proxy), Text(h.Bypass)}; }
        finally { Free(h.Proxy); Free(h.Bypass); }
    }
}
'@
}

function Get-ProxyInputs {
    $native = $null
    $winHttp = $null
    try {
        Initialize-NativeProxy
        $native = [MonitorWindowsProxy]::CurrentUser()
        $winHttp = [MonitorWindowsProxy]::WinHttpDefault()
    } catch { }
    $registry = $null
    try { $registry = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' } catch { }
    $environment = [ordered]@{}
    foreach ($name in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY')) {
        $environment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    [pscustomobject]@{
        env = $environment
        ie_known = ($null -ne $native -or $null -ne $registry)
        wpad = (($native -and $native[0] -eq '1') -or ($registry -and $registry.AutoDetect -eq 1))
        pac = $(if ($native -and $native[1]) { $native[1] } elseif ($registry) { $registry.AutoConfigURL })
        ie_proxy = $(if ($native -and $native[2]) { $native[2] } elseif ($registry -and $registry.ProxyEnable -eq 1) { $registry.ProxyServer })
        ie_bypass = $(if ($native -and $native[3]) { $native[3] } elseif ($registry) { $registry.ProxyOverride })
        winhttp_known = ($null -ne $winHttp)
        winhttp_proxy = $(if ($winHttp -and $winHttp[0] -eq '3') { $winHttp[1] })
        winhttp_bypass = $(if ($winHttp -and $winHttp[0] -eq '3') { $winHttp[2] })
    }
}

function Get-Snapshot {
    $policy = Get-ProxyInputs
    $routes = @()
    $adapters = @()
    $routeKnown = $false
    try {
        $routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Sort-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric |
                    Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
        $routeKnown = $true
    } catch { }
    try {
        $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object Status -eq 'Up' |
                      Sort-Object ifIndex | Select-Object ifIndex,Name,InterfaceDescription)
    } catch { }
    $live = @($adapters | Where-Object { ($_.Name + ' ' + $_.InterfaceDescription) -match '(?i)\b(vpn|tun|tap|ppp|wintun|wireguard|tunnel|wan miniport)\b' })
    $routeKey = Digest (ConvertTo-Json -InputObject @($routes) -Depth 4 -Compress)
    $proxyKey = Digest (ConvertTo-Json -InputObject $policy -Depth 5 -Compress)
    $default = @($routes | Where-Object DestinationPrefix -eq '0.0.0.0/0' | ForEach-Object InterfaceIndex | Sort-Object -Unique)
    [pscustomobject]@{ policy=$policy; route_key=$routeKey; proxy_key=$proxyKey; route_known=$routeKnown
        default_interfaces=$default; tunnel_hints=@($live | ForEach-Object { Safe-Text $_.Name })
        adapters=@($adapters | ForEach-Object { Safe-Text $_.Name }) }
}

function New-Route([string]$Kind, [string]$Source, [string]$Proxy = '', [string]$Reason = '') {
    [pscustomobject]@{ kind=$Kind; source=$Source; proxy=$Proxy; reason=$Reason }
}

function New-ProxyRoute([string]$Value, [string]$Source) {
    $raw = $Value.Trim()
    if (!$raw) { return (New-Route 'unknown' $Source '' 'HTTPS 代理地址为空') }
    if ($raw -notmatch '://') { $raw = 'http://' + $raw }
    $uri = $null
    if ($raw -match '[\s\\@?#]' -or ![Uri]::TryCreate($raw, [UriKind]::Absolute, [ref]$uri) -or
        $uri.UserInfo -or $uri.AbsolutePath -ne '/' -or $uri.Port -eq 0 -or $uri.HostNameType -eq 'IPv6') {
        return (New-Route 'unknown' $Source '' '代理地址含认证、非 IPv4 主机格式或不支持的选项')
    }
    $kind = switch ($uri.Scheme) {
        'http' {'http_proxy'}; 'https' {'https_proxy'}; 'socks5' {'socks5_proxy'}; 'socks5h' {'socks5h_proxy'}; default {'unknown'}
    }
    if ($kind -eq 'unknown') { return (New-Route $kind $Source '' '代理协议不受支持') }
    if ($uri.Port -lt 0 -and $uri.Scheme -notin @('socks5','socks5h')) { return (New-Route 'unknown' $Source '' '代理端口无效') }
    $port = if ($uri.Port -gt 0) { $uri.Port } else { 1080 }
    New-Route $kind $Source ('{0}://{1}:{2}' -f $uri.Scheme,$uri.IdnHost,$port)
}

function Select-WindowsHttpsProxy([string]$Spec) {
    if (!$Spec) { return }
    if ($Spec -notmatch '=') { return $Spec }
    foreach ($item in ($Spec -split ';')) {
        if ($item -match '^\s*https\s*=\s*(.+)$') { return $Matches[1] }
    }
    foreach ($item in ($Spec -split ';')) {
        if ($item -match '^\s*socks\s*=\s*(.+)$') {
            if ($Matches[1] -match '://') { return $Matches[1] }
            return 'socks://' + $Matches[1]
        }
    }
}

function Test-Bypass([string]$List, [Uri]$Target, [bool]$WinInet) {
    $ambiguous = $false
    $separator = if ($WinInet) { ';' } else { ',' }
    foreach ($tokenValue in ($List -split $separator)) {
        $token = $tokenValue.Trim()
        if (!$token) { continue }
        if ($token -eq '*') { return 'bypass' }
        if ($WinInet -and $token -eq '<local>') {
            if (!$Target.IdnHost.Contains('.')) { return 'bypass' }
            continue
        }
        if ($WinInet -and $token -match '^https?://') {
            if (!$token.StartsWith($Target.Scheme + '://', [StringComparison]::OrdinalIgnoreCase)) { continue }
            $token = $token.Substring($token.IndexOf('://') + 3)
        }
        if ($token -match '^[0-9.]+/[0-9]+$' -and !$WinInet) {
            $source = Read-IPv4 $Target.IdnHost
            if (!$source) { continue }
            $network, $prefixLength = $token.Split('/')
            if (!(Read-IPv4 $network) -or [int]$prefixLength -gt 32) { $ambiguous = $true; continue }
            $b = [int]$prefixLength
            $sourceOctets = $source.Split('.')
            $netOctets = $network.Split('.')
            $same = $true
            for ($i=0; $i -lt 4 -and $b -gt 0; $i++) {
                $shift = 8 - [Math]::Min(8,$b)
                if (([int]$sourceOctets[$i] -shr $shift) -ne ([int]$netOctets[$i] -shr $shift)) { $same = $false; break }
                $b -= 8
            }
            if ($same) { return 'bypass' }
            continue
        }
        if ($WinInet -and $token -match '^([^:]+):([0-9]{1,5})$') {
            if ($Target.Port -ne [int]$Matches[2]) { continue }
            $token = $Matches[1]
        }
        if ($WinInet -and $token -match '^[a-z0-9._*?\-]+$') {
            if ($Target.IdnHost -like $token) { return 'bypass' }
        } elseif (!$WinInet -and $token -match '^\.?[a-z0-9._\-]+$') {
            $suffix = $token.TrimStart('.')
            if ($Target.IdnHost -ieq $suffix -or $Target.IdnHost.EndsWith('.' + $suffix,[StringComparison]::OrdinalIgnoreCase)) { return 'bypass' }
        } else { $ambiguous = $true }
    }
    if ($ambiguous) { 'unknown' } else { 'proxy' }
}

function Resolve-Route($Policy, [Uri]$Target, [string]$ManualProxy = '') {
    if ($ManualProxy) {
        $manual = New-ProxyRoute $ManualProxy '手动本地代理'
        if ($manual.kind -in @('http_proxy','socks5_proxy','socks5h_proxy') -and ([Uri]$manual.proxy).IsLoopback) { return $manual }
        return (New-Route 'unknown' '手动本地代理' '' '只允许无认证的本机 HTTP 或 SOCKS5 代理')
    }
    foreach ($name in @('HTTPS_PROXY','ALL_PROXY')) {
        if ($Policy.env[$name]) {
            $decision = Test-Bypass $Policy.env.NO_PROXY $Target $false
            if ($decision -eq 'bypass') { return (New-Route 'system_route' '环境 NO_PROXY 明确例外') }
            if ($decision -eq 'unknown') { return (New-Route 'unknown' $name '' 'NO_PROXY 中有本工具无法确定的表达式') }
            return (New-ProxyRoute $Policy.env[$name] $name)
        }
    }
    if ($Policy.pac) {
        return (New-Route 'unknown' 'Windows PAC' '' '未执行 PAC 脚本，请在设置中选择实际使用的本地代理')
    }
    if ($Policy.ie_proxy) {
        $value = Select-WindowsHttpsProxy $Policy.ie_proxy
        if (!$value) { return (New-Route 'unknown' 'Windows 系统代理' '' '代理按协议分流，但未确定 HTTPS 代理') }
        $decision = Test-Bypass $Policy.ie_bypass $Target $true
        if ($decision -eq 'bypass') { return (New-Route 'system_route' 'Windows 明确代理例外') }
        if ($decision -eq 'unknown') { return (New-Route 'unknown' 'Windows 系统代理' '' '无法完整解释系统代理例外') }
        $route = New-ProxyRoute $value 'Windows 系统代理'
        if ($Policy.wpad -and $route.kind -ne 'unknown') { $route.reason = '使用已知显式代理。WPAD 可能影响其他应用，未执行自动配置' }
        return $route
    }
    if ($Policy.wpad) { return (New-Route 'unknown' 'Windows WPAD' '' '仅发现自动代理发现，未执行自动配置。请手动指定实际本地代理') }
    if ($Policy.winhttp_proxy) {
        $value = Select-WindowsHttpsProxy $Policy.winhttp_proxy
        if (!$value) { return (New-Route 'unknown' 'WinHTTP 默认代理' '' '无法确定 HTTPS 代理') }
        $decision = Test-Bypass $Policy.winhttp_bypass $Target $true
        if ($decision -eq 'bypass') { return (New-Route 'system_route' 'WinHTTP 明确代理例外') }
        if ($decision -eq 'unknown') { return (New-Route 'unknown' 'WinHTTP 默认代理' '' '无法完整解释 WinHTTP 代理例外') }
        return (New-ProxyRoute $value 'WinHTTP 默认代理')
    }
    if (!$Policy.ie_known -or !$Policy.winhttp_known) {
        return (New-Route 'unknown' 'Windows' '' '无法完整核对系统与 WinHTTP 默认代理')
    }
    $note = if ($Policy.env.HTTP_PROXY) { 'HTTP_PROXY 仅作用于 HTTP，本工具发送 HTTPS 请求' } else { '' }
    New-Route 'system_route' '系统当前 IPv4 路由' '' $note
}

function Show-Environment($Snapshot) {
    $p = $Snapshot.policy
    $envFlags = @($p.env.Keys | ForEach-Object { '{0}={1}' -f $_, $(if ($p.env[$_]) { '已设' } else { '未设' }) })
    Say ('活动接口：' + $(if ($Snapshot.adapters.Count) {$Snapshot.adapters -join '、'} else {'UNKNOWN'}))
    Say ('IPv4 默认路由接口编号：' + $(if ($Snapshot.default_interfaces.Count) {$Snapshot.default_interfaces -join ', '} else {'UNKNOWN'}))
    Say ('VPN/TUN 接口迹象：' + $(if ($Snapshot.tunnel_hints.Count) {$Snapshot.tunnel_hints -join '、'} else {'未识别'}))
    Say ('系统代理：{0}，WinHTTP 默认代理：{1}，PAC：{2}，WPAD：{3}' -f `
        $(if ($p.ie_proxy) {'已设'} elseif (!$p.ie_known) {'UNKNOWN'} else {'未设'}), `
        $(if ($p.winhttp_proxy) {'已设'} elseif (!$p.winhttp_known) {'UNKNOWN'} else {'未设'}), `
        $(if ($p.pac) {'已设'} else {'未发现'}), $(if ($p.wpad) {'已启用'} else {'未发现'}))
    Say ($envFlags -join '，')
    Say '系统路由和接口名称只能提供路径线索。检测结果覆盖本工具的请求。' Gray
}

function Get-CurlCapabilities {
    $path = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (!(Test-Path -LiteralPath $path -PathType Leaf) -and [Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess) {
        $path = Join-Path $env:SystemRoot 'Sysnative\curl.exe'
    }
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { return [pscustomobject]@{available=$false; version=$null} }
    $lines = @(& $path --disable --version 2>$null)
    if (!$lines.Count -or $lines[0] -notmatch '^curl (\d+\.\d+\.\d+)') { return [pscustomobject]@{available=$false; version=$null} }
    $v = [version]$Matches[1]
    $protocols = $lines | Where-Object { $_ -match '^Protocols:' } | Select-Object -First 1
    [pscustomobject]@{available=($v -ge [version]'7.55.0' -and $protocols -match '\bhttps\b'); path=$path; version=$v.ToString()
        transfer_exit=($v -ge [version]'7.75.0'); rate=($v -ge [version]'7.84.0')
        proxy_used=($v -ge [version]'8.7.0'); connection_id=($v -ge [version]'8.2.0') }
}

function Resolve-LogDirectory([string]$Override) {
    if (![string]::IsNullOrWhiteSpace($Override)) { return $Override }
    if (![string]::IsNullOrWhiteSpace($env:GNM_LOG_DIR)) { return $env:GNM_LOG_DIR }
    $root = $env:LOCALAPPDATA
    if ([string]::IsNullOrWhiteSpace($root)) { $root = [Environment]::GetFolderPath('LocalApplicationData') }
    Join-Path $root 'GPT-Network-Monitor\Logs'
}

function New-Run([string]$Mode, $Settings, $Snapshot) {
    $folder = $Settings.log_directory
    $id = ([DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')) + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
    $path = $null
    try {
        $null = [IO.Directory]::CreateDirectory($folder)
        $path = Join-Path $folder ($id + '.jsonl')
        $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
        $file.Dispose()
    } catch { $path = $null; Say '无法创建 JSONL，本轮结果仍将在终端显示。' Yellow }
    $run = @{id=$id; mode=$Mode; label=(Safe-Text $Settings.label); settings=$Settings; start=(Stamp); log=$path
        rows=(New-Object System.Collections.Generic.List[object]); ips=@{}; cancelled=$false; stop=''; path_change=0; ip_changes=0
        first_error=@{}; proxy_key=$Snapshot.proxy_key; route_key=$Snapshot.route_key; flags=@{}; any_proxy=$false; notes=@{}
        temp=$null; log_failed=$false; events=(New-Object System.Collections.Generic.List[object])}
    Write-Event $run 'start' @{version=$script:Version; label=$run.label; mode=$Mode; curl=$script:Curl.version
        environment=@{system_proxy=[bool]$Snapshot.policy.ie_proxy; winhttp_proxy=[bool]$Snapshot.policy.winhttp_proxy
           pac=[bool]$Snapshot.policy.pac; wpad=[bool]$Snapshot.policy.wpad; route_known=$Snapshot.route_known
           vpn_tun_hints=$Snapshot.tunnel_hints.Count; default_routes=$Snapshot.default_interfaces.Count
           ipv4_route_fingerprint=$(if ($Snapshot.route_known) { $Snapshot.route_key })}
        parameters=@{connect_timeout=$Settings.connect_timeout; request_timeout=$Settings.request_timeout
                     interval_seconds=$Settings.interval; duration_seconds=$Settings.duration; count=$Settings.count; idle_seconds=$Settings.idle}}
    $run
}

function Write-Event($Run, [string]$Kind, $Data) {
    if ($null -ne $Run.events) {
        try { $Run.events.Add([pscustomobject]@{kind=$Kind; utc=(Stamp); data=$Data}) } catch { }
    }
    if ($Kind -eq 'monitor_round' -and $null -ne $script:ViewCapture) {
        try { Show-MonitorFrame $Run $Data } catch { }
    }
    if (!$Run.log -or $Run.log_failed) { return }
    $entry = [ordered]@{schema=$script:Schema; run_id=$Run.id; time_utc=(Stamp); event=$Kind; data=$Data}
    try { [IO.File]::AppendAllText($Run.log, (($entry | ConvertTo-Json -Depth 9 -Compress) + "`n"), $script:Utf8) }
    catch { $Run.log_failed = $true; Say '日志写入失败，已保存的记录会保留。' Yellow }
}

function Get-TempRoot($Run) {
    if ($Run.temp) { return $Run.temp }
    $base = $env:GNM_TEMP_DIR
    if ([string]::IsNullOrWhiteSpace($base)) {
        $root = $env:TEMP
        if ([string]::IsNullOrWhiteSpace($root)) { $root = [IO.Path]::GetTempPath() }
        $base = Join-Path $root 'GPT-Network-Monitor'
    }
    $null = [IO.Directory]::CreateDirectory($base)
    $temp = Join-Path $base $Run.id
    if (Test-Path -LiteralPath $temp) { throw 'Temporary path already exists' }
    $null = [IO.Directory]::CreateDirectory($temp)
    $Run.temp = $temp
    $temp
}

function Poll-Cancel($Run) {
    if ($Run.cancelled) { return $true }
    try {
        if ($script:CancelKeys -and ![Console]::IsInputRedirected -and [Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true)
            if ($key.Key -in @('C','Escape')) {
                $Run.cancelled = $true
                $Run.stop = 'cancelled'
                Write-Event $Run 'cancel' @{reason='user_key'}
                return $true
            }
        }
    } catch { }
    $false
}

function Wait-Until($Run, [double]$Seconds) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while ($watch.Elapsed.TotalSeconds -lt $Seconds) {
        if (Poll-Cancel $Run) { break }
        Start-Sleep -Milliseconds ([int][Math]::Max(1,[Math]::Min(200,1000*($Seconds-$watch.Elapsed.TotalSeconds))))
    }
}

function Update-Environment($Run, $Snapshot) {
    $routeChanged = $Snapshot.route_key -cne $Run.route_key
    $proxyChanged = $Snapshot.proxy_key -cne $Run.proxy_key
    if (!$routeChanged -and !$proxyChanged) { return }
    $Run.path_change++
    $Run.route_key = $Snapshot.route_key
    $Run.proxy_key = $Snapshot.proxy_key
    Write-Event $Run 'environment_change' @{ipv4_routes_changed=$routeChanged; proxy_policy_changed=$proxyChanged; total=$Run.path_change}
    Say '检测到 IPv4 路由或代理设置变化，分开记录变化前后的样本。' Yellow
}

function Quote-Argument([string]$Value) {
    '"' + [regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1') + '"'
}

function Get-CurlIdleRate([int]$IdleSeconds, [int]$RequestTimeout) {
    $frequency = [int][Math]::Floor(3600 / ($IdleSeconds + $RequestTimeout))
    '{0}/h' -f [Math]::Max(1,$frequency)
}

function Number($Value) {
    $parsed = 0.0
    if ([double]::TryParse([string]$Value, [Globalization.NumberStyles]::Float, $script:Invariant, [ref]$parsed) -and
        $parsed -ge 0 -and ![double]::IsInfinity($parsed) -and ![double]::IsNaN($parsed)) { $parsed }
}

function Phase([object]$End, [object]$Start) {
    if ($null -ne $End -and $null -ne $Start -and $End -ge $Start) { [Math]::Round(($End-$Start)*1000,3) }
}

function Get-Outcome($Row) {
    $proxy = $Row.path -in @('http_proxy','https_proxy','socks5_proxy','socks5h_proxy')
    $exitCode = $Row.curl_exit
    $http = $Row.http
    if (!$Row.dispatched) { return 'PATH_UNKNOWN' }
    if ($Row.proxy_used -eq 0 -and $null -ne $Row.proxy_used -and $proxy) { return 'PROXY_PATH_MISMATCH' }
    if ($exitCode -in 51,58,59,60,77,82,83,90,91 -or $Row.ssl_verify_result -gt 0) { return 'TLS_CERTIFICATE' }
    if ($Row.proxy_connect_http -ge 300) { return 'PROXY_TUNNEL' }
    if ($exitCode -eq 5) { return 'PROXY_DNS' }
    if ($exitCode -eq 6) { return 'DNS' }
    if ($exitCode -eq 7) { if ($proxy) { return 'PROXY_TCP' }; return 'TCP' }
    if ($exitCode -eq 97) { return 'PROXY_TUNNEL' }
    if ($exitCode -eq 28) { return 'TIMEOUT' }
    if ($exitCode -in 35,53,54,66,80,98) { return 'TLS' }
    if ($exitCode -eq 52) { return 'PEER_CLOSED_NO_RESPONSE' }
    if ($exitCode -in 55,56) { return 'CONNECTION_IO' }
    if ($exitCode -eq 63) { return 'RESPONSE_TOO_LARGE' }
    if ($null -eq $exitCode -or $exitCode -ne 0 -or $http -lt 100) { return 'UNKNOWN' }
    if ($http -in 401,403,429) { return "HTTP_$http" }
    if ($http -ge 500) { return 'HTTP_5XX' }
    if ($http -ge 400) { return 'HTTP_4XX' }
    if ($http -ge 300) { return 'HTTP_REDIRECT' }
    'HTTP_OK'
}

function Get-FailureStage($Row) {
    $viaProxy = $Row.path -in @('http_proxy','https_proxy','socks5_proxy','socks5h_proxy')
    switch ($Row.outcome) {
        'PATH_UNKNOWN' { return 'route_resolution' }
        'PROXY_PATH_MISMATCH' { return 'route_evidence' }
        'PROXY_DNS' { return 'proxy_name_resolution' }
        'DNS' { return 'name_resolution' }
        'PROXY_TCP' { return 'tcp_to_proxy' }
        'TCP' { return 'tcp_first_hop' }
        'PROXY_TUNNEL' { return 'proxy_tunnel' }
        { $_ -in @('TLS','TLS_CERTIFICATE') } { return 'tls' }
        'TIMEOUT' {
            if ($Row.raw_seconds.time_appconnect -gt 0 -or $Row.http -gt 0) { return 'http_response_timeout' }
            if ($Row.raw_seconds.time_connect -gt 0) {
                if ($viaProxy) { return 'proxy_or_tls_timeout' }
                return 'tls_or_transfer_setup_timeout'
            }
            if ($Row.raw_seconds.time_namelookup -gt 0) { return 'first_hop_tcp_timeout' }
            return 'timeout_stage_unknown'
        }
        { $_ -like 'HTTP_*' } { return 'http' }
        'LOCAL_RUNTIME' { return 'local_component' }
        default { 'unknown' }
    }
}

function Convert-Transfer($Raw, $Route, $Target, [string]$Method, [string]$ConnectionMode, [bool]$Warmup, [string]$ProcessId, [string]$Observed) {
    $rawTimes = [ordered]@{}
    foreach ($n in @('time_namelookup','time_connect','time_appconnect','time_pretransfer','time_starttransfer','time_total')) { $rawTimes[$n] = Number $Raw[$n] }
    $code = Number $Raw.http_code
    $exitCode = Number $Raw.exitcode
    $new = Number $Raw.num_connects
    $tlsVerify = Number $Raw.ssl_verify_result
    $isProxy = $Route.kind -in @('http_proxy','https_proxy','socks5_proxy','socks5h_proxy')
    $reuse = if ($ConnectionMode -eq 'warm' -and !$Warmup -and $null -ne $exitCode -and $exitCode -eq 0 -and
                 $code -ge 100 -and $null -ne $new) { if ($new -eq 0) {'reused'} else {'new'} }
             elseif ($new -gt 0) {'new'} else {'unknown'}
    $r = [pscustomobject][ordered]@{
        target=$Target.IdnHost + $Target.AbsolutePath; method=$Method; path=$Route.kind; path_source=$Route.source
        path_limit=$Route.reason; connection_mode=$ConnectionMode; transfer_process=$ProcessId; warmup=$Warmup
        dispatched=$true; observed_end_utc=$Observed; http=$code; proxy_connect_http=(Number $Raw.http_connect)
        curl_exit=$exitCode; new_connections=$new; reuse=$reuse; connection_id=(Number $Raw.conn_id)
        proxy_used=(Number $Raw.proxy_used); ssl_verify_result=$tlsVerify; tls='unknown'; outcome='unknown'; stage='unknown'; success=$false
        raw_seconds=$rawTimes; dns_ms=$null; tcp_ms=$null; proxy_negotiation_ms=$null; tls_ms=$null; proxy_and_tls_ms=$null
        ttfb_ms=(Phase $rawTimes.time_starttransfer 0); wait_after_ready_ms=(Phase $rawTimes.time_starttransfer $rawTimes.time_pretransfer)
        total_ms=(Phase $rawTimes.time_total 0); request_bytes=(Number $Raw.size_request); response_header_bytes=(Number $Raw.size_header)
        response_body_bytes=(Number $Raw.size_download); timing_scope=$null; expected_http=$null; body=$null
    }
    $r.outcome = Get-Outcome $r
    $r.stage = Get-FailureStage $r
    if ($r.outcome -eq 'TLS_CERTIFICATE') { $r.tls = 'failed' }
    elseif ($null -ne $tlsVerify -and $tlsVerify -eq 0 -and ($rawTimes.time_appconnect -gt 0 -or $reuse -eq 'reused')) { $r.tls = 'verified' }
    if ($new -gt 0 -and $rawTimes.time_connect -gt 0) {
        $r.dns_ms = Phase $rawTimes.time_namelookup 0
        $r.tcp_ms = Phase $rawTimes.time_connect $rawTimes.time_namelookup
        if ($rawTimes.time_appconnect -gt 0) {
            if ($isProxy) { $r.proxy_and_tls_ms = Phase $rawTimes.time_appconnect $rawTimes.time_connect }
            else { $r.tls_ms = Phase $rawTimes.time_appconnect $rawTimes.time_connect }
        }
    }
    $r.timing_scope = if ($isProxy) {'DNS/TCP 为 curl 所见的代理第一跳，代理协商与目标 TLS 分段 UNKNOWN'}
                      else {'DNS/TCP/TLS 为 curl 所见的系统路径，VPN/TUN 中间阶段 UNKNOWN'}
    $r.success = ($r.outcome -eq 'HTTP_OK' -and $r.tls -eq 'verified')
    $r
}

function New-Skipped($Route, [Uri]$Uri, [string]$Method, [string]$Mode) {
    [pscustomobject]@{target=$Uri.IdnHost + $Uri.AbsolutePath; method=$Method; path=$Route.kind; path_source=$Route.source
        path_limit=$Route.reason; connection_mode=$Mode; transfer_process=$null; warmup=$false; dispatched=$false
        observed_end_utc=(Stamp); http=$null; proxy_connect_http=$null; curl_exit=$null; success=$false
        tls='unknown'; outcome='PATH_UNKNOWN'; stage='route_resolution'; reuse='unknown'; total_ms=$null; body=$null}
}

function Test-Transport($Run, [string]$Url, [string]$Method='GET', [int]$Count=1, [string]$Mode='cold',
                        [switch]$Body, [int]$Idle=0) {
    if (Poll-Cancel $Run) { return }
    $target = [Uri]$Url
    if ($target.Scheme -ne 'https' -or $target.UserInfo -or $target.Query -or $target.Fragment) { throw 'Unsupported target URL' }
    $policy = Get-ProxyInputs
    if ((Digest (ConvertTo-Json -InputObject $policy -Depth 5 -Compress)) -cne $Run.proxy_key) {
        Update-Environment $Run (Get-Snapshot)
    }
    $route = Resolve-Route $policy $target $Run.settings.manual
    if ($route.kind -eq 'system_route' -and $Run.any_proxy -and $Run.path_change -gt 0 -and
        $route.source -eq '系统当前 IPv4 路由') {
        $route = New-Route 'unknown' $route.source '' '检测期间原代理消失，未自动走当前系统路由发出后续请求'
    }
    if ($route.kind -eq 'unknown') { New-Skipped $route $target $Method $Mode; return }
    if (!$script:Curl.available) { New-Skipped (New-Route 'unknown' 'curl' '' '系统 curl.exe 缺失或不支持 HTTPS') $target $Method $Mode; return }
    if ($route.kind -eq 'https_proxy' -and [version]$script:Curl.version -lt [version]'7.87.0') {
        New-Skipped (New-Route 'unknown' $route.source '' '旧版 Windows curl 的 HTTPS 代理支持无法确认') $target $Method $Mode; return
    }
    if ($Mode -eq 'warm' -and (!$script:Curl.transfer_exit -or ($Idle -gt 0 -and !$script:Curl.rate))) {
        New-Skipped (New-Route 'unknown' $route.source '' '该版 curl 不提供所需的逐请求状态或间隔能力') $target $Method $Mode; return
    }
    $tokens = @('http_code','http_connect','ssl_verify_result','num_connects','time_namelookup','time_connect','time_appconnect',
               'time_pretransfer','time_starttransfer','time_total','size_request','size_header','size_download')
    if ($script:Curl.transfer_exit) { $tokens += 'exitcode' }
    if ($script:Curl.proxy_used) { $tokens += 'proxy_used' }
    if ($script:Curl.connection_id) { $tokens += 'conn_id' }
    $fmt = '\n@GNM2@' + (($tokens | ForEach-Object { '%{' + $_ + '}' }) -join '|') + '\n'
    $arguments = @('--disable','--silent','--ipv4','--http1.1','--proto','=https','--connect-timeout',
                   [string]$Run.settings.connect_timeout,'--max-time',[string]$Run.settings.request_timeout,
                   '--max-filesize','524288','--write-out',$fmt)
    if ($route.kind -eq 'system_route') { $arguments += @('--proxy','','--noproxy','*') }
    else { $Run.any_proxy = $true; $arguments += @('--proxy',$route.proxy,'--noproxy','') }
    if ($Method -eq 'HEAD') { $arguments += '--head' }
    if ($Idle -gt 0) { $arguments += @('--rate',(Get-CurlIdleRate $Idle $Run.settings.request_timeout)) }
    $bodyPath = $null
    if ($Body) {
        if ($Count -ne 1) { throw 'Unexpected multiple body transfers' }
        $bodyPath = Join-Path (Get-TempRoot $Run) ([Guid]::NewGuid().ToString('N') + '.body')
    }
    $arguments += @('--output',$(if ($bodyPath) { $bodyPath } else {'NUL'}),'--url',$target.AbsoluteUri) * $Count
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $script:Curl.path
    $info.Arguments = ($arguments | ForEach-Object { Quote-Argument ([string]$_) }) -join ' '
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($name in @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY','SSLKEYLOGFILE')) { $info.EnvironmentVariables.Remove($name) }
    $proc = New-Object Diagnostics.Process
    $proc.StartInfo = $info
    $processToken = [Guid]::NewGuid().ToString('N').Substring(0,10)
    $seen = New-Object System.Collections.Generic.List[object]
    $running = $false
    $exit = $null
    try {
        $running = $proc.Start()
        if (!$running) { throw 'curl did not start' }
        $null = $proc.StandardError.ReadToEndAsync()
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $limit = 10 + $Count * (2 * $Run.settings.request_timeout + $Idle)
        $next = $proc.StandardOutput.ReadLineAsync()
        while ($true) {
            if ((Poll-Cancel $Run) -or $clock.Elapsed.TotalSeconds -gt $limit) { break }
            if (!$next.Wait(120)) { continue }
            $line = $next.GetAwaiter().GetResult()
            if ($null -eq $line) { break }
            if ($line.StartsWith('@GNM2@')) {
                $field = $line.Substring(6).Split('|')
                if ($field.Count -eq $tokens.Count) {
                    $record = @{}
                    for ($i=0; $i -lt $tokens.Count; $i++) { $record[$tokens[$i]] = $field[$i] }
                    $seen.Add(@{time=(Stamp); raw=$record})
                }
            }
            $next = $proc.StandardOutput.ReadLineAsync()
        }
        if (!$proc.HasExited) {
            if (!$Run.cancelled -and $clock.Elapsed.TotalSeconds -le $limit) { $null = $proc.WaitForExit(1000) }
            if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        }
        $exit = $proc.ExitCode
        if (!$seen.Count -and !$Run.cancelled) { $seen.Add(@{time=(Stamp);raw=@{exitcode=$exit}}) }
        for ($i=0; $i -lt $seen.Count; $i++) {
            $entry = $seen[$i]
            if (!$script:Curl.transfer_exit -and $Count -eq 1) { $entry.raw.exitcode = $exit }
            $row = Convert-Transfer $entry.raw $route $target $Method $Mode ($Mode -eq 'warm' -and $i -eq 0) $processToken $entry.time
            if ($bodyPath -and $row.success -and [IO.File]::Exists($bodyPath)) {
                if ((Get-Item -LiteralPath $bodyPath).Length -le 524288) { $row.body = [IO.File]::ReadAllText($bodyPath) }
            }
            $row
        }
        if (!$Run.cancelled -and $seen.Count -lt $Count) { Write-Event $Run 'incomplete_transfer' @{target=$target.IdnHost; expected=$Count; collected=$seen.Count; exit=$exit} }
    } catch {
        $row = New-Skipped (New-Route 'unknown' $route.source '' '本地 curl 执行或写入失败') $target $Method $Mode
        $row.outcome = 'LOCAL_RUNTIME'
        $row.stage = 'local_component'
        $row
    } finally {
        if ($running -and !$proc.HasExited) { try { $proc.Kill(); $proc.WaitForExit() } catch {} }
        $proc.Dispose()
        if ($bodyPath) { try { [IO.File]::Delete($bodyPath) } catch {} }
    }
}

function Keep-Transfer($Run, $Row, [int]$Expected = 0, [int]$Round = 0) {
    if (!$Row) { return }
    if ($Expected) {
        $Row.expected_http = $Expected
        if ($Row.http -ne $Expected) {
            $Row.success = $false
            if ($Row.outcome -eq 'HTTP_OK') { $Row.outcome = 'HTTP_UNEXPECTED' }
        }
        elseif ($Expected -eq 401 -and $Row.tls -eq 'verified' -and $Row.curl_exit -eq 0) { $Row.success = $true }
    }
    $clean = [ordered]@{}
    foreach ($property in $Row.PSObject.Properties) {
        if ($property.Name -ne 'body') { $clean[$property.Name] = $property.Value }
    }
    $clean.round = $Round
    if (!$Row.success -and !$Run.first_error.ContainsKey($Row.target)) {
        $Run.first_error[$Row.target] = [ordered]@{target=$Row.target; outcome=$Row.outcome; stage=$Row.stage
                                                  at=$Row.observed_end_utc; curl_exit=$Row.curl_exit; http=$Row.http}
    }
    $Run.rows.Add([pscustomobject]$clean)
    Write-Event $Run 'transfer' $clean
}

function Probe($Run, [string]$URL, [string]$Method='GET', [int]$Expected=0, [switch]$Body, [int]$Round=0) {
    foreach ($row in @(Test-Transport $Run $URL $Method -Body:$Body)) {
        Keep-Transfer $Run $row $Expected $Round
        $row
    }
}

function Show-Transfer([string]$Label, $Row) {
    if (!$Row) { return }
    $color = if ($Row.success -and $Row.outcome -eq 'HTTP_OK') { 'Green' }
             elseif ($Row.outcome -in @('PATH_UNKNOWN','UNKNOWN')) { 'Gray' }
             elseif ($Row.outcome -in @('HTTP_401','HTTP_403','HTTP_429','HTTP_REDIRECT')) { 'Yellow' } else { 'Red' }
    $elapsed = if ($null -ne $Row.total_ms) { " · $($Row.total_ms) ms" } else { '' }
    $http = if ($Row.http -gt 0) { " HTTP $($Row.http)" } else { '' }
    $code = if ($null -ne $Row.curl_exit -and $Row.curl_exit -ne 0) { " · curl $($Row.curl_exit)" } else { '' }
    $stage = if (!$Row.success -and $Row.stage) { ' · ' + $Row.stage } else { '' }
    Say ('{0}  {1}{2}{3}{4}{5} · {6}{7}' -f $Label,$Row.outcome,$http,$elapsed,$code,$stage,$Row.path_source, $(if ($Row.path_limit){' · '+$Row.path_limit}else{''})) $color
}

function Get-Distribution($InputValues) {
    $values = @($InputValues | Where-Object { $null -ne $_ } | Sort-Object)
    $n = $values.Count
    if (!$n) { return [pscustomobject]@{n=0} }
    $avg = [double]($values | Measure-Object -Average).Average
    $half = [int][Math]::Floor($n/2)
    $median = if ($n % 2) { $values[$half] } else { ($values[$half-1] + $values[$half])/2 }
    $variance = if ($n -gt 1) { ($values | ForEach-Object { [Math]::Pow($_-$avg,2) } | Measure-Object -Sum).Sum / ($n-1) }
    [pscustomobject][ordered]@{n=$n; min=$values[0]; max=$values[-1]; mean=[Math]::Round($avg,3); median=[Math]::Round($median,3)
        p95=$values[([int][Math]::Ceiling(0.95*$n))-1]; p99=$(if ($n -ge 100) {$values[([int][Math]::Ceiling(0.99*$n))-1]})
        sample_sd=$(if ($null -ne $variance) {[Math]::Round([Math]::Sqrt($variance),3)}) }
}

function Get-Statistics($Rows) {
    $attempts = @($Rows | Where-Object { $_.dispatched -and !$_.warmup })
    $success = @($attempts | Where-Object success)
    $timeouts = @($attempts | Where-Object outcome -eq 'TIMEOUT').Count
    $delta = @(for ($i=1; $i -lt $attempts.Count; $i++) {
        $a=$attempts[$i-1]; $b=$attempts[$i]
        if ($a.success -and $b.success -and $a.target -eq $b.target -and $a.path -eq $b.path -and
            $null -ne $a.total_ms -and $null -ne $b.total_ms) { [Math]::Abs($a.total_ms-$b.total_ms) }
    })
    $counts = [ordered]@{}
    foreach ($field in @('total_ms','dns_ms','tcp_ms','tls_ms','proxy_and_tls_ms','ttfb_ms','wait_after_ready_ms')) {
        $counts[$field] = Get-Distribution @($success | ForEach-Object { $_.$field })
    }
    [pscustomobject][ordered]@{requests=$attempts.Count; successful=$success.Count; timeouts=$timeouts
        success_pct=$(if ($attempts.Count) {[Math]::Round(100*$success.Count/$attempts.Count,2)})
        timeout_pct=$(if ($attempts.Count) {[Math]::Round(100*$timeouts/$attempts.Count,2)})
        reused=@($success | Where-Object reuse -eq 'reused').Count; timing=$counts; adjacent_success_delta_ms=(Get-Distribution $delta)}
}

function Show-Statistics([string]$Label, $S) {
    Say ("$Label · 成功 $($S.successful)/$($S.requests) · 超时 $($S.timeouts)/$($S.requests) · 成功率 $($S.success_pct)% · 超时率 $($S.timeout_pct)%")
    foreach ($metric in $S.timing.Keys) {
        $d=$S.timing[$metric]
        if (!$d.n) { Say ('  {0,-24} UNKNOWN' -f $metric) Gray; continue }
        $p99 = if ($null -ne $d.p99) { $d.p99 } else {'UNKNOWN'}
        $sd = if ($null -ne $d.sample_sd) {$d.sample_sd} else {'UNKNOWN'}
        Say ('  {0,-24} n={1} min={2} mean={3} median={4} P95={5} P99={6} max={7} SD={8} ms' -f `
              $metric,$d.n,$d.min,$d.mean,$d.median,$d.p95,$p99,$d.max,$sd)
    }
    $a = $S.adjacent_success_delta_ms
    if ($a.n) { Say "相邻成功请求总耗时绝对差：均值 $($a.mean) ms，最大 $($a.max) ms，n=$($a.n)。" }
}

function Read-ExitDecision($Sources, [string]$Expected = '') {
    $observed = @($Sources | Where-Object { $_.ip })
    $unique = @($observed | ForEach-Object ip | Sort-Object -Unique)
    $state = if ($unique.Count -gt 1) { 'DIFFERENT' } elseif ($observed.Count -ge 2) { 'CONSISTENT' }
             elseif ($observed.Count -eq 1) { 'SINGLE' } else { 'UNKNOWN' }
    $strict = if (!$Expected) {'NOT_REQUESTED'} elseif (!$unique.Count) {'UNKNOWN'}
              elseif (@($unique | Where-Object { $_ -ne $Expected }).Count) {'MISMATCH'}
              elseif ($state -eq 'CONSISTENT') {'MATCH'} else {'SINGLE_MATCH'}
    [pscustomobject]@{state=$state; strict=$strict; values=$unique; baseline=$(if($state -eq 'CONSISTENT'){$unique[0]}); sources=$Sources}
}

function Get-IpToken($Run, [string]$IP) {
    if (!$IP) { return $null }
    if (!$Run.ips.ContainsKey($IP)) { $Run.ips[$IP] = 'ipv4-' + ($Run.ips.Count + 1) }
    $Run.ips[$IP]
}

function Get-ExitIPv4($Run, [int]$Round=0, [string]$Expected='') {
    $entries = @(foreach ($name in $script:IpSources.Keys) {
        if (Poll-Cancel $Run) { break }
        if ($name -eq 'icanhazip' -and $Run.flags.ip_observed -ge 2) { break }
        $r = Probe $Run $script:IpSources[$name] -Expected 200 -Body -Round $Round
        $ip = if ($r -and $r.success -and $r.body) { Read-PublicIPv4 $r.body }
        if ($ip) { $Run.flags.ip_observed++ }
        [pscustomobject]@{source=$name;ip=$ip;status=$(if (!$r) {'UNKNOWN'} elseif($r.success -and !$ip){'INVALID_IPV4_RESPONSE'} else{$r.outcome});at=(Stamp)}
    })
    $Run.flags.ip_observed = 0
    $d = Read-ExitDecision $entries $Expected
    $Run.view_exit = $d
    $safe = @(foreach ($item in $entries) { @{source=$item.source; masked=(Mask-IPv4 $item.ip); token=(Get-IpToken $Run $item.ip); status=$item.status; at=$item.at} })
    Write-Event $Run 'exit_ipv4' @{round=$Round; state=$d.state; strict=$d.strict; sources=$safe}
    foreach ($item in $entries) {
        if ($item.ip) { Say "$($item.source)  $($item.ip)" Green } else { Say "$($item.source)  $($item.status)" Yellow }
    }
    $color = if ($d.state -eq 'CONSISTENT') {'Green'} elseif ($d.state -eq 'UNKNOWN') {'Gray'} else {'Yellow'}
    Say "出口一致性 $($d.state)" $color
    if ($Expected) { Say "STRICT $($d.strict)" $(if ($d.strict -eq 'MISMATCH') {'Red'} elseif($d.strict -eq 'MATCH'){'Green'} else{'Yellow'}) }
    if ($d.state -eq 'DIFFERENT') { Say '不同来源观察到不同地址。可核对分流、轮换和代理日志，本轮不建立统一出口。' Yellow }
    $d
}

function Resolve-A($Run, [string]$Name) {
    if (Poll-Cancel $Run) { return }
    $result = @{target=$Name; result='unknown'; count=0; elapsed_ms=$null; category='DNS_UNAVAILABLE'}
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
        $resolver = Get-Command Resolve-DnsName -ErrorAction Stop
        if (!$resolver.Parameters.ContainsKey('QuickTimeout')) { throw 'quick timeout unavailable' }
        $answer = @(& $resolver -Name $Name -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
                   Where-Object { $_.Type -eq 'A' -and $_.IPAddress })
        $result.count = $answer.Count
        $result.result = if ($answer.Count) {'pass'} else {'unknown'}
        $result.category = if ($answer.Count) {'DNS_A_ANSWER'} else {'DNS_A_NO_ANSWER'}
    } catch {
        if ($resolver) { $result.result='failed'; $result.category='DNS_A_FAILED' }
    }
    $result.elapsed_ms = [Math]::Round($timer.Elapsed.TotalMilliseconds,3)
    Write-Event $Run 'system_dns_ipv4' $result
    Say "Windows DNS A $($result.category) · 回答 $($result.count) · $($result.elapsed_ms) ms" $(if($result.result -eq 'pass'){'Green'}else{'Yellow'})
    Say '系统 DNS 样本独立于代理端远程 DNS。' Gray
}

function Get-Geography($Run, [string]$IP) {
    if (!$IP) { Say '地理及 ASN 资料 UNKNOWN。' Gray; return }
    $row = Probe $Run 'https://ipwho.is/' -Expected 200 -Body
    $data = $null
    if ($row -and $row.success -and $row.body) { try { $data = $row.body | ConvertFrom-Json -ErrorAction Stop } catch {} }
    if (!$data -or $data.success -ne $true -or (Read-PublicIPv4 ([string]$data.ip)) -ne $IP) {
        Write-Event $Run 'geo' @{source='ipwho.is'; result='UNKNOWN'; ip=(Mask-IPv4 $IP)}
        Say 'ipwho.is 地区及 ASN 资料 UNKNOWN。资料不可用或出口与基准不同。' Yellow
        return
    }
    $result = [ordered]@{source='ipwho.is'; ip=(Mask-IPv4 $IP); at=(Stamp)
        country=(Safe-Text $data.country); region=(Safe-Text $data.region); city=(Safe-Text $data.city)
        asn=$(if ([string]$data.connection.asn -match '^\d{1,12}$') { 'AS' + $data.connection.asn })
        org=(Safe-Text $data.connection.org); isp=(Safe-Text $data.connection.isp) }
    Write-Event $Run 'geo' $result
    Say "国家／地区／城市 $($result.country) / $($result.region) / $($result.city)"
    Say "ASN $($result.asn) · 组织 $($result.org) · ISP $($result.isp)"
    Say "来源 ipwho.is · $($result.at) · IP 情报仅供参考。" Gray
}

function Get-OfficialStatus($Run) {
    $row = Probe $Run $script:Status -Expected 200 -Body
    $data = $null
    if ($row -and $row.success -and $row.body) { try {$data = $row.body | ConvertFrom-Json -ErrorAction Stop} catch{} }
    $indicator = [string]$data.status.indicator
    if (!$data -or $indicator -notin @('none','minor','major','critical','maintenance')) { $indicator = 'unknown' }
    $components = @()
    if ($indicator -ne 'unknown') {
        foreach ($item in @($data.components)) {
            if ($item.name -match 'ChatGPT|OpenAI API|^(API|Codex)$' -and
                $item.status -in @('operational','degraded_performance','partial_outage','major_outage','under_maintenance')) {
                $components += @{name=(Safe-Text $item.name); status=[string]$item.status}
            }
            if ($components.Count -ge 12) { break }
        }
    }
    $result = @{source='OpenAI Status'; indicator=$indicator; components=$components}
    Write-Event $Run 'official_status' $result
    Say "官方服务状态 $indicator" $(if ($indicator -eq 'none') {'Green'} elseif ($indicator -eq 'unknown') {'Gray'} else {'Yellow'})
    foreach ($item in $components) { Say "  $($item.name) · $($item.status)" }
    $result
}

function Test-OpenAI($Run, [switch]$ConnectionDetails) {
    $chat = Probe $Run $script:Chat 'HEAD'
    $api = Probe $Run $script:Api 'GET' -Expected 401
    Show-Transfer 'ChatGPT 首页 HEAD' $chat
    Show-Transfer 'OpenAI API GET' $api
    if ($api -and $api.success -and $api.http -eq 401) { Say 'API 已返回未认证响应，账号权限和模型调用未执行。' Gray }
    $null = Get-OfficialStatus $Run
    if ($ConnectionDetails -and !(Poll-Cancel $Run)) {
        Say 'ChatGPT 首页独立连接与同一进程复用检查'
        Test-Reuse $Run $script:Chat 'HEAD' 0 0 2
    }
    if ($chat -and $chat.success -and $api -and $api.success) { Say '两项目标服务已收到预期类型的 HTTPS 响应。' Green }
    else { Say '部分 OpenAI 目标仍需确认。这个结果独立于通用网络判断。' Yellow }
}

function Test-Latency($Run) {
    $rows = @(for ($n=0; $n -lt $Run.settings.count; $n++) {
        if (Poll-Cancel $Run) { break }
        $row = Probe $Run $script:Bench -Expected 204
        Show-Transfer ('独立请求 ' + ($n+1)) $row
        if ($row) { $row }
        if ($n+1 -lt $Run.settings.count) { Wait-Until $Run 0.75 }
    })
    Show-Statistics '独立进程请求' (Get-Statistics $rows)
}

function Test-Reuse($Run, [string]$Url, [string]$Method, [int]$Expected, [int]$Idle, [int]$Count) {
    $cold = @(foreach ($n in 1..$Count) {
        if (Poll-Cancel $Run) { break }
        $r=Probe $Run $Url $Method $Expected
        if ($r) { Show-Transfer ("独立连接 $n") $r; $r }
        if ($n -lt $Count) { Wait-Until $Run 0.75 }
    })
    if (!(Poll-Cancel $Run) -and $Idle -gt 0) { Say "同一进程空闲复用检查，发起间隔至少为所选 $Idle 秒加单请求时限。按 C 或 Esc 可结束。" }
    $warm = @(Test-Transport $Run $Url $Method ($Count+1) 'warm' -Idle $Idle)
    foreach ($r in $warm) {
        Keep-Transfer $Run $r $Expected
        $label = if ($r.warmup) {'预热请求'} elseif ($r.reuse -eq 'reused') {'复用请求'} elseif ($r.reuse -eq 'new') {'重新建连'} else {'复用待确认'}
        Show-Transfer $label $r
    }
    $coldValid = @($cold | Where-Object { $_.new_connections -gt 0 })
    $reused = @($warm | Where-Object { !$_.warmup -and $_.reuse -eq 'reused' })
    if ($coldValid.Count) { Show-Statistics '已确认新建连接' (Get-Statistics $coldValid) }
    else { Say '未确认新建连接样本。' Gray }
    if ($reused.Count) { Show-Statistics '同一 curl 进程的已确认复用请求' (Get-Statistics $reused) }
    else { Say '请求未获得复用证据。重新建立和本地功能受限的样本均保留。' Yellow }
    Write-Event $Run 'reuse_summary' @{requested=$Count; idle_seconds=$Idle; confirmed_new=$coldValid.Count; confirmed_reused=$reused.Count
        confirmed_reopened=@($warm | Where-Object { !$_.warmup -and $_.reuse -eq 'new' }).Count
        continuous_stream='UNKNOWN'}
    Say '空闲复用与独立长连接流式传输分别验收；本工具此处只测空闲复用。' Gray
}

function New-MonitorState {
    [pscustomobject]@{consecutive=0; first_failed=$null; last_failed=$null; last_success=$null; baseline=$null; exit_changes=0; events=0}
}

function Step-Monitor($State, [bool]$Success, [bool]$Dispatched, [string]$Now, [string]$ConfirmedIP) {
    $events = @()
    if ($ConfirmedIP) {
        if ($State.baseline -and $ConfirmedIP -ne $State.baseline) {
            $State.exit_changes++
            $events += @{type='exit_change'; at=$Now; before=$State.baseline; after=$ConfirmedIP}
        }
        $State.baseline = $ConfirmedIP
    }
    if ($Dispatched) {
        if ($Success) {
            if ($State.first_failed) {
                $lower=([DateTimeOffset]::Parse($State.last_failed)-[DateTimeOffset]::Parse($State.first_failed)).TotalSeconds
                $upper=$(if ($State.last_success) { ([DateTimeOffset]::Parse($Now)-[DateTimeOffset]::Parse($State.last_success)).TotalSeconds })
                $events += @{type='recovery'; first_failed=$State.first_failed; last_success_before=$State.last_success
                             last_failed=$State.last_failed; recovered=$Now; consecutive=$State.consecutive
                             observed_lower_seconds=[Math]::Round($lower,3); observation_upper_seconds=$upper}
                $State.first_failed=$null
                $State.last_failed=$null
            }
            $State.last_success=$Now
            $State.consecutive=0
        } else {
            $State.consecutive++
            $State.last_failed=$Now
            if (!$State.first_failed) {
                $State.events++
                $State.first_failed=$Now
                $events += @{type='failure_start'; first_failed=$Now; last_success_before=$State.last_success}
            } elseif ($State.consecutive -eq 2) {
                $events += @{type='consecutive_failure'; first_failed=$State.first_failed; current=$Now; consecutive=2}
            }
        }
    }
    $events
}

function Test-Monitor($Run) {
    $state = New-MonitorState
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $round = 0
    while ($clock.Elapsed.TotalSeconds -lt $Run.settings.duration -and !(Poll-Cancel $Run)) {
        $round++
        $roundStart = $clock.Elapsed.TotalSeconds
        Update-Environment $Run (Get-Snapshot)
        $pathBefore = $Run.path_change
        Say ('第 {0} 轮 · 已观察 {1:F1} 秒 · 按 C 或 Esc 取消' -f $round,$roundStart)
        $ip = Get-ExitIPv4 $Run $round
        $row = Probe $Run $script:Bench -Expected 204 -Round $round
        Show-Transfer '通用 HTTPS' $row
        Update-Environment $Run (Get-Snapshot)
        $activeIP = if ($pathBefore -eq $Run.path_change) {$ip.baseline}
        foreach ($evt in @(Step-Monitor $state ([bool]$row.success) ([bool]$row.dispatched) (Stamp) $activeIP)) {
            if ($evt.type -eq 'exit_change') {
                Say "出口变化 $($evt.before) → $($evt.after)" Yellow
                $evt.before_token = Get-IpToken $Run $evt.before
                $evt.after_token = Get-IpToken $Run $evt.after
                $evt.before = Mask-IPv4 $evt.before
                $evt.after = Mask-IPv4 $evt.after
                $evt.sources = @($ip.sources | Where-Object ip | ForEach-Object source)
            } else { Say "时序事件 $($evt.type) · $($evt.first_failed)" Yellow }
            Write-Event $Run 'monitor_event' $evt
        }
        Write-Event $Run 'monitor_round' @{round=$round; elapsed_seconds=[Math]::Round($roundStart,3); outcome=$row.outcome
            consecutive_failures=$state.consecutive; exit_state=$ip.state; path_changed_during_round=($Run.path_change -ne $pathBefore)
            elapsed_after_seconds=[Math]::Round($clock.Elapsed.TotalSeconds,3)}
        if ($Run.cancelled) { break }
        $left = $Run.settings.duration - $clock.Elapsed.TotalSeconds
        $next = $roundStart + $Run.settings.interval - $clock.Elapsed.TotalSeconds
        if ($next -le 0) { $next = $Run.settings.interval }
        if ($left -gt 0) { Wait-Until $Run ([Math]::Min($left,$next)) }
    }
    Write-Event $Run 'monitor_summary' @{rounds=$round; observed_seconds=[Math]::Round($clock.Elapsed.TotalSeconds,3)
        exit_changes=$state.exit_changes; fault_sequences=$state.events; pending_first_failed=$state.first_failed; last_success=$state.last_success}
    $Run.ip_changes=$state.exit_changes
    Say "持续检测：$round 轮，出口变化 $($state.exit_changes) 次，故障序列 $($state.events) 次。"
    Say '故障和恢复时间为采样边界，持续流式连接未验证。' Gray
}

function Save-Summary($Run) {
    $r = @($Run.rows.ToArray())
    $dispatched = @($r | Where-Object dispatched)
    $end = Stamp
    $size = 0L
    foreach ($row in $dispatched) {
        $size += [long]$row.request_bytes + [long]$row.response_header_bytes + [long]$row.response_body_bytes
    }
    $stats = Get-Statistics $r
    $cohorts = @(foreach ($group in @($dispatched | Group-Object -Property target,method,path,connection_mode,expected_http)) {
        @{condition=$group.Name; stats=(Get-Statistics $group.Group)}
    })
    $summary = [ordered]@{status=$(if ($Run.cancelled) {'cancelled'} elseif($Run.stop){$Run.stop}else{'completed'})
        start=$Run.start; end=$end; transfers=$r.Count; measured_http_bytes=$size; measured_bytes_source='curl request + response header + body'
        path_changes=$Run.path_change; exit_changes=$Run.ip_changes; overall=$stats; per_condition=$cohorts; first_errors=@($Run.first_error.Values | Sort-Object at)
        classes=@($r | Group-Object outcome | ForEach-Object { @{class=$_.Name; count=$_.Count} })}
    Write-Event $Run 'end' $summary
    if ($Run.log -and !$Run.log_failed) {
        try {
            if ($r.Count) {
                $r | Select-Object target,method,path,path_source,connection_mode,warmup,round,outcome,stage,success,curl_exit,http,
                    proxy_connect_http,tls,new_connections,reuse,dns_ms,tcp_ms,tls_ms,proxy_and_tls_ms,ttfb_ms,total_ms,
                    request_bytes,response_header_bytes,response_body_bytes,observed_end_utc |
                    Export-Csv -LiteralPath ([IO.Path]::ChangeExtension($Run.log,'.csv')) -NoTypeInformation -Encoding UTF8
            }
            $md = @('# GPT-Network-Monitor 检测摘要','',('- 版本 `{0}` · 模式 `{1}` · 运行 `{2}`' -f $script:Version,$Run.mode,$Run.id),
                ("- 測量窗口 UTC $($Run.start) — $end"),('- 结束状态 `' + $summary.status + '`'),
                ('- 正式请求成功 {0}/{1}，超时 {2} 次' -f $stats.successful,$stats.requests,$stats.timeouts),
                ('- 统计到的 HTTP 请求与响应字节数 {0}，不含 DNS、TCP、TLS、VPN 和其他应用流量' -f $size),
                ('- 网络路径变化 {0} 次，已确认出口变化 {1} 次' -f $Run.path_change,$Run.ip_changes),'',
                '## 异常类别','')
            foreach ($kind in $summary.classes) { $md += "- $($kind.class) × $($kind.count)" }
            if ($summary.first_errors.Count) {
                $md += @('','## 各目标首次异常','')
                foreach ($first in $summary.first_errors) { $md += "- $($first.at) · $($first.target) · $($first.outcome) · HTTP $($first.http) · curl $($first.curl_exit)" }
            }
            $md += @('','公网 IPv4 观察记录在 JSONL 中保留掩码和本轮代号。请求结果仅覆盖本程序。')
            [IO.File]::WriteAllLines([IO.Path]::ChangeExtension($Run.log,'.md'), [string[]]$md, $script:Utf8)
        } catch { Say '部分摘要文件未写出。' Yellow }
    }
    Say ('本轮 {0} · 检测 HTTP 可计量流量 {1} 字节 · 路径变化 {2} 次' -f $summary.status,$size,$Run.path_change)
    foreach ($first in $summary.first_errors) {
        Say "首次异常 $($first.target) · $($first.at) · $($first.outcome) · HTTP $($first.http) · curl $($first.curl_exit)" Yellow
    }
    if ($Run.log) { Say ('日志 ' + $Run.log) }
}

function Invoke-Mode([string]$Mode, $Settings) {
    $snapshot = Get-Snapshot
    $run = New-Run $Mode $Settings $snapshot
    $script:CancelKeys = $false
    $original = $null
    $script:ViewCapture = New-Object System.Collections.Generic.List[object]
    $script:MonitorView = $null
    $script:LastView = $null
    $run.view_clock = [Diagnostics.Stopwatch]::StartNew()
    try { Show-ViewLines @(View-Line "GPT-Network-Monitor v$script:Version · $(View-ModeName $Mode)"; View-Line '[INFO] 检测中 · C / Esc 取消') } catch { }
    try {
        try {
            if (![Console]::IsInputRedirected) {
                $original = [Console]::TreatControlCAsInput
                [Console]::TreatControlCAsInput = $true
                $script:CancelKeys = $true
            }
        } catch { }
        Say "GPT-Network-Monitor v$script:Version · $Mode · Run $($run.id)"
        Show-Environment $snapshot
        switch ($Mode) {
            'quick' {
                $exit = Get-ExitIPv4 $run
                Resolve-A $run 'cp.cloudflare.com'
                $https = Probe $run $script:Bench -Expected 204
                Show-Transfer '通用 HTTPS' $https
                if ($https -and $https.success) { Say '基础 HTTPS 连通性通过。' Green }
                else { Say '通用 HTTPS 样本待复核；各来源和目标的状态分别保留。' Yellow }
                Test-OpenAI $run
            }
            'ip' { $exit=Get-ExitIPv4 $run; Get-Geography $run $exit.baseline }
            'latency' { Test-Latency $run }
            'monitor' { Test-Monitor $run }
            'reuse' { Test-Reuse $run $script:Bench 'GET' 204 $Settings.idle $Settings.reuse_count }
            'openai' { Test-OpenAI $run -ConnectionDetails }
            'exit-ip' { $null = Get-ExitIPv4 $run -Expected $Settings.expected }
        }
    } catch {
        $run.stop = 'local_runtime_error'
        Say '本轮出现本地执行异常，已保留此前样本。' Yellow
        Write-Event $run 'local_error' @{type=$_.Exception.GetType().Name; command=(Safe-Text $_.InvocationInfo.MyCommand.Name)}
    } finally {
        $script:CancelKeys = $false
        if ($null -ne $original) { try { [Console]::TreatControlCAsInput = $original } catch {} }
        try { Update-Environment $run (Get-Snapshot) } catch { }
        $run.view_elapsed = $run.view_clock.Elapsed.TotalSeconds
        $model = $null
        try {
            $model = New-ViewModel $run
            Write-Event $run 'panel_assessment' @{model_version=$model.risk.version; status=$model.status; risk=$model.risk
                scenarios=$model.scenarios; status_details=@(Mask-ViewEvidence $model.status_details)
                assessment=@(Mask-ViewEvidence $model.assessment); advice=@(Mask-ViewEvidence $model.advice)}
        } catch { Say ('面板评估暂不可用：' + (Safe-Text $_.Exception.Message)) Yellow }
        try { Save-Summary $run } catch { Say '本轮汇总未完整写出，JSONL 已记录的行会保留。' Yellow }
        if ($run.temp) { try { [IO.Directory]::Delete($run.temp,$false) } catch {} }
        $notes = @($script:ViewCapture.ToArray())
        $script:ViewCapture = $null
        $script:MonitorView = $null
        if ($model) {
            $script:LastView = @{id=$run.id; log=$run.log; model=$model; notes=$notes; rows=@($run.rows.ToArray())}
            try { Show-Panel $model } catch { Say '终端面板不可用，已有记录保存在本轮日志中。' Yellow }
        } else { Show-ViewLines $notes }
    }
    [pscustomobject]@{id=$run.id; log=$run.log; mode=$Mode; status=$(if($run.cancelled){'cancelled'}elseif($run.stop){$run.stop}else{'completed'})}
}

function Read-History([string]$Folder) {
    $groups = @{}
    $invalid = 0
    $latest = @(Get-ChildItem -LiteralPath $Folder -File -Filter '*.jsonl' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 25)
    foreach ($file in $latest) {
        try {
            foreach ($line in [IO.File]::ReadLines($file.FullName, $script:Utf8)) {
                if (![string]::IsNullOrWhiteSpace($line)) {
                    try { $entry = ConvertFrom-Json -InputObject $line -ErrorAction Stop } catch { $invalid++; continue }
                    if (!$entry -or $entry -is [array]) { $invalid++; continue }
                    $id = if ($entry.schema -eq $script:Schema) {[string]$entry.run_id} elseif ($entry.Round) {'legacy-' + $entry.Round}
                    if (!$id -or $id -notmatch '^[a-zA-Z0-9_-]{1,80}$') { $invalid++; continue }
                    if (!$groups.ContainsKey($id)) { $groups[$id] = @{id=$id;stamp=$file.LastWriteTimeUtc.ToString('o'); rows=(New-Object System.Collections.Generic.List[object]); start=$null; end=$null; changes=0} }
                    $g = $groups[$id]
                    if ($entry.schema -eq $script:Schema) {
                        switch ($entry.event) {
                            'start' { $g.start=$entry.data; $g.stamp=[string]$entry.time_utc }
                            'transfer' { if ($entry.data -and $entry.data.target) { $g.rows.Add($entry.data) } else { $invalid++ } }
                            'environment_change' { $g.changes++ }
                            'end' { $g.end=$entry.data }
                        }
                    } else {
                        if (!$g.start) { $g.start=@{version='legacy';mode='legacy';label='';parameters=$null;environment=$null} }
                        $code = Number $entry.Http
                        $legacyTarget = if ($entry.Target) { Safe-Text ([string]$entry.Target).Replace('https://','') }
                        $g.rows.Add([pscustomobject]@{target=$legacyTarget; method='UNKNOWN';path='legacy'; path_source='legacy'; dispatched=$true
                            connection_mode='legacy'; warmup=$false; success=($entry.CurlExit -eq 0 -and $code -ge 200 -and $code -lt 300)
                            http=$code; outcome='legacy'; total_ms=(Number $entry.TotalMs)})
                    }
                }
            }
        } catch { $invalid++ }
    }
    [pscustomobject]@{runs=@($groups.Values | Sort-Object stamp -Descending); bad_lines=$invalid}
}

function Compare-Runs($Left, $Right) {
    $notes = New-Object System.Collections.Generic.List[string]
    if (!$Left.start -or !$Right.start -or !$Left.end -or !$Right.end) { $notes.Add('至少一个批次缺少现代格式的完整元数据') }
    if (($Left.end -and $Left.end.status -ne 'completed') -or ($Right.end -and $Right.end.status -ne 'completed')) { $notes.Add('至少一个批次未正常完成') }
    if ($Left.start.version -ne $Right.start.version -or $Left.start.curl -ne $Right.start.curl) { $notes.Add('程序或 curl 版本不同') }
    if ($Left.start.mode -ne $Right.start.mode) { $notes.Add('检测模式不同') }
    if ((Get-ComparisonKey $Left.start.parameters) -cne (Get-ComparisonKey $Right.start.parameters)) {
        $notes.Add('连接与总超时、间隔、观察时长或样本参数不同')
    }
    if ((Get-ComparisonKey $Left.start.environment) -cne (Get-ComparisonKey $Right.start.environment) -or
        $Left.changes -gt 0 -or $Right.changes -gt 0) { $notes.Add('测试网络环境不同或期间发生变化') }
    $a = @($Left.rows | Where-Object { $_.dispatched -and !$_.warmup } | Group-Object -Property target,method,path,path_source,connection_mode,expected_http)
    $b = @($Right.rows | Where-Object { $_.dispatched -and !$_.warmup } | Group-Object -Property target,method,path,path_source,connection_mode,expected_http)
    $ka = @($a | ForEach-Object { "$($_.Name)=$($_.Count)" } | Sort-Object)
    $kb = @($b | ForEach-Object { "$($_.Name)=$($_.Count)" } | Sort-Object)
    if (!$ka.Count -or ($ka -join '|') -cne ($kb -join '|')) { $notes.Add('目标、请求方式、连接方式、路径或样本量不同') }
    $joined = @(foreach ($leftSet in $a) {
        $rightSet = $b | Where-Object Name -eq $leftSet.Name | Select-Object -First 1
        if ($rightSet) {
            [pscustomobject]@{group=$leftSet.Name; left=(Get-Statistics $leftSet.Group); right=(Get-Statistics $rightSet.Group)}
        }
    })
    [pscustomobject]@{strict=($notes.Count -eq 0);notes=@($notes.ToArray());groups=$joined}
}

function Get-ComparisonKey($Value) {
    if (!$Value) { return '' }
    $keys = if ($Value -is [System.Collections.IDictionary]) { @($Value.Keys) } else { @($Value.PSObject.Properties.Name) }
    $ordered = [ordered]@{}
    foreach ($key in ($keys | Sort-Object)) { $ordered[$key] = $Value.$key }
    ConvertTo-Json -InputObject $ordered -Compress
}

function Show-Comparison($Left, $Right) { Show-ComparisonView $Left $Right }

function Choose-Index([string]$Prompt, [int]$Limit) {
    $answer = Read-Host $Prompt
    $n=0
    if ([int]::TryParse($answer,[ref]$n) -and $n -ge 1 -and $n -le $Limit) { $n }
}

function Show-History($Settings) {
    $history=Read-History $Settings.log_directory
    if ($history.bad_lines) { Say "已跳过不可解析的记录 · $($history.bad_lines) 行" Yellow }
    $list=@($history.runs | Select-Object -First 20)
    if (!$list.Count) { Say '未找到可读取的检测日志。' Gray; return }
    for ($i=0; $i -lt $list.Count; $i++) {
        $g=$list[$i]
        Say ('[{0}] {1} · {2} · {3} · {4} 条' -f ($i+1),(Safe-Text $g.stamp),(Safe-Text $g.start.mode),(Safe-Text $g.start.label),$g.rows.Count)
    }
    if ($list.Count -ge 2) {
        $a=Choose-Index '第一批次编号，留空返回' $list.Count
        if ($a) {
            $b=Choose-Index '第二批次编号，留空返回' $list.Count
            if ($b -and $a -ne $b) { Show-Comparison $list[$a-1] $list[$b-1] }
        }
    }
}

function Read-Positive([string]$Question, [int]$Default, [int]$Maximum = 86400) {
    $answer = Read-Host "$Question [$Default，Q 返回]"
    if ($answer -eq 'q') { return }
    if (!$answer) { return $Default }
    $parsed=0
    if ([int]::TryParse($answer,[ref]$parsed) -and $parsed -gt 0 -and $parsed -le $Maximum) { return $parsed }
    Say '输入的数字超出此项范围。' Yellow
}

function Set-Settings($Settings) {
    Say ('路径：' + $(if($Settings.manual){'手动本机代理'}else{'AUTO'}))
    Say '可输入 http://127.0.0.1:端口 或 socks5h://127.0.0.1:端口。SOCKS5 本机解析可用 socks5://。'
    $proxy = Read-Host '输入本地代理、A 恢复 AUTO、回车保留'
    if ($proxy -eq 'a') { $Settings.manual='' }
    elseif ($proxy) {
        $r = New-ProxyRoute $proxy '手动本地代理'
        if ($r.kind -in @('http_proxy','socks5_proxy','socks5h_proxy') -and ([Uri]$r.proxy).IsLoopback) {
            $u=[Uri]$r.proxy
            $Settings.manual = '{0}://127.0.0.1:{1}' -f $u.Scheme,$u.Port
        } else { Say '请填写无认证的本机 HTTP 或 SOCKS5 代理，原路径选择保留。' Yellow }
    }
    $labelNew = Read-Host '输入本次会话网络标签，回车保留'
    if ($labelNew) { $Settings.label=Safe-Text $labelNew 60 }
    $ct=Read-Positive '连接超时秒数' $Settings.connect_timeout 120
    if ($ct) { $Settings.connect_timeout=$ct }
    $mt=Read-Positive '单请求总超时秒数' $Settings.request_timeout 300
    if ($mt) { $Settings.request_timeout=[Math]::Max($mt,$Settings.connect_timeout) }
    $count=Read-Positive '延迟专项样本量' $Settings.count 200
    if ($count) { $Settings.count=$count }
    Say ('日志目录 ' + $Settings.log_directory)
}

function Choose-Monitor($Settings) {
    Say '时长：1=10分钟  2=30分钟  3=1小时  4=6小时  5=24小时  6=自定义' Cyan
    $minutes = Read-Host '选择编号 [3，Q 返回]'
    if (!$minutes) {$minutes='3'}
    $length = switch ($minutes) { '1'{600}; '2'{1800}; '3'{3600}; '4'{21600}; '5'{86400}; '6'{Read-Positive '自定义观察秒数' 3600 604800} }
    if (!$length) { return }
    Say '间隔：1=10秒  2=30秒  3=60秒  4=120秒  5=自定义'
    $spacing=Read-Host '选择编号 [2，Q 返回]'
    if (!$spacing) {$spacing='2'}
    $interval = switch ($spacing) { '1'{10}; '2'{30}; '3'{60}; '4'{120}; '5'{Read-Positive '自定义间隔秒数' 30} }
    if (!$interval) { return }
    $options=$Settings.Clone()
    $options.duration=$length
    $options.interval=$interval
    Invoke-PanelMenu 'monitor' $options
}

function Show-Menu($Settings) {
    while ($true) {
        Say ''; Say "GPT-Network-Monitor v$script:Version · Windows 网络质量检测"
        Write-Host '[1] 快速网络体检                 [2] 当前公网 IP 详细检测'
        Write-Host '[3] 网络延迟专项检测             [4] 长时间稳定性检测'
        Write-Host '[5] 冷连接与连接复用检测         [6] ChatGPT / OpenAI API 专项检测'
        Write-Host '[7] 固定出口 IP 验收             [8] 历史日志与对比分析'
        Write-Host '[9] 检测设置                     [0] 退出程序'
        try { $selection = Read-Host '选择编号' } catch { return }
        if ($null -eq $selection) { return }
        switch ($selection.Trim()) {
            '1' { Invoke-PanelMenu 'quick' $Settings }
            '2' { Invoke-PanelMenu 'ip' $Settings }
            '3' { Invoke-PanelMenu 'latency' $Settings }
            '4' { Choose-Monitor $Settings }
            '5' {
                $option=Read-Host '输入空闲秒数 0、10、20、30、60 或 120 [0，Q 返回]'
                if (!$option) {$option='0'}
                if ($option -in @('0','10','20','30','60','120')) {
                    $copy=$Settings.Clone(); $copy.idle=[int]$option
                    if ($copy.idle -gt 0) { $copy.reuse_count=1 }
                    Invoke-PanelMenu 'reuse' $copy
                }
            }
            '6' { Invoke-PanelMenu 'openai' $Settings }
            '7' {
                $mode=Read-Host 'AUTO [回车] / STRICT [S] / 返回 [Q]'
                if ($mode -in @('','s')) {
                    $copy=$Settings.Clone()
                    if ($mode -eq 's') {
                        $copy.expected=Read-PublicIPv4 (Read-Host '仅本轮期望的公网 IPv4')
                        if (!$copy.expected) {Say '期望值需要合法的公网 IPv4。' Yellow; break}
                    }
                    Invoke-PanelMenu 'exit-ip' $copy
                }
            }
            '8' { Show-History $Settings }
            '9' { Set-Settings $Settings }
            '0' { return }
        }
    }
}

# Presentation and local evidence model. No network calls in this module.
$script:RiskVersion = 'GNM-RISK-1.1'
$script:RiskWeights = [ordered]@{ connection=24; timeout=15; cold=12; variation=10; tls=12; long=10; exit=8; path=9 }
$script:RiskNames = @{ connection='其他连接层失败'; timeout='请求超时'; cold='冷连接性能'; variation='延迟变化'; tls='TLS 连接异常'; long='长连接中断'; exit='公网出口变化'; path='网络路径变化' }
$script:TransportFailures = @('PROXY_DNS','DNS','PROXY_TCP','TCP','PROXY_TUNNEL','TLS','TLS_CERTIFICATE','TIMEOUT','PEER_CLOSED_NO_RESPONSE','CONNECTION_IO')
$script:ViewCapture = $null
$script:LastView = $null
$script:MonitorView = $null

function View-Event($Run, [string]$Kind) {
    @($Run.events | Where-Object kind -eq $Kind)
}

function View-Ms($Value) {
    if ($null -eq $Value) { return '—' }
    ('{0:F1} ms' -f ([double]$Value))
}

function View-Pct($Value) {
    if ($null -eq $Value) { return '—' }
    ('{0:F1}%' -f ([double]$Value))
}

function Mask-ViewEvidence($Lines) {
    foreach ($line in $Lines) {
        [string]$line -replace '\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b','$1.x'
    }
}

function View-Attempts($Rows) {
    @($Rows | Where-Object { $_.dispatched -and !$_.warmup -and $null -ne $_.curl_exit })
}

function View-Endpoint($Rows, [string]$Empty = 'SKIP') {
    $all = @($Rows | Where-Object { $_ -and !$_.warmup })
    $tests = @(View-Attempts $all)
    if (!$all.Count) { return @{state=$Empty; text='本轮未测'; count=0; good=0} }
    if (!$tests.Count) { return @{state='UNKNOWN'; text='无有效请求指标'; count=0; good=0} }
    $good = @($tests | Where-Object success).Count
    $item = $tests[-1]
    $http = if ($item.http -gt 0) { "HTTP $($item.http)" } else { View-ErrorText $item }
    if ($item.http -eq 401 -and $item.success) { $http += ' · 可达，未认证' }
    $state = if ($good -eq $tests.Count) {'PASS'} elseif ($good -gt 0 -or @($tests | Where-Object { $_.http -in @(403,429) }).Count -gt 0) {'WARN'} else {'FAIL'}
    @{state=$state; text="$http · $good/$($tests.Count) 通过"; count=$tests.Count; good=$good}
}

function View-ErrorText($Row) {
    $labels = @{
        PROXY_DNS='代理名称解析失败'; DNS='DNS 解析失败'; PROXY_TCP='代理首跳建连失败'; TCP='TCP 建连失败'
        PROXY_TUNNEL='代理隧道未建立'; TLS_CERTIFICATE='TLS 证书校验失败'; TLS='TLS 握手异常'; TIMEOUT='请求超时'
        PEER_CLOSED_NO_RESPONSE='对端关闭且无响应'; CONNECTION_IO='连接读写失败'; PROXY_PATH_MISMATCH='实测路径与预期不同'
        PATH_UNKNOWN='请求路径未知'; HTTP_403='服务限制访问'; HTTP_429='服务限流'; HTTP_5XX='服务端返回 5xx'; UNKNOWN='暂无明确故障阶段'
    }
    if (!$Row -or !$Row.outcome) { return '未取得错误详情' }
    if ($labels.ContainsKey($Row.outcome)) { return $labels[$Row.outcome] }
    [string]$Row.outcome
}

function View-Evidence([int]$Samples, [double]$Seconds = 0, [double]$Coverage = 1) {
    if ($Samples -lt 2 -or $Coverage -lt 0.45) { return '不足' }
    if ($Samples -ge 30 -and $Seconds -ge 600 -and $Coverage -ge 0.8) { return '充分' }
    if ($Samples -ge 10 -and $Coverage -ge 0.6) { return '一般' }
    '有限'
}

function View-Scale([double]$Value, [double]$Low, [double]$High) {
    [Math]::Min(100, [Math]::Max(0, 100 * ($Value - $Low) / ($High - $Low)))
}

function View-RiskBand([object]$Number) {
    if ($null -eq $Number) { return 'UNKNOWN' }
    if ($Number -le 20) { return '低风险' }
    if ($Number -le 40) { return '较低风险' }
    if ($Number -le 60) { return '中等风险' }
    if ($Number -le 80) { return '较高风险' }
    '高风险'
}

function View-Index([object]$Raw) {
    if ($null -ne $Raw) { return [int](5 * [Math]::Round([double]$Raw / 5, [MidpointRounding]::AwayFromZero)) }
}

function View-Dimension([string]$Key, [object]$Score, [int]$N, [double]$Duration, [string]$Basis, [string]$Formula) {
    $value=$null
    $rounded=$null
    if ($null -ne $Score) {
        $value=[double]$Score
        $rounded=View-Index $value
    }
    $grade = if ($null -eq $Score) { '不足' } else { View-Evidence $N $Duration }
    [pscustomobject]@{key=$Key; name=$script:RiskNames[$Key]; weight=$script:RiskWeights[$Key]; raw_index=$value
        index=$rounded; band=(View-RiskBand $rounded); evidence=$grade; samples=$N; basis=$Basis; rule=$Formula}
}

function View-Elapsed($Run) {
    $official = @(View-Event $Run 'monitor_summary' | Select-Object -Last 1)
    if ($official.Count) { return [double]$official[0].data.observed_seconds }
    if ($Run.view_elapsed -gt 0) { return [double]$Run.view_elapsed }
    $snapshots = @(View-Event $Run 'monitor_round' | Select-Object -Last 1)
    if ($snapshots.Count) { return [double]$snapshots[0].data.elapsed_after_seconds }
    if ($Run.view_clock) { return $Run.view_clock.Elapsed.TotalSeconds }
    0.0
}

function View-Facts($Run) {
    $all = @($Run.rows | Where-Object { $_ })
    $attempts = @(View-Attempts $all)
    $benchId = ([Uri]$script:Bench).IdnHost + ([Uri]$script:Bench).AbsolutePath
    $chatId = ([Uri]$script:Chat).IdnHost + ([Uri]$script:Chat).AbsolutePath
    $apiId = ([Uri]$script:Api).IdnHost + ([Uri]$script:Api).AbsolutePath
    $bench = @($all | Where-Object target -eq $benchId)
    $chat = @($all | Where-Object target -eq $chatId)
    $api = @($all | Where-Object target -eq $apiId)
    $sampleTarget = if ($bench.Count) { $bench } elseif ($chat.Count) { $chat } else { @() }
    $cold = @($sampleTarget | Where-Object { !$_.warmup -and $_.connection_mode -eq 'cold' -and $_.new_connections -gt 0 })
    $coldAttempts = @(View-Attempts @($sampleTarget | Where-Object connection_mode -eq 'cold'))
    $warm = @($sampleTarget | Where-Object { !$_.warmup -and $_.connection_mode -eq 'warm' -and $_.reuse -in @('reused','new') })
    $reuse = @(View-Attempts @($warm | Where-Object reuse -eq 'reused'))
    $exitEvents = @(View-Event $Run 'exit_ipv4')
    $actions = @(View-Event $Run 'monitor_event')
    $rounds = @(View-Event $Run 'monitor_round')
    $latestRound = if ($rounds.Count) { $rounds[-1].data } else { $null }
    $networkEvents = @(View-Event $Run 'environment_change')
    $summaryExit = if ($Run.view_exit) { $Run.view_exit } elseif ($exitEvents.Count) { $exitEvents[-1].data }
    $goodTLS = @($attempts | Where-Object tls -eq 'verified')
    $badTLS = @($attempts | Where-Object { $_.outcome -in @('TLS','TLS_CERTIFICATE') })
    $failedTransport = @($attempts | Where-Object { $_.outcome -in $script:TransportFailures })
    $timeout = @($attempts | Where-Object outcome -eq 'TIMEOUT')
    $service = @(View-Event $Run 'official_status' | Select-Object -Last 1)
    $dns = @(View-Event $Run 'system_dns_ipv4' | Select-Object -Last 1)
    $sourceNames = @($attempts | ForEach-Object {
        if ($_.path_source) { $_.path_source } elseif ($_.path) { $_.path }
    } | Sort-Object -Unique)
    $paths = @($attempts | ForEach-Object path | Sort-Object -Unique)
    $coldComparables = @($cold | Where-Object success | ForEach-Object { "$($_.target)|$($_.path)|$($_.path_source)|$($_.method)" } | Sort-Object -Unique)
    $mixed = ($Run.path_change -gt 0 -or $coldComparables.Count -gt 1)
    $reuseComparables = @($reuse | ForEach-Object { "$($_.target)|$($_.path)|$($_.path_source)|$($_.method)" } | Sort-Object -Unique)
    $reuseMixed = ($Run.path_change -gt 0 -or $reuseComparables.Count -gt 1)
    [pscustomobject]@{all=$all; attempts=$attempts; sample_target=$sampleTarget; bench=$bench; chat=$chat; api=$api
        cold=$cold; warm=$warm; reused=$reuse; cold_attempts=(Get-Statistics $coldAttempts); cold_stats=(Get-Statistics $cold); reused_stats=(Get-Statistics $reuse)
        target_stats=(Get-Statistics $sampleTarget); good_tls=$goodTLS; bad_tls=$badTLS; failed=$failedTransport; timeouts=$timeout
        exit_data=$summaryExit; exits=$exitEvents; actions=$actions; rounds=$rounds; latest_round=$latestRound; path_events=$networkEvents
        path_label=if ($sourceNames.Count) {$sourceNames -join '／'} else {'UNKNOWN'}; paths=$paths; mixed=$mixed; reuse_mixed=$reuseMixed
        dns=if ($dns.Count) {$dns[0].data}; service=if ($service.Count) {$service[0].data}; elapsed=(View-Elapsed $Run) }
}

function View-Epoch($Stamp) {
    if (!$Stamp) { return }
    try { ([DateTimeOffset]::Parse([string]$Stamp, [Globalization.CultureInfo]::InvariantCulture)).ToUnixTimeSeconds() } catch { }
}

function View-Risk($Facts) {
    $valid = $Facts.attempts.Count
    $time = [double]$Facts.elapsed
    $ratio = if ($valid) { $Facts.failed.Count / [double]$valid }
    $timeRatio = if ($valid) { $Facts.timeouts.Count / [double]$valid }
    $requestFailures = @($Facts.attempts | Where-Object { !$_.success }).Count
    $otherFailures = $Facts.failed.Count - $Facts.timeouts.Count - $Facts.bad_tls.Count
    $tlsN = $Facts.good_tls.Count + $Facts.bad_tls.Count
    $scores = @(
        View-Dimension 'connection' $(if ($valid -ge 3) { View-Scale ($otherFailures / [double]$valid) 0 0.35 }) $valid $time `
            "$otherFailures/$valid 次出现其他连接层错误" '至少 3 次；排除超时与 TLS 异常后，其他连接层失败比 ÷ 35%，封顶 100；HTTP 响应码独立统计'
        View-Dimension 'timeout' $(if ($valid -ge 3) { View-Scale $timeRatio 0 0.20 }) $valid $time `
            "$($Facts.timeouts.Count)/$valid 次传输超时" '至少 3 次；超时比 ÷ 20%，封顶 100'
    )
    $cold = $Facts.cold_stats.timing.total_ms
    $coldScore = if (!$Facts.mixed -and $cold.n -ge 3) {
        0.65 * (View-Scale $cold.median 300 1600) + 0.35 * (View-Scale $cold.p95 450 2600)
    }
    $scores += View-Dimension 'cold' $coldScore $cold.n $time `
        "冷连接 P50 $(View-Ms $cold.median)；P95 $(View-Ms $cold.p95)；同目标同路径=$(!$Facts.mixed)" `
        '至少 3 个成功冷样本；65% × P50(300..1600 ms)线性分＋35% × P95(450..2600 ms)线性分'
    $changes = @()
    $series = @($Facts.sample_target | Where-Object { !$_.warmup -and $_.dispatched })
    for ($i=1; $i -lt $series.Count; $i++) {
        $a=$series[$i-1]; $b=$series[$i]
        if ($a.success -and $b.success -and $a.target -eq $b.target -and $a.path -eq $b.path -and
            $a.path_source -eq $b.path_source -and $a.method -eq $b.method -and $a.connection_mode -eq $b.connection_mode -and
            $a.reuse -eq $b.reuse -and $null -ne $a.total_ms -and $null -ne $b.total_ms) {
            $changes += [Math]::Abs($a.total_ms - $b.total_ms)
        }
    }
    $variation = Get-Distribution $changes
    $scores += View-Dimension 'variation' $(if (!$Facts.mixed -and $variation.n -ge 4) { View-Scale $variation.mean 20 400 }) `
        $variation.n $time "相邻同类成功请求 $($variation.n) 对；均差 $(View-Ms $variation.mean)" '至少 4 对；均差 20..400 ms 线性映射；路径变化时不合并'
    $scores += View-Dimension 'tls' $(if ($tlsN -ge 3 -or $Facts.bad_tls.Count) { View-Scale ($Facts.bad_tls.Count / [double]$tlsN) 0 0.25 }) `
        $tlsN $time "$($Facts.bad_tls.Count)/$tlsN 次有 TLS 证据的请求出现异常" '至少 3 个 TLS 样本或已有明确 TLS 错误；异常比 ÷ 25%，封顶 100'
    $scores += View-Dimension 'long' $null 0 $time '未执行连续长连接或流式传输；复用证据仅用于复用场景' '需要独立的持续长连接观测'
    $consistent = @($Facts.exits | Where-Object { $_.data.state -eq 'CONSISTENT' })
    $exitSpan = if ($consistent.Count -ge 2) { (View-Epoch $consistent[-1].utc) - (View-Epoch $consistent[0].utc) } else { 0 }
    $exitChanges = @($Facts.actions | Where-Object { $_.data.type -eq 'exit_change' }).Count
    $distanceRisk = @(0,55,85,100)
    $scores += View-Dimension 'exit' $(if ($consistent.Count -ge 2 -and $exitSpan -ge 60) { $distanceRisk[[Math]::Min(3,$exitChanges)] }) `
        $consistent.Count $exitSpan "$($consistent.Count) 个一致性样本；区间 $exitSpan 秒；已记录 $exitChanges 次变化" '至少 2 个一致出口样本且跨度 ≥60 秒；0/1/2/≥3 次对应 0/55/85/100'
    $pathN = $Facts.rounds.Count
    $pathChanges = $Facts.path_events.Count
    $scores += View-Dimension 'path' $(if ($pathN -ge 2 -and $time -ge 60) { $distanceRisk[[Math]::Min(3,$pathChanges)] }) `
        $pathN $time "$pathN 轮路径核对；已记录 $pathChanges 次环境变化" '至少 2 轮且观测 ≥60 秒；0/1/2/≥3 次对应 0/55/85/100'

    $known = @($scores | Where-Object { $null -ne $_.raw_index })
    $coverage = [double](($known | Measure-Object weight -Sum).Sum)
    $total = $null
    $mean = $null
    $floor = $null
    $included = @()
    if ($valid -ge 10 -and $coverage -ge 55 -and $known.Count -ge 3) {
        $mean = ($known | ForEach-Object { $_.weight * $_.raw_index } | Measure-Object -Sum).Sum / $coverage
        $floor = 0.5 * ($known | Measure-Object raw_index -Maximum).Maximum
        $total = View-Index ([Math]::Max($mean,$floor))
        $included = @($known | ForEach-Object key)
    }
    [pscustomobject]@{version=$script:RiskVersion; dimensions=$scores; index=$total; band=(View-RiskBand $total)
        evidence=$(if ($null -eq $total) {'不足'} else { View-Evidence $valid $time ($coverage / 100) }); known_weight=$coverage
        scope='本轮轻量请求与已观察路径'; included=$included
        unverified=@($scores | Where-Object { $null -eq $_.raw_index } | ForEach-Object name)
        weighted_mean=$mean; peak_floor=$floor
        total_attempts=$valid; observed_request_failures=$requestFailures; observed_transport_failures=$Facts.failed.Count
        observed_timeouts=$Facts.timeouts.Count; observed_request_failure_pct=$(if($valid){[Math]::Round(100*$requestFailures/$valid,2)})
        observed_failure_pct=$(if($null -ne $ratio){[Math]::Round($ratio*100,2)}); observed_timeout_pct=$(if($null -ne $timeRatio){[Math]::Round($timeRatio*100,2)})
        elapsed_seconds=[Math]::Round($time,1); forecast='UNKNOWN'
        basis='至少 10 次有效请求、3 个已知维度及 55% 原权重。已知分按权重归一化，与最高分的 50% 取较大值，按 5% 取整。缺失分排除。阈值为轻量 HTTPS 的本工具经验值。' }
}

function View-Scenario([string]$Name, [string]$Grade, [string]$Basis, [string]$PreviewNote='') {
    [pscustomobject]@{name=$Name; grade=$Grade; basis=$Basis; preview_note=$PreviewNote}
}

function View-Scenarios($Facts) {
    $bench = View-Endpoint $Facts.bench
    $chat = View-Endpoint $Facts.chat
    $api = View-Endpoint $Facts.api
    $cold = $Facts.cold_stats.timing.total_ms
    $warm = $Facts.reused_stats.timing.total_ms
    $repeatFault = $Facts.latest_round.consecutive_failures -ge 2 -or @($Facts.actions | Where-Object { $_.data.type -eq 'consecutive_failure' }).Count -gt 0
    $browse = if (!$bench.count) {'UNKNOWN'} elseif (!$bench.good) {'不推荐'} elseif ($repeatFault -or
        $bench.state -ne 'PASS' -or ($cold.n -ge 3 -and $cold.median -gt 1500)) {'谨慎推荐'}
        elseif ($cold.n -ge 5 -and !$Facts.mixed -and $cold.median -le 750) {'强烈推荐'} else {'推荐'}
    $chatDaily = if (!$chat.count) {'UNKNOWN'} elseif ($chat.state -eq 'FAIL') {'不推荐'}
                 elseif ($chat.count -lt 2 -or $chat.state -eq 'WARN' -or $repeatFault) {'谨慎推荐'} else {'推荐'}
    $longChat = if ($chat.state -eq 'FAIL' -or $repeatFault) {'不推荐'} else {'UNKNOWN'}
    $apiGrade = if ($api.state -eq 'FAIL') {'不推荐'} else {'UNKNOWN'}
    $apiNote = if ($api.text -like '*HTTP 401*可达*') {'HTTP 401，可达；认证调用待验'} elseif ($api.count -and $api.state -ne 'FAIL') {'认证调用待验'} else {''}
    $coldSuccess = $Facts.cold_attempts.success_pct
    $burst = if ($cold.n -lt 5 -or $Facts.mixed) {'UNKNOWN'}
             elseif ($cold.p95 -ge 1500 -or $repeatFault -or $coldSuccess -lt 90) {'不推荐'}
             elseif ($cold.p95 -gt 650 -or $coldSuccess -lt 100) {'谨慎推荐'} else {'推荐'}
    $reusePassed = $Facts.reused_stats.success_pct -eq 100 -and !$Facts.reuse_mixed -and !$repeatFault
    $reusedGrade = if (!$Facts.warm.Count -or $Facts.reuse_mixed) {'UNKNOWN'}
                   elseif ($Facts.reused_stats.requests -and !$warm.n) {'不推荐'}
                   elseif ($reusePassed -and $warm.n -ge 3 -and $warm.p95 -le 350) {'强烈推荐'}
                   elseif ($reusePassed -and $warm.n -ge 2 -and $warm.p95 -le 700) {'推荐'}
                   elseif ($warm.n -or $repeatFault) {'谨慎推荐'} else {'UNKNOWN'}
    $monitorFault = @($Facts.actions | Where-Object { $_.data.type -in @('failure_start','exit_change') }).Count
    $unattended = if ($Facts.elapsed -lt 3600 -or $Facts.rounds.Count -lt 30) {'UNKNOWN'}
                  elseif ($repeatFault) {'不推荐'}
                  elseif ($Facts.path_events.Count -or $monitorFault) {'谨慎推荐'} else {'推荐'}

    View-Scenario '日常网页浏览' $browse "通用 HTTPS $($bench.text)；冷 P50 $(View-Ms $cold.median)"
    View-Scenario 'ChatGPT 日常交互' $chatDaily "ChatGPT 网页检测 $($chat.text)，账号与生成未测试"
    View-Scenario 'OpenAI API 调用' $apiGrade "API 检测 $($api.text)；认证后请求未执行" $apiNote
    View-Scenario 'HTTPS 连接复用业务' $reusedGrade "实际复用成功 $($warm.n) 次，P95 $(View-Ms $warm.p95)"
    View-Scenario '高频短连接业务' $burst "至少 5 个可比成功冷请求；P95 $(View-Ms $cold.p95)，成功率 $(View-Pct $coldSuccess)；限低负载"
    View-Scenario '持续长连接业务' 'UNKNOWN' '持续长连接需要独立观测。' $(if($warm.n){'待持续连接验证'})
    View-Scenario 'ChatGPT 长时间对话' $longChat '需持续会话或流式验证；已有连续故障可作为负面证据'
    View-Scenario 'Codex 长时间任务及流式传输' 'UNKNOWN' '未执行持续流式传输验证'
    View-Scenario '实时语音和视频通信' 'UNKNOWN' '缺少实时 RTT、丢包和波动观测'
    View-Scenario '在线游戏' 'UNKNOWN' '缺少游戏路径的 RTT、丢包和波动观测'
    View-Scenario '高并发网络业务' 'UNKNOWN' '未执行并发容量测试'
    View-Scenario '大文件上传及下载' 'UNKNOWN' '未测试吞吐量'
    View-Scenario '长时间无人值守网络任务' $unattended "已观察 $([int]$Facts.elapsed) 秒，$($Facts.rounds.Count) 轮；需至少 60 分钟、30 轮"
}

function View-Line([string]$Text, [string]$State = 'INFO', [string]$Accent = '') {
    [pscustomobject]@{text=$Text; state=$State; accent=$Accent}
}
function View-StateLine([string]$Name, [string]$State, [string]$Value) {
    if ($State -eq 'INFO') { View-Line "$Name · $Value"; return }
    View-Line "[$State] $Name · $Value" $State "[$State]"
}

function View-ModeName([string]$Mode) {
    $labels=@{quick='快速体检';ip='公网 IPv4';latency='延迟专项';monitor='稳定性监测';reuse='冷连接与复用';openai='ChatGPT / OpenAI API';'exit-ip'='固定出口验收';history='历史对比'}
    if ($labels.ContainsKey($Mode)) { $labels[$Mode] } else { $Mode }
}

function View-Exit($Facts) {
    if (!$Facts.exit_data) { return @{ state='SKIP'; text='本轮未测' } }
    $e=$Facts.exit_data
    $ips = if ($e.values) { @($e.values) } else { @($e.sources | ForEach-Object masked | Where-Object {$_} | Sort-Object -Unique) }
    $text = if ($ips.Count) { $ips -join ' / ' } else { '—' }
    $status = switch ($e.state) { 'CONSISTENT' {'PASS'}; 'DIFFERENT' {'WARN'}; 'SINGLE' {'WARN'}; default {'UNKNOWN'} }
    $label = switch ($e.state) { 'CONSISTENT' {'多来源一致'}; 'DIFFERENT' {'来源不一致'}; 'SINGLE' {'仅一个来源'}; default {'无法确认'} }
    if ($e.strict -eq 'MISMATCH') { $status='FAIL'; $label+='；STRICT 不匹配' }
    elseif ($e.strict -eq 'MATCH') { $label+='；STRICT 匹配' }
    elseif ($e.strict -eq 'SINGLE_MATCH') { $label+='；STRICT 待复核' }
    @{state=$status;text="$text · $label"}
}

function View-LatencyItem([string]$Name,$Stats,$Connectivity=$Stats) {
    $x=$Stats.timing.total_ms
    $status = if (!$Connectivity.requests) {'SKIP'} elseif (!$Connectivity.successful) {'FAIL'} elseif ($Connectivity.successful -lt $Connectivity.requests) {'WARN'} else {'PASS'}
    [pscustomobject]@{name=$Name;state=$status;p50=(View-Ms $x.median);p95=(View-Ms $x.p95);min=(View-Ms $x.min);max=(View-Ms $x.max)
        success=(View-Pct $Connectivity.success_pct);requests=$Connectivity.requests;successful=$Connectivity.successful}
}

function View-ColdPerformance($Facts) {
    $timing=$Facts.cold_stats.timing.total_ms
    if (!$Facts.cold_attempts.requests) { return @{state='SKIP';text='本轮未测'} }
    if ($Facts.mixed -or $timing.n -lt 3) { return @{state='UNKNOWN';text="同路径成功计时样本不足或条件有变（$($timing.n) 个）"} }
    if ($timing.median -ge 1200 -or $timing.p95 -ge 1500) {
        return @{state='WARN';text='P50 或 P95 达到工具参考上界'}
    }
    @{state='PASS';text='P50 < 1200 ms，P95 < 1500 ms'}
}

function New-ViewModel($Run) {
    $f=View-Facts $Run
    $risk=View-Risk $f
    $scenarios=@(View-Scenarios $f)
    $coldPerformance=View-ColdPerformance $f
    $exit=View-Exit $f
    $https=View-Endpoint $f.bench
    $chat=View-Endpoint $f.chat
    $api=View-Endpoint $f.api
    $core=@(); $latencies=@(); $results=@(); $details=@(); $assessment=@(); $advice=@()
    $dnsState = if (!$f.dns) {'SKIP'} elseif ($f.dns.result -eq 'pass') {'PASS'} elseif ($f.dns.result -eq 'failed') {'FAIL'} else {'UNKNOWN'}
    $tlsState = if ($f.bad_tls.Count) {'FAIL'} elseif ($f.good_tls.Count) {'PASS'} elseif ($f.all.Count) {'UNKNOWN'} else {'SKIP'}
    $serviceState = if (!$f.service) {'SKIP'} elseif ($f.service.indicator -eq 'none') {'PASS'} elseif ($f.service.indicator -eq 'unknown') {'UNKNOWN'} else {'WARN'}
    $shouldExit = $Run.mode -in @('quick','ip','monitor','exit-ip')
    if ($shouldExit) { $core += (View-StateLine '公网 IPv4' $exit.state $exit.text) }
    $core += (View-StateLine '实际检测路径' $(if($f.attempts.Count){'INFO'}else{'UNKNOWN'}) $f.path_label)
    if ($Run.mode -in @('quick','monitor')) {
        if ($f.cold_attempts.requests) {
            $latencies += (View-LatencyItem '冷连接连通性' $f.cold_stats $f.cold_attempts)
        } else { $latencies += (View-LatencyItem '通用 HTTPS' $f.target_stats) }
        $results += (View-StateLine 'HTTPS' $https.state $https.text)
    }
    if ($Run.mode -eq 'quick') {
        $dnsText=switch($dnsState){'PASS'{"$($f.dns.count) 条 A 记录"};'FAIL'{'系统 DNS 查询失败'};'SKIP'{'本轮未测'};default{'暂无可核对的 A 记录'}}
        $results += (View-StateLine 'Windows IPv4 DNS' $dnsState $dnsText)
    }
    if ($Run.mode -in @('quick','latency','reuse','monitor','openai')) {
        $results += (View-StateLine 'TLS 校验' $tlsState $(if($f.good_tls.Count -or $f.bad_tls.Count){"已验证 $($f.good_tls.Count) · 异常 $($f.bad_tls.Count)"}else{'暂无校验证据'}))
    }
    if ($Run.mode -in @('quick','openai')) {
        $results += (View-StateLine 'ChatGPT' $chat.state $chat.text),(View-StateLine 'OpenAI API' $api.state $api.text)
        $results += (View-StateLine '官方服务状态' $serviceState $(if(!$f.service){'本轮未测'}elseif($f.service.indicator -eq 'none'){'状态页显示正常'}else{[string]$f.service.indicator}))
    }
    if ($Run.mode -in @('latency','reuse','openai')) {
        $latencies += (View-LatencyItem '冷连接连通性' $f.cold_stats $f.cold_attempts),(View-LatencyItem '实际复用' $f.reused_stats)
    }
    if ($Run.mode -in @('quick','monitor','latency','reuse','openai')) {
        $results += (View-StateLine '冷连接性能' $coldPerformance.state $coldPerformance.text)
    }
    if ($Run.mode -eq 'ip') {
        $geo = @(View-Event $Run 'geo' | Select-Object -Last 1)
        if ($geo.Count -and $geo[0].data.result -ne 'UNKNOWN') {
            $g=$geo[0].data
            $results += (View-StateLine '出口资料（参考）' 'INFO' ((@($g.country,$g.region,$g.asn,$g.org,$g.isp) | Where-Object { $_ } | Select-Object -Unique) -join ' · '))
        } elseif ($geo.Count) { $results += (View-StateLine '出口资料' 'UNKNOWN' '资料服务未提供可核对的结果') }
    }
    if ($Run.mode -eq 'monitor') {
        $results += (View-StateLine '观察时间' 'INFO' ('{0:F1} / {1} 秒 · {2} 轮' -f $f.elapsed,$Run.settings.duration,$f.rounds.Count))
        $results += (View-StateLine '超时 / 连续失败' $(if($f.latest_round.consecutive_failures -gt 0){'WARN'}else{'INFO'}) `
            "$($f.timeouts.Count) / $(if($f.latest_round){$f.latest_round.consecutive_failures}else{'—'})")
        $results += (View-StateLine '出口变化 / 路径变化' $(if($Run.ip_changes -or $Run.path_change){'WARN'}else{'INFO'}) "$($Run.ip_changes) / $($Run.path_change)")
    }
    $general = if ($https.state -eq 'PASS') {'本轮通用 HTTPS 样本通过。'} elseif ($https.state -in @('FAIL','WARN')) {'通用 HTTPS 请求出现失败，请核对错误阶段。'} else {'本轮通用 HTTPS 证据不足。'}
    $status='PASS'
    if (!$f.attempts.Count) { $status='UNKNOWN' }
    elseif ($exit.state -eq 'FAIL' -or ($f.failed.Count -eq $f.attempts.Count) -or $https.state -eq 'FAIL' -or
        ($Run.mode -eq 'latency' -and !$f.cold_stats.successful) -or ($Run.mode -eq 'openai' -and $chat.state -eq 'FAIL' -and $api.state -eq 'FAIL')) { $status='FAIL' }
    elseif ($Run.cancelled -or $Run.stop -or $f.failed.Count -or $f.bad_tls.Count -or $Run.path_change -or $Run.ip_changes -or
        ($shouldExit -and $exit.state -ne 'PASS') -or ($Run.mode -eq 'quick' -and ($dnsState -ne 'PASS' -or $serviceState -ne 'PASS' -or $api.state -ne 'PASS' -or $chat.state -ne 'PASS')) -or
        ($Run.mode -eq 'openai' -and ($api.state -ne 'PASS' -or $chat.state -ne 'PASS' -or $serviceState -ne 'PASS')) -or
        ($Run.mode -eq 'reuse' -and !$f.reused_stats.successful)) { $status='WARN' }
    $first = @($Run.first_error.Values | Sort-Object at | Select-Object -First 1)
    if ($first.Count) { $details += "首次异常 $($first[0].target) · $(View-ErrorText $first[0])" }
    if ($Run.cancelled) { $details += '已按用户指令结束，保存现有样本。' }
    if (!$details.Count) {
        if ($https.state -eq 'SKIP' -and $shouldExit -and $exit.state -eq 'PASS') { $details += '已取得一致的公网 IPv4 样本。' }
        elseif ($Run.mode -eq 'openai' -and $chat.state -eq 'PASS' -and $api.state -eq 'PASS') { $details += 'ChatGPT 网页及无认证 API 请求已收到预期响应。' }
        else { $details += $general }
    }
    if (!$f.attempts.Count) { $details += '没有可用于判断的请求结果。' }
    if ($f.latest_round.consecutive_failures -ge 2) { $details += "当前连续失败 $($f.latest_round.consecutive_failures) 轮。" }
    if ($f.path_events.Count) { $details += "当前会话记录到 $($f.path_events.Count) 次网络路径变化。" }

    if ($shouldExit) {
        $assessment += $(if ($Run.ip_changes) {"观测到 $($Run.ip_changes) 次出口变化。"}
            elseif ($exit.state -eq 'PASS') {'当前出口核对通过。'}
            else {'当前出口一致性仍有异常或待确认。'})
    }
    if ($coldPerformance.state -eq 'WARN') { $assessment += '冷连接延迟偏高，短连接业务需结合冷连接指标判断。' }
    if ($f.reused_stats.successful) { $assessment += "确认 $($f.reused_stats.successful) 次 HTTPS 请求复用。" }
    elseif ($Run.mode -eq 'reuse') { $assessment += '本轮未确认成功复用。' }
    if (!$assessment.Count) {
        $assessment += $(if ($status -eq 'PASS') {'本轮完成的连通性检查通过。'} else {'结合首错、已完成项目和样本范围判断。'})
    }

    if ($f.bad_tls.Count) { $advice += '优先核对证书、主机名和系统时间，保留证书校验。' }
    elseif ($f.latest_round.consecutive_failures -ge 2 -or $f.timeouts.Count -ge 2) {
        $advice += '对照首错和连续故障时间，查看首跳、协商及服务响应阶段。'
    } elseif ($first.Count -and $status -eq 'FAIL') { $advice += "优先排查：$(View-ErrorText $first[0])。" }
    if (($shouldExit -and ($exit.state -in @('WARN','FAIL') -or $Run.ip_changes)) -or $Run.path_change) {
        $advice += '对照发生变化的时刻核对分流和代理切换记录。'
    }
    if ($coldPerformance.state -eq 'WARN') {
        $advice += '查看冷请求的首跳和代理协商合并计时，定位额外等待。'
    } elseif (@($risk.dimensions | Where-Object { $_.key -eq 'variation' -and $_.index -gt 60 }).Count) {
        $advice += '对照详细页相邻成功请求的计时和事件，检查同路径耗时波动。'
    }
    if (@($scenarios | Where-Object { $_.name -eq 'HTTPS 连接复用业务' -and $_.grade -in @('推荐','强烈推荐') }).Count) {
        $advice += '适合复用的 HTTPS 请求可保持现有复用方式。'
    }
    if (!$advice.Count) {
        $advice += $(if ($status -eq 'PASS') {'本轮已测项目支持保持当前配置。'} else {'补足有效样本，必要时延长同路径观察。'})
    }
    [pscustomobject]@{mode=$Run.mode; status=$status; core=$core; latencies=$latencies; results=$results; status_details=@($details | Select-Object -First 3)
        assessment=@($assessment | Select-Object -First 3); advice=@($advice | Select-Object -First 3); scenarios=$scenarios; risk=$risk }
}

function Get-ViewWidth {
    try {
        if ([Console]::IsOutputRedirected) { return 90 }
        return [Math]::Max(4,[Math]::Min(112,[Console]::WindowWidth - 1))
    }
    catch { 90 }
}

function View-TextWidth([string]$Text) {
    $width=0
    for ($i=0; $i -lt $Text.Length; $i++) {
        $point=[int][char]$Text[$i]
        if ([char]::IsHighSurrogate($Text[$i]) -and $i+1 -lt $Text.Length -and [char]::IsLowSurrogate($Text[$i+1])) {
            $point=[char]::ConvertToUtf32($Text,$i); $i++
        }
        if ($point -ge 0xd800 -and $point -le 0xdfff) { $width++; continue }
        $category=[Globalization.CharUnicodeInfo]::GetUnicodeCategory([char]::ConvertFromUtf32($point),0)
        if ($category -in @('NonSpacingMark','EnclosingMark','Format','Control')) { continue }
        if (($point -ge 0x1100 -and $point -le 0x115f) -or ($point -ge 0x2e80 -and $point -le 0xa4cf) -or
            ($point -ge 0xac00 -and $point -le 0xd7a3) -or ($point -ge 0xf900 -and $point -le 0xfaff) -or
            ($point -ge 0xfe10 -and $point -le 0xfe6f) -or ($point -ge 0xff00 -and $point -le 0xff60) -or
            ($point -ge 0xffe0 -and $point -le 0xffe6) -or ($point -ge 0x1f300 -and $point -le 0x1faff) -or
            ($point -ge 0x20000 -and $point -le 0x3fffd)) { $width+=2 } else { $width++ }
    }
    $width
}

function Split-ViewText([string]$Text, [int]$Width) {
    $Text=$Text -replace '[\p{Cc}]',' '
    if ((View-TextWidth $Text) -le $Width) { return $Text.TrimEnd() }
    $elements=[Globalization.StringInfo]::GetTextElementEnumerator($Text)
    $line=New-Object Text.StringBuilder
    $length=0
    while ($elements.MoveNext()) {
        $piece=$elements.GetTextElement()
        $size=View-TextWidth $piece
        if ($length + $size -gt $Width -and $line.Length) {
            $line.ToString().TrimEnd()
            $null=$line.Clear().Append('  ')
            $length=2
        }
        $null=$line.Append($piece)
        $length+=$size
    }
    if ($line.Length) { $line.ToString().TrimEnd() }
}

function View-Color([string]$State) {
    switch ($State) {
        'PASS' {'Green'}; 'WARN' {'Yellow'}; 'FAIL' {'Red'}
        'RISK_ELEVATED' {'DarkYellow'}; 'INFO' {'White'}; default {'Gray'}
    }
}

function Use-ViewColor {
    try { return !$env:NO_COLOR -and $env:TERM -ne 'dumb' -and ![Console]::IsOutputRedirected }
    catch { $false }
}

function Write-ViewPart($Line, [string]$Text, [bool]$Color) {
    $index = if ($Color -and $Line.accent) { $Text.IndexOf($Line.accent,[StringComparison]::Ordinal) } else { -1 }
    if ($index -lt 0) { Write-Host $Text; return }
    if ($index -gt 0) { Write-Host $Text.Substring(0,$index) -NoNewline }
    if ($Line.state -eq 'RISK_ELEVATED' -and $Host.UI.SupportsVirtualTerminal) {
        Write-Host ("{0}[38;2;255;160;64m{1}{0}[0m" -f [char]27,$Line.accent) -NoNewline
    } else { Write-Host $Line.accent -ForegroundColor (View-Color $Line.state) -NoNewline }
    Write-Host $Text.Substring($index+$Line.accent.Length)
}

function Show-ViewLines($Lines, [int]$Width = 0) {
    if ($Width -le 0) { $Width=Get-ViewWidth }
    $color=Use-ViewColor
    foreach ($line in $Lines) {
        foreach ($part in @(Split-ViewText $line.text $Width)) { Write-ViewPart $line $part $color }
    }
}

function View-RiskText($Index, [string]$Band, [string]$Evidence) {
    if ($null -eq $Index) { return "UNKNOWN · 证据$Evidence" }
    "$Index% · $Band · 证据$Evidence"
}

function View-Pad([string]$Text, [int]$Width) { $Text+(' ' * [Math]::Max(1,$Width-(View-TextWidth $Text))) }

function Get-ViewLatencyLines($Items, [int]$Width) {
    if (!$Items.Count) { return }
    if ($Width -ge 85) {
        View-Line ((View-Pad '检测项' 26) + (View-Pad 'P50' 11) + (View-Pad 'P95' 11) + (View-Pad '最小' 11) + (View-Pad '最大' 11) + '成功率')
        foreach ($m in $Items) {
            $badge="[$($m.state)]"
            View-Line ((View-Pad "$badge $($m.name)" 26) + (View-Pad $m.p50 11) + (View-Pad $m.p95 11) +
                       (View-Pad $m.min 11) + (View-Pad $m.max 11) + $m.success) $m.state $badge
        }
    } else {
        foreach ($m in $Items) {
            View-StateLine $m.name $m.state "P50 $($m.p50) · P95 $($m.p95)"
            View-Line "  最小 $($m.min) · 最大 $($m.max) · 成功率 $($m.success)"
        }
    }
}

function View-RiskLine([string]$Name,$Index,[string]$Band,[string]$Evidence,[string]$Scope='') {
    $state = switch ($Band) {
        '低风险' {'PASS'}; '较低风险' {'INFO'}; '中等风险' {'WARN'}
        '较高风险' {'RISK_ELEVATED'}; '高风险' {'FAIL'}; default {'UNKNOWN'}
    }
    $badge = if ($null -eq $Index) {'[UNKNOWN]'} else {"[$Index% $Band]"}
    $suffix=if($Scope){" · $Scope"}
    View-Line "$badge $Name · 证据$Evidence$suffix" $state $badge
}

function View-ObservedRate([int]$Count,[int]$Total,$Rate) {
    if (!$Total) { return 'UNKNOWN' }
    "$Count/$Total ($($Rate.ToString('0.##',[Globalization.CultureInfo]::InvariantCulture))%)"
}

function Get-PanelLines($Model,[int]$Width=0) {
    if ($Width -le 0) { $Width=Get-ViewWidth }
    View-Line "GPT-Network-Monitor v$script:Version · $(View-ModeName $Model.mode)"
    View-StateLine '总体状态' $Model.status '本轮检测'
    $Model.core
    Get-ViewLatencyLines $Model.latencies $Width
    $Model.results
    View-Line ''
    View-Line 'STATUS · 状态详情'
    foreach ($s in $Model.status_details) {
        if ($s.StartsWith('首次异常')) { View-Line ('  '+$s) 'WARN' '首次异常' }
        else { View-Line ('  '+$s) }
    }
    View-Line 'ASSESSMENT · 综合评估'
    foreach ($s in $Model.assessment) { View-Line ('  '+$s) }
    View-Line 'SCENARIOS · 推荐使用场景'
    $relevant = $Model.scenarios
    if ($Model.mode -eq 'reuse') {
        $relevant = foreach ($name in 'HTTPS 连接复用业务','高频短连接业务','持续长连接业务','日常网页浏览') {
            $Model.scenarios | Where-Object name -eq $name
        }
    }
    $preview = @($relevant | Where-Object { $_.grade -ne 'UNKNOWN' -or $_.preview_note } | Select-Object -First 3)
    if (!$preview.Count) { View-StateLine '推荐场景' 'UNKNOWN' '本轮证据不足' }
    foreach ($s in $preview) {
        $state = switch ($s.grade) { '不推荐' {'FAIL'}; '谨慎推荐' {'WARN'}; 'UNKNOWN' {'UNKNOWN'}; default {'PASS'} }
        $value = if ($s.preview_note) { $s.preview_note } else { $s.grade }
        View-StateLine $s.name $state $value
    }
    View-Line 'RISK · 经验风险指数'
    $r=$Model.risk
    View-RiskLine '综合经验指数' $r.index $r.band $r.evidence "$($r.scope)，权重覆盖 $($r.known_weight)%"
    $drivers = @($r.dimensions | Where-Object { $null -ne $_.index -and $_.index -gt 0 } | Sort-Object index -Descending | Select-Object -First 2)
    foreach ($d in $drivers) { View-RiskLine $d.name $d.index $d.band $d.evidence }
    View-Line "  观测请求失败 $(View-ObservedRate $r.observed_request_failures $r.total_attempts $r.observed_request_failure_pct) · 超时 $(View-ObservedRate $r.observed_timeouts $r.total_attempts $r.observed_timeout_pct)"
    if ($r.unverified.Count) { View-Line "  风险待验 $($r.unverified -join '、')" }
    View-Line "  未来故障概率 $($r.forecast)"
    View-Line 'ADVICE · 使用建议'
    foreach ($s in $Model.advice) { View-Line ('  '+$s) }
    View-Line '[D] 查看详细数据   [R] 重新检测   [0] 返回主菜单'
}

function Show-Panel($Model) { Show-ViewLines @(Get-PanelLines $Model) }

function Show-ViewDetails($View, [switch]$All) {
    if (!$View) { return }
    $r=$View.model.risk
    $lines = @(View-Line ''; View-Line "GPT-Network-Monitor v$script:Version · $(View-ModeName $View.model.mode) · 详细数据";
        View-Line "Run $($View.id) · 日志 $(if($View.log){$View.log}else{'UNKNOWN'})";
        View-Line "规则 $($r.version) · 有效尝试 $($r.total_attempts) · 观测 $($r.elapsed_seconds) 秒 · 已知权重 $($r.known_weight)%";
        View-Line "$($r.scope) · $($r.basis)";
        View-Line "证据 $($r.evidence)：<2 样本或覆盖 <45% 为不足；≥30 次 / ≥600 秒 / ≥80% 为充分；≥10 次 / ≥60% 为一般；其他可量化证据为有限。";
        View-Line "纳入维度 $(if($r.included.Count){$r.included -join '、'}else{'—'})";
        View-Line "已知加权均值 $(View-Pct $r.weighted_mean) · 峰值保护下限 $(View-Pct $r.peak_floor)";
        View-Line '冷性能参考：至少 3 个可比成功样本；P50 ≥1200 ms 或 P95 ≥1500 ms 为 WARN。';
        View-Line "连接层失败 $(View-ObservedRate $r.observed_transport_failures $r.total_attempts $r.observed_failure_pct) · 未来故障概率 $($r.forecast)";
        foreach ($s in $View.model.scenarios) { View-Line "$($s.name) · $($s.grade) · $($s.basis)" };
        foreach ($d in $r.dimensions) {
            View-Line "$($d.name) · $(View-RiskText $d.index $d.band $d.evidence) · 权重 $($d.weight)% · 样本 $($d.samples)";
            View-Line "  $($d.basis)。$($d.rule)" 'Gray'
        };
        foreach ($s in $View.notes) { View-Line $s.text $s.state })
    Show-ViewLines $lines
    $records = if ($All) { @($View.rows) } else { @($View.rows | Select-Object -Last 8) }
    Say "原始请求记录 · 显示 $($records.Count)/$($View.rows.Count) 条；完整结构化日志见上方路径。"
    foreach ($data in $records) {
        Show-ViewLines @(View-Line (ConvertTo-Json -InputObject $data -Depth 7 -Compress) 'Gray')
    }
    Say '[A] 展开全部样本    [D] 回到摘要    [R] 重新检测    [0] 返回主菜单'
}

function Read-PanelAction([bool]$Details) {
    try { return [string](Read-Host $(if($Details){'A / D / R / 0'}else{'D / R / 0'})) }
    catch { return '' }
}

function Invoke-PanelMenu([string]$Mode, $Options) {
    do {
        $rerun=$false
        $null=Invoke-Mode $Mode $Options
        $details=$false
        while ($script:LastView) {
            switch ((Read-PanelAction $details).Trim().ToUpperInvariant()) {
                'D' {
                    if ($details) { Show-Panel $script:LastView.model; $details=$false }
                    else { Show-ViewDetails $script:LastView; $details=$true }
                }
                'A' { if ($details) { Show-ViewDetails $script:LastView -All } }
                'R' { $rerun=$true }
                '0' { return }
                '' { return }
            }
            if ($rerun) { break }
        }
    } while ($rerun)
}

function Show-ComparisonView($Left,$Right) {
    do {
        $summary=Compare-Runs $Left $Right
        $status=if(!$summary.groups.Count){'UNKNOWN'}elseif($summary.strict){'PASS'}else{'WARN'}
        $lines=@(View-Line ''; View-Line "GPT-Network-Monitor v$script:Version · 历史对比";
            View-StateLine '总体状态' $status $(if($summary.strict){'记录条件匹配'}else{'非严格对照'});
            foreach($group in $summary.groups){
                View-Line (Safe-Text $group.group 100)
                Get-ViewLatencyLines @((View-LatencyItem '批次 A' $group.left),(View-LatencyItem '批次 B' $group.right)) (Get-ViewWidth)
            };
            View-Line 'STATUS · 状态详情'; View-Line "  可配对分组 $($summary.groups.Count) 个。";
            View-Line 'ASSESSMENT · 综合评估'; foreach($note in @($summary.notes|Select-Object -First 3)){View-Line ('  '+$note) 'WARN'};
            if($summary.strict){View-Line '  可在匹配的目标和连接条件下对比。'};
            View-Line 'SCENARIOS · 推荐使用场景'; View-StateLine '历史对照' 'SKIP' '按各批次看推荐';
            View-Line 'RISK · 经验风险指数'; View-StateLine '历史对照' 'SKIP' '按各批次看风险';
            View-Line 'ADVICE · 使用建议'; View-Line '  比较 P50、P95 及对应的成功样本量。';
            View-Line '[D] 查看详细对照    [R] 刷新对照    [0] 返回主菜单')
        Show-ViewLines $lines
        do {
            $action=(Read-PanelAction $false).Trim().ToUpperInvariant()
            if($action -eq 'D') {
                foreach($note in $summary.notes){Say $note Yellow}
                foreach($group in $summary.groups){
                    Show-ViewLines @(View-Line (Safe-Text $group.group 100);View-Line (ConvertTo-Json -InputObject @{left=$group.left;right=$group.right} -Depth 7 -Compress) 'Gray')
                }
            }
        } while ($action -notin @('','0','R'))
    } while ($action -eq 'R')
}

function View-RecentEvents($Run) {
    @($Run.events | Where-Object kind -in @('environment_change','monitor_event','cancel','incomplete_transfer') | Select-Object -Last 4 |
        ForEach-Object {
            $evt=$_
            $label = if ($evt.kind -eq 'environment_change') {'网络路径变化'} elseif ($evt.kind -eq 'cancel') {'用户取消'}
                     elseif ($evt.data.type -eq 'exit_change') {'IPv4 出口变化'} elseif ($evt.data.type -eq 'recovery') {'请求恢复'}
                     elseif ($evt.data.type -eq 'failure_start') {'记录首次异常'} elseif ($evt.data.type -eq 'consecutive_failure') {'连续请求失败'}
                     else {'请求指标不完整'}
            $stamp=if ($evt.utc.Length -ge 19) {$evt.utc.Substring(11,8)+'Z'} else {''}
            "$stamp $label"
        })
}

function Get-LiveViewLines($Run, $Data) {
    $rows = @($Run.rows | Where-Object { $_.target -eq (([Uri]$script:Bench).IdnHost + ([Uri]$script:Bench).AbsolutePath) })
    $stats = Get-Statistics $rows
    $d=$stats.timing.total_ms
    $exitChanges=@(View-Event $Run 'monitor_event' | Where-Object { $_.data.type -eq 'exit_change' }).Count
    $status= if ($Data.consecutive_failures -ge 2) {'FAIL'} elseif(!$stats.requests) {'UNKNOWN'}
             elseif ($Data.consecutive_failures -gt 0 -or $Run.path_change -or $exitChanges) {'WARN'} else {'PASS'}
    $elapsed = [double]$Data.elapsed_after_seconds
    $progress = [Math]::Min(100,100 * $elapsed / [Math]::Max(1,$Run.settings.duration))
    $events = @(View-RecentEvents $Run)
    View-Line "GPT-Network-Monitor v$script:Version · 稳定性监测"
    View-StateLine '进度' $status ('{0:F1} / {1} 秒 · {2:F0}% · 第 {3} 轮' -f $elapsed,$Run.settings.duration,$progress,$Data.round)
    View-Line ('HTTPS 成功率 {0}（{1}/{2}） · P50 {3} · P95 {4}' -f (View-Pct $stats.success_pct),$stats.successful,$stats.requests,(View-Ms $d.median),(View-Ms $d.p95))
    View-Line "超时 $($stats.timeouts) · 连续失败 $($Data.consecutive_failures) · 出口变化 $exitChanges · 路径变化 $($Run.path_change)"
    View-Line '最近关键事件（UTC）'
    for ($i=0;$i -lt 4;$i++) { if($i -lt $events.Count){ View-Line ('  '+$events[$i]) 'WARN' } else { View-Line '  —' 'UNKNOWN' } }
    View-Line '按 C 或 Esc 结束并保存当前记录。'
}

function Get-ViewConsoleFit {
    if ($env:TERM -eq 'dumb' -or $env:GNM_PLAIN -or [Console]::IsOutputRedirected -or $Host.Name -ne 'ConsoleHost') { return $null }
    [pscustomobject]@{width=(Get-ViewWidth); cursor=[Console]::CursorTop; height=[Console]::WindowHeight; buffer=[Console]::BufferHeight}
}

function Show-MonitorFrame($Run, $Data) {
    $frame = @(Get-LiveViewLines $Run $Data)
    $region = $script:MonitorView
    try {
        if (!$region -or !$region.fallback) {
            $fit=Get-ViewConsoleFit
            if (!$fit -or $fit.width -lt 62 -or $fit.height -lt 13) { throw 'short or non-interactive terminal' }
            if (!$region) {
                if ($fit.cursor + $frame.Count + 1 -ge $fit.buffer) { throw 'insufficient buffer rows' }
                $region=@{top=$fit.cursor;width=$fit.width;rows=$frame.Count;fallback=$false}; $script:MonitorView=$region
            }
            if ($fit.width -ne $region.width -or $fit.cursor -lt $region.top -or $region.top + $region.rows + 1 -ge $fit.buffer -or
                @($frame | Where-Object {(View-TextWidth $_.text) -gt $fit.width}).Count) { throw 'console resized or content does not fit' }
            [Console]::SetCursorPosition(0,$region.top)
            foreach ($line in $frame) {
                $text=$line.text + (' ' * ($fit.width - (View-TextWidth $line.text)))
                Write-ViewPart $line $text (Use-ViewColor)
            }
            return
        }
    } catch { $script:MonitorView=@{fallback=$true} }
    $state=$frame[1].state
    $last=@(View-RecentEvents $Run | Select-Object -Last 1)
    $line = "[$state] 第 $($Data.round) 轮 · +$([Math]::Round([double]$Data.elapsed_seconds,1)) 秒 · $($Data.outcome) · 连续失败 $($Data.consecutive_failures)"
    if ($last.Count) { $line += ' · ' + $last[0] }
    Show-ViewLines @(View-Line $line $state "[$state]")
}

if (!$Library) {
    $script:Curl=Get-CurlCapabilities
    $directory=Resolve-LogDirectory $LogDirectory
    $settings=@{label=(Safe-Text $Label 60); manual=''; log_directory=$directory; connect_timeout=5; request_timeout=10
        count=6; duration=$DurationSeconds; interval=$IntervalSeconds; idle=$IdleSeconds; reuse_count=$(if($IdleSeconds){1}else{3}); expected=''}
    if ($script:Curl.available) {
        Say ('Windows PowerShell {0} · curl {1}' -f $PSVersionTable.PSVersion,$script:Curl.version)
        if (!$script:Curl.transfer_exit) { Say '此 curl 可运行单请求。缺少逐传输退出码，热连接测试降级为 UNKNOWN。' Yellow }
        elseif (!$script:Curl.rate) { Say '此 curl 不支持定时空闲复用；立即复用仍可测试。' Yellow }
    } else { Say 'curl 不可用，仍可检查本地网络和历史日志。' Yellow }
    if ($Autorun -eq 'validation') {
        foreach ($mode in ('ip','quick','latency','reuse','openai')) { Invoke-Mode $mode $settings }
    } elseif ($Autorun) { Invoke-Mode $Autorun $settings }
    else { Show-Menu $settings }
}
