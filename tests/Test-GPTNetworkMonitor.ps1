param([Parameter(Mandatory=$true)][string]$CmdPath, [Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference = 'Stop'
$raw = [IO.File]::ReadAllText($CmdPath, [Text.Encoding]::UTF8)
$marker = [char]10 + '# GNM_V2_PAYLOAD'
$where = $raw.IndexOf($marker, [StringComparison]::Ordinal)
if ($where -lt 0) { throw 'Missing single-file payload marker' }
$payload = [scriptblock]::Create($raw.Substring($where + $marker.Length))
. $payload -Library
$script:passed=0

function Check([string]$Name, [scriptblock]$Test) {
    if (!(& $Test)) { throw "Failed: $Name" }
    $script:passed++
    Write-Host "PASS $Name"
}

function Policy {
    [pscustomobject]@{env=@{HTTPS_PROXY='';ALL_PROXY='';HTTP_PROXY='';NO_PROXY=''}; ie_known=$true; wpad=$false
        pac=''; ie_proxy=''; ie_bypass=''; winhttp_known=$true; winhttp_proxy=''; winhttp_bypass=''}
}

function Fixture($Code=204,$Exit=0,$New=1,$Verify=0,$Tunnel=0,$Used=1) {
    @{http_code=$Code; http_connect=$Tunnel; exitcode=$Exit; num_connects=$New; ssl_verify_result=$Verify
        proxy_used=$Used; time_namelookup='0.002'; time_connect='0.005'; time_appconnect='0.04'
        time_pretransfer='0.041'; time_starttransfer='0.09'; time_total='0.1'; size_request='32'
        size_header='42'; size_download='0'; conn_id='1'}
}

$sampleURL=[Uri]'https://check.example.test/'
$proxy=New-ProxyRoute 'http://127.0.0.1:7788' 'fixture'
$direct=New-Route 'system_route' 'fixture'
$now='2026-12-08T00:00:00Z'

Check 'two independent IPv4 sources agree' { (Read-ExitDecision @(@{ip='8.8.8.8'},@{ip='8.8.8.8'})).state -eq 'CONSISTENT' }
Check 'different sources never establish one baseline' {
    $x=Read-ExitDecision @(@{ip='8.8.8.8'},@{ip='9.9.9.9'},@{ip='8.8.8.8'}); $x.state -eq 'DIFFERENT' -and !$x.baseline
}
Check 'all providers unavailable preserves UNKNOWN' { (Read-ExitDecision @(@{ip=$null})).state -eq 'UNKNOWN' }
Check 'single provider does not imply strict verification' { (Read-ExitDecision @(@{ip='8.8.8.8'}) '8.8.8.8').strict -eq 'SINGLE_MATCH' }
Check 'strict comparison rejects mismatched source' { (Read-ExitDecision @(@{ip='8.8.8.8'},@{ip='9.9.9.9'}) '8.8.8.8').strict -eq 'MISMATCH' }
Check 'plain IPv4 rejects response junk and reserved addresses' { !(Read-PublicIPv4 'IP is 8.8.8.8') -and !(Read-PublicIPv4 '192.168.1.1') -and (Read-PublicIPv4 '9.9.9.9') }
Check 'manual local proxy overrides other settings' {
    $p=Policy; $p.pac='http://pac.example/config'; (Resolve-Route $p $sampleURL 'socks5h://127.0.0.1:1080').kind -eq 'socks5h_proxy'
}
Check 'manual non-local address is rejected' { (Resolve-Route (Policy) $sampleURL 'http://192.0.2.12:7788').kind -eq 'unknown' }
Check 'credential-bearing proxy is not accepted' { (New-ProxyRoute 'http://mock-user:mock-secret@127.0.0.1:7788' 'fixture').kind -eq 'unknown' }
Check 'HTTPS_PROXY takes precedence without falling through' {
    $p=Policy; $p.env.HTTPS_PROXY='http://127.0.0.1:9001'; $p.env.ALL_PROXY='socks5h://127.0.0.1:9002';
    $p.ie_proxy='127.0.0.1:9003'; (Resolve-Route $p $sampleURL).source -eq 'HTTPS_PROXY'
}
Check 'NO_PROXY suffix applies only at DNS label boundary' {
    (Test-Bypass 'example.test' $sampleURL $false) -eq 'bypass' -and (Test-Bypass 'example.test' ([Uri]'https://anotherexample.test/') $false) -eq 'proxy'
}
Check 'NO_PROXY IPv4 CIDR works without changing Windows' { (Test-Bypass '192.0.2.0/24' ([Uri]'https://192.0.2.42/') $false) -eq 'bypass' }
Check 'PAC-only configuration does not become direct' { $p=Policy; $p.pac='https://pac.example/test'; (Resolve-Route $p $sampleURL).kind -eq 'unknown' }
Check 'WPAD only without known manual entry is UNKNOWN' { $p=Policy; $p.wpad=$true; (Resolve-Route $p $sampleURL).kind -eq 'unknown' }
Check 'WinINET protocol map uses HTTPS entry' { $p=Policy; $p.ie_proxy='http=127.0.0.1:9000;https=127.0.0.1:9001'; (Resolve-Route $p $sampleURL).proxy -eq 'http://127.0.0.1:9001' }
Check 'WinHTTP default explicit proxy is available when configured' { $p=Policy; $p.winhttp_proxy='127.0.0.1:9001'; (Resolve-Route $p $sampleURL).source -eq 'WinHTTP 默认代理' }
Check 'known no-proxy state uses system route' { (Resolve-Route (Policy) $sampleURL).kind -eq 'system_route' }
Check 'unknown proxy context does not send direct' { $p=Policy; $p.winhttp_known=$false; (Resolve-Route $p $sampleURL).kind -eq 'unknown' }
Check 'direct phase subtraction is correct' {
    $x=Convert-Transfer (Fixture 204 0 1 0 0 0) $direct $sampleURL 'GET' 'cold' $false 'f' $now
    $x.dns_ms -eq 2 -and $x.tcp_ms -eq 3 -and $x.tls_ms -eq 35 -and $x.ttfb_ms -eq 90 -and $x.wait_after_ready_ms -eq 49
}
Check 'proxy TLS and negotiation remain combined' {
    $x=Convert-Transfer (Fixture) $proxy $sampleURL 'GET' 'cold' $false 'f' $now
    $null -eq $x.tls_ms -and $null -eq $x.proxy_negotiation_ms -and $x.proxy_and_tls_ms -eq 35
}
Check 'proxy error does not become successful HTTP' { (Convert-Transfer (Fixture 0 56 1 0 407) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'PROXY_TUNNEL' }
Check 'proxy DNS error' { (Convert-Transfer (Fixture 0 5) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'PROXY_DNS' }
Check 'proxy and TLS timeout are not misreported as pure TLS' {
    $x=Fixture 0 28; $x.time_appconnect='0'; (Convert-Transfer $x $proxy $sampleURL 'GET' 'cold' $false 'f' $now).stage -eq 'proxy_or_tls_timeout'
}
Check 'response timeout after successful TLS stays in response stage' {
    (Convert-Transfer (Fixture 0 28) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).stage -eq 'http_response_timeout'
}
Check 'DNS error' { (Convert-Transfer (Fixture 0 6) $direct $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'DNS' }
Check 'TLS certificate error' { (Convert-Transfer (Fixture 0 60 1 19) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'TLS_CERTIFICATE' }
Check 'TLS handshake error' { (Convert-Transfer (Fixture 0 35) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'TLS' }
Check 'HTTP 401 result remains distinct' { (Convert-Transfer (Fixture 401) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'HTTP_401' }
Check 'HTTP 403 result remains distinct' { (Convert-Transfer (Fixture 403) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'HTTP_403' }
Check 'HTTP 429 result remains distinct' { (Convert-Transfer (Fixture 429) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'HTTP_429' }
Check 'HTTP server error result remains distinct' { (Convert-Transfer (Fixture 503) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'HTTP_5XX' }
Check 'configured proxy mismatch is surfaced' { (Convert-Transfer (Fixture 204 0 1 0 0 0) $proxy $sampleURL 'GET' 'cold' $false 'f' $now).outcome -eq 'PROXY_PATH_MISMATCH' }
Check 'later connection may reopen instead of reusing' { (Convert-Transfer (Fixture 204 0 1) $proxy $sampleURL 'GET' 'warm' $false 'f' $now).reuse -eq 'new' }
Check 'idle rate uses backward compatible units and rounds conservatively' { (Get-CurlIdleRate 10 10) -eq '180/h' -and (Get-CurlIdleRate 120 10) -eq '27/h' }
Check 'successful warm transfer without fresh connection is reuse' { (Convert-Transfer (Fixture 204 0 0) $proxy $sampleURL 'GET' 'warm' $false 'f' $now).reuse -eq 'reused' }
Check 'first error survives a later healthy request' {
    $r=@{rows=(New-Object System.Collections.Generic.List[object]);first_error=@{};log=$null}
    Keep-Transfer $r (Convert-Transfer (Fixture 0 28) $proxy $sampleURL 'GET' 'cold' $false 'f' $now) 204
    Keep-Transfer $r (Convert-Transfer (Fixture) $proxy $sampleURL 'GET' 'cold' $false 'g' $now) 204
    $r.rows.Count -eq 2 -and $r.first_error['check.example.test/'].outcome -eq 'TIMEOUT' -and (Get-Statistics $r.rows).success_pct -eq 50
}
Check 'monitor distinguishes consecutive timeouts and recovery' {
    $s=New-MonitorState; $null=Step-Monitor $s $true $true '2026-12-08T00:00:00Z' '8.8.8.8'
    $a=@(Step-Monitor $s $false $true '2026-12-08T00:00:30Z' '8.8.8.8')
    $b=@(Step-Monitor $s $false $true '2026-12-08T00:01:00Z' '8.8.8.8')
    $c=@(Step-Monitor $s $true $true '2026-12-08T00:01:30Z' '9.9.9.9')
    $a[0].type -eq 'failure_start' -and $b[0].type -eq 'consecutive_failure' -and $c[0].type -eq 'exit_change' -and
    $c[1].type -eq 'recovery' -and $c[1].observed_lower_seconds -eq 30 -and $c[1].observation_upper_seconds -eq 90 -and $s.consecutive -eq 0
}
$storage = Join-Path $Scratch ('storage-fixture-' + [Guid]::NewGuid().ToString('N'))
$envBefore = @{}
foreach ($key in 'GNM_LOG_DIR','GNM_TEMP_DIR','LOCALAPPDATA','TEMP','TMP') {
    $envBefore[$key] = [Environment]::GetEnvironmentVariable($key,'Process')
}
$ordinary = @{id='default-run';temp=$null}
$custom = @{id='custom-run';temp=$null}
$created = $null
$legacy = $null
$appData = Join-Path $storage 'Local AppData'
$temp = Join-Path $storage 'Windows Temp'
$logsOverride = Join-Path $storage 'custom logs'
$tempOverride = Join-Path $storage 'custom temp'
$tempDefault = Join-Path $temp 'GPT-Network-Monitor'
try {
    $env:GNM_LOG_DIR = $null
    $env:GNM_TEMP_DIR = $null
    $env:LOCALAPPDATA = $appData
    $env:TEMP = $temp
    $env:TMP = Join-Path $storage 'unused TMP'

    Check 'default log directory uses the LOCALAPPDATA Logs folder' {
        (Resolve-LogDirectory) -ceq (Join-Path $appData 'GPT-Network-Monitor\Logs')
    }
    Check 'default temporary directory uses TEMP, keeps a run subdirectory and reuses it' {
        $dir = Get-TempRoot $ordinary
        $dir -ceq (Join-Path $tempDefault $ordinary.id) -and [IO.Directory]::Exists($dir) -and (Get-TempRoot $ordinary) -ceq $dir
    }

    $env:GNM_LOG_DIR = $logsOverride
    $env:GNM_TEMP_DIR = $tempOverride
    Check 'explicit log path takes precedence over the environment override' {
        (Resolve-LogDirectory) -ceq $logsOverride -and (Resolve-LogDirectory $storage) -ceq $storage
    }
    Check 'configured temporary directory holds only the dedicated run subdirectory' {
        $dir = Get-TempRoot $custom
        $dir -ceq (Join-Path $tempOverride $custom.id) -and [IO.Directory]::Exists($dir) -and (Get-TempRoot $custom) -ceq $dir
    }

    $settings=@{log_directory=(Resolve-LogDirectory);label='storage fixture'}
    $created=New-Run 'quick' $settings @{policy=@{};route_known=$false;tunnel_hints=@();default_interfaces=@()}
    $legacy=Join-Path $logsOverride 'previous.jsonl'
    $legacyLine='{"schema":"gnm-2","run_id":"previous","event":"start","data":{"mode":"quick","version":"2.0.0"}}'
    [IO.File]::WriteAllText($legacy,$legacyLine)
    Check 'custom log directory saves new runs and reads unchanged historical records' {
        $history = Read-History (Resolve-LogDirectory)
        [IO.Path]::GetDirectoryName($created.log) -ceq $logsOverride -and
            $history.runs.Count -eq 2 -and [IO.File]::ReadAllText($legacy) -ceq $legacyLine
    }
} finally {
    foreach ($key in $envBefore.Keys) {
        [Environment]::SetEnvironmentVariable($key,$envBefore[$key],'Process')
    }
    foreach ($path in @($created.log,$legacy)) {
        if ($path -and [IO.File]::Exists($path)) { [IO.File]::Delete($path) }
    }
    foreach ($path in @($ordinary.temp,$custom.temp,$tempDefault,$temp,$tempOverride,$logsOverride,$storage)) {
        if ($path -and [IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path,$false) }
    }
}
Check 'missing history is usable' { (Read-History (Join-Path $Scratch 'does-not-exist')).runs.Count -eq 0 }
$fixtureDir=Join-Path $Scratch ('fixture-' + [Guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($fixtureDir)
$file=Join-Path $fixtureDir 'bad-mixed.jsonl'
try {
    [IO.File]::WriteAllLines($file,@('{not json','{"schema":"gnm-2","run_id":"demo","event":"start","data":{"mode":"latency"}}','{"Round":"old55","Target":"https://check.example.test/","Http":204,"CurlExit":0,"TotalMs":123}'),[Text.Encoding]::UTF8)
    Check 'malformed and legacy history preserve readable records' { $read=Read-History $fixtureDir; $read.bad_lines -eq 1 -and $read.runs.Count -eq 2 }
    Check 'history comparison rejects missing metadata' { $read=Read-History $fixtureDir; !(Compare-Runs $read.runs[0] $read.runs[1]).strict }
    Check 'history parameter ordering does not alter comparability' {
        $row=[pscustomobject]@{target='check.example.test/';method='GET';path='system_route';path_source='fixture';connection_mode='cold';expected_http=204;dispatched=$true;warmup=$false;success=$true;total_ms=100}
        $one=@{start=[pscustomobject]@{version='2.0';curl='8';mode='latency';parameters=[pscustomobject]@{count=1;interval=30};environment=[pscustomobject]@{proxy=$false}};end=@{status='completed'};changes=0;rows=@($row)}
        $two=@{start=[pscustomobject]@{version='2.0';curl='8';mode='latency';parameters=[pscustomobject]@{interval=30;count=1};environment=[pscustomobject]@{proxy=$false}};end=@{status='completed'};changes=0;rows=@($row)}
        (Compare-Runs $one $two).strict
    }
    Check 'cancelled run retains non-dispatched state' { $cancel=@{cancelled=$true}; Poll-Cancel $cancel }
    Check 'cancelled monitor writes summary without any request' {
        $fake=@{cancelled=$true; settings=@{duration=1;interval=1}; log=$file; id='cancel-fixture'; log_failed=$false; flags=@{}}
        Test-Monitor $fake
        $last = [IO.File]::ReadAllLines($file)[-1] | ConvertFrom-Json
        $last.event -eq 'monitor_summary' -and $last.data.rounds -eq 0
    }
    Check 'secrets and addresses are redacted' { (Safe-Text 'Bearer abc-def proxy=http://fake:secret@127.0.0.1 UUID=4eec533b-a377-4583-b66b-c2a5fb3903ad') -notmatch 'abc-def|secret|127\.0\.0\.1|4eec533b' }
    Check 'CRT quoting preserves a literal trailing slash inside quotes' { (Quote-Argument 'C:\One Space\') -eq '"C:\One Space\\"' }
} finally {
    if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    if ([IO.Directory]::Exists($fixtureDir)) { [IO.Directory]::Delete($fixtureDir,$false) }
}
$script:Curl = Get-CurlCapabilities
if ($script:Curl.available) {
    function Loopback-TestRun([int]$Port) {
        $net = Get-Snapshot
        @{proxy_key=$net.proxy_key; route_key=$net.route_key; path_change=0; any_proxy=$false; log=$null; cancelled=$false; stop=''
          settings=@{manual="http://127.0.0.1:$Port";connect_timeout=1;request_timeout=2}}
    }
    Check 'real curl does not retry directly after a loopback proxy failure' {
        $target = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
        $unused = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
        try {
            $target.Start(); $unused.Start()
            $proxyPort = $unused.LocalEndpoint.Port
            $unused.Stop()
            $entry = @(Test-Transport (Loopback-TestRun $proxyPort) ("https://127.0.0.1:{0}/" -f $target.LocalEndpoint.Port))
            $entry.Count -eq 1 -and $entry[0].outcome -in @('PROXY_TCP','TIMEOUT') -and
                $entry[0].path -eq 'http_proxy' -and !$target.Pending()
        } finally { $target.Stop(); $unused.Stop() }
    }
    Check 'real local curl can be cancelled while waiting for a proxy response' {
        $server = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
        try {
            $server.Start()
            $state = Loopback-TestRun $server.LocalEndpoint.Port
            $script:cancelFixtureWatch = [Diagnostics.Stopwatch]::StartNew()
            function Poll-Cancel($Run) {
                if ($script:cancelFixtureWatch.ElapsedMilliseconds -gt 450) {
                    $Run.cancelled=$true; $Run.stop='cancelled'; return $true
                }
                $false
            }
            $null=Test-Transport $state 'https://127.0.0.1:1/'
            $state.cancelled -and $state.stop -eq 'cancelled' -and $script:cancelFixtureWatch.ElapsedMilliseconds -lt 1900
        } finally { $server.Stop() }
    }
}
Write-Host "PASS $passed checks; no external requests."
