param([Parameter(Mandatory=$true)][string]$CmdPath, [Parameter(Mandatory=$true)][string]$Scratch)
$ErrorActionPreference='Stop'
$utf8=New-Object Text.UTF8Encoding($false)
# The test file contains Chinese literals; callers should load the test with UTF-8 or use the checked-in BOM.
$text=[IO.File]::ReadAllText($CmdPath,$utf8)
$marker=[char]10+'# GNM_V2_PAYLOAD'
. ([scriptblock]::Create($text.Substring($text.IndexOf($marker)+$marker.Length))) -Library
$script:passed=0

function Check([string]$Name,[scriptblock]$Body) {
    if (!(& $Body)) { throw "FAIL $Name" }
    ++$script:passed
    Write-Host "PASS $Name"
}

function Fake-Transfer([string]$Target, [double]$Duration=240, [string]$Mode='cold', [string]$Kind='HTTP_OK') {
    $ok=$Kind -in @('HTTP_OK','HTTP_401')
    $http=switch($Kind){'HTTP_401'{401} 'HTTP_403'{403} 'HTTP_429'{429} 'HTTP_OK'{204} default{0}}
    $exit=switch($Kind){'TIMEOUT'{28} 'DNS'{6} 'TLS_CERTIFICATE'{60} 'TCP'{7} default{0}}
    [pscustomobject]@{target=$Target; method='GET'; path='http_proxy'; path_source='本地测试代理'; dispatched=$true
        curl_exit=$exit; http=$http
        outcome=$Kind; warmup=$false; success=$ok; tls=$(if($http){'verified'}elseif($Kind -eq 'TLS_CERTIFICATE'){'failed'}else{'unknown'})
        new_connections=$(if($Mode -eq 'cold'){1}else{0}); connection_mode=$Mode; reuse=$(if($Mode -eq 'warm'){'reused'}else{'new'})
        total_ms=$Duration; dns_ms=1; tcp_ms=2; ttfb_ms=$Duration-10; proxy_and_tls_ms=($Duration/2); expected_http=$null
        wait_after_ready_ms=($Duration/3); stage=$(if($Kind -eq 'TIMEOUT'){'proxy_or_tls_timeout'}else{'http'}); observed_end_utc='2026-12-08T00:00:10Z'
        request_bytes=10;response_header_bytes=10;response_body_bytes=10}
}

function Add-FixtureEvent($Run,[string]$Kind,$Data,[string]$At='2026-12-08T00:00:00Z') {
    $Run.events.Add([pscustomobject]@{kind=$Kind;data=$Data;utc=$At})
}

function New-Fixture([string]$Mode='quick',[int]$N=12,[int]$Delay=240,[string]$Flavor='normal') {
    $run=@{mode=$Mode;settings=@{duration=600};rows=(New-Object System.Collections.Generic.List[object]);
        events=(New-Object System.Collections.Generic.List[object]); first_error=@{}; path_change=0; ip_changes=0; cancelled=$false; view_elapsed=0}
    $bench=([Uri]$script:Bench).IdnHost + ([Uri]$script:Bench).AbsolutePath
    $chat=([Uri]$script:Chat).IdnHost + ([Uri]$script:Chat).AbsolutePath
    $api=([Uri]$script:Api).IdnHost + ([Uri]$script:Api).AbsolutePath
    for($i=0;$i -lt $N;$i++) {
        $kind=if($Flavor -eq 'offline'){'TCP'}elseif($Flavor -eq 'timeouts' -and $i%3 -ne 1){'TIMEOUT'}else{'HTTP_OK'}
        $run.rows.Add((Fake-Transfer $bench ($Delay+($i%4)*10) 'cold' $kind))
    }
    if ($Mode -eq 'quick') {
        if ($Flavor -ne 'offline') {
            $c=Fake-Transfer $chat 300; $c.http=200; $run.rows.Add($c)
            $run.rows.Add((Fake-Transfer $api 400 'cold' 'HTTP_401'))
            $indicator=if($Flavor -eq 'partial'){'unknown'}else{'none'}
            Add-FixtureEvent $run 'official_status' @{indicator=$indicator}
            Add-FixtureEvent $run 'system_dns_ipv4' @{result=if($Flavor -eq 'partial'){'unknown'}else{'pass'};count=if($Flavor -eq 'partial'){0}else{2}}
        }
        if ($Flavor -eq 'offline') { $run.view_exit=@{state='UNKNOWN';strict='NOT_REQUESTED';values=@()} }
        elseif ($Flavor -eq 'exit-different') { $run.view_exit=@{state='DIFFERENT';strict='NOT_REQUESTED';values=@('192.0.2.12','198.51.100.4')} }
        else { $run.view_exit=@{state='CONSISTENT';strict='NOT_REQUESTED';values=@('192.0.2.12')} }
    }
    if ($Mode -eq 'monitor') {
        $run.view_elapsed=620;
        Add-FixtureEvent $run 'monitor_round' @{round=20;elapsed_after_seconds=620;consecutive_failures=if($Flavor -eq 'timeouts'){3}else{0}}
        Add-FixtureEvent $run 'monitor_round' @{round=19;elapsed_after_seconds=590;consecutive_failures=if($Flavor -eq 'timeouts'){2}else{0}}
        Add-FixtureEvent $run 'exit_ipv4' @{state='CONSISTENT';strict='NOT_REQUESTED';sources=@()} '2026-12-08T00:00:00Z'
        Add-FixtureEvent $run 'exit_ipv4' @{state='CONSISTENT';strict='NOT_REQUESTED';sources=@()} '2026-12-08T00:10:00Z'
        if ($Flavor -eq 'exit-different') { $run.ip_changes=1; Add-FixtureEvent $run 'monitor_event' @{type='exit_change'} }
        if ($Flavor -eq 'path') { $run.path_change=1; Add-FixtureEvent $run 'environment_change' @{} }
    }
    if ($Mode -eq 'reuse') {
        foreach($i in 1..4) { $run.rows.Add((Fake-Transfer $bench (200+$i*8) 'warm')) }
    }
    if ($Flavor -eq 'offline' -or $Flavor -eq 'timeouts') {
        $first=$run.rows[0]
        $run.first_error['bench']=@{target=$first.target;outcome=$first.outcome;at=$first.observed_end_utc}
    }
    $run
}

function Find-Risk($Model,[string]$Key) { $Model.risk.dimensions | Where-Object key -eq $Key }
function Find-Scenario($Model,[string]$Name) { $Model.scenarios | Where-Object name -eq $Name }

$normal=New-ViewModel (New-Fixture 'quick')
$stable=New-ViewModel (New-Fixture 'monitor' 20 230)
$slow=New-ViewModel (New-Fixture 'monitor' 20 2100)
$timeout=New-ViewModel (New-Fixture 'monitor' 20 300 'timeouts')
$partial=New-ViewModel (New-Fixture 'quick' 5 300 'partial')
$offline=New-ViewModel (New-Fixture 'quick' 5 0 'offline')
$divergent=New-ViewModel (New-Fixture 'quick' 5 230 'exit-different')
$shift=New-ViewModel (New-Fixture 'monitor' 20 230 'exit-different')
$routeShift=New-ViewModel (New-Fixture 'monitor' 20 230 'path')
$reused=New-ViewModel (New-Fixture 'reuse' 6 1900 'normal')
$empty=New-ViewModel (New-Fixture 'latency' 0)

Check 'normal quick panel shows textual PASS and actual endpoint classes' {
    $normal.status -eq 'PASS' -and @($normal.results | Where-Object text -like '*HTTP 401*可达*').Count -eq 1
}
Check 'partial success is WARN and failed connectivity is FAIL' { $partial.status -eq 'WARN' -and $offline.status -eq 'FAIL' }
Check 'unavailable DNS does not manufacture zero DNS answers' { @($partial.results|Where-Object text -like '*Windows IPv4 DNS*0 条*').Count -eq 0 }
Check 'inconsistent exits are visible without flagging the network offline' { $divergent.status -eq 'WARN' -and @($divergent.core|Where-Object text -like '*来源不一致*').Count -eq 1 }
Check 'empty evidence uses UNKNOWN and SKIP and no 0/0' {
    $flat=(@(Get-PanelLines $empty).text -join "`n")
    $empty.status -eq 'UNKNOWN' -and $flat -match '\[SKIP\]' -and $flat -notmatch '0/0|0\.0 ms'
}
Check 'all thirteen scenarios exist and unsupported applications stay unknown' {
    $normal.scenarios.Count -eq 13 -and @($normal.scenarios | Where-Object { $_.name -in @('在线游戏','实时语音和视频通信','高并发网络业务','大文件上传及下载','Codex 长时间任务及流式传输') -and $_.grade -eq 'UNKNOWN' }).Count -eq 5
}
Check 'panel and assessment log redact the same address using existing masking' {
    $local=@($normal.core.text)
    ($local -join ' ') -match '192\.0\.2\.12' -and
        ((Mask-ViewEvidence $local) -join ' ') -notmatch '192\.0\.2\.12' -and
        ((Mask-ViewEvidence $local) -join ' ') -match '192\.0\.2\.x' -and
        ($normal.assessment -join ' ') -notmatch '192\.0\.2\.12'
}
Check 'high cold delay increases evidence-based risk and changes scenario recommendation' {
    (Find-Risk $slow 'cold').index -gt (Find-Risk $stable 'cold').index -and $slow.risk.index -gt $stable.risk.index -and
    (Find-Scenario $slow '高频短连接业务').grade -eq '不推荐' -and (Find-Scenario $stable '高频短连接业务').grade -eq '推荐'
}
Check 'repeated timeouts raise risk by measured sample ratio' {
    $timeout.risk.observed_timeout_pct -gt 50 -and (Find-Risk $timeout 'timeout').index -eq 100 -and $timeout.risk.index -gt $stable.risk.index
}
Check 'exit changes affect the exit dimension and path changes affect the path dimension' {
    (Find-Risk $shift 'exit').index -eq 55 -and (Find-Risk $routeShift 'path').index -eq 55 -and (Find-Risk $routeShift 'cold').band -eq 'UNKNOWN'
}
Check 'fast reuse after slow cold starts does not imply proven continuous connections' {
    (Find-Scenario $reused 'HTTPS 连接复用业务').grade -eq '强烈推荐' -and (Find-Scenario $reused '高频短连接业务').grade -eq '不推荐' -and
    (Find-Scenario $reused '持续长连接业务').grade -eq 'UNKNOWN' -and
    (Find-Risk $reused 'long').band -eq 'UNKNOWN' -and (@($reused.advice | Where-Object {$_ -like '*复用*'}).Count -gt 0)
}
Check 'missing evidence is not included as zero weight or treated as probability' {
    $null -eq $empty.risk.index -and $empty.risk.evidence -eq '不足' -and $stable.risk.known_weight -eq 90 -and
    (Find-Risk $stable 'long').index -eq $null -and $stable.risk.observed_failure_pct -eq 0
}
Check 'unverified risk dimensions serialize as JSON null rather than zero or empty objects' {
    $saved=ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $empty.risk -Depth 7 -Compress)
    @($saved.dimensions | Where-Object { $null -eq $_.index -and $null -eq $_.raw_index -and $_.band -eq 'UNKNOWN' }).Count -eq 8
}
Check 'five risk bands include each exact boundary and UNKNOWN' {
    (View-RiskBand 20) -eq '低风险' -and (View-RiskBand 21) -eq '较低风险' -and (View-RiskBand 41) -eq '中等风险' -and
    (View-RiskBand 61) -eq '较高风险' -and (View-RiskBand 81) -eq '高风险' -and (View-RiskBand $null) -eq 'UNKNOWN'
}
Check 'percentage presentation uses increments of five' {
    (View-Index 22) -eq 20 -and (View-Index 23) -eq 25 -and (View-Index $null) -eq $null
}
Check 'Chinese columns and long targets fit multiple widths without splitting a supplementary character' {
    $s='中文诊断 😀 https://'+('very-long-label.'*14)+'test 路径异常'
    $fit=$true
    foreach ($width in @(24,52,80,112)) {
        foreach($part in @(Split-ViewText $s $width)) {
            if ((View-TextWidth $part) -gt $width -or $part -match '[\uD800-\uDBFF]$|^[\uDC00-\uDFFF]') {$fit=$false}
        }
    }
    $fit -and (View-TextWidth '中文AB') -eq 6
}
Check 'no-color rendering keeps status words and avoids ANSI control sequences' {
    $old=$env:NO_COLOR
    try {
        $env:NO_COLOR='1'; $all=@(Show-ViewLines @(View-StateLine 'TLS' 'FAIL' '验证失败') 50 6>&1)
        !(Use-ViewColor) -and ($all -join '') -match '\[FAIL\]' -and ($all -join '') -notmatch [char]27
    } finally { $env:NO_COLOR=$old }
}
Check 'unsupported monitor cursor uses one line and holds fallback' {
    $old=$env:GNM_PLAIN; $env:GNM_PLAIN='1'
    try {
        $script:MonitorView=$null
        $fixture=New-Fixture 'monitor'
        $round=@{round=1;elapsed_seconds=0;elapsed_after_seconds=2;outcome='HTTP_OK';consecutive_failures=0}
        $l=@(Show-MonitorFrame $fixture $round 6>&1)
        $m=@(Show-MonitorFrame $fixture $round 6>&1)
        $script:MonitorView.fallback -and $l.Count -eq 1 -and $m.Count -eq 1
    } finally { $env:GNM_PLAIN=$old; $script:MonitorView=$null }
}
Check 'monitor panel exposes success P50 P95 elapsed and bounded recent events' {
    $fixture=New-Fixture 'monitor' 20 220
    foreach($n in 1..7) { Add-FixtureEvent $fixture 'monitor_event' @{type='failure_start'} }
    $round=@{round=2;elapsed_seconds=30;elapsed_after_seconds=31;outcome='HTTP_OK';consecutive_failures=0}
    $l=@(Get-LiveViewLines $fixture $round)
    $joined=$l.text -join ' '
    @($l | Where-Object text -like '*记录首次异常*').Count -eq 4 -and $joined -match 'P50' -and $joined -match 'P95' -and $joined -match '31.0 / 600'
}
Check 'all slow requests remain successful while cold performance is WARN' {
    $cold=@($slow.latencies | Where-Object name -eq '冷连接连通性')[0]
    $slow.status -eq 'PASS' -and $cold.state -eq 'PASS' -and $cold.successful -eq 20 -and $cold.requests -eq 20 -and
        @($slow.results | Where-Object text -like '[[]WARN] 冷连接性能*').Count -eq 1 -and $slow.risk.observed_request_failures -eq 0
}
Check 'cold latency warns independently for a slow P95 tail' {
    $run=New-Fixture 'latency' 6 240
    $run.rows[5].total_ms=1500
    $m=New-ViewModel $run
    $m.latencies[0].state -eq 'PASS' -and @($m.results | Where-Object text -like '[[]WARN] 冷连接性能*').Count -eq 1
}
Check 'unbuilt connections remain in cold attempt denominators without changing timing scope' {
    $run=New-Fixture 'latency' 5 240
    $bad=Fake-Transfer $run.rows[0].target 0 'cold' 'TCP'
    $bad.new_connections=0
    $run.rows.Add($bad)
    $m=New-ViewModel $run
    $m.latencies[0].state -eq 'WARN' -and $m.latencies[0].successful -eq 5 -and $m.latencies[0].requests -eq 6 -and
        (Find-Risk $m 'cold').samples -eq 5 -and $m.risk.observed_request_failures -eq 1
}
Check 'seven passing requests reproduce the former 15/70 case without a composite score' {
    $run=New-Fixture 'latency' 3 0
    $run.rows[0].total_ms=1402.827
    $run.rows[1].total_ms=1404.675
    $run.rows[2].total_ms=1446.191
    $run.rows.Add((Fake-Transfer 'api.openai.com/v1/models' 1252.391 'cold' 'HTTP_401'))
    $run.rows.Add((Fake-Transfer 'status.openai.com/api/v2/summary.json' 1501.870))
    $run.rows.Add((Fake-Transfer $run.rows[0].target 483.135 'warm'))
    $run.rows.Add((Fake-Transfer $run.rows[0].target 425.742 'warm'))
    $m=New-ViewModel $run
    $d=Find-Risk $m 'cold'
    $old=View-Index ($d.raw_index * $d.weight / $m.risk.known_weight)
    $m.risk.total_attempts -eq 7 -and $d.index -eq 70 -and $old -eq 15 -and
        $m.risk.known_weight -eq 63 -and $null -eq $m.risk.index -and $m.risk.included.Count -eq 0 -and
        (@(Get-PanelLines $m).text -join ' ') -match '观测请求失败 0/7 \(0%\)'
}
Check 'weighted low baseline cannot hide an elevated cold risk' {
    $run=New-Fixture 'monitor' 20 1400
    $m=New-ViewModel $run
    $d=Find-Risk $m 'cold'
    $drivers=@(Get-PanelLines $m | Where-Object state -eq 'RISK_ELEVATED')
    $d.band -eq '较高风险' -and $m.risk.weighted_mean -le 20 -and $m.risk.peak_floor -eq ($d.raw_index/2) -and
        $m.risk.index -eq (View-Index $m.risk.peak_floor) -and $m.risk.index -lt $d.index -and
        $drivers.Count -eq 1 -and $drivers[0].text -like '*冷连接性能*' -and $drivers[0].accent -like '*较高风险*'
}
Check 'timeout and TLS errors are each assigned once in risk scoring' {
    $run=New-Fixture 'latency' 12 240
    $run.rows.Add((Fake-Transfer $run.rows[0].target 0 'cold' 'TLS_CERTIFICATE'))
    $m=New-ViewModel $run
    $timeout.risk.observed_transport_failures -eq $timeout.risk.observed_timeouts -and
        (Find-Risk $timeout 'connection').index -eq 0 -and (Find-Risk $timeout 'timeout').index -eq 100 -and
        (Find-Risk $m 'connection').index -eq 0 -and (Find-Risk $m 'tls').index -gt 0 -and
        $m.risk.observed_transport_failures -eq 1 -and $m.advice[0] -like '*证书*'
}
Check 'API 401 and continuous traffic evidence stay scoped' {
    $api=Find-Scenario $normal 'OpenAI API 调用'
    $text=@(Get-PanelLines $normal).text -join ' '
    $api.grade -eq 'UNKNOWN' -and $api.basis -like '*认证后请求未执行*' -and $text -match '\[UNKNOWN\] OpenAI API 调用.*HTTP 401' -and
        (Find-Scenario $reused 'Codex 长时间任务及流式传输').grade -eq 'UNKNOWN' -and $reused.risk.unverified -contains '长连接中断'
}
Check 'a failed confirmed reuse stays in the reuse denominator' {
    $run=New-Fixture 'reuse' 6 230
    $run.rows.Add((Fake-Transfer $run.rows[0].target 0 'warm' 'TIMEOUT'))
    $m=New-ViewModel $run
    $m.latencies[1].requests -eq 5 -and $m.latencies[1].successful -eq 4 -and $m.latencies[1].state -eq 'WARN' -and
        (Find-Scenario $m 'HTTPS 连接复用业务').grade -eq '谨慎推荐'
}
Check 'swinging latency produces a targeted suggestion even when requests pass' {
    $run=New-Fixture 'latency' 12 240
    for($i=1;$i -lt $run.rows.Count;$i+=2) { $run.rows[$i].total_ms=850 }
    $m=New-ViewModel $run
    $m.status -eq 'PASS' -and (Find-Risk $m 'variation').index -eq 100 -and $m.advice[0] -like '*耗时波动*'
}
Check 'risk whitelist reports absent windows separately from observed failures' {
    $r=$stable.risk
    $r.index -eq 0 -and $r.unverified -contains '长连接中断' -and $r.included -notcontains 'long' -and
        $r.included -contains 'cold' -and $r.forecast -eq 'UNKNOWN' -and $r.total_attempts -eq 20 -and
        $r.scope -match '轻量请求'
}
Check 'order, neutral data and orange versus red are consistent across widths' {
    $ok=$true
    foreach($width in 24,52,84,100){
        $lines=@(Get-PanelLines $normal $width)
        $tags=@($lines | Where-Object text -match '^(STATUS|ASSESSMENT|SCENARIOS|RISK|ADVICE) ' | ForEach-Object { $_.text.Split(' ')[0] })
        if (($tags -join ',') -ne 'STATUS,ASSESSMENT,SCENARIOS,RISK,ADVICE' -or $lines[-1].text -notlike '[[]D]*') { $ok=$false }
        foreach($line in $lines) { if (@(Split-ViewText $line.text $width | Where-Object {(View-TextWidth $_) -gt $width}).Count) { $ok=$false } }
    }
    $sample=View-StateLine 'HTTPS' 'PASS' 'HTTP 204'
    $ok -and $sample.accent -eq '[PASS]' -and (View-Line 'P95 2100.0 ms').accent -eq '' -and
        (View-Color 'RISK_ELEVATED') -eq 'DarkYellow' -and (View-Color 'FAIL') -eq 'Red' -and
        (View-RiskLine '测试' 85 '高风险' '一般').state -eq 'FAIL'
}
Check 'details include formula and scoring coverage without running another probe' {
    $view=@{model=$stable;id='fixture';log='test.jsonl';notes=@();rows=@()}
    $line=@(Show-ViewDetails $view 6>&1) -join ' '
    $line -match 'GNM-RISK-1.1' -and $line -match '纳入维度.*connection' -and $line -match '已知加权均值' -and
        $line -match '峰值保护下限' -and $line -match '至少 10 次有效请求' -and $line -match '未来故障概率 UNKNOWN'
}
Check 'D and A do not run any probe; R starts once; 0 returns' {
    $script:requests=0; $script:details=0; $script:summary_views=0
    $script:fakeKeys=New-Object 'System.Collections.Generic.Queue[string]'
    foreach($key in 'D','A','D','R','0') { $script:fakeKeys.Enqueue($key) }
    function Read-PanelAction([bool]$Details) { $script:fakeKeys.Dequeue() }
    function Invoke-Mode($mode,$settings) { ++$script:requests; $script:LastView=@{model=@{}} }
    function Show-ViewDetails($view,[switch]$All) { ++$script:details }
    function Show-Panel($model) { ++$script:summary_views }
    Invoke-PanelMenu 'quick' @{}
    $script:requests -eq 2 -and $script:details -eq 2 -and $script:summary_views -eq 1 -and !$script:fakeKeys.Count
}
Check 'historical panel refresh and detail operate only on saved measurements' {
    $script:comparisons=0
    $script:historyKeys=New-Object 'System.Collections.Generic.Queue[string]'
    foreach($key in 'D','R','0') { $script:historyKeys.Enqueue($key) }
    function Read-PanelAction([bool]$Details) { $script:historyKeys.Dequeue() }
    function Compare-Runs($Left,$Right) { ++$script:comparisons; @{strict=$false;notes=@('不同条件');groups=@()} }
    function Show-ViewLines($Lines){ }
    Show-ComparisonView @{} @{}
    $script:comparisons -eq 2 -and !$script:historyKeys.Count
}
Check 'first error remains visible even when a later sample succeeds' {
    $fixture=New-Fixture 'monitor' 5 280 'timeouts'; $view=New-ViewModel $fixture
    ($view.status_details -join ' ') -match '首次异常.*请求超时' -and $view.risk.observed_transport_failures -gt 0
}
Check 'a cancelled run saves transfer, diagnostic rules and final state' {
    $folder=Join-Path $Scratch ('v21-cancel-'+[Guid]::NewGuid().ToString('N'))
    try {
        function Test-Monitor($Run) {
            $sample=Fake-Transfer 'cp.cloudflare.com/generate_204' 200
            Keep-Transfer $Run $sample 204 1
            $Run.cancelled=$true
            Write-Event $Run 'cancel' @{reason='fixture'}
        }
        $settings=@{label='cancelled';manual='';log_directory=$folder;connect_timeout=4;request_timeout=8;count=1;duration=120;interval=30;idle=0;reuse_count=1;expected=''}
        $script:Curl=[pscustomobject]@{version='fixture'}
        $run = @(Invoke-Mode 'monitor' $settings 6>&1 | Where-Object {$_ -is [pscustomobject] -and $_.log})[0]
        $data=@([IO.File]::ReadLines($run.log) | ForEach-Object { $_ | ConvertFrom-Json })
        @($data | Where-Object event -eq 'transfer').Count -eq 1 -and @($data | Where-Object event -eq 'panel_assessment').Count -eq 1 -and
            $data[-1].data.status -eq 'cancelled'
    } finally {
        if ([IO.Directory]::Exists($folder)) {
            foreach($file in [IO.Directory]::GetFiles($folder)){[IO.File]::Delete($file)}
            [IO.Directory]::Delete($folder,$false)
        }
    }
}

$json=@{screens=@(
    @{name='partial';lines=@(Get-PanelLines $partial)},
    @{name='offline';lines=@(Get-PanelLines $offline)},
    @{name='exit-different';lines=@(Get-PanelLines $divergent)},
    @{name='monitor';lines=@(Get-LiveViewLines (New-Fixture 'monitor' 20) @{round=20;elapsed_after_seconds=600;consecutive_failures=0})})}
foreach($screen in $json.screens) {
    $screen.lines=@(foreach($line in $screen.lines){foreach($part in @(Split-ViewText $line.text 100)){ View-Line $part $line.state $line.accent }})
}
[IO.File]::WriteAllText((Join-Path $Scratch 'gnm-v211-fixtures.json'),(ConvertTo-Json -InputObject $json -Depth 6),$utf8)
Write-Host "PASS $passed v2.1.1 view checks; no external requests."
