@echo off
setlocal DisableDelayedExpansion
set "MONITOR_SELF=%~f0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command "$s=[IO.File]::ReadAllText($env:MONITOR_SELF); & ([scriptblock]::Create($s.Substring($s.IndexOf([char]10+'# MONITOR_PAYLOAD')+18)))"
exit /b %errorlevel%
# MONITOR_PAYLOAD
# 可选：填入已知的静态公网 IPv4，保存为 UTF-8。
$ExpectedIPv4 = ''
$ErrorActionPreference = 'Stop'
$menu = '[1] 开始检测 / 刷新检测结果'
$curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'

# Each worker resolves the Windows proxy for its own destination. It never
# overwrites proxy environment variables or retries a failed proxy as direct.
$worker = {
    param($task, $url, $curlPath)
    $ErrorActionPreference = 'Stop'
    $script:route = '未验证'
    function Read-Transfers([string]$uri, [int]$count, [bool]$head, [bool]$body) {
        $target = [Uri]$uri
        $proxy = [Net.WebRequest]::GetSystemWebProxy().GetProxy($target)
        $options = @('--disable','--silent','--connect-timeout','4','--max-time','7',
                     '--http1.1','--proto','=https','--max-filesize','1048576')
        if ($proxy -and $proxy -ne $target) {
            $options += @('--proxy', $proxy.AbsoluteUri)
            $script:route = '系统代理规则'
        } else {
            $script:route = 'curl 环境规则'
        }
        if ($head) { $options += '--head' }
        $format = '\n@MON@%{http_code}|%{time_appconnect}|%{time_starttransfer}|%{time_total}|%{num_connects}|%{ssl_verify_result}|%{exitcode}\n'
        $options += @('--write-out', $format)
        for ($i = 0; $i -lt $count; $i++) {
            if (!$body) { $options += @('--output','NUL') }
            $options += @('--url',$uri)
        }
        $lines = @(& $curlPath @options 2>$null)
        $lastExit = $LASTEXITCODE
        $buffer = [Collections.Generic.List[string]]::new()
        $rows = @(foreach ($line in $lines) {
            if ($line -notmatch '^@MON@(\d{3})\|([\d.]+)\|([\d.]+)\|([\d.]+)\|(\d+)\|(-?\d+)\|(\d*)$') {
                if ($body) { $buffer.Add([string]$line) }
                continue
            }
            $code = [int]$Matches[1]
            $app = [double]$Matches[2] * 1000
            $first = [double]$Matches[3] * 1000
            $total = [double]$Matches[4] * 1000
            $new = [int]$Matches[5]
            $verify = [int]$Matches[6]
            $exitCode = if ($Matches[7]) { [int]$Matches[7] } elseif ($count -eq 1) { $lastExit } elseif ($code -gt 0 -and $lastExit -eq 0) { 0 } else { -1 }
            $tls = if ($exitCode -in 51,60,83,90,91 -or $verify -gt 0) { '证书失败' }
                   elseif ($exitCode -in 35,58,59,66,77,80,82,98) { 'TLS 错误' }
                   elseif ($verify -eq 0 -and ($app -gt 0 -or ($new -eq 0 -and $code -ge 100 -and $exitCode -eq 0))) { '通过' }
                   else { '未验证' }
            [pscustomobject]@{Code=$code; Exit=$exitCode; TLS=$tls; App=$app; First=$first; Total=$total
                New=$new; Body=($buffer -join [Environment]::NewLine).Trim(); Route=$script:route
                OK=($exitCode -eq 0 -and $tls -eq '通过' -and $code -ge 100)}
            $buffer.Clear()
        })
        if ($rows.Count -ne $count) { throw 'curl 指标不可用' }
        $rows
    }
    function Read-Safe($uri, $count, $head, $body) {
        try { Read-Transfers $uri $count $head $body }
        catch {
            for ($i=0; $i -lt $count; $i++) {
                [pscustomobject]@{Code=0;Exit=-1;TLS='未验证';New=-1;OK=$false;Body='';Route=$script:route}
            }
        }
    }
    switch ($task) {
        { $_ -in 'chat','api' } {
            1..3 | ForEach-Object { Read-Safe $url 1 $true $false }
        }
        'bench' {
            1..3 | ForEach-Object { Read-Safe $url 1 $false $false }
            # One process, one origin, four transfers. First transfer primes the session.
            Read-Safe $url 4 $false $false
        }
        default { Read-Safe $url 1 $false $true }
    }
}

function Get-Measurements {
    $targets = [ordered]@{
        chat='https://chatgpt.com/'; api='https://api.openai.com/v1/models'
        summary='https://status.openai.com/api/v2/summary.json'
        components='https://status.openai.com/api/v2/components.json'
        ipify='https://api.ipify.org/'; aws='https://checkip.amazonaws.com/'
        v6='https://api6.ipify.org/'; bench='https://cp.cloudflare.com/generate_204'
    }
    $all = @{}
    $pending = @{}
    function Start-Probe($name,$address) {
        $ps = [PowerShell]::Create()
        $null = $ps.AddScript($worker.ToString()).AddArgument($name).AddArgument($address).AddArgument($curlPath)
        $pending[$name] = @{PS=$ps; Async=$ps.BeginInvoke()}
    }
    foreach ($name in $targets.Keys) { Start-Probe $name $targets[$name] }
    $riskDecided = $false
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $lastProgress = ''
    try {
        while ($pending.Count -and $clock.Elapsed.TotalSeconds -lt 56) {
            foreach ($key in @($pending.Keys)) {
                $job = $pending[$key]
                if (!$job.Async.IsCompleted) { continue }
                try { $all[$key] = @($job.PS.EndInvoke($job.Async)) }
                catch { $all[$key] = @() }
                $job.PS.Dispose()
                $pending.Remove($key)
            }
            if (!$riskDecided -and !$pending.ContainsKey('ipify') -and !$pending.ContainsKey('aws')) {
                $riskDecided = $true
                $ips = @(foreach ($source in 'ipify','aws') { Read-IP ($all[$source] | Select-Object -First 1) })
                $unique = @($ips | Select-Object -Unique)
                if ($unique.Count -eq 1) {
                    $all.risk = @()
                    Start-Probe 'risk' ("https://proxycheck.io/v3/{0}?p=0&days=7" -f $unique[0])
                }
            }
            if ($pending.Count) {
                $total = $targets.Count + 1
                $waiting = $pending.Count + [int](!$riskDecided)
                $progress = '  检测中   {0}/{1} 项完成   {2} 秒' -f ($total-$waiting),$total,[int]$clock.Elapsed.TotalSeconds
                if ($progress -ne $lastProgress) {
                    [Console]::SetCursorPosition(0,[Console]::CursorTop-2)
                    Write-Host $progress.PadRight(44) -ForegroundColor Yellow
                    [Console]::SetCursorPosition(0,[Console]::CursorTop+1)
                    $lastProgress = $progress
                }
                Start-Sleep -Milliseconds 200
            }
        }
    } finally {
        foreach ($job in $pending.Values) { $null = $job.PS.BeginStop($null,$null) }
    }
    return $all
}

function Median($rows, $field) {
    $values = @($rows | ForEach-Object { if ($null -ne $_) { $_.$field } } | Sort-Object)
    if (!$values.Count) { return }
    $mid = [int][Math]::Floor($values.Count/2)
    if ($values.Count % 2) { return [Math]::Round($values[$mid]) }
    [Math]::Round(($values[$mid-1] + $values[$mid])/2)
}
function Grade($ms) {
    if ($null -eq $ms) { return '未验证' }
    if ($ms -le 300) { return '良好' }
    if ($ms -le 600) { return '较慢' }
    '高延迟'
}
function ResultColor([bool]$failed, [bool]$warning) {
    if ($failed) { return 'Red' }
    if ($warning) { return 'Yellow' }
    'Green'
}
function LatencyColor($ms, $valid, $timeouts) {
    ResultColor (!$valid -and $timeouts -gt 0) ($valid -lt 3 -or (Grade $ms) -ne '良好')
}
function Row($name, $value, $color='Gray') {
    # Full-width Chinese characters occupy two terminal cells.
    $cells = $name.Length + ([regex]::Matches($name,'[^\x00-\x7f]')).Count
    Write-Host ('  ' + $name + (' ' * [Math]::Max(2,22-$cells))) -NoNewline
    Write-Host $value -ForegroundColor $color
}
function Note($msg) { Write-Host ('    ' + $msg) -ForegroundColor DarkGray }
function Rule { Write-Host ('  ' + ('-' * 67)) -ForegroundColor DarkGray }
function Heading($stamp) {
    Clear-Host
    Write-Host '  GPT · CODEX NETWORK MONITOR' -ForegroundColor White
    Write-Host "  检测时间  $stamp" -ForegroundColor Gray
    Rule
}
function Issue($r) {
    if (!$r) { return '未验证' }
    if ($r.Exit -eq 28) {
        if ($r.App -gt 0 -or $r.Code -gt 0) { return 'Timeout · 响应超时' }
        return 'Timeout · 连接阶段超时'
    }
    if ($r.TLS -eq 'TLS 错误') { return "TLS 连接错误（curl $($r.Exit)）" }
    if ($r.TLS -eq '证书失败') { return $r.TLS }
    switch ($r.Exit) {
        5 { '代理解析失败' }; 6 { 'DNS 失败' }; 7 { '连接失败' }
        56 { '接收失败' }; -1 { '未取得指标' }; 0 { "HTTP $($r.Code)" }
        default { "curl 错误 $($r.Exit)" }
    }
}
function HttpLabel($code) {
    switch ($code) {
        401 { '未认证' }; 403 { '访问受限' }; 429 { '请求受限' }
        { $_ -ge 500 } { '服务或中间服务异常' }
        { $_ -ge 300 -and $_ -lt 400 } { '重定向' }
        { $_ -ge 400 -and $_ -lt 500 -and $_ -notin 401,403,429 } { '请求异常' }
    }
}
function Show-Endpoint($title, $rows) {
    $ok = @($rows | Where-Object OK)
    $ms = Median $ok Total
    $detail = @($rows | ForEach-Object {
        if ($_.OK) { ("HTTP $($_.Code) " + (HttpLabel $_.Code)).Trim() }
        else { Issue $_ }
    } | Group-Object | ForEach-Object { "$($_.Name) ×$($_.Count)" })
    $out = if ($ok.Count) { "可达  $ms ms · $(Grade $ms)" } else { '未取得有效 HTTPS 响应' }
    $color = if (!$ok.Count -or @($ok | Where-Object Code -ge 500).Count) { 'Red' }
             elseif ($ok.Count -lt 3 -or $ms -gt 300 -or @($ok | Where-Object Code -ge 300).Count) { 'Yellow' } else { 'Green' }
    Row $title "$out  |  $($detail -join '，')" $color
    $tlsOK = @($rows | Where-Object TLS -eq '通过').Count
    $timeouts = @($rows | Where-Object Exit -eq 28).Count
    Note "HTTPS 成功 $($ok.Count)/3   TLS 通过 $tlsOK/3   超时 $timeouts"
}

function Read-Json($r) {
    if ($r.OK -and $r.Code -eq 200) { try { $r.Body | ConvertFrom-Json } catch {} }
}
function Show-Services($all) {
    $summary = Read-Json ($all.summary | Select-Object -First 1)
    $extended = Read-Json ($all.components | Select-Object -First 1)
    $components = @(@($extended.components) + @($summary.components) | Where-Object { $_.id -and $_.name } |
        Group-Object id | ForEach-Object { $_.Group[0] })
    $patterns = [ordered]@{
        'ChatGPT'='^(?!.*\bCodex\b).*\bChatGPT\b|^(Conversations|Voice mode|GPTs|File uploads|Deep Research|Image Generation|Search)$'
        'Codex'='\bCodex\b|^(CLI|VS Code extension)$'
        'OpenAI API'='^(APIs?|OpenAI API|Chat Completions|Responses|Embeddings|Fine-tuning|Images|Batch|Audio|Moderations|Realtime|Files|Agents|Decisions|Live)$'
    }
    $ranks = @{operational=0;under_maintenance=2;degraded_performance=3;partial_outage=4;major_outage=5}
    $labels = @('正常','UNKNOWN','维护中','性能下降','部分中断','重大故障')
    $events = @($summary.incidents) + @($summary.scheduled_maintenances)
    $notes = [Collections.Generic.List[string]]::new()
    foreach ($service in $patterns.Keys) {
        $rx = $patterns[$service]
        $related = @($components | Where-Object name -match $rx)
        $ids = @($related | ForEach-Object id)
        $related = @($components | Where-Object { $_.id -in $ids -or ($_.group_id -and $_.group_id -in $ids) })
        $ids = @($related | ForEach-Object id)
        $rank = if ($ids.Count) { 0 } else { 1 }
        foreach ($c in $related) {
            $v = if ($c.status -and $ranks.ContainsKey($c.status)) { $ranks[$c.status] } else { 1 }
            $rank = [Math]::Max($rank,$v)
        }
        $hasEvent = $false
        foreach ($e in $events) {
            if (!$e -or $e.status -in 'resolved','completed','scheduled','postmortem') { continue }
            $affected = @($e.component_ids) + @($e.components | ForEach-Object { $_.id }) +
                        @($e.incident_updates | ForEach-Object { $_.affected_components } | ForEach-Object { $_.code })
            $titleRx = if ($service -eq 'OpenAI API') { '\b(API|APIs)\b' } else { "\b$service\b" }
            if ($e.name -notmatch $titleRx -and !@($affected | Where-Object { $_ -and $_ -in $ids }).Count) { continue }
            $hasEvent = $true
            $impact = switch ($e.impact) { 'critical' {5}; 'major' {4}; 'minor' {3}; 'maintenance' {2}; 'none' {0}; default {1} }
            if ($ids.Count) { $rank = [Math]::Max($rank,$impact) }
            $safeTitle = ([string]$e.name -replace '[\p{Cc}\p{Cf}]',' ').Trim()
            $phase = if ($e.status -eq 'monitoring') { '监控中' } else { $e.status -replace '[^a-z_]','' }
            $notes.Add("$service · $phase · $safeTitle")
        }
        $color = if ($rank -ge 4) { 'Red' } elseif ($rank -or $hasEvent) { 'Yellow' } else { 'Green' }
        Row "$service 官方状态" "$($labels[$rank])  ·  匹配 $($ids.Count) 个组件" $color
        [pscustomobject]@{Name=$service; Rank=$rank; State=$labels[$rank]; Event=$hasEvent; EventsKnown=($null -ne $summary.incidents)}
    }
    foreach ($n in $notes) { Note $n }
    if (!$summary -or $null -eq $summary.incidents) { Note '官方事件列表未验证' }
}

function Show-Performance($samples) {
    $cold = @($samples | Select-Object -First 3)
    $warm = @($samples | Select-Object -Skip 4)
    $coldOK = @($cold | Where-Object { $_.OK -and $_.Code -eq 204 -and $_.New -gt 0 })
    $reuseOK = @($warm | Where-Object { $_.OK -and $_.Code -eq 204 -and $_.New -eq 0 })
    $stats = @{}
    foreach ($mode in '冷连接','复用连接') {
        if ($mode -eq '冷连接') { $good=$coldOK; $attempts=$cold } else { $good=$reuseOK; $attempts=$warm }
        $ms = Median $good Total
        $timeouts = @($attempts | Where-Object Exit -eq 28).Count
        $value = if ($good.Count) { "$ms ms · $(Grade $ms)  |  首字节 $(Median $good First) ms" }
                 elseif ($timeouts -eq 3) { 'Timeout' } else { '未取得合格样本' }
        if ($mode -eq '冷连接' -and $good.Count) { $value += "  |  TLS 就绪 $(Median $good App) ms" }
        $color = LatencyColor $ms $good.Count $timeouts
        $stats[$mode] = [pscustomobject]@{Ms=$ms; Count=$good.Count; Color=$color}
        Row ($mode+'耗时') $value $color
        $proof = if ($mode -eq '复用连接') {
            '   后续新建连接数 ' + (@($attempts | ForEach-Object { if ($_.New -ge 0) { $_.New } else { '?' } }) -join '/')
        } else { '' }
        Note "合格 $($good.Count)/3   超时 $timeouts$proof"
    }
    $count = @(@($cold) + @($warm) | Where-Object { $_.OK -and $_.Code -eq 204 }).Count
    $color = if ($count -eq 6) { 'Green' } elseif ($count) { 'Yellow' } else { 'Red' }
    Row '测速请求成功率' ("{0:P0}  ({1}/6，预热除外)" -f ($count/6),$count) $color
    Note '目标 cp.cloudflare.com · 耗时为完整请求中位数 · 等级为本工具自定'
    $stats.Success = $count
    return $stats
}
function Read-IP($r, $v6=$false) {
    if (!$r.OK -or $r.Code -ne 200) { return }
    $raw = $r.Body.Trim()
    $ip = $null
    if (![Net.IPAddress]::TryParse($raw,[ref]$ip)) { return }
    if ($v6) {
        if ($ip.AddressFamily -ne 'InterNetworkV6' -or ($ip.GetAddressBytes()[0] -band 224) -ne 32 -or
            $raw -match '^(2001:db8:|3fff:0:)') { return }
    } else {
        if ($raw -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or $ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -ne $raw) { return }
        $b = $ip.GetAddressBytes()
        if ($b[0] -in 0,10,127 -or $b[0] -ge 224 -or ($b[0] -eq 169 -and $b[1] -eq 254) -or
            ($b[0] -eq 172 -and $b[1] -in (16..31)) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
            ($b[0] -eq 100 -and $b[1] -in (64..127)) -or $raw -match '^(192\.0\.2|198\.51\.100|203\.0\.113|198\.(18|19)\.\d+)\.') { return }
    }
    $ip.ToString()
}
function Show-Security($all) {
    $a = Read-IP ($all.ipify | Select-Object -First 1)
    $b = Read-IP ($all.aws | Select-Object -First 1)
    $v6row = $all.v6 | Select-Object -First 1
    $v6 = Read-IP $v6row $true
    $ips = @($a,$b | Where-Object { $_ } | Select-Object -Unique)
    $v4Text = if ($ips.Count) { $ips -join ' / ' } else { 'UNKNOWN' }
    Row '当前公网 IPv4' $v4Text
    $match = if (!$ExpectedIPv4) { 'UNKNOWN · 未配置预期地址' }
             elseif (!$ips.Count) { 'UNKNOWN · 未取得地址' }
             elseif (@($ips | Where-Object { $_ -ne $ExpectedIPv4 }).Count) { 'FAIL · 与预期地址不符' }
             elseif (!$a -or !$b) { 'UNKNOWN · 仅单源匹配' } else { 'PASS' }
    $same = if (!$a -or !$b) { 'UNKNOWN' } elseif ($a -eq $b) { 'PASS' } else { 'FAIL' }
    foreach ($item in @(@('静态 ISP 出口匹配',$match),@('双来源出口一致性',$same))) {
        $color = if ($item[1] -eq 'PASS') { 'Green' } elseif ($item[1] -like 'FAIL*') { 'Red' } else { 'Yellow' }
        Row $item[0] $item[1] $color
    }
    if (!$a) { $a = "未验证（$(Issue ($all.ipify | Select-Object -First 1))）" }
    if (!$b) { $b = "未验证（$(Issue ($all.aws | Select-Object -First 1))）" }
    Note "ipify $a   AWS $b"
    if ($v6) { Row '公网 IPv6' "可达 · $v6" Green }
    elseif ($v6row -and ($v6row.Exit -in 5,6,7,28,52,55,56 -or $v6row.TLS -in 'TLS 错误','证书失败')) {
        Row '公网 IPv6' "探测失败 · $(Issue $v6row) · IPv6 未验证" Red
    }
    else { Row '公网 IPv6' "未验证 · $(Issue $v6row)" Yellow }
    $rows = @($all.Values | ForEach-Object { $_ })
    $passed = @($rows | Where-Object TLS -eq '通过').Count
    $failed = @($rows | Where-Object TLS -eq '证书失败').Count
    $tlsErrors = @($rows | Where-Object TLS -eq 'TLS 错误').Count
    $unknown = 18 + [int]$all.ContainsKey('risk') - $passed - $failed
    $overall = if ($failed) { 'FAIL' } elseif ($unknown) { '部分未验证' } else { 'PASS' }
    $color = if ($failed) { 'Red' } elseif ($unknown) { 'Yellow' } else { 'Green' }
    $suffix = if ($tlsErrors) { "（其中 TLS 连接错误 $tlsErrors）" } else { '' }
    Row 'TLS 证书验证' "$overall  ·  通过 $passed  证书失败 $failed  未验证 $unknown$suffix" $color
    $routes = @($rows | ForEach-Object Route | Sort-Object -Unique) -join ' / '
    Note "请求：Windows curl.exe / HTTPS · $routes · 保留代理环境变量"
    [pscustomobject]@{IPs=$ips; Same=$same; Static=$match; CertFailures=$failed; TLSUnknown=$unknown}
}
function SourceText($value) {
    if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) { return 'UNKNOWN' }
    $clean = ($value -replace '[\p{Cc}\p{Cf}]',' ').Trim()
    if (!$clean) { return 'UNKNOWN' }
    $clean.Substring(0,[Math]::Min(80,$clean.Length))
}
function FlagText($flag) {
    if ($flag -isnot [bool]) { return 'UNKNOWN' }
    if ($flag) { return '命中' }
    '未命中'
}
function CountValue($value) {
    if (($value -is [int] -or $value -is [long]) -and $value -ge 0) { return $value }
}
function Show-IPRisk($all,$security) {
    $record = $null
    $sample = $all.risk | Select-Object -First 1
    $source = 'proxycheck.io'
    if ($security.IPs.Count -ne 1) {
        $source += ' · 本轮未确定唯一出口 IPv4，已跳过查询'
    } else {
        $ip = $security.IPs[0]
        $json = Read-Json $sample
        if ($json.status -in 'ok','warning') {
            $record = $json.PSObject.Properties[$ip].Value
        }
        if (!$record) {
            $reason = if ($sample.OK -and $sample.Code -eq 200) { '响应缺少对应 IP 数据' } else { Issue $sample }
            $source += " · $ip · $reason"
        } else { $source += " · $ip" }
    }
    $loc = $record.location
    $net = $record.network
    $flags = $record.detections
    $score = CountValue $flags.risk
    $level = if ($null -eq $score -or $score -gt 100) { 'UNKNOWN' }
             elseif ($score -le 25) { '低' } elseif ($score -le 75) { '中' } else { '高' }
    $history = $record.attack_history
    $abuse = 'UNKNOWN'
    if ($history -is [pscustomobject]) {
        $total = CountValue $history.total
        if ($null -eq $total) {
            $entries = @($history.PSObject.Properties)
            $counts = @($entries | ForEach-Object { CountValue $_.Value })
            if ($counts.Count -and $counts.Count -eq $entries.Count) { $total = ($counts | Measure-Object -Sum).Sum }
        }
        if ($null -ne $total) { $abuse = "数据源记录 $total 次" }
    }
    Write-Host '  IP 风险摘要' -ForegroundColor White
    Row '国家 / 地区 / 城市' "$(SourceText $loc.country_name) / $(SourceText $loc.region_name) / $(SourceText $loc.city_name)"
    Row 'ASN / 运营商' "$(SourceText $net.asn) / $(SourceText $net.provider)"
    Row 'IP 类型' (SourceText $net.type)
    Row 'VPN / Proxy / Tor' "$(FlagText $flags.vpn) / $(FlagText $flags.proxy) / $(FlagText $flags.tor)"
    Row 'IP 滥用记录' $abuse
    $label = if ($level -eq 'UNKNOWN') { $level } else { "$level · 来源风险值 $score/100" }
    Row '综合风险等级' $label (ResultColor ($level -eq '高') ($level -ne '低'))
    Note "$source · 第三方 IP 情报，OpenAI 账号风控未验证"
    return $level
}
function EndpointAdvice($name,$samples) {
    $ok = @($samples | Where-Object OK)
    $codes = @($ok | ForEach-Object Code)
    if (!$ok.Count) { return "$name 未取得 HTTPS 响应，稍后重测" }
    if (@($codes | Where-Object { $_ -ge 500 }).Count) { return "$name 出现服务错误，稍后重试" }
    if (403 -in $codes) { return "$name 访问受限" }
    if (429 -in $codes) { return "$name 受限流，稍后重试" }
    $text = if (401 -in $codes) { "$name 可达（401 未认证）" }
            elseif (@($codes | Where-Object { $_ -ge 300 }).Count) { "$name 可达，请核对 HTTP 状态" }
            else { "$name 可达" }
    if ($ok.Count -lt 3) { $text += '，部分请求失败' }
    $text
}
function Show-Advice($all,$perf,$services,$security,$risk) {
    Write-Host '  GPT 使用建议' -ForegroundColor White
    $cold = $perf['冷连接']
    $warm = $perf['复用连接']
    $first = if (!$cold.Count) { '缺少冷连接样本，首次响应速度待确认。' }
             elseif ($cold.Ms -gt 600) { '首次连接等待较长，打开页面或重连时请预留时间。' }
             elseif ($cold.Ms -gt 300) { '首次连接稍慢，初次打开时可能有短暂等待。' }
             else { '首次连接较快。' }
    Row '首次连接' $first $cold.Color
    $ongoing = if (!$warm.Count) { '连接复用未获验证，持续交互速度待确认' }
               elseif ($warm.Count -lt 3 -or $perf.Success -lt 6) { "复用耗时$(Grade $warm.Ms)，本轮样本不完整，持续交互仍需观察" }
               elseif ($warm.Ms -le 300) { '已验证复用连接响应良好，网络时延适合连续对话或 Codex 交互' }
               elseif ($warm.Ms -le 600) { '复用连接稍慢，连续交互可能有短暂等待' }
               else { '复用后仍有较高延迟，连续交互可能有明显等待' }
    Row '持续交互' "$ongoing（测速 $($perf.Success)/6）。" $warm.Color
    $chat = @($all.chat | Where-Object OK)
    $api = @($all.api | Where-Object OK)
    $otherHTTP = @(@($chat)+@($api) | Where-Object { $_.Code -ge 300 -and $_.Code -ne 401 })
    $accessColor = ResultColor (!$chat.Count -or !$api.Count -or @($otherHTTP | Where-Object Code -ge 500).Count -gt 0) ($chat.Count -lt 3 -or $api.Count -lt 3 -or $otherHTTP.Count -gt 0)
    Row '端点可用性' "$(EndpointAdvice 'ChatGPT' $all.chat)；$(EndpointAdvice 'API' $all.api)。" $accessColor
    $issues = @(foreach ($s in $services) {
        if ($s.Rank -gt 0) { "$($s.Name) $($s.State)" }
        elseif ($s.Event) { "$($s.Name) 有跟踪中的事件" }
    })
    if ($issues.Count) {
        Row '官方状态' ("请留意：" + ($issues -join '、') + '。') (ResultColor (@($services | Where-Object Rank -ge 4).Count -gt 0) $true)
    } elseif (@($services | Where-Object { !$_.EventsKnown }).Count) {
        Row '官方状态' '官方事件列表待验证。' (ResultColor $false $true)
    }
    $checks = @(
        if ($security.CertFailures) { '有证书验证失败，请核对上方受影响项' }
        elseif ($security.TLSUnknown) { '部分探测的 TLS 未验证' }
        if ($security.Same -eq 'FAIL') { '双来源出口不同，请先确认本轮出口' }
        elseif ($security.Same -eq 'UNKNOWN') { '双来源出口一致性待确认' }
        if ($security.Static -like 'FAIL*') { '出口与预期地址不符' }
        if ($risk -eq 'UNKNOWN') { 'IP 风险资料不足' }
        elseif ($risk -in '中','高') { "第三方 IP 风险为$($risk)，请结合实际登录结果判断" }
    )
    if ($checks.Count) {
        $failed = $security.CertFailures -gt 0 -or $security.Same -eq 'FAIL' -or $security.Static -like 'FAIL*' -or $risk -eq '高'
        Row '使用时留意' (($checks -join '；') + '。') (ResultColor $failed $true)
    }
}
function Show-Report($all,$stamp,$timer) {
    Heading $stamp
    Show-Endpoint 'ChatGPT 网络连接' $all.chat
    Show-Endpoint 'OpenAI API 网络连接' $all.api
    $services = @(Show-Services $all)
    Rule
    $perf = Show-Performance $all.bench
    Rule
    $security = Show-Security $all
    Note '仅验证这些网络请求。账号、模型调用、Codex 全功能和泄漏风险未验证。'
    Rule
    $risk = Show-IPRisk $all $security
    Rule
    Show-Advice $all $perf $services $security $risk
    Note ('本轮总耗时 {0:F1} 秒' -f $timer.Elapsed.TotalSeconds)
}

$Host.UI.RawUI.BackgroundColor = 'Black'
$Host.UI.RawUI.ForegroundColor = 'Gray'
$Host.UI.RawUI.WindowTitle = 'GPT · CODEX NETWORK MONITOR'
Heading '待检测'
Write-Host '  [1] 网络性能与 GPT / Codex 可用性检测'
while ($true) {
    Write-Host ("`n  " + $menu) -ForegroundColor Green
    do { $key = [Console]::ReadKey($true) } until ($key.KeyChar -eq '1')
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Heading $stamp
    Write-Host '  正在并行检测…' -ForegroundColor Yellow
    Write-Host "  $menu" -ForegroundColor Green
    try {
        $measurements = Get-Measurements
        Show-Report $measurements $stamp $timer
    } catch {
        Write-Host ("`n  本轮显示异常 · " + $_.Exception.Message) -ForegroundColor Red
    }
}
