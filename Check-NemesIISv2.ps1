<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) - SALT OKUNUR maruziyet ve istismar izi kontrolu.

.DESCRIPTION
    Bu betik sunucuda HICBIR DEGISIKLIK YAPMAZ: servis durdurmaz, ayar degistirmez,
    dosya silmez/olusturmaz (-ReportPath verilmedikce hicbir dosya yazmaz).

    Kontroller:
      1) Maruziyet : OS, IIS, ASP.NET Framework, .NET surumu, Aralik 2026 .NET yamasi
      2) Loglar    : IIS (her sitenin kendi log klasoru) + HTTP.sys HTTPERR loglarinda
                     bilinen NemesIIS desenleri ve asiri uzun URL'ler, log surekliligi
      3) Diskteki izler : Temporary ASP.NET Files, web dizinlerinde yeni/degismis script,
                     C:\Windows\Temp'te supheli dosyalar
      4) Olay kayitlari : Defender tespitleri, 4688 ile w3wp.exe alt surecleri,
                     w3wp cokmeleri / WAS hatalari

    Desteklenen KB eslestirmesi: Server 2016 / 2019 / 2022 / 2025.
    Diger surumlerde (2012 R2 vb.) maruziyet "manuel dogrula" olarak isaretlenir.

.PARAMETER Since
    Log taramasinin baslangic tarihi. Varsayilan: 2026-12-01

.PARAMETER FileSince
    Disk / olay kaydi kontrolleri icin baslangic tarihi. Varsayilan: 2026-12-08 (aciklama tarihi)

.PARAMETER ReportPath
    Verilirse detayli rapor bu KLASORE .txt olarak yazilir. Verilmezse dosya yazilmaz.

.EXAMPLE
    # Yerel calistirma (yonetici PowerShell)
    powershell -ExecutionPolicy Bypass -File .\Check-NemesIIS.ps1

.EXAMPLE
    # Birden fazla sunucu, ozet CSV yonetim makinesine
    $srv = 'SRV01','SRV02','SRV03'
    Invoke-Command -ComputerName $srv -FilePath .\Check-NemesIIS.ps1 |
        Select-Object * -ExcludeProperty RunspaceId |
        Export-Csv .\NemesIIS_Ozet.csv -NoTypeInformation -Encoding UTF8
#>
[CmdletBinding()]
param(
    [datetime]$Since     = '2026-12-01',
    [datetime]$FileSince = '2026-12-08',
    [string]$ReportPath,
    [switch]$Usn,     # NTFS USN gunlugunde silinmis komut-cikti dosyalarini ara (yavas olabilir)
    [switch]$NoZip    # Plesk'in .log.zip arsivlerini hic tarama (en hizli)
)

# ---------------------------------------------------------------- OTOMATIK YONETICI YUKSELTME
# Yerelde yonetici degilse kendini UAC ile yonetici olarak yeniden baslatir.
# Uzak oturumda (Invoke-Command) calismaz/gerekmez; o durumda atlanir.
$currentIsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                   [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $currentIsAdmin -and -not $PSSenderInfo) {
    if (-not $PSCommandPath) {
        Write-Host 'Yonetici yetkisi gerekli. Betigi dosya olarak calistirin (.\Check-NemesIIS.ps1).' -ForegroundColor Yellow
        return
    }
    $argList = @('-NoProfile', '-NoExit', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
                 '-Since', $Since.ToString('yyyy-MM-dd'),
                 '-FileSince', $FileSince.ToString('yyyy-MM-dd'))
    if ($ReportPath) { $argList += @('-ReportPath', ('"{0}"' -f $ReportPath)) }
    if ($Usn)        { $argList += '-Usn' }
    if ($NoZip)      { $argList += '-NoZip' }
    Write-Host 'Yonetici yetkisi yok - UAC ile yonetici olarak yeniden baslatiliyor...' -ForegroundColor Yellow
    try {
        Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -ErrorAction Stop
    } catch {
        Write-Host 'Yukseltme iptal edildi veya basarisiz oldu. Betik calistirilmadi.' -ForegroundColor Red
    }
    return
}

$ErrorActionPreference = 'SilentlyContinue'
$detail = New-Object System.Collections.Generic.List[string]
function Out-Line {
    param([string]$Text = '', [string]$Color = 'Gray')
    $detail.Add($Text)
    Write-Host $Text -ForegroundColor $Color
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)

Out-Line ('=' * 70) 'Cyan'
Out-Line ("NemesIIS (CVE-2026-142748) kontrolu - {0} - {1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyy-MM-dd HH:mm')) 'Cyan'
Out-Line ('=' * 70) 'Cyan'
if (-not $isAdmin) { Out-Line 'UYARI: Yonetici olarak calismiyor. Security log ve bazi klasorler okunamayabilir.' 'Yellow' }

# ---------------------------------------------------------------- 1) MARUZIYET
$os = Get-CimInstance Win32_OperatingSystem
if (-not $os) { $os = Get-WmiObject Win32_OperatingSystem }
$build = [int]$os.BuildNumber

$rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
function Get-NetVersion($r) {
    if (-not $r)          { return 'yok / 4.5 alti' }
    if ($r -ge 533320)    { return '4.8.1' }
    if ($r -ge 528040)    { return '4.8' }
    if ($r -ge 461808)    { return '4.7.2' }
    if ($r -ge 461308)    { return '4.7.1' }
    if ($r -ge 460798)    { return '4.7' }
    if ($r -ge 394802)    { return '4.6.2' }
    return '4.6.1 veya alti'
}
$netVer = Get-NetVersion $rel

$iis = [bool](Get-Service -Name W3SVC)
$aspnet = @()
if (Get-Command Get-WindowsFeature) {
    $aspnet = @(Get-WindowsFeature -Name Web-Asp-Net45, Web-Asp-Net | Where-Object { $_.Installed } | ForEach-Object { $_.Name })
} else {
    $comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components'
    if ($comp.ASPNET45 -eq 1) { $aspnet += 'ASPNET45' }
    if ($comp.ASPNET   -eq 1) { $aspnet += 'ASPNET' }
}

# Ozellik listesi tek basina yeterli degil: bazi kurulumlarda Web-Asp-Net45 gorunmez ama
# app pool'lar .NET Framework CLR (v4.0 / v2.0) ile ASP.NET kodu calistirir.
# "No Managed Code" (bos) app pool'lar ASP.NET Core / statik icindir -> etkilenmez.
$clrPools = @()
if (Get-Service -Name W3SVC -ErrorAction SilentlyContinue) {
    $appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
    if (Test-Path $appcmd) {
        try {
            [xml]$px = & $appcmd list apppool /xml 2>$null
            [xml]$ax = & $appcmd list app /xml 2>$null
            # Sadece bir sitenin/uygulamanin gercekten kullandigi pool'lar
            $usedPools = @($ax.appcmd.APP | ForEach-Object { $_.'APPPOOL.NAME' } | Sort-Object -Unique)
            $clrPools = @($px.appcmd.APPPOOL | Where-Object { $_.RuntimeVersion -match '^v[24]\.' -and $usedPools -contains $_.'APPPOOL.NAME' } |
                          ForEach-Object { '{0}({1})' -f $_.'APPPOOL.NAME', $_.RuntimeVersion })
        } catch { }
    }
}
$aspnetUncertain = ($aspnet.Count -eq 0 -and $clrPools.Count -gt 0)

# Beklenen Aralik 2026 KB (OS build + .NET surumune gore)
$expected = @()
switch ($build) {
    14393 { if ($rel -ge 528040) { $expected = @('KB5137295') } else { $expected = @('KB5134786') } }   # Server 2016
    17763 { if ($rel -ge 528040) { $expected = @('KB5137289') } else { $expected = @('KB5137290') } }   # Server 2019
    20348 { if ($rel -ge 533320) { $expected = @('KB5137284') } else { $expected = @('KB5137287') } }   # Server 2022
    26100 { $expected = @('KB5137282') }                                                                # Server 2025
}

# Aralik 2026 .NET kumulatif KB'leri (urun + OS-duzeyi)
$decKbs = 'KB5137282','KB5137284','KB5137285','KB5137287','KB5137288','KB5137289',
          'KB5137290','KB5134786','KB5137295','KB5139776','KB5139772'

$found = @(Get-HotFix | Where-Object { $decKbs -contains $_.HotFixID } | ForEach-Object { $_.HotFixID })
# Windows Update gecmisi (salt okunur sorgu) - Get-HotFix'in gormedigi .NET CU'lar icin
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $total = $searcher.GetTotalHistoryCount()
    if ($total -gt 0) {
        foreach ($h in $searcher.QueryHistory(0, [Math]::Min($total, 400))) {
            if ($h.ResultCode -ne 2) { continue }   # 2 = basarili
            foreach ($k in $decKbs) { if ($h.Title -match $k) { $found += $k } }
        }
    }
} catch { }
$found = @($found | Sort-Object -Unique)

$lastHf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
$lastHfText = if ($lastHf) { '{0} ({1:yyyy-MM-dd})' -f $lastHf.HotFixID, $lastHf.InstalledOn } else { 'bilinmiyor' }

if     (-not $iis)              { $exposure = 'ETKILENMEZ - IIS yok' }
elseif ($found.Count -gt 0)     { $exposure = 'YAMALI' }
elseif ($aspnetUncertain)       { $exposure = 'RISKLI OLABILIR - ASP.NET ozelligi gorunmuyor ama .NET CLR app pool var; yamayi kurun' }
elseif ($aspnet.Count -eq 0)    { $exposure = 'ETKILENMEZ - ASP.NET Framework yok (tum app pool No Managed Code)' }
elseif ($expected.Count -eq 0)  { $exposure = 'MANUEL DOGRULA - bu OS icin KB eslesmesi yok (MSRC)' }
else                            { $exposure = 'RISKLI - Aralik 2026 yamasi bulunamadi' }

Out-Line ''
Out-Line '[1] MARUZIYET' 'Cyan'
Out-Line ("  OS            : {0} (build {1})" -f $os.Caption, $build)
Out-Line ("  .NET          : {0} (Release {1})" -f $netVer, $rel)
Out-Line ("  IIS           : {0}" -f $iis)
Out-Line ("  ASP.NET       : {0}" -f ($(if ($aspnet) { $aspnet -join ', ' } else { 'ozellik yok' })))
Out-Line ("  CLR app pool  : {0}" -f ($(if ($clrPools) { $clrPools -join ', ' } else { 'yok (No Managed Code)' })))
Out-Line ("  Beklenen KB   : {0}" -f ($(if ($expected) { $expected -join ', ' } else { '-' })))
Out-Line ("  Bulunan KB    : {0}" -f ($(if ($found) { $found -join ', ' } else { 'yok' })))
Out-Line ("  Son guncelleme: {0}" -f $lastHfText)
$expColor = if ($exposure -like 'RISKLI*') { 'Red' } elseif ($exposure -like 'MANUEL*') { 'Yellow' } else { 'Green' }
Out-Line ("  SONUC         : {0}" -f $exposure) $expColor
if ($found.Count -eq 0 -and $lastHf -and $lastHf.InstalledOn -gt (Get-Date '2026-12-31')) {
    Out-Line '  Not: Aralik sonrasi guncelleme var; daha yeni bir .NET CU Aralik yamasini kapsiyor olabilir.' 'Yellow'
}

# Varsayilan degerler (IIS yoksa bunlar 0 kalir)
$sites = @(); $logFiles = @(); $hits = @(); $long = @(); $tempAsp = @(); $newScripts = @()
$suspTemp = @(); $defHits = @(); $w3Children = @(); $w3Susp = @(); $vbcCount = 0
$injected = @(); $cmdOut = @(); $usnHits = @(); $carrier = @(); $st2 = 0; $st3 = 0; $st4 = 0; $st5 = 0; $stX = 0
$ipCount = @{}

# W3C log satirindan alan degeri: #Fields'tan indeks bulunur. URI'de bosluk olabilecegi icin
# URI'den sonraki alanlar satir SONUNDAN, oncekiler BASINDAN sayilir.
function Get-LogField {
    param([string[]]$Fields, [string]$Line, [string]$Name)
    if (-not $Fields) { return $null }
    $idx = [array]::IndexOf($Fields, $Name)
    if ($idx -lt 0) { return $null }
    $parts = $Line -split ' '
    $uri = [array]::IndexOf($Fields, 'cs-uri-stem'); if ($uri -lt 0) { $uri = [array]::IndexOf($Fields, 'cs-uri') }
    if ($uri -ge 0 -and $idx -gt $uri) {
        $pos = $parts.Count - ($Fields.Count - $idx)
    } else { $pos = $idx }
    if ($pos -ge 0 -and $pos -lt $parts.Count) { return $parts[$pos] }
    return $null
}

# Kilitli dosyalari da okuyabilmek icin paylasimli okuma (salt okunur)
function Read-BytesShared([string]$Path) {
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        $buf = New-Object byte[] $fs.Length
        [void]$fs.Read($buf, 0, $buf.Length)
        return ,$buf
    } catch { return ,([byte[]]@()) } finally { if ($fs) { $fs.Dispose() } }
}
$crashCount = 0; $wasCount = 0; $auditText = 'kontrol edilmedi'; $defStatus = 'kontrol edilmedi'

# Plesk vhosts koku (Plesk yoksa $null)
$pleskVhosts = $null
foreach ($rk in 'HKLM:\SOFTWARE\WOW6432Node\PLESK\PSA Config\Config', 'HKLM:\SOFTWARE\PLESK\PSA Config\Config') {
    $pk = Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue
    if ($pk -and $pk.HTTPD_VHOSTS_D) { $pleskVhosts = ([string]$pk.HTTPD_VHOSTS_D).TrimEnd('\'); break }
}
if (-not $pleskVhosts -and (Test-Path "$env:SystemDrive\Inetpub\vhosts")) { $pleskVhosts = "$env:SystemDrive\Inetpub\vhosts" }


# Bir sitenin olasi log klasorleri: IIS varsayilani + Plesk (vhosts\<domain>\logs)
function Get-SiteLogDirs {
    param($Id, $Name, $BaseLog, $PhysicalPath)
    $c = New-Object System.Collections.Generic.List[string]
    $c.Add((Join-Path $BaseLog ('W3SVC' + $Id)))
    if ($pleskVhosts) {
        $c.Add((Join-Path $pleskVhosts (Join-Path $Name 'logs')))
        if ($PhysicalPath -and $PhysicalPath -like "$pleskVhosts\*") {
            $rel  = $PhysicalPath.Substring($pleskVhosts.Length).TrimStart('\')
            $dom  = ($rel -split '\\')[0]
            if ($dom) { $c.Add((Join-Path $pleskVhosts (Join-Path $dom 'logs'))) }
        }
    }
    return @($c | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
}
function Get-SiteLogFiles {
    param([string[]]$Dirs)
    $out = @()
    foreach ($d in $Dirs) {
        # Tum .log dosyalari + Plesk'in sikistirdigi eski loglar (.log.zip)
        # (Plesk "MaxSize" rotasyonunda adlar tarih icermez: u_extend91.log)
        $out += @(Get-ChildItem -LiteralPath $d -Recurse -File -ErrorAction SilentlyContinue |
                  Where-Object { $_.Name -match '\.log$' -or $_.Name -match '\.log\.zip$' })
    }
    return $out
}

if ($iis) {
    # ---------------------------------------------------------- 2) SITELER & LOGLAR
    Import-Module WebAdministration
    if (Get-Module WebAdministration) {
        $sites = @(Get-Website | ForEach-Object {
            $w = $_
            $baseLog = [Environment]::ExpandEnvironmentVariables([string]$w.logFile.directory)
            if (-not $baseLog) { $baseLog = "$env:SystemDrive\inetpub\logs\LogFiles" }
            [pscustomobject]@{
                Name         = $w.Name
                Id           = $w.Id
                State        = $w.State
                Bindings     = (@($w.bindings.Collection) | ForEach-Object { $_.protocol + '/' + $_.bindingInformation }) -join ' | '
                PhysicalPath = [Environment]::ExpandEnvironmentVariables([string]$w.PhysicalPath)
                LogEnabled   = $w.logFile.enabled
                LogDir       = Join-Path $baseLog ('W3SVC' + $w.Id)
                LogDirs      = Get-SiteLogDirs -Id $w.Id -Name $w.Name -BaseLog $baseLog -PhysicalPath ([Environment]::ExpandEnvironmentVariables([string]$w.PhysicalPath))
            }
        })
    }

    Out-Line ''
    Out-Line '[2] SITELER VE LOGLAR' 'Cyan'
    if ($pleskVhosts) { Out-Line ("  Plesk vhosts koku: {0}  (site loglari burada da aranir)" -f $pleskVhosts) 'DarkGray' }
    foreach ($s in $sites) {
        Out-Line ("  {0,-22} Id={1,-3} {2,-8} Log={3,-5} {4}" -f $s.Name, $s.Id, $s.State, $s.LogEnabled, $s.Bindings)
    }

    foreach ($s in $sites) {
        # Duz loglar $Since'ten, zip arsivleri sadece saldiri donemi ($FileSince) itibariyle
        $logFiles += @(Get-SiteLogFiles -Dirs $s.LogDirs | Where-Object {
            if ($_.Name -match '\.zip$') { (-not $NoZip) -and $_.LastWriteTime -ge $FileSince }
            else { $_.LastWriteTime -ge $Since } })
    }
    $logFiles += @(Get-ChildItem -Path "$env:windir\System32\LogFiles\HTTPERR" -Filter *.log | Where-Object { $_.LastWriteTime -ge $Since })
    $logFiles = @($logFiles | Where-Object { $_ } | Sort-Object FullName -Unique)

    $pattern = '%E2%80%9[CD]|%E2%80%A[89]|\u201C|\u201D|\u2028|\u2029|\((S|X)\(|WinSxS|aspnet_webadmin|/\.{3}/|Shared\+Sub\+New|ExternalSource'
    if ($logFiles.Count -gt 0) {
        $totalMB = [math]::Round((($logFiles | Measure-Object Length -Sum).Sum) / 1MB, 1)
        Write-Host ("  ...{0} log dosyasi ({1} MB) taraniyor, buyuk ortamlarda birkac dakika surebilir" -f $logFiles.Count, $totalMB) -ForegroundColor DarkGray
        # Tek satiri isleyen blok (nokta ile cagrilir -> ayni kapsamda calisir)
        $procLine = {
            # Not: tip kisitlamasi YOK - nokta ile cagrildigi icin degiskenler cagiran kapsama sizar
            param($ln, $src, $no)
            $ln = [string]$ln
            if ($ln.StartsWith('#Fields:')) { $fl = @($ln.Substring(8).Trim() -split '\s+'); return }
            if ($ln.StartsWith('#')) { return }
            $obj = [pscustomobject]@{ Path = $src; LineNumber = $no; Line = $ln }
            if ($ln -match $pattern) {
                $hits += $obj
                $sc = Get-LogField -Fields $fl -Line $ln -Name 'sc-status'
                $ip = Get-LogField -Fields $fl -Line $ln -Name 'c-ip'
                if     ($sc -match '^2\d\d$') { $st2++ }
                elseif ($sc -match '^3\d\d$') { $st3++ }
                elseif ($sc -match '^4\d\d$') { $st4++ }
                elseif ($sc -match '^5\d\d$') { $st5++ }
                else                           { $stX++ }
                if ($ip) { if ($ipCount.ContainsKey($ip)) { $ipCount[$ip]++ } else { $ipCount[$ip] = 1 } }
            } else { $long += $obj }
        }
        $rxAll = New-Object System.Text.RegularExpressions.Regex (('^#Fields:|' + $pattern + '|.{2000,}'), [System.Text.RegularExpressions.RegexOptions]::Compiled)
        $zipOk = $true
        try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { $zipOk = $false }

        $i = 0
        foreach ($lf in $logFiles) {
            $i++
            Write-Progress -Activity 'Log taramasi' -Status ("{0}/{1}  {2}" -f $i, $logFiles.Count, $lf.FullName) -PercentComplete ([int](100 * $i / $logFiles.Count))
            # Alan sirasi her dosyanin kendi #Fields satirindan okunur (Plesk / ozel formatlar)
            $fl = $null
            if ($lf.Name -match '\.zip$') {
                if (-not $zipOk) { continue }
                $zip = $null
                try {
                    $zip = [System.IO.Compression.ZipFile]::OpenRead($lf.FullName)
                    foreach ($e in $zip.Entries) {
                        if ($e.Name -notmatch '\.log$') { continue }
                        $fl = $null; $zn = 0
                        $sr = New-Object System.IO.StreamReader($e.Open())
                        while ($true) {
                            $zl = $sr.ReadLine()
                            if ($null -eq $zl) { break }
                            $zn++
                            if ($rxAll.IsMatch($zl)) { . $procLine $zl ($lf.FullName + '!' + $e.Name) $zn }
                        }
                        $sr.Dispose()
                    }
                } catch { } finally { if ($zip) { $zip.Dispose() } }
            } else {
                foreach ($m in (Select-String -LiteralPath $lf.FullName -Pattern ('^#Fields:|' + $pattern + '|.{2000,}'))) {
                    . $procLine ([string]$m.Line) $lf.FullName $m.LineNumber
                }
            }
        }
        Write-Progress -Activity 'Log taramasi' -Completed
    }
    $zipN = @($logFiles | Where-Object { $_.Name -match '\.zip$' }).Count
    Out-Line ("  Taranan log dosyasi ({0:yyyy-MM-dd} sonrasi): {1}  (bunlarin {2} tanesi .zip arsiv)" -f $Since, $logFiles.Count, $zipN)
    Out-Line ("  NemesIIS desen eslesmesi : {0}" -f $hits.Count) $(if ($hits.Count) { 'Red' } else { 'Green' })
    Out-Line ("  2000+ karakter URL       : {0}  (bilgi amacli; tek basina saldiri sayilmaz - uzun arama/sorgu URL'leri olabilir)" -f $long.Count) $(if ($long.Count) { 'Yellow' } else { 'Green' })
    foreach ($h in ($hits + $long | Select-Object -First 15)) {
        $line = [string]$h.Line
        if ($line.Length -gt 250) { $line = $line.Substring(0, 250) + '...' }
        Out-Line ("    {0}:{1}  {2}" -f (Split-Path $h.Path -Leaf), $h.LineNumber, $line) 'Red'
    }
    if ($hits.Count) {
        Out-Line ("  Saldiri isteklerinin HTTP durumu: 2xx={0}  3xx={1}  4xx={2}  5xx={3}  okunamayan={4}  (durum kodu tek basina basari kaniti DEGILDIR)" -f $st2, $st3, $st4, $st5, $stX) 'Yellow'
        if ($ipCount.Count) {
            $topIps = @($ipCount.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10)
            Out-Line ("  Saldiri kaynak IP'leri (c-ip, ilk 10): {0}" -f (($topIps | ForEach-Object { '{0} ({1})' -f $_.Key, $_.Value }) -join ', ')) 'Yellow'
        }
    }

    # Log surekliligi (calisan siteler icin eksik gunler)
    Out-Line '  Log surekliligi (calisan siteler):'
    foreach ($s in ($sites | Where-Object { $_.State -eq 'Started' })) {
        $sf = @(Get-SiteLogFiles -Dirs $s.LogDirs)
        $names = @($sf | ForEach-Object { $_.Name })
        if ($names.Count -eq 0) {
            Out-Line ("    {0,-22} hic log yok (trafik almiyor / log baska yerde / WAF arkasinda olabilir)" -f $s.Name) 'Yellow'
            continue
        }
        if (-not ($names | Where-Object { $_ -match '^(u_)?(ex|in|nc)\d{6}' })) {
            # Boyut bazli rotasyon (MaxSize): dosya adinda tarih yok, gun gun kontrol edilemez
            $recent = @($sf | Where-Object { $_.LastWriteTime -ge $Since } | Sort-Object LastWriteTime)
            $newest = ($sf | Sort-Object LastWriteTime -Descending | Select-Object -First 1).LastWriteTime
            Out-Line ("    {0,-22} boyut bazli rotasyon: {1} dosya {2:yyyy-MM-dd} sonrasi, en yeni yazma {3:yyyy-MM-dd HH:mm}" -f $s.Name, $recent.Count, $Since, $newest) 'Gray'
            continue
        }
        $missing = @()
        for ($d = $Since.Date; $d -le (Get-Date).Date; $d = $d.AddDays(1)) {
            $stamp = $d.ToString('yyMMdd')
            if (-not ($names | Where-Object { $_ -match "^(u_)?(ex|in|nc)$stamp" })) { $missing += $d.ToString('MM-dd') }
        }
        if ($missing.Count) { Out-Line ("    {0,-22} eksik gunler: {1}" -f $s.Name, ($missing -join ', ')) 'Yellow' }
        else                { Out-Line ("    {0,-22} eksiksiz" -f $s.Name) 'Green' }
    }

    # ---------------------------------------------------------- 3) DISKTEKI IZLER
    Out-Line ''
    Out-Line ("[3] DISKTEKI IZLER ({0:yyyy-MM-dd} sonrasi)" -f $FileSince) 'Cyan'

    Write-Host '  ...Temporary ASP.NET Files taraniyor' -ForegroundColor DarkGray
    $tempDirs = @(Get-Item -Path "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" | ForEach-Object { $_.FullName })
    if ($tempDirs.Count) {
        $tempAsp = @(Get-ChildItem -LiteralPath $tempDirs -Recurse -File |
                     Where-Object { $_.LastWriteTime -ge $FileSince })
    }
    Out-Line ("  Temporary ASP.NET Files yeni dosya: {0}  (normal derleme olabilir; deploy/recycle zamaniyla karsilastirin)" -f $tempAsp.Count) $(if ($tempAsp.Count) { 'Yellow' } else { 'Green' })
    foreach ($f in ($tempAsp | Sort-Object LastWriteTime | Select-Object -First 10)) {
        Out-Line ("    {0:yyyy-MM-dd HH:mm}  {1}" -f $f.LastWriteTime, $f.FullName) 'Yellow'
    }

    # EN NET KANIT: derlenmis ciktida saldiri kodunun izleri
    # ASP.NET gecici .vb dosyasini siler ama App_Web_*.dll ve *.compiled kalir; enjekte edilen
    # metinler (X-Marker, WinSxS/aspnet_webadmin yolu, set /a kanarya vb.) bu dosyalarda gorunur.
    $strongRx = 'X-Marker|X-NemesIIS|NEMESIIS|aspnet_webadmin|WinSxS|hackedhacked|set /a \d+ ?[-+] ?\d+'
    $candidates = @($tempAsp | Where-Object { $_.Extension -in '.dll', '.compiled', '.vb', '.cmdline' -and $_.Length -lt 20MB })
    Write-Host ("  ...{0} derleme ciktisi saldiri izleri icin inceleniyor" -f $candidates.Count) -ForegroundColor DarkGray
    foreach ($f in $candidates) {
        $b = Read-BytesShared $f.FullName
        if ($b.Length -eq 0) { continue }
        $txt = [Text.Encoding]::GetEncoding(28591).GetString($b) + "`n" + [Text.Encoding]::Unicode.GetString($b)
        if ($b.Length -gt 1) { $txt += "`n" + [Text.Encoding]::Unicode.GetString($b, 1, $b.Length - 1) }
        $m = [regex]::Match($txt, $strongRx, 'IgnoreCase')
        if ($m.Success) { $injected += [pscustomobject]@{ Time = $f.LastWriteTime; File = $f.FullName; Marker = $m.Value } }
    }
    Out-Line ("  Saldiri kodu iceren derleme ciktisi: {0}" -f $injected.Count) $(if ($injected.Count) { 'Red' } else { 'Green' })
    foreach ($x in ($injected | Sort-Object Time | Select-Object -First 15)) {
        Out-Line ("    {0:yyyy-MM-dd HH:mm}  [{1}]  {2}" -f $x.Time, $x.Marker, $x.File) 'Red'
    }

    $paths = @($sites | ForEach-Object { $_.PhysicalPath } | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)
    if ($paths.Count) {
        Write-Host ("  ...{0} site klasoru taraniyor" -f $paths.Count) -ForegroundColor DarkGray
        $j = 0
        foreach ($sp in $paths) {
            $j++
            Write-Progress -Activity 'Web dizinleri' -Status ("{0}/{1}  {2}" -f $j, $paths.Count, $sp) -PercentComplete ([int](100 * $j / $paths.Count))
            # -Include yerine uzanti filtresi: belirgin sekilde daha hizli
            $newScripts += @(Get-ChildItem -LiteralPath $sp -Recurse -File |
                             Where-Object { $_.LastWriteTime -ge $FileSince -and $_.Extension -match '^\.(aspx|ashx|asmx|asp|cshtml|config)$' })
        }
        Write-Progress -Activity 'Web dizinleri' -Completed
    }
    Out-Line ("  Web dizinlerinde yeni/degismis script: {0}" -f $newScripts.Count) $(if ($newScripts.Count) { 'Red' } else { 'Green' })
    foreach ($f in ($newScripts | Sort-Object LastWriteTime | Select-Object -First 15)) {
        Out-Line ("    {0:yyyy-MM-dd HH:mm}  {1}" -f $f.LastWriteTime, $f.FullName) 'Red'
    }

    $benign  = '^(vmware-.*\.log|MpSigStub\.log|MpCmdRun\.log|.*\.etl|dd_.*\.log|msi.*\.log|silconfig\.log)$'
    $suspExt = '\.(exe|dll|ps1|bat|cmd|vbs|js|hta|aspx|ashx|txt|out|zip|7z|rar)$'
    $suspTemp = @(Get-ChildItem -Path "$env:windir\Temp" -File |
                  Where-Object { $_.LastWriteTime -ge $FileSince -and $_.Name -notmatch $benign -and $_.Name -match $suspExt })
    Out-Line ("  C:\Windows\Temp supheli dosya: {0}" -f $suspTemp.Count) $(if ($suspTemp.Count) { 'Red' } else { 'Green' })
    $cmdOutRx = '^(o_[0-9a-z]{6}\.txt|n[0-9a-f]{12}\.txt|s\.b64|.*\.b64)$'
    # App pool / Plesk (IWPD_*) kullanicilarinin kendi TEMP klasorleri de taranir
    $extraTemps = @(Get-Item -Path "$env:SystemDrive\Users\*\AppData\Local\Temp", "$env:windir\ServiceProfiles\*\AppData\Local\Temp",
                    "$env:SystemDrive\inetpub\temp" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $extraCmd = @()
    foreach ($td in $extraTemps) {
        $extraCmd += @(Get-ChildItem -LiteralPath $td -File -Recurse -Depth 2 -ErrorAction SilentlyContinue |
                       Where-Object { $_.LastWriteTime -ge $FileSince -and $_.Name -match $cmdOutRx })
    }
    $suspTemp = @($suspTemp + $extraCmd | Where-Object { $_ } | Sort-Object FullName -Unique)
    if ($extraCmd.Count) { Out-Line ("  Kullanici/app pool TEMP klasorlerinde komut-cikti dosyasi: {0}" -f $extraCmd.Count) 'Red' }
    $cmdOut = @($suspTemp | Where-Object { $_.Name -match $cmdOutRx })
    foreach ($f in ($suspTemp | Sort-Object LastWriteTime | Select-Object -First 15)) {
        $tag = if ($f.Name -match $cmdOutRx) { '  <-- bilinen NemesIIS komut-cikti deseni' } else { '' }
        Out-Line ("    {0:yyyy-MM-dd HH:mm}  {1}  ({2} B){3}" -f $f.LastWriteTime, $f.FullName, $f.Length, $tag) 'Red'
        if ($f.Extension -eq '.txt' -and $f.Length -gt 0 -and $f.Length -lt 2048) {
            $pv = ([Text.Encoding]::UTF8.GetString((Read-BytesShared $f.FullName)) -replace '\s+', ' ').Trim()
            if ($pv.Length -gt 120) { $pv = $pv.Substring(0, 120) + '...' }
            Out-Line ("        icerik: {0}" -f $pv) 'Red'
        }
    }

    if ($Usn) {
        Write-Host '  ...NTFS USN gunlugu taraniyor (silinmis dosya izleri)' -ForegroundColor DarkGray
        $usnHits = @(fsutil usn readjournal C: csv 2>$null | Select-String -Pattern 'o_[0-9a-z]{6}\.txt|n[0-9a-f]{12}\.txt|\.b64"' |
                     ForEach-Object { $_.Line } | Select-Object -Unique)
        Out-Line ("  USN gunlugunde komut-cikti dosyasi izi: {0}" -f $usnHits.Count) $(if ($usnHits.Count) { 'Red' } else { 'Green' })
        foreach ($u in ($usnHits | Select-Object -First 10)) { Out-Line ("    {0}" -f $u) 'Red' }
    }

    # ---------------------------------------------------------- 4) OLAY KAYITLARI
    Out-Line ''
    Out-Line '[4] OLAY KAYITLARI' 'Cyan'

    if (Get-Command Get-MpThreatDetection) {
        $defHits = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $FileSince })
        $defStatus = "$($defHits.Count) tespit"
    } else { $defStatus = 'Defender cmdlet yok (baska AV olabilir)' }
    Out-Line ("  Defender: {0}" -f $defStatus) $(if ($defHits.Count) { 'Red' } else { 'Green' })
    foreach ($d in $defHits) { Out-Line ("    {0}  ThreatID={1}  {2}" -f $d.InitialDetectionTime, $d.ThreatID, ($d.Resources -join '; ')) 'Red' }

    # Process Creation auditing durumu (GUID ile - dilden bagimsiz)
    $ap = auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' 2>$null
    $apLine = @($ap | Where-Object { $_ -match '\S' }) | Select-Object -Last 1
    $auditText = if ($apLine) { ($apLine -replace '\s{2,}', ' | ').Trim() } else { 'okunamadi' }
    Out-Line ("  Process Creation auditing: {0}" -f $auditText)

    Write-Host '  ...Security log (4688) okunuyor' -ForegroundColor DarkGray
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $FileSince } -MaxEvents 200000)
    foreach ($e in $ev) {
        if ($e.Properties.Count -le 13) { continue }
        if ([string]$e.Properties[13].Value -notmatch '\\w3wp\.exe$') { continue }
        $w3Children += [pscustomobject]@{
            Time    = $e.TimeCreated
            Process = [string]$e.Properties[5].Value
            Cmd     = [string]$e.Properties[8].Value
        }
    }
    $w3Susp   = @($w3Children | Where-Object { $_.Process -match '\\(cmd|powershell|pwsh|certutil|whoami|net1?|nltest|rundll32|mshta|bitsadmin|curl|wscript|cscript|reg|schtasks|tasklist|systeminfo)\.exe$' })
    $vbcCount = @($w3Children | Where-Object { $_.Process -match '\\vbc\.exe$' }).Count
    Out-Line ("  4688 olay sayisi: {0} | w3wp alt sureci: {1} | supheli: {2} | vbc.exe: {3}" -f $ev.Count, $w3Children.Count, $w3Susp.Count, $vbcCount) $(if ($w3Susp.Count) { 'Red' } else { 'Gray' })
    if ($ev.Count -eq 0) { Out-Line '    Not: 4688 kaydi yok -> auditing kapali olabilir; bu kontrol kanit sayilmaz.' 'Yellow' }
    foreach ($c in ($w3Susp | Select-Object -First 15)) {
        Out-Line ("    {0:yyyy-MM-dd HH:mm}  {1}  {2}" -f $c.Time, $c.Process, $c.Cmd) 'Red'
    }

    # WinSxS 'tasiyici' sayfanin w3wp tarafindan okunmasi (Object Access auditing aciksa)
    $carrier = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = $FileSince } -MaxEvents 50000 |
                 Where-Object { $_.Message -match 'aspnet_webadmin' -and $_.Message -match 'w3wp\.exe' })
    Out-Line ("  WinSxS aspnet_webadmin okuma (4663): {0}" -f $carrier.Count) $(if ($carrier.Count) { 'Red' } else { 'Gray' })

    $crashCount = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000; StartTime = $FileSince } |
                    Where-Object { $_.Message -match 'w3wp\.exe' }).Count
    $wasCount   = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Id = 5009, 5010, 5011; StartTime = $FileSince }).Count
    Out-Line ("  w3wp cokmesi (App 1000): {0} | WAS app pool hatasi (5009/5010/5011): {1}" -f $crashCount, $wasCount) $(if ($crashCount + $wasCount) { 'Yellow' } else { 'Green' })
}

# ---------------------------------------------------------------- SONUC
$iocCount = $hits.Count + $long.Count + $newScripts.Count + $suspTemp.Count + $defHits.Count + $w3Susp.Count
$anyEvidence = $hits.Count + $injected.Count + $carrier.Count + $w3Susp.Count + $cmdOut.Count + $usnHits.Count + $newScripts.Count + $suspTemp.Count + $defHits.Count
if (-not $iis) { $verdict = 'UYGULANMAZ - IIS yok' }
elseif ($aspnet.Count -eq 0 -and $clrPools.Count -eq 0 -and $anyEvidence -eq 0) { $verdict = 'UYGULANMAZ - ASP.NET Framework yok' }
elseif (($w3Susp.Count + $cmdOut.Count + $usnHits.Count) -gt 0)         { $verdict = '4-KESIN ISTISMAR - komut calistirma izi var' }
elseif (($injected.Count + $carrier.Count) -gt 0)                        { $verdict = '3-ISTISMAR EDILDI - saldiri kodu derlenmis (kod calismis)' }
elseif (($newScripts.Count + $suspTemp.Count + $defHits.Count) -gt 0)    { $verdict = '2-SUPHELI - yeni script/temp dosyasi, manuel incele' }
elseif ($hits.Count -gt 0)                                               { $verdict = '1-DENEME VAR - basari izi bulunamadi' }
else                                                                      { $verdict = '0-BULGU YOK' }

Out-Line ''
Out-Line ('=' * 70) 'Cyan'
Out-Line ("MARUZIYET   : {0}" -f $exposure) $expColor
$vColor = switch -Wildcard ($verdict) { '4-*' { 'Red' } '3-*' { 'Red' } '2-*' { 'Yellow' } '1-*' { 'Yellow' } default { 'Green' } }
Out-Line ("ISTISMAR IZI: {0}" -f $verdict) $vColor
Out-Line '  Seviyeler: 0 bulgu yok | 1 sadece deneme | 2 supheli | 3 kod calismis | 4 komut calistirilmis' 'DarkGray'
if ($verdict -like '1-*' -and $tempAsp.Count -eq 0 -and $ev.Count -eq 0) {
    Out-Line '  Not: Derleme ciktisi temiz; 4688 kaydi olmadigi icin komut calistirma tam dislanamaz.' 'DarkGray'
}
Out-Line ('=' * 70) 'Cyan'

if ($ReportPath) {
    if (Test-Path $ReportPath) {
        $file = Join-Path $ReportPath ("NemesIIS_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmm'))
        $detail | Out-File -FilePath $file -Encoding UTF8
        if ($hits.Count + $long.Count) {
            '', '--- TUM LOG ESLESMELERI ---' | Out-File -FilePath $file -Append -Encoding UTF8
            ($hits + $long) | ForEach-Object { "{0}:{1}  {2}" -f $_.Path, $_.LineNumber, $_.Line } | Out-File -FilePath $file -Append -Encoding UTF8
        }
        Write-Host "Rapor: $file" -ForegroundColor Cyan
    } else {
        Write-Host "ReportPath bulunamadi, rapor yazilmadi: $ReportPath" -ForegroundColor Yellow
    }
}

# Toplu toplama icin ozet nesne (Invoke-Command | Export-Csv)
[pscustomobject]@{
    Sunucu            = $env:COMPUTERNAME
    OS                = $os.Caption
    Build             = $build
    NET               = $netVer
    NETRelease        = $rel
    IIS               = $iis
    ASPNET            = ($aspnet -join ',')
    CLRAppPool        = ($clrPools -join ',')
    BeklenenKB        = ($expected -join ',')
    BulunanKB         = ($found -join ',')
    SonGuncelleme     = $lastHfText
    Maruziyet         = $exposure
    Siteler           = (@($sites | ForEach-Object { '{0}({1})' -f $_.Name, $_.State }) -join '; ')
    LogDosyasi        = $logFiles.Count
    LogEslesme        = $hits.Count
    UzunURL           = $long.Count
    TempAspNetDosya   = $tempAsp.Count
    YeniWebScript     = $newScripts.Count
    SupheliTempDosya  = $suspTemp.Count
    Defender          = $defStatus
    ProcessAuditing   = $auditText
    W3wpSupheliSurec  = $w3Susp.Count
    W3wpVbc           = $vbcCount
    W3wpCokme         = $crashCount + $wasCount
    SaldiriHTTP       = ('2xx={0} 3xx={1} 4xx={2} 5xx={3} ?={4}' -f $st2, $st3, $st4, $st5, $stX)
    SaldiriIP         = (@($ipCount.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { '{0}({1})' -f $_.Key, $_.Value }) -join ' ')
    PleskVhosts       = $pleskVhosts
    DerlemeKaniti     = $injected.Count
    KomutCiktiDosyasi = $cmdOut.Count
    UsnIzi            = $usnHits.Count
    TasiyiciOkuma4663 = $carrier.Count
    IstismarIzi       = $verdict
}
