<#
.SYNOPSIS
    Script de Diagnostico Integral para Windows con Reporte HTML.
.DESCRIPTION
    Recopila estado del sistema, procesador, memoria RAM, salud de bateria, discos S.M.A.R.T.,
    volumenes logicos, GPU, red, Defender, Windows Update, controladores con fallos y eventos
    criticos del sistema en un reporte HTML. Sin dependencias externas ni instalacion.
.NOTES
    Requiere PowerShell 5.1+. Si Windows bloquea el archivo copiado: Unblock-File -Path .\Diagnostico-PC-HTML.ps1
    Si la politica de ejecucion lo impide: powershell -ExecutionPolicy Bypass -File .\Diagnostico-PC-HTML.ps1
    -NoElevate evita la pregunta de reabrir como administrador.
#>

#Requires -Version 5.1

param(
    [string]$OutputPath = "",
    [switch]$NoOpen,
    [int]$Days = 2,
    [switch]$NoElevate
)

if ($ExecutionContext.SessionState.LanguageMode -ne "FullLanguage") {
    Write-Host "ADVERTENCIA: LanguageMode=$($ExecutionContext.SessionState.LanguageMode) (no FullLanguage). Algunas secciones fallaran." -ForegroundColor Yellow
}
try {
    $pol = Get-ExecutionPolicy -List -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq "MachinePolicy" }
    if ($pol -and @("Undefined","Bypass","Unrestricted") -notcontains "$($pol.ExecutionPolicy)") {
        Write-Host "ADVERTENCIA: MachinePolicy=$($pol.ExecutionPolicy) via GPO. Bypass no aplica; firma el script o usa una excepcion GPO." -ForegroundColor Yellow
    }
} catch {}

if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem -and $PSCommandPath) {
    $ps64 = "$env:WINDIR\SysNative\WindowsPowerShell\v1.0\powershell.exe"
    if (-not (Test-Path $ps64)) { $ps64 = "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" }
    Write-Host "AVISO: PowerShell 32-bit en OS 64-bit. Relanzando en 64-bit..." -ForegroundColor Yellow
    try {
        $relaunch = @("-NoProfile","-ExecutionPolicy","Bypass","-File","`"$PSCommandPath`"")
        foreach ($k in $PSBoundParameters.Keys) { $v = $PSBoundParameters[$k]; if ($v -is [switch]) { if ($v.IsPresent) { $relaunch += "-$k" } } else { $relaunch += @("-$k", "`"$v`"") } }
        $p = Start-Process -FilePath $ps64 -ArgumentList $relaunch -NoNewWindow -Wait -PassThru -ErrorAction Stop
        exit $p.ExitCode
    } catch { Write-Host "No se pudo relanzar en 64-bit: $($_.Exception.Message)" -ForegroundColor Yellow }
}

function Request-Elevation {
    param([hashtable]$BoundParams, [scriptblock]$ScriptBody, [string]$Name, [string]$Needs)
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { return $false }
    if ($BoundParams.ContainsKey('NoElevate') -or -not [Environment]::UserInteractive) { return $false }
    if ([Environment]::GetCommandLineArgs() -like '-noni*') { return $false }
    $ans = Read-Host "Algunas comprobaciones ($Needs) requieren administrador. Reabrir como administrador? [S/n]"
    if ($ans -and $ans -notmatch '^\s*[sSyY]') { return $false }
    $path = $PSCommandPath
    if (-not $path) {
        if (-not $ScriptBody) { Write-Host "No se pudo obtener el texto del script; continuando sin administrador." -ForegroundColor Yellow; return $false }
        $path = Join-Path $env:TEMP "$Name.ps1"
        try { Set-Content -LiteralPath $path -Value $ScriptBody.ToString() -Encoding UTF8 -ErrorAction Stop }
        catch { Write-Host "No se pudo guardar copia temporal del script; continuando sin administrador." -ForegroundColor Yellow; return $false }
    }
    $argList = @("-NoProfile","-ExecutionPolicy","Bypass","-File","`"$path`"")
    foreach ($k in $BoundParams.Keys) {
        $v = $BoundParams[$k]
        if ($v -is [switch]) { if ($v.IsPresent) { $argList += "-$k" } } else { $argList += @("-$k", "`"$v`"") }
    }
    $argList += "-NoElevate"
    try {
        Start-Process -FilePath (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList $argList -ErrorAction Stop
        return $true
    } catch {
        Write-Host "Continuando sin administrador; algunos bloques saldran como No verificado" -ForegroundColor Yellow
        return $false
    }
}

if (Request-Elevation -BoundParams $PSBoundParameters -ScriptBody $MyInvocation.MyCommand.ScriptBlock -Name "Diagnostico-PC-HTML" -Needs "bateria (powercfg), visor de eventos, BitLocker/Defender") { return }

$ErrorActionPreference = "SilentlyContinue"

function ConvertTo-HtmlEscaped {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

# Get-Counter con rutas en ingles/espanol (contadores localizados)
function Get-CounterSafe {
    param([string[]]$Paths)
    foreach ($p in $Paths) {
        try {
            $v = (Get-Counter -Counter $p -ErrorAction Stop).CounterSamples.CookedValue
            if ($null -ne $v) { return $v }
        } catch {}
    }
    return $null
}

function New-Table {
    param([string[]]$Head, [string]$Rows)
    $thead = ""
    if ($Head) { $thead = "<thead><tr>" + (($Head | ForEach-Object { "<th>$_</th>" }) -join "") + "</tr></thead>" }
    return "<div class=`"tbl`"><table>$thead<tbody>$Rows</tbody></table></div>"
}

function New-Metric {
    param([string]$Label, [string]$ValueHtml)
    return "<div class=`"metric-box`"><span class=`"metric-label`">$Label</span>$ValueHtml</div>"
}

function Get-ShortMessage {
    param($Ev)
    $m = "$($Ev.Message)"
    if ($m.Length -gt 120) { $m = $m.Substring(0, 117) + "..." }
    return ConvertTo-HtmlEscaped $m
}

$isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isElevated) {
    Write-Host "Nota: sin Administrador. Bateria, eventos o Defender pueden salir como 'Requiere administrador'." -ForegroundColor DarkGray
}
$ReportDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$ComputerName = $env:COMPUTERNAME
$desktopPath = [Environment]::GetFolderPath("Desktop")
if (-not $desktopPath -or -not (Test-Path $desktopPath)) { $desktopPath = "$env:USERPROFILE\Desktop" }
$oneDriveWarn = ($desktopPath -like "*OneDrive*")
if ($OutputPath) { $OutputFile = $OutputPath } else { $OutputFile = Join-Path $desktopPath ("Diagnostico_${ComputerName}_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + ".html") }
$periodTxt = "ultimos $Days dias"

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Generando Diagnostico Integral para $ComputerName..." -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# 1. SISTEMA Y CPU
Write-Host "[1/12] Analizando Sistema y Procesador..." -ForegroundColor Yellow
$os = Get-CimInstance Win32_OperatingSystem
$cpuList = @(Get-CimInstance Win32_Processor)
$uptime = (Get-Date) - $os.LastBootUpTime
$uptimeStr = "$($uptime.Days)d $($uptime.Hours)h $($uptime.Minutes)m"
$cpuLoad = ($cpuList | Measure-Object -Property LoadPercentage -Average).Average
# LoadPercentage puede venir vacio (VMs, algunos fabricantes): usar contador de rendimiento
if ($null -eq $cpuLoad) { $cpuLoad = Get-CounterSafe @('\Processor(_Total)\% Processor Time','\Procesador(_Total)\% de tiempo de procesador') }
if ($null -eq $cpuLoad) { $cpuLoad = 0 }
$cpuLoad = [math]::Round($cpuLoad, 1)

# 2. MEMORIA RAM
Write-Host "[2/12] Analizando Memoria RAM..." -ForegroundColor Yellow
$totalRamGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
$freeRamGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
$usedRamGB  = [math]::Round($totalRamGB - $freeRamGB, 2)
$ramPct     = [math]::Round(($usedRamGB / $totalRamGB) * 100, 1)
# FreePhysicalMemory no descuenta la cache reclamable; "Available MBytes" si
$ramAvailableMB = Get-CounterSafe @('\Memory\Available MBytes','\Memoria\Mbytes disponibles')
$ramAvailableGB = if ($null -ne $ramAvailableMB) { [math]::Round($ramAvailableMB / 1024, 2) } else { $freeRamGB }

$ramTableRows = ""
foreach ($mod in (Get-CimInstance Win32_PhysicalMemory)) {
    $ramTableRows += "<tr><td>$(ConvertTo-HtmlEscaped $mod.DeviceLocator)</td><td>$([math]::Round($mod.Capacity / 1GB, 2)) GB</td><td>$($mod.Speed) MHz</td><td>$(ConvertTo-HtmlEscaped $mod.Manufacturer)</td></tr>"
}
if (-not $ramTableRows) { $ramTableRows = "<tr><td colspan='4'>No se pudo obtener informacion detallada de los modulos.</td></tr>" }

# 3. CONTROLADORES
Write-Host "[3/12] Verificando Controladores..." -ForegroundColor Yellow
$badDrivers = @(Get-PnpDevice | Where-Object { $_.Status -ne "OK" -and $_.ConfigManagerErrorCode -ne 0 })
$driversRows = ""
foreach ($drv in $badDrivers) {
    $driversRows += "<tr class='row-bad'><td>$(ConvertTo-HtmlEscaped $drv.FriendlyName)</td><td>$(ConvertTo-HtmlEscaped $drv.Class)</td><td><span class='badge bad'>Error $($drv.ConfigManagerErrorCode)</span></td></tr>"
}
if (-not $driversRows) { $driversRows = "<tr><td colspan='3' class='text-ok'>Todos los controladores y dispositivos funcionan correctamente.</td></tr>" }

# 4. BATERIA: powercfg /xml -> WMI root\wmi -> Win32_Battery (solo carga/estado)
Write-Host "[4/12] Analizando Bateria..." -ForegroundColor Yellow
$battery = @(Get-CimInstance Win32_Battery)
$designCap = 0; $fullCap = 0; $cycles = $null; $battSource = ""
if ($battery.Count -gt 0) {
    $xmlPath = Join-Path $env:TEMP ("batt_report_" + [guid]::NewGuid().ToString("N") + ".xml")
    try {
        & powercfg.exe /batteryreport /xml /output "$xmlPath" 2>&1 | Out-Null
        if (Test-Path -LiteralPath $xmlPath) {
            $xml = New-Object System.Xml.XmlDocument
            $xml.Load($xmlPath)
            foreach ($b in @($xml.BatteryReport.Batteries.Battery)) {
                $designCap += [double]$b.DesignCapacity
                $fullCap += [double]$b.FullChargeCapacity
                if ("$($b.CycleCount)" -match '^\d+$') { $cycles = [int]$b.CycleCount }
            }
            if ($designCap -gt 0) { $battSource = "powercfg" }
        }
    } catch {
    } finally { Remove-Item -LiteralPath $xmlPath -Force -ErrorAction SilentlyContinue }
    if (-not $battSource) {
        try {
            $designCap = [double](Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1).DesignedCapacity
            $fullCap = [double](Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1).FullChargedCapacity
            if ($designCap -gt 0 -and $fullCap -gt 0) { $battSource = "WMI root\wmi" }
        } catch {}
    }
    $b0 = $battery[0]
    $statusMap = @{ 1="Descargando"; 2="Conectado a CA"; 3="Carga completa"; 4="Bajo"; 5="Critico"; 6="Cargando"; 7="Cargando"; 8="Cargando"; 9="Cargando"; 11="Parcialmente cargada" }
    $battStatus = $statusMap[[int]$b0.BatteryStatus]
    if (-not $battStatus) { $battStatus = "Desconocido ($($b0.BatteryStatus))" }
    $metrics = (New-Metric "Carga actual" "<span class=`"metric-value`">$($b0.EstimatedChargeRemaining) %</span>") + (New-Metric "Estado" "<span class=`"metric-value`">$battStatus</span>")
    if ($battSource) {
        $wearPct = [math]::Round((1 - ($fullCap / $designCap)) * 100, 1)
        $healthPct = [math]::Round(($fullCap / $designCap) * 100, 1)
        $wearBadge = if ($wearPct -gt 35) { "bad" } elseif ($wearPct -gt 20) { "warn" } else { "ok" }
        $metrics += (New-Metric "Capacidad de Diseno" "<span class=`"metric-value`">$designCap mWh</span>") +
            (New-Metric "Carga Maxima Actual" "<span class=`"metric-value`">$fullCap mWh</span>") +
            (New-Metric "Salud Residual" "<span class=`"metric-value`">$healthPct %</span>") +
            (New-Metric "Nivel de Desgaste" "<span class=`"badge $wearBadge`">$wearPct %</span>")
        if ($null -ne $cycles) { $metrics += New-Metric "Ciclos de carga" "<span class=`"metric-value`">$cycles</span>" }
        $battNote = "<p class=`"note`">Fuente: $battSource</p>"
    } elseif (-not $isElevated) {
        $battNote = "<p><span class=`"badge warn`">Requiere administrador - vuelve a ejecutar y acepta el aviso de elevacion</span></p>"
    } else {
        $battNote = "<p><span class=`"badge warn`">No se pudo calcular el desgaste (powercfg y WMI sin datos de capacidad)</span></p>"
    }
    $batteryHtml = "<div class=`"card`"><h3>Estado de Bateria</h3><div class=`"metrics-grid`">$metrics</div>$battNote</div>"
} else {
    $batteryHtml = "<div class=`"card`"><h3>Estado de Bateria</h3><p><span class=`"badge info`">Sin bateria (equipo de escritorio)</span></p></div>"
}

# 5. DISCOS FISICOS (S.M.A.R.T.)
Write-Host "[5/12] Verificando Discos y Almacenamiento..." -ForegroundColor Yellow
$diskRows = ""
$badDisks = 0
foreach ($d in (Get-PhysicalDisk)) {
    $healthClass = if ($d.HealthStatus -eq "Healthy") { "ok" } else { "bad" }
    if ($healthClass -eq "bad") { $badDisks++ }
    $diskRows += "<tr><td>$($d.DeviceId)</td><td>$(ConvertTo-HtmlEscaped $d.FriendlyName)</td><td>$(ConvertTo-HtmlEscaped $d.MediaType)</td><td>$([math]::Round($d.Size / 1GB, 2)) GB</td><td><span class='badge $healthClass'>$(ConvertTo-HtmlEscaped $d.HealthStatus)</span></td></tr>"
}
if (-not $diskRows) { $diskRows = "<tr><td colspan='5'>No se detectaron discos fisicos mediante WMI/CIM.</td></tr>" }

# 6. VOLUMENES LOGICOS
Write-Host "[6/12] Analizando Espacio en Disco (volumenes logicos)..." -ForegroundColor Yellow
$volumeRows = ""
try {
    foreach ($vol in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction Stop)) {
        $sizeGB = [math]::Round([double]$vol.Size / 1GB, 2)
        $freeGB = [math]::Round([double]$vol.FreeSpace / 1GB, 2)
        $pctFree = if ($sizeGB -gt 0) { [math]::Round(($freeGB / $sizeGB) * 100, 1) } else { 0 }
        $badge = if ($pctFree -lt 10) { "bad" } elseif ($pctFree -lt 20) { "warn" } else { "ok" }
        $label = if ($vol.VolumeName) { ConvertTo-HtmlEscaped $vol.VolumeName } else { "(sin etiqueta)" }
        $volumeRows += "<tr><td><strong>$($vol.DeviceID)</strong></td><td>$label</td><td>$(ConvertTo-HtmlEscaped $vol.FileSystem)</td><td>$sizeGB GB</td><td>$freeGB GB</td><td>$([math]::Round($sizeGB - $freeGB, 2)) GB</td><td><span class='badge $badge'>$pctFree % libre</span></td></tr>"
    }
    if (-not $volumeRows) { $volumeRows = "<tr><td colspan='7'>No se detectaron volumenes logicos.</td></tr>" }
} catch {
    $volumeRows = "<tr><td colspan='7' class='text-muted'>No se pudo consultar volumenes logicos: $(ConvertTo-HtmlEscaped $_.Exception.Message)</td></tr>"
}

# 7. GPU
Write-Host "[7/12] Analizando GPU..." -ForegroundColor Yellow
$gpuRows = ""
try {
    foreach ($g in (Get-CimInstance Win32_VideoController -ErrorAction Stop)) {
        $vram = if ($g.AdapterRAM -gt 0) { "$([math]::Round($g.AdapterRAM/1MB,0)) MB" } else { "N/D" }
        $res = if ($g.CurrentHorizontalResolution) { "$($g.CurrentHorizontalResolution)x$($g.CurrentVerticalResolution) @ $($g.CurrentRefreshRate) Hz" } else { "N/D" }
        $gpuRows += "<tr><td>$(ConvertTo-HtmlEscaped $g.Name)</td><td>$(ConvertTo-HtmlEscaped $g.VideoProcessor)</td><td>$vram</td><td>$(ConvertTo-HtmlEscaped $g.DriverVersion)</td><td>$res</td><td>$(ConvertTo-HtmlEscaped $g.Status)</td></tr>"
    }
    if (-not $gpuRows) { $gpuRows = "<tr><td colspan='6'>No se detecto GPU via WMI.</td></tr>" }
} catch {
    $gpuRows = "<tr><td colspan='6' class='text-muted'>No se pudo consultar GPU: $(ConvertTo-HtmlEscaped $_.Exception.Message)</td></tr>"
}

# 8. RED
Write-Host "[8/12] Analizando Red..." -ForegroundColor Yellow
$netAdapterRows = ""
$netIpRows = ""
try {
    $adapters = @()
    if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" })
    }
    if ($adapters.Count -eq 0) {
        foreach ($wa in (Get-CimInstance Win32_NetworkAdapter -ErrorAction SilentlyContinue | Where-Object { $_.NetEnabled -eq $true })) {
            $adapters += [PSCustomObject]@{ Name=$wa.NetConnectionID; InterfaceDescription=$wa.Description; LinkSpeed="N/D"; Status="Up"; MacAddress=$wa.MACAddress }
        }
    }
    foreach ($na in $adapters) {
        $netAdapterRows += "<tr><td>$(ConvertTo-HtmlEscaped $na.Name)</td><td>$(ConvertTo-HtmlEscaped $na.InterfaceDescription)</td><td>$(ConvertTo-HtmlEscaped "$($na.LinkSpeed)")</td><td><span class='badge ok'>$(ConvertTo-HtmlEscaped $na.Status)</span></td><td>$(ConvertTo-HtmlEscaped $na.MacAddress)</td></tr>"
    }
    if (-not $netAdapterRows) { $netAdapterRows = "<tr><td colspan='5' class='text-muted'>No se detectaron adaptadores activos.</td></tr>" }
} catch {
    $netAdapterRows = "<tr><td colspan='5' class='text-muted'>Error consultando adaptadores: $(ConvertTo-HtmlEscaped $_.Exception.Message)</td></tr>"
}
try {
    $ips = @()
    if (Get-Command Get-NetIPAddress -ErrorAction SilentlyContinue) {
        $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne "127.0.0.1" -and $_.IPAddress -notlike "169.254.*" })
    } else {
        foreach ($c in (Get-CimInstance Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPEnabled -eq $true })) {
            foreach ($ip in $c.IPAddress) {
                if ($ip -match "^\d+\.\d+\.\d+\.\d+") { $ips += [PSCustomObject]@{ InterfaceAlias=$c.Description; IPAddress=$ip; PrefixLength="N/D" } }
            }
        }
    }
    foreach ($ip in $ips) {
        $netIpRows += "<tr><td>$(ConvertTo-HtmlEscaped $ip.InterfaceAlias)</td><td>$(ConvertTo-HtmlEscaped $ip.IPAddress)</td><td>$($ip.PrefixLength)</td></tr>"
    }
    if (-not $netIpRows) { $netIpRows = "<tr><td colspan='3' class='text-muted'>No se detectaron IPs validas (solo loopback/APIPA).</td></tr>" }
} catch {
    $netIpRows = "<tr><td colspan='3' class='text-muted'>Error consultando IPs: $(ConvertTo-HtmlEscaped $_.Exception.Message)</td></tr>"
}
# Cadena "no tengo internet": puerta de enlace -> ping (router / 1.1.1.1 / 8.8.8.8) -> DNS
function Test-PingFast {
    param([string]$Target)
    if (-not $Target) { return $false }
    $p = New-Object System.Net.NetworkInformation.Ping
    try { return ($p.Send($Target, 1000).Status -eq 'Success') } catch { return $false } finally { $p.Dispose() }
}
function New-OkBadge { param($Ok) if ($Ok) { "<span class='badge ok'>OK</span>" } else { "<span class='badge bad'>Sin respuesta</span>" } }
$gw = $null
if (Get-Command Get-NetRoute -ErrorAction SilentlyContinue) {
    $gw = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne "0.0.0.0" } | Sort-Object RouteMetric | Select-Object -First 1).NextHop
}
if (-not $gw) { $gw = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue | ForEach-Object { $_.DefaultIPGateway } | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })[0] }
$gwOk = Test-PingFast $gw; $p1 = Test-PingFast "1.1.1.1"; $p8 = Test-PingFast "8.8.8.8"
$dnsOk = $false
try {
    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) { $dnsOk = [bool](Resolve-DnsName "www.microsoft.com" -DnsOnly -QuickTimeout -ErrorAction Stop) }
    else { $dnsOk = [bool]([System.Net.Dns]::GetHostAddresses("www.microsoft.com")) }
} catch {}
if ($p1 -or $p8) { if ($dnsOk) { $netVerdict = "Conectividad OK" } else { $netVerdict = "Internet OK pero DNS falla" } }
elseif (-not $gw) { $netVerdict = "Sin puerta de enlace / cable o Wi-Fi desconectado" }
elseif (-not $gwOk) { $netVerdict = "La puerta de enlace no responde (router)" }
else { $netVerdict = "Router OK pero sin salida a internet (ISP)" }
$netVerdictCls = "bad"; if ($netVerdict -eq "Conectividad OK") { $netVerdictCls = "ok" }
$gwTxt = "No hay"; if ($gw) { $gwTxt = $gw }
$netChainRows = "<tr><td>Puerta de enlace</td><td>$(ConvertTo-HtmlEscaped $gwTxt)</td><td>$(New-OkBadge $gwOk)</td></tr>" +
    "<tr><td>Internet (ping)</td><td>1.1.1.1</td><td>$(New-OkBadge $p1)</td></tr><tr><td>Internet (ping)</td><td>8.8.8.8</td><td>$(New-OkBadge $p8)</td></tr>" +
    "<tr><td>DNS</td><td>www.microsoft.com</td><td>$(New-OkBadge $dnsOk)</td></tr>"

# Servidores DNS por adaptador activo
$dnsRows = ""
$upNames = @($adapters | ForEach-Object { $_.Name })
if (Get-Command Get-DnsClientServerAddress -ErrorAction SilentlyContinue) {
    $dhcpMap = @{}; Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $dhcpMap[$_.InterfaceIndex] = "$($_.Dhcp)" }
    foreach ($d in (Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -and ($upNames.Count -eq 0 -or $upNames -contains $_.InterfaceAlias) })) {
        $dnsRows += "<tr><td>$(ConvertTo-HtmlEscaped $d.InterfaceAlias)</td><td>$(ConvertTo-HtmlEscaped ($d.ServerAddresses -join ', '))</td><td>$(if ($dhcpMap[$d.InterfaceIndex] -eq 'Enabled') { 'Si' } else { 'No' })</td></tr>"
    }
} else {
    foreach ($c in (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue | Where-Object { $_.DNSServerSearchOrder })) {
        $dnsRows += "<tr><td>$(ConvertTo-HtmlEscaped $c.Description)</td><td>$(ConvertTo-HtmlEscaped ($c.DNSServerSearchOrder -join ', '))</td><td>$(if ($c.DHCPEnabled) { 'Si' } else { 'No' })</td></tr>"
    }
}
if (-not $dnsRows) { $dnsRows = "<tr><td colspan='3' class='text-muted'>Sin servidores DNS configurados en adaptadores activos.</td></tr>" }

# Wi-Fi (netsh localizado: regex ASCII tolerante a ingles/espanol y a la tilde mal decodificada)
function Get-WlanInfo {
    param([string[]]$Lines)
    $map = [ordered]@{ SSID='^\s*SSID\s*:\s*(.+)$'; Signal='^\s*(?:Signal|Se.{1,2}al)\s*:\s*(\d+)\s*%'; Radio='^\s*(?:Radio type|Tipo de radio)\s*:\s*(.+)$'
        Channel='^\s*(?:Channel|Canal)\s*:\s*(\d+)'; Rx='^\s*(?:Receive rate|Velocidad de recepci.{1,2}n)[^:]*:\s*(.+)$' }
    $w = @{}
    foreach ($l in $Lines) { foreach ($k in $map.Keys) { if (-not $w.Contains($k) -and $l -match $map[$k]) { $w[$k] = $Matches[1].Trim() } } }
    return $w
}
$wlan = @{}
if (Get-Service WlanSvc -ErrorAction SilentlyContinue) { try { $wlan = Get-WlanInfo @(netsh wlan show interfaces 2>$null) } catch {} }
if ($wlan.SSID) {
    $sig = [int]$wlan.Signal; $sigCls = "ok"; if ($sig -lt 25) { $sigCls = "bad" } elseif ($sig -lt 50) { $sigCls = "warn" }
    $wifiHtml = "<div class=`"metrics-grid`">" + (New-Metric "SSID" "<span class=`"metric-value`">$(ConvertTo-HtmlEscaped $wlan.SSID)</span>") +
        (New-Metric "Senal" "<span class=`"badge $sigCls`">$sig %</span>") + (New-Metric "Tipo de radio" "<span class=`"metric-value`">$(ConvertTo-HtmlEscaped $wlan.Radio)</span>") +
        (New-Metric "Canal" "<span class=`"metric-value`">$(ConvertTo-HtmlEscaped $wlan.Channel)</span>") + (New-Metric "Velocidad recepcion (Mbps)" "<span class=`"metric-value`">$(ConvertTo-HtmlEscaped $wlan.Rx)</span>") + "</div>"
} else { $wifiHtml = "<span class='badge info'>Sin adaptador Wi-Fi (o Wi-Fi no conectado)</span>" }

# Proxy (usuario + WinHTTP) y archivo hosts
$proxyItems = @()
$inet = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
if ($inet.ProxyEnable -eq 1 -and $inet.ProxyServer) { $proxyItems += "Proxy de usuario: $($inet.ProxyServer)" }
if ($inet.AutoConfigURL) { $proxyItems += "Script PAC: $($inet.AutoConfigURL)" }
$winhttp = ""; try { $winhttp = (@(netsh winhttp show proxy 2>$null) -join "`n") } catch {}
if ($winhttp -match '(?i)proxy' -and $winhttp -notmatch '(?i)Direct access|Acceso directo') {
    $wp = "configurado"; if ($winhttp -match '(?im)^\s*(?:Proxy Server\(s\)|Servidor(?:es)? proxy)\s*:\s*(\S+)') { $wp = $Matches[1] }
    $proxyItems += "WinHTTP: $wp"
}
if ($proxyItems.Count) {
    $proxyHtml = "<span class='badge warn'>Proxy configurado</span><p class='mt'>$(ConvertTo-HtmlEscaped ($proxyItems -join ' | '))</p><p class='note'>Puede ser un proxy corporativo legitimo o adware que intercepta la navegacion. Si no lo reconoce, desactivelo en Configuracion &gt; Red e Internet &gt; Proxy.</p>"
} else { $proxyHtml = "<span class='badge ok'>Conexion directa (sin proxy ni PAC)</span>" }
$hostsEntries = @(Get-Content "$env:WINDIR\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith("#") })
if ($hostsEntries.Count) {
    $hostsHtml = "<span class='badge warn'>$($hostsEntries.Count) entradas activas</span><pre class='note'>$(ConvertTo-HtmlEscaped (($hostsEntries | Select-Object -First 10) -join "`n"))</pre><p class='note'>Entradas en hosts redirigen o bloquean dominios (posible secuestro de DNS o bloqueo de sitios/actualizaciones).</p>"
} else { $hostsHtml = "<span class='badge ok'>Sin entradas activas</span>" }

# 9. VISOR DE EVENTOS
Write-Host "[9/12] Consultando Visor de Eventos..." -ForegroundColor Yellow
$eventLogAccessDenied = $false
$events = @()
try {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName='System','Application'; Level=1,2; StartTime=(Get-Date).AddDays(-$Days) } -ErrorAction Stop)
} catch [System.UnauthorizedAccessException] {
    $eventLogAccessDenied = $true
} catch {}

$eventRows = ""
$wheaRows = ""
$eventCount = $events.Count
if ($eventLogAccessDenied) {
    $eventRows = "<tr><td colspan='5'><span class='badge warn'>Requiere administrador - vuelve a ejecutar y acepta el aviso de elevacion</span></td></tr>"
    $wheaRows = "<tr><td colspan='4' class='text-muted'>No verificado por falta de permisos.</td></tr>"
} else {
    foreach ($e in ($events | Select-Object -First 8)) {
        $eventRows += "<tr><td>$($e.TimeCreated.ToString('MM-dd HH:mm'))</td><td>$(ConvertTo-HtmlEscaped $e.LogName)</td><td>$(ConvertTo-HtmlEscaped $e.ProviderName)</td><td>$($e.Id)</td><td>$(Get-ShortMessage $e)</td></tr>"
    }
    $wheaEvents = $events | Where-Object { $_.ProviderName -like "*WHEA*" -or $_.Message -like "*memory*" -or $_.Message -like "*memoria*" -or $_.Id -eq 1001 }
    foreach ($we in ($wheaEvents | Select-Object -First 5)) {
        $wheaRows += "<tr class='row-bad'><td>$($we.TimeCreated.ToString('MM-dd HH:mm'))</td><td>$(ConvertTo-HtmlEscaped $we.ProviderName)</td><td>$($we.Id)</td><td>$(Get-ShortMessage $we)</td></tr>"
    }
    if (-not $eventRows) { $eventRows = "<tr><td colspan='5' class='text-ok'>No se encontraron errores criticos en los $periodTxt.</td></tr>" }
    if (-not $wheaRows) { $wheaRows = "<tr><td colspan='4' class='text-ok'>Sin eventos de hardware/memoria (WHEA) en los $periodTxt.</td></tr>" }
}

# 10. DEFENDER / ANTIVIRUS
Write-Host "[10/12] Verificando Defender/Antivirus..." -ForegroundColor Yellow
try {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $sigAge = "N/D"
        try { $sigAge = $mp.AntivirusSignatureLastUpdated.ToString("yyyy-MM-dd HH:mm") } catch {}
        $avB = if ($mp.AntivirusEnabled) { "<span class=`"badge ok`">SI</span>" } else { "<span class=`"badge bad`">NO</span>" }
        $rtB = if ($mp.RealTimeProtectionEnabled) { "<span class=`"badge ok`">SI</span>" } else { "<span class=`"badge bad`">NO</span>" }
        $defenderHtml = "<div class=`"metrics-grid`">" + (New-Metric "Antivirus Habilitado" $avB) + (New-Metric "Proteccion Tiempo Real" $rtB) +
            (New-Metric "Firma Actualizada" "<span class=`"metric-value`">$(ConvertTo-HtmlEscaped $sigAge)</span>") +
            (New-Metric "Version Motor" "<span class=`"metric-value`">$(ConvertTo-HtmlEscaped $mp.AMServiceVersion)</span>") + "</div>"
    } else {
        $rows = ""
        foreach ($av in (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop)) {
            $state = $av.productState
            $stBadge = if ($state -like "*266240*" -or $state -eq 397312) { "ok" } else { "warn" }
            $rows += "<tr><td>$(ConvertTo-HtmlEscaped $av.displayName)</td><td><span class='badge $stBadge'>$state</span></td></tr>"
        }
        $defenderHtml = if ($rows) { New-Table @("Producto","Estado (productState)") $rows } else { "<p class='text-muted'>No se detecto informacion de antivirus (Get-MpComputerStatus no disponible y SecurityCenter2 vacio).</p>" }
    }
} catch {
    $defenderHtml = "<p class='text-muted'>No se pudo consultar Defender/AV: $(ConvertTo-HtmlEscaped $_.Exception.Message)</p>"
    if (-not $isElevated) { $defenderHtml += "<p><span class='badge warn'>Requiere administrador - vuelve a ejecutar y acepta el aviso de elevacion</span></p>" }
}

# 11. WINDOWS UPDATE
Write-Host "[11/12] Verificando Windows Update..." -ForegroundColor Yellow
try {
    $result = (New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop).CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0")
    $wuCount = $result.Updates.Count
    if ($wuCount -gt 0) {
        $wuBadge = if ($wuCount -gt 10) { "bad" } else { "warn" }
        $wuRows = ""
        for ($i = 0; $i -lt [math]::Min(10, $wuCount); $i++) {
            $u = $result.Updates.Item($i)
            $kb = if ($u.KBArticleIDs -and $u.KBArticleIDs.Count -gt 0) { "KB$($u.KBArticleIDs[0])" } else { "" }
            $wuRows += "<tr><td>$(ConvertTo-HtmlEscaped $u.Title)</td><td>$kb</td></tr>"
        }
        $wuHtml = "<p>Actualizaciones pendientes: <span class='badge $wuBadge'>$wuCount</span></p>" + (New-Table @("Titulo","KB") $wuRows)
        if ($wuCount -gt 10) { $wuHtml += "<p class='note'>Mostrando 10 de $wuCount.</p>" }
    } else {
        $wuHtml = "<p class='text-ok'>No hay actualizaciones pendientes detectadas.</p>"
    }
} catch {
    $wuHtml = "<p class='text-muted'>No se pudo consultar Windows Update (requiere permisos o servicio deshabilitado): $(ConvertTo-HtmlEscaped $_.Exception.Message)</p>"
}

# 12. PROGRAMAS DESACTUALIZADOS (WINGET)
Write-Host "[12/12] Comprobando Software Desactualizado..." -ForegroundColor Yellow
$wingetRows = ""
if (Get-Command winget -ErrorAction SilentlyContinue) {
    # En un job con timeout: winget puede quedarse esperando un prompt de la fuente msstore
    $job = Start-Job -ScriptBlock { winget upgrade --include-unknown --accept-source-agreements --disable-interactivity --source winget 2>&1 | Out-String }
    if ($job -and (Wait-Job $job -Timeout 25)) { $wingetOut = Receive-Job $job } else { $wingetOut = ""; $wingetRows = "<tr><td class='text-muted'>Winget no respondio en 25s - se omite.</td></tr>" }
    if ($job) { Remove-Job $job -Force }
    $lines = $wingetOut -split "`r?`n" | Where-Object { $_ -match '\S' -and $_ -notmatch 'Name|Nombre|---|Winget' }
    foreach ($line in ($lines | Select-Object -First 10)) { $wingetRows += "<tr><td>$(ConvertTo-HtmlEscaped $line)</td></tr>" }
    if (-not $wingetRows) { $wingetRows = "<tr><td class='text-ok'>Todos los paquetes analizados por Winget estan actualizados.</td></tr>" }
} else {
    $wingetRows = "<tr><td class='text-muted'>Winget no esta disponible en este sistema. Se recomienda revisar manualmente.</td></tr>"
}

# REINICIO PENDIENTE
$rebootReasons = @()
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") { $rebootReasons += "CBS RebootPending" }
if (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") { $rebootReasons += "WU RebootRequired" }
try { if ((Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations) { $rebootReasons += "PendingFileRenameOperations" } } catch {}
if ($rebootReasons.Count -gt 0) {
    $pendingRebootRows = "<tr class='row-bad'><td>Reboot pendiente</td><td>$(ConvertTo-HtmlEscaped ($rebootReasons -join ', '))</td><td><span class='badge bad'>Reinicio requerido</span> - causa #1 de lentitud</td></tr>"
} else {
    $pendingRebootRows = "<tr><td>Reboot pendiente</td><td>Ninguno</td><td><span class='badge ok'>OK</span></td></tr>"
}

# GENERACION DE HTML
$cpuBadgeClass = if ($cpuLoad -gt 85) { "bad" } elseif ($cpuLoad -gt 60) { "warn" } else { "ok" }
$ramBadgeClass = if ($ramPct -gt 90) { "bad" } elseif ($ramPct -gt 75) { "warn" } else { "ok" }
$computerEsc = ConvertTo-HtmlEscaped $ComputerName
if ($badDrivers.Count -gt 0) {
    $driverSummary = "<div class=`"val`">$($badDrivers.Count) con fallos</div><span class=`"badge bad mt`">Atencion Requerida</span>"
} else {
    $driverSummary = "<div class=`"val`">100% Correctos</div><span class=`"badge ok mt`">Sin Errores</span>"
}
$oneDriveHtml = ""
if ($oneDriveWarn) {
    $oneDriveHtml = "<div class=`"card card-warn`"><h3>Aviso: Escritorio en OneDrive</h3><p class=`"text-muted`">El reporte contiene datos del equipo (hostname, MAC, IPs) y se guardara en una carpeta sincronizada con OneDrive. Verifica retencion y manejo (LOPDP).</p></div>"
}

$htmlContent = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reporte de Diagnostico - $computerEsc</title>
<style>
:root { --bg:#0f172a; --card-bg:#1e293b; --border:#334155; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#eab308; --bad:#ef4444; }
* { box-sizing:border-box; margin:0; padding:0; font-family:'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
body { background:var(--bg); color:var(--text); padding:24px; line-height:1.5; }
.header { display:flex; flex-wrap:wrap; gap:12px; justify-content:space-between; align-items:center; border-bottom:2px solid var(--border); padding-bottom:16px; margin-bottom:24px; }
.header h1 { font-size:24px; color:var(--accent); }
.header p { color:var(--muted); font-size:14px; }
.grid-summary, .metrics-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap:16px; }
.grid-summary { margin-bottom:24px; }
.metrics-grid { gap:12px; }
.summary-card, .card { background:var(--card-bg); border:1px solid var(--border); border-radius:8px; padding:16px; }
.card { padding:20px; margin-bottom:24px; }
.card-warn { border-color:var(--warn); }
.card-warn h3 { color:var(--warn); }
.summary-card .label { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.5px; display:block; margin-bottom:4px; }
.summary-card .val { font-size:18px; font-weight:bold; }
.card h3 { color:var(--accent); margin-bottom:14px; font-size:18px; border-bottom:1px solid var(--border); padding-bottom:8px; }
h4 { color:var(--muted); font-size:14px; margin:14px 0 6px 0; }
.metric-box { background:rgba(15,23,42,0.5); padding:12px; border-radius:6px; border:1px solid var(--border); }
.metric-label { font-size:12px; color:var(--muted); display:block; }
.metric-value { font-size:16px; font-weight:bold; margin-top:4px; display:block; }
.tbl { overflow-x:auto; -webkit-overflow-scrolling:touch; }
table { width:100%; border-collapse:collapse; margin-top:8px; font-size:14px; }
th { text-align:left; background:rgba(15,23,42,0.8); color:var(--muted); padding:10px; border-bottom:1px solid var(--border); }
td { padding:10px; border-bottom:1px solid var(--border); }
td, th { word-break:break-word; overflow-wrap:anywhere; }
code, pre { white-space:pre-wrap; }
tr:hover { background:rgba(255,255,255,0.02); }
tr.row-bad { background:rgba(239,68,68,0.1); }
.badge { display:inline-block; padding:4px 10px; border-radius:12px; font-size:12px; font-weight:bold; }
.badge.ok { background:rgba(34,197,94,0.2); color:var(--ok); border:1px solid var(--ok); }
.badge.warn { background:rgba(234,179,8,0.2); color:var(--warn); border:1px solid var(--warn); }
.badge.bad { background:rgba(239,68,68,0.2); color:var(--bad); border:1px solid var(--bad); }
.badge.info { background:rgba(56,189,248,0.15); color:var(--accent); border:1px solid var(--accent); }
.mt { margin-top:6px; }
.text-ok { color:var(--ok); }
.text-muted, .note { color:var(--muted); }
.note { font-size:12px; margin-top:8px; overflow-wrap:anywhere; }
.footer { text-align:center; color:var(--muted); font-size:12px; margin-top:30px; }
@media (max-width:640px) {
  body { padding:12px; }
  .header h1 { font-size:20px; }
  .card h3 { font-size:16px; }
  .card { padding:14px; }
  table { font-size:13px; }
  td, th { padding:6px; }
}
@media print {
  body, .card, .summary-card, .metric-box, th { background:#fff !important; color:#000 !important; box-shadow:none !important; }
  .card { break-inside:avoid; }
}
</style>
</head>
<body>
<div class="header">
  <div>
    <h1>Reporte de Diagnostico de Sistema</h1>
    <p>Equipo: <strong>$computerEsc</strong> | Generado el $ReportDate</p>
  </div>
  <span class="badge ok">Estado General Recopilado</span>
</div>
$oneDriveHtml
<div class="grid-summary">
  <div class="summary-card">
    <span class="label">Sistema Operativo</span>
    <div class="val">$(ConvertTo-HtmlEscaped $os.Caption)</div>
    <p class="note">Ver: $($os.Version) | Uptime: $uptimeStr</p>
  </div>
  <div class="summary-card">
    <span class="label">Uso de CPU</span>
    <div class="val">$cpuLoad %</div>
    <span class="badge $cpuBadgeClass mt">$(ConvertTo-HtmlEscaped $cpuList[0].Name)</span>
  </div>
  <div class="summary-card">
    <span class="label">Memoria RAM</span>
    <div class="val">$usedRamGB GB / $totalRamGB GB</div>
    <span class="badge $ramBadgeClass mt">Uso: $ramPct %</span>
    <p class="note">Disponible real (descontando cache): $ramAvailableGB GB</p>
  </div>
  <div class="summary-card">
    <span class="label">Dispositivos / Drivers</span>
    $driverSummary
  </div>
  <div class="summary-card">
    <span class="label">Red</span>
    <span class="badge $netVerdictCls mt">$netVerdict</span>
  </div>
</div>
$batteryHtml
<div class="card">
  <h3>Almacenamiento y Discos Fisicos (S.M.A.R.T.)</h3>
  $(New-Table @("ID","Modelo / Dispositivo","Tipo","Capacidad","Estado S.M.A.R.T.") $diskRows)
</div>
<div class="card">
  <h3>Volumenes Logicos (espacio en disco)</h3>
  $(New-Table @("Unidad","Etiqueta","FS","Capacidad","Libre","Usado","Estado") $volumeRows)
  <p class="note">Alerta si &lt;10% libre (bad) o &lt;20% libre (warn). Disco lleno es causa comun de lentitud y fallos de update.</p>
</div>
<div class="card">
  <h3>GPU / Video</h3>
  $(New-Table @("Modelo","Procesador","VRAM","Driver","Resolucion","Estado") $gpuRows)
</div>
<div class="card">
  <h3>Red</h3>
  <h4>Adaptadores activos</h4>
  $(New-Table @("Nombre","Descripcion","Velocidad","Estado","MAC") $netAdapterRows)
  <h4>Direcciones IPv4</h4>
  $(New-Table @("Interfaz","IP","Prefijo") $netIpRows)
  <h4>Diagnostico de conectividad</h4>
  <p><span class="badge $netVerdictCls">$netVerdict</span></p>
  $(New-Table @("Paso","Destino","Resultado") $netChainRows)
  <p class="note">Ping (1 intento, 1000 ms) y resolucion DNS. Algunos routers no responden a ping aunque funcionen.</p>
  <h4>Servidores DNS</h4>
  $(New-Table @("Interfaz","Servidores DNS","DHCP") $dnsRows)
  <h4>Wi-Fi</h4>
  $wifiHtml
  <h4>Proxy</h4>
  $proxyHtml
  <h4>Archivo hosts</h4>
  $hostsHtml
</div>
<div class="card">
  <h3>Modulos de Memoria RAM Instalados</h3>
  $(New-Table @("Ubicacion / Ranura","Capacidad","Velocidad","Fabricante") $ramTableRows)
</div>
<div class="card">
  <h3>Controladores y Dispositivos con Estado Anormal</h3>
  $(New-Table @("Nombre de Dispositivo","Clase","Codigo de Estado") $driversRows)
</div>
<div class="card">
  <h3>Eventos Criticos y Errores ($periodTxt) - Total: $eventCount</h3>
  $(New-Table @("Fecha / Hora","Registro","Proveedor","ID Evento","Detalle") $eventRows)
</div>
<div class="card">
  <h3>Alertas de Hardware y Memoria (WHEA)</h3>
  $(New-Table @("Fecha / Hora","Proveedor","ID Evento","Detalle") $wheaRows)
</div>
<div class="card">
  <h3>Defender / Antivirus</h3>
  $defenderHtml
</div>
<div class="card">
  <h3>Windows Update - Actualizaciones Pendientes</h3>
  $wuHtml
</div>
<div class="card">
  <h3>Actualizaciones de Software (Via Winget)</h3>
  $(New-Table @("Paquete / Estado de Actualizacion") $wingetRows)
</div>
<div class="card">
  <h3>Reinicio pendiente</h3>
  $(New-Table $null $pendingRebootRows)
  <p class="note">Si hay reinicio pendiente, el equipo puede estar lento y updates no aplicados. Reiniciar antes de re-auditar.</p>
</div>
<div class="footer">Reporte generado automaticamente mediante Script de PowerShell | Soporte Tecnico e Infraestructura</div>
</body>
</html>
"@

# UTF-8 valido en PS 5.1 y 7+
[System.IO.File]::WriteAllText($OutputFile, $htmlContent, [System.Text.Encoding]::UTF8)
Write-Host "`n==================================================" -ForegroundColor Green
Write-Host " Reporte generado con exito en:" -ForegroundColor Green
Write-Host " $OutputFile" -ForegroundColor Cyan
if ($oneDriveWarn) { Write-Host " ADVERTENCIA: Destino en OneDrive - datos del equipo en la nube" -ForegroundColor Yellow }
try {
    $hash = (Get-FileHash -Path $OutputFile -Algorithm SHA256 -ErrorAction Stop).Hash
    Write-Host " SHA256: $hash" -ForegroundColor Gray
    Add-Content -Path $OutputFile -Value "<!-- SHA256:$hash UTC:$((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))Z -->"
} catch {}
Write-Host "==================================================" -ForegroundColor Green

if (-not $NoOpen) { Start-Process $OutputFile } else { Write-Host " NoOpen: reporte no abierto automaticamente." -ForegroundColor Gray }
# Exit code para RMM: 0=ok, 1=hallazgos (reinicio pendiente, drivers con error o disco no saludable)
if ($rebootReasons.Count -gt 0 -or $badDrivers.Count -gt 0 -or $badDisks -gt 0) { $code = 1 } else { $code = 0 }
if ($PSCommandPath) { exit $code } else { $global:LASTEXITCODE = $code; return }
