<#
.SYNOPSIS
    Auditoria de programas de autoarranque - deteccion de Masquerading (T1036) y
    Resource Hijacking (T1496) en Windows, con reporte HTML.
.DESCRIPTION
    Enumera las fuentes de autoarranque (Run/RunOnce HKLM y HKCU, carpeta de Inicio,
    Tareas Programadas y Servicios en auto-inicio), resuelve cada ejecutable a su firma
    digital y metadatos de fabricante (CompanyName/ProductName) y senala cuando el binario
    vive en la carpeta de un programa cuyo fabricante NO coincide con quien lo firmo.

    Patron del caso FAHConsole.exe: binario legitimo, firmado, 0/70 en VirusTotal, pero
    implantado dentro de C:\Program Files\WinZip\ sin relacion con WinZip. La anomalia es
    de UBICACION, no de firma.

    Tambien reporta throttling de CPU, procesos top, suscripciones WMI (T1546.003),
    exclusiones de Defender, conexiones de red por proceso, extensiones de navegador,
    StartupApproved, IFEO/AppInit_DLLs y un checklist de persistencia estilo Autoruns.
    Compatible con PowerShell 5.1 y 7+, sin dependencias.
.NOTES
    Suscripciones WMI, exclusiones de Defender, StartupApproved de HKLM e IFEO pueden
    requerir administrador; el script ofrece reabrirse elevado (-NoElevate lo evita).
    -Days se acepta por compatibilidad y no se usa.
    Si Windows bloquea el script por venir de otra PC/USB: Unblock-File -Path .\Auditoria-Autoarranque.ps1
    Exit code: 1 si hay IOC, hallazgos de persistencia o suscripciones WMI; 0 si no.
#>

#Requires -Version 5.1

param(
    [string]$OutputPath = "",
    [switch]$NoOpen,
    [int]$Days = 2,
    [switch]$NoElevate
)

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

if ($ExecutionContext.SessionState.LanguageMode -ne "FullLanguage") {
    Write-Host "ADVERTENCIA: LanguageMode=$($ExecutionContext.SessionState.LanguageMode) (no FullLanguage). Algunas secciones fallaran." -ForegroundColor Yellow
}
$pol = Get-ExecutionPolicy -List -ErrorAction SilentlyContinue | Where-Object { $_.Scope -eq "MachinePolicy" }
if ($pol -and "$($pol.ExecutionPolicy)" -notin @("Undefined", "Bypass", "Unrestricted")) {
    Write-Host "ADVERTENCIA: MachinePolicy=$($pol.ExecutionPolicy) via GPO. -ExecutionPolicy Bypass no aplica; firma el script o usa una excepcion de GPO." -ForegroundColor Yellow
}
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem -and $PSCommandPath) {
    $sysNative = "$env:WINDIR\SysNative\WindowsPowerShell\v1.0\powershell.exe"
    $target = if (Test-Path $sysNative) { $sysNative } else { "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" }
    Write-Host "AVISO: PowerShell 32-bit en OS 64-bit. Relanzando en 64-bit..." -ForegroundColor Yellow
    try {
        $a = @("-ExecutionPolicy", "Bypass", "-File", $PSCommandPath, "-Days", $Days)
        if ($OutputPath) { $a += @("-OutputPath", $OutputPath) }
        if ($NoOpen) { $a += "-NoOpen" }
        if ($NoElevate) { $a += "-NoElevate" }
        & $target @a
        exit $LASTEXITCODE
    } catch { Write-Host "No se pudo relanzar en 64-bit: $($_.Exception.Message)" -ForegroundColor Yellow }
}
if (Request-Elevation -BoundParams $PSBoundParameters -ScriptBody $MyInvocation.MyCommand.ScriptBlock -Name "Auditoria-Autoarranque" -Needs "suscripciones WMI, exclusiones de Defender, StartupApproved HKLM, IFEO") { return }

$ErrorActionPreference = "SilentlyContinue"

# --- Helpers HTML ---
function Esc([string]$Text) { [System.Net.WebUtility]::HtmlEncode($Text) }
function Badge([string]$Class, [string]$Text) { "<span class='badge $Class'>$(Esc $Text)</span>" }
function Cut([string]$Text, [int]$Max = 200) { if ($Text.Length -gt $Max) { $Text.Substring(0, $Max) + "..." } else { $Text } }
# Fila con celdas ya en HTML
function Row([string[]]$Cells, [string]$Class = "") {
    $cls = if ($Class) { " class='$Class'" } else { "" }
    "<tr$cls><td>" + ($Cells -join "</td><td>") + "</td></tr>"
}
# Fila de hallazgo: celdas de texto plano + badge final; nivel 'bad' marca la fila
function Hit([string[]]$Text, [string]$Level, [string]$Label) {
    $cls = if ($Level -eq "bad") { "row-bad" } else { "" }
    Row (@($Text | ForEach-Object { Esc $_ }) + (Badge $Level $Label)) $cls
}
function Msg([int]$Span, [string]$Text, [string]$Class = "text-muted") { "<tr><td colspan='$Span' class='$Class'>$(Esc $Text)</td></tr>" }
# Une filas; si no hay, mensaje de "limpio"; si hay mas de $Max, nota de truncado
function Join-Rows($Items, [int]$Span, [string]$Empty, [int]$Max = 100000) {
    $Items = @($Items | Where-Object { $_ })
    if ($Items.Count -eq 0) { return (Msg $Span $Empty "text-ok") }
    $html = ($Items | Select-Object -First $Max) -join ""
    if ($Items.Count -gt $Max) { $html += Msg $Span "+ $($Items.Count - $Max) mas (revisar completo)." }
    $html
}
function Table([string[]]$Head, [string]$Rows) {
    "<div class='tbl'><table><thead><tr><th>" + ($Head -join "</th><th>") + "</th></tr></thead><tbody>$Rows</tbody></table></div>"
}
function Get-RegValues([string]$Path) {
    $p = Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
    if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } }
}
function Get-Tokens([string]$Text) { ($Text.ToLower() -replace '[^a-z0-9]', ' ') -split '\s+' | Where-Object { $_.Length -gt 2 } }
# Compara la carpeta de primer nivel bajo Program Files/ProgramData con CompanyName/ProductName
function Test-VendorFolderMismatch([string]$Path, [string]$Company, [string]$Product) {
    $seg = $Path -split '\\'
    for ($i = 0; $i -lt $seg.Count - 1; $i++) {
        if ($seg[$i] -notmatch '^(Program Files( \(x86\))?|ProgramData)$') { continue }
        $folder = $seg[$i + 1]
        if (-not $Company -and -not $Product) { return @{ Mismatch = $false; Reason = "Sin metadatos de fabricante (no verificable)" } }
        $meta = @(Get-Tokens "$Company $Product")
        if (Get-Tokens $folder | Where-Object { $meta -contains $_ }) { return @{ Mismatch = $false; Reason = "Fabricante coincide con la carpeta '$folder'." } }
        return @{ Mismatch = $true; Reason = "'$Company / $Product' no coincide con la carpeta '$folder'" }
    }
    return @{ Mismatch = $false; Reason = "Fuera de Program Files/ProgramData: no aplica comparacion carpeta/fabricante." }
}

$ReportDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$ComputerName = $env:COMPUTERNAME
$desktop = [Environment]::GetFolderPath("Desktop")
if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = "$env:USERPROFILE\Desktop" }
$oneDriveWarn = ($desktop -like "*OneDrive*")
$OutputFile = if ($OutputPath) { $OutputPath } else { Join-Path $desktop ("Auditoria_Autoarranque_${ComputerName}_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + ".html") }

$KnownIOCHashes = @{
    "CD0AE8B96FB2200E63DAE28B45964B4D56BDAF999B79ED23BAE79F9C5C9CD5B5" = "FAHConsole.exe implantado en WinZip (caso ISABEL-3501)"
    "43E0E6802939964B526244B2CFF653F27964738BD1AE8E6513361E48E903380C" = "CloseFAH.exe implantado en WinZip (caso ISABEL-3501)"
    "9DFD0449FF947084DC5FC0B1B1047BA0DD561867AA628AE605118624593DB3C3" = "DIPUS.xml implantado en WinZip (caso ISABEL-3501)"
}

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Auditoria de Autoarranque - $ComputerName" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# ----------------------------------------------------
# 1. FUENTES DE AUTOARRANQUE
# ----------------------------------------------------
Write-Host "[1/11] Recolectando fuentes de autoarranque (Run, Inicio, Tareas, Servicios)..." -ForegroundColor Yellow
$entries = @()
$entries += Get-CimInstance Win32_StartupCommand | ForEach-Object { [PSCustomObject]@{ Source = "Registro/Inicio ($($_.Location))"; Name = $_.Name; RawCmd = $_.Command } }
$allTasks = @(Get-ScheduledTask)
foreach ($t in $allTasks) {
    if ($t.State -eq 'Disabled' -or -not ($t.Triggers | Where-Object { $_.CimClass.CimClassName -match 'LogonTrigger|BootTrigger' })) { continue }
    foreach ($act in $t.Actions) {
        if ($act.Execute) { $entries += [PSCustomObject]@{ Source = "Tarea Programada ($($t.TaskPath)$($t.TaskName))"; Name = $t.TaskName; RawCmd = "$($act.Execute) $($act.Arguments)" } }
    }
}
$services = @(Get-CimInstance Win32_Service)
$entries += $services | Where-Object { $_.StartMode -eq 'Auto' } | ForEach-Object { [PSCustomObject]@{ Source = "Servicio (auto-inicio)"; Name = $_.DisplayName; RawCmd = $_.PathName } }
Write-Host "  -> $($entries.Count) entradas encontradas." -ForegroundColor Gray

# ----------------------------------------------------
# 2. FIRMA, FABRICANTE Y HASH DE CADA EJECUTABLE
# ----------------------------------------------------
Write-Host "[2/11] Verificando firma, fabricante y hash..." -ForegroundColor Yellow
$seenPaths = @{}
$auditResults = foreach ($entry in $entries) {
    $cmd = "$($entry.RawCmd)"
    if ([string]::IsNullOrWhiteSpace($cmd)) { continue }
    if ($cmd -match '"([^"]+?\.exe)"' -or $cmd -match '([A-Za-z]:\\[^"]+?\.exe)') { $path = $matches[1] } else { $path = $cmd.Trim('"').Trim() }
    if ($seenPaths.ContainsKey($path.ToLower())) { continue }
    $seenPaths[$path.ToLower()] = $true
    $r = [PSCustomObject]@{
        Source = $entry.Source; Name = $entry.Name; Path = $path; Company = ""; SignStatus = "N/A"; Signer = ""; Hash = ""
        IOC = $null; Mismatch = $false; Level = "warn"; Status = "Archivo no encontrado"
        Detail = "Referenciado en autoarranque pero el archivo ya no existe en disco."
    }
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $vi = (Get-Item -LiteralPath $path).VersionInfo
        $r.Company = $vi.CompanyName
        $sig = Get-AuthenticodeSignature -LiteralPath $path
        if ($sig) { $r.SignStatus = "$($sig.Status)"; if ($sig.SignerCertificate) { $r.Signer = $sig.SignerCertificate.Subject } }
        $r.Hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $mm = Test-VendorFolderMismatch $path $vi.CompanyName $vi.ProductName
        if ($r.Hash -and $KnownIOCHashes.ContainsKey($r.Hash)) {
            $r.IOC = $KnownIOCHashes[$r.Hash]; $r.Level = "bad"; $r.Status = "IOC CONOCIDO"; $r.Detail = $r.IOC
        } elseif ($mm.Mismatch) {
            $r.Mismatch = $true; $r.Level = "bad"; $r.Status = "Posible masquerading"; $r.Detail = $mm.Reason
        } else {
            $r.Level = "ok"; $r.Status = "OK"; $r.Detail = $mm.Reason
        }
    }
    $r
}
$iocHits = @($auditResults | Where-Object { $_.IOC })
$mismatchHits = @($auditResults | Where-Object { $_.Mismatch })

# ----------------------------------------------------
# 3. THROTTLING DE CPU (% Processor Performance; CurrentClockSpeed como respaldo)
# ----------------------------------------------------
Write-Host "[3/11] Verificando frecuencia de CPU (throttling)..." -ForegroundColor Yellow
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$maxClock = $cpu.MaxClockSpeed
$curClock = $cpu.CurrentClockSpeed
$clockPct = if ($maxClock -gt 0) { [math]::Round($curClock / $maxClock * 100, 1) } else { $null }
$perfPct = $null
$perf = Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ProcessorInformation -Filter "Name='_Total'"
if ($perf -and $null -ne $perf.PercentProcessorPerformance) { $perfPct = [math]::Round($perf.PercentProcessorPerformance, 1) }
else {
    $perf = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
    if ($perf -and $null -ne $perf.PercentProcessorTime) { $perfPct = [math]::Round($perf.PercentProcessorTime, 1) }
}
$throttleMetric = if ($null -ne $perfPct) { $perfPct } else { $clockPct }
$throttleWarning = ($null -ne $throttleMetric -and $throttleMetric -lt 60)
$clockNotePerf = if ($null -ne $perfPct) { " (Perf: $perfPct% via ProcessorInformation)" } else { "" }
$clockNote = if ($throttleWarning) { "La CPU esta operando muy por debajo de su frecuencia base$clockNotePerf. Patron compatible con throttling termico por carga sostenida en segundo plano." }
             else { "La CPU opera dentro de un rango normal respecto a su frecuencia base$clockNotePerf." }

# ----------------------------------------------------
# 4. PROCESOS TOP CPU (muestreo delta 1.2s)
# ----------------------------------------------------
Write-Host "[4/11] Foto de procesos con mayor CPU (muestreo delta 1.2s)..." -ForegroundColor Yellow
$procSample1 = @{}
Get-Process | ForEach-Object { $procSample1[$_.Id] = $_.CPU }
Start-Sleep -Milliseconds 1200
$topProcs = Get-Process | ForEach-Object {
    $before = $procSample1[$_.Id]
    $delta = if ($null -ne $before -and $null -ne $_.CPU) { [math]::Round($_.CPU - $before, 2) } else { 0 }
    [PSCustomObject]@{ Name = $_.Name; Id = $_.Id; CPU = $delta; RAM_MB = [math]::Round($_.WorkingSet / 1MB, 1); Path = $_.Path }
} | Sort-Object CPU -Descending | Select-Object -First 10
$procRows = ($topProcs | ForEach-Object {
    $lvl = if ($_.CPU -gt 5) { "bad" } elseif ($_.CPU -gt 1) { "warn" } else { "ok" }
    $ruta = if ($_.Path) { $_.Path } else { "(sin ruta accesible)" }
    Row @((Esc $_.Name), $_.Id, "$(Badge $lvl "$([math]::Round($_.CPU / 1.2, 1))% (1.2s)") ($($_.CPU) s delta)", "$($_.RAM_MB) MB", (Esc $ruta))
}) -join ""

# ----------------------------------------------------
# 5. SUSCRIPCIONES WMI (T1546.003) - persistencia sin archivo
# ----------------------------------------------------
Write-Host "[5/11] Auditando suscripciones WMI (root/subscription)..." -ForegroundColor Yellow
$wmiCount = 0
try {
    $filters = Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop
    $consumers = @(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer) + @(Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer)
    $bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding)
    $wmiFilterRows = Join-Rows ($filters | ForEach-Object { Row @((Esc $_.Name), (Esc $_.Query), (Esc $_.EventNamespace)) }) 3 "Sin __EventFilter registrados (normal en workstation limpia)."
    $wmiConsumerRows = Join-Rows ($consumers | Where-Object { $_ } | ForEach-Object {
        $wmiCount++
        $cmdText = if ($_.CommandLineTemplate) { $_.CommandLineTemplate } else { Cut "$($_.ScriptText)" }
        Row @((Esc $_.Name), (Esc $_.CimClass.CimClassName), (Esc $cmdText)) "row-bad"
    }) 3 "Sin CommandLine/ActiveScript consumers (limpio)."
    $wmiBindingRows = Join-Rows ($bindings | Where-Object { $_ } | ForEach-Object { Row @((Esc "$($_.Filter)"), (Esc "$($_.Consumer)")) }) 2 "Sin bindings (sin persistencia WMI activa)."
    if ($wmiCount -eq 0 -and ($bindings | Where-Object { $_ })) { $wmiCount = 1 }
    $wmiBadge = if ($wmiCount -gt 0) { Badge bad "$wmiCount sospechoso(s)" } else { Badge ok "Limpio" }
} catch {
    $err = "No verificado (requiere administrador o WMI no disponible): $($_.Exception.Message)"
    $wmiFilterRows = Msg 3 $err; $wmiConsumerRows = Msg 3 $err; $wmiBindingRows = Msg 2 $err
    $wmiBadge = Badge warn "No verificado"
}

# ----------------------------------------------------
# 6. EXCLUSIONES DE DEFENDER
# ----------------------------------------------------
Write-Host "[6/11] Auditando exclusiones de Defender..." -ForegroundColor Yellow
$exclCount = 0
try {
    if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) { throw "Get-MpPreference no disponible (Defender no instalado)." }
    $pref = Get-MpPreference -ErrorAction Stop
    $kinds = [ordered]@{ Ruta = "ExclusionPath"; Proceso = "ExclusionProcess"; Extension = "ExclusionExtension"; IP = "ExclusionIpAddress" }
    $ex = foreach ($k in $kinds.Keys) { foreach ($v in @($pref.($kinds[$k]))) { if ($v) { [PSCustomObject]@{ Tipo = $k; Valor = "$v" } } } }
    $ex = @($ex)
    if ($ex | Where-Object { $_.Valor -like "N/A*" }) { throw "Defender oculta las exclusiones sin administrador." }
    $exclCount = $ex.Count
    $exclRows = Join-Rows ($ex | ForEach-Object {
        $sus = ($_.Valor -like "*WinZip*" -or $_.Valor -like "*Temp*" -or $_.Valor -like "*AppData*" -or ($_.Tipo -eq "Extension" -and $_.Valor -match '^\.?exe$'))
        if ($sus) { Hit @($_.Tipo, $_.Valor) bad "Revisar" } else { Hit @($_.Tipo, $_.Valor) ok "OK" }
    }) 3 "Sin exclusiones configuradas (recomendado)."
    $exclLevel = if ($exclRows -match "row-bad") { "bad" } elseif ($exclCount -gt 0) { "warn" } else { "ok" }
    $exclBadge = Badge $exclLevel "$exclCount exclusion(es)"
} catch {
    $exclRows = Msg 3 "No verificado: $($_.Exception.Message)"
    $exclBadge = Badge warn "No verificado"
}

# ----------------------------------------------------
# 7. CONEXIONES DE RED POR PROCESO (mineria activa)
# ----------------------------------------------------
Write-Host "[7/11] Mapeando conexiones de red a procesos..." -ForegroundColor Yellow
$miningPorts = @(3333, 4444, 5555, 7777, 14444, 14433, 3032, 5553, 8008, 8080)
$miningHits = 0
try {
    $conns = Get-NetTCPConnection -State Established -ErrorAction Stop | Select-Object -First 50
    $tcpRows = Join-Rows ($conns | ForEach-Object {
        $pn = (Get-Process -Id $_.OwningProcess).ProcessName
        if (-not $pn) { $pn = "PID $($_.OwningProcess)" }
        $mining = ($miningPorts -contains $_.RemotePort) -or ($miningPorts -contains $_.LocalPort)
        if ($mining) { $miningHits++ }
        $pb = if ($mining) { Badge bad "Puerto minero $($_.RemotePort)" } else { Badge ok "$($_.RemotePort)" }
        Row @((Esc $pn), $_.OwningProcess, (Esc "$($_.LocalAddress):$($_.LocalPort)"), (Esc "$($_.RemoteAddress)"), $pb) $(if ($mining) { "row-bad" })
    }) 5 "Sin conexiones TCP establecidas en este momento."
} catch {
    # Respaldo: netstat (sin modulo NetTCPIP)
    $ns = netstat -ano 2>&1 | Select-String "ESTABLISHED" | Select-Object -First 30
    $tcpRows = if ($ns) { ($ns | ForEach-Object { "<tr><td colspan='5'>$(Esc $_.Line.Trim())</td></tr>" }) -join "" } else { Msg 5 "No se pudo usar Get-NetTCPConnection y netstat no devolvio datos." }
}
$tcpBadge = if ($miningHits -gt 0) { "bad" } else { "ok" }

# ----------------------------------------------------
# 8. EXTENSIONES DE NAVEGADOR
# ----------------------------------------------------
Write-Host "[8/11] Revisando extensiones de navegador..." -ForegroundColor Yellow
$extDirs = @(foreach ($b in @("Google\Chrome", "Microsoft\Edge", "BraveSoftware\Brave-Browser")) {
    Get-ChildItem -Path "$env:LOCALAPPDATA\$b\User Data\Default\Extensions\*" -Directory | Select-Object -ExpandProperty FullName
})
$extCount = $extDirs.Count
$extRows = Join-Rows ($extDirs | ForEach-Object {
    if (Test-Path (Join-Path $_ "manifest.json")) { Hit @($_) ok "OK" } else { Hit @($_) warn "Sin manifest" }
}) 2 "No se encontraron carpetas de extensiones (o navegadores no instalados)." 40
$regExt = @(foreach ($k in @("HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionSettings", "HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionSettings")) { Get-RegValues $k | ForEach-Object { $_.Name } })
if ($regExt.Count -gt 0) { $extRows += "<tr><td colspan='2'><strong>ExtensionSettings en registro (policy):</strong> $(Esc ($regExt -join ', '))</td></tr>" }
$extBadge = if ($extCount -gt 20) { "warn" } else { "ok" }

# ----------------------------------------------------
# 9. ESTADO StartupApproved (Habilitado/Deshabilitado)
# ----------------------------------------------------
Write-Host "[9/11] Verificando estado StartupApproved..." -ForegroundColor Yellow
$approved = foreach ($ap in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                             "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                             "HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run")) {
    foreach ($p in Get-RegValues $ap) {
        # Byte 0: 0x02 = habilitado, 0x03 = deshabilitado (formato documentado por NirSoft/Autoruns)
        $raw = $p.Value
        if ($raw -is [byte[]] -and $raw.Length -gt 0) {
            if ($raw[0] -eq 2) { Hit @($ap, $p.Name) ok "Habilitado" }
            elseif ($raw[0] -eq 3) { Hit @($ap, $p.Name) warn "Deshabilitado" }
            else { Hit @($ap, $p.Name) warn "Valor $($raw[0])" }
        } else { Hit @($ap, $p.Name) warn "$raw" }
    }
}
$approvedRows = Join-Rows $approved 3 "No se encontraron entradas StartupApproved (o sin permisos para HKLM)."

# ----------------------------------------------------
# 10. IFEO / AppInit_DLLs
# ----------------------------------------------------
Write-Host "[10/11] Revisando IFEO y AppInit_DLLs..." -ForegroundColor Yellow
$ifeo = foreach ($item in Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options") {
    $props = Get-ItemProperty -Path $item.PSPath
    if ($props.Debugger -or $props.VerifierDlls -or $props.GlobalFlag) {
        Row @((Esc $item.PSChildName), (Esc "$($props.Debugger)"), "Debugger/VerifierDlls/GlobalFlag presente") "row-bad"
    }
}
$ifeoRows = Join-Rows $ifeo 3 "Sin secuestros IFEO detectados (sin Debugger)."
$appInit = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
if ($appInit) {
    $dlls = "$($appInit.AppInit_DLLs)"; $enabled = $appInit.LoadAppInit_DLLs
    $enLevel = if ($enabled -eq 1 -and $dlls) { "bad" } elseif ($dlls) { "warn" } else { "ok" }
    $enText = if ($enabled -eq 1) { "Habilitado (1)" } elseif ($enabled -eq 0) { "Deshabilitado (0)" } else { "N/D ($enabled)" }
    $appInitHtml = "<p>LoadAppInit_DLLs: $(Badge $enLevel $enText) | DLLs: <code>$(Esc $dlls)</code></p>"
    if ($enLevel -eq "bad") { $appInitHtml += "<p class='note'>AppInit_DLLs inyecta DLLs en cada proceso que carga user32.dll; si no lo configuraste tu, es sospechoso.</p>" }
} else { $appInitHtml = "<p class='text-muted'>No se pudo consultar AppInit_DLLs.</p>" }

# ----------------------------------------------------
# 11. PERSISTENCIA AVANZADA - checklist estilo Autoruns
# ----------------------------------------------------
Write-Host "[11/11] Auditando persistencia avanzada (Autoruns checklist)..." -ForegroundColor Yellow
$adv = [ordered]@{}

# Run en HKLM, Wow6432Node, HKCU y en cada perfil cargado de HKU
$runKeys = @("HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
             "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
             "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run")
$runKeys += Get-ChildItem "Registry::HKEY_USERS" | Where-Object { $_.PSChildName -like "S-1-5-21-*" } |
    ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run" }
$rows = foreach ($k in $runKeys) {
    foreach ($p in Get-RegValues $k) {
        $v = "$($p.Value)"
        if ($k -like "Registry::*") {
            $sid = $k.Split('\')[1]; $sid = $sid.Substring($sid.Length - 4)
            $lbl = "Perfil $sid"; $lvl = if ($v -like "*Temp*") { "bad" } else { "warn" }; $where = "HKU\...$sid\...\Run"
        } else {
            $isWow = ($k -like "*Wow6432Node*")
            $lbl = if ($isWow) { "32-bit" } else { "OK" }; $lvl = if ($isWow) { "warn" } else { "ok" }; $where = $k
            if ($v -like "*Temp*" -or $v -like "*AppData*") { $lvl = "bad" }
        }
        Hit @($where, $p.Name, $v) $lvl $lbl
    }
}
$adv["Wow6432Node Run + HKU per-perfil"] = @("Registro,Nombre,Valor,Estado", (Join-Rows $rows 4 "Sin entradas Wow6432Node/HKU adicionales (normal)."))

$rows = foreach ($k in @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")) {
    foreach ($p in Get-RegValues $k) { Hit @($k, $p.Name, "$($p.Value)") bad "Malware-like" }
}
$adv["Policies Explorer Run (malware)"] = @("Registro,Nombre,Valor,Estado", (Join-Rows $rows 4 "Sin Policies\Explorer\Run (limpio)."))

$rows = foreach ($item in (Get-ChildItem "HKCU:\Software\Classes\CLSID" | Select-Object -First 200)) {
    $val = (Get-ItemProperty -Path (Join-Path $item.PSPath "InprocServer32"))."(default)"
    if ($val -and $val -notlike "*System32*" -and $val -notlike "*Windows*") { Hit @($item.PSChildName, $val) bad "Revisar" }
}
$adv["COM Hijacking (HKCU Classes CLSID InprocServer32)"] = @("CLSID,DLL,Estado", (Join-Rows $rows 3 "Sin COM hijacking en HKCU\Classes\CLSID\InprocServer32 (muestra 200)." 20))

$winlogon = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$rows = if ($winlogon) {
    $u = "$($winlogon.Userinit)"; $s = "$($winlogon.Shell)"
    if ($u -like "*userinit.exe*") { Hit @("Userinit", $u) ok "OK" } else { Hit @("Userinit", $u) bad "Revisar - debe ser userinit.exe," }
    if ($s -eq "explorer.exe") { Hit @("Shell", $s) ok "OK" } else { Hit @("Shell", $s) bad "Revisar - debe ser explorer.exe" }
} else { Msg 3 "No se pudo verificar Winlogon." }
$adv["Winlogon Userinit / Shell"] = @("Item,Valor,Estado", ($rows -join ""))

$exefile = (Get-ItemProperty -Path "HKCU:\Software\Classes\exefile\shell\open\command")."(default)"
if (-not $exefile) { $exefile = (Get-ItemProperty -Path "Registry::HKEY_CLASSES_ROOT\exefile\shell\open\command")."(default)" }
$rows = if ($exefile -and $exefile -ne '"%1" %*' -and $exefile -ne '%1 %*') { Hit @("exefile\shell\open\command", $exefile) bad "Hijack" }
        else { Hit @("exefile", $(if ($exefile) { $exefile } else { "No personalizado" })) ok "OK" }
$adv["Exefile hijack"] = @("Item,Valor,Estado", $rows)

$rows = @()
foreach ($op in @("HKCU:\Software\Microsoft\Office\16.0\Word\Addins", "HKCU:\Software\Microsoft\Office\16.0\Excel\Addins", "HKCU:\Software\Microsoft\Office\16.0\Outlook\Addins", "HKCU:\Software\Microsoft\Office\15.0\Word\Addins")) {
    $rows += Get-ChildItem -Path $op | ForEach-Object { Hit @("$op\$($_.PSChildName)", (Cut (Get-ItemProperty $_.PSPath | Out-String).Trim())) warn "Revisar" }
}
foreach ($xp in @("$env:APPDATA\Microsoft\Excel\XLSTART", "$env:APPDATA\Microsoft\Word\STARTUP")) {
    $rows += Get-ChildItem -Path $xp -File | Where-Object { $_.Extension -match '^\.(xlam|dotm|xla)$' } | ForEach-Object { Hit @($xp, $_.FullName) bad "Add-in en XLSTART" }
}
$adv["Office Add-ins / XLSTART"] = @("Ruta,Detalle,Estado", (Join-Rows $rows 3 "Sin Office add-ins sospechosos en XLSTART/Addins."))

$rows = @()
foreach ($pr in @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost)) {
    if ($pr -and (Test-Path $pr)) { $rows += Hit @($pr, "Existe ($((Get-Item $pr).Length) bytes)") warn "Revisar contenido" }
}
$hist = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path $hist) { $rows += Hit @($hist, (Cut ((Get-Content $hist | Select-Object -Last 5) -join "; "))) ok "Historial (forense)" }
$adv["Perfiles PowerShell + historial"] = @("Ruta,Detalle,Estado", (Join-Rows $rows 3 "Sin perfiles de PowerShell personalizados (limpio)."))

$rows = @()
foreach ($np in @("HKLM:\SOFTWARE\Google\Chrome\NativeMessagingHosts", "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts", "HKLM:\SOFTWARE\Mozilla\NativeMessagingHosts")) {
    $rows += Get-ChildItem -Path $np | ForEach-Object { Hit @("$np\$($_.PSChildName)", "$((Get-ItemProperty -Path $_.PSPath).'(default)')") warn "Revisar" }
}
$ffBase = "$env:APPDATA\Mozilla\Firefox\Profiles"
if (Test-Path $ffBase) {
    $rows += Get-ChildItem -Path $ffBase -Recurse -Filter "extensions.json" | Select-Object -First 3 | ForEach-Object { Hit @("Firefox", $_.FullName) ok "Perfil Firefox" }
}
$adv["Native Messaging Hosts + Firefox"] = @("Ruta,Manifest,Estado", (Join-Rows $rows 3 "Sin Native Messaging Hosts sospechosos."))

$hostsLines = Get-Content "$env:WINDIR\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*\d+\.\d+\.\d+\.\d+\s+\S+' -and $_ -notmatch 'localhost' } | Select-Object -First 10
$rows = Join-Rows ($hostsLines | ForEach-Object { Hit @("hosts", $_) bad "Entrada no estandar" }) 3 "hosts limpio (solo localhost/comentarios)."
$inet = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$rows += if ($inet.ProxyEnable -eq 1) { Hit @("ProxyEnable", "1") warn "Activo" } else { Hit @("ProxyEnable", "$($inet.ProxyEnable)") ok "No" }
if ($inet.ProxyServer) { $rows += Hit @("ProxyServer", $inet.ProxyServer) warn "Revisar" }
if ($inet.AutoConfigURL) { $rows += Hit @("AutoConfigURL", $inet.AutoConfigURL) warn "PAC" }
$dns = Get-DnsClientCache | Select-Object -First 10
if ($dns) { $rows += ($dns | ForEach-Object { Row @("DNS Cache", (Esc "$($_.Name) -> $($_.Data)"), "<span class='text-muted'>TTL $($_.TimeToLive)</span>") }) -join "" }
else { $rows += (ipconfig /displaydns 2>&1 | Select-String -Pattern "Nombre de registro|Record Name" | Select-Object -First 5 | ForEach-Object { Row @("DNS", (Esc $_.Line.Trim()), "<span class='text-muted'>ipconfig</span>") }) -join "" }
$adv["Hosts / Proxy / DNS Cache"] = @("Tipo,Valor,Estado", $rows)

# Servicios: ruta sin comillas con espacios antes del .exe, o binario en ruta escribible por el usuario
$rows = foreach ($svc in $services) {
    $p = "$($svc.PathName)"
    if (-not $p) { continue }
    if ($p -notmatch '^\s*"' -and $p -match '^(.+?\.exe)' -and $matches[1] -like "* *") { Hit @($svc.Name, $p) bad "Unquoted path" }
    elseif ($p -like "*\Users\*" -or $p -like "*\Temp\*" -or $p -like "*\AppData\*") { Hit @($svc.Name, $p) bad "Ruta escribible por usuario" }
}
$adv["Servicios: Unquoted Path / Ruta escribible"] = @("Servicio,ImagePath,Estado", (Join-Rows $rows 3 "Sin servicios con unquoted path ni ruta escribible (revisados $($services.Count))." 15))

$rows = foreach ($tsk in $allTasks) {
    foreach ($act in $tsk.Actions) {
        $exe = "$($act.Execute) $($act.Arguments)"
        if ($exe -like "*Temp*" -or $exe -like "*AppData*" -or $exe -like "*\Users\*\Downloads\*") { Row @((Esc $tsk.TaskName), (Esc $tsk.TaskPath), (Esc $exe)) "row-bad" }
    }
}
$adv["Tareas en Temp/AppData"] = @("Tarea,Path,Ejecutable", (Join-Rows $rows 3 "Sin tareas con ejecutable en Temp/AppData." 15))

$rows = @()
$rows += Get-RegValues "HKLM:\SOFTWARE\Microsoft\NetSh" | ForEach-Object { Hit @("NetSh Helper", "$($_.Name) = $($_.Value)") warn "Revisar" }
$knownLsa = @("kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u")
$rows += (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa")."Security Packages" | Where-Object { $_ -and $knownLsa -notcontains $_.ToLower() } |
    ForEach-Object { Hit @("Lsa Security Package", $_) bad "Desconocido (mimikatz?)" }
$rows += Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors" | ForEach-Object {
    $drv = (Get-ItemProperty -Path $_.PSPath).Driver
    if ($drv -and $drv -notlike "*winprint*") { Hit @("Print Processor", "$($_.PSChildName) -> $drv") warn "Revisar" }
}
$rows += Get-BitsTransfer -AllUsers | Select-Object -First 5 | ForEach-Object { Hit @("BITS", "$($_.DisplayName) -> $($_.FileList)") warn "Job activo" }
$rows += Get-CimInstance Win32_SystemDriver | Where-Object { $_.PathName -like "*.sys*" -and $_.PathName -notlike "*\System32\drivers\*" } | Select-Object -First 5 |
    ForEach-Object { Hit @("Driver fuera de System32", "$($_.Name) -> $($_.PathName)") warn "Posible BYOVD" }
$adv["Vectores raros (NetSh, LSA, Print, BITS, BYOVD)"] = @("Tipo,Valor,Estado", (Join-Rows $rows 3 "Sin vectores raros detectados (NetSh/Lsa/Print/BITS/BYOVD)."))

$rows = @()
$shell = New-Object -ComObject WScript.Shell
foreach ($sp in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")) {
    foreach ($lnk in Get-ChildItem -Path $sp -Filter "*.lnk") {
        $tgt = "$($shell.CreateShortcut($lnk.FullName).TargetPath)"
        $rows += if ($tgt -like "*Temp*" -or $tgt -like "*AppData*") { Hit @($lnk.Name, $tgt) bad "Temp/AppData -> Revisar" } else { Hit @($lnk.Name, $tgt) ok "OK" }
    }
}
$adv[".lnk en Inicio (WScript.Shell)"] = @(".lnk,Target,Estado", (Join-Rows $rows 3 "Sin .lnk sospechosos en Inicio (o sin .lnk)."))

$advHtml = ""
foreach ($title in $adv.Keys) { $advHtml += "<h4>$(Esc $title)</h4>" + (Table ($adv[$title][0] -split ",") $adv[$title][1]) }
$advBad = ([regex]::Matches($advHtml, "row-bad")).Count
$advLevel = if ($advBad -gt 0) { "bad" } elseif ($adv["Wow6432Node Run + HKU per-perfil"][1] -match "badge warn") { "warn" } else { "ok" }
$advBadge = Badge $advLevel $(if ($advBad -gt 0) { "$advBad hallazgo(s) en persistencia avanzada" } else { "Sin hallazgos en checklist Autoruns" })

# ----------------------------------------------------
# HTML
# ----------------------------------------------------
$auditCardsHtml = ""
foreach ($r in ($auditResults | Sort-Object { $_.Level -eq "ok" })) {
    $cardClass = if ($r.Level -ne "ok") { " card-$($r.Level)" } else { "" }
    $company = if ($r.Company) { $r.Company } else { "(sin metadatos)" }
    $auditCardsHtml += @"
<details class="audit-card$cardClass">
<summary><span class="audit-left"><strong>$(Esc $r.Name)</strong><span class="audit-path">$(Esc $r.Path)</span></span><span class="audit-right">$(Badge $r.Level $r.Status)</span></summary>
<div class="audit-details">
<div class="audit-grid">
<div><span class="label">Origen</span><span class="value">$(Esc $r.Source)</span></div>
<div><span class="label">Fabricante</span><span class="value">$(Esc $company)</span></div>
<div><span class="label">Firma</span><span class="value">$(Esc $r.SignStatus)</span></div>
<div><span class="label">Firmante</span><span class="value">$(Esc $r.Signer)</span></div>
</div>
<div class="mt"><span class="label">Ruta completa</span><code class="block">$(Esc $r.Path)</code></div>
<div class="mt"><span class="label">SHA256</span><code class="block">$(Esc $r.Hash)</code></div>
<div class="audit-detail-box">$(Esc $r.Detail)</div>
</div>
</details>
"@
}
if (-not $auditCardsHtml) { $auditCardsHtml = "<p class='text-muted'>No se encontraron entradas de autoarranque.</p>" }

$iocCard = if ($iocHits.Count -gt 0) {
    "<div class='card'><h3 class='text-bad'>[ALERTA] Coincidencias con IOCs conocidos</h3><p>Se encontraron $($iocHits.Count) binario(s) que coinciden con hashes de incidentes previos confirmados. Requiere remediacion inmediata.</p></div>"
} else {
    "<div class='card'><h3 class='text-ok'>Sin coincidencias con IOCs conocidos</h3><p>Ningun binario en autoarranque coincide con hashes documentados.</p></div>"
}
$mismatchSummary = if ($mismatchHits.Count -gt 0) { "$($mismatchHits.Count) entrada(s) con fabricante que no coincide con su carpeta - revisar manualmente." } else { "Ninguna discrepancia carpeta/fabricante detectada." }
$oneDriveCard = if ($oneDriveWarn) { "<div class='card warn'><h3>Aviso: Escritorio en OneDrive</h3><p class='text-muted'>Reporte con datos personales en OneDrive - verificar manejo LOPDP.</p></div>" } else { "" }
$clockBadge = Badge $(if ($throttleWarning) { "bad" } else { "ok" }) "$throttleMetric %"
$perfText = if ($null -ne $perfPct) { "$perfPct %" } else { "N/D" }
$computerEsc = Esc $ComputerName

$htmlContent = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Auditoria de Autoarranque - $computerEsc</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#f8fafc;--muted:#94a3b8;--accent:#38bdf8;--ok:#22c55e;--warn:#eab308;--bad:#ef4444}
*{box-sizing:border-box;margin:0;padding:0;font-family:'Segoe UI',Tahoma,Geneva,Verdana,sans-serif}
body{background:var(--bg);color:var(--text);padding:24px;line-height:1.5}
.header{display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:center;border-bottom:2px solid var(--border);padding-bottom:16px;margin-bottom:24px}
h1{font-size:24px;color:var(--accent)}
.header p{color:var(--muted);font-size:14px}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:20px;margin-bottom:24px}
.card.warn{border-color:var(--warn)}.card.warn h3{color:var(--warn)}
.card h3{color:var(--accent);margin-bottom:14px;font-size:18px;border-bottom:1px solid var(--border);padding-bottom:8px}
.card h4{margin:14px 0 8px;font-size:15px}
.card h3.text-ok{color:var(--ok)}.card h3.text-bad{color:var(--bad)}
.note{font-size:12px;color:var(--muted);margin:4px 0 10px}.mt{margin-top:8px}
.tbl{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
td,th{padding:10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;word-break:break-word;overflow-wrap:anywhere}
th{background:rgba(15,23,42,0.8);color:var(--muted)}
tr:hover{background:rgba(255,255,255,0.02)}
tr.row-bad{background:rgba(239,68,68,0.1)}
.badge{display:inline-block;padding:4px 10px;border-radius:12px;font-size:12px;font-weight:bold}
.badge.ok{background:rgba(34,197,94,0.2);color:var(--ok);border:1px solid var(--ok)}
.badge.warn{background:rgba(234,179,8,0.2);color:var(--warn);border:1px solid var(--warn)}
.badge.bad{background:rgba(239,68,68,0.2);color:var(--bad);border:1px solid var(--bad)}
.text-muted{color:var(--muted)}.text-ok{color:var(--ok)}
code,pre{white-space:pre-wrap;overflow-wrap:anywhere}
code{background:rgba(255,255,255,0.08);padding:2px 6px;border-radius:4px;font-size:12px}
code.block{display:block;margin-top:4px}
.footer{text-align:center;color:var(--muted);font-size:12px;margin-top:30px}
.audit-card{background:rgba(15,23,42,0.6);border:1px solid var(--border);border-radius:8px;margin-bottom:10px;overflow:hidden}
.audit-card.card-bad{border-color:rgba(239,68,68,0.5);background:rgba(239,68,68,0.08)}
.audit-card.card-warn{border-color:rgba(234,179,8,0.4)}
.audit-card summary{list-style:none;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;padding:12px 14px;cursor:pointer;gap:12px}
.audit-card summary::-webkit-details-marker{display:none}
.audit-card summary::before{content:">";color:var(--muted);margin-right:6px}
.audit-card[open] summary::before{transform:rotate(90deg)}
.audit-left{display:flex;flex-direction:column;min-width:0;flex:1}
.audit-left strong{font-size:14px;overflow-wrap:anywhere}
.audit-path{font-size:11px;color:var(--muted);overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.audit-right{flex-shrink:0}
.audit-details{padding:12px 14px;border-top:1px solid var(--border);background:rgba(15,23,42,0.4)}
.audit-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:10px}
.label{font-size:10px;text-transform:uppercase;letter-spacing:0.5px;color:var(--muted);display:block}
.value{font-size:13px;overflow-wrap:anywhere}
.audit-detail-box{margin-top:10px;padding:8px 10px;border-radius:6px;background:rgba(255,255,255,0.04);border:1px solid var(--border);font-size:12px}
@media (max-width:640px){body{padding:12px}h1{font-size:20px}.card h3{font-size:16px}td,th{padding:6px}table{font-size:13px}.card{padding:14px}}
@media print{body{background:#fff;color:#000}.card,.audit-card,.audit-details{background:#fff;border-color:#999;box-shadow:none;break-inside:avoid}h1,.card h3,th,.text-muted,.note,.label,.audit-path{color:#000}th,code{background:#fff}}
</style>
</head>
<body>
<div class="header">
<div><h1>Auditoria de Autoarranque y Masquerading</h1><p>Equipo: <strong>$computerEsc</strong> | Generado el $ReportDate</p></div>
<div><span class="badge ok">Auditoria completada</span></div>
</div>
$oneDriveCard
$iocCard

<div class="card">
<h3>Frecuencia de CPU (Throttling) $clockBadge</h3>
<p>Modelo: $(Esc $cpu.Name)</p>
<p>Frecuencia base: $maxClock MHz | Frecuencia actual: $curClock MHz ($clockPct %) | Perf: $perfText</p>
<p class="note mt">$clockNote</p>
</div>

<div class="card">
<h3>Programas en Autoarranque - Fabricante vs. Carpeta ($mismatchSummary)</h3>
<p class="note">Click en cada entrada para ver ruta completa, hash y firmante.</p>
$auditCardsHtml
</div>

<div class="card">
<h3>Suscripciones WMI - Persistencia sin archivo (T1546.003) $wmiBadge</h3>
<p class="note">Win32_StartupCommand NO muestra esto. Un atacante puede registrar __EventFilter + CommandLineEventConsumer en root/subscription y ejecutar codigo sin archivo en disco.</p>
<h4>__EventFilter</h4>
$(Table @("Nombre", "Query", "Namespace") $wmiFilterRows)
<h4>Consumers (CommandLine / ActiveScript)</h4>
$(Table @("Nombre", "Tipo", "Comando / Script") $wmiConsumerRows)
<h4>Bindings (Filter -&gt; Consumer)</h4>
$(Table @("Filtro", "Consumer") $wmiBindingRows)
</div>

<div class="card">
<h3>Exclusiones de Windows Defender $exclBadge</h3>
<p class="note">Si una carpeta como C:\Program Files\WinZip aparece aqui sin intervencion del usuario, es bandera roja. Get-MpPreference ExclusionPath/Process/Extension/IpAddress.</p>
$(Table @("Tipo", "Valor", "Evaluacion") $exclRows)
</div>

<div class="card">
<h3>Conexiones TCP establecidas mapeadas a proceso $(Badge $tcpBadge "$miningHits puerto(s) minero(s)")</h3>
<p class="note">Puertos Stratum tipicos 3333,4444,5555,7777,14444. Un minero necesita hablar con el pool; esta es la prueba directa de minado activo.</p>
$(Table @("Proceso", "PID", "Local", "Remoto", "Puerto remoto") $tcpRows)
</div>

<div class="card">
<h3>Extensiones de navegador $(Badge $extBadge "$extCount encontrada(s)")</h3>
<p class="note">Cryptojacking via extension Chrome/Edge es mas comun que binario nativo. Revisa perfiles Default\Extensions.</p>
$(Table @("Ruta extension", "Estado") $extRows)
</div>

<div class="card">
<h3>Estado real Habilitado/Deshabilitado (StartupApproved)</h3>
<p class="note">El Administrador de tareas muestra Habilitado/Deshabilitado desde HKCU/HKLM\...\Explorer\StartupApproved; distingue lo que el usuario ya desactivo (evita falsos positivos).</p>
$(Table @("Ruta registro", "Nombre", "Estado") $approvedRows)
</div>

<div class="card">
<h3>IFEO / AppInit_DLLs (T1546.012 - Hijacking)</h3>
<p class="note">Image File Execution Options puede redirigir notepad.exe u otro binario. AppInit_DLLs inyecta DLL en cada proceso que carga user32.dll.</p>
<h4>Image File Execution Options</h4>
$(Table @("Ejecutable", "Debugger", "Nota") $ifeoRows)
<h4>AppInit_DLLs</h4>
$appInitHtml
</div>

<div class="card">
<h3>Persistencia avanzada - Checklist Autoruns $advBadge</h3>
<p class="note">Basado en Sysinternals Autoruns. Cubre vectores que Win32_StartupCommand no ve. Badge <span class="badge bad">bad</span> = revisar inmediato.</p>
$advHtml
</div>

<div class="card">
<h3>Top 10 Procesos por Consumo de CPU (delta 1.2s - uso real)</h3>
<p class="note">Muestreo con 2 snapshots y delta (no segundos acumulados): un proceso abierto hace dias no tapa a uno que consume ahora.</p>
$(Table @("Proceso", "PID", "CPU delta", "RAM", "Ruta") $procRows)
</div>

<div class="footer">Reporte generado automaticamente | Soporte Tecnico e Infraestructura - Christopher Villamarin</div>
</body>
</html>
"@

try { [System.IO.File]::WriteAllText($OutputFile, $htmlContent, [System.Text.Encoding]::UTF8) }
catch { $htmlContent | Out-File -FilePath $OutputFile -Encoding utf8 -Force }
Write-Host "`n==================================================" -ForegroundColor Green
Write-Host " Reporte generado en: $OutputFile" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Green
try {
    $hash = (Get-FileHash -Path $OutputFile -Algorithm SHA256 -ErrorAction Stop).Hash
    Write-Host " SHA256: $hash" -ForegroundColor Gray
    Add-Content -Path $OutputFile -Value "<!-- SHA256:$hash UTC:$((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))Z -->"
} catch {}
if (-not $NoOpen) { Start-Process $OutputFile } else { Write-Host " NoOpen: no abierto" -ForegroundColor Gray }
if ($iocHits.Count -gt 0 -or $advBad -gt 0 -or $wmiCount -gt 0) { $code = 1 } else { $code = 0 }
if ($PSCommandPath) { exit $code } else { $global:LASTEXITCODE = $code; return }
