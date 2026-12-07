<#
.SYNOPSIS
    Auditoria Windows 11 - Reporte HTML de compatibilidad (Nativo / Bypass / Imposible).
.DESCRIPTION
    Verifica en el equipo local los requisitos de Windows 11 y emite un veredicto:
      NATIVO        = TPM 2.0 + Secure Boot + CPU soportado + RAM/disco/GPT/UEFI OK.
      BYPASS_VIABLE = CPU con SSE4.2+POPCNT (heuristica por nombre) aunque falle
                      TPM/CPU/SecureBoot. Instalacion con LabConfig.
      IMPOSIBLE     = CPU sin SSE4.2/POPCNT (Core 2 Duo/Quad, Atom viejos,
                      AMD pre-Bulldozer) o SO de 32 bits. El kernel 24H2+ no arranca.
    Bloques: CPU, RAM, disco sistema, firmware UEFI/GPT, Secure Boot, TPM,
    SO/arq/pantalla, veredicto + pasos (LabConfig, mbr2gpt, ScanOnly).
    Sin dependencias. Compatible PowerShell 5.1 y 7+. ASCII puro. HTML portable.
.NOTES
    Uso: powershell -ExecutionPolicy Bypass -File .\Auditoria-Windows11.ps1
    Exit codes para RMM/PXE: 0=NATIVO, 1=BYPASS_VIABLE, 2=IMPOSIBLE.
    La deteccion SSE4.2/POPCNT es heuristica por nombre de CPU (sin CPUID).
    Confirmar dudosos con: setup.exe /Compat ScanOnly.
    -NoElevate: no ofrece reabrir como administrador.
#>

#Requires -Version 5.1

param(
    [string]$OutputPath = "",
    [switch]$NoOpen,
    [switch]$AsJson,
    [string]$JsonPath = "",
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
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem -and $PSCommandPath) {
    $sysNative = "$env:WINDIR\SysNative\WindowsPowerShell\v1.0\powershell.exe"
    $target = if (Test-Path $sysNative) { $sysNative } else { "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" }
    Write-Host "AVISO: 32-bit en OS 64-bit. Relanzando en 64-bit..." -ForegroundColor Yellow
    try {
        $a = @("-ExecutionPolicy", "Bypass", "-File", $PSCommandPath)
        if ($OutputPath) { $a += @("-OutputPath", $OutputPath) }
        if ($NoOpen) { $a += "-NoOpen" }
        if ($AsJson) { $a += "-AsJson" }
        if ($JsonPath) { $a += @("-JsonPath", $JsonPath) }
        if ($NoElevate) { $a += "-NoElevate" }
        & $target @a
        exit $LASTEXITCODE
    } catch { Write-Host "No se pudo relanzar: $($_.Exception.Message)" -ForegroundColor Yellow }
}
if (Request-Elevation -BoundParams $PSBoundParameters -ScriptBody $MyInvocation.MyCommand.ScriptBlock -Name "Auditoria-Windows11" -Needs "TPM, Secure Boot, tipo de particion (GPT)") { return }

$ErrorActionPreference = "SilentlyContinue"

function Esc([string]$Text) { [System.Net.WebUtility]::HtmlEncode($Text) }
function Badge([string]$Class, [string]$Text) { "<span class='badge $Class'>$(Esc $Text)</span>" }

# --- CPU: soportado por MS + heuristica SSE4.2/POPCNT por nombre ---
function Get-CpuSupport {
    param([string]$n)
    $supported = $false; $gen = "Verificar modelo"; $impossible = $false

    $deny = @("Core 2 Duo","Core 2 Quad","Core 2 Extreme","Core Duo","Pentium 4","Pentium D",
        "Celeron D","Celeron M","Atom N","Atom D2","Atom D4","Atom D5","Atom Z2","Atom Z3",
        "Athlon 64","Athlon(TM) 64","Phenom","Sempron","Turion","Opteron 2","Opteron 1",
        "Itanium","Pentium III","Pentium M")
    foreach ($d in $deny) { if ($n -like "*$d*") { $impossible = $true; break } }
    # Pentium Dual-Core Exxx / Celeron E1xxx / Celeron 4xx (era Core 2, sin SSE4.2)
    if ($n -match "Pentium.*Dual.*E\d{4}|Celeron.*E1\d{3}|Celeron.* 4\d{2,3}M?") { $impossible = $true }

    if ($n -match "Core Ultra") {
        $family = "Intel Core Ultra"; $gen = "14+/Meteor Lake+"; $supported = $true
        $reason = "Core Ultra (2024+) esta en lista MS."
    } elseif ($n -match "i([3579])[ -]?(\d{3,5})([A-Z]{0,3})") {
        $tier = $matches[1]; $num = $matches[2]
        if ($num.Length -ge 5) { $gen = $num.Substring(0,2) }
        elseif ($num -match "^(1[0-5])\d{2}$") { $gen = $matches[1] }
        else { $gen = $num.Substring(0,1) }
        $supported = ([int]$gen -ge 8)
        $reason = if ($supported) { "Gen $gen >= 8: en lista MS." } else { "Gen $gen < 8: fuera de lista MS (requiere bypass si pasa SSE4.2/POPCNT)." }
        $family = "Intel Core i$tier (Gen $gen)"
    } elseif ($n -match "Ryzen AI") {
        $family = "AMD Ryzen AI"; $gen = "Serie AI"; $supported = $true
        $reason = "Ryzen AI (2024+): en lista MS."
    } elseif ($n -match "Ryzen.*?([1-9])(\d{2})") {
        $serie = $matches[1]
        $family = "AMD Ryzen (Serie ${serie}000)"; $gen = "Serie $serie"
        $supported = ([int]$serie -ge 2)
        $reason = if ($supported) { "Ryzen serie $serie >= 2000: en lista MS." } else { "Ryzen serie 1000: fuera de lista MS (bypass si pasa resto)." }
    } elseif ($n -match "EPYC") {
        $family = "AMD EPYC"; $reason = "EPYC: verificar modelo exacto en lista MS (2da gen+). Se asume bypass viable."
    } elseif ($n -match "Xeon") {
        $family = "Intel Xeon"; $reason = "Xeon: verificar lista MS (W-2xxx+/Skylake-SP+). Se asume bypass viable si es 64-bit."
    } elseif ($n -match "Celeron|Pentium Gold|Pentium Silver|Pentium N") {
        $family = "Intel Celeron/Pentium (Apollo/Gemini+)"; $reason = "Celeron/Pentium modernos: algunos estan listados (N/J 4xxx+). Verificar lista MS."
    } elseif ($n -match "FX-|A10-|A12-|Athlon 3") {
        $family = "AMD FX/A/Athlon AM4"; $gen = "Bulldozer+"; $reason = "Fuera de lista MS pero con SSE4.2/POPCNT: bypass viable."
    } else {
        $family = "No clasificado"; $gen = "N/D"; $reason = "Modelo no clasificado: verificar lista MS manualmente."
    }

    $instrNote = if ($impossible) { "CPU en lista denegada (pre-SSE4.2/POPCNT): kernel 24H2+ no arranca." }
                 else { "Heuristica: todo Core i / Ryzen / FX / EPYC / Xeon 64-bit trae SSE4.2+POPCNT. Confirmar dudosos con setup.exe /Compat ScanOnly." }
    [PSCustomObject]@{ Name=$n; Family=$family; Generation=$gen; Supported=$supported; Reason=$reason; Impossible=$impossible; InstrNote=$instrNote }
}

$ReportDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$ComputerName = $env:COMPUTERNAME
$is64OS = [Environment]::Is64BitOperatingSystem

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Auditoria Windows 11 - $ComputerName" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# --- 1. CPU ---
Write-Host "[1/8] CPU..." -ForegroundColor Yellow
$cpuName = "N/D"; $cpuCores = 0; $cpuThreads = 0; $cpuMhz = 0; $cpuArchOK = $false; $archStr = "N/D"
$cpuRaw = Get-CimInstance Win32_Processor | Select-Object -First 1
if ($cpuRaw) {
    $cpuName = $cpuRaw.Name; $cpuCores = $cpuRaw.NumberOfCores; $cpuThreads = $cpuRaw.NumberOfLogicalProcessors; $cpuMhz = $cpuRaw.MaxClockSpeed
    # Win32_Processor.Architecture: 0=x86, 5=ARM, 9=x64, 12=ARM64
    $archStr = switch ($cpuRaw.Architecture) { 0 {"x86"} 5 {"ARM"} 9 {"x64"} 12 {"ARM64"} default {"otro ($_)"} }
    $cpuArchOK = ($cpuRaw.AddressWidth -eq 64 -or $cpuRaw.Architecture -in 9,12) -and $is64OS
    $archStr += if ($is64OS) { " / OS 64-bit" } else { " / OS 32-bit" }
} elseif ($is64OS) { $archStr = "OS 64-bit (CPU no leido)"; $cpuArchOK = $true }
$cpuInfo = Get-CpuSupport $cpuName
$cpuMhzGhz = [math]::Round($cpuMhz / 1000, 2)
$cpuGhzOK = ($cpuMhz -ge 1000)
$coreOK = ($cpuCores -ge 2)

# --- 2. RAM ---
Write-Host "[2/8] RAM..." -ForegroundColor Yellow
$os = Get-CimInstance Win32_OperatingSystem
$ramGB = 0
if ($os) { $ramGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2) }
$ramOK = ($ramGB -ge 4)

# --- 3. Disco sistema ---
Write-Host "[3/8] Disco..." -ForegroundColor Yellow
$sysDriveGB = 0; $sysFreeGB = 0; $physDiskGB = 0; $physModel = "N/D"
$c = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
if ($c -and $c.Size) { $sysDriveGB = [math]::Round($c.Size / 1GB, 2); $sysFreeGB = [math]::Round($c.FreeSpace / 1GB, 2) }
if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
    $pd = Get-PhysicalDisk | Sort-Object Size -Descending | Select-Object -First 1
    if ($pd -and $pd.Size) { $physDiskGB = [math]::Round($pd.Size / 1GB, 2); $physModel = $pd.FriendlyName }
}
if ($physDiskGB -eq 0) {
    $dd = Get-CimInstance Win32_DiskDrive | Sort-Object Size -Descending | Select-Object -First 1
    if ($dd -and $dd.Size) { $physDiskGB = [math]::Round($dd.Size / 1GB, 2); $physModel = $dd.Model }
}
$refDiskGB = if ($physDiskGB -gt 0) { $physDiskGB } else { $sysDriveGB }
$diskOK = ($refDiskGB -ge 64)

# --- 4. Firmware UEFI + GPT ---
Write-Host "[4/8] Firmware UEFI/GPT..." -ForegroundColor Yellow
$uefi = Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State"
$uefiDetail = if ($uefi) { "UEFI (clave SecureBoot\State presente)" } else { "Probable Legacy/BIOS (sin clave SecureBoot\State)" }
$partStyle = "No verificado"; $partDetail = "Cmdlet Get-Disk no disponible"
try {
    if (Get-Command Get-Disk -ErrorAction SilentlyContinue) {
        $disks = Get-Disk -ErrorAction Stop
        $sysDisk = $disks | Where-Object { $_.IsBoot -or $_.IsSystem } | Select-Object -First 1
        if (-not $sysDisk) { $sysDisk = $disks | Sort-Object Number | Select-Object -First 1 }
        if ($sysDisk) { $partStyle = "$($sysDisk.PartitionStyle)"; $partDetail = "Disco $($sysDisk.Number)" }
    }
} catch { $partDetail = "$($_.Exception.Message) (requiere administrador)" }
$gptOK = ($partStyle -eq "GPT")

# --- 5. Secure Boot ---
Write-Host "[5/8] Secure Boot..." -ForegroundColor Yellow
$sbOn = $false
try {
    $sbOn = (Confirm-SecureBootUEFI -ErrorAction Stop) -eq $true
    if ($sbOn) { $sbState = "Activado"; $sbDetail = "Confirm-SecureBootUEFI = True" }
    else { $sbState = "Desactivado"; $sbDetail = "Confirm-SecureBootUEFI = False (activable en BIOS/UEFI)" }
} catch {
    $sbDetail = "$($_.Exception.Message)"
    if ($sbDetail -match "not supported|no compatible|no se puede|Legacy|BIOS") {
        $sbState = "No soportado (Legacy/BIOS)"; $sbDetail = "Equipo en modo Legacy o FW sin Secure Boot."; $uefi = $false
    } else { $sbState = "No verificado" }
}

# --- 6. TPM ---
Write-Host "[6/8] TPM..." -ForegroundColor Yellow
$tpmPresent = $false; $tpmReady = $false; $tpmEnabled = $false; $tpmActivated = $false; $tpmSpec = "N/D"; $tpmIs20 = $false
try {
    if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
        $t = Get-Tpm -ErrorAction Stop
        $tpmPresent = [bool]$t.TpmPresent; $tpmReady = [bool]$t.TpmReady; $tpmEnabled = [bool]$t.TpmEnabled; $tpmActivated = [bool]$t.TpmActivated
        $wtpm = Get-CimInstance -Namespace "root\CIMv2\Security\MicrosoftTpm" -ClassName Win32_Tpm | Select-Object -First 1
        if ($wtpm -and $wtpm.SpecVersion) { $tpmSpec = ("$($wtpm.SpecVersion)" -split ",")[0].Trim(); $tpmIs20 = ($tpmSpec -like "2.0*") }
        $tpmDetail = if (-not $tpmPresent) { "Sin chip TPM o desactivado en BIOS/UEFI." }
            elseif ($tpmIs20 -and $tpmReady) { "TPM 2.0 listo." }
            elseif ($tpmSpec -ne "N/D" -and -not $tpmIs20) { "TPM $($tpmSpec): fuera de requisito (pide 2.0)." }
            elseif (-not $tpmReady) { "TPM presente pero no listo (revisar BIOS: Enable+Activate)." }
            else { "TPM presente; version sin confirmar (validar con WhyNotWin11 o BIOS)." }
    } else { $tpmDetail = "Cmdlet Get-Tpm no disponible en este SO." }
} catch { $tpmDetail = "No verificado (requiere administrador): $($_.Exception.Message)" }

# --- 7. SO / pantalla ---
Write-Host "[7/8] SO y pantalla..." -ForegroundColor Yellow
$osName = "N/D"; $osBuild = "N/D"
if ($os) { $osName = $os.Caption; $osBuild = $os.BuildNumber }
$osArch = if ($is64OS) { "64-bit" } else { "32-bit" }
$gpuName = "N/D"; $resStr = "N/D"; $resOK = $false
$g = Get-CimInstance Win32_VideoController | Select-Object -First 1
if ($g) {
    $gpuName = $g.Name
    if ($g.CurrentHorizontalResolution -and $g.CurrentVerticalResolution) {
        $resStr = "$($g.CurrentHorizontalResolution)x$($g.CurrentVerticalResolution)"
        $resOK = ($g.CurrentHorizontalResolution -ge 1280 -or $g.CurrentVerticalResolution -ge 720)
    } else { $resStr = "N/D (sesion remota o driver basico)" }
}

# --- 8. Veredicto ---
Write-Host "[8/8] Veredicto..." -ForegroundColor Yellow
$verdictWhy = @()
$failCPU = -not $cpuInfo.Supported
$failTPM = -not ($tpmIs20 -and $tpmReady -and $tpmPresent)

if ($cpuInfo.Impossible -or -not $cpuArchOK) {
    $verdict = "IMPOSIBLE"; $verdictClass = "bad"; $exitCode = 2
    if ($cpuInfo.Impossible) { $verdictWhy += "CPU sin SSE4.2/POPCNT ($cpuName): el kernel 24H2+ no arranca ni con bypass." }
    if (-not $cpuArchOK) { $verdictWhy += "Arquitectura $($archStr): Windows 11 exige 64-bit." }
    $nextSteps = @("No invertir en bypass: mantener Windows 10, migrar a Linux o cambiar equipo.")
} elseif (-not $failCPU -and -not $failTPM -and $sbOn -and $ramOK -and $diskOK -and $uefi -and $gptOK) {
    $verdict = "NATIVO"; $verdictClass = "ok"; $exitCode = 0
    $verdictWhy += "Cumple todo: CPU listado + TPM 2.0 + Secure Boot + UEFI/GPT + RAM/disco."
    $nextSteps = @("Instalacion normal con ISO oficial o Windows Update. Sin bypass.")
} else {
    $verdict = "BYPASS_VIABLE"; $verdictClass = "warn"; $exitCode = 1
    if ($failCPU) { $verdictWhy += "CPU fuera de lista MS pero con SSE4.2/POPCNT: $($cpuInfo.Reason)" }
    if ($failTPM) { $verdictWhy += "TPM: presente=$tpmPresent listo=$tpmReady spec=$tpmSpec (se evita con BypassTPMCheck)." }
    if (-not $sbOn) { $verdictWhy += "Secure Boot: $sbState (se evita con BypassSecureBootCheck)." }
    if (-not $uefi) { $verdictWhy += "Firmware Legacy/BIOS: conviene pasar a UEFI para instalacion limpia." }
    if (-not $gptOK) { $verdictWhy += "Disco $partStyle ($partDetail): convertir con mbr2gpt antes de instalacion limpia UEFI." }
    if (-not $ramOK) { $verdictWhy += "RAM ${ramGB} GB < 4 GB: ampliar (requisito duro incluso con bypass)." }
    if (-not $diskOK) { $verdictWhy += "Disco ${refDiskGB} GB < 64 GB: ampliar o liberar (requisito duro)." }
    if (-not $cpuGhzOK) { $verdictWhy += "Reloj ${cpuMhzGhz} GHz < 1 GHz: verificar (raro, posible lectura WMI)." }
    if (-not $coreOK) { $verdictWhy += "Nucleos: $cpuCores (pide 2+)." }
    $nextSteps = @("1) Respaldo. 2) Si MBR: mbr2gpt /convert /allowfullos. 3) USB con Rufus (quitar TPM/SecureBoot) o ISO + LabConfig. 4) Instalacion limpia; drivers del fabricante.")
}

# Consola
Write-Host ""
$vColor = @{ ok = "Green"; warn = "Yellow"; bad = "Red" }[$verdictClass]
$vText = @{ NATIVO = "instalacion normal."; BYPASS_VIABLE = "instalacion con LabConfig."; IMPOSIBLE = "sin SSE4.2/POPCNT o 32-bit." }[$verdict]
Write-Host "VEREDICTO: $verdict - $vText" -ForegroundColor $vColor
Write-Host " CPU: $cpuName | $($cpuInfo.Family) | $($cpuInfo.Generation)"
Write-Host " TPM: presente=$tpmPresent listo=$tpmReady spec=$tpmSpec | SB: $sbState | FW: $uefiDetail | GPT: $partStyle"
Write-Host " RAM: $ramGB GB | Disco: $refDiskGB GB (C: $sysDriveGB GB, libre $sysFreeGB GB)"

# AsJson para PXE/inventario
if ($AsJson) {
    $report = [PSCustomObject]@{
        AuditTimestamp = $ReportDate; HostName = $ComputerName; Verdict = $verdict
        CPU = [PSCustomObject]@{ Name=$cpuName; Family=$cpuInfo.Family; Generation=$cpuInfo.Generation; Supported=$cpuInfo.Supported; Impossible=$cpuInfo.Impossible; Cores=$cpuCores; Threads=$cpuThreads; GHz=$cpuMhzGhz; Arch=$archStr; Reason=$cpuInfo.Reason; InstrNote=$cpuInfo.InstrNote }
        TPM = [PSCustomObject]@{ Present=$tpmPresent; Ready=$tpmReady; Enabled=$tpmEnabled; Activated=$tpmActivated; Spec=$tpmSpec; Is20=$tpmIs20; Detail=$tpmDetail }
        SecureBoot = [PSCustomObject]@{ State=$sbState; On=$sbOn; Detail=$sbDetail }
        Firmware = [PSCustomObject]@{ UEFI=$uefi; Detail=$uefiDetail; PartitionStyle=$partStyle; PartitionDetail=$partDetail }
        RAM_GB = $ramGB; RAM_OK = $ramOK
        Disk_Ref_GB = $refDiskGB; Disk_OK = $diskOK; C_Drive_GB = $sysDriveGB; C_Free_GB = $sysFreeGB; PhysModel = $physModel
        OS = [PSCustomObject]@{ Name=$osName; Build=$osBuild; Arch=$osArch; GPU=$gpuName; Resolution=$resStr }
        Why = $verdictWhy; NextSteps = $nextSteps
    }
    $json = $report | ConvertTo-Json -Depth 5
    if ($JsonPath) { $json | Out-File -FilePath $JsonPath -Encoding utf8 -Force; Write-Host "JSON -> $JsonPath" -ForegroundColor Green } else { Write-Output $json }
    if ($PSCommandPath) { exit $exitCode } else { $global:LASTEXITCODE = $exitCode; return }
}

# --- HTML ---
$cpuBadge = if ($cpuInfo.Impossible) { Badge bad "IMPOSIBLE" } elseif ($cpuInfo.Supported) { Badge ok "SOPORTADO" } else { Badge warn "BYPASS" }
$ramBadge = if ($ramOK) { Badge ok "OK" } else { Badge bad "MENOS DE 4 GB" }
$diskBadge = if ($diskOK) { Badge ok "OK" } else { Badge bad "MENOS DE 64 GB" }
$sbBadge = if ($sbOn) { Badge ok "ACTIVO" } else { Badge warn $sbState }
$tpmBadge = if ($tpmIs20 -and $tpmReady) { Badge ok "TPM 2.0 LISTO" } elseif ($tpmPresent) { Badge warn "TPM PRESENTE ($tpmSpec)" } else { Badge bad "SIN TPM" }
$fwBadge = if ($uefi -and $gptOK) { Badge ok "UEFI + GPT" } else { Badge warn "REVISAR" }
$uefiBadge = if ($uefi) { Badge ok "UEFI" } else { Badge warn "LEGACY/BIOS" }
$gptBadge = if ($gptOK) { Badge ok "GPT" } else { Badge warn "CONVERTIR" }
$resBadge = if ($resOK) { Badge ok "OK" } else { Badge warn "VERIFICAR" }
$verdictBadge = Badge $verdictClass $verdict

$whyRows = ($verdictWhy | ForEach-Object { "<tr><td>$(Esc $_)</td></tr>" }) -join ""
if (-not $whyRows) { $whyRows = "<tr><td class='text-ok'>Sin observaciones.</td></tr>" }
$stepRows = ($nextSteps | ForEach-Object { "<tr><td>$(Esc $_)</td></tr>" }) -join ""
$computerEsc = Esc $ComputerName
$cpuNameEsc = Esc $cpuName
$cpuFamEsc = Esc $cpuInfo.Family
$uefiDetailEsc = Esc $uefiDetail

$desktop = [Environment]::GetFolderPath("Desktop")
if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = "$env:USERPROFILE\Desktop" }
$oneDriveWarn = ($desktop -like "*OneDrive*")
$OutputFile = if ($OutputPath) { $OutputPath } else { Join-Path $desktop ("Auditoria_Win11_${ComputerName}_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + ".html") }
$oneDriveCard = if ($oneDriveWarn) { "<div class=`"card warn`"><h3>Aviso OneDrive</h3><p class=`"text-muted`">Reporte en OneDrive sincronizado: contiene hostname y hardware (LOPDP: verifica retencion).</p></div>" } else { "" }

$htmlContent = @"
<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Compatibilidad Win11 - $computerEsc</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--border:#334155;--text:#f8fafc;--muted:#94a3b8;--accent:#38bdf8;--ok:#22c55e;--warn:#eab308;--bad:#ef4444}
*{box-sizing:border-box;margin:0;padding:0;font-family:'Segoe UI',Tahoma,sans-serif}
body{background:var(--bg);color:var(--text);padding:24px;line-height:1.5}
.header{display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:center;border-bottom:2px solid var(--border);padding-bottom:16px;margin-bottom:24px}
h1{font-size:22px;color:var(--accent)}
.header p{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:16px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:20px;margin-bottom:24px}
.grid .card{margin-bottom:0;padding:16px}
.card.warn{border-color:var(--warn)}.card.warn h3{color:var(--warn)}
.card h3{color:var(--accent);margin-bottom:12px;font-size:17px;border-bottom:1px solid var(--border);padding-bottom:8px}
.label{font-size:11px;color:var(--muted);text-transform:uppercase;display:block;margin-bottom:4px}
.val{font-size:16px;font-weight:bold;overflow-wrap:anywhere}.val.sm{font-size:13px}
.sub{font-size:11px;color:var(--muted)}.note{font-size:12px;color:var(--muted);margin-top:8px}.mt{margin-top:6px}
.tbl{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
td,th{padding:8px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;word-break:break-word;overflow-wrap:anywhere}
th{background:rgba(15,23,42,0.8);color:var(--muted)}
.badge{display:inline-block;padding:3px 9px;border-radius:12px;font-size:11px;font-weight:bold}
.badge.ok{background:rgba(34,197,94,0.2);color:var(--ok);border:1px solid var(--ok)}
.badge.warn{background:rgba(234,179,8,0.2);color:var(--warn);border:1px solid var(--warn)}
.badge.bad{background:rgba(239,68,68,0.2);color:var(--bad);border:1px solid var(--bad)}
.text-ok{color:var(--ok)}.text-muted{color:var(--muted)}
code,pre{white-space:pre-wrap;overflow-wrap:anywhere}
pre{background:rgba(15,23,42,0.8);border:1px solid var(--border);border-radius:6px;padding:12px;font-size:12px;margin-top:10px}
.footer{text-align:center;color:var(--muted);font-size:11px;margin-top:30px}
@media (max-width:640px){body{padding:12px}h1{font-size:20px}.card h3{font-size:16px}td,th{padding:6px}table{font-size:13px}.card{padding:14px}}
@media print{body{background:#fff;color:#000}.card{background:#fff;border-color:#999;box-shadow:none;break-inside:avoid}h1,.card h3,th,.text-muted,.sub,.note,.label{color:#000}th,pre{background:#fff}}
</style></head>
<body>
<div class="header"><div><h1>Auditoria Windows 11</h1><p>Equipo: <strong>$computerEsc</strong> | $ReportDate</p></div><div>$verdictBadge</div></div>
$oneDriveCard
<div class="grid">
<div class="card"><span class="label">Veredicto</span><div class="val">$verdictBadge</div><p class="sub">$($verdictWhy.Count) motivo(s)</p></div>
<div class="card"><span class="label">CPU</span><div class="val sm">$cpuNameEsc</div><p class="mt">$cpuBadge</p><p class="sub">$cpuFamEsc</p></div>
<div class="card"><span class="label">TPM / Secure Boot</span><div class="val">$tpmBadge $sbBadge</div><p class="sub">TPM spec $(Esc $tpmSpec) | $(Esc $sbState)</p></div>
<div class="card"><span class="label">RAM / Disco / FW</span><div class="val">$ramGB GB / $refDiskGB GB</div><p class="mt">$fwBadge</p><p class="sub">$(Esc $partStyle) | $uefiDetailEsc</p></div>
</div>
<div class="card"><h3>1. CPU (requisito + barrera SSE4.2/POPCNT)</h3><div class="tbl"><table><tbody>
<tr><td>Modelo</td><td><strong>$cpuNameEsc</strong></td><td>$cpuBadge</td></tr>
<tr><td>Familia / Generacion</td><td>$cpuFamEsc / $(Esc $cpuInfo.Generation)</td><td class="text-muted">Nucleos: $cpuCores | Hilos: $cpuThreads | $cpuMhzGhz GHz | $(Esc $archStr)</td></tr>
<tr><td>Lista Microsoft</td><td colspan="2">$(Esc $cpuInfo.Reason)</td></tr>
<tr><td>SSE4.2 + POPCNT</td><td colspan="2">$(Esc $cpuInfo.InstrNote)</td></tr>
</tbody></table></div></div>
<div class="card"><h3>2. TPM</h3><div class="tbl"><table><tbody>
<tr><td>Presente / Listo / Habilitado / Activado</td><td>$tpmPresent / $tpmReady / $tpmEnabled / $tpmActivated</td><td>$tpmBadge</td></tr>
<tr><td>SpecVersion</td><td>$(Esc $tpmSpec)</td><td class="text-muted">$(Esc $tpmDetail)</td></tr>
</tbody></table></div><p class="note">Fuente: Get-Tpm + Win32_Tpm (root\CIMv2\Security\MicrosoftTpm). Sin administrador sale No verificado.</p></div>
<div class="card"><h3>3. Secure Boot + Firmware</h3><div class="tbl"><table><tbody>
<tr><td>Secure Boot</td><td>$(Esc $sbState)</td><td>$sbBadge</td></tr>
<tr><td>Detalle</td><td colspan="2">$(Esc $sbDetail)</td></tr>
<tr><td>Firmware</td><td>$uefiDetailEsc</td><td>$uefiBadge</td></tr>
<tr><td>Particion disco sistema</td><td>$(Esc $partStyle) ($(Esc $partDetail))</td><td>$gptBadge</td></tr>
</tbody></table></div></div>
<div class="card"><h3>4. RAM y almacenamiento</h3><div class="tbl"><table><tbody>
<tr><td>RAM total</td><td>$ramGB GB (pide 4+)</td><td>$ramBadge</td></tr>
<tr><td>Disco referencia</td><td>$refDiskGB GB (pide 64+)</td><td>$diskBadge</td></tr>
<tr><td>Unidad C:</td><td>$sysDriveGB GB total / $sysFreeGB GB libre</td><td class="text-muted">$(Esc $physModel)</td></tr>
</tbody></table></div></div>
<div class="card"><h3>5. SO / Arquitectura / Pantalla</h3><div class="tbl"><table><tbody>
<tr><td>Sistema</td><td>$(Esc $osName) (Build $osBuild)</td><td>$osArch</td></tr>
<tr><td>GPU</td><td>$(Esc $gpuName)</td><td class="text-muted">Win11 pide DX12/WDDM 2.0: confirmar con dxdiag</td></tr>
<tr><td>Resolucion</td><td>$(Esc $resStr) (pide 720p+)</td><td>$resBadge</td></tr>
</tbody></table></div></div>
<div class="card"><h3>6. Veredicto y motivos ($($verdictWhy.Count))</h3><div class="tbl"><table><tbody>$whyRows</tbody></table></div></div>
<div class="card"><h3>7. Pasos recomendados</h3><div class="tbl"><table><tbody>$stepRows</tbody></table></div>
<pre>REM Auditoria rapida previa (en el Windows actual):
Get-Tpm | Select TpmPresent,TpmReady,TpmEnabled,TpmActivated
Confirm-SecureBootUEFI
Get-Disk | Select Number,PartitionStyle,IsBoot,IsSystem
REM Chequeo oficial desde el instalador (Shift+F10 en WinPE):
setup.exe /Compat ScanOnly
REM Bypass condicional (solo si veredicto BYPASS_VIABLE, en WinPE):
reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f
reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f
reg add HKLM\SYSTEM\Setup\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f
reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f
reg add HKLM\SYSTEM\Setup\LabConfig /v BypassStorageCheck /t REG_DWORD /d 1 /f
REM MBR -&gt; GPT antes de instalacion limpia UEFI:
mbr2gpt /validate /allowFullOS
mbr2gpt /convert /allowFullOS</pre>
<p class="note">Nota: con bypass aparece marca de agua "no cumple requisitos". Los saltos grandes de version (24H2-&gt;26H1) a veces exigen reinstalar con ISO. Sin TPM 2.0 no hay BitLocker automatico.</p></div>
<div class="footer">WindowsDiagnosis $ReportDate | Host $computerEsc | Veredicto $verdict</div>
</body></html>
"@

try { [System.IO.File]::WriteAllText($OutputFile, $htmlContent, [System.Text.Encoding]::UTF8) }
catch { $htmlContent | Out-File -FilePath $OutputFile -Encoding utf8 -Force }
Write-Host ""
Write-Host "Reporte generado: $OutputFile" -ForegroundColor Green
if ($oneDriveWarn) { Write-Host "ADVERTENCIA: destino en OneDrive." -ForegroundColor Yellow }
try {
    $h = (Get-FileHash -Path $OutputFile -Algorithm SHA256 -ErrorAction Stop).Hash
    Write-Host "SHA256: $h" -ForegroundColor Gray
    Add-Content -Path $OutputFile -Value "<!-- SHA256:$h UTC:$((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))Z -->"
} catch {}
if (-not $NoOpen) { try { Start-Process $OutputFile -ErrorAction Stop } catch { Write-Host "Abre manual: $OutputFile" -ForegroundColor Yellow } }

if ($PSCommandPath) { exit $exitCode } else { $global:LASTEXITCODE = $exitCode; return }
