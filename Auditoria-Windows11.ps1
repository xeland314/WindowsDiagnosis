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
    La deteccion SSE4.2/POPCNT es heuristica por nombre de CPU (sin CPUID para
    no disparar AV). Confirmar dudosos con: setup.exe /Compat ScanOnly.
#>

#Requires -Version 5.1

param(
    [string]$OutputPath = "",
    [switch]$NoOpen,
    [switch]$AsJson,
    [string]$JsonPath = ""
)

if ($ExecutionContext.SessionState.LanguageMode -ne "FullLanguage") {
    Write-Host "ADVERTENCIA: LanguageMode=$($ExecutionContext.SessionState.LanguageMode) (no FullLanguage). Algunas secciones fallaran." -ForegroundColor Yellow
}
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    $sysNative = "$env:WINDIR\SysNative\WindowsPowerShell\v1.0\powershell.exe"
    $target = if (Test-Path $sysNative) { $sysNative } else { "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" }
    Write-Host "AVISO: 32-bit en OS 64-bit. Relanzando en 64-bit..." -ForegroundColor Yellow
    try {
        $a = @("-ExecutionPolicy","Bypass","-File", $PSCommandPath)
        if ($OutputPath) { $a += @("-OutputPath", $OutputPath) }
        if ($NoOpen) { $a += "-NoOpen" }
        if ($AsJson) { $a += "-AsJson" }
        if ($JsonPath) { $a += @("-JsonPath", $JsonPath) }
        & $target @a
        exit $LASTEXITCODE
    } catch { Write-Host "No se pudo relanzar: $($_.Exception.Message)" -ForegroundColor Yellow }
}

$ErrorActionPreference = "SilentlyContinue"

function ConvertTo-HtmlEscaped { param([string]$Text) if ($null -eq $Text) { return "" } return [System.Net.WebUtility]::HtmlEncode($Text) }
function Get-DesktopPathSafe {
    $desktop = [Environment]::GetFolderPath("Desktop")
    if (-not $desktop -or -not (Test-Path $desktop)) { $desktop = "$env:USERPROFILE\Desktop" }
    $isOneDrive = ($desktop -like "*OneDrive*")
    return @{ Path=$desktop; IsOneDrive=$isOneDrive }
}

# --- CPU: soportado por MS + heuristica SSE4.2/POPCNT por nombre ---
function Get-CpuSupport {
    param([string]$CpuName)
    $n = "$CpuName"
    $supported = $false
    $gen = "N/D"
    $family = "N/D"
    $reason = ""
    $impossible = $false

    $deny = @("Core 2 Duo","Core 2 Quad","Core 2 Extreme","Core Duo","Pentium 4","Pentium D",
        "Celeron D","Celeron M","Atom N","Atom D2","Atom D4","Atom D5","Atom Z2","Atom Z3",
        "Athlon 64","Athlon(TM) 64","Phenom","Sempron","Turion","Opteron 2","Opteron 1",
        "Itanium","Pentium III","Pentium M")
    foreach ($d in $deny) {
        if ($n -like "*$d*") { $impossible = $true; break }
    }
    # Pentium Dual-Core Exxx / Celeron E1xxx (Core 2 era, sin SSE4.2)
    if (-not $impossible) {
        if ($n -match "Pentium.*Dual.*E\d{4}") { $impossible = $true }
        elseif ($n -match "Celeron.*E1\d{3}") { $impossible = $true }
        elseif ($n -match "Celeron.* 4\d{2,3}M?") { $impossible = $true }
    }

    if ($n -match "Core Ultra") {
        $family = "Intel Core Ultra"; $gen = "14+/Meteor Lake+"; $supported = $true
        $reason = "Core Ultra (2024+) esta en lista MS."
    } elseif ($n -match "i([3579])[ -]?(\d{3,5})([A-Z]{0,3})") {
        $tier = $matches[1]; $num = $matches[2]
        if ($num.Length -ge 5) { $gen = $num.Substring(0,2) }
        elseif ($num.Length -eq 4 -and $num -match "^(1[0-5])") { $gen = $matches[1] }
        else { $gen = $num.Substring(0,1) }
        $genNum = 0
        try { $genNum = [int]$gen } catch { $genNum = 0 }
        if ($genNum -ge 8) { $supported = $true; $reason = "Gen $gen >= 8: en lista MS." }
        else { $supported = $false; $reason = "Gen $gen < 8: fuera de lista MS (requiere bypass si pasa SSE4.2/POPCNT)." }
        $family = "Intel Core i$Tier (Gen $gen)"
    } elseif ($n -match "Ryzen AI") {
        $family = "AMD Ryzen AI"; $gen = "Serie AI"
        $supported = $true; $reason = "Ryzen AI (2024+): en lista MS."
    } elseif ($n -match "Ryzen.*?([1-9])(\d{2})") {
        $serie = $matches[1]
        $family = "AMD Ryzen (Serie $serie" + "000)"
        $gen = "Serie $serie"
        $sNum = 0
        try { $sNum = [int]$serie } catch { $sNum = 0 }
        if ($sNum -ge 2) { $supported = $true; $reason = "Ryzen serie $serie >= 2000: en lista MS." }
        else { $supported = $false; $reason = "Ryzen serie 1000: fuera de lista MS (bypass si pasa resto)." }
    } elseif ($n -match "EPYC") {
        $family = "AMD EPYC"; $gen = "Verificar modelo"
        $supported = $false; $reason = "EPYC: verificar modelo exacto en lista MS (2da gen+). Se asume bypass viable."
    } elseif ($n -match "Xeon") {
        $family = "Intel Xeon"; $gen = "Verificar modelo"
        $supported = $false; $reason = "Xeon: verificar lista MS (W-2xxx+/Skylake-SP+). Se asume bypass viable si es 64-bit."
    } elseif ($n -match "Celeron|Pentium Gold|Pentium Silver|Pentium N|Celeron N|Celeron J") {
        $family = "Intel Celeron/Pentium (Apollo/Gemini+)"; $gen = "Verificar modelo"
        $supported = $false; $reason = "Celeron/Pentium modernos: algunos estan listados (N/J 4xxx+). Verificar lista MS."
    } elseif ($n -match "FX-|A10-|A12-|Athlon 3|Athlon 3000") {
        $family = "AMD FX/A/Athlon AM4"; $gen = "Bulldozer+"
        $supported = $false; $reason = "Fuera de lista MS pero con SSE4.2/POPCNT: bypass viable."
    } else {
        $family = "No clasificado"; $gen = "N/D"
        $supported = $false; $reason = "Modelo no clasificado: verificar lista MS manualmente."
    }

    $instrNote = ""
    if ($impossible) { $instrNote = "CPU en lista denegada (pre-SSE4.2/POPCNT): kernel 24H2+ no arranca." }
    else { $instrNote = "Heuristica: todo Core i / Ryzen / FX / EPYC / Xeon 64-bit trae SSE4.2+POPCNT. Confirmar dudosos con setup.exe /Compat ScanOnly." }

    return [PSCustomObject]@{
        Name=$CpuName; Family=$family; Generation=$gen
        Supported=$supported; Reason=$reason
        Impossible=$impossible; InstrNote=$instrNote
    }
}

$ReportDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$ComputerName = $env:COMPUTERNAME
$desktopInfo = Get-DesktopPathSafe
$desktopPath = $desktopInfo.Path
$oneDriveWarn = $desktopInfo.IsOneDrive

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Auditoria Windows 11 - $ComputerName" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

# --- 1. CPU ---
Write-Host "[1/8] CPU..." -ForegroundColor Yellow
$cpuRaw = $null
try { $cpuRaw = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1 } catch {}
$cpuName = "N/D"; $cpuCores = 0; $cpuThreads = 0; $cpuMhz = 0; $cpuArchOK = $false; $archStr = "N/D"
if ($cpuRaw) {
    $cpuName = $cpuRaw.Name
    $cpuCores = $cpuRaw.NumberOfCores
    $cpuThreads = $cpuRaw.NumberOfLogicalProcessors
    $cpuMhz = $cpuRaw.MaxClockSpeed
    $addrW = $cpuRaw.AddressWidth
    $archNum = $cpuRaw.Architecture
    # Architecture 9 = x64, 5 = ARM64, 0 = x86
    if ($addrW -eq 64 -or $archNum -eq 9 -or $archNum -eq 12) { $cpuArchOK = $true; $archStr = "x64" }
    elseif ($archNum -eq 5) { $cpuArchOK = $true; $archStr = "ARM64" }
    elseif ($archNum -eq 12) { $cpuArchOK = $true; $archStr = "ARM64" }
    else { $cpuArchOK = $false; $archStr = "x86/otro ($archNum)" }
    if ([Environment]::Is64BitOperatingSystem) { $archStr = "$archStr / OS 64-bit" } else { $archStr = "$archStr / OS 32-bit"; $cpuArchOK = $false }
} else {
    if ([Environment]::Is64BitOperatingSystem) { $archStr = "OS 64-bit (CPU no leido)"; $cpuArchOK = $true }
}
$cpuInfo = Get-CpuSupport -CpuName $cpuName
$cpuMhzGhz = 0
if ($cpuMhz -gt 0) { $cpuMhzGhz = [math]::Round($cpuMhz / 1000, 2) }
$cpuGhzOK = ($cpuMhz -ge 1000)
$coreOK = ($cpuCores -ge 2)

# --- 2. RAM ---
Write-Host "[2/8] RAM..." -ForegroundColor Yellow
$ramGB = 0
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $ramGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
} catch {}
$ramOK = ($ramGB -ge 4)

# --- 3. Disco sistema ---
Write-Host "[3/8] Disco..." -ForegroundColor Yellow
$sysDriveGB = 0; $sysFreeGB = 0; $physDiskGB = 0; $physModel = "N/D"
try {
    $c = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop
    if ($c -and $c.Size) { $sysDriveGB = [math]::Round($c.Size / 1GB, 2); $sysFreeGB = [math]::Round($c.FreeSpace / 1GB, 2) }
} catch {}
try {
    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        $pd = Get-PhysicalDisk -ErrorAction Stop | Sort-Object Size -Descending | Select-Object -First 1
        if ($pd -and $pd.Size) { $physDiskGB = [math]::Round($pd.Size / 1GB, 2); $physModel = $pd.FriendlyName }
    }
    if ($physDiskGB -eq 0) {
        $dd = Get-CimInstance Win32_DiskDrive -ErrorAction Stop | Sort-Object Size -Descending | Select-Object -First 1
        if ($dd -and $dd.Size) { $physDiskGB = [math]::Round($dd.Size / 1GB, 2); $physModel = $dd.Model }
    }
} catch {}
$refDiskGB = 0
if ($physDiskGB -gt 0) { $refDiskGB = $physDiskGB } else { $refDiskGB = $sysDriveGB }
$diskOK = ($refDiskGB -ge 64)

# --- 4. Firmware UEFI + GPT ---
Write-Host "[4/8] Firmware UEFI/GPT..." -ForegroundColor Yellow
$uefi = $false; $uefiDetail = "N/D"; $partStyle = "N/D"; $partDetail = ""
try {
    if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State") { $uefi = $true; $uefiDetail = "UEFI (clave SecureBoot\\State presente)" }
    else { $uefi = $false; $uefiDetail = "Probable Legacy/BIOS (sin clave SecureBoot\\State)" }
} catch { $uefiDetail = "No verificado: $($_.Exception.Message)" }
try {
    if (Get-Command Get-Disk -ErrorAction SilentlyContinue) {
        $sysDisk = Get-Disk -ErrorAction Stop | Where-Object { $_.IsBoot -eq $true -or $_.IsSystem -eq $true } | Select-Object -First 1
        if (-not $sysDisk) { $sysDisk = Get-Disk -ErrorAction Stop | Sort-Object Number | Select-Object -First 1 }
        if ($sysDisk) { $partStyle = "$($sysDisk.PartitionStyle)"; $partDetail = "Disco $($sysDisk.Number)" }
    } else {
        $partStyle = "No verificado"
        $partDetail = "Cmdlet Get-Disk no disponible"
    }
} catch { $partStyle = "No verificado"; $partDetail = "$($_.Exception.Message)" }
$gptOK = ($partStyle -eq "GPT")

# --- 5. Secure Boot ---
Write-Host "[5/8] Secure Boot..." -ForegroundColor Yellow
$sbState = "N/D"; $sbOn = $false; $sbDetail = ""
try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    if ($sb -eq $true) { $sbState = "Activado"; $sbOn = $true; $sbDetail = "Confirm-SecureBootUEFI = True" }
    else { $sbState = "Desactivado"; $sbOn = $false; $sbDetail = "Confirm-SecureBootUEFI = False (activable en BIOS/UEFI)" }
} catch {
    $msg = "$($_.Exception.Message)"
    if ($msg -match "not supported|no compatible|no se puede|Legacy|BIOS" -or $msg -match "Secure Boot is not supported") {
        $sbState = "No soportado (Legacy/BIOS)"; $sbOn = $false
        $sbDetail = "Equipo en modo Legacy o FW sin Secure Boot."
        $uefi = $false
        if ($uefiDetail -eq "N/D") { $uefiDetail = "Legacy (inferido por SecureBoot no soportado)" }
    } else {
        $sbState = "No verificado"; $sbOn = $false; $sbDetail = "$msg"
    }
}

# --- 6. TPM ---
Write-Host "[6/8] TPM..." -ForegroundColor Yellow
$tpmPresent = $false; $tpmReady = $false; $tpmEnabled = $false; $tpmActivated = $false
$tpmSpec = "N/D"; $tpmIs20 = $false; $tpmDetail = ""
try {
    if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
        $t = Get-Tpm -ErrorAction Stop
        $tpmPresent = [bool]$t.TpmPresent
        $tpmReady = [bool]$t.TpmReady
        $tpmEnabled = [bool]$t.TpmEnabled
        $tpmActivated = [bool]$t.TpmActivated
        try {
            $wtpm = Get-CimInstance -Namespace "root\CIMv2\Security\MicrosoftTpm" -ClassName Win32_Tpm -ErrorAction Stop | Select-Object -First 1
            if ($wtpm -and $wtpm.SpecVersion) {
                $specRaw = "$($wtpm.SpecVersion)"
                $tpmSpec = ($specRaw -split ",")[0].Trim()
                if ($tpmSpec -like "2.0*") { $tpmIs20 = $true }
            }
        } catch {}
        if ($tpmSpec -eq "N/D") {
            try {
                $man = Get-CimInstance -Namespace "root\CIMv2\Security\MicrosoftTpm" -ClassName Win32_Tpm -ErrorAction Stop
                if ($man) { $tpmDetail = "Get-Tpm OK; SpecVersion no expuesto (asumir por TpmReady)." }
            } catch { $tpmDetail = "Get-Tpm OK." }
        }
        if (-not $tpmPresent) { $tpmDetail = "Sin chip TPM o desactivado en BIOS/UEFI." }
        elseif ($tpmIs20 -and $tpmReady) { $tpmDetail = "TPM 2.0 listo." }
        elseif ($tpmPresent -and -not $tpmIs20 -and $tpmSpec -ne "N/D") { $tpmDetail = "TPM $($tpmSpec): fuera de requisito (pide 2.0)." }
        elseif ($tpmPresent -and -not $tpmReady) { $tpmDetail = "TPM presente pero no listo (revisar BIOS: Enable+Activate)." }
        else { $tpmDetail = "TPM presente; version sin confirmar (validar con WhyNotWin11 o BIOS)." }
    } else {
        $tpmDetail = "Cmdlet Get-Tpm no disponible en este SO."
    }
} catch { $tpmDetail = "No verificado: $($_.Exception.Message)" }

# --- 7. SO / pantalla ---
Write-Host "[7/8] SO y pantalla..." -ForegroundColor Yellow
$osName = "N/D"; $osBuild = "N/D"; $osArch = "N/D"
try {
    if ($null -eq $os) { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop }
    $osName = $os.Caption
    $osBuild = $os.BuildNumber
    if ([Environment]::Is64BitOperatingSystem) { $osArch = "64-bit" } else { $osArch = "32-bit" }
} catch {}
$gpuName = "N/D"; $resStr = "N/D"; $resOK = $false
try {
    $g = Get-CimInstance Win32_VideoController -ErrorAction Stop | Select-Object -First 1
    if ($g) {
        $gpuName = $g.Name
        if ($g.CurrentHorizontalResolution -and $g.CurrentVerticalResolution) {
            $resStr = "$($g.CurrentHorizontalResolution)x$($g.CurrentVerticalResolution)"
            if ($g.CurrentHorizontalResolution -ge 1280 -or $g.CurrentVerticalResolution -ge 720) { $resOK = $true }
        } else { $resStr = "N/D (sesion remota o driver basico)" }
    }
} catch {}

# --- 8. Veredicto ---
Write-Host "[8/8] Veredicto..." -ForegroundColor Yellow
$verdict = ""; $verdictClass = ""; $verdictWhy = @(); $nextSteps = @()

$failCPU = (-not $cpuInfo.Supported)
$failTPM = (-not ($tpmIs20 -and $tpmReady -and $tpmPresent))
$failSB = (-not $sbOn)
$failUEFI = (-not $uefi)
$failGPT = (-not $gptOK)
$failArch = (-not $cpuArchOK)

if ($cpuInfo.Impossible -or $failArch) {
    $verdict = "IMPOSIBLE"
    $verdictClass = "bad"
    if ($cpuInfo.Impossible) { $verdictWhy += "CPU sin SSE4.2/POPCNT ($cpuName): el kernel 24H2+ no arranca ni con bypass." }
    if ($failArch) { $verdictWhy += "Arquitectura $archStr: Windows 11 exige 64-bit." }
    $nextSteps += "No invertir en bypass: mantener Windows 10, migrar a Linux o cambiar equipo."
} elseif ((-not $failCPU) -and (-not $failTPM) -and (-not $failSB) -and $ramOK -and $diskOK -and (-not $failUEFI) -and (-not $failGPT) -and (-not $failArch)) {
    $verdict = "NATIVO"
    $verdictClass = "ok"
    $verdictWhy += "Cumple todo: CPU listado + TPM 2.0 + Secure Boot + UEFI/GPT + RAM/disco."
    $nextSteps += "Instalacion normal con ISO oficial o Windows Update. Sin bypass."
} else {
    $verdict = "BYPASS_VIABLE"
    $verdictClass = "warn"
    if ($failCPU) { $verdictWhy += "CPU fuera de lista MS pero con SSE4.2/POPCNT: $($cpuInfo.Reason)" }
    if ($failTPM) { $verdictWhy += "TPM: presente=$tpmPresent listo=$tpmReady spec=$tpmSpec (se evita con BypassTPMCheck)." }
    if ($failSB) { $verdictWhy += "Secure Boot: $sbState (se evita con BypassSecureBootCheck)." }
    if ($failUEFI) { $verdictWhy += "Firmware Legacy/BIOS: conviene pasar a UEFI para instalacion limpia." }
    if ($failGPT) { $verdictWhy += "Disco $partStyle ($partDetail): convertir con mbr2gpt antes de instalacion limpia UEFI." }
    if (-not $ramOK) { $verdictWhy += "RAM ${ramGB} GB < 4 GB: ampliar (requisito duro incluso con bypass)." }
    if (-not $diskOK) { $verdictWhy += "Disco ${refDiskGB} GB < 64 GB: ampliar o liberar (requisito duro)." }
    if (-not $cpuGhzOK) { $verdictWhy += "Reloj ${cpuMhzGhz} GHz < 1 GHz: verificar (raro, posible lectura WMI)." }
    if (-not $coreOK) { $verdictWhy += "Nucleos: $cpuCores (pide 2+)." }
    $nextSteps += "1) Respaldo. 2) Si MBR: mbr2gpt /convert /allowfullos. 3) USB con Rufus (quitar TPM/SecureBoot) o ISO + LabConfig. 4) Instalacion limpia; drivers del fabricante."
}

function New-Badge { param([bool]$Ok, [string]$TrueText="OK", [string]$FalseText="Falla") if ($Ok) { return "<span class='badge ok'>$TrueText</span>" } else { return "<span class='badge bad'>$FalseText</span>" } }

$cpuBadge = if ($cpuInfo.Impossible) { "<span class='badge bad'>IMPOSIBLE</span>" } elseif ($cpuInfo.Supported) { "<span class='badge ok'>SOPORTADO</span>" } else { "<span class='badge warn'>BYPASS</span>" }
$ramBadge = if ($ramOK) { "<span class='badge ok'>OK</span>" } else { "<span class='badge bad'>MENOS DE 4 GB</span>" }
$diskBadge = if ($diskOK) { "<span class='badge ok'>OK</span>" } else { "<span class='badge bad'>MENOS DE 64 GB</span>" }
$sbBadge = if ($sbOn) { "<span class='badge ok'>ACTIVO</span>" } else { "<span class='badge warn'>$sbState</span>" }
$tpmBadge = if ($tpmIs20 -and $tpmReady) { "<span class='badge ok'>TPM 2.0 LISTO</span>" } elseif ($tpmPresent) { "<span class='badge warn'>TPM PRESENTE ($tpmSpec)</span>" } else { "<span class='badge bad'>SIN TPM</span>" }
$fwBadge = if ($uefi -and $gptOK) { "<span class='badge ok'>UEFI + GPT</span>" } else { "<span class='badge warn'>REVISAR</span>" }

# Consola
Write-Host ""
if ($verdict -eq "NATIVO") { Write-Host "VEREDICTO: NATIVO - instalacion normal." -ForegroundColor Green }
elseif ($verdict -eq "BYPASS_VIABLE") { Write-Host "VEREDICTO: BYPASS_VIABLE - instalacion con LabConfig." -ForegroundColor Yellow }
else { Write-Host "VEREDICTO: IMPOSIBLE - sin SSE4.2/POPCNT o 32-bit." -ForegroundColor Red }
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
    if ($verdict -eq "NATIVO") { exit 0 } elseif ($verdict -eq "BYPASS_VIABLE") { exit 1 } else { exit 2 }
    return
}

# --- HTML ---
$whyRows = ""
if ($verdictWhy.Count -gt 0) { foreach ($w in $verdictWhy) { $whyRows += "<tr><td>$(ConvertTo-HtmlEscaped $w)</td></tr>" } }
else { $whyRows = "<tr><td class='text-ok'>Sin observaciones.</td></tr>" }
$stepRows = ""
foreach ($s in $nextSteps) { $stepRows += "<tr><td>$(ConvertTo-HtmlEscaped $s)</td></tr>" }

$cpuNameEsc = ConvertTo-HtmlEscaped $cpuName
$cpuFamEsc = ConvertTo-HtmlEscaped $cpuInfo.Family
$cpuReasonEsc = ConvertTo-HtmlEscaped $cpuInfo.Reason
$cpuInstrEsc = ConvertTo-HtmlEscaped $cpuInfo.InstrNote
$tpmDetailEsc = ConvertTo-HtmlEscaped $tpmDetail
$sbDetailEsc = ConvertTo-HtmlEscaped $sbDetail
$uefiDetailEsc = ConvertTo-HtmlEscaped $uefiDetail
$partDetailEsc = ConvertTo-HtmlEscaped $partDetail
$osNameEsc = ConvertTo-HtmlEscaped $osName
$gpuEsc = ConvertTo-HtmlEscaped $gpuName
$physEsc = ConvertTo-HtmlEscaped $physModel
$computerEsc = ConvertTo-HtmlEscaped $ComputerName
$verdictWhyCount = $verdictWhy.Count

if ($OutputPath) { $OutputFile = $OutputPath } else { $OutputFile = Join-Path $desktopPath ("Auditoria_Win11_${ComputerName}_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + ".html") }

$htmlContent = @"
<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><meta http-equiv="Content-Type" content="text/html; charset=UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Compatibilidad Win11 - $computerEsc</title>
<style>
:root{--bg:#0f172a;--card-bg:#1e293b;--card-border:#334155;--text-main:#f8fafc;--text-muted:#94a3b8;--accent-blue:#38bdf8;--ok:#22c55e;--warn:#eab308;--bad:#ef4444}
*{box-sizing:border-box;margin:0;padding:0;font-family:'Segoe UI',Tahoma,sans-serif}
body{background:var(--bg);color:var(--text-main);padding:24px;line-height:1.5}
.header{display:flex;justify-content:space-between;align-items:center;border-bottom:2px solid var(--card-border);padding-bottom:16px;margin-bottom:24px;flex-wrap:wrap;gap:12px}
.header h1{font-size:20px;color:var(--accent-blue)}
.header p{color:var(--text-muted);font-size:13px}
.grid-summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px;margin-bottom:24px}
.summary-card{background:var(--card-bg);border:1px solid var(--card-border);border-radius:8px;padding:16px}
.summary-card span.label{font-size:11px;color:var(--text-muted);text-transform:uppercase;display:block;margin-bottom:4px}
.summary-card div.val{font-size:16px;font-weight:bold}
.card{background:var(--card-bg);border:1px solid var(--card-border);border-radius:8px;padding:20px;margin-bottom:24px}
.card h3{color:var(--accent-blue);margin-bottom:12px;font-size:16px;border-bottom:1px solid var(--card-border);padding-bottom:8px}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
th{text-align:left;background:rgba(15,23,42,0.8);color:var(--text-muted);padding:8px;border-bottom:1px solid var(--card-border)}
td{padding:8px;border-bottom:1px solid var(--card-border)}
tr.row-bad{background:rgba(239,68,68,0.08)}
.badge{display:inline-block;padding:3px 9px;border-radius:12px;font-size:11px;font-weight:bold}
.badge.ok{background:rgba(34,197,94,0.2);color:var(--ok);border:1px solid var(--ok)}
.badge.warn{background:rgba(234,179,8,0.2);color:var(--warn);border:1px solid var(--warn)}
.badge.bad{background:rgba(239,68,68,0.2);color:var(--bad);border:1px solid var(--bad)}
.text-ok{color:var(--ok)}.text-muted{color:var(--text-muted)}
pre{background:rgba(15,23,42,0.8);border:1px solid var(--card-border);border-radius:6px;padding:12px;font-size:12px;overflow-x:auto;margin-top:10px;white-space:pre-wrap}
code{color:var(--accent-blue)}
.footer{text-align:center;color:var(--text-muted);font-size:11px;margin-top:30px}
</style></head>
<body>
<div class="header"><div><h1>Auditoria Windows 11</h1><p>Equipo: <strong>$computerEsc</strong> | $ReportDate</p></div><div><span class="badge $verdictClass">$verdict</span></div></div>
$(if($oneDriveWarn){"<div class='card' style='border-color:var(--warn)'><h3 style='color:var(--warn)'>Aviso OneDrive</h3><p class='text-muted'>Reporte en OneDrive sincronizado: contiene hostname y hardware (LOPDP: verifica retencion).</p></div>"})
<div class="grid-summary">
<div class="summary-card"><span class="label">Veredicto</span><div class="val"><span class="badge $verdictClass">$verdict</span></div><p style="font-size:11px;color:var(--text-muted)">$verdictWhyCount motivo(s)</p></div>
<div class="summary-card"><span class="label">CPU</span><div class="val" style="font-size:13px;">$cpuNameEsc</div><p style="margin-top:6px;">$cpuBadge</p><p style="font-size:11px;color:var(--text-muted)">$cpuFamEsc</p></div>
<div class="summary-card"><span class="label">TPM / Secure Boot</span><div class="val">$tpmBadge $sbBadge</div><p style="font-size:11px;color:var(--text-muted)">TPM spec $tpmSpec | $sbState</p></div>
<div class="summary-card"><span class="label">RAM / Disco / FW</span><div class="val">$ramGB GB / $refDiskGB GB</div><p style="margin-top:6px;">$fwBadge</p><p style="font-size:11px;color:var(--text-muted)">$partStyle | $uefiDetailEsc</p></div>
</div>
<div class="card"><h3>1. CPU (requisito + barrera SSE4.2/POPCNT)</h3><table><tbody>
<tr><td>Modelo</td><td><strong>$cpuNameEsc</strong></td><td>$cpuBadge</td></tr>
<tr><td>Familia / Generacion</td><td>$cpuFamEsc / $(ConvertTo-HtmlEscaped $cpuInfo.Generation)</td><td class="text-muted">Nucleos: $cpuCores | Hilos: $cpuThreads | $cpuMhzGhz GHz | $archStr</td></tr>
<tr><td>Lista Microsoft</td><td colspan="2">$cpuReasonEsc</td></tr>
<tr><td>SSE4.2 + POPCNT</td><td colspan="2">$cpuInstrEsc</td></tr>
</tbody></table></div>
<div class="card"><h3>2. TPM</h3><table><tbody>
<tr><td>Presente / Listo / Habilitado / Activado</td><td>$tpmPresent / $tpmReady / $tpmEnabled / $tpmActivated</td><td>$tpmBadge</td></tr>
<tr><td>SpecVersion</td><td>$tpmSpec</td><td class="text-muted">$tpmDetailEsc</td></tr>
</tbody></table><p class="text-muted" style="font-size:12px;margin-top:8px;">Fuente: Get-Tpm + Win32_Tpm (root\CIMv2\Security\MicrosoftTpm). Sin Admin sale No verificado.</p></div>
<div class="card"><h3>3. Secure Boot + Firmware</h3><table><tbody>
<tr><td>Secure Boot</td><td>$sbState</td><td>$sbBadge</td></tr>
<tr><td>Detalle</td><td colspan="2">$sbDetailEsc</td></tr>
<tr><td>Firmware</td><td>$uefiDetailEsc</td><td>$(if($uefi){"<span class='badge ok'>UEFI</span>"}else{"<span class='badge warn'>LEGACY/BIOS</span>"})</td></tr>
<tr><td>Particion disco sistema</td><td>$partStyle ($partDetailEsc)</td><td>$(if($gptOK){"<span class='badge ok'>GPT</span>"}else{"<span class='badge warn'>CONVERTIR</span>"})</td></tr>
</tbody></table></div>
<div class="card"><h3>4. RAM y almacenamiento</h3><table><tbody>
<tr><td>RAM total</td><td>$ramGB GB (pide 4+)</td><td>$ramBadge</td></tr>
<tr><td>Disco referencia</td><td>$refDiskGB GB (pide 64+)</td><td>$diskBadge</td></tr>
<tr><td>Unidad C:</td><td>$sysDriveGB GB total / $sysFreeGB GB libre</td><td class="text-muted">$physEsc</td></tr>
</tbody></table></div>
<div class="card"><h3>5. SO / Arquitectura / Pantalla</h3><table><tbody>
<tr><td>Sistema</td><td>$osNameEsc (Build $osBuild)</td><td>$osArch</td></tr>
<tr><td>GPU</td><td>$gpuEsc</td><td class="text-muted">Win11 pide DX12/WDDM 2.0: confirmar con dxdiag</td></tr>
<tr><td>Resolucion</td><td>$resStr (pide 720p+)</td><td>$(if($resOK){"<span class='badge ok'>OK</span>"}else{"<span class='badge warn'>VERIFICAR</span>"})</td></tr>
</tbody></table></div>
<div class="card"><h3>6. Veredicto y motivos ($verdictWhyCount)</h3><table><tbody>$whyRows</tbody></table></div>
<div class="card"><h3>7. Pasos recomendados</h3><table><tbody>$stepRows</tbody></table>
<pre>REM Auditora rapida previa (en el Windows actual):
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
<p class="text-muted" style="font-size:12px;margin-top:8px;">Nota: con bypass aparece marca de agua "no cumple requisitos". Los saltos grandes de version (24H2-&gt;26H1) a veces exigen reinstalar con ISO. Sin TPM 2.0 no hay BitLocker automatico.</p></div>
<div class="footer">WindowsDiagnosis $ReportDate | Host $computerEsc | Veredicto $verdict</div>
</body></html>
"@

try { [System.IO.File]::WriteAllText($OutputFile, $htmlContent, [System.Text.Encoding]::UTF8) } catch {
    if ($PSVersionTable.PSVersion.Major -ge 6) { $htmlContent | Out-File -FilePath $OutputFile -Encoding utf8BOM -Force }
    else { $htmlContent | Out-File -FilePath $OutputFile -Encoding utf8 -Force }
}
Write-Host ""
Write-Host "Reporte generado: $OutputFile" -ForegroundColor Green
if ($oneDriveWarn) { Write-Host "ADVERTENCIA: destino en OneDrive." -ForegroundColor Yellow }
try {
    $h = (Get-FileHash -Path $OutputFile -Algorithm SHA256 -ErrorAction Stop).Hash
    Write-Host "SHA256: $h" -ForegroundColor Gray
    Add-Content -Path $OutputFile -Value "<!-- SHA256:$h UTC:$((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))Z -->" -ErrorAction SilentlyContinue
} catch {}
if (-not $NoOpen) { try { Start-Process $OutputFile -ErrorAction Stop } catch { Write-Host "Abre manual: $OutputFile" -ForegroundColor Yellow } }

if ($verdict -eq "NATIVO") { exit 0 } elseif ($verdict -eq "BYPASS_VIABLE") { exit 1 } else { exit 2 }
