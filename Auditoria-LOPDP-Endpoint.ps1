<#
.SYNOPSIS
    Evidencia tecnica de seguridad de un endpoint Windows, con referencia a la LOPDP de Ecuador.
.DESCRIPTION
    Revisa medidas tecnicas habituales de seguridad (cifrado, puertos, firewall, antivirus,
    administradores, bloqueo de pantalla, cuentas, LAPS/NLA/SMBv1/compartidas, acceso remoto,
    registros y NTP, fin de soporte, Defender avanzado, SecureBoot/TPM) y genera un reporte HTML.

    Referencia legal: Ley Organica de Proteccion de Datos Personales (LOPDP, R.O. 5to Supl. 459,
    26-may-2021), Art. 10 lit. j (principio de seguridad) y Art. 37 (seguridad de datos personales).
    La LOPDP no prescribe controles tecnicos concretos: los resultados son medidas tecnicas
    orientativas que contribuyen a esos articulos, NO una certificacion de cumplimiento legal.

    El reporte contiene datos personales (hostname, nombres de cuentas locales y administradores).
    -MaskAccounts enmascara los nombres de cuenta. -NoElevate evita la pregunta de reabrir como administrador.
.NOTES
    Ejecutar: powershell -ExecutionPolicy Bypass -File .\Auditoria-LOPDP-Endpoint.ps1
    Si viene de USB/otra PC: Unblock-File -Path .\Auditoria-LOPDP-Endpoint.ps1
#>

#Requires -Version 5.1

param(
    [string]$OutputPath = "",
    [switch]$NoOpen,
    [switch]$MaskAccounts,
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

if (Request-Elevation -BoundParams $PSBoundParameters -ScriptBody $MyInvocation.MyCommand.ScriptBlock -Name "Auditoria-LOPDP-Endpoint" -Needs "BitLocker, Firewall, administradores locales, politicas de bloqueo, registros de auditoria, puntos de restauracion, copias de seguridad") { return }

$ErrorActionPreference = "SilentlyContinue"

function ConvertTo-HtmlEscaped {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}
function New-Table {
    param([string[]]$Head, [string]$Rows)
    $thead = "<thead><tr>" + (($Head | ForEach-Object { "<th>$_</th>" }) -join "") + "</tr></thead>"
    return "<div class=`"tbl`"><table>$thead<tbody>$Rows</tbody></table></div>"
}
function New-Badge { param([string]$Class, [string]$Text) return "<span class=`"badge $Class`">$Text</span>" }
function New-Row {
    # Fila de 3 columnas Item / Valor / Estado (valores ya escapados)
    param([string]$Item, [string]$Value, [bool]$Ok, [string]$BadClass = "warn", [string]$OkText = "OK", [string]$BadText = "Revisar")
    if ($Ok) { $b = New-Badge "ok" $OkText } else { $b = New-Badge $BadClass $BadText }
    return "<tr><td>$Item</td><td>$Value</td><td>$b</td></tr>"
}
function New-MsgRow { param([int]$Cols, [string]$Text, [string]$Class = "text-muted") return "<tr><td colspan=`"$Cols`" class=`"$Class`">$Text</td></tr>" }
function Get-ErrText { param($Err) return (ConvertTo-HtmlEscaped $Err.Exception.Message) }
function Get-RegValue { param([string]$Path, [string]$Name) try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null } }
function Protect-Name {
    # Minimizacion: con -MaskAccounts solo se muestra la inicial de la cuenta
    param([string]$Name)
    if (-not $MaskAccounts -or -not $Name) { return $Name }
    $short = ($Name -split '\\')[-1]
    $prefix = if ($Name -like '*\*') { ($Name -split '\\')[0] + '\' } else { "" }
    return $prefix + $short.Substring(0,1) + "***"
}

$ReportDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$ComputerName = $env:COMPUTERNAME
$desktopPath = [Environment]::GetFolderPath("Desktop")
if (-not $desktopPath -or -not (Test-Path $desktopPath)) { $desktopPath = "$env:USERPROFILE\Desktop" }
if ($OutputPath) { $OutputFile = $OutputPath } else { $OutputFile = Join-Path $desktopPath ("Auditoria_LOPDP_${ComputerName}_" + (Get-Date -Format 'yyyyMMdd_HHmmss') + ".html") }
$oneDriveWarn = ($OutputFile -like "*OneDrive*")

$isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Auditoria tecnica de endpoint (ref. LOPDP) - $ComputerName" -ForegroundColor Cyan
if (-not $isElevated) { Write-Host " ADVERTENCIA: sin Administrador. BitLocker/Firewall/Admins/copias (VSS, wbadmin) saldran como 'no verificado'." -ForegroundColor Yellow }
Write-Host " Aviso: el reporte incluira datos personales (hostname, nombres de cuentas). Usa -MaskAccounts para enmascarar cuentas." -ForegroundColor Yellow
Write-Host "==================================================" -ForegroundColor Cyan

# 1. CIFRADO DE DISCO (BitLocker)
Write-Host "[1/11] Verificando cifrado de disco (BitLocker)..." -ForegroundColor Yellow
$bitlockerRows = ""; $bitlockerBad = 0; $bitlockerTotal = 0
try {
    $vols = @()
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        $vols = @(Get-BitLockerVolume -ErrorAction Stop)
    } else {
        # Fallback CIM para ediciones sin modulo BitLocker
        foreach ($c in (Get-CimInstance -Namespace "root\CIMv2\Security\MicrosoftVolumeEncryption" -ClassName Win32_EncryptableVolume -ErrorAction Stop)) {
            $vols += [PSCustomObject]@{
                MountPoint = $c.DriveLetter
                ProtectionStatus = switch ($c.ProtectionStatus) { 1 { "On" } 0 { "Off" } default { "Unknown" } }
                EncryptionPercentage = $null
                KeyProtector = @()
            }
        }
    }
    if ($vols.Count -gt 0) {
        $bitlockerTotal = $vols.Count
        foreach ($v in $vols) {
            $protText = "$($v.ProtectionStatus)"
            $isProtected = ($protText -eq "On" -or $protText -eq "ProtectionOn")
            if (-not $isProtected) { $bitlockerBad++ }
            $pct = if ($null -ne $v.EncryptionPercentage) { "$($v.EncryptionPercentage)%" } else { "N/D" }
            $kp = "N/D"
            if ($v.KeyProtector -and @($v.KeyProtector).Count -gt 0) { $kp = ($v.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ", " }
            $badge = if ($isProtected) { "ok" } else { "bad" }
            $bitlockerRows += "<tr><td><strong>$(ConvertTo-HtmlEscaped $v.MountPoint)</strong></td><td>$(New-Badge $badge (ConvertTo-HtmlEscaped $protText))</td><td>$pct</td><td>$(ConvertTo-HtmlEscaped $kp)</td></tr>"
        }
        $bitlockerSummary = if ($bitlockerBad -gt 0) { New-Badge "bad" "$bitlockerBad de $bitlockerTotal unidad(es) SIN cifrado" } else { New-Badge "ok" "$bitlockerTotal unidad(es) protegida(s)" }
    } else {
        $bitlockerRows = New-MsgRow 4 "No se detectaron volumenes BitLocker (posible edicion Home o sin permisos)."
        $bitlockerSummary = New-Badge "warn" "Sin datos"
    }
} catch {
    $bitlockerRows = New-MsgRow 4 "No se pudo consultar BitLocker (requiere Admin o no soportado): $(Get-ErrText $_)"
    $bitlockerSummary = New-Badge "warn" "No verificado"
    if ($isElevated) { $bitlockerBad = 1 }
}

# 2. PUERTOS EN ESCUCHA (cruzado con estado del firewall)
Write-Host "[2/11] Auditando puertos en escucha (RDP/SMB/RPC...)" -ForegroundColor Yellow
$riskNames = @{ 3389="RDP"; 445="SMB"; 135="RPC"; 21="FTP"; 22="SSH"; 23="Telnet"; 80="HTTP"; 443="HTTPS"; 5985="WinRM-HTTP"; 5986="WinRM-HTTPS" }
$portsFirewallSensitive = @(445,135)
$portsWarnOnly = @(80,443,5985,5986)
$listenRows = ""; $listenBad = 0; $listenWarn = 0
$fwProfiles = $null; $fwError = $null; $fwBlockingAll = $false
try {
    $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop)
    $fwBlockingAll = $true
    foreach ($fp in $fwProfiles) {
        $isOn = ($fp.Enabled -eq $true -or "$($fp.Enabled)" -eq "1" -or "$($fp.Enabled)" -eq "True")
        if (-not $isOn -or "$($fp.DefaultInboundAction)" -notmatch '^(Block|1)$') { $fwBlockingAll = $false }
    }
} catch { $fwError = $_ }
$noExposure = New-MsgRow 4 "Ningun puerto critico (3389/445/135...) expuesto en 0.0.0.0/:: (correcto)." "text-ok"
try {
    $listens = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { ($_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::') -and $riskNames.ContainsKey([int]$_.LocalPort) })
    foreach ($ln in $listens) {
        $port = [int]$ln.LocalPort
        $proc = try { (Get-Process -Id $ln.OwningProcess -ErrorAction Stop).ProcessName } catch { "PID" }
        $cells = "<td>$(ConvertTo-HtmlEscaped $ln.LocalAddress)</td><td>{0} $($riskNames[$port])</td><td>$(ConvertTo-HtmlEscaped $proc) ($($ln.OwningProcess))</td>"
        if ($portsWarnOnly -contains $port) {
            $listenWarn++
            $listenRows += "<tr class=`"row-bad`">" + ($cells -f (New-Badge "warn" $port)) + "<td>Escucha en todas las interfaces. Normal si hay PSRemoting/GPO (5985/5986) o web local (80/443). Verificar regla de Firewall.</td></tr>"
        } elseif ($portsFirewallSensitive -contains $port -and $fwBlockingAll) {
            $listenWarn++
            $listenRows += "<tr>" + ($cells -f (New-Badge "warn" $port)) + "<td>Escucha en todas las interfaces pero el Firewall bloquea entrante por defecto: exposicion mitigada. Revisar reglas si se comparte.</td></tr>"
        } else {
            $listenBad++
            $listenRows += "<tr class=`"row-bad`">" + ($cells -f (New-Badge "bad" $port)) + "<td>Expuesto a toda la red local: cerrar o restringir por Firewall/VPN.</td></tr>"
        }
    }
    if (-not $listenRows) { $listenRows = $noExposure }
} catch {
    $found = @(netstat -ano 2>&1 | Select-String "LISTENING" | Where-Object { $l = $_.Line; @($riskNames.Keys | Where-Object { $l -match ":$_\s" }).Count -gt 0 })
    if ($found.Count -gt 0) {
        $listenWarn = $found.Count
        foreach ($f in ($found | Select-Object -First 20)) { $listenRows += "<tr class=`"row-bad`"><td colspan=`"4`">$(ConvertTo-HtmlEscaped $f.Line.Trim()) $(New-Badge "warn" "Revisar + Firewall")</td></tr>" }
    } else { $listenRows = New-MsgRow 4 "netstat no reporta puertos criticos en escucha." "text-ok" }
}
$listenSummary = if ($listenBad -gt 0) { (New-Badge "bad" "$listenBad puerto(s) critico(s)") + $(if ($listenWarn -gt 0) { " " + (New-Badge "warn" "$listenWarn mitigado(s)/a revisar") }) } elseif ($listenWarn -gt 0) { New-Badge "warn" "$listenWarn puerto(s) a revisar" } else { New-Badge "ok" "Sin exposicion critica" }

# 3. FIREWALL DE WINDOWS
Write-Host "[3/11] Verificando Firewall de Windows..." -ForegroundColor Yellow
$fwRows = ""; $fwBad = 0
if ($fwError) {
    $fwRows = New-MsgRow 3 "No se pudo consultar Firewall (requiere Admin): $(Get-ErrText $fwError)"
    if ($isElevated) { $fwBad = 1 }
} else {
    foreach ($fw in $fwProfiles) {
        $isOn = ($fw.Enabled -eq $true -or "$($fw.Enabled)" -eq "1" -or "$($fw.Enabled)" -eq "True")
        if (-not $isOn) { $fwBad++ }
        $fwRows += New-Row (ConvertTo-HtmlEscaped $fw.Name) (ConvertTo-HtmlEscaped "$($fw.DefaultInboundAction)") $isOn "bad" "Activo" "DESACTIVADO"
    }
    if (-not $fwRows) { $fwRows = New-MsgRow 3 "Sin perfiles de firewall detectados." }
}
$fwSummary = if ($fwBad -gt 0) { New-Badge "bad" "$fwBad perfil(es) desactivado(s)" } elseif ($fwError) { New-Badge "warn" "No verificado" } else { New-Badge "ok" "Todos los perfiles activos" }

# 4. ANTIVIRUS / DEFENDER
Write-Host "[4/11] Verificando Antivirus/Defender..." -ForegroundColor Yellow
$avRows = ""; $avBad = 0
try {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $checks = [ordered]@{
            "Servicio Antimalware (AMService)" = $mp.AMServiceEnabled
            "Antivirus habilitado" = $mp.AntivirusEnabled
            "Proteccion en tiempo real" = $mp.RealTimeProtectionEnabled
            "Monitor de comportamiento" = $mp.BehaviorMonitorEnabled
        }
        foreach ($label in $checks.Keys) {
            $isOn = ($checks[$label] -eq $true)
            if (-not $isOn) { $avBad++ }
            $avRows += New-Row $label "$($checks[$label])" $isOn "bad" "Activo" "DESACTIVADO"
        }
        $sigDate = "N/D"; $sigAge = $null
        if ($mp.AntivirusSignatureLastUpdated) { $sigDate = $mp.AntivirusSignatureLastUpdated.ToString("yyyy-MM-dd HH:mm"); $sigAge = ((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays }
        $sigBadge = if ($null -ne $sigAge -and $sigAge -gt 7) { "bad" } elseif ($sigAge -gt 3) { "warn" } else { "ok" }
        if ($sigBadge -eq "bad") { $avBad++ }
        $avRows += "<tr><td>Firmas actualizadas</td><td>$sigDate</td><td>$(New-Badge $sigBadge 'Riesgo alto si &gt;7 dias')</td></tr>"
        $avSummary = if ($avBad -eq 0) { New-Badge "ok" "Proteccion activa y firmas vigentes" } else { New-Badge "bad" "$avBad hallazgo(s)" }
    } else {
        $avProducts = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop)
        foreach ($av in $avProducts) {
            $isOk = (@(266240,397312,397344) -contains $av.productState)
            if (-not $isOk) { $avBad++ }
            $avRows += New-Row (ConvertTo-HtmlEscaped $av.displayName) ("productState 0x{0:X}" -f $av.productState) $isOk "bad"
        }
        if ($avProducts.Count -gt 0) {
            $avSummary = if ($avBad -gt 0) { New-Badge "bad" "$avBad producto(s) con estado no optimo" } else { New-Badge "ok" "AV activo (SecurityCenter2)" }
        } else {
            $avRows = New-MsgRow 3 "No se detecto AV via Get-MpComputerStatus ni SecurityCenter2 (posible EDR de terceros)."
            $avSummary = New-Badge "warn" "No verificado (EDR terceros?)"
        }
    }
} catch {
    $avRows = New-MsgRow 3 "No se pudo consultar AV: $(Get-ErrText $_)"
    $avSummary = New-Badge "warn" "No verificado"
}

# 5. ADMINISTRADORES LOCALES (menor privilegio)
Write-Host "[5/11] Auditando cuentas con privilegios de Administrador local..." -ForegroundColor Yellow
$adminRows = ""; $adminCount = 0
try {
    # SID S-1-5-32-544 = Administradores, independiente del idioma
    $members = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop)
    # Solo los principals locales cuentan para el umbral (no penaliza Domain Admins)
    $adminCount = @($members | Where-Object { "$($_.PrincipalSource)" -eq "Local" }).Count
    if ($adminCount -eq 0) { $adminCount = $members.Count }
    foreach ($m in $members) {
        $src = "$($m.PrincipalSource)"
        $isDomain = ($src -and $src -ne "Local")
        $isBuiltIn = ($m.Name -like "*Administrator*" -or $m.Name -like "*Administrador*")
        if ($isDomain) { $b = New-Badge "warn" "Dominio (no cuenta para umbral)" }
        elseif ($isBuiltIn) { $b = New-Badge "ok" "Integrada" }
        elseif ($adminCount -gt 3) { $b = New-Badge "bad" "Exceso local" }
        else { $b = New-Badge "warn" "Revisar" }
        $adminRows += "<tr><td>$(ConvertTo-HtmlEscaped (Protect-Name $m.Name))</td><td>$(ConvertTo-HtmlEscaped $m.ObjectClass)</td><td>$(ConvertTo-HtmlEscaped $src)</td><td>$b</td></tr>"
    }
    if (-not $adminRows) { $adminRows = New-MsgRow 4 "No se encontraron miembros (inusual)." }
} catch {
    # Fallback sin modulo LocalAccounts
    $out = net localgroup Administradores 2>&1
    if ($LASTEXITCODE -ne 0) { $out = net localgroup Administrators 2>&1 }
    $users = @($out | Where-Object { "$_" -match "\S" -and "$_" -notmatch "---|comando se complet|The command|Alias|Nombre|Comentario|Miembros|Comment|Members" } | Select-Object -Last 10)
    foreach ($u in $users) {
        $adminRows += "<tr><td>$(ConvertTo-HtmlEscaped (Protect-Name ("$u".Trim())))</td><td>N/D</td><td>net localgroup</td><td>$(New-Badge 'warn' 'Revisar')</td></tr>"; $adminCount++
    }
    if (-not $adminRows) { $adminRows = New-MsgRow 4 "No se pudo enumerar administradores (requiere Admin): $(Get-ErrText $_)" }
}
$adminBad = [int]($adminCount -gt 3)
$adminSummary = if ($adminCount -eq 0) { New-Badge "warn" "Sin datos" } elseif ($adminCount -le 2) { New-Badge "ok" "$adminCount cuenta(s) admin" } elseif ($adminCount -eq 3) { New-Badge "warn" "$adminCount cuentas - revisar" } else { New-Badge "bad" "$adminCount cuentas - exceso de privilegios" }

# 6. BLOQUEO DE PANTALLA POR INACTIVIDAD
Write-Host "[6/11] Verificando bloqueo de pantalla por inactividad..." -ForegroundColor Yellow
$screenRows = ""; $screenBad = 0; $screenWarn = 0
$desk = "HKCU:\Control Panel\Desktop"; $deskGpo = "HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
$ss = @{}
foreach ($n in @("ScreenSaveActive","ScreenSaverIsSecure","ScreenSaveTimeOut")) {
    $ss[$n] = Get-RegValue $deskGpo $n
    if ($null -eq $ss[$n]) { $ss[$n] = Get-RegValue $desk $n }
}
$inactivity = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "InactivityTimeoutSecs"
$timeoutOk = $false; try { $timeoutOk = ([int]$ss.ScreenSaveTimeOut -gt 0 -and [int]$ss.ScreenSaveTimeOut -le 900) } catch {}
$screenChecks = @(
    @("ScreenSaveActive (protector)", "$($ss.ScreenSaveActive)", "1", ("$($ss.ScreenSaveActive)" -eq "1")),
    @("ScreenSaverIsSecure (bloqueo)", "$($ss.ScreenSaverIsSecure)", "1", ("$($ss.ScreenSaverIsSecure)" -eq "1")),
    @("ScreenSaveTimeOut (seg)", "$($ss.ScreenSaveTimeOut)", "&lt;=900 (15 min)", $timeoutOk),
    @("InactivityTimeoutSecs (GPO)", $(if ($null -ne $inactivity) { "$inactivity" } else { "No configurado" }), "&lt;=900 o no requerido si protector OK", ($null -eq $inactivity -or [int]$inactivity -le 900))
)
foreach ($c in $screenChecks) {
    if (-not $c[3]) { if ($c[0] -like "Inactivity*") { $screenWarn++ } else { $screenBad++ } }
    $b = if ($c[3]) { New-Badge "ok" "OK" } else { New-Badge "bad" "Revisar" }
    $screenRows += "<tr><td>$($c[0])</td><td>$(ConvertTo-HtmlEscaped $c[1])</td><td>$($c[2])</td><td>$b</td></tr>"
}
if ($screenBad -eq 0 -and $screenWarn -eq 0) { $screenRows += New-MsgRow 4 "Bloqueo por inactividad configurado." "text-ok" }
$screenSummary = if ($screenBad -gt 0) { New-Badge "bad" "$screenBad fallo(s)" } elseif ($screenWarn -gt 0) { New-Badge "warn" "$screenWarn aviso(s)" } else { New-Badge "ok" "OK" }

# 7. SALUD DE CUENTAS LOCALES
Write-Host "[7/11] Verificando salud de cuentas locales..." -ForegroundColor Yellow
$acctRows = ""; $acctBad = 0; $acctWarn = 0
try {
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        $localUsers = @(Get-LocalUser -ErrorAction Stop)
    } else {
        $localUsers = @(net user 2>&1 | Where-Object { "$_" -match "\S" -and "$_" -notmatch "comando se complet|The command|---" } | ForEach-Object { [PSCustomObject]@{ Name="$_".Trim(); Enabled=$null; PasswordRequired=$null; PasswordLastSet=$null } })
    }
    foreach ($u in $localUsers) {
        $pwdReq = $u.PasswordRequired; $pwdLast = $u.PasswordLastSet
        $isGuest = ($u.Name -like "*Guest*" -or $u.Name -like "*Invitado*")
        if ($isGuest -and $u.Enabled -ne $false) { $b = New-Badge "bad" "Invitado habilitado - deshabilitar"; $acctBad++ }
        elseif ($pwdReq -eq $false) { $b = New-Badge "bad" "Sin contrasena requerida"; $acctBad++ }
        elseif ($pwdLast -and ((Get-Date) - $pwdLast).TotalDays -gt 90) { $b = New-Badge "warn" "Contrasena &gt;90 dias"; $acctWarn++ }
        elseif ($u.Enabled -eq $false) { $b = New-Badge "warn" "Deshabilitada" }
        else { $b = New-Badge "ok" "OK" }
        $enText = if ($u.Enabled -eq $true) { "Habilitada" } elseif ($u.Enabled -eq $false) { "Deshabilitada" } else { "N/D" }
        $pwdReqText = if ($null -eq $pwdReq) { "N/D" } elseif ($pwdReq) { "Si" } else { "No" }
        $lastText = if ($pwdLast) { $pwdLast.ToString("yyyy-MM-dd") } else { "N/D" }
        $acctRows += "<tr><td>$(ConvertTo-HtmlEscaped (Protect-Name $u.Name))</td><td>$enText</td><td>$pwdReqText</td><td>$lastText</td><td>$b</td></tr>"
    }
    $na = net accounts 2>&1 | Out-String
    if ($na -match "Duraci.n m.xima de la contrase.a[^\d]+(\d+)" -or $na -match "Maximum password age[^\d]+(\d+)") {
        $maxAge = [int64]$matches[1]
        if ($maxAge -gt 90) { $acctRows += New-MsgRow 5 "Politica MaxPasswordAge: $maxAge dias. Revisar segun la politica interna de contrasenas."; $acctWarn++ }
    }
    if (-not $acctRows) { $acctRows = New-MsgRow 5 "No se detectaron cuentas locales." }
} catch {
    $acctRows = New-MsgRow 5 "No se pudo verificar cuentas: $(Get-ErrText $_)"
    $acctWarn = 1
}
$acctSummary = if ($acctBad -gt 0) { New-Badge "bad" "$acctBad fallo(s)" } elseif ($acctWarn -gt 0) { New-Badge "warn" "$acctWarn aviso(s)" } else { New-Badge "ok" "OK" }

# 8. LAPS / NLA / SMBv1 / COMPARTIDAS
Write-Host "[8/11] Verificando LAPS, NLA, SMBv1 y compartidas..." -ForegroundColor Yellow
$lapsBad = 0; $nlaBad = 0; $smbBad = 0; $shareBad = 0
$lapsEnabled = ((Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd" "AdmPwdEnabled") -eq 1 -or
    $null -ne (Get-RegValue "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS" "BackupDirectory") -or
    $null -ne (Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Policies\LAPS" "BackupDirectory") -or
    (Test-Path "C:\Windows\System32\AdmPwd.dll"))
if (-not $lapsEnabled) { $lapsBad = 1 }
$lapsRows = New-Row "LAPS" $(if ($lapsEnabled) { "Detectado (AdmPwd/Windows LAPS)" } else { "No detectado - revisar si aplica" }) $lapsEnabled
if (-not $lapsEnabled -and (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $lapsRows += New-MsgRow 3 "Equipo unido a dominio sin LAPS: riesgo de reutilizacion de la clave de admin local." }

$nla = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication"
$deny = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
if ($deny -ne 0) {
    $nlaRows = New-Row "RDP" "Deshabilitado (fDenyTSConnections=$deny)" $true
} else {
    $nlaOk = ($nla -eq 1)
    if (-not $nlaOk) { $nlaBad = 1 }
    $nlaRows = New-Row "RDP NLA" $(if ($nlaOk) { "NLA requerido (UserAuthentication=1)" } else { "NLA NO requerido - activar" }) $nlaOk
}

try {
    if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol }
    else {
        $smb1 = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "SMB1"
        if ($null -eq $smb1) { $st = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10" "Start"; if ($null -ne $st) { $smb1 = ($st -ne 4) } }
    }
    $smbOn = ($smb1 -eq $true -or $smb1 -eq 1)
    if ($smbOn) { $smbBad = 1 }
    $smbRows = New-Row "SMBv1" $(if ($smbOn) { "Habilitado - deshabilitar (vector de WannaCry)" } else { "Deshabilitado" }) (-not $smbOn)
} catch { $smbRows = New-MsgRow 3 "No se pudo verificar SMBv1: $(Get-ErrText $_)" }

try {
    if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) {
        $shareRows = ""
        foreach ($sh in @(Get-SmbShare -ErrorAction Stop | Where-Object { @("ADMIN$","C$","IPC$","PRINT$") -notcontains $_.Name })) {
            $everyone = Get-SmbShareAccess -Name $sh.Name -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -like "*Everyone*" -and "$($_.AccessRight)" -eq "Full" }
            if ($everyone) { $shareBad++ }
            $shareRows += "<tr><td>$(ConvertTo-HtmlEscaped $sh.Name)</td><td class=`"wrap`">$(ConvertTo-HtmlEscaped $sh.Path)</td><td>$(if ($everyone) { New-Badge 'bad' 'Everyone Full - Revisar' } else { New-Badge 'ok' 'OK' })</td></tr>"
        }
        if (-not $shareRows) { $shareRows = New-MsgRow 3 "Sin compartidas de usuario (solo ADMIN$/C$/IPC$)." "text-ok" }
    } else { $shareRows = New-MsgRow 3 "Get-SmbShare no disponible." }
} catch { $shareRows = New-MsgRow 3 "No se pudo verificar compartidas: $(Get-ErrText $_)" }

# 9. HERRAMIENTAS REMOTAS + TRAZABILIDAD + EOL
Write-Host "[9/11] Verificando herramientas remotas, logs y EOL..." -ForegroundColor Yellow
$remoteRows = ""; $remoteBad = 0; $logRows = ""; $logBad = 0; $eolBad = 0
$remoteChecks = @(
    @{ Name="AnyDesk"; Paths=@("C:\Program Files\AnyDesk\AnyDesk.exe","C:\Program Files (x86)\AnyDesk\AnyDesk.exe"); Service="AnyDesk" },
    @{ Name="TeamViewer"; Paths=@("C:\Program Files\TeamViewer\TeamViewer.exe","C:\Program Files (x86)\TeamViewer\TeamViewer_Service.exe"); Service="TeamViewer" },
    @{ Name="RustDesk"; Paths=@("C:\Program Files\RustDesk\rustdesk.exe","$env:APPDATA\RustDesk\rustdesk.exe"); Service="" },
    @{ Name="UltraVNC"; Paths=@("C:\Program Files\uvnc bvba\UltraVNC\vncviewer.exe"); Service="uvnc_service" },
    @{ Name="TightVNC"; Paths=@("C:\Program Files\TightVNC\tvnserver.exe"); Service="tvnserver" },
    @{ Name="Splashtop"; Paths=@("C:\Program Files (x86)\Splashtop\Splashtop Remote\Server\SRServer.exe"); Service="SplashtopRemoteService" }
)
foreach ($rc in $remoteChecks) {
    $foundPath = $rc.Paths | Where-Object { Test-Path $_ } | Select-Object -First 1
    $svcFound = ($rc.Service -and (Get-Service -Name $rc.Service -ErrorAction SilentlyContinue))
    if ($foundPath -or $svcFound) {
        $remoteBad++
        # Minimizacion: no exponer el nombre de usuario de la ruta del perfil
        $val = if ($foundPath) { $foundPath.Replace($env:APPDATA, "%APPDATA%") } else { "Servicio $($rc.Service)" }
        $remoteRows += "<tr class=`"row-bad`"><td>$($rc.Name)</td><td class=`"wrap`">$(ConvertTo-HtmlEscaped $val)</td><td>$(New-Badge 'warn' 'Revisar - autorizado?')</td></tr>"
    }
}
if (-not $remoteRows) { $remoteRows = New-MsgRow 3 "No se detectaron herramientas remotas tipicas (AnyDesk/TeamViewer/RustDesk...)." "text-ok" }

$maxMB = "N/D"
try { $maxMB = [math]::Round((Get-WinEvent -ListLog Security -ErrorAction Stop).MaximumSizeInBytes / 1MB, 0) }
catch { $wev = wevtutil gl Security 2>&1 | Out-String; if ($wev -match "maxSize:\s*(\d+)") { $maxMB = [math]::Round([int64]$matches[1] / 1MB, 0) } }
$logOk = ($maxMB -eq "N/D" -or [int]$maxMB -ge 20)
if (-not $logOk) { $logBad++ }
$logRows += New-Row "Tamano maximo log Security" $(if ($maxMB -eq "N/D") { $maxMB } else { "$maxMB MB" }) $logOk "warn" "OK" "Pequeno - ampliar a 64MB+"
$ntpSource = "N/D"; $ntpSync = "N/D"
$w32 = w32tm /query /status 2>&1 | Out-String
if ($w32 -match "(?:Source|Origen):\s*(.+)") { $ntpSource = $matches[1].Trim() }
if ($w32 -match "(?:Last Successful Sync Time|ltima sincronizaci.n correcta):\s*(.+)") { $ntpSync = $matches[1].Trim() }
$ntpOk = ($ntpSource -ne "N/D" -and $ntpSource -notmatch "Local CMOS|Free-running|No sync")
if (-not $ntpOk) { $logBad++ }
$logRows += New-Row "Fuente NTP" (ConvertTo-HtmlEscaped $ntpSource) $ntpOk "warn" "OK" "Revisar - hora no confiable"
$logRows += "<tr><td>Ultima sincronizacion</td><td>$(ConvertTo-HtmlEscaped $ntpSync)</td><td class=`"text-muted`">Hora fiable para reconstruir incidentes</td></tr>"

try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $eolBadge = "warn"
    if ($os.Caption -like "*Windows 10*") {
        $hasESU = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ESU") -or (Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Servicing" "ESU")
        if ((Get-Date) -le (Get-Date "2025-10-14")) { $eolNote = "Windows 10 - fin de soporte 2025-10-14 - planificar migracion" }
        elseif ($hasESU) { $eolNote = "Windows 10 con ESU detectado - verificar vigencia" }
        else { $eolNote = "Windows 10 sin soporte desde 2025-10-14 - migrar a Windows 11 o ESU"; $eolBadge = "bad"; $eolBad = 1 }
    } elseif ($os.Caption -like "*Windows 11*") { $eolNote = "Windows 11 (verificar que la version siga con soporte)"; $eolBadge = "ok" }
    else { $eolNote = "SO distinto de Windows 10/11 - verificar ciclo de vida" }
    $eolRows = "<tr><td>$(ConvertTo-HtmlEscaped $os.Caption)</td><td>$(ConvertTo-HtmlEscaped $os.BuildNumber)</td><td>$(New-Badge $eolBadge $eolNote)</td></tr>"
} catch { $eolRows = New-MsgRow 3 "No se pudo verificar EOL: $(Get-ErrText $_)" }

# 10. DEFENDER AVANZADO + BITLOCKER RECOVERY + SECUREBOOT/TPM/VBS
Write-Host "[10/11] Verificando Defender avanzado, BitLocker recovery y SecureBoot..." -ForegroundColor Yellow
$defAdvRows = ""; $defAdvBad = 0; $recRows = ""; $recBad = 0; $secRows = ""; $secBad = 0
try {
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
        $pref = Get-MpPreference -ErrorAction Stop
        $tamper = $(try { (Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected } catch { $null })
        $advChecks = @(
            @("Tamper Protection", $tamper, ($tamper -eq $true)),
            @("Controlled Folder Access", $pref.EnableControlledFolderAccess, ($pref.EnableControlledFolderAccess -eq 1)),
            @("Network Protection", $pref.EnableNetworkProtection, ($pref.EnableNetworkProtection -eq 1))
        )
        foreach ($c in $advChecks) { if (-not $c[2]) { $defAdvBad++ }; $defAdvRows += New-Row $c[0] (ConvertTo-HtmlEscaped "$($c[1])") $c[2] }
        $asrIds = @($pref.AttackSurfaceReductionRules_Ids); $asrActs = @($pref.AttackSurfaceReductionRules_Actions)
        if ($asrIds.Count -gt 0 -and $asrIds[0]) {
            $active = @($asrActs | Where-Object { $_ -eq 1 }).Count
            $defAdvRows += New-Row "Reglas ASR activas" "$active de $($asrIds.Count)" $true "warn" "$active activas"
        } else { $defAdvRows += New-Row "Reglas ASR" "0" $false "warn" "" "Sin ASR - considerar GPO"; $defAdvBad++ }
        # Minimizacion: solo ID de amenaza y numero de recursos, no rutas de archivos de usuario
        $threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 5)
        foreach ($th in $threats) {
            $defAdvRows += "<tr class=`"row-bad`"><td>Deteccion previa</td><td>ThreatID $(ConvertTo-HtmlEscaped $th.ThreatID) - $(@($th.Resources).Count) recurso(s) afectados</td><td>$(New-Badge 'bad' 'Incidente previo')</td></tr>"
            $defAdvBad++
        }
        if ($threats.Count -eq 0) { $defAdvRows += New-Row "Detecciones" "Sin detecciones recientes" $true }
    } else { $defAdvRows = New-MsgRow 3 "Get-MpPreference no disponible." }
} catch { $defAdvRows = New-MsgRow 3 "No se pudo verificar Defender avanzado: $(Get-ErrText $_)" }

$recVols = @()
if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { $recVols = @(Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue) }
if ($recVols.Count -gt 0 -and $recVols[0]) {
    foreach ($rv in $recVols) {
        $hasRecovery = (@($rv.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -eq "RecoveryPassword" }).Count -gt 0)
        if (-not $hasRecovery) { $recBad++ }
        $method = "$($rv.EncryptionMethod)"
        $recRows += New-Row "C: RecoveryPassword" $(if ($hasRecovery) { "Presente" } else { "AUSENTE - riesgo de perder acceso a los datos" }) $hasRecovery "bad"
        $recRows += New-Row "C: Metodo" "$(ConvertTo-HtmlEscaped $method) (recomendado XTS-AES-256)" ($method -match 'XtsAes256|^7$')
    }
} else { $recRows = New-MsgRow 3 "No se pudo verificar Recovery (Get-BitLockerVolume no disponible o sin Admin)." }

$sbOk = $false
try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; $sbOk = ($sb -eq $true) } catch { $sb = "No soportado/BIOS Legacy ($($_.Exception.Message))" }
if (-not $sbOk) { $secBad++ }
$secRows += New-Row "SecureBoot" (ConvertTo-HtmlEscaped "$sb") $sbOk
try {
    $tpm = Get-Tpm -ErrorAction Stop
    if (-not $tpm.TpmReady) { $secBad++ }
    $secRows += New-Row "TPM" "Present=$($tpm.TpmPresent) Ready=$($tpm.TpmReady) Enabled=$($tpm.TpmEnabled)" ($tpm.TpmReady -eq $true)
} catch { $secRows += New-Row "TPM" "No disponible: $(Get-ErrText $_)" $false }
try {
    $vbs = (Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop).VirtualizationBasedSecurityStatus
    if ($vbs -ne 2) { $secBad++ }
    $secRows += New-Row "VBS" "Status=$vbs (2=En ejecucion)" ($vbs -eq 2)
} catch {}

# 11. COPIAS DE SEGURIDAD Y RECUPERACION (minimizacion: solo fechas, conteos y estados; nunca rutas ni nombres de archivo)
Write-Host "[11/11] Verificando copias de seguridad y recuperacion..." -ForegroundColor Yellow
$bkRows = ""; $bkBad = 0; $bkStrong = @(); $bkWeak = @(); $limit30 = (Get-Date).AddDays(-30); $nv = "No verificado (requiere Admin)"
function Format-BkDate { param($D) if ($D) { return $D.ToString("yyyy-MM-dd HH:mm") } else { return "N/D" } }
if ($recVols.Count -gt 0 -and $recVols[0]) {
    $bkRows += New-Row "Clave de recuperacion BitLocker (C:)" $(if ($recBad -eq 0) { "Protector RecoveryPassword presente" } else { "Sin protector RecoveryPassword" }) ($recBad -eq 0) "bad" "Presente" "Ausente (ver bloque 10)"
} else { $bkRows += New-Row "Clave de recuperacion BitLocker (C:)" "No disponible / BitLocker no consultable" $false "warn" "" "No verificado" }
$bkRows += "<tr><td>Respaldo de la clave fuera del equipo</td><td>No verificable de forma fiable localmente</td><td class=`"text-muted`">Verifica en AD/Entra ID/cuenta Microsoft</td></tr>"
# Puntos de restauracion (SystemRestore en root/default; Get-ComputerRestorePoint no existe en PS7)
$srPolicy = Get-RegValue "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore" "DisableSR"
$srOn = ($srPolicy -ne 1) -and ((Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore" "RPSessionInterval") -ge 1)
$bkRows += New-Row "Proteccion del sistema" $(if ($srOn) { "Activa (indicador de registro)" } else { "Desactivada o deshabilitada por directiva" }) $srOn "warn" "Activa" "Desactivada"
if ($isElevated) {
    try {
        $rps = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
        $lastRp = $rps | ForEach-Object { try { [datetime]::ParseExact($_.CreationTime.Substring(0,14), "yyyyMMddHHmmss", $null) } catch {} } | Sort-Object -Descending | Select-Object -First 1
        $rpOk = ($lastRp -and $lastRp -ge $limit30)
        if ($lastRp) { $bkWeak += "puntos de restauracion" }
        $bkRows += New-Row "Puntos de restauracion" "$($rps.Count) - ultimo: $(Format-BkDate $lastRp)" $rpOk "warn" "OK" $(if ($lastRp) { "Ultimo &gt; 30 dias" } else { "Sin puntos" })
    } catch { $bkRows += New-Row "Puntos de restauracion" "No se pudo consultar: $(Get-ErrText $_)" $false "warn" "" "No verificado" }
    try {
        $shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop)
        $lastSc = $shadows | ForEach-Object { $_.InstallDate } | Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
        if ($shadows.Count -gt 0) { $bkWeak += "instantaneas VSS" }
        $bkRows += New-Row "Instantaneas VSS" "$($shadows.Count) - mas reciente: $(Format-BkDate $lastSc)" ($shadows.Count -gt 0) "warn" "Presentes" "Ninguna"
    } catch { $bkRows += New-Row "Instantaneas VSS" "No se pudo consultar: $(Get-ErrText $_)" $false "warn" "" "No verificado" }
} else {
    $bkRows += New-Row "Puntos de restauracion" $nv $false "warn" "" "No verificado"
    $bkRows += New-Row "Instantaneas VSS" $nv $false "warn" "" "No verificado"
}
# Historial de archivos: fecha del catalogo como aproximacion a la ultima copia (no se leen nombres de archivo)
$fhDir = Join-Path "$env:LOCALAPPDATA" "Microsoft\Windows\FileHistory\Configuration"
$fhCfg = ($env:LOCALAPPDATA -and (Test-Path (Join-Path $fhDir "Config1.xml")))
$fhSvc = Get-Service -Name fhsvc -ErrorAction SilentlyContinue
$fhLast = if ($fhCfg) { Get-ChildItem -Path $fhDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty LastWriteTime } else { $null }
if ($fhCfg) { $bkStrong += "Historial de archivos" }
$bkRows += New-Row "Historial de archivos" $(if ($fhCfg) { "Configurado - actividad del catalogo (aprox. ultima copia): $(Format-BkDate $fhLast) - servicio fhsvc: $(if ($fhSvc) { $fhSvc.Status } else { 'N/D' })" } else { "No configurado para este usuario" }) $fhCfg "warn" "Configurado" "No configurado"
# Windows Server Backup / wbadmin: el identificador de version es MM/dd/yyyy-HH:mm (UTC) en cualquier idioma
$wbExe = Get-Command wbadmin.exe -ErrorAction SilentlyContinue
if ($wbExe -and $isElevated) {
    $wbOut = (& wbadmin get versions 2>&1 | Out-String)
    $wbDates = @([regex]::Matches($wbOut, '(\d{2})/(\d{2})/(\d{4})-(\d{2}):(\d{2})') | ForEach-Object { try { [datetime]::ParseExact($_.Value, "MM/dd/yyyy-HH:mm", [Globalization.CultureInfo]::InvariantCulture) } catch {} })
    $wbLast = $wbDates | Sort-Object -Descending | Select-Object -First 1
    if ($wbLast -and $wbLast -ge $limit30) { $bkStrong += "wbadmin" }
    $bkRows += New-Row "Copias wbadmin" $(if ($wbLast) { "$($wbDates.Count) version(es) - ultima: $(Format-BkDate $wbLast) UTC" } else { "Sin versiones registradas" }) ($wbLast -and $wbLast -ge $limit30) "warn" "Reciente" $(if ($wbLast) { "Ultima &gt; 30 dias" } else { "Sin copias" })
} else { $bkRows += "<tr><td>Copias wbadmin</td><td>$(if ($wbExe) { $nv } else { 'wbadmin no disponible' })</td><td class=`"text-muted`">Omitido</td></tr>" }
# Carpetas conocidas en OneDrive (KFM): solo tipo de cuenta, no la ruta
$usf = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
$kfmPersonal = $false
foreach ($kf in @(@("Desktop","Escritorio"), @("Personal","Documentos"), @("My Pictures","Imagenes"))) {
    $p = Get-RegValue $usf $kf[0]
    $p = if ($p) { [Environment]::ExpandEnvironmentVariables($p) } else { "" }
    $kind = "Local (no sincronizada)"
    if ($p -and $env:OneDriveCommercial -and $p -like "$env:OneDriveCommercial\*") { $kind = "OneDrive empresarial"; $bkStrong += "KFM OneDrive empresarial" }
    elseif ($p -and $env:OneDriveConsumer -and $p -like "$env:OneDriveConsumer\*") { $kind = "OneDrive personal"; $kfmPersonal = $true }
    elseif ($p -and $env:OneDrive -and $p -like "$env:OneDrive\*") { $kind = "OneDrive (tipo no determinado)"; $kfmPersonal = $true }
    $bkRows += New-Row "Carpeta $($kf[1])" $kind ($kind -eq "OneDrive empresarial") "warn" "Copia en la nube" $(if ($kind -like "OneDrive*") { "Revisar cuenta" } else { "Sin copia en la nube" })
}
if ($kfmPersonal) { $bkWeak += "OneDrive personal"; $bkRows += New-MsgRow 3 "OneDrive personal: los datos se copian a la nube de Microsoft, que actua como encargado del tratamiento y puede almacenar fuera de Ecuador (LOPDP Art. 55-60, transferencia internacional). Preferible una cuenta empresarial con contrato y politica de retencion." }
# Agentes de copia de terceros
$bkAgentRx = 'Veeam|Acronis|Macrium|Cobian|Backblaze|CrashPlan|Carbonite|Iperius|Duplicati|Synology Active Backup|Arcserve|Datto|Commvault|Veritas'
$agents = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $bkAgentRx -or $_.DisplayName -match $bkAgentRx })
foreach ($ag in $agents) {
    $run = ("$($ag.Status)" -eq "Running")
    if ($run) { $bkStrong += "agente $($ag.DisplayName)" }
    $bkRows += New-Row "Agente: $(ConvertTo-HtmlEscaped $ag.DisplayName)" "$($ag.Status)" $run "warn" "En ejecucion" "Detenido"
}
if ($agents.Count -eq 0) { $bkRows += New-MsgRow 3 "No se detectaron agentes de copia de terceros conocidos (Veeam, Acronis, Macrium...)." }
if ($bkStrong.Count -gt 0) { $bkSummary = New-Badge "ok" "Copia detectada: $(ConvertTo-HtmlEscaped (($bkStrong | Select-Object -Unique) -join ', '))" }
elseif ($bkWeak.Count -gt 0) { $bkSummary = New-Badge "warn" "Solo $(($bkWeak | Select-Object -Unique) -join ' / ') - no es copia en otro medio" }
elseif (-not $isElevated) { $bkSummary = New-Badge "warn" "No detectada (wbadmin/VSS no verificados sin Admin)" }
else { $bkSummary = New-Badge "bad" "Sin mecanismo de copia detectado"; $bkBad = 1 }

# Resumen global: hallazgos tecnicos, NO veredicto de cumplimiento legal
$totalBad = $bitlockerBad + $listenBad + $fwBad + $avBad + $adminBad + $screenBad + $acctBad + $lapsBad + $nlaBad + $smbBad + $shareBad + $remoteBad + $logBad + $eolBad + $defAdvBad + $recBad + $secBad + $bkBad
$globalBadge = if ($totalBad -eq 0) { "ok" } elseif ($totalBad -le 2) { "warn" } else { "bad" }
$globalText = if ($totalBad -eq 0) { "Sin hallazgos en los controles tecnicos evaluados" } elseif ($totalBad -le 2) { "$totalBad hallazgo(s) tecnico(s) - correccion recomendada" } else { "$totalBad hallazgos tecnicos - priorizar correccion" }

# HTML
$computerEsc = ConvertTo-HtmlEscaped $ComputerName
$oneDriveHtml = ""
if ($oneDriveWarn) { $oneDriveHtml = "<div class=`"card card-warn`"><h3>Aviso: destino sincronizado con OneDrive</h3><p class=`"text-muted`">Este reporte contiene datos personales (hostname y nombres de cuentas) y se copiara a la nube de Microsoft, que actua como encargado del tratamiento y puede almacenar fuera de Ecuador (LOPDP Art. 55-60, transferencia internacional). Preferible guardarlo con -OutputPath en una carpeta local o cifrada, compartirlo solo con quien lo necesite y eliminarlo cuando deje de ser necesario (Art. 10 lit. i, conservacion).</p></div>" }
$c2 = @("Item","Valor","Estado")

$htmlContent = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Auditoria tecnica endpoint (ref. LOPDP) - $computerEsc</title>
<style>
:root { --bg:#0f172a; --card-bg:#1e293b; --border:#334155; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#eab308; --bad:#ef4444; }
* { box-sizing:border-box; margin:0; padding:0; font-family:'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
body { background:var(--bg); color:var(--text); padding:24px; line-height:1.5; }
.header { display:flex; flex-wrap:wrap; gap:12px; justify-content:space-between; align-items:center; border-bottom:2px solid var(--border); padding-bottom:16px; margin-bottom:24px; }
.header h1 { font-size:22px; color:var(--accent); }
.header p { color:var(--muted); font-size:13px; }
.card, .summary-card { background:var(--card-bg); border:1px solid var(--border); border-radius:8px; }
.card { padding:20px; margin-bottom:24px; }
.card-warn { border-color:var(--warn); }
.card-warn h3 { color:var(--warn); }
.card h3 { color:var(--accent); margin-bottom:12px; font-size:17px; border-bottom:1px solid var(--border); padding-bottom:8px; }
h4 { color:var(--muted); font-size:13px; margin-top:10px; }
.grid-summary { display:grid; grid-template-columns:repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap:14px; margin-bottom:24px; }
.summary-card { padding:14px; text-align:center; }
.summary-card .label { font-size:12px; color:var(--muted); margin-top:6px; }
.tbl { overflow-x:auto; -webkit-overflow-scrolling:touch; }
table { width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }
th { text-align:left; background:rgba(15,23,42,0.8); color:var(--muted); padding:10px; border-bottom:1px solid var(--border); }
td { padding:10px; border-bottom:1px solid var(--border); vertical-align:top; }
td, th { word-break:break-word; }
.wrap { overflow-wrap:anywhere; }
code, pre { white-space:pre-wrap; overflow-wrap:anywhere; background:rgba(255,255,255,0.08); padding:2px 6px; border-radius:4px; font-size:12px; }
tr:hover { background:rgba(255,255,255,0.02); }
tr.row-bad { background:rgba(239,68,68,0.10); }
.badge { display:inline-block; padding:4px 10px; border-radius:12px; font-size:12px; font-weight:bold; }
.badge.ok { background:rgba(34,197,94,0.2); color:var(--ok); border:1px solid var(--ok); }
.badge.warn { background:rgba(234,179,8,0.2); color:var(--warn); border:1px solid var(--warn); }
.badge.bad { background:rgba(239,68,68,0.2); color:var(--bad); border:1px solid var(--bad); }
.badge.big { font-size:14px; }
.text-muted, .desc { color:var(--muted); }
.desc { font-size:12px; }
.text-ok { color:var(--ok); }
.mitig { background:rgba(56,189,248,0.08); border:1px dashed var(--accent); border-radius:6px; padding:10px; margin-top:12px; font-size:12px; color:var(--muted); }
.footer { text-align:center; color:var(--muted); font-size:11px; margin-top:30px; }
@media (max-width:640px) {
  body { padding:12px; }
  .header h1 { font-size:20px; }
  .card h3 { font-size:16px; }
  .card { padding:14px; }
  table { font-size:13px; }
  td, th { padding:6px; }
}
@media print {
  body, .card, .summary-card, th, .mitig { background:#fff !important; color:#000 !important; box-shadow:none !important; }
  .card { break-inside:avoid; }
}
</style>
</head>
<body>

<div class="header">
  <div>
    <h1>Evidencia tecnica de seguridad de endpoint - referencia LOPDP (Ecuador)</h1>
    <p>Equipo: <strong>$computerEsc</strong> | Fecha: $ReportDate | Elevado: $(if ($isElevated) { "SI" } else { "NO - algunos controles no verificados" })</p>
  </div>
  <div>$(New-Badge "$globalBadge big" $globalText)</div>
</div>

<div class="card card-warn">
  <h3>Alcance y descargo</h3>
  <p class="desc">Este reporte es evidencia tecnica de UN equipo en un momento dado; no es una certificacion ni un dictamen de cumplimiento de la Ley Organica de Proteccion de Datos Personales (LOPDP, R.O. 5to Supl. 459, 26-may-2021). La LOPDP no prescribe controles concretos (BitLocker, firewall, etc.): exige medidas de seguridad adecuadas segun el riesgo y el estado de la tecnica (Art. 10 lit. j, Art. 37, Art. 40-41). Los controles de abajo son medidas tecnicas orientativas que contribuyen a esos articulos. El cumplimiento requiere ademas medidas organizativas y juridicas: analisis de riesgos (Art. 40), evaluacion de impacto cuando aplique (Art. 42), procedimiento de notificacion de vulneraciones (Art. 43: a la Autoridad y a ARCOTEL en maximo 5 dias; Art. 46: al titular en 3 dias), politicas y contratos de confidencialidad, registro de actividades y delegado de proteccion de datos cuando corresponda (Art. 47-48 y Reglamento, D.E. 904). La autoridad de control es la Superintendencia de Proteccion de Datos Personales.</p>
  <p class="desc">Datos personales en este reporte: hostname y nombres de cuentas locales/administradores$(if ($MaskAccounts) { " (enmascarados con -MaskAccounts)" }). No se recogen IPs, MACs ni rutas de archivos de usuario. Compartelo solo con quien lo necesite y eliminalo cuando ya no sea necesario.</p>
</div>

$oneDriveHtml

<div class="grid-summary">
  <div class="summary-card">$bitlockerSummary<div class="label">Cifrado BitLocker</div></div>
  <div class="summary-card">$listenSummary<div class="label">Puertos expuestos</div></div>
  <div class="summary-card">$fwSummary<div class="label">Firewall</div></div>
  <div class="summary-card">$avSummary<div class="label">Antivirus</div></div>
  <div class="summary-card">$adminSummary<div class="label">Admins locales</div></div>
  <div class="summary-card">$bkSummary<div class="label">Copias de seguridad</div></div>
</div>

<div class="card">
  <h3>1. Cifrado de disco (BitLocker) $bitlockerSummary</h3>
  <p class="desc">Contribuye a: LOPDP Art. 37 num. 1 (cifrado de datos personales). Riesgo: robo o perdida del equipo; sin cifrado basta extraer el disco y leerlo en otro PC.</p>
  $(New-Table @("Unidad","Proteccion","Cifrado","Protectores") $bitlockerRows)
  <div class="mitig"><strong>Mitigacion:</strong> <code>Enable-BitLocker -MountPoint C: -RecoveryPasswordProtector</code> + respaldo de la clave en AD/Entra ID. Verificar con <code>manage-bde -status</code>.</div>
</div>

<div class="card">
  <h3>2. Puertos TCP en escucha (superficie de ataque) $listenSummary</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2 (confidencialidad e integridad de los sistemas). Riesgo: RDP 3389 y SMB 445 expuestos permiten fuerza bruta y propagacion de ransomware.</p>
  $(New-Table @("Bind","Puerto / Servicio","Proceso","Accion") $listenRows)
  <div class="mitig"><strong>Mitigacion:</strong> <code>Set-NetFirewallRule -DisplayName "Remote Desktop*" -Enabled False</code> o regla solo VPN. Auditar con <code>Get-NetTCPConnection -State Listen</code>.</div>
</div>

<div class="card">
  <h3>3. Firewall de Windows $fwSummary</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2. Riesgo: perfiles desactivados dejan SMB/RDP sin filtro.</p>
  $(New-Table @("Perfil","Accion entrante por defecto","Estado") $fwRows)
  <div class="mitig"><strong>Mitigacion:</strong> <code>Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block</code> (o via GPO).</div>
</div>

<div class="card">
  <h3>4. Antivirus / Defender $avSummary</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2 y Art. 47 num. 7 (medidas para prevenir y mitigar riesgos). Riesgo: proteccion desactivada o firmas antiguas.</p>
  $(New-Table @("Componente","Valor","Estado") $avRows)
  <div class="mitig"><strong>Mitigacion:</strong> <code>Update-MpSignature</code> + Tamper Protection. Con EDR de terceros, verificar su consola.</div>
</div>

<div class="card">
  <h3>5. Cuentas con privilegios de Administrador local $adminSummary</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2 (control de acceso). Buena practica de menor privilegio: el malware hereda los privilegios del usuario.</p>
  $(New-Table @("Cuenta","Tipo","Origen","Evaluacion") $adminRows)
  <div class="mitig"><strong>Mitigacion:</strong> <code>Remove-LocalGroupMember -SID S-1-5-32-544 -Member "dominio\usuario"</code> + GPO Restricted Groups / LAPS. Orientativo: maximo 2 admins locales.</div>
</div>

<div class="card">
  <h3>6. Bloqueo de pantalla por inactividad $screenSummary</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2 (acceso no autorizado). La LOPDP no fija un tiempo de bloqueo; 15 min es una referencia de buenas practicas.</p>
  $(New-Table @("Item","Valor","Esperado","Estado") $screenRows)
  <div class="mitig"><strong>Mitigacion:</strong> GPO <code>ScreenSaveTimeOut 600</code> + <code>ScreenSaverIsSecure 1</code> + <code>InactivityTimeoutSecs 600</code></div>
</div>

<div class="card">
  <h3>7. Salud de cuentas locales $acctSummary</h3>
  <p class="desc">Contrasena no requerida o cuenta Invitado habilitada son debilidades tecnicas. La antiguedad &gt;90 dias es un aviso segun politica interna (NIST SP 800-63B ya no recomienda caducidad periodica sin indicio de compromiso).</p>
  $(New-Table @("Cuenta","Estado","Pwd requerida","Ultimo cambio","Evaluacion") $acctRows)
</div>

<div class="card">
  <h3>8. LAPS / NLA / SMBv1 / Compartidas</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2.</p>
  <h4>LAPS</h4>
  $(New-Table $c2 $lapsRows)
  <h4>RDP NLA</h4>
  $(New-Table $c2 $nlaRows)
  <h4>SMBv1</h4>
  $(New-Table $c2 $smbRows)
  <h4>Compartidas con Everyone Full</h4>
  $(New-Table @("Recurso","Ruta","Estado") $shareRows)
</div>

<div class="card">
  <h3>9. Herramientas remotas / Trazabilidad / Fin de soporte</h3>
  <p class="desc">Registros y hora fiable ayudan a detectar y documentar vulneraciones para notificarlas en plazo (Art. 43 y 46) y a verificar las medidas de forma continua (Art. 37 parr. 2). Un SO sin soporte no corresponde al estado de la tecnica (Art. 37).</p>
  <h4>Herramientas de acceso remoto</h4>
  $(New-Table @("Herramienta","Evidencia","Estado") $remoteRows)
  <h4>Log Security + NTP</h4>
  $(New-Table $c2 $logRows)
  <h4>Fin de soporte (EOL)</h4>
  $(New-Table @("SO","Build","Estado") $eolRows)
</div>

<div class="card">
  <h3>10. Defender avanzado / BitLocker Recovery / SecureBoot+TPM</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2 (disponibilidad y acceso rapido a los datos tras un incidente).</p>
  <h4>Defender CFA / ASR / Detecciones</h4>
  $(New-Table $c2 $defAdvRows)
  <h4>BitLocker Recovery (C:)</h4>
  $(New-Table $c2 $recRows)
  <h4>SecureBoot / TPM / VBS</h4>
  $(New-Table $c2 $secRows)
</div>

<div class="card">
  <h3>11. Copias de seguridad y recuperacion $bkSummary</h3>
  <p class="desc">Contribuye a: Art. 37 num. 2 (disponibilidad de los sistemas y acceso rapido a los datos tras un incidente). Riesgo: ransomware, fallo de disco o perdida del equipo sin copia recuperable. Los puntos de restauracion e instantaneas VSS residen en el mismo disco y el ransomware suele borrarlos: no sustituyen una copia en otro medio. Solo se muestran fechas, conteos y estados.</p>
  $(New-Table $c2 $bkRows)
  <div class="mitig"><strong>Mitigacion:</strong> copia 3-2-1 (al menos una fuera del equipo y otra desconectada o inmutable), restauraciones de prueba periodicas, y clave de recuperacion BitLocker respaldada en AD/Entra ID. Verificar con <code>wbadmin get versions</code> o la consola del agente de copia.</div>
</div>

<div class="footer">Evidencia tecnica generada automaticamente | Referencia: LOPDP Ecuador Art. 10 lit. j y Art. 37 | No constituye certificacion de cumplimiento legal</div>

</body>
</html>
"@

[System.IO.File]::WriteAllText($OutputFile, $htmlContent, [System.Text.Encoding]::UTF8)
Write-Host "`n==================================================" -ForegroundColor Green
Write-Host " Reporte generado en: $OutputFile" -ForegroundColor Cyan
Write-Host " Hallazgos tecnicos: $totalBad (no es un veredicto de cumplimiento legal)" -ForegroundColor $(if ($totalBad -eq 0) { "Green" } else { "Red" })
try { Write-Host " SHA256 (guardalo aparte como evidencia de integridad): $((Get-FileHash -Path $OutputFile -Algorithm SHA256 -ErrorAction Stop).Hash)" -ForegroundColor Gray } catch {}
Write-Host " Contiene datos personales: compartelo solo con quien lo necesite y eliminalo cuando ya no sea necesario." -ForegroundColor Yellow
if ($oneDriveWarn) { Write-Host " ADVERTENCIA: destino en OneDrive - el reporte se sincronizara a la nube" -ForegroundColor Yellow }
Write-Host "==================================================" -ForegroundColor Green
if (-not $NoOpen) { Start-Process $OutputFile }
# Codigo de salida para RMM (0=sin hallazgos, 1=hallazgos). En memoria no se usa exit para no cerrar la consola.
$code = [int]($totalBad -gt 0)
if ($PSCommandPath) { exit $code } else { $global:LASTEXITCODE = $code; return }
