<#
.SYNOPSIS
    Menu para ejecutar las herramientas de WindowsDiagnosis.
.DESCRIPTION
    Descarga el script elegido desde GitHub a %TEMP%\WindowsDiagnosis y lo ejecuta.
    Uso:  irm xeland314.github.io/win | iex
    Directo (sin menu):  & ([scriptblock]::Create((irm xeland314.github.io/win))) -Opcion 1
#>
param([string]$Opcion = "")

$base = "https://raw.githubusercontent.com/xeland314/WindowsDiagnosis/main"
$tools = [ordered]@{
    "1" = @{ File = "Diagnostico-PC-HTML.ps1";      Desc = "Diagnostico de salud del equipo (CPU, RAM, bateria, discos, red, updates)" }
    "2" = @{ File = "Auditoria-Autoarranque.ps1";   Desc = "Auditoria de autoarranque y persistencia (malware, mineros, PUP)" }
    "3" = @{ File = "Auditoria-LOPDP-Endpoint.ps1"; Desc = "Evidencia tecnica de seguridad para LOPDP (BitLocker, firewall, cuentas)" }
    "4" = @{ File = "Auditoria-Windows11.ps1";      Desc = "Compatibilidad con Windows 11 (Nativo / Bypass / Imposible)" }
}

try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
try { Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop } catch {}

function Invoke-Tool {
    param([string]$Key)
    $file = $tools[$Key].File
    $dir = Join-Path $env:TEMP "WindowsDiagnosis"
    $path = Join-Path $dir $file
    try {
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Write-Host "Descargando $file ..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "$base/$file" -OutFile $path -UseBasicParsing -ErrorAction Stop
    } catch {
        Write-Host "No se pudo descargar $file : $($_.Exception.Message)" -ForegroundColor Red
        return
    }
    try { & $path }
    catch [System.Management.Automation.PSSecurityException] {
        # Politica de ejecucion fijada por GPO: se ejecuta el contenido sin pasar por la politica de archivos
        & ([scriptblock]::Create((Get-Content -LiteralPath $path -Raw)))
    }
    Write-Host ""
    Write-Host "Copia local: $path" -ForegroundColor DarkGray
}

if ($Opcion) {
    if ($tools.Contains($Opcion)) { Invoke-Tool $Opcion } else { Write-Host "Opcion no valida: $Opcion (usa 1-4)" -ForegroundColor Red }
    return
}

while ($true) {
    Write-Host ""
    Write-Host "=== WindowsDiagnosis ===" -ForegroundColor Cyan
    foreach ($k in $tools.Keys) { Write-Host "  $k) $($tools[$k].Desc)" }
    Write-Host "  0) Salir"
    $sel = (Read-Host "Elige una opcion").Trim()
    if ($sel -eq "0" -or $sel -eq "") { break }
    if ($tools.Contains($sel)) { Invoke-Tool $sel } else { Write-Host "Opcion no valida." -ForegroundColor Yellow }
}
