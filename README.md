# WindowsDiagnosis

Cuatro scripts **PowerShell sin dependencias** que generan reportes **HTML portables y responsive** (CSS inline, sin JS ni CDN; se ven bien en movil, escritorio e impresion). Compatibles con **Windows 10 21H2+ / 11** y **PowerShell 5.1 y 7+**.

| Script | Proposito | Salida |
|--------|-----------|--------|
| `Diagnostico-PC-HTML.ps1` | Salud tecnica: CPU, RAM, bateria, discos S.M.A.R.T., volumenes, GPU, eventos, Defender, Windows Update, winget. Red: diagnostico en cadena (puerta de enlace -> internet -> DNS) con conclusion, servidores DNS, senal Wi-Fi, proxy y archivo hosts | `Desktop\Diagnostico_<HOST>_<fecha>.html` |
| `Auditoria-Autoarranque.ps1` | Persistencia y masquerading: autoarranque, firmas, WMI T1546.003, exclusiones Defender, conexiones, extensiones, IFEO, IOC | `Desktop\Auditoria_Autoarranque_<HOST>_<fecha>.html` |
| `Auditoria-LOPDP-Endpoint.ps1` | Evidencia tecnica de seguridad del endpoint para la LOPDP Ecuador (Art. 10 lit. j y Art. 37), incluidas copias de seguridad y recuperacion (Art. 37 num. 2) | `Desktop\Auditoria_LOPDP_<HOST>_<fecha>.html` |
| `Auditoria-Windows11.ps1` | Compatibilidad Win11: veredicto Nativo / Bypass / Imposible (TPM, Secure Boot, CPU, RAM, GPT) | `Desktop\Auditoria_Win11_<HOST>_<fecha>.html` o JSON |
| `Iniciar.ps1` | Menu que descarga y ejecuta cualquiera de los anteriores | - |

## Inicio rapido (menu)

```powershell
irm xeland314.github.io/win | iex
```

Abre un menu para elegir la herramienta (`Iniciar.ps1`). El script elegido se descarga a `%TEMP%\WindowsDiagnosis` y se ejecuta desde ahi; la politica de ejecucion se relaja solo para ese proceso. Sin menu: `& ([scriptblock]::Create((irm xeland314.github.io/win))) -Opcion 1` (1 Diagnostico, 2 Autoarranque, 3 LOPDP, 4 Windows11).

## Permisos de administrador

Todos los scripts funcionan sin admin, pero algunos bloques (bateria via `powercfg`, visor de eventos, BitLocker, Firewall, WMI, exclusiones de Defender, TPM...) lo necesitan. Si se ejecutan sin admin en una consola interactiva, **preguntan**:

```
Algunas comprobaciones (...) requieren administrador. Reabrir como administrador? [S/n]
```

- `Enter`/`S` relanza el script con UAC (reenviando los parametros). Si fue ejecutado en memoria (`irm`), guarda una copia en `%TEMP%` para relanzarlo.
- `n` o UAC cancelado: continua y esos bloques salen como **No verificado / Requiere administrador** (nunca como falso OK).
- `-NoElevate` o sesion no interactiva (RMM, `-NonInteractive`): no pregunta.

## Parametros

| Parametro | Scripts | Detalle |
|-----------|---------|---------|
| `-OutputPath <ruta.html>` | todos | Ruta del reporte (por defecto el Escritorio) |
| `-NoOpen` | todos | No abre el navegador al terminar |
| `-NoElevate` | todos | No pregunta por elevacion |
| `-Days <n>` | Diagnostico | Ventana del visor de eventos (por defecto 2) |
| `-MaskAccounts` | LOPDP | Enmascara nombres de cuenta en el reporte (minimizacion) |
| `-AsJson` / `-JsonPath` | Windows11 | Salida JSON para inventario |

Codigo de salida: `0` sin hallazgos, `1` con hallazgos (Windows11: `0` Nativo, `1` Bypass, `2` Imposible). Util para RMM.

## Uso

```powershell
# Archivo local (si viene de USB/otra PC: Unblock-File .\<script>.ps1)
powershell -ExecutionPolicy Bypass -File .\Diagnostico-PC-HTML.ps1
powershell -ExecutionPolicy Bypass -File .\Auditoria-Autoarranque.ps1
powershell -ExecutionPolicy Bypass -File .\Auditoria-LOPDP-Endpoint.ps1 -MaskAccounts
powershell -ExecutionPolicy Bypass -File .\Auditoria-Windows11.ps1 -AsJson -JsonPath C:\diag\win11.json -NoOpen

# Descarga a TEMP y ejecuta (recomendado; los AV marcan menos que iex)
curl.exe -L -o $env:TEMP\diag.ps1 https://raw.githubusercontent.com/xeland314/WindowsDiagnosis/main/Diagnostico-PC-HTML.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\diag.ps1

# En memoria (sustituye el nombre del script)
powershell -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; & ([scriptblock]::Create((irm https://raw.githubusercontent.com/xeland314/WindowsDiagnosis/main/Auditoria-Windows11.ps1))) -NoOpen"
```

> `iex (irm ...)` es un patron fileless que algunos AV (p. ej. Kaspersky) marcan como heuristico. Con AV estricto usa la variante `curl.exe` + `-File`.

## LOPDP: alcance y limites

`Auditoria-LOPDP-Endpoint.ps1` **no certifica cumplimiento legal**. La LOPDP (R.O. Supl. 459, 26-may-2021) no prescribe controles tecnicos concretos; exige medidas "adecuadas y necesarias" segun el estado de la tecnica y el riesgo. El reporte presenta cada control como evidencia tecnica que **contribuye** a:

- **Art. 10 lit. j** (principio de seguridad) y **Art. 37** (seguridad de datos personales; menciona el cifrado como medida posible).
- **Art. 37 num. 2** (disponibilidad y acceso rapido a los datos tras un incidente): bloque de copias de seguridad. Detecta Historial de archivos, wbadmin, carpetas en OneDrive y agentes de terceros (Veeam, Acronis...). Los puntos de restauracion y VSS se marcan como insuficientes: estan en el mismo disco.
- **Art. 43 / 46** (notificacion de vulneraciones: 5 dias a la Superintendencia y ARCOTEL; 3 dias al titular): relevante para registros de auditoria y hora sincronizada.

El Art. 38 (antes citado) regula solo el **sector publico**, por eso ya no se usa como base general. El cumplimiento real requiere ademas medidas organizativas: analisis de riesgos (Art. 40-41), evaluacion de impacto cuando aplique (Art. 42), registro de actividades, delegado de proteccion de datos (Art. 48) y el Reglamento General (D.E. 904, nov-2023).

El propio reporte contiene **datos personales** (hostname, cuentas, administradores). Guardalo en ruta local o cifrada (`-OutputPath`), usa `-MaskAccounts` cuando no necesites los nombres y borralo cuando ya no haga falta (Art. 10 lit. e e i). Si el Escritorio esta en OneDrive el script lo advierte.

*No es asesoria juridica.*

## Notas tecnicas

- `.ps1` en **ASCII puro** (sin tildes): PowerShell 5.1 lee `.ps1` sin BOM como ANSI y los acentos se corrompen. El HTML se escribe en UTF-8.
- Cada bloque tiene fallback (`SecurityCenter2`, `netstat`, `net localgroup`, `root\wmi`...) y muestra `No verificado` si la fuente no existe.
- Si se lanza en PowerShell de 32 bits en un SO de 64 bits, se relanza en 64 bits.
