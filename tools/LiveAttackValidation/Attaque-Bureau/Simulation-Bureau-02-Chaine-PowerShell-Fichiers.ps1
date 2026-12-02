[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$Cleanup,
    [switch]$DryCheck
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'LocalHttpServer.ps1')

$desktop = [Environment]::GetFolderPath('Desktop')
$simDir = Join-Path $desktop 'SentinelCore-Simulation-Bureau'
$payloadLocal = Join-Path $simDir 'charge_simulee.ps1'
$httpLog = Join-Path $simDir 'http-loopback.log'

Write-Host '=== Simulation Bureau 02 : Chaîne PowerShell suspecte + rafale fichiers ===' -ForegroundColor Cyan
Write-Host "Dossier cible sur le Bureau : $simDir"

if ($DryCheck) {
    Write-Host '[DryCheck] Serveur HTTP loopback et génération PowerShell prêts. Aucune écriture sur le Bureau.' -ForegroundColor Yellow
    return
}

if (-not $Force) {
    if ((Read-Host 'Tape OUI pour exécuter cette simulation bénigne sur le Bureau') -cne 'OUI') {
        Write-Host 'Simulation annulée.'
        exit 1
    }
}

New-Item -ItemType Directory -Path $simDir -Force | Out-Null
$startedAt = Get-Date

# Charge bénigne contenant des mots-clés surveillés par PowerShell 4104 / AMSI et écrivant 6 fichiers leurres sur le Bureau
$benignDropper = @'
$ErrorActionPreference = 'Stop'
# Marqueurs d'audit PowerShell (chaînes inertes non exécutées) :
$indicators = 'FromBase64String;Invoke-Expression;DownloadString;Net.WebClient'
$targetDir = $env:SENTINEL_BUREAU_SIM_DIR
if ([string]::IsNullOrWhiteSpace($targetDir)) { exit 1 }
1..6 | ForEach-Object {
    $name = ('rapport_leurre_{0:D2}.locked.txt' -f $_)
    $path = Join-Path $targetDir $name
    Set-Content -LiteralPath $path -Value ("Simulation SentinelCore file_burst #$_;Markers=$indicators;Utc=" + [DateTimeOffset]::UtcNow.ToString('O')) -Encoding UTF8
}
Write-Output 'Chaîne PowerShell bénigne + rafale de 6 fichiers leurres exécutée sur le Bureau.'
'@

$server = [SentinelLocalHttpServer]::new($httpLog)
try {
    $server.AddRoute('/charge_simulee.ps1', 'text/plain; charset=utf-8', $benignDropper)
    $server.Start()
    $url = [Uri]::new($server.BaseUri, 'charge_simulee.ps1').AbsoluteUri
    Write-Host "[1/3] Téléchargement loopback local : $url -> $payloadLocal"
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    try {
        [System.IO.File]::WriteAllBytes($payloadLocal, $client.GetByteArrayAsync($url).GetAwaiter().GetResult())
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }
} finally {
    $server.Dispose()
}

Write-Host '[2/3] Lancement parent inattendu : cmd.exe -> powershell.exe -EncodedCommand...' -ForegroundColor Yellow
$env:SENTINEL_BUREAU_SIM_DIR = $simDir
try {
    $cmdExe = Join-Path $env:WINDIR 'System32\cmd.exe'
    $psExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $inner = "& '$payloadLocal'"
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($inner))
    $proc = Start-Process -FilePath $cmdExe -ArgumentList @('/c', "`"$psExe`" -NoProfile -EncodedCommand $encoded") -PassThru -Wait -NoNewWindow
    Write-Host "[3/3] Processus cmd.exe (PID $($proc.Id)) terminé avec code $($proc.ExitCode)." -ForegroundColor Green
} finally {
    Remove-Item Env:SENTINEL_BUREAU_SIM_DIR -ErrorAction SilentlyContinue
}

if ($Cleanup -and (Test-Path -LiteralPath $simDir)) {
    Get-ChildItem -Path $simDir -Filter 'rapport_leurre_*.locked.txt' -File | Remove-Item -Force
    Write-Host 'Fichiers leurres nettoyés après exécution (-Cleanup).' -ForegroundColor DarkGray
}
Write-Host "Heure locale d’exécution : $($startedAt.ToString('yyyy-MM-dd HH:mm:ss'))"
