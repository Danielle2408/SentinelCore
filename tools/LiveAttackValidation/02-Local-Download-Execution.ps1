[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LocalHttpServer.ps1')

$root = Join-Path $env:LOCALAPPDATA 'SentinelCore\LiveValidation'
$runDir = Join-Path $root ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $runDir -Force | Out-Null
$downloadPath = Join-Path $runDir 'benign-payload.ps1'
$requestLog = Join-Path $runDir 'http-requests.log'

$payload = @'
$ErrorActionPreference = 'Stop'
$marker = Join-Path $PSScriptRoot 'execution-confirmed.txt'
Set-Content -LiteralPath $marker -Value ("ExecutedAtUtc=" + [DateTime]::UtcNow.ToString('O')) -Encoding ASCII
Write-Output 'Charge utile inoffensive exécutée : un marqueur a été créé dans le dossier de test.'
'@

$server = [SentinelLocalHttpServer]::new($requestLog)
try {
    $server.AddRoute('/benign-payload.ps1', 'text/plain; charset=utf-8', $payload)
    $server.Start()
    $url = [Uri]::new($server.BaseUri, 'benign-payload.ps1').AbsoluteUri
    Write-Host "Téléchargement local depuis $url"
    Write-Host 'Le serveur écoute uniquement sur 127.0.0.1; aucune connexion vers un site extérieur ne part du poste.'
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    try {
        $bytes = $client.GetByteArrayAsync($url).GetAwaiter().GetResult()
        [System.IO.File]::WriteAllBytes($downloadPath, $bytes)
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }
} finally {
    $server.Dispose()
}

Write-Host 'Lancement réel de Windows PowerShell sur le script téléchargé (il crée uniquement un marqueur local).'
$powershell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$child = Start-Process -FilePath $powershell -ArgumentList @('-NoProfile', '-File', ('"' + $downloadPath + '"')) -PassThru -Wait -NoNewWindow
$marker = Join-Path $runDir 'execution-confirmed.txt'
if ($child.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $marker)) {
    throw "Échec du script bénin (code $($child.ExitCode)). Les règles de sécurité restent inchangées."
}

Write-Host "Processus lancé (PID $($child.Id)); marqueur écrit : $marker" -ForegroundColor Green
Write-Host "Journal des requêtes localhost : $requestLog"
Write-Host 'Dans SentinelCore, vérifie les événements WindowsProcessMonitor / Sysmon / PowerShell disponibles et leur corrélation.'
Write-Host 'La détection de la chaîne de téléchargement dépend des sources Windows actives et de leur corrélation par D2.'
