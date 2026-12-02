[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LocalHttpServer.ps1')

$root = Join-Path $env:LOCALAPPDATA 'SentinelCore\LiveValidation'
$runDir = Join-Path $root ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $runDir -Force | Out-Null
$requestLog = Join-Path $runDir 'click-log.txt'

$emailPage = @'
<!doctype html><html lang="fr"><meta charset="utf-8"><title>Exercice SentinelCore</title>
<body style="font:18px Segoe UI, sans-serif; max-width:700px; margin:3em auto; color:#172033">
<h1>Message reçu</h1><p>Un document partagé attend votre consultation.</p>
<p><a style="display:inline-block;padding:12px 18px;background:#1769aa;color:white" href="/clicked">Consulter le document partagé</a></p>
<p>Exercice local : n’entrez aucun mot de passe et ne téléchargez rien.</p></body></html>
'@
$clickedPage = @'
<!doctype html><html lang="fr"><meta charset="utf-8"><title>Exercice terminé</title>
<body style="font:18px Segoe UI, sans-serif; max-width:700px; margin:3em auto">
<h1>Clic enregistré</h1><p>Exercice terminé. Aucun identifiant ni texte saisi n’a été collecté.</p></body></html>
'@

$server = [SentinelLocalHttpServer]::new($requestLog)
try {
    $server.AddRoute('/', 'text/html; charset=utf-8', $emailPage)
    $server.AddRoute('/clicked', 'text/html; charset=utf-8', $clickedPage)
    $server.Start()
    $url = $server.BaseUri.AbsoluteUri
    Write-Host 'Exercice de lien trompeur local, sans collecte des identifiants.' -ForegroundColor Yellow
    Write-Host "Page : $url"
    Write-Host 'Le serveur écoute seulement sur cette machine. Le journal contient les chemins visités et la date UTC.'
    Write-Host 'D1 doit être démarré avec un profil propriétaire enrôlé pour observer interaction réelle.'
    Start-Process $url
    Write-Host 'Clique éventuellement sur « Consulter le document partagé », puis reviens ici et appuie sur Entrée pour arrêter.'
    [void](Read-Host)
} finally {
    $server.Dispose()
}

Write-Host "Journal local des visites : $requestLog"
Write-Host 'Vérifie si D1 a réellement collecté le contexte et si les accès loopback apparaissent dans D2.'
Write-Host 'SentinelCore ne possède pas de détecteur spécialisé de phishing : un clic seul ne doit pas être présenté comme une attaque détectée.'
