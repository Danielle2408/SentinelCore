# SentinelCore demonstration for a signed-in Windows operator.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Invoke-CenterRequest {
    param(
        [Parameter(Mandatory)][string]$PipeName,
        [Parameter(Mandatory)][string]$Command,
        [Parameter(Mandatory)][int]$TimeoutMilliseconds
    )
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', $PipeName, [System.IO.Pipes.PipeDirection]::InOut,
        [System.IO.Pipes.PipeOptions]::Asynchronous)
    try {
        $pipe.Connect(3000)
        $encoding = [System.Text.UTF8Encoding]::new($false)
        $writer = [System.IO.StreamWriter]::new($pipe, $encoding, 256, $true)
        $reader = [System.IO.StreamReader]::new($pipe, $encoding, $false, 256, $true)
        try {
            $writer.NewLine = "`n"
            $writer.AutoFlush = $true
            $writer.WriteLine($Command)
            $reply = $reader.ReadLineAsync()
            if (-not $reply.Wait($TimeoutMilliseconds)) {
                throw 'Délai dépassé en attendant la réponse du Centre de contrôle.'
            }
            if ([string]::IsNullOrWhiteSpace($reply.Result)) {
                throw 'Le Centre de contrôle a fermé la connexion sans réponse.'
            }
            return $reply.Result
        } finally {
            $reader.Dispose()
            $writer.Dispose()
        }
    } finally {
        $pipe.Dispose()
    }
}

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$sha256 = [System.Security.Cryptography.SHA256]::Create()
try {
    $sidBytes = [System.Text.Encoding]::UTF8.GetBytes($identity.User.Value)
    $key = [System.BitConverter]::ToString($sha256.ComputeHash($sidBytes)).Replace('-', '').Substring(0, 20)
} finally {
    $sha256.Dispose()
    $identity.Dispose()
}
$pipeName = "SentinelCore.ControlCenter.Demonstration.$key"
$correlation = [Guid]::NewGuid()
$correlationId = $correlation.ToString('N')

Write-Host "Démonstration SentinelCore • dossier $correlationId" -ForegroundColor Cyan
try {
    $ready = Invoke-CenterRequest -PipeName $pipeName -Command 'PING' -TimeoutMilliseconds 3000
    if ($ready -cne 'READY') { throw 'Fonction de démonstration indisponible.' }
} catch {
    throw "Ouvre le Centre de contrôle 10.9 mis à jour et connecte-toi avec le compte Windows courant. $($_.Exception.Message)"
}

Write-Host '1/3 • Détection et quarantaine Microsoft Defender (fichier de test EICAR)'
$eicar = & (Join-Path $PSScriptRoot '01-Defender-EICAR.ps1') -NonInteractive -TimeoutSeconds 90 -RunId $correlation
if (-not $eicar.Detected -or -not $eicar.Quarantined) {
    throw "La détection et la quarantaine doivent être confirmées pour poursuivre. $($eicar.Diagnostic)"
}
Write-Host "    Détection 1116 et quarantaine 1117 confirmées (journal $($eicar.DetectionEventRecordId) / $($eicar.QuarantineEventRecordId))." -ForegroundColor Green

Write-Host '2/3 et 3/3 • Verrouillage plein écran et alerte Telegram'
Write-Host '    Confirme la démonstration dans le Centre de contrôle.' -ForegroundColor Yellow
$reply = Invoke-CenterRequest -PipeName $pipeName -Command "DEMO $correlationId" -TimeoutMilliseconds 180000
$result = $reply | ConvertFrom-Json -ErrorAction Stop
if ($result.correlationId -cne $correlationId) {
    throw 'La réponse du Centre de contrôle ne correspond pas à cette démonstration.'
}

if ($result.lockDisplayed) {
    Write-Host '    Verrouillage SentinelCore affiché.' -ForegroundColor Green
    if ($result.ownerAuthenticated) {
        Write-Host "    Identité confirmée sur l’écran de verrouillage." -ForegroundColor Green
    } else {
        Write-Host "    Identité non confirmée sur l’écran de verrouillage." -ForegroundColor Yellow
    }
}
if ($result.telegramStatus -eq 'SENT') {
    Write-Host '    Alerte de démonstration acceptée par Telegram.' -ForegroundColor Green
}
if ($result.status -ne 'COMPLETED' -or -not $result.lockDisplayed -or $result.telegramStatus -ne 'SENT') {
    throw "Démonstration incomplète. Centre : $($result.status). Telegram : $($result.telegramStatus) $($result.telegramReason)."
}
