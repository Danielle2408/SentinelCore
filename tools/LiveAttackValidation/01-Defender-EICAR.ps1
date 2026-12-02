[CmdletBinding()]
param(
    [switch]$NonInteractive,
    [ValidateRange(1, 300)]
    [int]$TimeoutSeconds = 90,
    [guid]$RunId = [guid]::NewGuid()
)

$ErrorActionPreference = 'Stop'

function Get-EicarDefenderEvidence([string]$TestPath, [datetime]$StartedAt) {
    $filter = @{
        LogName = 'Microsoft-Windows-Windows Defender/Operational'
        Id = 1116, 1117
        StartTime = $StartedAt
    }
    try {
        $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') { return }
        throw
    }

    foreach ($event in $events) {
        $data = @{}
        foreach ($field in ([xml]$event.ToXml()).Event.EventData.Data) {
            $data[$field.Name] = [string]$field.'#text'
        }
        $resource = [string]$data['Path'] -replace '^file:_', ''
        if (-not [string]::Equals($resource, $TestPath, [StringComparison]::OrdinalIgnoreCase)) { continue }

        if ($event.Id -eq 1116 -or ($event.Id -eq 1117 -and $data['Action ID'] -eq '2' -and
                $data['Error Code'] -match '^(0x)?0+$')) {
            [pscustomobject]@{ EventId = $event.Id; RecordId = $event.RecordId }
        }
    }
}

$runDir = Join-Path (Join-Path $env:LOCALAPPDATA 'SentinelCore\LiveValidation') $RunId.ToString('N')
$testFile = Join-Path $runDir 'eicar.com.txt'
$result = [pscustomobject]@{
    RunId = $RunId
    TestFile = $testFile
    Status = 'UNAVAILABLE'
    Detected = $false
    Quarantined = $false
    DetectionEventRecordId = $null
    QuarantineEventRecordId = $null
    Diagnostic = $null
}

Write-Host 'Test réel de Microsoft Defender avec le fichier inoffensif EICAR.' -ForegroundColor Yellow
if (-not $NonInteractive -and (Read-Host 'Tape OUI pour lancer le test') -cne 'OUI') {
    $result.Status = 'CANCELLED'
    $result.Diagnostic = 'Test annulé.'
    return $result
}

$scanJob = $null
$notes = @()
try {
    $defender = Get-MpComputerStatus -ErrorAction Stop
    if (-not $defender.AMServiceEnabled -or -not $defender.AntivirusEnabled) {
        throw 'Microsoft Defender Antivirus est indisponible sur ce poste.'
    }
    $log = Get-WinEvent -ListLog 'Microsoft-Windows-Windows Defender/Operational' -ErrorAction Stop
    if (-not $log.IsEnabled) { throw 'Le journal opérationnel de Microsoft Defender est désactivé.' }
    $null = New-Item -ItemType Directory -Path $runDir
    $runDir = (Get-Item -LiteralPath $runDir).FullName
    $testFile = Join-Path $runDir 'eicar.com.txt'
    $result.TestFile = $testFile
    $sample = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!' + '$' + 'H+H*'
    $startedAt = Get-Date
    try {
        [System.IO.File]::WriteAllText($testFile, $sample, [System.Text.Encoding]::ASCII)
    } catch {
        # Defender peut intervenir avant la fin de l'écriture.
        $notes += "Écriture interceptée ou refusée ($($_.Exception.GetBaseException().Message))."
    }

    if (Test-Path -LiteralPath $testFile -PathType Leaf) {
        try {
            Write-Host "Demande d’analyse du dossier de test à Microsoft Defender."
            $scanJob = Start-MpScan -ScanType CustomScan -ScanPath $runDir -AsJob -ErrorAction Stop
        } catch {
            $notes += "Analyse personnalisée indisponible ($($_.Exception.GetBaseException().Message))."
        }
    }

    $deadline = $startedAt.AddSeconds($TimeoutSeconds)
    do {
        foreach ($evidence in (Get-EicarDefenderEvidence -TestPath $testFile -StartedAt $startedAt)) {
            if ($evidence.EventId -eq 1116 -and -not $result.Detected) {
                $result.Detected = $true
                $result.DetectionEventRecordId = $evidence.RecordId
                Write-Host "Détection EICAR confirmée par Defender (1116, enregistrement $($evidence.RecordId))." -ForegroundColor Yellow
            }
            if ($evidence.EventId -eq 1117 -and -not $result.Quarantined) {
                $result.Quarantined = $true
                $result.QuarantineEventRecordId = $evidence.RecordId
                Write-Host "Mise en quarantaine confirmée par Defender (1117, enregistrement $($evidence.RecordId))." -ForegroundColor Green
            }
        }
        if ($result.Detected -and $result.Quarantined) { break }

        if ($scanJob -and $scanJob.State -in 'Completed', 'Failed', 'Stopped') {
            try { $null = Receive-Job -Job $scanJob -ErrorAction Stop }
            catch { $notes += "Résultat de l’analyse personnalisée indisponible ($($_.Exception.GetBaseException().Message))." }
            Remove-Job -Job $scanJob
            $scanJob = $null
        }
        if ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
    } while ((Get-Date) -lt $deadline)

    if ($result.Quarantined) {
        $result.Status = 'QUARANTINED'
        $result.Diagnostic = 'Defender a confirmé la mise en quarantaine du fichier de test.'
    } elseif ($result.Detected) {
        $result.Status = 'DETECTED_WITHOUT_CONFIRMED_QUARANTINE'
        $result.Diagnostic = 'Defender a signalé EICAR. Son journal ne confirme aucune mise en quarantaine pour ce test.'
    } else {
        $result.Status = 'NO_DETECTION'
        $result.Diagnostic = 'Le journal Defender ne confirme aucune détection ni quarantaine pour ce test.'
    }
} catch {
    $result.Diagnostic = $_.Exception.GetBaseException().Message
} finally {
    if ($scanJob) { Remove-Job -Job $scanJob -Force -ErrorAction SilentlyContinue }
}

if (-not $result.Quarantined -and $notes.Count -gt 0) {
    $result.Diagnostic = (@($result.Diagnostic) + $notes) -join ' '
}
if (-not $result.Quarantined) {
    Write-Host $result.Diagnostic -ForegroundColor Yellow
}
if (Test-Path -LiteralPath $runDir -PathType Container) {
    try {
        Set-Content -LiteralPath (Join-Path $runDir 'result.txt') -Encoding UTF8 -Value @(
            "Fichier de test : $testFile"
            "Détection (1116) : $($result.DetectionEventRecordId)"
            "Quarantaine (1117) : $($result.QuarantineEventRecordId)"
            $result.Diagnostic
        )
    } catch {
        Write-Warning "Le résultat Defender n’a pas pu être enregistré dans le dossier de test."
    }
}
$result
