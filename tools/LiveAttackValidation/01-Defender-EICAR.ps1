[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$testRoot = Join-Path $env:LOCALAPPDATA 'SentinelCore\LiveValidation'
$runId = [guid]::NewGuid().ToString('N')
$runDir = Join-Path $testRoot $runId
$testFile = Join-Path $runDir 'eicar.com.txt'
$summaryFile = Join-Path $runDir 'result.txt'

Write-Host 'Test réel et bénin de Microsoft Defender (EICAR).' -ForegroundColor Yellow
Write-Host 'Defender doit détecter et peut mettre en quarantaine le fichier de test.'
Write-Host 'Aucun malware réel ne sera lancé. Démarre SentinelCore pour observer cet événement Defender.'
if ((Read-Host 'Tape OUI pour continuer') -cne 'OUI') { Write-Host 'Annulé.'; exit 1 }

try {
    $status = Get-MpComputerStatus -ErrorAction Stop
    if (-not $status.AMServiceEnabled -or -not $status.AntivirusEnabled) {
        throw 'Microsoft Defender Antivirus ne semble pas actif; aucun fichier de test ne sera créé.'
    }
    if (-not (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) {
        throw 'La commande Start-MpScan est indisponible sur cette édition de Windows.'
    }

    New-Item -ItemType Directory -Path $runDir -Force | Out-Null
    $eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!' + '$' + 'H+H*'
    $createdAt = Get-Date
    [System.IO.File]::WriteAllText($testFile, $eicar, [System.Text.Encoding]::ASCII)
    Write-Host "Fichier EICAR créé dans le dossier dédié : $runDir"
    Write-Host 'Demande une analyse personnalisée à Microsoft Defender...'
    Start-MpScan -ScanType CustomScan -ScanPath $runDir -ErrorAction Stop

    $deadline = (Get-Date).AddSeconds(90)
    $detected = $false
    do {
        try {
            $events = Get-WinEvent -FilterHashtable @{
                LogName = 'Microsoft-Windows-Windows Defender/Operational'
                Id = 1116, 1117
                StartTime = $createdAt.AddSeconds(-5)
            } -MaxEvents 30 -ErrorAction Stop
            $detected = @($events | Where-Object {
                $_.TimeCreated -ge $createdAt.AddSeconds(-2) -and
                ($_.Message -match '(?i)eicar' -or $_.Message.IndexOf($runDir, [StringComparison]::OrdinalIgnoreCase) -ge 0)
            }).Count -gt 0
        } catch { $detected = $false }
        if (-not $detected) { Start-Sleep -Seconds 3 }
    } while (-not $detected -and (Get-Date) -lt $deadline)

    $result = if ($detected) { 'Defender a écrit un événement 1116/1117 après le début du test.' } else { 'Aucun événement Defender 1116/1117 visible dans les 90 secondes; vérifier Defender et les journaux.' }
    Set-Content -LiteralPath $summaryFile -Value @("Début local : $($createdAt.ToString('O'))", $result) -Encoding UTF8
    Write-Host $result
    Write-Host 'Consulte SentinelCore > activités D2/D3 et vérifie si alerte transmise.'
    if (Test-Path -LiteralPath $testFile) {
        Write-Host 'Le fichier existe encore. Defender ne semble pas avoir pris le fichier en charge; ne pas ouvrir ce fichier.' -ForegroundColor Yellow
        Write-Host "Il reste dans le dossier de test : $runDir"
    } else {
        Write-Host 'Defender a probablement mis le fichier en quarantaine.'
    }
} catch {
    Write-Error $_
    exit 2
}
