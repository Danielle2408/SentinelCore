[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$statusPath = Join-Path $env:LOCALAPPDATA 'SentinelCore\Demon1Learning\status.json'

if (-not (Test-Path -LiteralPath $statusPath)) {
    throw "D1 ne publie pas son état. Démarre la collecte D1 dans SentinelCore puis relance ce scénario. État attendu : $statusPath"
}
$before = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
if ($before.active -ne $true) { throw 'La collecte D1 est arrêtée. Démarre-la dans SentinelCore avant la démonstration.' }
$statusAge = [DateTimeOffset]::UtcNow - (Get-Item -LiteralPath $statusPath).LastWriteTimeUtc
if ($statusAge.TotalSeconds -gt 30) { throw 'Le statut D1 est ancien : le démon ne semble plus actualiser son état. Redémarre la protection avant la démonstration.' }
$beforeObservedAt = if ($before.behaviorAssessment) { [string]$before.behaviorAssessment.observedAtUtc } else { '' }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SentinelD1RapidDemo {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    public static bool IsNotepadForeground() {
        uint pid; var hwnd = GetForegroundWindow(); GetWindowThreadProcessId(hwnd, out pid);
        try { return System.Diagnostics.Process.GetProcessById((int)pid).ProcessName.Equals("notepad", StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }
}
'@

Write-Host "D1 · Démonstration d'une rafale de frappe humaine" -ForegroundColor Cyan
Write-Host "Cette fois, aucune frappe n'est générée par le script : il faut taper physiquement."
$notepad = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\notepad.exe') -PassThru
Start-Sleep -Milliseconds 1200
$shell = New-Object -ComObject WScript.Shell
[void]$shell.AppActivate($notepad.Id)
Start-Sleep -Milliseconds 400
if (-not [SentinelD1RapidDemo]::IsNotepadForeground()) {
    throw "Notepad n'a pas reçu le focus. Clique sur sa fenêtre, puis relance ce scénario."
}

[System.Windows.Forms.MessageBox]::Show(
    "À la fermeture de cette fenêtre, tape physiquement la lettre x de façon continue et aussi vite que possible pendant 3 secondes dans Notepad. Ne saisis aucun mot de passe ni donnée personnelle.",
    'SentinelCore · test de cadence D1',
    [System.Windows.Forms.MessageBoxButtons]::OK,
    [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null

[void]$shell.AppActivate($notepad.Id)
Start-Sleep -Milliseconds 250
if (-not [SentinelD1RapidDemo]::IsNotepadForeground()) {
    throw "Notepad n'a plus le focus. Relance le scénario puis laisse Notepad au premier plan."
}
Write-Host 'Tape maintenant x pendant 3 secondes dans Notepad. Le test commence dès maintenant.' -ForegroundColor Yellow
$testEnd = (Get-Date).AddSeconds(3)
while ((Get-Date) -lt $testEnd) { Start-Sleep -Milliseconds 100 }
Write-Host 'Fenêtre de frappe terminée. Attente du calcul D1 et de la transmission D3…' -ForegroundColor Yellow

$deadline = (Get-Date).AddSeconds(24)
$detected = $false
do {
    Start-Sleep -Milliseconds 500
    try { $current = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json } catch { continue }
    if ($current.active -ne $true) { throw "La collecte D1 s'est arrêtée pendant le test." }
    $statusAge = [DateTimeOffset]::UtcNow - (Get-Item -LiteralPath $statusPath).LastWriteTimeUtc
    if ($statusAge.TotalSeconds -gt 30) { throw 'Le statut D1 ne se met plus à jour; le démon a peut-être quitté la collecte.' }
    $assessment = $current.behaviorAssessment
    $reasons = if ($assessment) { @($assessment.reasonCodes) } else { @() }
    if ($assessment -and $assessment.shouldNotifyDemon3 -eq $true -and $reasons.Contains('TYPING_BURST_ULTRA_FAST') -and [string]$assessment.observedAtUtc -ne $beforeObservedAt) {
        $detected = $true
        Write-Host 'RÉSULTAT D1 : cadence de frappe ultra-rapide détectée; la fenêtre est signalée comme atypique.' -ForegroundColor Green
        Write-Host ("Déviation : {0}% · confiance : {1:P0} · motifs : {2}" -f $assessment.deviationPercent, $assessment.confidence, ($assessment.reasonCodes -join ', '))
        break
    }
} while ((Get-Date) -lt $deadline)

if (-not $detected) {
    throw "Le seuil de rafale n'a pas été atteint. Il faut environ 10 touches en moins d'une seconde ou 420 touches/minute. État : $statusPath"
}

Write-Host 'La fenêtre atypique ne devrait pas enrichir le profil propriétaire; D3 doit afficher une activité D1.'
Write-Host 'Ferme la fenêtre Notepad sans enregistrer pour supprimer le texte de démonstration.'
Read-Host 'Appuie sur Entrée pour fermer ce script'
