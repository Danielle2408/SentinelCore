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

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SentinelD1DemoInput {
    [StructLayout(LayoutKind.Sequential)]
    public struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public UIntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Explicit)]
    public struct INPUTUNION { [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)]
    public struct INPUT { public uint type; public INPUTUNION U; }
    public const uint INPUT_KEYBOARD = 1;
    public const uint KEYEVENTF_KEYUP = 0x0002;
    public const uint KEYEVENTF_UNICODE = 0x0004;
    [DllImport("user32.dll", SetLastError=true)] public static extern uint SendInput(uint count, INPUT[] inputs, int size);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    public static bool IsNotepadForeground() {
        uint pid; var hwnd = GetForegroundWindow(); GetWindowThreadProcessId(hwnd, out pid);
        try { return System.Diagnostics.Process.GetProcessById((int)pid).ProcessName.Equals("notepad", StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }
    public static void TypeDemoText(string text, int delayMilliseconds) {
        foreach (char ch in text) {
            var down = new INPUT { type = INPUT_KEYBOARD, U = new INPUTUNION { ki = new KEYBDINPUT { wScan = ch, dwFlags = KEYEVENTF_UNICODE } } };
            var up = new INPUT { type = INPUT_KEYBOARD, U = new INPUTUNION { ki = new KEYBDINPUT { wScan = ch, dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP } } };
            var sent = SendInput(1, new INPUT[] { down }, Marshal.SizeOf(typeof(INPUT)));
            if (sent != 1) throw new InvalidOperationException("Windows a refusé l'injection de test.");
            SendInput(1, new INPUT[] { up }, Marshal.SizeOf(typeof(INPUT)));
            System.Threading.Thread.Sleep(delayMilliseconds);
        }
    }
}
'@

Write-Host "D1 · Démonstration d'entrées logicielles injectées" -ForegroundColor Cyan
Write-Host 'Le texte de test est inoffensif et reste dans une fenêtre Notepad non enregistrée.'
$notepad = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\notepad.exe') -PassThru
Start-Sleep -Milliseconds 1200
$shell = New-Object -ComObject WScript.Shell
[void]$shell.AppActivate($notepad.Id)
Start-Sleep -Milliseconds 400
if (-not [SentinelD1DemoInput]::IsNotepadForeground()) {
    throw "Notepad n'a pas reçu le focus. Clique sur sa fenêtre, puis relance ce scénario."
}

[SentinelD1DemoInput]::TypeDemoText('SENTINELCORE DEMO INPUT AUTOMATION 12345 ', 18)
Write-Host 'Entrées envoyées dans Notepad. Attente du cycle de collecte D1 et du rapport D3…' -ForegroundColor Yellow

$deadline = (Get-Date).AddSeconds(28)
$detected = $false
do {
    Start-Sleep -Milliseconds 500
    try { $current = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json } catch { continue }
    if ($current.active -ne $true) { throw "La collecte D1 s'est arrêtée pendant le test." }
    $statusAge = [DateTimeOffset]::UtcNow - (Get-Item -LiteralPath $statusPath).LastWriteTimeUtc
    if ($statusAge.TotalSeconds -gt 30) { throw 'Le statut D1 ne se met plus à jour; le démon a peut-être quitté la collecte.' }
    $assessment = $current.behaviorAssessment
    $reasons = if ($assessment) { @($assessment.reasonCodes) } else { @() }
    if ($assessment -and $assessment.shouldNotifyDemon3 -eq $true -and $reasons.Contains('SYNTHETIC_INPUT_DETECTED') -and [string]$assessment.observedAtUtc -ne $beforeObservedAt) {
        $detected = $true
        Write-Host "RÉSULTAT D1 : entrée injectée détectée et exclue de l'apprentissage." -ForegroundColor Green
        Write-Host ("Décision D1 : {0} · motifs : {1}" -f $assessment.operatorAssessment, ($assessment.reasonCodes -join ', '))
        break
    }
} while ((Get-Date) -lt $deadline)

if (-not $detected) {
    throw "Aucun signal D1 SYNTHETIC_INPUT_DETECTED n'a été publié dans le délai. Vérifie que D1 est actif et connecté à D3. État : $statusPath"
}

Write-Host 'Dans SentinelCore, ouvre Activités D2/D3 ou les rapports : le signal D1 est corrélé et D3 conserve une décision locale.'
Write-Host 'Ferme la fenêtre Notepad sans enregistrer pour supprimer le texte de démonstration.'
Read-Host 'Appuie sur Entrée pour fermer ce script'
