[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$WithInputBurst,
    [switch]$CleanupAfter,
    [switch]$DryCheck
)

$ErrorActionPreference = 'Stop'
$startedAt = Get-Date
$desktop = [Environment]::GetFolderPath('Desktop')
$simDir = Join-Path $desktop 'SentinelCore-Simulation-Bureau'

Write-Host "==========================================================================" -ForegroundColor Cyan
Write-Host " SentinelCore - Simulation d'attaque coordonnée sur le Bureau" -ForegroundColor Cyan
Write-Host " 1) Antivirus Defender (dépôt EICAR -> détection + quarantaine)" -ForegroundColor White
Write-Host " 2) Chaîne suspecte cmd.exe -> powershell.exe -EncodedCommand + rafale fichiers" -ForegroundColor White
Write-Host " 3) Rafale clavier/souris optionnelle (-WithInputBurst) pour solliciter D1 + verrouillage" -ForegroundColor White
Write-Host "==========================================================================" -ForegroundColor Cyan

if ($DryCheck) {
    & (Join-Path $PSScriptRoot 'Simulation-Bureau-01-Depot-Malware-EICAR.ps1') -DryCheck
    & (Join-Path $PSScriptRoot 'Simulation-Bureau-02-Chaine-PowerShell-Fichiers.ps1') -DryCheck
    Write-Host '[DryCheck] Orchestrateur complet vérifié sans erreur.' -ForegroundColor Green
    return
}

if (-not $Force) {
    Write-Host "IMPORTANT : Lance d'abord SentinelCore Control Center (D1, D2, D3 démarrés)." -ForegroundColor Yellow
    if ((Read-Host 'Tape OUI pour exécuter la simulation complète sur le Bureau') -cne 'OUI') {
        Write-Host 'Simulation annulée.'
        exit 1
    }
}

Write-Host "`n>>> ÉTAPE 1/3 : Attaque simulée détectable par l'antivirus (EICAR sur le Bureau)..." -ForegroundColor Yellow
& (Join-Path $PSScriptRoot 'Simulation-Bureau-01-Depot-Malware-EICAR.ps1') -Force

Write-Host "`n>>> ÉTAPE 2/3 : Chaîne PowerShell suspecte + rafale de fichiers sur le Bureau..." -ForegroundColor Yellow
& (Join-Path $PSScriptRoot 'Simulation-Bureau-02-Chaine-PowerShell-Fichiers.ps1') -Force

if ($WithInputBurst) {
    Write-Host "`n>>> ÉTAPE 3/3 : Rafale rapide clavier/souris (SendInput) pour solliciter D1 + verrouillage..." -ForegroundColor Yellow
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading;

public static class DesktopAttackInputBurst {
    [StructLayout(LayoutKind.Sequential)]
    struct INPUT { public uint type; public INPUTUNION U; }
    [StructLayout(LayoutKind.Explicit)]
    struct INPUTUNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)]
    struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)]
    struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }

    [DllImport("user32.dll")] static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    public static void SendBurst(int iterations) {
        int size = Marshal.SizeOf<INPUT>();
        for (int i = 0; i < iterations; i++) {
            int dx = (i % 2 == 0) ? 20 : -20;
            int dy = (i % 4 < 2) ? 14 : -14;
            var inputs = new INPUT[3];
            inputs[0].type = 0;
            inputs[0].U.mi = new MOUSEINPUT { dx = dx, dy = dy, dwFlags = 0x0001 };
            inputs[1].type = 1;
            inputs[1].U.ki = new KEYBDINPUT { wVk = 0x41, dwFlags = 0 }; // A down
            inputs[2].type = 1;
            inputs[2].U.ki = new KEYBDINPUT { wVk = 0x41, dwFlags = 0x0002 }; // A up
            SendInput((uint)inputs.Length, inputs, size);
            Thread.Sleep(30);
        }
    }
}
'@
    $notepad = Start-Process -FilePath 'notepad.exe' -PassThru
    Start-Sleep -Milliseconds 700
    try {
        [DesktopAttackInputBurst]::SendBurst(45)
        Write-Host 'Rafale clavier/souris envoyée (drapeau INJECTED + cadence élevée captés par D1).' -ForegroundColor Green
    } finally {
        if ($notepad -and -not $notepad.HasExited) { $notepad.Kill() }
    }
} else {
    Write-Host "`n>>> ÉTAPE 3/3 ignorée (ajoute -WithInputBurst pour tester en même temps la rafale D1 / verrouillage)." -ForegroundColor DarkGray
}

Write-Host "`n>>> Attente de la corrélation D2 -> D3 -> Gemini/Ollama (5 secondes)..." -ForegroundColor Cyan
Start-Sleep -Seconds 5

$d1StatusPath = Join-Path $env:LOCALAPPDATA 'SentinelCore\Demon1Learning\status.json'
if (Test-Path -LiteralPath $d1StatusPath) {
    try {
        $d1 = Get-Content -LiteralPath $d1StatusPath -Raw | ConvertFrom-Json
        Write-Host "`n--- État D1 ---" -ForegroundColor Cyan
        Write-Host "Collecte active : $($d1.active) | État : $($d1.State) | Calibration : $($d1.CalibrationProgressPercent)%"
        if ($d1.behaviorSummary) { Write-Host "Synthèse D1 : $($d1.behaviorSummary)" -ForegroundColor Yellow }
    } catch {}
}

$d3ReportsDir = Join-Path $env:LOCALAPPDATA 'SentinelCore\Demon3\reports'
if (Test-Path -LiteralPath $d3ReportsDir) {
    $recent = Get-ChildItem -Path $d3ReportsDir -Filter '*.txt' -File |
        Where-Object { $_.LastWriteTime -ge $startedAt.AddSeconds(-3) } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 3
    Write-Host "`n--- Rapports D3 générés pendant cette simulation ($($recent.Count)) ---" -ForegroundColor Cyan
    foreach ($rep in $recent) {
        Write-Host ">> $($rep.Name)" -ForegroundColor Yellow
        Get-Content -LiteralPath $rep.FullName -Raw | Write-Host
    }
}

if ($CleanupAfter -and (Test-Path -LiteralPath $simDir)) {
    Remove-Item -LiteralPath $simDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Dossier de simulation nettoyé : $simDir" -ForegroundColor DarkGray
} else {
    Write-Host "`nDossier de simulation conservé sur le Bureau pour inspection : $simDir" -ForegroundColor Green
}
