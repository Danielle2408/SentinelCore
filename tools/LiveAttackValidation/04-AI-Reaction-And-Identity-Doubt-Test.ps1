[CmdletBinding()]
param(
    [switch]$RunInputBurst,
    [switch]$SkipOllamaProbe,
    [string]$Model = 'gemma3:1b',
    [string]$OllamaUri = 'http://127.0.0.1:11434/api/chat'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
. (Join-Path $PSScriptRoot 'LocalHttpServer.ps1')

$root = Join-Path $env:LOCALAPPDATA 'SentinelCore\LiveValidation'
$runDir = Join-Path $root ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $runDir -Force | Out-Null
$startedUtc = [DateTimeOffset]::UtcNow
$requestLog = Join-Path $runDir 'http-requests.log'
$downloadPath = Join-Path $runDir 'simulated-threat-indicator.ps1'
$marker = Join-Path $runDir 'indicator-confirmed.txt'

Write-Host '=== SentinelCore : Scénario 04 — Simulation inoffensive & Réaction IA ===' -ForegroundColor Cyan
Write-Host "Dossier de validation : $runDir"
Write-Host 'Aucune modification système, aucune persistance, aucun désarmement de Defender.'

# 1) Simulation technique bénigne (chaîne loopback + PowerShell EncodedCommand inoffensif)
$payload = @'
$ErrorActionPreference = 'Stop'
# Chaîne de test bénigne contenant des mots-clés surveillés uniquement à titre d'indicateur inerte :
$sampleSignature = 'Test-Indicator-FromBase64String-Invoke-Expression-Benign'
$outFile = $env:SENTINEL_VALIDATION_MARKER
if (-not [string]::IsNullOrWhiteSpace($outFile)) {
    Set-Content -LiteralPath $outFile -Value ("ValidatedAtUtc=" + [DateTimeOffset]::UtcNow.ToString('O') + ";Tag=" + $sampleSignature) -Encoding ASCII
}
Write-Output 'Simulation technique bénigne exécutée avec succès.'
'@

$server = [SentinelLocalHttpServer]::new($requestLog)
try {
    $server.AddRoute('/simulated-threat-indicator.ps1', 'text/plain; charset=utf-8', $payload)
    $server.Start()
    $url = [Uri]::new($server.BaseUri, 'simulated-threat-indicator.ps1').AbsoluteUri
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

$env:SENTINEL_VALIDATION_MARKER = $marker
try {
    $powershell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $commandText = "& '$downloadPath'"
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($commandText))
    $child = Start-Process -FilePath $powershell -ArgumentList @('-NoProfile', '-EncodedCommand', $encoded) -PassThru -Wait -NoNewWindow
    Write-Host "[1/3] Chaîne PowerShell EncodedCommand bénigne lancée (PID $($child.Id), code $($child.ExitCode))." -ForegroundColor Green
} finally {
    Remove-Item Env:SENTINEL_VALIDATION_MARKER -ErrorAction SilentlyContinue
}

# 2) Rafale rapide clavier/souris pour solliciter D1 (sur demande explicite -RunInputBurst)
if ($RunInputBurst) {
    Write-Host "[2/3] Lancement d'une rafale rapide souris + clavier sur Notepad temporaire (3 secondes)..." -ForegroundColor Yellow
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading;

public static class SentinelInputBurst {
    [StructLayout(LayoutKind.Sequential)]
    struct INPUT { public uint type; public INPUTUNION U; }
    [StructLayout(LayoutKind.Explicit)]
    struct INPUTUNION { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)]
    struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)]
    struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }

    [DllImport("user32.dll")] static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

    public static void RunSafeBurst(int iterations) {
        int size = Marshal.SizeOf<INPUT>();
        for (int i = 0; i < iterations; i++) {
            int dx = (i % 2 == 0) ? 18 : -18;
            int dy = (i % 4 < 2) ? 12 : -12;
            var inputs = new INPUT[3];
            inputs[0].type = 0; // INPUT_MOUSE
            inputs[0].U.mi = new MOUSEINPUT { dx = dx, dy = dy, dwFlags = 0x0001 }; // MOUSEEVENTF_MOVE
            inputs[1].type = 1; // INPUT_KEYBOARD
            inputs[1].U.ki = new KEYBDINPUT { wVk = 0x20, dwFlags = 0 }; // SPACE down
            inputs[2].type = 1;
            inputs[2].U.ki = new KEYBDINPUT { wVk = 0x20, dwFlags = 0x0002 }; // SPACE up
            SendInput((uint)inputs.Length, inputs, size);
            Thread.Sleep(35);
        }
    }
}
'@
    $notepad = Start-Process -FilePath 'notepad.exe' -PassThru
    Start-Sleep -Milliseconds 700
    try {
        [SentinelInputBurst]::RunSafeBurst(35)
        Write-Host '[2/3] Rafale rapide clavier/souris envoyée (SendInput -> flag INJECTED capté par D1).' -ForegroundColor Green
    } finally {
        if ($notepad -and -not $notepad.HasExited) { $notepad.Kill() }
    }
} else {
    Write-Host '[2/3] Rafale clavier/souris ignorée (passe -RunInputBurst pour simuler une rafale réelle SendInput).' -ForegroundColor DarkGray
}

# 3) Observation de la réaction locale (D1 / D3 + Ollama IA)
Start-Sleep -Seconds 2
$d1StatusPath = Join-Path $env:LOCALAPPDATA 'SentinelCore\Demon1Learning\status.json'
if (Test-Path -LiteralPath $d1StatusPath) {
    Write-Host "`n--- État D1 ($d1StatusPath) ---" -ForegroundColor Cyan
    Get-Content -LiteralPath $d1StatusPath -Raw | Write-Host
}

$d3ReportsDir = Join-Path $env:LOCALAPPDATA 'SentinelCore\Demon3\reports'
if (Test-Path -LiteralPath $d3ReportsDir) {
    $recentReports = Get-ChildItem -Path $d3ReportsDir -Filter '*.txt' -File |
        Where-Object { $_.LastWriteTimeUtc -ge $startedUtc.UtcDateTime.AddSeconds(-5) } |
        Sort-Object LastWriteTimeUtc -Descending |
        Select-Object -First 3
    Write-Host "`n--- Rapports D3 générés depuis le début du scénario ($($recentReports.Count)) ---" -ForegroundColor Cyan
    foreach ($file in $recentReports) {
        Write-Host ">> $($file.Name)" -ForegroundColor Yellow
        Get-Content -LiteralPath $file.FullName -Raw | Write-Host
    }
} else {
    Write-Host "`nDossier de rapports D3 non trouvé ($d3ReportsDir). Démarre SentinelCore Control Center pour la télémétrie temps réel." -ForegroundColor DarkYellow
}

if (-not $SkipOllamaProbe) {
    Write-Host "`n[3/3] Sonde IA hybride (Gemini 3.5 Flash en premier -> repli Ollama $Model) sur un cas corrélé D1+D2..." -ForegroundColor Cyan
    $geminiKey = $env:SENTINELCORE_GEMINI_API_KEY
    $launchIso = [DateTimeOffset]::UtcNow.ToString('O')
    $casePayload = @{
        correlationId = 'SIM-OBS-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        signals = @(
            @{
                sourceDaemon = 'ThreatMonitor'
                messageType = 'THREAT_FINDING'
                severityBand = 'HIGH'
                summary = 'PowerShell EncodedCommand lancé après téléchargement HTTP loopback.'
                facts = @('rule=powershell_script_indicators', 'suspectProcesses=powershell.exe', "launchedAtUtc=$launchIso", 'downloadLoopback=yes')
            },
            @{
                sourceDaemon = 'HumanBehaviorMonitor'
                messageType = 'BEHAVIOR_DEVIATION'
                severityBand = 'HIGH'
                summary = 'Frappe ultra rapide / rafale injectée détectée par D1.'
                facts = @('profileId=PROFIL_1', 'reasonCode=TYPING_BURST_ULTRA_FAST', 'divergence=0.88')
            }
        )
    } | ConvertTo-Json -Depth 6

    $geminiSucceeded = $false
    try {
        if ([string]::IsNullOrWhiteSpace($geminiKey)) {
            throw 'Variable SENTINELCORE_GEMINI_API_KEY absente.'
        }
        $gSchema = @{
            type = 'OBJECT'
            properties = @{
                riskBand = @{ type = 'STRING'; enum = @('LOW','GUARDED','ELEVATED','HIGH','CRITICAL','UNCERTAIN') }
                confidence = @{ type = 'NUMBER' }
                assessment = @{ type = 'STRING' }
                summary = @{ type = 'STRING' }
                suggestedMeasure = @{ type = 'STRING'; enum = @('CONTINUE_MONITORING','REQUEST_D1_CONTEXT','REQUEST_OWNER_CONFIRMATION','RUN_DEFENDER_QUICK_SCAN','CONTAINMENT_REVIEW','CAPABILITY_GAP','NO_RECOMMENDATION') }
                rationale = @{ type = 'STRING' }
            }
            required = @('riskBand','confidence','assessment','summary','suggestedMeasure','rationale')
        }
        $gBody = @{
            systemInstruction = @{ parts = @(@{ text = 'Tu es un analyste SOC SentinelCore. Réponds en français professionnel et factuel, cite le processus suspect, l''heure de lancement et le profil si présents, uniquement en JSON.' }) }
            contents = @(@{ role = 'user'; parts = @(@{ text = $casePayload }) })
            generationConfig = @{ temperature = 0; responseMimeType = 'application/json'; responseSchema = $gSchema }
        } | ConvertTo-Json -Depth 10
        $gResp = Invoke-RestMethod -Uri 'https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent' -Method Post -Headers @{ 'x-goog-api-key' = $geminiKey } -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($gBody)) -TimeoutSec 25
        Write-Host 'Réponse structurée Gemini (principal) :' -ForegroundColor Green
        $gResp.candidates[0].content.parts[0].text | Write-Host
        $geminiSucceeded = $true
    } catch {
        Write-Host "Gemini indisponible ($($_.Exception.Message)) — bascule sur Ollama local ($Model)..." -ForegroundColor DarkYellow
    }

    if (-not $geminiSucceeded) {
        $schema = @{
            type = 'object'
            additionalProperties = $false
            properties = @{
                riskBand = @{ type = 'string'; enum = @('LOW','GUARDED','ELEVATED','HIGH','CRITICAL','UNCERTAIN') }
                confidence = @{ type = 'number'; minimum = 0; maximum = 1 }
                assessment = @{ type = 'string' }
                summary = @{ type = 'string' }
                suggestedMeasure = @{ type = 'string'; enum = @('CONTINUE_MONITORING','REQUEST_D1_CONTEXT','REQUEST_OWNER_CONFIRMATION','RUN_DEFENDER_QUICK_SCAN','CONTAINMENT_REVIEW','CAPABILITY_GAP','NO_RECOMMENDATION') }
                rationale = @{ type = 'string' }
            }
            required = @('riskBand','confidence','assessment','summary','suggestedMeasure','rationale')
        }
        $body = @{
            model = $Model
            stream = $false
            think = $false
            format = $schema
            messages = @(
                @{ role = 'system'; content = 'Tu es un analyste SOC SentinelCore. Réponds en français professionnel et factuel, cite le processus suspect, l''heure de lancement et le profil, uniquement en JSON.' },
                @{ role = 'user'; content = $casePayload }
            )
        } | ConvertTo-Json -Depth 10

        try {
            $resp = Invoke-RestMethod -Uri $OllamaUri -Method Post -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 60
            Write-Host 'Réponse structurée Ollama (repli) :' -ForegroundColor Green
            $resp.message.content | Write-Host
        } catch {
            Write-Host "Ollama local indisponible à $OllamaUri : $($_.Exception.Message)" -ForegroundColor DarkYellow
        }
    }
}
