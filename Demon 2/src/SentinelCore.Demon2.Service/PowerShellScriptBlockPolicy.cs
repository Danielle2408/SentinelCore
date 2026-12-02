namespace SentinelCore.Demon2.Service;

internal static class PowerShellScriptBlockPolicy
{
    public static string Classify(bool? machineEnabled, bool? userEnabled, bool accessDenied = false)
    {
        if (machineEnabled == true) return "POWERSHELL_4104_READY: enabled by computer policy.";
        if (machineEnabled == false) return "POWERSHELL_4104_DISABLED: explicitly disabled by computer policy; D2 did not override it.";
        if (userEnabled == true) return "POWERSHELL_4104_READY: enabled by current-user policy.";
        if (userEnabled == false) return "POWERSHELL_4104_DISABLED: explicitly disabled by current-user policy; D2 did not override it.";
        if (accessDenied) return "POWERSHELL_4104_ACCESS_DENIED: policy could not be read; D2 did not change registry permissions or policy.";
        return "POWERSHELL_4104_UNCONFIGURED: enable through Windows policy if script-block telemetry is required; D2 does not modify policy.";
    }
}
