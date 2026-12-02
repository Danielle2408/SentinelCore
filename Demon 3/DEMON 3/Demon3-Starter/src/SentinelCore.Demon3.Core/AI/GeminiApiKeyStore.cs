using System.Security.Cryptography;
using System.Text;

namespace SentinelCore.Demon3.Core.AI;

/// <summary>Stores a Gemini key encrypted for the current Windows account.</summary>
public sealed class GeminiApiKeyStore(string? filePath = null)
{
    private static readonly byte[] Entropy = SHA256.HashData(Encoding.UTF8.GetBytes("SentinelCore.GeminiApiKey.v1"));
    private readonly string _filePath = filePath ?? Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelCore", "Demon3", "gemini-api-key.dpapi");

    public bool Save(string apiKey)
    {
        if (!IsValid(apiKey)) return false;
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("La clé Gemini est protégée par DPAPI Windows.");

        var clear = Encoding.UTF8.GetBytes(apiKey);
        var protectedBytes = ProtectedData.Protect(clear, Entropy, DataProtectionScope.CurrentUser);
        try
        {
            var directory = Path.GetDirectoryName(Path.GetFullPath(_filePath))
                ?? throw new InvalidOperationException("Dossier de configuration Gemini invalide.");
            Directory.CreateDirectory(directory);
            var temporaryPath = _filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllBytes(temporaryPath, protectedBytes);
                File.Move(temporaryPath, _filePath, overwrite: true);
            }
            finally
            {
                if (File.Exists(temporaryPath)) File.Delete(temporaryPath);
            }
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(protectedBytes);
        }
    }

    public string? Load()
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(_filePath)) return null;
        byte[]? protectedBytes = null;
        byte[]? clear = null;
        try
        {
            var info = new FileInfo(_filePath);
            if (info.Length is <= 0 or > 4096) return null;
            protectedBytes = File.ReadAllBytes(_filePath);
            clear = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
            var value = Encoding.UTF8.GetString(clear);
            return IsValid(value) ? value : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
        {
            return null;
        }
        finally
        {
            if (protectedBytes is not null) CryptographicOperations.ZeroMemory(protectedBytes);
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
        }
    }

    public bool Delete()
    {
        if (!File.Exists(_filePath)) return true;
        try { File.Delete(_filePath); return true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    public static bool IsValid(string? value)
        => value is { Length: >= 20 and <= 256 }
            && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');
}
