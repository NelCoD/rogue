using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace BettyAdmin;

internal sealed class UserError(string message) : Exception(message);

internal sealed record Target(string Host, byte[] HostKey)
{
    internal static Target Read()
    {
        // Reuse the separately provisioned Ed25519 pin. Never learn a key
        // from the network and never parse or execute the legacy launcher.
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                                ".ssh", "rogue-spb-01", "known_hosts");
        var entries = File.ReadAllLines(path).Select(s => s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            .Where(f => f.Length >= 3 && f[1] == "ssh-ed25519" && IPAddress.TryParse(f[0], out var ip)
                && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && ip.ToString() == f[0]).ToArray();
        if (entries.Length != 1) throw new UserError("Не найден однозначный закреплённый ключ Cloudrix. Подключение отменено.");
        return new(entries[0][0], Convert.FromBase64String(entries[0][2]));
    }

    internal void Connect(SshClient client)
    {
        foreach (var algorithm in client.ConnectionInfo.HostKeyAlgorithms.Keys.ToList())
            if (algorithm != "ssh-ed25519") client.ConnectionInfo.HostKeyAlgorithms.Remove(algorithm);
        bool mismatch = false;
        client.HostKeyReceived += (_, e) => {
            e.CanTrust = CryptographicOperations.FixedTimeEquals(e.HostKey, HostKey);
            mismatch = !e.CanTrust;
        };
        client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(15);
        client.KeepAliveInterval = TimeSpan.FromSeconds(25);
        try { client.Connect(); }
        catch (Exception) when (mismatch) { throw new UserError("Ключ SSH сервера изменился. Вход заблокирован."); }
        catch (SshAuthenticationException) {
            throw new UserError(client.ConnectionInfo.Username == "root" ? "Сервер отклонил вход root." :
                "Сервер отклонил SSH-ключ этого компьютера. Проверьте привязку Betty Admin.");
        }
    }
}

internal sealed record Profile(Target Target, byte[] CredentialId, byte[] HelloKey, byte[] PrivatePem)
{
    public static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BettyAdmin");
    internal static string FileName => Path.Combine(Folder, "device.dpapi");
    internal static string Pending => FileName + ".pending";
    internal static Profile Load(string file)
    {
        try
        {
            var bytes = ProtectedData.Unprotect(File.ReadAllBytes(file), null, DataProtectionScope.CurrentUser);
            try { return JsonSerializer.Deserialize<Profile>(bytes) ?? throw new InvalidDataException(); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or InvalidDataException)
        {
            throw new UserError($"Не удалось прочитать {Path.GetFileName(file)}. Файл сохранён. Проверьте привязку на VPS перед восстановлением.");
        }
    }

    internal static Profile Create(Target target, byte[] id, byte[] hello)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var profile = new Profile(target, id, hello, Encoding.ASCII.GetBytes(key.ExportECPrivateKeyPem()));
        try
        {
            profile.SavePending(Pending);
            return profile;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(profile.PrivatePem);
            throw;
        }
    }

    internal void SavePending(string path, Func<byte[],byte[]>? protect = null, Action<Stream,byte[]>? write = null)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(this);
        byte[] encrypted;
        try
        {
            encrypted = protect == null ? ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser) : protect(bytes);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        if (encrypted.Length == 0) throw new CryptographicException();

        // A retry can only see a complete, flushed file. Never replace an
        // existing key pair, including one created by another Windows session.
        var temp = path + "." + Path.GetRandomFileName();
        var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            using (file)
            {
                if (write == null) file.Write(encrypted);
                else write(file, encrypted);
                if (file.Length != encrypted.Length) throw new IOException("Incomplete profile");
                file.Flush(flushToDisk: true);
            }
            File.Move(temp, path, overwrite: false);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    public PrivateKeyFile Key() => new(new MemoryStream(PrivatePem));
}

internal static class Resources
{
    internal static Stream Open(string name) =>
        Assembly.GetExecutingAssembly().GetManifestResourceStream(name) ?? throw new InvalidDataException();
    internal static string Text(string name) { using var reader = new StreamReader(Open(name)); return reader.ReadToEnd(); }
    internal static string Script(Profile profile)
    {
        using var key = profile.Key();
        var ssh = key.HostKeyAlgorithms.Single(k => k.Name == "ecdsa-sha2-nistp256").Data;
        using var binary = Open("linux");
        return Text("install").Replace("\r", "")
            .Replace("@SHA256@", Convert.ToHexStringLower(SHA256.HashData(binary)))
            .Replace("@SSH@", Convert.ToBase64String(ssh))
            .Replace("@HELLO@", Convert.ToBase64String(profile.HelloKey));
    }
}

// Fixed-format diagnostics only. Never write SSH output, exception messages,
// request/response data or any credentials.
internal static class Status
{
    internal static void Record(string code)
    {
        try { File.AppendAllText(Path.Combine(Profile.Folder, "status.txt"), $"{DateTime.UtcNow:O} {code}\n"); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

internal static class Setup
{
    internal static async Task Install(Profile profile, string password)
    {
        using var client = new SshClient(profile.Target.Host, "root", password);
        profile.Target.Connect(client);
        Status.Record("root-connected");
        // No interpolation from the user or server. The only substitutions are
        // locally generated public keys in base64 and the binary digest in hex.
        using var command = client.CreateCommand(Resources.Script(profile));
        command.CommandTimeout = TimeSpan.FromMinutes(2);
        var running = command.ExecuteAsync();
        using (var input = command.CreateInputStream())
        using (var binary = Resources.Open("linux"))
            await binary.CopyToAsync(input);
        await running;
        var panel = Regex.Match(command.Result, @"(?m)^PANEL (\d{3}) (\d{3}) (\d{1,3})$");
        if (panel.Success) Status.Record($"panel get={panel.Groups[1].Value} anonymous={panel.Groups[2].Value} authorized={panel.Groups[3].Value}");
        if (command.ExitStatus != 0 || !panel.Success || !command.Result.TrimEnd().EndsWith("READY", StringComparison.Ordinal))
        {
            Status.Record($"install-failed code={command.ExitStatus}");
            throw new UserError(command.ExitStatus switch {
                14 => "Проверка панели на VPS не пройдена. Проверьте службу betty-control, её Unix-сокет и ключ.",
                16 => "На сервере уже есть другая привязка. Она сохранена. Сначала отзовите её на VPS.",
                _ => $"Установка на VPS не завершилась (код {command.ExitStatus}). Проверьте состояние сервера."
            });
        }
        File.Move(Profile.Pending, Profile.FileName);
        Status.Record("installed");
    }
}

internal sealed class Channel : IDisposable
{
    readonly SshClient client;
    readonly PrivateKeyFile key;
    SshCommand? cmd;
    StreamReader? reader;
    StreamWriter? writer;
    Task? running;

    internal Channel(Profile profile)
    {
        key = profile.Key();
        client = new SshClient(profile.Target.Host, "betty-admin", key);
    }

    string Receive()
    {
        var s = reader!.ReadLine();
        if (string.IsNullOrEmpty(s)) throw new UserError("Сеанс на сервере завершён. Откройте Betty Admin снова.");
        return s;
    }

    internal string Start(Target target)
    {
        target.Connect(client);
        cmd = client.CreateCommand("betty-admin");
        running = cmd.ExecuteAsync();
        writer = new StreamWriter(cmd.CreateInputStream(), new UTF8Encoding(false)) { NewLine = "\n", AutoFlush = true };
        reader = new StreamReader(cmd.OutputStream, Encoding.UTF8);
        var challenge = Receive();
        if (!Regex.IsMatch(challenge, @"\A[A-Za-z0-9_-]{43}\z")) throw new UserError("Сервер не подтвердил протокол Betty Admin.");
        return challenge;
    }

    internal void Login(object proof)
    {
        writer!.WriteLine(JsonSerializer.Serialize(proof));
        if (Receive() != "OK") throw new UserError("VPS отклонил подпись Windows Hello.");
        Status.Record("hello-verified");
    }

    internal string Request(string json)
    {
        if (Encoding.UTF8.GetByteCount(json) > 16384 || json.Contains('\n')) throw new InvalidDataException();
        writer!.WriteLine(json);
        var result = Receive();
        using var data = JsonDocument.Parse(result);
        var status = data.RootElement.GetProperty("Status").GetInt32();
        Status.Record($"manage status={status}");
        if (status == 403) throw new UserError("Панель на VPS отклонила серверный ключ (403). Доступ SSH и Windows Hello подтверждены.");
        if (status != 200) throw new UserError($"Панель на VPS недоступна (код {status}). Проверьте состояние перед повтором.");
        return data.RootElement.GetProperty("Data").GetRawText();
    }

    public void Dispose()
    {
        try { writer?.Dispose(); } catch { }
        try { client.Dispose(); } catch { }
        reader?.Dispose();
        cmd?.Dispose();
        key.Dispose();
        if (running?.IsFaulted == true) _ = running.Exception;
    }
}
