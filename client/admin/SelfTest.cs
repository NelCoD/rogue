using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Renci.SshNet;

namespace BettyAdmin;

internal static class SelfTest
{
    static bool PendingProfile(Profile profile)
    {
        var dir = Directory.CreateTempSubdirectory("betty-admin-test-");
        try
        {
            string path = Path.Combine(dir.FullName, "device.dpapi.pending");
            try { profile.SavePending(path, _ => throw new CryptographicException()); return false; }
            catch (CryptographicException) { }
            if (dir.EnumerateFileSystemInfos().Any()) return false;
            try
            {
                profile.SavePending(path, _ => [1, 2, 3], (stream, data) => stream.Write(data.AsSpan(0, 1)));
                return false;
            }
            catch (IOException) { }
            if (dir.EnumerateFileSystemInfos().Any()) return false;

            profile.SavePending(path);
            var before = File.ReadAllBytes(path);
            try { profile.SavePending(path); return false; }
            catch (IOException) { }
            if (dir.EnumerateFileSystemInfos().Count() != 1 || !File.ReadAllBytes(path).SequenceEqual(before)) return false;
            var retry = Profile.Load(path);
            try
            {
                return retry.PrivatePem.SequenceEqual(profile.PrivatePem) &&
                       retry.CredentialId.SequenceEqual(profile.CredentialId) &&
                       retry.HelloKey.SequenceEqual(profile.HelloKey);
            }
            finally { CryptographicOperations.ZeroMemory(retry.PrivatePem); }
        }
        finally { dir.Delete(recursive: true); }
    }

    static bool InvitationActions()
    {
        var panel = new PanelActions();
        panel.Manage(() => Task.FromResult("""{"Link":"sample","QR":"AQI="}""")).GetAwaiter().GetResult();
        var delayed = new TaskCompletionSource<string>();
        var list = panel.Manage(() => delayed.Task);
        if (list.IsCompleted || panel.Copy(_ => throw new ExternalException()) == null) return false;
        if (panel.Save(_ => throw new IOException()) == null) return false;
        string? copied = null;
        byte[]? saved = null;
        if (panel.Copy(s => copied = s) != null || copied != "sample" ||
            panel.Save(b => saved = b) != null || saved is not [1, 2]) return false;
        if (panel.Manage(() => throw new InvalidOperationException()).GetAwaiter().GetResult().Error == null) return false;
        delayed.SetResult("{}");
        if (!list.Wait(TimeSpan.FromSeconds(2)) || list.Result.Error != null || panel.Copy(_ => {}) != null) return false;
        panel.Clear();
        return panel.Copy(_ => throw new InvalidOperationException()) != null &&
               panel.Save(_ => throw new InvalidOperationException()) != null;
    }

    internal static int Run()
    {
        try {
            var cbor = new CborWriter();
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var point = key.ExportParameters(false).Q;
            cbor.WriteStartMap(5);
            cbor.WriteInt32(1); cbor.WriteInt32(2);
            cbor.WriteInt32(3); cbor.WriteInt32(-7);
            cbor.WriteInt32(-1); cbor.WriteInt32(1);
            cbor.WriteInt32(-2); cbor.WriteByteString(point.X!);
            cbor.WriteInt32(-3); cbor.WriteByteString(point.Y!);
            cbor.WriteEndMap();
            var data = new byte[71];
            SHA256.HashData("betty-admin.invalid"u8).CopyTo(data,0);
            data[32] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(53),16);
            var cred = Hello.ParseRegistration([..data,..cbor.Encode()]);
            if (!cred.PublicKey.SequenceEqual(key.ExportSubjectPublicKeyInfo()) || cred.Id.Length != 16) return 2;
            data[32] = 0x41;
            try { Hello.ParseRegistration([..data,..cbor.Encode()]); return 3; } catch(UserError) {}
            var profile = new Profile(new Target("127.0.0.1",[]),cred.Id,cred.PublicKey,Encoding.ASCII.GetBytes(key.ExportECPrivateKeyPem()));
            var script = Resources.Script(profile);
            if (script.Contains("@SSH@") || !script.Contains("restrict,command=") || script.Contains("PRIVATE KEY") ||
                !AdminForm.Document().Contains("host.postMessage")) return 4;
            using var k = profile.Key();
            using var client = new SshClient("127.0.0.1","betty-admin",k);
            if (!client.ConnectionInfo.HostKeyAlgorithms.ContainsKey("ssh-ed25519")) return 5;
            if (Encoding.UTF8.GetString(Hello.ClientData("get","ABC")) != "{\"type\":\"webauthn.get\",\"challenge\":\"ABC\",\"origin\":\"https://betty-admin.invalid\",\"crossOrigin\":false}") return 6;
            if (!PendingProfile(profile)) return 7;
            if (!InvitationActions()) return 8;
            return 0;
        } catch (Exception ex) { Console.Error.WriteLine(ex.GetType().Name); return 10; }
    }
}
