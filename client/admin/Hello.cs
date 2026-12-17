using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace BettyAdmin;

// Win32 WebAuthn v1 ABI (webauthn.h). Require the platform authenticator
// and user verification on both requests. No browser, PIN or biometric data
// goes through the SSH or rendering code.
internal static unsafe class Hello
{
    const string RP = "betty-admin.invalid";
    const string Type = "public-key";
    const uint Platform = 1, Required = 1, NoAttestation = 1;
    [StructLayout(LayoutKind.Sequential)] struct Rp { public uint v; public char* id, name, icon; }
    [StructLayout(LayoutKind.Sequential)] struct User { public uint v, size; public byte* id; public char* name, icon, display; }
    [StructLayout(LayoutKind.Sequential)] struct Client { public uint v, size; public byte* data; public char* hash; }
    [StructLayout(LayoutKind.Sequential)] struct Algorithm { public uint v; public char* type; public int id; }
    [StructLayout(LayoutKind.Sequential)] struct ListPtr { public uint count; public void* data; }
    [StructLayout(LayoutKind.Sequential)] struct Credential { public uint v, size; public byte* id; public char* type; }
    [StructLayout(LayoutKind.Sequential)] struct CreateOptions
    {
        public uint v, ms;
        public ListPtr exclude, extensions;
        public uint attachment, resident, verification, attestation, flags;
    }
    [StructLayout(LayoutKind.Sequential)] struct GetOptions
    {
        public uint v, ms;
        public ListPtr allow, extensions;
        public uint attachment, verification, flags;
    }
    // Only the leading fields of these two WebAuthn-owned structures are read.
    [StructLayout(LayoutKind.Sequential)] struct Attestation { public uint v; public char* format; public uint size; public byte* data; }
    [StructLayout(LayoutKind.Sequential)] struct Assertion { public uint v, size; public byte* data; public uint sigSize; public byte* sig; public Credential credential; }

    [DllImport("webauthn.dll")] static extern int WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out int available);
    [DllImport("webauthn.dll")] static extern int WebAuthNAuthenticatorMakeCredential(nint hwnd, Rp* rp, User* user, ListPtr* algs, Client* client, CreateOptions* options, Attestation** result);
    [DllImport("webauthn.dll")] static extern int WebAuthNAuthenticatorGetAssertion(nint hwnd, char* rp, Client* client, GetOptions* options, Assertion** result);
    [DllImport("webauthn.dll")] static extern void WebAuthNFreeCredentialAttestation(Attestation* result);
    [DllImport("webauthn.dll")] static extern void WebAuthNFreeAssertion(Assertion* result);
    public static bool Available => WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(out int ok) == 0 && ok != 0;

    static void Check(int hr)
    {
        if (hr == 0) return;
        Status.Record($"hello-error {hr:X8}");
        throw new UserError($"Запрос Windows Hello отменён или отклонён (0x{hr:X8}).");
    }

    internal static byte[] ClientData(string type, string challenge) =>
        Encoding.UTF8.GetBytes($"{{\"type\":\"webauthn.{type}\",\"challenge\":\"{challenge}\",\"origin\":\"https://{RP}\",\"crossOrigin\":false}}");

    public static (byte[] Id, byte[] PublicKey) Register(nint owner)
    {
        var clientBytes = ClientData("create", System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)));
        fixed (char* rpId = RP, name = "Betty Admin", ct = Type, hash = "SHA-256")
        fixed (byte* id = RandomNumberGenerator.GetBytes(32), json = clientBytes)
        {
            Rp rp = new() { v = 1, id = rpId, name = name };
            User user = new() { v = 1, size = 32, id = id, name = name, display = name };
            Client client = new() { v = 1, size = (uint)clientBytes.Length, data = json, hash = hash };
            Algorithm* entries = stackalloc Algorithm[2];
            entries[0] = new() { v = 1, type = ct, id = -7 };
            entries[1] = new() { v = 1, type = ct, id = -257 };
            ListPtr algs = new() { count = 2, data = entries };
            CreateOptions options = new() { v = 1, ms = 100000, attachment = Platform, verification = Required, attestation = NoAttestation };
            Attestation* att = null;
            Check(WebAuthNAuthenticatorMakeCredential(owner, &rp, &user, &algs, &client, &options, &att));
            try { return ParseRegistration(new ReadOnlySpan<byte>(att->data, checked((int)att->size)).ToArray()); }
            finally { WebAuthNFreeCredentialAttestation(att); }
        }
    }

    internal static (byte[] Id, byte[] PublicKey) ParseRegistration(byte[] auth)
    {
        if (auth.Length < 56 || auth[32] != 0x45 || !auth.AsSpan(0, 32).SequenceEqual(SHA256.HashData(Encoding.ASCII.GetBytes(RP))))
            throw new UserError("Нужен локальный ключ Windows Hello с подтверждением пользователя.");
        int n = BinaryPrimitives.ReadUInt16BigEndian(auth.AsSpan(53));
        if (n is 0 or > 1024 || 55 + n >= auth.Length) throw new InvalidDataException();
        var c = new CborReader(auth.AsMemory(55+n), CborConformanceMode.Strict);
        if (c.ReadStartMap() is not (4 or 5)) throw new InvalidDataException();
        Dictionary<int, int> numbers = [];
        Dictionary<int, byte[]> blobs = [];
        while (c.PeekState() != CborReaderState.EndMap)
        {
            int k = c.ReadInt32();
            if (c.PeekState() == CborReaderState.ByteString) blobs.Add(k, c.ReadByteString());
            else numbers.Add(k, c.ReadInt32());
        }
        c.ReadEndMap();
        if (c.BytesRemaining != 0) throw new InvalidDataException();
        using AsymmetricAlgorithm key = (numbers[1], numbers[3]) switch
        {
            (2, -7) when numbers[-1] == 1 => ECDsa.Create(new ECParameters {
                Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = blobs[-2], Y = blobs[-3] }
            }),
            (3, -257) when blobs[-1].Length >= 256 => RSA.Create(new RSAParameters { Modulus = blobs[-1], Exponent = blobs[-2] }),
            _ => throw new UserError("Алгоритм ключа Windows Hello не поддерживается.")
        };
        return (auth[55..(55+n)], key.ExportSubjectPublicKeyInfo());
    }

    public static object Sign(nint owner, byte[] id, string challenge)
    {
        if (challenge.Length != 43 || System.Buffers.Text.Base64Url.DecodeFromChars(challenge).Length != 32)
            throw new InvalidDataException();
        byte[] data = ClientData("get", challenge);
        fixed (char* rp = RP, ct = Type, hash = "SHA-256")
        fixed (byte* cred = id, json = data)
        {
            Credential key = new() { v = 1, size = (uint)id.Length, id = cred, type = ct };
            Client client = new() { v = 1, size = (uint)data.Length, data = json, hash = hash };
            GetOptions options = new() { v = 1, ms = 100000, allow = new ListPtr { count = 1, data = &key }, attachment = Platform, verification = Required };
            Assertion* a = null;
            Check(WebAuthNAuthenticatorGetAssertion(owner, rp, &client, &options, &a));
            try
            {
                if (!new ReadOnlySpan<byte>(a->credential.id, checked((int)a->credential.size)).SequenceEqual(id))
                    throw new InvalidDataException();
                return new {
                    Auth = new ReadOnlySpan<byte>(a->data, checked((int)a->size)).ToArray(),
                    Signature = new ReadOnlySpan<byte>(a->sig, checked((int)a->sigSize)).ToArray()
                };
            }
            finally { WebAuthNFreeAssertion(a); }
        }
    }
}
