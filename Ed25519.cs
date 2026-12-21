using System.Numerics;
using System.Security.Cryptography;

namespace AuthlyXPanel;

/// <summary>
/// Pure-managed RFC 8032 Ed25519 signing, verification, and SPKI PEM helpers.
/// </summary>
public static class Ed25519
{
    private static readonly BigInteger P = BigInteger.Parse("57896044618658097711785492504343953926634992332820282019728792003956564819949"); // 2^255 - 19
    private static readonly BigInteger L = BigInteger.Parse("7237005577332262213973186563042994240857116359379907606001950938285454250989");  // 2^252 + 27742317777372353535851937790883648493
    private static readonly BigInteger D = ModP(BigInteger.Parse("-121665") * ModInvP(BigInteger.Parse("121666")));
    private static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) / 4, P);

    private static readonly BigInteger By = ModP(BigInteger.Parse("4") * ModInvP(BigInteger.Parse("5")));
    private static readonly BigInteger Bx = RecoverX(By, 0);

    private static readonly byte[] SpkiPrefix = Convert.FromHexString("302a300506032b6570032100");

    public sealed record KeyPair(string KeyId, byte[] Seed, byte[] PublicKey, string PublicKeyPem);

    public static string ComputeKeyId(byte[] publicKey)
    {
        var der = new byte[SpkiPrefix.Length + 32];
        SpkiPrefix.CopyTo(der, 0);
        publicKey.CopyTo(der, SpkiPrefix.Length);
        return Convert.ToHexString(SHA256.HashData(der)).ToLowerInvariant();
    }

    public static KeyPair GenerateKeyPair(string? keyId = null)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        return FromSeed(seed, keyId);
    }

    public static KeyPair FromSeed(byte[] seed, string? keyId = null)
    {
        if (seed.Length != 32) throw new ArgumentException("Ed25519 seed must be 32 bytes.", nameof(seed));
        var pub = GetPublicKey(seed);
        var pem = ExportPublicKeyPem(pub);
        var id = string.IsNullOrWhiteSpace(keyId) ? ComputeKeyId(pub) : keyId;
        return new KeyPair(id, seed, pub, pem);
    }

    public static byte[] GetPublicKey(byte[] seed)
    {
        var h = SHA512.HashData(seed);
        var a = ClampScalar(h.AsSpan(0, 32));
        var pt = ScalarMult(a, (Bx, By));
        return EncodePoint(pt);
    }

    public static byte[] Sign(byte[] message, byte[] seed)
    {
        if (seed.Length != 32) throw new ArgumentException("Seed must be 32 bytes.", nameof(seed));
        var h = SHA512.HashData(seed);
        var a = ClampScalar(h.AsSpan(0, 32));
        var prefix = h.AsSpan(32, 32);
        var pub = EncodePoint(ScalarMult(a, (Bx, By)));

        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        sha.AppendData(prefix);
        sha.AppendData(message);
        var rHash = sha.GetHashAndReset();
        var r = ModL(FromLittleEndianUnsigned(rHash));
        var rPoint = EncodePoint(ScalarMult(r, (Bx, By)));

        sha.AppendData(rPoint);
        sha.AppendData(pub);
        sha.AppendData(message);
        var kHash = sha.GetHashAndReset();
        var k = ModL(FromLittleEndianUnsigned(kHash));

        var s = ModL(r + k * a);
        var sig = new byte[64];
        rPoint.CopyTo(sig, 0);
        ToLittleEndian32(s).CopyTo(sig, 32);
        return sig;
    }

    public static bool Verify(byte[] message, byte[] signature, byte[] publicKey)
    {
        if (signature.Length != 64 || publicKey.Length != 32) return false;
        if (!DecodePoint(publicKey, out var aPt)) return false;
        if (!DecodePoint(signature.AsSpan(0, 32), out var rPt)) return false;

        var s = FromLittleEndianUnsigned(signature.AsSpan(32, 32));
        if (s >= L) return false;

        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        sha.AppendData(signature.AsSpan(0, 32));
        sha.AppendData(publicKey);
        sha.AppendData(message);
        var kHash = sha.GetHashAndReset();
        var k = ModL(FromLittleEndianUnsigned(kHash));

        var lhs = ScalarMult(s, (Bx, By));
        var rhs = PointAdd(rPt, ScalarMult(k, aPt));
        return lhs.x == rhs.x && lhs.y == rhs.y;
    }

    public static string ExportPublicKeyPem(byte[] publicKey)
    {
        var der = new byte[SpkiPrefix.Length + 32];
        SpkiPrefix.CopyTo(der, 0);
        publicKey.CopyTo(der, SpkiPrefix.Length);
        var b64 = Convert.ToBase64String(der);
        return $"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n";
    }

    public static bool TryImportPublicKeyPem(string pem, out byte[] publicKey)
    {
        publicKey = Array.Empty<byte>();
        try
        {
            var lines = pem.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                           .Where(l => !l.StartsWith("-----", StringComparison.Ordinal));
            var der = Convert.FromBase64String(string.Concat(lines));
            if (der.Length != SpkiPrefix.Length + 32) return false;
            if (!der.AsSpan(0, SpkiPrefix.Length).SequenceEqual(SpkiPrefix)) return false;
            publicKey = der.AsSpan(SpkiPrefix.Length, 32).ToArray();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static BigInteger ClampScalar(ReadOnlySpan<byte> bytes)
    {
        Span<byte> buf = stackalloc byte[32];
        bytes.CopyTo(buf);
        buf[0] &= 248;
        buf[31] &= 127;
        buf[31] |= 64;
        return FromLittleEndianUnsigned(buf);
    }

    private static BigInteger FromLittleEndianUnsigned(ReadOnlySpan<byte> bytes)
        => new(bytes, isUnsigned: true, isBigEndian: false);

    private static byte[] ToLittleEndian32(BigInteger val)
    {
        var raw = val.ToByteArray(isUnsigned: true, isBigEndian: false);
        var res = new byte[32];
        Buffer.BlockCopy(raw, 0, res, 0, Math.Min(32, raw.Length));
        return res;
    }

    private static BigInteger ModP(BigInteger x)
    {
        var r = x % P;
        return r < 0 ? r + P : r;
    }

    private static BigInteger ModL(BigInteger x)
    {
        var r = x % L;
        return r < 0 ? r + L : r;
    }

    private static BigInteger ModInvP(BigInteger x) => BigInteger.ModPow(ModP(x), P - 2, P);

    private static BigInteger RecoverX(BigInteger y, int signBit)
    {
        var y2 = ModP(y * y);
        var x2 = ModP((y2 - 1) * ModInvP(D * y2 + 1));
        if (x2 == 0) return signBit != 0 ? -1 : 0;
        var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
        if (ModP(x * x - x2) != 0) x = ModP(x * I);
        if (ModP(x * x - x2) != 0) return -1;
        if (((int)(x & 1)) != signBit) x = P - x;
        return x;
    }

    private static (BigInteger x, BigInteger y) PointAdd((BigInteger x, BigInteger y) p1, (BigInteger x, BigInteger y) p2)
    {
        var x1 = p1.x; var y1 = p1.y;
        var x2 = p2.x; var y2 = p2.y;
        var dx1x2y1y2 = ModP(D * x1 * x2 * y1 * y2);
        var x3 = ModP((x1 * y2 + x2 * y1) * ModInvP(1 + dx1x2y1y2));
        var y3 = ModP((y1 * y2 + x1 * x2) * ModInvP(1 - dx1x2y1y2));
        return (x3, y3);
    }

    private static (BigInteger x, BigInteger y) ScalarMult(BigInteger s, (BigInteger x, BigInteger y) pt)
    {
        var res = (x: BigInteger.Zero, y: BigInteger.One);
        var cur = pt;
        while (s > 0)
        {
            if ((s & 1) == 1) res = PointAdd(res, cur);
            cur = PointAdd(cur, cur);
            s >>= 1;
        }
        return res;
    }

    private static byte[] EncodePoint((BigInteger x, BigInteger y) pt)
    {
        var res = ToLittleEndian32(pt.y);
        if ((pt.x & 1) == 1) res[31] |= 0x80;
        return res;
    }

    private static bool DecodePoint(ReadOnlySpan<byte> encoded, out (BigInteger x, BigInteger y) pt)
    {
        pt = default;
        if (encoded.Length != 32) return false;
        Span<byte> buf = stackalloc byte[32];
        encoded.CopyTo(buf);
        int signBit = (buf[31] >> 7) & 1;
        buf[31] &= 0x7F;
        var y = FromLittleEndianUnsigned(buf);
        if (y >= P) return false;
        var x = RecoverX(y, signBit);
        if (x < 0) return false;
        pt = (x, y);
        return true;
    }
}
