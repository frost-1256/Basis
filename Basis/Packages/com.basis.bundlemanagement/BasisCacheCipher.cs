using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Encrypts content the client caches in the clear form it was downloaded in (VRM avatars), so
/// the cache folder is not a folder of ready-to-use avatars. Each file is sealed with AES-256-CBC
/// and HMAC-SHA256 (encrypt-then-MAC) under keys derived from a random per-install secret and the
/// cache file's name, so a file copied to another machine or renamed does not open.
/// This only stops casual copying out of the cache: the install secret sits beside the cache, and
/// anything a client renders can be dumped from memory by a modified client.
/// Layout: magic(4) | iv(16) | ciphertext | tag(32), the tag covering everything before it.
/// </summary>
public static class BasisCacheCipher
{
    public const int SecretSize = 32, IvSize = 16, TagSize = 32;
    private static readonly byte[] Magic = { (byte)'B', (byte)'V', (byte)'C', (byte)'1' };
    private static readonly byte[] Label = Encoding.ASCII.GetBytes("basis-cache-v1\n");
    public static int Overhead => Magic.Length + IvSize + TagSize;

    public static bool IsSealed(byte[] data) => data != null && data.Length >= Overhead && data[0] == Magic[0] && data[1] == Magic[1] && data[2] == Magic[2] && data[3] == Magic[3];

    public static byte[] Seal(byte[] secret, string context, byte[] plain)
    {
        if (plain == null) throw new ArgumentNullException(nameof(plain));
        DeriveKeys(secret, context, out byte[] encKey, out byte[] macKey);
        try
        {
            byte[] iv = new byte[IvSize];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(iv);
            byte[] cipher;
            using (Aes aes = Aes.Create())
            {
                aes.Key = encKey;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                using ICryptoTransform encryptor = aes.CreateEncryptor();
                cipher = encryptor.TransformFinalBlock(plain, 0, plain.Length);
            }
            byte[] sealedData = new byte[Magic.Length + IvSize + cipher.Length + TagSize];
            Buffer.BlockCopy(Magic, 0, sealedData, 0, Magic.Length);
            Buffer.BlockCopy(iv, 0, sealedData, Magic.Length, IvSize);
            Buffer.BlockCopy(cipher, 0, sealedData, Magic.Length + IvSize, cipher.Length);
            using (HMACSHA256 mac = new HMACSHA256(macKey))
            {
                byte[] tag = mac.ComputeHash(sealedData, 0, sealedData.Length - TagSize);
                Buffer.BlockCopy(tag, 0, sealedData, sealedData.Length - TagSize, TagSize);
            }
            return sealedData;
        }
        finally
        {
            Array.Clear(encKey, 0, encKey.Length);
            Array.Clear(macKey, 0, macKey.Length);
        }
    }

    /// The plain bytes, or null when <paramref name="sealedData"/> is not ours, was sealed for
    /// another context or install, or was changed.
    public static byte[] Open(byte[] secret, string context, byte[] sealedData)
    {
        if (!IsSealed(sealedData) || (sealedData.Length - Overhead) % IvSize != 0) return null;
        DeriveKeys(secret, context, out byte[] encKey, out byte[] macKey);
        try
        {
            using (HMACSHA256 mac = new HMACSHA256(macKey))
            {
                byte[] expected = mac.ComputeHash(sealedData, 0, sealedData.Length - TagSize);
                int difference = 0;
                for (int i = 0; i < TagSize; i++) difference |= expected[i] ^ sealedData[sealedData.Length - TagSize + i];
                if (difference != 0) return null;
            }
            byte[] iv = new byte[IvSize];
            Buffer.BlockCopy(sealedData, Magic.Length, iv, 0, IvSize);
            using Aes aes = Aes.Create();
            aes.Key = encKey;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            using ICryptoTransform decryptor = aes.CreateDecryptor();
            return decryptor.TransformFinalBlock(sealedData, Magic.Length + IvSize, sealedData.Length - Overhead);
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            Array.Clear(encKey, 0, encKey.Length);
            Array.Clear(macKey, 0, macKey.Length);
        }
    }

    private static void DeriveKeys(byte[] secret, string context, out byte[] encKey, out byte[] macKey)
    {
        if (secret == null || secret.Length != SecretSize) throw new ArgumentException("Cache secret must be 32 bytes", nameof(secret));
        byte[] info = Encoding.UTF8.GetBytes(context ?? string.Empty);
        byte[] input = new byte[Label.Length + info.Length + 1];
        Buffer.BlockCopy(Label, 0, input, 0, Label.Length);
        Buffer.BlockCopy(info, 0, input, Label.Length, info.Length);
        using HMACSHA256 prf = new HMACSHA256(secret);
        input[input.Length - 1] = 1;
        encKey = prf.ComputeHash(input);
        input[input.Length - 1] = 2;
        macKey = prf.ComputeHash(input);
    }

    /// The per-install secret, created on first use in <paramref name="directory"/>.
    public static byte[] LoadOrCreateSecret(string directory)
    {
        string path = Path.Combine(directory, "cache.key");
        try
        {
            if (File.Exists(path))
            {
                byte[] existing = File.ReadAllBytes(path);
                if (existing.Length == SecretSize) return existing;
            }
        }
        catch (IOException)
        {
        }
        byte[] secret = new byte[SecretSize];
        using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) rng.GetBytes(secret);
        Directory.CreateDirectory(directory);
        string temporary = path + ".part";
        File.WriteAllBytes(temporary, secret);
        if (File.Exists(path)) File.Delete(path);
        File.Move(temporary, path);
        return secret;
    }
}
