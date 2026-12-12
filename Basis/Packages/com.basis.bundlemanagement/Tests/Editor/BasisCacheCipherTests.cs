using System;
using System.IO;
using NUnit.Framework;

/// <summary>
/// The VRM disk cache is sealed per install and per file name, so copying the cache folder (or
/// one file under another name) does not yield usable avatars.
/// </summary>
public class BasisCacheCipherTests
{
    private static byte[] Random(int size)
    {
        byte[] bytes = new byte[size];
        new System.Random(size).NextBytes(bytes);
        return bytes;
    }

    [Test]
    public void SealedFilesOpenOnlyForTheirInstallAndName()
    {
        string directory = Path.Combine(Path.GetTempPath(), "basis-cache-" + Guid.NewGuid().ToString("N"));
        try
        {
            byte[] secret = BasisCacheCipher.LoadOrCreateSecret(directory);
            CollectionAssert.AreEqual(secret, BasisCacheCipher.LoadOrCreateSecret(directory));
            byte[] glb = Random(4096);
            glb[0] = (byte)'g'; glb[1] = (byte)'l'; glb[2] = (byte)'T'; glb[3] = (byte)'F';
            byte[] sealedData = BasisCacheCipher.Seal(secret, "tag.v1.vrm", glb);

            Assert.IsTrue(BasisCacheCipher.IsSealed(sealedData));
            Assert.IsFalse(BasisCacheCipher.IsSealed(glb));
            CollectionAssert.AreEqual(glb, BasisCacheCipher.Open(secret, "tag.v1.vrm", sealedData));
            Assert.IsNull(BasisCacheCipher.Open(secret, "other.v1.vrm", sealedData));
            Assert.IsNull(BasisCacheCipher.Open(new byte[BasisCacheCipher.SecretSize], "tag.v1.vrm", sealedData));
            Assert.IsNull(BasisCacheCipher.Open(secret, "tag.v1.vrm", glb), "a plain cached file from before encryption is not accepted");

            byte[] tampered = (byte[])sealedData.Clone();
            tampered[tampered.Length / 2] ^= 1;
            Assert.IsNull(BasisCacheCipher.Open(secret, "tag.v1.vrm", tampered));
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, true);
        }
    }
}
