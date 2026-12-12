using System;
using System.Security.Cryptography;
using System.Text;

namespace Basis.Provenance
{
    /// <summary>
    /// The watermark id ("work id") of a piece of content, derived from its ContentGroupId so every
    /// build and every version of one avatar carries the same id without storing anything new:
    /// the SDK embeds it at build time and the author's client registers it, both from the same
    /// group id found in the connector.
    /// </summary>
    public static class BasisProvenanceIds
    {
        private static readonly byte[] label = Encoding.ASCII.GetBytes("basis-work-id-v1\n");

        /// 48-bit, never 0; 0 when there is no group id.
        public static ulong WorkIdFor(string contentGroupId)
        {
            if (string.IsNullOrEmpty(contentGroupId)) return 0;
            byte[] text = Encoding.UTF8.GetBytes(contentGroupId);
            byte[] input = new byte[label.Length + text.Length];
            Buffer.BlockCopy(label, 0, input, 0, label.Length);
            Buffer.BlockCopy(text, 0, input, label.Length, text.Length);
            byte[] hash;
            using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(input);
            ulong id = 0;
            for (int index = 0; index < 6; index++) id = (id << 8) | hash[index];
            return id == 0 ? 1 : id;
        }
    }
}
