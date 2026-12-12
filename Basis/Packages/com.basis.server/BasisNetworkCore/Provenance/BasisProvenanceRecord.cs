using Basis.Contrib.Crypto;
using System;
using System.Text;
namespace Basis.Network.Core
{
    /// <summary>
    /// A signed provenance statement about one work. A registration names the work's watermark id
    /// and carries its fingerprints; a revocation names only the id. The author is the raw Ed25519
    /// public key of their did:key, so anyone can check the signature without resolving anything.
    /// The encoding is fixed and is what gets signed, sent and logged.
    /// </summary>
    public sealed class BasisProvenanceRecord
    {
        public const byte KindRegistration = 1, KindRevocation = 2;
        public const int AuthorBytes = 32, SignatureBytes = 64, ShapeBytes = 64, ImageBytes = 8, MaxShapes = 64, MaxImages = 64;
        public const int FixedBytes = 1 + 8 + AuthorBytes + 8 + 2, MaxBytes = FixedBytes + MaxShapes * ShapeBytes + MaxImages * ImageBytes + SignatureBytes;
        public const ulong MaxWorkId = (1UL << 48) - 1;
        private static readonly byte[] label = Encoding.ASCII.GetBytes("basis-provenance-v1\n");
        private static readonly byte[][] none = new byte[0][];

        public byte Kind { get; private set; }
        public ulong WorkId { get; private set; }
        public byte[] Author { get; private set; }
        /// Milliseconds since the Unix epoch, as claimed by the author. Only used to order an
        /// author's own records; which registration came first is decided by the server's log.
        public long IssuedAt { get; private set; }
        public byte[][] Shapes { get; private set; } = none;
        public byte[][] Images { get; private set; } = none;
        public byte[] Signature { get; private set; }

        public bool IsRegistration => Kind == KindRegistration;
        public bool IsRevocation => Kind == KindRevocation;

        public static BasisProvenanceRecord Registration(ulong workId, byte[] author, long issuedAt, byte[][] shapes, byte[][] images)
        {
            BasisProvenanceRecord record = new BasisProvenanceRecord
            {
                Kind = KindRegistration,
                WorkId = workId,
                Author = author,
                IssuedAt = issuedAt,
                Shapes = shapes ?? none,
                Images = images ?? none,
            };
            if (!record.WellFormed()) throw new ArgumentException("Not a valid provenance registration.");
            return record;
        }

        public static BasisProvenanceRecord Revocation(ulong workId, byte[] author, long issuedAt)
        {
            BasisProvenanceRecord record = new BasisProvenanceRecord { Kind = KindRevocation, WorkId = workId, Author = author, IssuedAt = issuedAt };
            if (!record.WellFormed()) throw new ArgumentException("Not a valid provenance revocation.");
            return record;
        }

        /// An unsigned registration describing an avatar a client loaded, to match against revoked works.
        public static BasisProvenanceRecord Observed(byte[][] shapes, byte[][] images)
        {
            return new BasisProvenanceRecord { Kind = KindRegistration, Author = new byte[AuthorBytes], Shapes = shapes ?? none, Images = images ?? none };
        }

        /// Signs with the author's Ed25519 private key; the key must belong to <see cref="Author"/>.
        public bool Sign(byte[] privateKey)
        {
            if (privateKey == null) return false;
            PubKey derived = Ed25519.ConvertPrivkeyToPubkey(new PrivKey(privateKey));
            if (derived == null || !Same(derived.V, Author)) return false;
            if (!Ed25519.Sign(new PrivKey(privateKey), new Payload(Body()), out Signature signature) || signature == null) return false;
            Signature = signature.V;
            return true;
        }

        public bool Verify()
        {
            if (!WellFormed() || Signature == null || Signature.Length != SignatureBytes) return false;
            return Ed25519.Verify(new PubKey(Author), new Signature(Signature), new Payload(Body()));
        }

        public bool SameAuthor(BasisProvenanceRecord other) => other != null && Same(Author, other.Author);

        public byte[] ToBytes()
        {
            if (Signature == null) throw new InvalidOperationException("Sign the record first.");
            byte[] body = Body();
            byte[] bytes = new byte[body.Length - label.Length + SignatureBytes];
            Buffer.BlockCopy(body, label.Length, bytes, 0, body.Length - label.Length);
            Buffer.BlockCopy(Signature, 0, bytes, bytes.Length - SignatureBytes, SignatureBytes);
            return bytes;
        }

        /// Parses the encoding of <see cref="ToBytes"/>. Does not check the signature.
        public static bool TryParse(byte[] bytes, out BasisProvenanceRecord record)
        {
            record = null;
            if (bytes == null) return false;
            return TryParse(bytes, 0, bytes.Length, out record);
        }

        public static bool TryParse(byte[] bytes, int offset, int count, out BasisProvenanceRecord record)
        {
            record = null;
            if (bytes == null || offset < 0 || count < 0 || offset + count > bytes.Length) return false;
            if (count < FixedBytes + SignatureBytes) return false;
            int at = offset;
            byte kind = bytes[at++];
            ulong workId = ReadU64(bytes, at);
            at += 8;
            byte[] author = Slice(bytes, at, AuthorBytes);
            at += AuthorBytes;
            long issuedAt = (long)ReadU64(bytes, at);
            at += 8;
            int shapeCount = bytes[at++], imageCount = bytes[at++];
            int expected = FixedBytes + shapeCount * ShapeBytes + imageCount * ImageBytes + SignatureBytes;
            if (count != expected) return false;
            byte[][] shapes = new byte[shapeCount][];
            for (int index = 0; index < shapeCount; index++, at += ShapeBytes) shapes[index] = Slice(bytes, at, ShapeBytes);
            byte[][] images = new byte[imageCount][];
            for (int index = 0; index < imageCount; index++, at += ImageBytes) images[index] = Slice(bytes, at, ImageBytes);
            BasisProvenanceRecord parsed = new BasisProvenanceRecord
            {
                Kind = kind,
                WorkId = workId,
                Author = author,
                IssuedAt = issuedAt,
                Shapes = shapes,
                Images = images,
                Signature = Slice(bytes, at, SignatureBytes),
            };
            if (!parsed.WellFormed()) return false;
            record = parsed;
            return true;
        }

        private bool WellFormed()
        {
            if (Kind != KindRegistration && Kind != KindRevocation) return false;
            if (WorkId == 0 || WorkId > MaxWorkId || Author == null || Author.Length != AuthorBytes || Shapes == null || Images == null) return false;
            if (Kind == KindRevocation) return Shapes.Length == 0 && Images.Length == 0;
            if (Shapes.Length == 0 || Shapes.Length > MaxShapes || Images.Length > MaxImages) return false;
            foreach (byte[] shape in Shapes) if (shape == null || shape.Length != ShapeBytes) return false;
            foreach (byte[] image in Images) if (image == null || image.Length != ImageBytes) return false;
            return true;
        }

        private byte[] Body()
        {
            byte[] body = new byte[label.Length + 1 + 8 + AuthorBytes + 8 + 2 + Shapes.Length * ShapeBytes + Images.Length * ImageBytes];
            int at = 0;
            Buffer.BlockCopy(label, 0, body, at, label.Length);
            at += label.Length;
            body[at++] = Kind;
            WriteU64(body, at, WorkId);
            at += 8;
            Buffer.BlockCopy(Author, 0, body, at, AuthorBytes);
            at += AuthorBytes;
            WriteU64(body, at, (ulong)IssuedAt);
            at += 8;
            body[at++] = (byte)Shapes.Length;
            body[at++] = (byte)Images.Length;
            foreach (byte[] shape in Shapes)
            {
                Buffer.BlockCopy(shape, 0, body, at, ShapeBytes);
                at += ShapeBytes;
            }
            foreach (byte[] image in Images)
            {
                Buffer.BlockCopy(image, 0, body, at, ImageBytes);
                at += ImageBytes;
            }
            return body;
        }

        private static bool Same(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int index = 0; index < a.Length; index++) diff |= a[index] ^ b[index];
            return diff == 0;
        }

        private static byte[] Slice(byte[] bytes, int offset, int count)
        {
            byte[] slice = new byte[count];
            Buffer.BlockCopy(bytes, offset, slice, 0, count);
            return slice;
        }

        private static ulong ReadU64(byte[] bytes, int at)
        {
            ulong value = 0;
            for (int index = 0; index < 8; index++) value = (value << 8) | bytes[at + index];
            return value;
        }

        private static void WriteU64(byte[] bytes, int at, ulong value)
        {
            for (int index = 7; index >= 0; index--)
            {
                bytes[at + index] = (byte)value;
                value >>= 8;
            }
        }
    }
}
