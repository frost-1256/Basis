using System;
namespace Basis.Network.Core
{
    /// <summary>
    /// Wire format of the provenance ledger ("basis.provenance").
    /// An author registers a work: its watermark id plus the fingerprints of its meshes and textures,
    /// signed with their DID key. The server keeps the first registration of a work and refuses later
    /// ones whose fingerprints show they were made from it. Only the author can revoke a work; the
    /// server sends every revoked work to every client, which check avatars they load against it.
    /// Every accepted record is appended to a hash-chained log, and the sender gets back the log
    /// position and head as a receipt.
    /// </summary>
    public static class BasisProvenanceProtocol
    {
        public const string MessageName = "basis.provenance";
        // Client to server: OpRegister/OpRevoke carry one record, OpLookup asks for one work id.
        // Server to client: OpResult answers a record, OpStatus a lookup, OpRevoked carries one
        // revoked work (its registration then its revocation) and is sent on subscribe and on revoke.
        public const byte OpRegister = 0, OpRevoke = 1, OpLookup = 2, OpResult = 3, OpStatus = 4, OpRevoked = 5;
        public const byte ResultAccepted = 0, ResultBadSignature = 1, ResultMalformed = 2, ResultTaken = 3, ResultDerived = 4,
            ResultUnknown = 5, ResultNotAuthor = 6, ResultStale = 7, ResultFull = 8, ResultRateLimited = 9, ResultRevoked = 10;
        public const byte StatusUnknown = 0, StatusRegistered = 1, StatusRevoked = 2, StatusRateLimited = 3;
        public const int HeadBytes = 32, MaxRecordBytes = BasisProvenanceRecord.MaxBytes;
        // Hamming tolerances. They match BasisContentFingerprint in com.basis.sdk, which computes the
        // fingerprints; keep the two in step.
        public const int ShapeTolerance = 16, ImageTolerance = 10;
        // A later work counts as made from an earlier one when it contains at least this share of the
        // earlier work's meshes and, if both have textures, of its textures. A shared base body alone
        // is one mesh among several and does not reach it.
        public const double ShapeShare = 0.75, ImageShare = 0.5;

        public static string ResultName(byte result)
        {
            switch (result)
            {
                case ResultAccepted: return "accepted";
                case ResultBadSignature: return "bad signature";
                case ResultMalformed: return "malformed";
                case ResultTaken: return "work id registered by another author";
                case ResultDerived: return "made from a work registered by another author";
                case ResultUnknown: return "unknown work";
                case ResultNotAuthor: return "not the author";
                case ResultStale: return "older than the current record";
                case ResultFull: return "ledger full";
                case ResultRateLimited: return "rate limited";
                case ResultRevoked: return "work revoked";
                default: return "unknown result";
            }
        }

        public static int Distance(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return int.MaxValue;
            int distance = 0;
            for (int index = 0; index < a.Length; index++) distance += PopCount((byte)(a[index] ^ b[index]));
            return distance;
        }

        /// True when <paramref name="later"/> holds enough of <paramref name="earlier"/>'s meshes (and
        /// textures) to have been made from it. Signatures and authors are not looked at.
        public static bool Derived(BasisProvenanceRecord earlier, BasisProvenanceRecord later)
        {
            if (earlier == null || later == null || earlier.Shapes.Length == 0 || later.Shapes.Length == 0) return false;
            int shapes = Matched(earlier.Shapes, later.Shapes, ShapeTolerance);
            if (shapes < Math.Max(1, (int)Math.Ceiling(ShapeShare * earlier.Shapes.Length))) return false;
            if (earlier.Images.Length == 0 || later.Images.Length == 0) return true;
            int images = Matched(earlier.Images, later.Images, ImageTolerance);
            return images >= Math.Max(1, (int)Math.Ceiling(ImageShare * earlier.Images.Length));
        }

        private static int Matched(byte[][] wanted, byte[][] found, int tolerance)
        {
            int matched = 0;
            foreach (byte[] item in wanted)
            {
                foreach (byte[] other in found)
                {
                    if (Distance(item, other) <= tolerance)
                    {
                        matched++;
                        break;
                    }
                }
            }
            return matched;
        }

        private static int PopCount(byte value)
        {
            int count = 0;
            while (value != 0)
            {
                value &= (byte)(value - 1);
                count++;
            }
            return count;
        }

        public static string Hex(byte[] bytes)
        {
            if (bytes == null) return string.Empty;
            char[] chars = new char[bytes.Length * 2];
            const string digits = "0123456789abcdef";
            for (int index = 0; index < bytes.Length; index++)
            {
                chars[index * 2] = digits[bytes[index] >> 4];
                chars[index * 2 + 1] = digits[bytes[index] & 15];
            }
            return new string(chars);
        }
    }
}
