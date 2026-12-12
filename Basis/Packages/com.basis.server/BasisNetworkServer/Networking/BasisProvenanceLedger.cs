using Basis.Network.Core;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using static Basis.Network.Core.BasisProvenanceProtocol;
namespace Basis.Network.Server.Generic
{
    /// Where the ledger keeps its accepted records, oldest first.
    public interface IBasisProvenanceStore
    {
        IEnumerable<byte[]> Load();
        void Append(byte[] record);
    }

    /// <summary>
    /// The server's record of which author registered which work first, and which works their
    /// authors revoked. Accepted records form an append-only log whose head is the hash chain
    /// head = SHA-256(previous head || record); senders get (position, head) back as a receipt, so
    /// a server that later rewrites its log cannot match the receipts it gave out.
    /// Registration is first come, first served by log order, not by the time an author claims:
    /// a work id belongs to whoever registered it first, and a registration that holds most of the
    /// meshes and textures of a work another author registered earlier is refused.
    /// </summary>
    public sealed class BasisProvenanceLedger
    {
        public sealed class Work
        {
            public BasisProvenanceRecord Registration;
            public BasisProvenanceRecord Revocation;
            public long Position;
        }

        public const int DefaultMaxWorks = 100000;
        private readonly object gate = new object();
        private readonly Dictionary<ulong, Work> works = new Dictionary<ulong, Work>();
        private readonly List<Work> order = new List<Work>();
        private readonly IBasisProvenanceStore store;
        private byte[] head = new byte[HeadBytes];
        private long size;

        public int MaxWorks { get; set; } = DefaultMaxWorks;
        /// Raised outside the lock after a revocation is accepted, with the work it revoked.
        public event Action<Work> Revoked;

        public BasisProvenanceLedger(IBasisProvenanceStore store = null)
        {
            this.store = store;
            if (store == null) return;
            int skipped = 0;
            foreach (byte[] bytes in store.Load())
            {
                if (!BasisProvenanceRecord.TryParse(bytes, out BasisProvenanceRecord record) || Apply(record, bytes, false, out _, out _) != ResultAccepted) skipped++;
            }
            if (skipped > 0) BNL.LogWarning($"Provenance ledger: skipped {skipped} stored records that no longer verify.");
        }

        public long Size
        {
            get { lock (gate) return size; }
        }
        public byte[] Head
        {
            get { lock (gate) return (byte[])head.Clone(); }
        }
        public int Count
        {
            get { lock (gate) return works.Count; }
        }

        /// Checks and applies one signed record. On success position and head are the receipt.
        public byte Submit(BasisProvenanceRecord record, out long position, out byte[] receipt)
        {
            position = -1;
            receipt = null;
            if (record == null) return ResultMalformed;
            if (!record.Verify()) return ResultBadSignature;
            Work revoked = null;
            byte result;
            lock (gate)
            {
                result = Apply(record, record.ToBytes(), true, out position, out receipt);
                if (result == ResultAccepted && record.IsRevocation) revoked = works[record.WorkId];
            }
            if (revoked != null) Revoked?.Invoke(revoked);
            return result;
        }

        public byte Lookup(ulong workId, out byte[] author)
        {
            author = null;
            lock (gate)
            {
                if (!works.TryGetValue(workId, out Work work)) return StatusUnknown;
                author = (byte[])work.Registration.Author.Clone();
                return work.Revocation != null ? StatusRevoked : StatusRegistered;
            }
        }

        public List<Work> RevokedWorks()
        {
            lock (gate)
            {
                List<Work> revoked = new List<Work>();
                foreach (Work work in order) if (work.Revocation != null) revoked.Add(work);
                return revoked;
            }
        }

        private byte Apply(BasisProvenanceRecord record, byte[] bytes, bool persist, out long position, out byte[] receipt)
        {
            position = -1;
            receipt = null;
            if (!persist && !record.Verify()) return ResultBadSignature;
            works.TryGetValue(record.WorkId, out Work existing);
            if (record.IsRegistration)
            {
                if (existing != null)
                {
                    if (!existing.Registration.SameAuthor(record)) return ResultTaken;
                    if (existing.Revocation != null) return ResultRevoked;
                    if (record.IssuedAt <= existing.Registration.IssuedAt) return ResultStale;
                }
                else if (works.Count >= MaxWorks) return ResultFull;
                foreach (Work work in order)
                {
                    if (work != existing && !work.Registration.SameAuthor(record) && Derived(work.Registration, record)) return ResultDerived;
                }
            }
            else
            {
                if (existing == null) return ResultUnknown;
                if (!existing.Registration.SameAuthor(record)) return ResultNotAuthor;
                if (existing.Revocation != null) return ResultRevoked;
            }
            if (persist && store != null)
            {
                try
                {
                    store.Append(bytes);
                }
                catch (Exception exception)
                {
                    BNL.LogError($"Provenance ledger: could not store a record: {exception.Message}");
                    return ResultFull;
                }
            }
            head = Chain(head, bytes);
            position = size++;
            receipt = (byte[])head.Clone();
            if (record.IsRevocation)
            {
                existing.Revocation = record;
            }
            else if (existing != null)
            {
                existing.Registration = record;
            }
            else
            {
                Work work = new Work { Registration = record, Position = position };
                works.Add(record.WorkId, work);
                order.Add(work);
            }
            return ResultAccepted;
        }

        public static byte[] Chain(byte[] previous, byte[] record)
        {
            using (SHA256 sha = SHA256.Create())
            {
                sha.TransformBlock(previous, 0, previous.Length, null, 0);
                sha.TransformFinalBlock(record, 0, record.Length);
                return sha.Hash;
            }
        }
    }

    /// One base64 record per line, appended and flushed as records are accepted.
    public sealed class BasisProvenanceFileStore : IBasisProvenanceStore
    {
        private readonly string path;
        private readonly object gate = new object();
        public BasisProvenanceFileStore(string path)
        {
            this.path = path;
        }
        public string Path => path;
        public IEnumerable<byte[]> Load()
        {
            if (!File.Exists(path)) yield break;
            foreach (string line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                byte[] bytes;
                try
                {
                    bytes = Convert.FromBase64String(line.Trim());
                }
                catch (FormatException)
                {
                    continue;
                }
                yield return bytes;
            }
        }
        public void Append(byte[] record)
        {
            lock (gate)
            {
                string directory = System.IO.Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
                using (FileStream stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read))
                {
                    byte[] line = Encoding.ASCII.GetBytes(Convert.ToBase64String(record) + "\n");
                    stream.Write(line, 0, line.Length);
                    stream.Flush(true);
                }
            }
        }
    }
}
