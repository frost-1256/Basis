using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using static Basis.Network.Core.BasisProvenanceProtocol;
namespace Basis.Network.Core
{
    /// <summary>
    /// Client side of basis.provenance: submits an author's signed records, looks up work ids, keeps
    /// the revoked works the server sends (checking each signature itself), and decides whether a
    /// loaded avatar should be hidden.
    /// </summary>
    public sealed class BasisProvenancePeer
    {
        public delegate bool Sender(Action<NetDataWriter> write);
        public enum Verdict
        {
            /// Not revoked, or not enough is known to say it is.
            Allowed,
            /// Carries the watermark of a revoked work.
            RevokedByWatermark,
            /// Made from a revoked work and carries no registered watermark of its own.
            RevokedByFingerprint,
        }
        public readonly struct Receipt
        {
            public readonly byte Result;
            public readonly long Position;
            public readonly byte[] Head;
            public Receipt(byte result, long position, byte[] head) { Result = result; Position = position; Head = head; }
            public bool Accepted => Result == ResultAccepted;
        }
        public readonly struct Status
        {
            public readonly byte Value;
            public readonly byte[] Author;
            public Status(byte value, byte[] author) { Value = value; Author = author; }
        }
        public const int LookupTimeoutMs = 10000, MaxRevoked = 100000;
        private readonly Sender send;
        private readonly ConcurrentDictionary<ulong, BasisProvenanceRecord> revoked = new ConcurrentDictionary<ulong, BasisProvenanceRecord>();
        private readonly ConcurrentDictionary<uint, TaskCompletionSource<Status>> lookups = new ConcurrentDictionary<uint, TaskCompletionSource<Status>>();
        private readonly ConcurrentDictionary<(byte, ulong), ConcurrentQueue<TaskCompletionSource<Receipt>>> submissions = new ConcurrentDictionary<(byte, ulong), ConcurrentQueue<TaskCompletionSource<Receipt>>>();
        private int nextRequestId;

        /// Raised for each newly revoked work, with its registration.
        public event Action<BasisProvenanceRecord> WorkRevoked;

        public BasisProvenancePeer(Sender send)
        {
            this.send = send;
        }

        public int RevokedCount => revoked.Count;
        public bool IsRevoked(ulong workId) => revoked.ContainsKey(workId);

        /// Sends a signed registration or revocation; completes with the server's receipt.
        public Task<Receipt> Submit(BasisProvenanceRecord record)
        {
            if (record == null || record.Signature == null) return Task.FromResult(new Receipt(ResultMalformed, -1, null));
            byte[] bytes = record.ToBytes();
            TaskCompletionSource<Receipt> waiter = new TaskCompletionSource<Receipt>(TaskCreationOptions.RunContinuationsAsynchronously);
            ConcurrentQueue<TaskCompletionSource<Receipt>> queue = submissions.GetOrAdd((record.Kind, record.WorkId), _ => new ConcurrentQueue<TaskCompletionSource<Receipt>>());
            queue.Enqueue(waiter);
            bool sent = send(writer =>
            {
                writer.Put(record.IsRegistration ? OpRegister : OpRevoke);
                writer.Put((ushort)bytes.Length);
                writer.Put(bytes);
            });
            if (!sent && queue.TryDequeue(out TaskCompletionSource<Receipt> unsent)) unsent.TrySetResult(new Receipt(ResultUnknown, -1, null));
            return waiter.Task;
        }

        public async Task<Status> Lookup(ulong workId)
        {
            uint requestId = (uint)Interlocked.Increment(ref nextRequestId);
            TaskCompletionSource<Status> waiter = new TaskCompletionSource<Status>(TaskCreationOptions.RunContinuationsAsynchronously);
            lookups[requestId] = waiter;
            bool sent = send(writer =>
            {
                writer.Put(OpLookup);
                writer.Put(requestId);
                writer.Put(workId);
            });
            if (!sent)
            {
                lookups.TryRemove(requestId, out _);
                return new Status(StatusUnknown, null);
            }
            Task done = await Task.WhenAny(waiter.Task, Task.Delay(LookupTimeoutMs)).ConfigureAwait(false);
            lookups.TryRemove(requestId, out _);
            return done == waiter.Task ? waiter.Task.Result : new Status(StatusUnknown, null);
        }

        /// <summary>
        /// Decides whether an avatar may be shown. <paramref name="watermarkId"/> is the id read from
        /// its meshes, or 0 when none was found; <paramref name="observed"/> holds its fingerprints
        /// (<see cref="BasisProvenanceRecord.Observed"/>), or null if they were not computed.
        /// An avatar made from a revoked work is still shown when its watermark names a work the
        /// server registered and has not revoked: the server refuses registrations made from an
        /// earlier work of another author, so such a work is not a copy of the revoked one.
        /// </summary>
        public async Task<(Verdict Verdict, ulong WorkId)> Evaluate(ulong watermarkId, BasisProvenanceRecord observed)
        {
            if (watermarkId != 0 && revoked.ContainsKey(watermarkId)) return (Verdict.RevokedByWatermark, watermarkId);
            BasisProvenanceRecord source = MadeFromRevoked(observed);
            if (source == null) return (Verdict.Allowed, 0);
            if (watermarkId != 0)
            {
                Status status = await Lookup(watermarkId).ConfigureAwait(false);
                if (status.Value == StatusRevoked) return (Verdict.RevokedByWatermark, watermarkId);
                if (status.Value == StatusRegistered) return (Verdict.Allowed, 0);
            }
            return (Verdict.RevokedByFingerprint, source.WorkId);
        }

        public BasisProvenanceRecord MadeFromRevoked(BasisProvenanceRecord observed)
        {
            if (observed == null) return null;
            foreach (KeyValuePair<ulong, BasisProvenanceRecord> pair in revoked)
            {
                if (Derived(pair.Value, observed)) return pair.Value;
            }
            return null;
        }

        public void Handle(NetDataReader reader)
        {
            if (!reader.TryGetByte(out byte op)) return;
            switch (op)
            {
                case OpResult:
                    {
                        if (!reader.TryGetByte(out byte kind) || !reader.TryGetULong(out ulong workId) || !reader.TryGetByte(out byte result) || !reader.TryGetLong(out long position) || !BasisContentKeyProtocol.TryReadBytes(reader, HeadBytes, out byte[] head)) return;
                        if (submissions.TryGetValue((kind, workId), out ConcurrentQueue<TaskCompletionSource<Receipt>> queue) && queue.TryDequeue(out TaskCompletionSource<Receipt> waiter))
                        {
                            waiter.TrySetResult(new Receipt(result, position, result == ResultAccepted ? head : null));
                        }
                        break;
                    }
                case OpStatus:
                    {
                        if (!reader.TryGetUInt(out uint requestId) || !reader.TryGetULong(out _) || !reader.TryGetByte(out byte status) || !BasisContentKeyProtocol.TryReadBytes(reader, BasisProvenanceRecord.AuthorBytes, out byte[] author)) return;
                        if (lookups.TryRemove(requestId, out TaskCompletionSource<Status> waiter)) waiter.TrySetResult(new Status(status, status == StatusUnknown || status == StatusRateLimited ? null : author));
                        break;
                    }
                case OpRevoked:
                    {
                        if (!TryReadRecord(reader, out BasisProvenanceRecord registration) || !TryReadRecord(reader, out BasisProvenanceRecord revocation)) return;
                        AcceptRevoked(registration, revocation);
                        break;
                    }
            }
        }

        /// Keeps a revoked work if both records verify and the revocation is by the registration's author.
        public bool AcceptRevoked(BasisProvenanceRecord registration, BasisProvenanceRecord revocation)
        {
            if (registration == null || revocation == null || !registration.IsRegistration || !revocation.IsRevocation) return false;
            if (registration.WorkId != revocation.WorkId || !registration.SameAuthor(revocation)) return false;
            if (revoked.Count >= MaxRevoked || !registration.Verify() || !revocation.Verify()) return false;
            if (!revoked.TryAdd(registration.WorkId, registration)) return false;
            WorkRevoked?.Invoke(registration);
            return true;
        }

        private static bool TryReadRecord(NetDataReader reader, out BasisProvenanceRecord record)
        {
            record = null;
            if (!reader.TryGetUShort(out ushort length) || length > MaxRecordBytes || !BasisContentKeyProtocol.TryReadBytes(reader, length, out byte[] bytes)) return false;
            return BasisProvenanceRecord.TryParse(bytes, out record);
        }
    }
}
