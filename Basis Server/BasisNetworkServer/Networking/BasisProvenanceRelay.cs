using Basis.Network.Core;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using static Basis.Network.Core.BasisProvenanceProtocol;
namespace Basis.Network.Server.Generic
{
    /// <summary>
    /// Speaks the basis.provenance protocol for a <see cref="BasisProvenanceLedger"/>: answers
    /// records and lookups, and sends revoked works to every subscribed client.
    /// Transport is abstracted so tests can drive it without sockets.
    /// </summary>
    public sealed class BasisProvenanceService
    {
        public delegate bool Sender(int peerId, Action<NetDataWriter> write);
        // Records are signed and checked against every registered work, so they are limited far
        // below lookups, which are a dictionary read.
        public const double RecordsPerMinute = 6, RecordBurst = 12, LookupsPerMinute = 240, LookupBurst = 480;
        private sealed class Bucket
        {
            public double Records = RecordBurst, Lookups = LookupBurst;
            public long Refilled;
        }
        private readonly BasisProvenanceLedger ledger;
        private readonly Sender send;
        private readonly Func<IEnumerable<int>> peers;
        private readonly Func<long> clock;
        private readonly ConcurrentDictionary<int, Bucket> buckets = new ConcurrentDictionary<int, Bucket>();

        public BasisProvenanceService(BasisProvenanceLedger ledger, Sender send, Func<IEnumerable<int>> peers, Func<long> clock = null)
        {
            this.ledger = ledger;
            this.send = send;
            this.peers = peers;
            this.clock = clock ?? (() => Environment.TickCount64);
            ledger.Revoked += work =>
            {
                foreach (int peerId in this.peers()) SendRevoked(peerId, work);
            };
        }
        public BasisProvenanceLedger Ledger => ledger;

        /// Sends every revoked work to a client that just subscribed.
        public void Welcome(int peerId)
        {
            foreach (BasisProvenanceLedger.Work work in ledger.RevokedWorks())
            {
                if (!SendRevoked(peerId, work)) return;
            }
        }

        public void RemovePeer(int peerId) => buckets.TryRemove(peerId, out _);

        public void Dispatch(int peerId, NetDataReader reader)
        {
            if (!reader.TryGetByte(out byte op)) return;
            switch (op)
            {
                case OpRegister:
                case OpRevoke:
                    {
                        if (!reader.TryGetUShort(out ushort length) || length > MaxRecordBytes || length > reader.AvailableBytes) return;
                        byte[] bytes = new byte[length];
                        reader.GetBytes(bytes, 0, length);
                        bool parsed = BasisProvenanceRecord.TryParse(bytes, out BasisProvenanceRecord record);
                        byte kind = op == OpRegister ? BasisProvenanceRecord.KindRegistration : BasisProvenanceRecord.KindRevocation;
                        ulong workId = parsed ? record.WorkId : 0;
                        long position = -1;
                        byte[] receipt = null;
                        byte result;
                        if (!parsed || record.Kind != kind) result = ResultMalformed;
                        else if (!Take(peerId, true)) result = ResultRateLimited;
                        else result = ledger.Submit(record, out position, out receipt);
                        send(peerId, writer =>
                        {
                            writer.Put(OpResult);
                            writer.Put(kind);
                            writer.Put(workId);
                            writer.Put(result);
                            writer.Put(position);
                            writer.Put(receipt ?? new byte[HeadBytes], 0, HeadBytes);
                        });
                        break;
                    }
                case OpLookup:
                    {
                        if (!reader.TryGetUInt(out uint requestId) || !reader.TryGetULong(out ulong workId)) return;
                        byte status = StatusUnknown;
                        byte[] author = null;
                        bool allowed = Take(peerId, false);
                        if (allowed) status = ledger.Lookup(workId, out author);
                        send(peerId, writer =>
                        {
                            writer.Put(OpStatus);
                            writer.Put(requestId);
                            writer.Put(workId);
                            writer.Put(allowed ? status : StatusRateLimited);
                            writer.Put(author ?? new byte[BasisProvenanceRecord.AuthorBytes], 0, BasisProvenanceRecord.AuthorBytes);
                        });
                        break;
                    }
            }
        }

        private bool SendRevoked(int peerId, BasisProvenanceLedger.Work work)
        {
            byte[] registration = work.Registration.ToBytes(), revocation = work.Revocation.ToBytes();
            return send(peerId, writer =>
            {
                writer.Put(OpRevoked);
                writer.Put((ushort)registration.Length);
                writer.Put(registration);
                writer.Put((ushort)revocation.Length);
                writer.Put(revocation);
            });
        }

        private bool Take(int peerId, bool record)
        {
            Bucket bucket = buckets.GetOrAdd(peerId, _ => new Bucket { Refilled = clock() });
            lock (bucket)
            {
                long now = clock();
                double minutes = Math.Max(0, now - bucket.Refilled) / 60000.0;
                bucket.Refilled = now;
                bucket.Records = Math.Min(RecordBurst, bucket.Records + minutes * RecordsPerMinute);
                bucket.Lookups = Math.Min(LookupBurst, bucket.Lookups + minutes * LookupsPerMinute);
                if (record)
                {
                    if (bucket.Records < 1) return false;
                    bucket.Records--;
                }
                else
                {
                    if (bucket.Lookups < 1) return false;
                    bucket.Lookups--;
                }
                return true;
            }
        }
    }

    /// Binds <see cref="BasisProvenanceService"/> to the server's plugin messages.
    public static class BasisProvenanceRelay
    {
        public const string FolderName = "Provenance", FileName = "ledger.log";
        private static readonly object gate = new object();
        private static BasisProvenanceService service;

        public static BasisProvenanceService Service
        {
            get
            {
                lock (gate)
                {
                    if (service != null) return service;
                    IBasisProvenanceStore store = null;
                    if (NetworkServer.Configuration == null || NetworkServer.Configuration.HasFileSupport)
                    {
                        string path = Path.Combine(AppContext.BaseDirectory, FolderName, FileName);
                        store = new BasisProvenanceFileStore(path);
                    }
                    BasisProvenanceLedger ledger = new BasisProvenanceLedger(store);
                    service = new BasisProvenanceService(ledger, Send, () => NetworkServer.AuthenticatedPeers.Keys);
                    if (store != null) BNL.Log($"Provenance ledger: {ledger.Count} works, {ledger.RevokedWorks().Count} revoked, log in {((BasisProvenanceFileStore)store).Path}");
                    return service;
                }
            }
        }

        public static void Register()
        {
            BasisServerMessageRegistry.RegisterServerPlugin(MessageName, DeliveryMethod.ReliableOrdered, Handle);
            BasisServerMessageRegistry.PeerSubscribed -= OnSubscribed;
            BasisServerMessageRegistry.PeerSubscribed += OnSubscribed;
        }

        public static void RemovePeer(int peerId)
        {
            BasisProvenanceService current;
            lock (gate) current = service;
            current?.RemovePeer(peerId);
            welcomed.TryRemove(peerId, out _);
        }

        private static readonly ConcurrentDictionary<int, byte> welcomed = new ConcurrentDictionary<int, byte>();

        private static void OnSubscribed(NetPeer peer)
        {
            if (!BasisServerMessageRegistry.TryGetPluginId(MessageName, out ushort id) || !BasisServerMessageRegistry.IsSubscribed(peer.Id, id)) return;
            if (welcomed.TryAdd(peer.Id, 0)) Service.Welcome(peer.Id);
        }

        private static bool Send(int peerId, Action<NetDataWriter> write)
        {
            return NetworkServer.AuthenticatedPeers.TryGetValue(peerId, out NetPeer peer) && BasisServerMessageRegistry.SendToPeer(peer, MessageName, write);
        }

        private static void Handle(NetPeer peer, NetPacketReader reader, byte channel, DeliveryMethod deliveryMethod)
        {
            try
            {
                Service.Dispatch(peer.Id, reader);
            }
            finally
            {
                reader.Recycle();
            }
        }
    }
}
