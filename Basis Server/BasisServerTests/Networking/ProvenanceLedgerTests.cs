using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Basis.Contrib.Crypto;
using Basis.Network.Core;
using Basis.Network.Server.Generic;
using Xunit;
using static Basis.Network.Core.BasisProvenanceProtocol;

namespace BasisServerTests;

public sealed class ProvenanceLedgerTests
{
    private sealed class Author
    {
        public readonly byte[] Private = RandomNumberGenerator.GetBytes(32);
        public readonly byte[] Public;
        public Author() => Public = Ed25519.ConvertPrivkeyToPubkey(new PrivKey(Private)).V;
        public BasisProvenanceRecord Register(ulong workId, byte[][] shapes, byte[][] images, long issuedAt = 1000)
        {
            BasisProvenanceRecord record = BasisProvenanceRecord.Registration(workId, Public, issuedAt, shapes, images);
            Assert.True(record.Sign(Private));
            return record;
        }
        public BasisProvenanceRecord Revoke(ulong workId, long issuedAt = 2000)
        {
            BasisProvenanceRecord record = BasisProvenanceRecord.Revocation(workId, Public, issuedAt);
            Assert.True(record.Sign(Private));
            return record;
        }
    }

    /// Service and peers wired directly; messages are delivered synchronously.
    private sealed class Net
    {
        public readonly BasisProvenanceService Service;
        public readonly Dictionary<int, BasisProvenancePeer> Peers = new Dictionary<int, BasisProvenancePeer>();
        public long Now;
        public Net(BasisProvenanceLedger ledger = null)
        {
            Service = new BasisProvenanceService(ledger ?? new BasisProvenanceLedger(), ToPeer, () => Peers.Keys.ToList(), () => Now);
        }
        public BasisProvenancePeer Join(int id)
        {
            BasisProvenancePeer peer = new BasisProvenancePeer(write =>
            {
                NetDataWriter writer = new NetDataWriter();
                write(writer);
                Service.Dispatch(id, new NetDataReader(writer.CopyData()));
                return true;
            });
            Peers[id] = peer;
            Service.Welcome(id);
            return peer;
        }
        private bool ToPeer(int id, Action<NetDataWriter> write)
        {
            if (!Peers.TryGetValue(id, out BasisProvenancePeer peer)) return false;
            NetDataWriter writer = new NetDataWriter();
            write(writer);
            peer.Handle(new NetDataReader(writer.CopyData()));
            return true;
        }
    }

    private static byte[] Bits(int seed, int bytes)
    {
        byte[] value = new byte[bytes];
        new Random(seed).NextBytes(value);
        return value;
    }
    private static byte[] Flip(byte[] value, int bits)
    {
        byte[] copy = (byte[])value.Clone();
        for (int bit = 0; bit < bits; bit++) copy[bit * 3 % copy.Length] ^= (byte)(1 << (bit % 8));
        return copy;
    }
    private static byte[][] Shapes(params int[] seeds) => seeds.Select(seed => Bits(seed, BasisProvenanceRecord.ShapeBytes)).ToArray();
    private static byte[][] Images(params int[] seeds) => seeds.Select(seed => Bits(1000 + seed, BasisProvenanceRecord.ImageBytes)).ToArray();

    [Fact]
    public void Record_RoundTripsAndVerifies_AndRejectsTampering()
    {
        Author author = new Author();
        BasisProvenanceRecord record = author.Register(42, Shapes(1, 2), Images(1));
        byte[] bytes = record.ToBytes();
        Assert.True(BasisProvenanceRecord.TryParse(bytes, out BasisProvenanceRecord parsed));
        Assert.True(parsed.Verify());
        Assert.Equal(42UL, parsed.WorkId);
        Assert.Equal(2, parsed.Shapes.Length);
        bytes[20] ^= 1;
        Assert.True(BasisProvenanceRecord.TryParse(bytes, out BasisProvenanceRecord tampered));
        Assert.False(tampered.Verify());
        Assert.False(BasisProvenanceRecord.TryParse(bytes.Take(bytes.Length - 1).ToArray(), out _));
        Assert.False(BasisProvenanceRecord.Registration(43, author.Public, 0, Shapes(1), null).Sign(new Author().Private));
        Assert.Throws<ArgumentException>(() => BasisProvenanceRecord.Registration(BasisProvenanceRecord.MaxWorkId + 1, author.Public, 0, Shapes(1), null));
        Assert.Throws<ArgumentException>(() => BasisProvenanceRecord.Registration(44, author.Public, 0, Array.Empty<byte[]>(), null));
    }

    [Fact]
    public void Derived_NeedsMostMeshesAndTextures()
    {
        BasisProvenanceRecord original = BasisProvenanceRecord.Observed(Shapes(1, 2, 3, 4), Images(1, 2));
        byte[][] ripped = Shapes(1, 2, 3, 4).Select(shape => Flip(shape, 10)).Append(Bits(99, 64)).ToArray();
        Assert.True(Derived(original, BasisProvenanceRecord.Observed(ripped, Images(1, 2))));
        // The same base body with other clothes and textures is not a copy.
        Assert.False(Derived(original, BasisProvenanceRecord.Observed(Shapes(1, 7, 8, 9), Images(1, 5))));
        // Three of four meshes but none of the textures.
        Assert.False(Derived(original, BasisProvenanceRecord.Observed(Shapes(1, 2, 3), Images(5, 6))));
        // Too far from every mesh.
        Assert.False(Derived(original, BasisProvenanceRecord.Observed(Shapes(1, 2, 3, 4).Select(shape => Flip(shape, ShapeTolerance + 4)).ToArray(), Images(1, 2))));
        // Without textures on one side, the meshes decide.
        Assert.True(Derived(original, BasisProvenanceRecord.Observed(Shapes(1, 2, 3), null)));
    }

    [Fact]
    public void Ledger_FirstRegistrationWins_AndRefusesDerivedWorks()
    {
        BasisProvenanceLedger ledger = new BasisProvenanceLedger();
        Author alice = new Author(), mallory = new Author();
        Assert.Equal(ResultAccepted, ledger.Submit(alice.Register(1, Shapes(1, 2, 3), Images(1)), out long position, out byte[] head));
        Assert.Equal(0, position);
        Assert.Equal(BasisProvenanceLedger.Chain(new byte[HeadBytes], alice.Register(1, Shapes(1, 2, 3), Images(1)).ToBytes()).Length, head.Length);
        Assert.Equal(ResultTaken, ledger.Submit(mallory.Register(1, Shapes(50), Images(50)), out _, out _));
        Assert.Equal(ResultDerived, ledger.Submit(mallory.Register(2, Shapes(1, 2, 3, 60).Select(shape => Flip(shape, 5)).ToArray(), Images(1)), out _, out _));
        Assert.Equal(ResultAccepted, ledger.Submit(mallory.Register(3, Shapes(1, 70, 71), Images(70)), out _, out _));
        // The author may update their own work with a newer record, but not with an older one.
        Assert.Equal(ResultStale, ledger.Submit(alice.Register(1, Shapes(1, 2, 3, 4), Images(1), issuedAt: 500), out _, out _));
        Assert.Equal(ResultAccepted, ledger.Submit(alice.Register(1, Shapes(1, 2, 3, 4), Images(1), issuedAt: 1500), out _, out _));
        // And may register another work that reuses their own meshes.
        Assert.Equal(ResultAccepted, ledger.Submit(alice.Register(4, Shapes(1, 2, 3), Images(1)), out _, out _));
        Assert.Equal(StatusRegistered, ledger.Lookup(1, out byte[] author));
        Assert.Equal(alice.Public, author);
        Assert.Equal(StatusUnknown, ledger.Lookup(2, out _));
        Assert.Equal(4, ledger.Size);
    }

    [Fact]
    public void Ledger_OnlyTheAuthorRevokes_AndRevokedWorksStayTaken()
    {
        BasisProvenanceLedger ledger = new BasisProvenanceLedger();
        Author alice = new Author(), mallory = new Author();
        List<ulong> revoked = new List<ulong>();
        ledger.Revoked += work => revoked.Add(work.Registration.WorkId);
        Assert.Equal(ResultUnknown, ledger.Submit(alice.Revoke(1), out _, out _));
        Assert.Equal(ResultAccepted, ledger.Submit(alice.Register(1, Shapes(1, 2), Images(1)), out _, out _));
        Assert.Equal(ResultNotAuthor, ledger.Submit(mallory.Revoke(1), out _, out _));
        BasisProvenanceRecord forged = BasisProvenanceRecord.Revocation(1, alice.Public, 3000);
        Assert.True(forged.Sign(alice.Private));
        byte[] bytes = forged.ToBytes();
        bytes[^1] ^= 1;
        Assert.True(BasisProvenanceRecord.TryParse(bytes, out forged));
        Assert.Equal(ResultBadSignature, ledger.Submit(forged, out _, out _));
        Assert.Empty(revoked);
        Assert.Equal(ResultAccepted, ledger.Submit(alice.Revoke(1), out _, out _));
        Assert.Equal(new ulong[] { 1 }, revoked);
        Assert.Equal(ResultRevoked, ledger.Submit(alice.Revoke(1), out _, out _));
        Assert.Equal(ResultRevoked, ledger.Submit(alice.Register(1, Shapes(1, 2), Images(1), issuedAt: 5000), out _, out _));
        Assert.Equal(ResultDerived, ledger.Submit(mallory.Register(9, Shapes(1, 2), Images(1)), out _, out _));
        Assert.Equal(StatusRevoked, ledger.Lookup(1, out _));
    }

    [Fact]
    public void Ledger_ReplaysItsLog_AndSkipsTamperedLines()
    {
        string path = Path.Combine(Path.GetTempPath(), "basis-provenance-" + Guid.NewGuid().ToString("N"), "ledger.log");
        try
        {
            Author alice = new Author(), bob = new Author();
            BasisProvenanceLedger first = new BasisProvenanceLedger(new BasisProvenanceFileStore(path));
            Assert.Equal(ResultAccepted, first.Submit(alice.Register(1, Shapes(1), Images(1)), out _, out _));
            Assert.Equal(ResultAccepted, first.Submit(bob.Register(2, Shapes(2), Images(2)), out _, out _));
            Assert.Equal(ResultAccepted, first.Submit(alice.Revoke(1), out _, out _));
            Assert.Equal(ResultTaken, first.Submit(bob.Register(1, Shapes(3), Images(3)), out _, out _));
            byte[] head = first.Head;

            BasisProvenanceLedger reopened = new BasisProvenanceLedger(new BasisProvenanceFileStore(path));
            Assert.Equal(3, reopened.Size);
            Assert.Equal(head, reopened.Head);
            Assert.Equal(StatusRevoked, reopened.Lookup(1, out _));
            Assert.Equal(StatusRegistered, reopened.Lookup(2, out _));

            string[] lines = File.ReadAllLines(path);
            byte[] second = Convert.FromBase64String(lines[1]);
            second[12] ^= 1;
            lines[1] = Convert.ToBase64String(second);
            File.WriteAllLines(path, lines);
            BasisProvenanceLedger tampered = new BasisProvenanceLedger(new BasisProvenanceFileStore(path));
            Assert.Equal(2, tampered.Size);
            Assert.NotEqual(head, tampered.Head);
            Assert.Equal(StatusUnknown, tampered.Lookup(2, out _));
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path), true);
        }
    }

    [Fact]
    public async Task Wire_RegisterRevokeAndLookup_WithReceipts()
    {
        Net net = new Net();
        Author alice = new Author();
        BasisProvenancePeer owner = net.Join(1);
        BasisProvenancePeer.Receipt receipt = await owner.Submit(alice.Register(7, Shapes(1, 2), Images(1)));
        Assert.True(receipt.Accepted);
        Assert.Equal(0, receipt.Position);
        Assert.Equal(net.Service.Ledger.Head, receipt.Head);
        BasisProvenancePeer.Status status = await owner.Lookup(7);
        Assert.Equal(StatusRegistered, status.Value);
        Assert.Equal(alice.Public, status.Author);
        Assert.Equal(StatusUnknown, (await owner.Lookup(8)).Value);
        Assert.Equal(ResultTaken, (await net.Join(2).Submit(new Author().Register(7, Shapes(9), Images(9)))).Result);
    }

    [Fact]
    public async Task Wire_RevocationsReachEveryone_AndLateJoiners()
    {
        Net net = new Net();
        Author alice = new Author();
        BasisProvenancePeer owner = net.Join(1), watcher = net.Join(2);
        List<ulong> seen = new List<ulong>();
        watcher.WorkRevoked += record => seen.Add(record.WorkId);
        Assert.True((await owner.Submit(alice.Register(7, Shapes(1, 2), Images(1)))).Accepted);
        Assert.False(watcher.IsRevoked(7));
        Assert.True((await owner.Submit(alice.Revoke(7))).Accepted);
        Assert.True(watcher.IsRevoked(7));
        Assert.Equal(new ulong[] { 7 }, seen);
        BasisProvenancePeer late = net.Join(3);
        Assert.True(late.IsRevoked(7));
        Assert.Equal(1, late.RevokedCount);
    }

    [Fact]
    public void Peer_IgnoresRevocationsItCannotVerify()
    {
        BasisProvenancePeer peer = new BasisProvenancePeer(_ => true);
        Author alice = new Author(), mallory = new Author();
        BasisProvenanceRecord registration = alice.Register(7, Shapes(1), Images(1));
        Assert.False(peer.AcceptRevoked(registration, mallory.Revoke(7)));
        Assert.False(peer.AcceptRevoked(registration, alice.Revoke(8)));
        BasisProvenanceRecord unsigned = BasisProvenanceRecord.Revocation(7, alice.Public, 1);
        Assert.True(unsigned.Sign(mallory.Private) == false);
        Assert.True(peer.AcceptRevoked(registration, alice.Revoke(7)));
        Assert.False(peer.AcceptRevoked(registration, alice.Revoke(7)));
    }

    [Fact]
    public async Task Evaluate_HidesRevokedWorksAndTheirCopies_ButNotIndependentWorks()
    {
        Net net = new Net();
        Author alice = new Author(), bob = new Author();
        BasisProvenancePeer owner = net.Join(1), viewer = net.Join(2);
        Assert.True((await owner.Submit(alice.Register(7, Shapes(1, 2, 3), Images(1, 2)))).Accepted);
        // Bob's work shares Alice's base body (mesh 1) and nothing else.
        Assert.True((await owner.Submit(bob.Register(8, Shapes(1, 20, 21), Images(20)))).Accepted);
        Assert.True((await owner.Submit(alice.Revoke(7))).Accepted);

        BasisProvenanceRecord rip = BasisProvenanceRecord.Observed(Shapes(1, 2, 3).Select(shape => Flip(shape, 6)).ToArray(), Images(1, 2));
        BasisProvenanceRecord bobs = BasisProvenanceRecord.Observed(Shapes(1, 20, 21), Images(20));
        Assert.Equal(BasisProvenancePeer.Verdict.RevokedByWatermark, (await viewer.Evaluate(7, bobs)).Verdict);
        Assert.Equal(BasisProvenancePeer.Verdict.RevokedByFingerprint, (await viewer.Evaluate(0, rip)).Verdict);
        // A rip carrying a made-up or unregistered watermark is still caught by its fingerprints.
        Assert.Equal(BasisProvenancePeer.Verdict.RevokedByFingerprint, (await viewer.Evaluate(12345, rip)).Verdict);
        Assert.Equal(BasisProvenancePeer.Verdict.Allowed, (await viewer.Evaluate(8, bobs)).Verdict);
        Assert.Equal(BasisProvenancePeer.Verdict.Allowed, (await viewer.Evaluate(0, bobs)).Verdict);
        Assert.Equal(BasisProvenancePeer.Verdict.Allowed, (await viewer.Evaluate(0, null)).Verdict);
    }

    [Fact]
    public async Task Wire_RecordsAreRateLimited_LookupsLessSo()
    {
        Net net = new Net();
        Author alice = new Author();
        BasisProvenancePeer peer = net.Join(1);
        int accepted = 0, limited = 0;
        for (ulong id = 1; id <= 20; id++)
        {
            byte result = (await peer.Submit(alice.Register(id, Shapes((int)id * 10), Images((int)id * 10)))).Result;
            if (result == ResultAccepted) accepted++;
            if (result == ResultRateLimited) limited++;
        }
        Assert.Equal((int)BasisProvenanceService.RecordBurst, accepted);
        Assert.Equal(20 - accepted, limited);
        net.Now += 60000;
        Assert.True((await peer.Submit(alice.Register(100, Shapes(1000), Images(1000)))).Accepted);
        for (int index = 0; index < 100; index++) Assert.Equal(StatusRegistered, (await peer.Lookup(1)).Value);
    }

    [Fact]
    public void Wire_MalformedInputIsAnsweredOrIgnored()
    {
        Net net = new Net();
        net.Join(1);
        NetDataWriter writer = new NetDataWriter();
        writer.Put(OpRegister);
        writer.Put((ushort)60000);
        net.Service.Dispatch(1, new NetDataReader(writer.CopyData()));
        writer = new NetDataWriter();
        writer.Put(OpRevoke);
        byte[] registration = new Author().Register(1, Shapes(1), null).ToBytes();
        writer.Put((ushort)registration.Length);
        writer.Put(registration);
        net.Service.Dispatch(1, new NetDataReader(writer.CopyData()));
        net.Service.Dispatch(1, new NetDataReader(new byte[] { 99 }));
        net.Service.Dispatch(1, new NetDataReader(Array.Empty<byte>()));
        Assert.Equal(0, net.Service.Ledger.Size);
    }
}
