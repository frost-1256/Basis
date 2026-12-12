using System.Net;
using Basis.Contrib.Crypto;
using Basis.Network.Core;
using BasisNetworkCore.Security;
using Xunit;
using CryptoRng = System.Security.Cryptography.RandomNumberGenerator;

namespace BasisServerTests;

/// X25519MLKEM768 hybrid key exchange, the peer-to-peer keys built on it, and the inbound key
/// rotation the client-to-server link uses to move onto it after login.
public class PostQuantumKeyExchangeTests
{
    private const byte HeaderChanneled = 0x01;
    private const byte HeaderAck = 0x02;

    private static byte[] RandomBytes(int size)
    {
        byte[] bytes = new byte[size];
        CryptoRng.Fill(bytes);
        return bytes;
    }

    [Fact]
    public void Hybrid_BothSidesAgree_AndSharesHaveTlsSizes()
    {
        BasisX25519MLKem768.GenerateInitiator(out byte[] priv, out byte[] initiatorShare);
        Assert.Equal(1216, initiatorShare.Length);
        Assert.Equal(BasisX25519MLKem768.PrivateKeySize, priv.Length);
        Assert.Equal(initiatorShare, BasisX25519MLKem768.DeriveInitiatorShare(priv));

        Assert.True(BasisX25519MLKem768.Encapsulate(initiatorShare, out byte[] responderShare, out byte[] responderSecret));
        Assert.Equal(1120, responderShare.Length);
        Assert.Equal(BasisX25519MLKem768.SharedSecretSize, responderSecret.Length);
        Assert.True(BasisX25519MLKem768.Decapsulate(priv, responderShare, out byte[] initiatorSecret));
        Assert.Equal(responderSecret, initiatorSecret);

        // Fresh randomness every time.
        Assert.True(BasisX25519MLKem768.Encapsulate(initiatorShare, out byte[] secondShare, out byte[] secondSecret));
        Assert.NotEqual(responderShare, secondShare);
        Assert.NotEqual(responderSecret, secondSecret);
    }

    [Fact]
    public void Hybrid_TamperedCiphertext_GivesADifferentSecret()
    {
        BasisX25519MLKem768.GenerateInitiator(out byte[] priv, out byte[] initiatorShare);
        Assert.True(BasisX25519MLKem768.Encapsulate(initiatorShare, out byte[] responderShare, out byte[] secret));
        // ML-KEM rejects implicitly: a changed ciphertext decapsulates to an unrelated secret.
        responderShare[10] ^= 1;
        Assert.True(BasisX25519MLKem768.Decapsulate(priv, responderShare, out byte[] other));
        Assert.NotEqual(secret, other);
    }

    [Fact]
    public void Hybrid_TamperedX25519Half_GivesADifferentSecretOrIsRefused()
    {
        BasisX25519MLKem768.GenerateInitiator(out byte[] priv, out byte[] initiatorShare);
        Assert.True(BasisX25519MLKem768.Encapsulate(initiatorShare, out byte[] responderShare, out byte[] secret));
        responderShare[^5] ^= 1;
        Assert.True(!BasisX25519MLKem768.Decapsulate(priv, responderShare, out byte[] other) || !other.AsSpan().SequenceEqual(secret));
    }

    [Fact]
    public void Hybrid_RefusesWrongSizesAndDegenerateKeys()
    {
        BasisX25519MLKem768.GenerateInitiator(out byte[] priv, out byte[] initiatorShare);
        Assert.False(BasisX25519MLKem768.Encapsulate(initiatorShare.AsSpan(0, initiatorShare.Length - 1), out _, out _));
        Assert.False(BasisX25519MLKem768.Encapsulate(new byte[initiatorShare.Length + 1], out _, out _));
        Assert.False(BasisX25519MLKem768.Decapsulate(priv, new byte[BasisX25519MLKem768.ResponderShareSize - 1], out _));
        Assert.False(BasisX25519MLKem768.Decapsulate(priv.AsSpan(1), new byte[BasisX25519MLKem768.ResponderShareSize], out _));

        // An all-zero X25519 half is a low-order point: the shared secret would be all zero.
        byte[] lowOrder = (byte[])initiatorShare.Clone();
        Array.Clear(lowOrder, lowOrder.Length - 32, 32);
        Assert.False(BasisX25519MLKem768.Encapsulate(lowOrder, out _, out _));

        // FIPS 203 modulus check: coefficients >= q in the encapsulation key are refused.
        byte[] outOfRange = (byte[])initiatorShare.Clone();
        outOfRange[0] = 0xFF;
        outOfRange[1] |= 0x0F;
        Assert.False(BasisX25519MLKem768.Encapsulate(outOfRange, out _, out _));
    }

    [Fact]
    public void PeerKeys_InitiatorAndResponderAgreeDirectionally()
    {
        BasisCryptoHandshake.GenerateHybridInitiator(out byte[] priv, out byte[] initiatorShare);
        Assert.Equal(BasisCryptoHandshake.HybridInitiatorShareSize, initiatorShare.Length);
        Assert.True(BasisCryptoHandshake.RespondPeerKeys(initiatorShare, out byte[] responderShare, out byte[] responderSend, out byte[] responderRecv));
        Assert.Equal(BasisCryptoHandshake.HybridResponderShareSize, responderShare.Length);
        Assert.True(BasisCryptoHandshake.CompletePeerKeys(priv, initiatorShare, responderShare, out byte[] initiatorSend, out byte[] initiatorRecv));

        Assert.Equal(initiatorSend, responderRecv);
        Assert.Equal(responderSend, initiatorRecv);
        Assert.NotEqual(initiatorSend, initiatorRecv);
    }

    [Fact]
    public void PeerKeys_BrokerSwappingShares_LeavesTheSidesDisagreeing()
    {
        // A broker that answers the initiator with its own encapsulation cannot make the real
        // responder's keys match: they are bound to both shares through the HKDF salt and secret.
        BasisCryptoHandshake.GenerateHybridInitiator(out byte[] priv, out byte[] initiatorShare);
        Assert.True(BasisCryptoHandshake.RespondPeerKeys(initiatorShare, out _, out _, out byte[] responderRecv));
        Assert.True(BasisCryptoHandshake.RespondPeerKeys(initiatorShare, out byte[] brokerShare, out _, out _));
        Assert.True(BasisCryptoHandshake.CompletePeerKeys(priv, initiatorShare, brokerShare, out byte[] initiatorSend, out _));
        Assert.NotEqual(initiatorSend, responderRecv);

        Assert.False(BasisCryptoHandshake.CompletePeerKeys(priv, initiatorShare.AsSpan(1), brokerShare, out _, out _));
        Assert.False(BasisCryptoHandshake.RespondPeerKeys(initiatorShare.AsSpan(1), out _, out _, out _));
    }

    [Fact]
    public void ServerLinkKey_IsBoundToTheTranscript()
    {
        BasisCryptoHandshake.GenerateHybridInitiator(out byte[] serverPrivate, out byte[] serverShare);
        Assert.True(BasisCryptoHandshake.EncapsulateServerLink(serverShare, out byte[] clientShare, out byte[] clientSecret));
        Assert.True(BasisCryptoHandshake.DecapsulateServerLink(serverPrivate, clientShare, out byte[] serverSecret));
        byte[] transcript = RandomBytes(200);
        byte[] clientKey = BasisCryptoHandshake.DeriveServerLinkKey(clientSecret, transcript);
        Assert.Equal(clientKey, BasisCryptoHandshake.DeriveServerLinkKey(serverSecret, transcript));
        Assert.Equal(BasisCryptoHandshake.KeySize, clientKey.Length);

        byte[] otherTranscript = (byte[])transcript.Clone();
        otherTranscript[0] ^= 1;
        Assert.NotEqual(clientKey, BasisCryptoHandshake.DeriveServerLinkKey(serverSecret, otherTranscript));
    }

    private static byte[] Packet(byte header, int payloadSize)
    {
        byte[] packet = new byte[1 + payloadSize + BasisCryptoLayer.Overhead];
        packet[0] = header;
        for (int i = 0; i < payloadSize; i++) packet[1 + i] = (byte)(5 + i * 3);
        return packet;
    }

    private static int Seal(BasisPeerCipherLayer layer, byte[] packet, int length)
    {
        IPEndPoint endPoint = null!;
        int offset = 0;
        layer.ProcessOutBoundPacket(ref endPoint, ref packet, ref offset, ref length);
        return length;
    }

    private static int Open(BasisPeerCipherLayer layer, byte[] packet, int length)
    {
        IPEndPoint endPoint = null!;
        layer.ProcessInboundPacket(ref endPoint, ref packet, ref length);
        return length;
    }

    private static (byte[] Packet, int Length) Sealed(BasisPeerCipherLayer sender, byte header = HeaderChanneled)
    {
        byte[] packet = Packet(header, 24);
        return (packet, Seal(sender, packet, 25));
    }

    [Fact]
    public void CipherLayer_NextKey_TakesOverOnFirstUse_AndRetiresTheOldKey()
    {
        byte[] oldKey = RandomBytes(BasisCryptoHandshake.KeySize);
        byte[] newKey = RandomBytes(BasisCryptoHandshake.KeySize);
        var sender = new BasisPeerCipherLayer(oldKey);
        var receiver = new BasisPeerCipherLayer(oldKey);

        var (beforeRekey, beforeLength) = Sealed(sender);
        Assert.Equal(25, Open(receiver, beforeRekey, beforeLength));

        Assert.True(receiver.SetNextKey(newKey));
        Assert.True(receiver.HasPendingKey);

        // Still on the old key until the sender switches; the old key keeps working meanwhile.
        var (stillOld, stillOldLength) = Sealed(sender);
        Assert.Equal(25, Open(receiver, stillOld, stillOldLength));
        Assert.True(receiver.HasPendingKey);
        var (lateOld, lateOldLength) = Sealed(sender);

        sender.SetKey(newKey);
        var (afterRekey, afterLength) = Sealed(sender);
        Assert.Equal(25, Open(receiver, afterRekey, afterLength));
        Assert.Equal(Packet(HeaderChanneled, 24).AsSpan(0, 25).ToArray(), afterRekey.AsSpan(0, 25).ToArray());
        Assert.False(receiver.HasPendingKey);

        // The old key is gone: even an in-flight datagram sealed with it is dropped now.
        Assert.Equal(0, Open(receiver, lateOld, lateOldLength));
        var forged = Packet(HeaderChanneled, 24);
        int forgedLength = Seal(new BasisPeerCipherLayer(oldKey), forged, 25);
        Assert.Equal(0, Open(receiver, forged, forgedLength));
    }

    [Fact]
    public void CipherLayer_AcksUnderTheNewKey_AlsoPromoteIt()
    {
        byte[] oldKey = RandomBytes(BasisCryptoHandshake.KeySize);
        byte[] newKey = RandomBytes(BasisCryptoHandshake.KeySize);
        var receiver = new BasisPeerCipherLayer(oldKey);
        Assert.True(receiver.SetNextKey(newKey));
        var sender = new BasisPeerCipherLayer(newKey);
        byte[] ack = Packet(HeaderAck, 8);
        int length = Seal(sender, ack, 9);
        Assert.Equal(9, Open(receiver, ack, length));
        Assert.False(receiver.HasPendingKey);
    }

    [Fact]
    public void CipherLayer_WrongNextKey_IsNotPromoted()
    {
        byte[] oldKey = RandomBytes(BasisCryptoHandshake.KeySize);
        var receiver = new BasisPeerCipherLayer(oldKey);
        Assert.True(receiver.SetNextKey(RandomBytes(BasisCryptoHandshake.KeySize)));
        var (attacker, length) = Sealed(new BasisPeerCipherLayer(RandomBytes(BasisCryptoHandshake.KeySize)));
        Assert.Equal(0, Open(receiver, attacker, length));
        Assert.True(receiver.HasPendingKey);

        var (genuine, genuineLength) = Sealed(new BasisPeerCipherLayer(oldKey));
        Assert.Equal(25, Open(receiver, genuine, genuineLength));
    }

    [Fact]
    public void CipherLayer_CannotStageANextKeyWithoutACurrentOne()
    {
        Assert.False(new BasisPeerCipherLayer().SetNextKey(RandomBytes(BasisCryptoHandshake.KeySize)));
    }
}
