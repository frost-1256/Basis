using Basis.Network.Core;

public static partial class SerializableBasis
{
    public struct BasisP2PSignalMessage
    {
        public const int MaxTokenLength = 64;

        // Key kinds on the wire since protocol 60. The request carries the initiator's
        // X25519MLKEM768 share, the accept carries the responder's; X25519-only keys are gone.
        public const byte KeyNone = 0, KeyInitiatorShare = 2, KeyResponderShare = 3;
        public const int InitiatorShareSize = BasisCryptoHandshake.HybridInitiatorShareSize;
        public const int ResponderShareSize = BasisCryptoHandshake.HybridResponderShareSize;

        public ushort otherPlayerId;
        public string sessionToken;
        /// <summary>
        /// Hybrid post-quantum key share of the sender, relayed by the server so the two peers can
        /// derive a per-pair key and always encrypt the direct (P2P) link: the initiator's share on
        /// a request, the responder's share on an accept. Null when the message carries none.
        /// </summary>
        public byte[] ephemeralPublicKey;

        public static int ShareSize(byte kind) => kind == KeyInitiatorShare ? InitiatorShareSize : kind == KeyResponderShare ? ResponderShareSize : 0;

        public static byte KindOf(byte[] share) => share == null ? KeyNone : share.Length == InitiatorShareSize ? KeyInitiatorShare : share.Length == ResponderShareSize ? KeyResponderShare : KeyNone;

        public void Deserialize(NetDataReader reader)
        {
            otherPlayerId = reader.GetUShort();
            sessionToken = reader.GetString(MaxTokenLength);
            int size = ShareSize(reader.GetByte());
            if (size > 0 && reader.AvailableBytes >= size)
            {
                ephemeralPublicKey = new byte[size];
                reader.GetBytes(ephemeralPublicKey, size);
            }
            else
            {
                ephemeralPublicKey = null;
            }
        }

        public void Serialize(NetDataWriter writer)
        {
            writer.Put(otherPlayerId);
            writer.Put(sessionToken ?? string.Empty, MaxTokenLength);
            byte kind = KindOf(ephemeralPublicKey);
            writer.Put(kind);
            if (kind != KeyNone)
            {
                writer.Put(ephemeralPublicKey);
            }
        }
    }
}
