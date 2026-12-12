using System;
using System.Diagnostics;
using System.Text;
using Basis.Contrib.Auth.DecentralizedIds;
using Basis.Contrib.Auth.DecentralizedIds.Newtypes;
using Basis.Contrib.Crypto;
using Basis.Network.Core;
#if UNITY_2017_1_OR_NEWER
using UnityEngine;
#endif
using static Basis.Network.Core.Serializable.SerializableBasis;
using CryptoRng = System.Security.Cryptography.RandomNumberGenerator;

namespace BasisNetworkClient
{
    public static class BasisDIDAuthIdentityClient
    {
        private static (PubKey, PrivKey) Key;
        private static Did DID;
        private const string PrivateKeyDID = "PrivateKeyDID";
        private const string PublicKeyDID = "PublicKeyDID";
        private const string DIDID = "DIDID";
        public static string GetOrSaveDID()
        {
#if UNITY_2017_1_OR_NEWER
            string privateKeyBase64 = PlayerPrefs.GetString(PrivateKeyDID, string.Empty);
            string publicKeyBase = PlayerPrefs.GetString(PublicKeyDID, string.Empty);
            string didId = PlayerPrefs.GetString(DIDID, string.Empty);

            if (string.IsNullOrEmpty(privateKeyBase64) || string.IsNullOrEmpty(publicKeyBase) || string.IsNullOrEmpty(didId))
            {
                ClientKeyCreation(out Key, out DID);
                PlayerPrefs.SetString(PrivateKeyDID, Convert.ToBase64String(Key.Item2.V));
                PlayerPrefs.SetString(PublicKeyDID, Convert.ToBase64String(Key.Item1.V));
                PlayerPrefs.SetString(DIDID, DID.V);
                PlayerPrefs.Save();
            }
            else
            {
                DID = new Did(didId);
                byte[] publicKeyBytes = Convert.FromBase64String(publicKeyBase);
                byte[] privateKeyBytes = Convert.FromBase64String(privateKeyBase64);

                PubKey pubKey = new PubKey(publicKeyBytes);
                PrivKey privKey = new PrivKey(privateKeyBytes);

                Key = (pubKey, privKey);
            }
            return DID.V;
#else
            return string.Empty;
#endif
        }

        /// The raw Ed25519 public key of this player's did:key, or null before <see cref="GetOrSaveDID"/>.
        public static byte[] PublicKey => Key.Item1?.V == null ? null : (byte[])Key.Item1.V.Clone();

        /// Signs a provenance record as this player. The record's author must be <see cref="PublicKey"/>.
        public static bool SignProvenance(BasisProvenanceRecord record)
        {
            return record != null && Key.Item2?.V != null && record.Sign(Key.Item2.V);
        }

        public static bool IdentityMessage(NetworkClient Client, NetPacketReader Reader, out NetDataWriter Writer)
        {
            return RespondToChallenge(Client, Key.Item2, DID?.V, Reader, out Writer);
        }

        /// <summary>
        /// Answers the server's login challenge: encapsulates to the server's post-quantum share, signs
        /// <see cref="BasisDidLoginTranscript"/> with the DID key, then seals everything the client
        /// sends with the X25519 connection key until the server confirms the post-quantum key
        /// (<see cref="BasisDidLoginTranscript.LinkUpgradedMessage"/>), which also arrives here and
        /// leaves <paramref name="Writer"/> empty: there is nothing to answer.
        /// A relay that passes the signature on can only use it with this client's connection key and
        /// connect payload, so it can neither send as this client nor change how it appears.
        /// </summary>
        public static bool RespondToChallenge(NetworkClient Client, PrivKey PrivateKey, string Did, NetPacketReader Reader, out NetDataWriter Writer)
        {
            Writer = new NetDataWriter();
            if (Client == null || PrivateKey == null || string.IsNullOrEmpty(Did))
            {
                BNL.LogError("No identity to answer the login challenge with");
                return false;
            }
            if (Client.LegacyLogin)
            {
                return RespondToLegacyChallenge(PrivateKey, Reader, Writer);
            }

            if (!Reader.TryGetByte(out byte Kind))
            {
                BNL.LogError("Malformed auth message from server");
                return false;
            }
            if (Kind == BasisDidLoginTranscript.LinkUpgradedMessage)
            {
                // Nothing to send back: the server has the post-quantum key, so switch to it.
                if (!Client.TryUpgradeServerLink())
                {
                    BNL.LogError("Unable to move the connection to its post-quantum key");
                    return false;
                }
                return true;
            }
            if (Kind != BasisDidLoginTranscript.ChallengeMessage)
            {
                BNL.LogError("Unknown auth message from server");
                return false;
            }

            BytesMessage ChallengeBytes = new BytesMessage();
            if (!ChallengeBytes.Deserialize(Reader, out byte[] Nonce) || Nonce.Length < BasisDidLoginTranscript.MinNonceSize ||
                !ChallengeBytes.Deserialize(Reader, out byte[] ServerEphemeralPublic) || ServerEphemeralPublic.Length != BasisCryptoHandshake.PublicKeySize ||
                !ChallengeBytes.Deserialize(Reader, out byte[] ServerIdBytes) ||
                !ChallengeBytes.Deserialize(Reader, out byte[] ServerLinkShare) || ServerLinkShare.Length != BasisCryptoHandshake.HybridInitiatorShareSize)
            {
                BNL.LogError("Malformed auth challenge from server");
                return false;
            }
            string ServerId = Encoding.UTF8.GetString(ServerIdBytes);
            if (Client.ConnectionPublicKey == null || Client.ConnectionPayloadHash == null)
            {
                BNL.LogError("This connection was not opened for a DID login");
                return false;
            }

            if (!BasisCryptoHandshake.EncapsulateServerLink(ServerLinkShare, out byte[] ClientLinkShare, out byte[] LinkSecret))
            {
                BNL.LogError("Malformed post-quantum key from server");
                return false;
            }
            byte[] Transcript = BasisDidLoginTranscript.Build(Did, ServerId, Nonce, Client.ConnectionPublicKey, ServerEphemeralPublic, Client.ConnectionPayloadHash, ServerLinkShare, ClientLinkShare);
            byte[] LinkKey = BasisCryptoHandshake.DeriveServerLinkKey(LinkSecret, Transcript);
            Array.Clear(LinkSecret, 0, LinkSecret.Length);
            Payload payloadToSign = new Payload(Transcript);
            if (Ed25519.Sign(PrivateKey, payloadToSign, out Signature sig) == false || sig == null)
            {
                BNL.LogError("Unable to sign Key");
                return false;
            }
            if (!Client.TrySealToServer(ServerEphemeralPublic, LinkKey))
            {
                BNL.LogError("Unable to set up the connection key");
                return false;
            }
            WriteResponse(Writer, sig);
            new BytesMessage().Serialize(Writer, ClientLinkShare);
            return true;
        }
        private static bool RespondToLegacyChallenge(PrivKey PrivateKey, NetPacketReader Reader, NetDataWriter Writer)
        {
            BytesMessage ChallengeBytes = new BytesMessage();
            if (!ChallengeBytes.Deserialize(Reader, out byte[] Nonce) || !BasisDidLoginTranscript.IsLegacyNonce(Nonce))
            {
                BNL.LogError("Malformed auth challenge from server");
                return false;
            }
            if (Ed25519.Sign(PrivateKey, new Payload(Nonce), out Signature sig) == false || sig == null)
            {
                BNL.LogError("Unable to sign Key");
                return false;
            }
            WriteResponse(Writer, sig);
            return true;
        }
        private static void WriteResponse(NetDataWriter Writer, Signature sig)
        {
            // for simplicity, use an empty fragment since the client only has one pubkey
            BytesMessage SignatureBytes = new BytesMessage();
            BytesMessage FragmentBytes = new BytesMessage();
            SignatureBytes.Serialize(Writer, sig.V);
            FragmentBytes.Serialize(Writer, Encoding.UTF8.GetBytes("N/A"));
        }
        public static (PubKey, PrivKey) RandomKeyPair(CryptoRng rng)
        {
            var privKeyBytes = new byte[Ed25519.PrivkeySize];
            rng.GetBytes(privKeyBytes);
            var privKey = new PrivKey(privKeyBytes);
            var pubKey = Ed25519.ConvertPrivkeyToPubkey(privKey) ?? throw new Exception("privkey was invalid");
            return (pubKey, privKey);
        }
        public static void ClientKeyCreation(out (PubKey, PrivKey) Keys, out Did Did)
        {
            // Client
            CryptoRng rng = CryptoRng.Create();
            Keys = RandomKeyPair(rng);
            Did = DidKeyResolver.EncodePubkeyAsDid(Keys.Item1);
        }
    }
}
