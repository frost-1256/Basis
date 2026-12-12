#nullable enable

using System;
using System.Text;
using Basis.Contrib.Crypto;

namespace Basis.Network.Core
{
	/// X25519 + HKDF-SHA256 key agreement for the encrypted peer-to-peer (direct) link, and for
	/// the client-to-server key set up during DID login. The two peers
	/// exchange ephemeral public keys through the server's signalling
	/// channel and each derives the same two directional keys, because ECDH(myPriv,
	/// peerPub) is symmetric; the transcript (both public keys) is folded into the HKDF
	/// salt for channel binding.
	///
	/// Since protocol 60 every key that protects data past the login is post-quantum hybrid
	/// (X25519MLKEM768, see <see cref="BasisX25519MLKem768"/>): the peer-to-peer link, the content
	/// key grants and the client-to-server link, which starts on the X25519 key above for the login
	/// response only and then moves to <see cref="DeriveServerLinkKey"/>.
	public static class BasisCryptoHandshake
	{
		public const int PublicKeySize = BasisX25519.KeySize;
		public const int PrivateKeySize = BasisX25519.KeySize;
		public const int KeySize = BasisAeadCipher.KeySize;

		private static readonly byte[] InfoAB = Encoding.ASCII.GetBytes("basis-crypto-v1-ab");
		private static readonly byte[] InfoBA = Encoding.ASCII.GetBytes("basis-crypto-v1-ba");
		private static readonly byte[] InfoClientToServer = Encoding.ASCII.GetBytes("basis-server-link-v1-c2s");
		private static readonly byte[] InfoPeerInitiatorToResponder = Encoding.ASCII.GetBytes("basis-p2p-v2-x25519mlkem768-i2r");
		private static readonly byte[] InfoPeerResponderToInitiator = Encoding.ASCII.GetBytes("basis-p2p-v2-x25519mlkem768-r2i");
		private static readonly byte[] InfoServerLink = Encoding.ASCII.GetBytes("basis-server-link-v2-x25519mlkem768-c2s");

		public const int HybridInitiatorShareSize = BasisX25519MLKem768.InitiatorShareSize;
		public const int HybridResponderShareSize = BasisX25519MLKem768.ResponderShareSize;
		public const int HybridPrivateKeySize = BasisX25519MLKem768.PrivateKeySize;

		/// Starts a hybrid exchange: the share goes to the peer, the private key stays here.
		public static void GenerateHybridInitiator(out byte[] privateKey, out byte[] initiatorShare)
			=> BasisX25519MLKem768.GenerateInitiator(out privateKey, out initiatorShare);

		/// Responder side of the peer-to-peer link: encapsulates to the initiator's share and returns
		/// the share to send back with the directional keys. The initiator sends with the
		/// initiator-to-responder key, so this side receives with it.
		public static bool RespondPeerKeys(
			ReadOnlySpan<byte> initiatorShare,
			out byte[] responderShare,
			out byte[] sendKey,
			out byte[] recvKey)
		{
			sendKey = Array.Empty<byte>();
			recvKey = Array.Empty<byte>();
			if (!BasisX25519MLKem768.Encapsulate(initiatorShare, out responderShare, out byte[] secret)) return false;
			try
			{
				byte[] salt = Concat(initiatorShare, responderShare);
				recvKey = BasisHkdf.DeriveKey(secret, salt, InfoPeerInitiatorToResponder, KeySize);
				sendKey = BasisHkdf.DeriveKey(secret, salt, InfoPeerResponderToInitiator, KeySize);
				return true;
			}
			finally
			{
				Array.Clear(secret, 0, secret.Length);
			}
		}

		/// Initiator side of the peer-to-peer link: opens the responder's share with the private key
		/// from <see cref="GenerateHybridInitiator"/>.
		public static bool CompletePeerKeys(
			ReadOnlySpan<byte> privateKey,
			ReadOnlySpan<byte> initiatorShare,
			ReadOnlySpan<byte> responderShare,
			out byte[] sendKey,
			out byte[] recvKey)
		{
			sendKey = Array.Empty<byte>();
			recvKey = Array.Empty<byte>();
			if (initiatorShare.Length != HybridInitiatorShareSize) return false;
			if (!BasisX25519MLKem768.Decapsulate(privateKey, responderShare, out byte[] secret)) return false;
			try
			{
				byte[] salt = Concat(initiatorShare, responderShare);
				sendKey = BasisHkdf.DeriveKey(secret, salt, InfoPeerInitiatorToResponder, KeySize);
				recvKey = BasisHkdf.DeriveKey(secret, salt, InfoPeerResponderToInitiator, KeySize);
				return true;
			}
			finally
			{
				Array.Clear(secret, 0, secret.Length);
			}
		}

		/// Client side of the server link upgrade: encapsulates to the server's hybrid share from the
		/// login challenge. The returned share goes into the signed login response; the key replaces
		/// the X25519 login key once the server confirms it has it.
		public static bool EncapsulateServerLink(ReadOnlySpan<byte> serverShare, out byte[] clientShare, out byte[] secret)
			=> BasisX25519MLKem768.Encapsulate(serverShare, out clientShare, out secret);

		/// Server side of the server link upgrade: opens the client's share from the login response.
		public static bool DecapsulateServerLink(ReadOnlySpan<byte> serverPrivate, ReadOnlySpan<byte> clientShare, out byte[] secret)
			=> BasisX25519MLKem768.Decapsulate(serverPrivate, clientShare, out secret);

		/// The post-quantum client-to-server key: the hybrid secret expanded under the hash of the full
		/// signed login transcript, so it is bound to the DID, the nonce and every key of the login.
		public static byte[] DeriveServerLinkKey(ReadOnlySpan<byte> hybridSecret, ReadOnlySpan<byte> loginTranscript)
		{
			byte[] salt;
			using (var sha = System.Security.Cryptography.SHA256.Create())
			{
				salt = sha.ComputeHash(loginTranscript.ToArray());
			}
			return BasisHkdf.DeriveKey(hybridSecret, salt, InfoServerLink, KeySize);
		}

		public static void GenerateKeyPair(out byte[] privateKey, out byte[] publicKey)
			=> BasisX25519.GenerateKeyPair(out privateKey, out publicKey);

		/// Derives the directional keys for a peer-to-peer link. Role is decided by
		/// public-key ordering so both ends agree without extra signalling.
		public static bool DerivePeerKeys(
			ReadOnlySpan<byte> myPrivate,
			ReadOnlySpan<byte> myPublic,
			ReadOnlySpan<byte> peerPublic,
			out byte[] sendKey,
			out byte[] recvKey)
		{
			sendKey = Array.Empty<byte>();
			recvKey = Array.Empty<byte>();
			try
			{
				int cmp = Compare(myPublic, peerPublic);
				if (cmp == 0) return false;
				bool iAmA = cmp < 0;

				ReadOnlySpan<byte> aPub = iAmA ? myPublic : peerPublic;
				ReadOnlySpan<byte> bPub = iAmA ? peerPublic : myPublic;

				byte[] shared = BasisX25519.Agree(myPrivate, peerPublic);
				byte[] salt = Concat(aPub, bPub);
				byte[] keyAB = BasisHkdf.DeriveKey(shared, salt, InfoAB, KeySize);
				byte[] keyBA = BasisHkdf.DeriveKey(shared, salt, InfoBA, KeySize);

				if (iAmA)
				{
					sendKey = keyAB;
					recvKey = keyBA;
				}
				else
				{
					sendKey = keyBA;
					recvKey = keyAB;
				}
				return true;
			}
			catch
			{
				return false;
			}
		}

		/// Derives the client-to-server key for a server connection, on each end from its own
		/// ephemeral private key and the other end's public key; both public keys, client first,
		/// are the HKDF salt, so the key is bound to the keys the login signature covers.
		public static bool DeriveClientKey(ReadOnlySpan<byte> clientPrivate, ReadOnlySpan<byte> clientPublic, ReadOnlySpan<byte> serverPublic, out byte[] key)
			=> DeriveClientToServerKey(clientPrivate, serverPublic, clientPublic, serverPublic, out key);

		public static bool DeriveServerKey(ReadOnlySpan<byte> serverPrivate, ReadOnlySpan<byte> clientPublic, ReadOnlySpan<byte> serverPublic, out byte[] key)
			=> DeriveClientToServerKey(serverPrivate, clientPublic, clientPublic, serverPublic, out key);

		private static bool DeriveClientToServerKey(
			ReadOnlySpan<byte> myPrivate,
			ReadOnlySpan<byte> peerPublic,
			ReadOnlySpan<byte> clientPublic,
			ReadOnlySpan<byte> serverPublic,
			out byte[] key)
		{
			key = Array.Empty<byte>();
			if (myPrivate.Length != PrivateKeySize || peerPublic.Length != PublicKeySize ||
				clientPublic.Length != PublicKeySize || serverPublic.Length != PublicKeySize)
			{
				return false;
			}
			try
			{
				// BouncyCastle throws on an all-zero shared secret (a low-order peer key).
				byte[] shared = BasisX25519.Agree(myPrivate, peerPublic);
				key = BasisHkdf.DeriveKey(shared, Concat(clientPublic, serverPublic), InfoClientToServer, KeySize);
				return true;
			}
			catch
			{
				return false;
			}
		}

		private static byte[] Concat(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
		{
			var result = new byte[a.Length + b.Length];
			a.CopyTo(result);
			b.CopyTo(result.AsSpan(a.Length));
			return result;
		}

		private static int Compare(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
		{
			int n = Math.Min(a.Length, b.Length);
			for (int i = 0; i < n; i++)
			{
				int d = a[i] - b[i];
				if (d != 0) return d;
			}
			return a.Length - b.Length;
		}
	}
}
