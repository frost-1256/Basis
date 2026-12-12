#nullable enable

using System;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Basis.Contrib.Crypto
{
	/// Hybrid post-quantum key encapsulation: ML-KEM-768 (FIPS 203) combined with X25519, laid out
	/// like the TLS X25519MLKEM768 group (draft-ietf-tls-ecdhe-mlkem).
	///
	/// Unlike plain X25519 this is not symmetric. The initiator publishes a share, the responder
	/// encapsulates to it and answers with its own share, and only then does the initiator learn the
	/// secret:
	///
	///   initiator share = ML-KEM-768 encapsulation key (1184) || X25519 public key (32)   = 1216 bytes
	///   responder share = ML-KEM-768 ciphertext        (1088) || X25519 public key (32)   = 1120 bytes
	///   shared secret   = ML-KEM-768 shared secret     (32)   || X25519 shared secret (32) = 64 bytes
	///
	/// The secret stays safe while either half holds: a quantum attacker who breaks X25519 still has
	/// to break ML-KEM, and a flaw in the young ML-KEM still leaves X25519. Callers feed the secret to
	/// HKDF with both shares in the salt, so the derived keys are bound to the whole exchange.
	///
	/// The initiator private key is the 64-byte ML-KEM seed (d || z) followed by the 32-byte X25519
	/// private key. An initiator key pair may answer many responders (ML-KEM is IND-CCA2), but each
	/// responder share must come from a fresh <see cref="Encapsulate"/> call.
	public static class BasisX25519MLKem768
	{
		public const int MLKemEncapsulationKeySize = 1184;
		public const int MLKemCiphertextSize = 1088;
		public const int MLKemSeedSize = 64;
		public const int MLKemSecretSize = 32;

		public const int InitiatorShareSize = MLKemEncapsulationKeySize + BasisX25519.KeySize;
		public const int ResponderShareSize = MLKemCiphertextSize + BasisX25519.KeySize;
		public const int PrivateKeySize = MLKemSeedSize + BasisX25519.KeySize;
		public const int SharedSecretSize = MLKemSecretSize + BasisX25519.SharedSecretSize;

		private static readonly MLKemParameters Parameters = MLKemParameters.ml_kem_768;
		private static readonly SecureRandom Rng = new SecureRandom();

		/// Creates an initiator key pair: the private key stays local, the share goes to the peer.
		public static void GenerateInitiator(out byte[] privateKey, out byte[] initiatorShare)
		{
			var generator = new MLKemKeyPairGenerator();
			generator.Init(new MLKemKeyGenerationParameters(Rng, Parameters));
			var pair = generator.GenerateKeyPair();
			var mlkemPrivate = (MLKemPrivateKeyParameters)pair.Private;
			var mlkemPublic = (MLKemPublicKeyParameters)pair.Public;

			BasisX25519.GenerateKeyPair(out byte[] xPrivate, out byte[] xPublic);

			byte[] seed = mlkemPrivate.GetSeed();
			byte[] encapsulationKey = mlkemPublic.GetEncoded();
			if (seed == null || seed.Length != MLKemSeedSize || encapsulationKey.Length != MLKemEncapsulationKeySize)
			{
				throw new InvalidOperationException("Unexpected ML-KEM-768 key encoding");
			}

			privateKey = new byte[PrivateKeySize];
			Buffer.BlockCopy(seed, 0, privateKey, 0, MLKemSeedSize);
			Buffer.BlockCopy(xPrivate, 0, privateKey, MLKemSeedSize, BasisX25519.KeySize);

			initiatorShare = new byte[InitiatorShareSize];
			Buffer.BlockCopy(encapsulationKey, 0, initiatorShare, 0, MLKemEncapsulationKeySize);
			Buffer.BlockCopy(xPublic, 0, initiatorShare, MLKemEncapsulationKeySize, BasisX25519.KeySize);

			Array.Clear(seed, 0, seed.Length);
			Array.Clear(xPrivate, 0, xPrivate.Length);
		}

		/// Responder side: encapsulates to an initiator share. False when the share is malformed
		/// (wrong length, an ML-KEM key that fails the FIPS 203 input check, or a low-order X25519 key).
		public static bool Encapsulate(ReadOnlySpan<byte> initiatorShare, out byte[] responderShare, out byte[] sharedSecret)
		{
			responderShare = Array.Empty<byte>();
			sharedSecret = Array.Empty<byte>();
			if (initiatorShare.Length != InitiatorShareSize) return false;

			byte[]? xPrivate = null;
			byte[]? mlkemSecret = null;
			byte[]? xSecret = null;
			try
			{
				var encapsulationKey = MLKemPublicKeyParameters.FromEncoding(Parameters, initiatorShare.Slice(0, MLKemEncapsulationKeySize).ToArray());
				// FIPS 203 section 7.2 input check: re-encoding must round-trip, which rejects
				// coefficients that are not reduced mod q.
				if (!initiatorShare.Slice(0, MLKemEncapsulationKeySize).SequenceEqual(encapsulationKey.GetEncoded())) return false;

				var encapsulator = new MLKemEncapsulator(Parameters);
				encapsulator.Init(new ParametersWithRandom(encapsulationKey, Rng));
				byte[] ciphertext = new byte[encapsulator.EncapsulationLength];
				mlkemSecret = new byte[encapsulator.SecretLength];
				encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, mlkemSecret, 0, mlkemSecret.Length);
				if (ciphertext.Length != MLKemCiphertextSize || mlkemSecret.Length != MLKemSecretSize) return false;

				BasisX25519.GenerateKeyPair(out xPrivate, out byte[] xPublic);
				// BouncyCastle throws on an all-zero X25519 result (a low-order peer key).
				xSecret = BasisX25519.Agree(xPrivate, initiatorShare.Slice(MLKemEncapsulationKeySize, BasisX25519.KeySize));

				byte[] share = new byte[ResponderShareSize];
				Buffer.BlockCopy(ciphertext, 0, share, 0, MLKemCiphertextSize);
				Buffer.BlockCopy(xPublic, 0, share, MLKemCiphertextSize, BasisX25519.KeySize);

				responderShare = share;
				sharedSecret = Combine(mlkemSecret, xSecret);
				return true;
			}
			catch (Exception)
			{
				return false;
			}
			finally
			{
				Clear(xPrivate);
				Clear(mlkemSecret);
				Clear(xSecret);
			}
		}

		/// Initiator side: recovers the shared secret from the responder's share. False when the
		/// private key or share is malformed. A tampered ML-KEM ciphertext does not fail here
		/// (ML-KEM rejects implicitly with a pseudorandom secret); it fails at the first AEAD open.
		public static bool Decapsulate(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> responderShare, out byte[] sharedSecret)
		{
			sharedSecret = Array.Empty<byte>();
			if (privateKey.Length != PrivateKeySize || responderShare.Length != ResponderShareSize) return false;

			byte[]? seed = null;
			byte[]? mlkemSecret = null;
			byte[]? xSecret = null;
			try
			{
				seed = privateKey.Slice(0, MLKemSeedSize).ToArray();
				var decapsulationKey = MLKemPrivateKeyParameters.FromSeed(Parameters, seed);
				var decapsulator = new MLKemDecapsulator(Parameters);
				decapsulator.Init(decapsulationKey);
				mlkemSecret = new byte[decapsulator.SecretLength];
				byte[] ciphertext = responderShare.Slice(0, MLKemCiphertextSize).ToArray();
				decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, mlkemSecret, 0, mlkemSecret.Length);

				xSecret = BasisX25519.Agree(privateKey.Slice(MLKemSeedSize, BasisX25519.KeySize), responderShare.Slice(MLKemCiphertextSize, BasisX25519.KeySize));

				sharedSecret = Combine(mlkemSecret, xSecret);
				return true;
			}
			catch (Exception)
			{
				return false;
			}
			finally
			{
				Clear(seed);
				Clear(mlkemSecret);
				Clear(xSecret);
			}
		}

		/// The initiator share for a private key, for callers that keep only the private half.
		public static byte[] DeriveInitiatorShare(ReadOnlySpan<byte> privateKey)
		{
			if (privateKey.Length != PrivateKeySize) throw new ArgumentException("Wrong private key size", nameof(privateKey));
			byte[] seed = privateKey.Slice(0, MLKemSeedSize).ToArray();
			try
			{
				byte[] encapsulationKey = MLKemPrivateKeyParameters.FromSeed(Parameters, seed).GetPublicKeyEncoded();
				byte[] xPublic = BasisX25519.DerivePublicKey(privateKey.Slice(MLKemSeedSize, BasisX25519.KeySize));
				byte[] share = new byte[InitiatorShareSize];
				Buffer.BlockCopy(encapsulationKey, 0, share, 0, MLKemEncapsulationKeySize);
				Buffer.BlockCopy(xPublic, 0, share, MLKemEncapsulationKeySize, BasisX25519.KeySize);
				return share;
			}
			finally
			{
				Array.Clear(seed, 0, seed.Length);
			}
		}

		// ML-KEM secret first, as in X25519MLKEM768.
		private static byte[] Combine(byte[] mlkemSecret, byte[] xSecret)
		{
			byte[] combined = new byte[SharedSecretSize];
			Buffer.BlockCopy(mlkemSecret, 0, combined, 0, MLKemSecretSize);
			Buffer.BlockCopy(xSecret, 0, combined, MLKemSecretSize, BasisX25519.SharedSecretSize);
			return combined;
		}

		private static void Clear(byte[]? buffer)
		{
			if (buffer != null) Array.Clear(buffer, 0, buffer.Length);
		}
	}
}
