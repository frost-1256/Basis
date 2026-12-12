using Basis.Contrib.Crypto;
using System;
using System.Security.Cryptography;
using System.Text;
namespace Basis.Network.Core
{
    public static class BasisContentKeyProtocol
    {
        public const string MessageName = "basis.contentkeys";
        public const string RequestPrefix = "\u0001basis-keyreq-v1:", GrantPrefix = "\u0001basis-keys-v1:";
        public const ushort ServerOrigin = ushort.MaxValue;
        // Since protocol 60 the grant is sealed under an X25519MLKEM768 hybrid key: the requester
        // sends its long-lived initiator share, the holder encapsulates to it per answer and sends
        // its responder share back with the sealed grant.
        public const int RequestKeyBytes = BasisX25519MLKem768.InitiatorShareSize, GrantKeyBytes = BasisX25519MLKem768.ResponderShareSize;
        public const int IdBytes = 16, NonceBytes = BasisChaCha20Poly1305.NonceSize, TagBytes = BasisChaCha20Poly1305.TagSize;
        public const int SaltBytes = 16, KeyBytes = 32, GrantEntryBytes = SaltBytes + KeyBytes, MaxGrantEntries = 64;
        public const int MaxGrantBytes = 2 + MaxGrantEntries * GrantEntryBytes, MaxSealedBytes = MaxGrantBytes + TagBytes;
        public const int MaxInflightPerHolder = 8, MaxPendingPerRequester = 256, MaxQueuedPerContent = 8192, MaxLiveRequests = 262144, MaxOwnedPerPeer = 1024, MaxTries = 4;
        public const long RequestTimeoutMs = 30000;
        public const byte OpOwn = 0, OpHave = 1, OpDrop = 2, OpRequest = 3, OpGrant = 4, OpDeny = 5, OpBad = 6, OpScope = 7;
        // ReasonRefused: the owner's share scope does not include the requester; asking again will
        // not help. ReasonRateLimited: the requester asked for too many keys too quickly.
        public const byte ReasonNone = 0, ReasonUnknown = 1, ReasonOwnerLeft = 2, ReasonBusy = 3, ReasonUnavailable = 4, ReasonRefused = 5, ReasonRateLimited = 6;
        // Who an owner lets the server hand the keys of their content to (OpScope). The server checks
        // it for every request that names the owner as origin, including requests served by other
        // holders or after the owner left. A player who already holds the keys keeps them.
        public const byte ScopeEveryone = 0, ScopeAllowList = 1, ScopeOwnerOnly = 2;
        public const int MaxScopeEntries = 256, MaxScopeEntryLength = 256;
        public static bool IsScope(byte scope) => scope <= ScopeOwnerOnly;
        private static readonly byte[] sessionInfo = Encoding.ASCII.GetBytes("basis-content-keys-v2-x25519mlkem768");
        private static readonly byte[] idLabel = Encoding.ASCII.GetBytes("basis-content-id-v1\n"), commitLabel = Encoding.ASCII.GetBytes("basis-content-commit-v1\n");
        public static bool IsMarker(string password) => password != null && password.StartsWith(RequestPrefix, StringComparison.Ordinal);
        public static bool IsToken(string password) => password != null && password.StartsWith(GrantPrefix, StringComparison.Ordinal);
        public static string Marker(byte[] contentId) => RequestPrefix + "/" + Hex(contentId);
        public static string Marker(ushort origin, byte[] contentId) => RequestPrefix + origin.ToString(System.Globalization.CultureInfo.InvariantCulture) + (IsId(contentId) ? "/" + Hex(contentId) : string.Empty);
        public static bool HasOrigin(string marker) => IsMarker(marker) && marker.Length > RequestPrefix.Length && marker[RequestPrefix.Length] != '/';
        public static string WithOrigin(string marker, ushort origin) => !IsMarker(marker) || HasOrigin(marker) ? marker : RequestPrefix + origin.ToString(System.Globalization.CultureInfo.InvariantCulture) + marker.Substring(RequestPrefix.Length);
        public static bool TryParseMarker(string password, out ushort origin, out byte[] contentId)
        {
            origin = 0;
            contentId = null;
            if (!IsMarker(password)) return false;
            string rest = password.Substring(RequestPrefix.Length);
            int slash = rest.IndexOf('/');
            if (slash >= 0)
            {
                contentId = FromHex(rest.Substring(slash + 1));
                if (contentId == null) return false;
                rest = rest.Substring(0, slash);
            }
            return ushort.TryParse(rest, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out origin);
        }
        public static byte[] FromHex(string hex)
        {
            if (hex == null || hex.Length != IdBytes * 2) return null;
            byte[] bytes = new byte[IdBytes];
            for (int index = 0; index < IdBytes; index++)
            {
                if (!byte.TryParse(hex.Substring(index * 2, 2), System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out bytes[index])) return null;
            }
            return bytes;
        }
        public static bool IsValidGrant(byte[] grant)
        {
            if (grant == null || grant.Length < 2) return false;
            int count = grant[0] | grant[1] << 8;
            return count > 0 && count <= MaxGrantEntries && grant.Length == 2 + count * GrantEntryBytes;
        }
        public static string Token(byte[] grant) => IsValidGrant(grant) ? GrantPrefix + Convert.ToBase64String(grant) : null;
        public static byte[] GrantFromToken(string token)
        {
            if (!IsToken(token)) return null;
            try
            {
                byte[] grant = Convert.FromBase64String(token.Substring(GrantPrefix.Length));
                return IsValidGrant(grant) ? grant : null;
            }
            catch (FormatException)
            {
                return null;
            }
        }
        public static byte[] ContentId(string url, string versionTag) => Hash16(idLabel, Encoding.UTF8.GetBytes(string.Concat(url ?? string.Empty, "\n", versionTag ?? string.Empty)));
        public static byte[] Commit(byte[] grant) => Hash16(commitLabel, grant);
        public static void NewKeyPair(out byte[] privateKey, out byte[] publicKey) => BasisX25519MLKem768.GenerateInitiator(out privateKey, out publicKey);
        /// Holder side: encapsulates to the requester's share. The session key seals one grant;
        /// <paramref name="holderShare"/> travels with it so the requester can open it.
        public static uint[] HolderSessionKey(byte[] requesterShare, out byte[] holderShare)
        {
            holderShare = null;
            if (!IsRequestKey(requesterShare)) return null;
            if (!BasisX25519MLKem768.Encapsulate(requesterShare, out byte[] share, out byte[] secret)) return null;
            try
            {
                uint[] session = ExpandSession(secret, requesterShare, share);
                if (session != null) holderShare = share;
                return session;
            }
            finally
            {
                Array.Clear(secret, 0, secret.Length);
            }
        }
        /// Requester side: opens the holder's share with the requester's private key.
        public static uint[] RequesterSessionKey(byte[] privateKey, byte[] requesterShare, byte[] holderShare)
        {
            if (privateKey == null || !IsRequestKey(requesterShare) || !IsGrantKey(holderShare)) return null;
            if (!BasisX25519MLKem768.Decapsulate(privateKey, holderShare, out byte[] secret)) return null;
            try
            {
                return ExpandSession(secret, requesterShare, holderShare);
            }
            finally
            {
                Array.Clear(secret, 0, secret.Length);
            }
        }
        private static uint[] ExpandSession(byte[] secret, byte[] requesterShare, byte[] holderShare)
        {
            byte[] key = null;
            try
            {
                key = BasisHkdf.DeriveKey(secret, Concat(requesterShare, holderShare), sessionInfo, BasisChaCha20Poly1305.KeySize);
                return BasisChaCha20Poly1305.ExpandKey(key);
            }
            catch (Exception)
            {
                return null;
            }
            finally
            {
                if (key != null) Array.Clear(key, 0, key.Length);
            }
        }
        public static byte[] Seal(uint[] sessionKey, uint requestId, byte[] commit, byte[] requesterPublic, byte[] holderPublic, byte[] grant, out byte[] nonce)
        {
            nonce = null;
            if (sessionKey == null || !IsId(commit) || !IsValidGrant(grant)) return null;
            byte[] freshNonce = new byte[NonceBytes];
            RandomNumberGenerator.Fill(freshNonce);
            byte[] sealedData = new byte[grant.Length + TagBytes];
            Buffer.BlockCopy(grant, 0, sealedData, 0, grant.Length);
            BasisChaCha20Poly1305.Seal(sessionKey, freshNonce, Aad(requestId, commit, requesterPublic, holderPublic), new Span<byte>(sealedData, 0, grant.Length), new Span<byte>(sealedData, grant.Length, TagBytes));
            nonce = freshNonce;
            return sealedData;
        }
        public static byte[] Open(uint[] sessionKey, uint requestId, byte[] commit, byte[] requesterPublic, byte[] holderPublic, byte[] nonce, byte[] sealedData)
        {
            if (sessionKey == null || !IsId(commit) || nonce == null || nonce.Length != NonceBytes || sealedData == null || sealedData.Length <= TagBytes || sealedData.Length > MaxSealedBytes) return null;
            int length = sealedData.Length - TagBytes;
            byte[] plain = new byte[length];
            Buffer.BlockCopy(sealedData, 0, plain, 0, length);
            if (!BasisChaCha20Poly1305.Open(sessionKey, nonce, Aad(requestId, commit, requesterPublic, holderPublic), new Span<byte>(plain), new ReadOnlySpan<byte>(sealedData, length, TagBytes))) return null;
            if (IsValidGrant(plain) && new ReadOnlySpan<byte>(Commit(plain)).SequenceEqual(commit)) return plain;
            Array.Clear(plain, 0, plain.Length);
            return null;
        }
        public static bool TryReadBytes(NetDataReader reader, int count, out byte[] bytes)
        {
            bytes = null;
            if (count < 0 || reader.AvailableBytes < count) return false;
            bytes = new byte[count];
            reader.GetBytes(bytes, 0, count);
            return true;
        }
        public static string Hex(byte[] id) => id == null ? string.Empty : BitConverter.ToString(id).Replace("-", string.Empty);
        public static bool IsRequestKey(byte[] key) => key != null && key.Length == RequestKeyBytes;
        public static bool IsGrantKey(byte[] key) => key != null && key.Length == GrantKeyBytes;
        /// Short stable name for a share, for caches keyed by peer key.
        public static string ShareName(byte[] share)
        {
            using SHA256 sha = SHA256.Create();
            byte[] full = sha.ComputeHash(share);
            return Convert.ToBase64String(full, 0, IdBytes);
        }
        private static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] joined = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, joined, 0, a.Length);
            Buffer.BlockCopy(b, 0, joined, a.Length, b.Length);
            return joined;
        }
        public static bool IsId(byte[] id) => id != null && id.Length == IdBytes;
        private static byte[] Hash16(byte[] label, byte[] data)
        {
            using SHA256 sha = SHA256.Create();
            byte[] input = new byte[label.Length + (data?.Length ?? 0)];
            Buffer.BlockCopy(label, 0, input, 0, label.Length);
            if (data != null) Buffer.BlockCopy(data, 0, input, label.Length, data.Length);
            byte[] full = sha.ComputeHash(input);
            byte[] hash = new byte[IdBytes];
            Buffer.BlockCopy(full, 0, hash, 0, IdBytes);
            return hash;
        }
        // Both shares are already in the HKDF salt; the AAD carries their hash so a grant is also
        // bound to them at the AEAD layer without hauling 2.3 KB of shares through every seal.
        private static byte[] Aad(uint requestId, byte[] commit, byte[] requesterShare, byte[] holderShare)
        {
            byte[] shares;
            using (SHA256 sha = SHA256.Create()) shares = sha.ComputeHash(Concat(requesterShare ?? Array.Empty<byte>(), holderShare ?? Array.Empty<byte>()));
            byte[] aad = new byte[4 + IdBytes + shares.Length];
            aad[0] = (byte)requestId;
            aad[1] = (byte)(requestId >> 8);
            aad[2] = (byte)(requestId >> 16);
            aad[3] = (byte)(requestId >> 24);
            Buffer.BlockCopy(commit, 0, aad, 4, IdBytes);
            Buffer.BlockCopy(shares, 0, aad, 4 + IdBytes, shares.Length);
            return aad;
        }
    }
}
