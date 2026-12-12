using Unity.Scripting.LifecycleManagement;
using Basis.BasisUI;
using Basis.Network.Core;
using Basis.Provenance;
using Basis.Scripts.Avatar;
using Basis.Scripts.BasisSdk;
using Basis.Scripts.BasisSdk.Players;
using Basis.Scripts.Device_Management;
using BasisNetworkClient;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using UnityEngine;
using static Basis.Network.Core.BasisProvenanceProtocol;

namespace Basis.Scripts.Networking
{
    /// <summary>
    /// Client side of the provenance ledger. Authors register the avatar they wear and can revoke
    /// it later; every client checks the avatars of other players against the works their authors
    /// revoked and shows the loading avatar in place of a revoked one or a copy of it.
    /// This only binds honest clients: a modified client can skip the check.
    /// </summary>
    [AutoStaticsCleanup]
    public static class BasisProvenanceClient
    {
        [NoAutoStaticsCleanup] private static BasisProvenancePeer peer;
        private sealed class Seen
        {
            public BasisAvatar Avatar;
            public ulong WorkId;
            public BasisProvenanceRecord Observed;
        }
        // Avatars already checked, so a revocation that arrives later can hide them too.
        private static readonly Dictionary<BasisRemotePlayer, Seen> seen = new Dictionary<BasisRemotePlayer, Seen>();
        private static readonly object gate = new object();

        public static void Initialize()
        {
            BasisClientMessageRegistry.RegisterClientPlugin(MessageName, Handle);
            _ = Current;
        }

        public static void Reset()
        {
            Interlocked.Exchange(ref peer, null);
            lock (gate) seen.Clear();
        }

        private static BasisProvenancePeer Current
        {
            get
            {
                BasisProvenancePeer current = Volatile.Read(ref peer);
                if (current != null) return current;
                BasisProvenancePeer created = new BasisProvenancePeer(write => BasisClientMessageRegistry.Send(MessageName, write));
                current = Interlocked.CompareExchange(ref peer, created, null);
                if (current != null) return current;
                created.WorkRevoked += registration => BasisDeviceManagement.EnqueueOnMainThread(() => Recheck(registration.WorkId));
                return created;
            }
        }

        private static void Handle(NetPeer sender, NetPacketReader reader, byte channel, DeliveryMethod deliveryMethod)
        {
            try
            {
                Current.Handle(reader);
            }
            finally
            {
                reader.Recycle();
            }
        }

        /// Checks a remote player's freshly loaded avatar. Main thread.
        public static void Inspect(BasisRemotePlayer player)
        {
            if (player == null || player.IsDestroyed || player.BasisAvatar == null || !BasisSettingsDefaults.AvatarProvenanceCheck.RawValue) return;
            BasisAvatar avatar = player.BasisAvatar;
            BasisProvenanceScan.Sample sample = BasisProvenanceScan.Capture(avatar.gameObject);
            if (sample.Positions.Count == 0 && sample.Thumbnails.Count == 0) return;
            _ = InspectAsync(player, avatar, sample);
        }

        private static async Task InspectAsync(BasisRemotePlayer player, BasisAvatar avatar, BasisProvenanceScan.Sample sample)
        {
            try
            {
                (ulong workId, byte[][] shapes, byte[][] images) = await BasisTasks.Run(() => BasisProvenanceScan.Analyse(sample));
                BasisProvenanceRecord observed = shapes.Length > 0 ? BasisProvenanceRecord.Observed(shapes, images) : null;
                BasisDeviceManagement.EnqueueOnMainThread(() =>
                {
                    if (player.IsDestroyed || player.BasisAvatar != avatar) return;
                    lock (gate) seen[player] = new Seen { Avatar = avatar, WorkId = workId, Observed = observed };
                });
                await Decide(player, avatar, workId, observed);
            }
            catch (Exception exception)
            {
                BasisDebug.LogWarning($"Provenance: could not check {player.DisplayName}'s avatar: {exception.Message}", BasisDebug.LogTag.Avatar);
            }
        }

        private static async Task Decide(BasisRemotePlayer player, BasisAvatar avatar, ulong workId, BasisProvenanceRecord observed)
        {
            (BasisProvenancePeer.Verdict verdict, ulong revokedWork) = await Current.Evaluate(workId, observed);
            if (verdict == BasisProvenancePeer.Verdict.Allowed) return;
            BasisDeviceManagement.EnqueueOnMainThread(() => Hide(player, avatar, verdict, revokedWork));
        }

        private static void Recheck(ulong revokedWork)
        {
            List<KeyValuePair<BasisRemotePlayer, Seen>> entries;
            lock (gate)
            {
                entries = new List<KeyValuePair<BasisRemotePlayer, Seen>>(seen);
                foreach (KeyValuePair<BasisRemotePlayer, Seen> entry in entries)
                {
                    if (entry.Key.IsDestroyed || entry.Key.BasisAvatar != entry.Value.Avatar) seen.Remove(entry.Key);
                }
            }
            foreach (KeyValuePair<BasisRemotePlayer, Seen> entry in entries)
            {
                if (entry.Key.IsDestroyed || entry.Key.BasisAvatar != entry.Value.Avatar) continue;
                _ = Decide(entry.Key, entry.Value.Avatar, entry.Value.WorkId, entry.Value.Observed);
            }
        }

        private static void Hide(BasisRemotePlayer player, BasisAvatar avatar, BasisProvenancePeer.Verdict verdict, ulong revokedWork)
        {
            if (player == null || player.IsDestroyed || player.BasisAvatar != avatar || avatar == null) return;
            lock (gate) seen.Remove(player);
            string reason = verdict == BasisProvenancePeer.Verdict.RevokedByWatermark
                ? BasisLocalization.Get("provenance.hidden.revoked")
                : BasisLocalization.Get("provenance.hidden.copy");
            BasisDebug.Log($"Provenance: hiding {player.DisplayName}'s avatar ({verdict}, work {revokedWork:x12}).", BasisDebug.LogTag.Avatar);
            player.AvatarLoadErrorMessage = reason;
            Transform transform = avatar.transform;
            BasisAvatarFactory.LoadAvatarAfterError(player, transform.position, transform.rotation);
        }

        /// Registers the avatar this player is wearing as their work. Main thread.
        public static async Task<string> RegisterCurrentAvatar()
        {
            BasisLocalPlayer local = BasisLocalPlayer.Instance;
            if (local == null || local.BasisAvatar == null || local.IsConsideredFallBackAvatar) return BasisLocalization.Get("provenance.result.noAvatar");
            string groupId = local.AvatarMetaData?.BasisBundleConnector?.BasisBundleDescription?.ContentGroupId;
            ulong workId = BasisProvenanceIds.WorkIdFor(groupId);
            if (workId == 0) return BasisLocalization.Get("provenance.result.noGroupId");
            byte[] author = BasisDIDAuthIdentityClient.PublicKey;
            if (author == null) return BasisLocalization.Get("provenance.result.noIdentity");
            BasisProvenanceScan.Sample sample = BasisProvenanceScan.Capture(local.BasisAvatar.gameObject);
            (ulong embedded, byte[][] shapes, byte[][] images) = await BasisTasks.Run(() => BasisProvenanceScan.Analyse(sample));
            if (shapes.Length == 0) return BasisLocalization.Get("provenance.result.unreadable");
            if (embedded != 0 && embedded != workId) return BasisLocalization.Get("provenance.result.otherWatermark");
            BasisProvenanceRecord record = BasisProvenanceRecord.Registration(workId, author, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), shapes, images);
            if (!BasisDIDAuthIdentityClient.SignProvenance(record)) return BasisLocalization.Get("provenance.result.noIdentity");
            BasisProvenancePeer.Receipt receipt = await Current.Submit(record);
            if (!receipt.Accepted) return BasisLocalization.Get("provenance.result.refused", ResultName(receipt.Result));
            Remember(workId, local.AvatarMetaData?.BasisBundleConnector?.BasisBundleDescription?.AssetBundleName);
            return BasisLocalization.Get("provenance.result.registered", workId.ToString("x12"), receipt.Position);
        }

        /// Revokes one of this player's works on the current server.
        public static async Task<string> Revoke(ulong workId)
        {
            byte[] author = BasisDIDAuthIdentityClient.PublicKey;
            if (author == null) return BasisLocalization.Get("provenance.result.noIdentity");
            BasisProvenanceRecord record = BasisProvenanceRecord.Revocation(workId, author, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            if (!BasisDIDAuthIdentityClient.SignProvenance(record)) return BasisLocalization.Get("provenance.result.noIdentity");
            BasisProvenancePeer.Receipt receipt = await Current.Submit(record);
            if (!receipt.Accepted) return BasisLocalization.Get("provenance.result.refused", ResultName(receipt.Result));
            return BasisLocalization.Get("provenance.result.revoked", workId.ToString("x12"));
        }

        /// Works this player registered from this install: (work id, name).
        public static List<(ulong WorkId, string Name)> RegisteredWorks()
        {
            List<(ulong, string)> works = new List<(ulong, string)>();
            string raw = BasisSettingsDefaults.AvatarProvenanceWorks.RawValue ?? string.Empty;
            foreach (string line in raw.Split(new[] { '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int bar = line.IndexOf('|');
                string hex = bar >= 0 ? line.Substring(0, bar) : line;
                if (ulong.TryParse(hex, System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out ulong id))
                {
                    works.Add((id, bar >= 0 ? line.Substring(bar + 1) : hex));
                }
            }
            return works;
        }

        private static void Remember(ulong workId, string name)
        {
            List<(ulong WorkId, string Name)> works = RegisteredWorks();
            if (works.Exists(work => work.WorkId == workId)) return;
            string clean = string.IsNullOrEmpty(name) ? workId.ToString("x12") : name.Replace("\n", " ").Replace("\r", " ").Replace("|", " ");
            works.Add((workId, clean));
            List<string> lines = new List<string>();
            foreach ((ulong id, string label) in works) lines.Add(id.ToString("x12") + "|" + label);
            BasisSettingsDefaults.AvatarProvenanceWorks.SetValue(string.Join("\n", lines));
        }
    }
}
