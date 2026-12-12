using Basis.Network.Core;
using Basis.Network.Server.Auth;
using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using static Basis.Network.Core.BasisContentKeyProtocol;
namespace Basis.Network.Server.Generic
{
    /// <summary>
    /// Writes who received the keys of which content, and who was refused, as one JSON object per
    /// line to ContentKeyAudit/yyyy-MM-dd.jsonl next to the server. Keys cannot be taken back once
    /// handed out, so this is how an owner whose avatar leaks finds the short list of players who
    /// could have opened it. Players are recorded by DID, which outlives their peer id.
    /// Entries are queued by the ledger under its lock and written on a background thread; when the
    /// queue is full new entries are counted as dropped rather than blocking key exchange.
    /// </summary>
    public sealed class BasisContentKeyAuditLog : IBasisContentKeyAudit
    {
        public const string FolderName = "ContentKeyAudit";
        private const int MaxQueued = 100000;
        private static readonly object gate = new object();
        private static BasisContentKeyAuditLog current;
        private readonly ConcurrentQueue<string> queue = new ConcurrentQueue<string>();
        private readonly AutoResetEvent signal = new AutoResetEvent(false);
        private readonly string directory;
        private readonly Func<int, string> identityOf;
        private readonly Func<DateTime> now;
        private volatile int retentionDays;
        private volatile bool stopped;
        private int queued;
        private long dropped, written;
        private string prunedFor;
        private Thread thread;

        public BasisContentKeyAuditLog(string directory, int retentionDays, Func<int, string> identityOf = null, Func<DateTime> now = null)
        {
            this.directory = directory;
            this.retentionDays = retentionDays;
            this.identityOf = identityOf ?? IdentityOf;
            this.now = now ?? (() => DateTime.UtcNow);
        }
        public long Dropped => Interlocked.Read(ref dropped);
        public long Written => Interlocked.Read(ref written);
        public string Directory => directory;

        /// Starts (or retunes) the server's audit log; null when the server keeps no files.
        public static BasisContentKeyAuditLog Start(int retentionDays)
        {
            if (NetworkServer.Configuration != null && !NetworkServer.Configuration.HasFileSupport) return null;
            lock (gate)
            {
                if (current != null)
                {
                    current.retentionDays = retentionDays;
                    return current;
                }
                current = new BasisContentKeyAuditLog(Path.Combine(AppContext.BaseDirectory, FolderName), retentionDays);
                current.Run();
                BNL.Log($"Content key hand-outs are recorded in {current.directory}");
                return current;
            }
        }
        public static void Stop()
        {
            lock (gate)
            {
                current?.Shutdown();
                current = null;
            }
        }
        public static string IdentityOf(int peerId)
        {
            if (peerId == ServerOrigin) return null;
            if (!NetworkServer.AuthenticatedPeers.TryGetValue(peerId, out NetPeer peer)) return null;
            IAuthIdentity identity = NetworkServer.AuthIdentity;
            return identity != null && identity.NetIDToUUID(peer, out string uuid) && !string.IsNullOrEmpty(uuid) ? uuid : null;
        }

        public void Record(in BasisContentKeyAuditEntry entry)
        {
            if (stopped) return;
            if (Interlocked.Increment(ref queued) > MaxQueued)
            {
                Interlocked.Decrement(ref queued);
                Interlocked.Increment(ref dropped);
                return;
            }
            queue.Enqueue(Format(entry));
            signal.Set();
        }

        /// The JSON line for <paramref name="entry"/>; identities are looked up now, while the
        /// players are still connected.
        public string Format(in BasisContentKeyAuditEntry entry)
        {
            StringBuilder line = new StringBuilder(320);
            line.Append("{\"time\":\"").Append(now().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture)).Append('"');
            line.Append(",\"event\":\"").Append(EventName(entry.Kind)).Append('"');
            Party(line, "requester", entry.Requester);
            Party(line, "owner", entry.Origin);
            if (entry.Holder >= 0) Party(line, "holder", entry.Holder);
            line.Append(",\"content\":\"").Append(Hex(entry.ContentId)).Append('"');
            if (entry.Commit != null) line.Append(",\"commit\":\"").Append(Hex(entry.Commit)).Append('"');
            line.Append('}');
            return line.ToString();
        }
        private static string EventName(BasisContentKeyAuditKind kind) => kind switch
        {
            BasisContentKeyAuditKind.Granted => "granted",
            BasisContentKeyAuditKind.Refused => "refused",
            BasisContentKeyAuditKind.RateLimited => "rate_limited",
            _ => "unknown",
        };
        private void Party(StringBuilder line, string name, int peerId)
        {
            line.Append(",\"").Append(name).Append("\":");
            if (peerId == ServerOrigin)
            {
                line.Append("\"server\"");
                return;
            }
            line.Append("{\"peer\":").Append(peerId.ToString(CultureInfo.InvariantCulture));
            string identity = identityOf(peerId);
            if (identity != null)
            {
                line.Append(",\"did\":");
                AppendString(line, identity);
            }
            line.Append('}');
        }
        private static void AppendString(StringBuilder line, string value)
        {
            line.Append('"');
            foreach (char c in value)
            {
                switch (c)
                {
                    case '"': line.Append("\\\""); break;
                    case '\\': line.Append("\\\\"); break;
                    default:
                        if (c < 0x20) line.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else line.Append(c);
                        break;
                }
            }
            line.Append('"');
        }

        public void Run()
        {
            thread = new Thread(Loop) { IsBackground = true, Name = "Content key audit" };
            thread.Start();
        }
        public void Shutdown()
        {
            stopped = true;
            signal.Set();
            thread?.Join(2000);
        }
        /// Writes everything queued so far; the background thread calls this, tests may too.
        public void Flush()
        {
            if (queue.IsEmpty) return;
            DateTime today = now();
            try
            {
                System.IO.Directory.CreateDirectory(directory);
                string path = Path.Combine(directory, today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ".jsonl");
                using (StreamWriter writer = new StreamWriter(path, true, new UTF8Encoding(false)))
                {
                    while (queue.TryDequeue(out string line))
                    {
                        Interlocked.Decrement(ref queued);
                        writer.Write(line);
                        writer.Write('\n');
                        Interlocked.Increment(ref written);
                    }
                }
                long lost = Interlocked.Exchange(ref dropped, 0);
                if (lost > 0) BNL.LogWarning($"Content key audit: {lost} entries were dropped because the log could not keep up.");
            }
            catch (Exception exception)
            {
                BNL.LogError($"Content key audit: could not write to {directory}: {exception.Message}");
            }
            Prune(today);
        }
        /// Deletes daily files older than the retention; 0 or less keeps everything.
        public void Prune(DateTime today)
        {
            string day = today.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            if (prunedFor == day) return;
            prunedFor = day;
            int keep = retentionDays;
            if (keep <= 0 || !System.IO.Directory.Exists(directory)) return;
            DateTime cutoff = today.Date.AddDays(-keep);
            foreach (string file in System.IO.Directory.GetFiles(directory, "*.jsonl"))
            {
                if (DateTime.TryParseExact(Path.GetFileNameWithoutExtension(file), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime date) && date < cutoff)
                {
                    try
                    {
                        File.Delete(file);
                    }
                    catch (Exception exception)
                    {
                        BNL.LogWarning($"Content key audit: could not delete {file}: {exception.Message}");
                    }
                }
            }
        }
        private void Loop()
        {
            while (!stopped)
            {
                signal.WaitOne(1000);
                Flush();
            }
            Flush();
        }
    }
}
