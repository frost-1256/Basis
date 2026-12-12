using System;
using System.Collections.Generic;

namespace Basis.Provenance
{
    /// <summary>
    /// Hides a 48-bit work id in a mesh's vertex positions without visibly changing it, so a mesh
    /// ripped out of an avatar still names the work it came from.
    ///
    /// Method: the distribution of vertex norms (Cho, Prost and Jung, "An Oblivious Watermarking for
    /// 3-D Polygonal Meshes Using Distribution of Vertex Norms", IEEE TSP 2007, method I). Vertices
    /// are sorted by their distance from the mesh centroid and split into bins of equal count;
    /// within each bin the distances are normalised to [0, 1] between the edges halfway to the
    /// neighbouring bins. A bit is carried by a pair of neighbouring bins: their normalised means
    /// are pushed apart, the first above the second for a one. (The paper compares one bin's mean
    /// against one half; real meshes skew every bin's mean by about as much as an invisible push
    /// can move it, while neighbouring bins skew alike, so comparing the pair needs far less.) Each vertex only moves along the line from the centroid and stays inside its bin, so
    /// the order of distances, and with it every bin, is the same for the reader. (Equal-count bins rather than the paper's equal-width
    /// ones, so thin or round meshes have no empty bins.)
    ///
    /// Survives: rotation, translation, uniform scale, vertex and triangle reordering, re-export
    /// through FBX/glTF/OBJ, float rounding, small noise. Does not survive: remeshing, decimation,
    /// cutting the mesh apart or merging it with others, heavy smoothing. Readers need no original
    /// (it is oblivious) and no key, so this is attribution, not secrecy: anyone can read the id,
    /// and only the provenance registry says who registered it.
    ///
    /// Payload: 48-bit id + 16-bit CRC, each bit carried by <see cref="Repeats"/> pairs of bins.
    /// Pure C#, no Unity types, so the SDK, the client and tests share it.
    /// </summary>
    public static class BasisMeshWatermark
    {
        public const int IdBits = 48, CrcBits = 16, PayloadBits = IdBits + CrcBits, Repeats = 3;
        public const int Bins = PayloadBits * Repeats * 2;
        /// Smallest mesh worth marking (9216 vertices): below this the bins are too sparse to hold
        /// a bit under the move cap. Small parts (accessories, eyes) stay unmarked; the avatar's id
        /// rides on its body and larger meshes, and the fingerprint still covers the rest.
        public const int MinVertices = Bins * 24;
        /// How far each bin's normalised mean is pushed from one half.
        public const double Strength = 0.05;
        private const int MinPerBin = 4;
        /// Limit on the per-bin exponent; with <see cref="MaxMove"/> it caps how far any vertex
        /// moves. A bin that cannot reach its target within the limits carries its bit weakly or
        /// wrongly; the other repeats and the other meshes outvote it.
        private const double MaxExponent = 1.3;
        /// Largest move of any vertex, as a fraction of (farthest - nearest distance) / Bins: about
        /// 0.4 mm on a human-sized avatar.
        private const double MaxMove = 0.12;
        private const int Passes = 1;

        public static ulong MaxId => (1UL << IdBits) - 1;

        /// Marks <paramref name="positions"/> (x, y, z per vertex) in place. False when the mesh is
        /// too small or too degenerate to carry the id; the positions are then left untouched.
        public static bool Embed(float[] positions, ulong id)
        {
            if (positions == null || positions.Length % 3 != 0 || positions.Length / 3 < MinVertices || id > MaxId) return false;
            bool[] bits = Encode(id);
            float[] original = (float[])positions.Clone();
            // One pass: marking again would push the bins that cannot reach their target a second
            // time. The centroid barely moves (vertices move radially, in balance), and the reader
            // check below catches a mesh where it did.
            for (int pass = 0; pass < Passes; pass++)
            {
                if (!EmbedPass(positions, bits))
                {
                    Array.Copy(original, positions, positions.Length);
                    return false;
                }
            }
            // A mesh that cannot carry the id on its own is left alone rather than half-marked.
            if (!TryExtract(positions, out ulong read) || read != id)
            {
                Array.Copy(original, positions, positions.Length);
                return false;
            }
            return true;
        }

        /// Reads the id back from one mesh.
        public static bool TryExtract(float[] positions, out ulong id)
        {
            id = 0;
            double[] evidence = new double[PayloadBits];
            if (!AddEvidence(positions, evidence)) return false;
            return Decode(evidence, out id);
        }

        /// Reads the id from all the meshes of an avatar together: each one votes, weighted by how
        /// clearly it carries each bit, so a mesh too damaged to read alone still helps.
        public static bool TryExtract(IEnumerable<float[]> meshes, out ulong id)
        {
            id = 0;
            double[] evidence = new double[PayloadBits];
            bool any = false;
            if (meshes != null)
            {
                foreach (float[] mesh in meshes) any |= AddEvidence(mesh, evidence);
            }
            return any && Decode(evidence, out id);
        }

        /// Per-bit evidence from one mesh (positive reads as 1), for diagnostics; null when the
        /// mesh is too small.
        public static double[] Evidence(float[] positions)
        {
            double[] evidence = new double[PayloadBits];
            return AddEvidence(positions, evidence) ? evidence : null;
        }

        /// The 64 payload bits: the id then its CRC-16, most significant first.
        public static bool[] Encode(ulong id)
        {
            ushort crc = Crc16(id);
            ulong payload = (id << CrcBits) | crc;
            bool[] bits = new bool[PayloadBits];
            for (int i = 0; i < PayloadBits; i++) bits[i] = ((payload >> (PayloadBits - 1 - i)) & 1UL) != 0;
            return bits;
        }

        /// Bits this uncertain are the ones decoding may flip.
        private const int Suspects = 10, MaxFlips = 3;

        // Hard decision first; if the CRC fails, flip up to MaxFlips of the Suspects least certain
        // bits. A few pairs in any mesh start out skewed further than an invisible push can undo,
        // and they are nearly always among the least certain. Trying ~175 patterns lets a random
        // mesh pass the CRC about 0.3% of the time; such an id still has to be registered to mean
        // anything, so the registry, not this check, is what makes a read trustworthy.
        private static bool Decode(double[] evidence, out ulong id)
        {
            id = 0;
            ulong hard = 0;
            for (int i = 0; i < PayloadBits; i++)
            {
                if (evidence[i] == 0) return false;
                hard = (hard << 1) | (evidence[i] > 0 ? 1UL : 0UL);
            }
            if (Check(hard, out id)) return true;
            int[] order = new int[PayloadBits];
            for (int i = 0; i < PayloadBits; i++) order[i] = i;
            Array.Sort(order, (x, y) => Math.Abs(evidence[x]).CompareTo(Math.Abs(evidence[y])));
            ulong[] masks = new ulong[Suspects];
            for (int i = 0; i < Suspects; i++) masks[i] = 1UL << (PayloadBits - 1 - order[i]);
            for (int flips = 1; flips <= MaxFlips; flips++)
            {
                if (TryFlips(hard, masks, 0, flips, out id)) return true;
            }
            id = 0;
            return false;
        }

        private static bool TryFlips(ulong payload, ulong[] masks, int start, int remaining, out ulong id)
        {
            id = 0;
            for (int i = start; i < masks.Length; i++)
            {
                ulong flipped = payload ^ masks[i];
                if (remaining == 1 ? Check(flipped, out id) : TryFlips(flipped, masks, i + 1, remaining - 1, out id)) return true;
            }
            return false;
        }

        private static bool Check(ulong payload, out ulong id)
        {
            id = payload >> CrcBits;
            return (ushort)(payload & 0xFFFF) == Crc16(id);
        }

        // CRC-16/CCITT-FALSE over the six id bytes.
        public static ushort Crc16(ulong id)
        {
            ushort crc = 0xFFFF;
            for (int b = 5; b >= 0; b--)
            {
                crc ^= (ushort)(((id >> (b * 8)) & 0xFF) << 8);
                for (int i = 0; i < 8; i++) crc = (crc & 0x8000) != 0 ? (ushort)((crc << 1) ^ 0x1021) : (ushort)(crc << 1);
            }
            return crc;
        }

        private struct Layout
        {
            public double Cx, Cy, Cz, Min, Max;
            public double[] Rho, Lo, Hi;
            public int[] Bin;
        }

        private static bool Measure(float[] positions, out Layout layout)
        {
            layout = default;
            if (positions == null || positions.Length % 3 != 0) return false;
            int count = positions.Length / 3;
            if (count < MinVertices) return false;
            double cx = 0, cy = 0, cz = 0;
            for (int i = 0; i < count; i++)
            {
                cx += positions[i * 3];
                cy += positions[i * 3 + 1];
                cz += positions[i * 3 + 2];
            }
            cx /= count;
            cy /= count;
            cz /= count;
            double[] rho = new double[count];
            double min = double.MaxValue, max = 0;
            for (int i = 0; i < count; i++)
            {
                double dx = positions[i * 3] - cx, dy = positions[i * 3 + 1] - cy, dz = positions[i * 3 + 2] - cz;
                double r = Math.Sqrt(dx * dx + dy * dy + dz * dz);
                if (double.IsNaN(r) || double.IsInfinity(r)) return false;
                rho[i] = r;
                if (r < min) min = r;
                if (r > max) max = r;
            }
            if (!(max > min) || (max - min) < 1e-9 * Math.Max(1.0, max)) return false;
            int[] order = new int[count];
            for (int i = 0; i < count; i++) order[i] = i;
            Array.Sort(order, (x, y) => rho[x] != rho[y] ? rho[x].CompareTo(rho[y]) : x.CompareTo(y));
            int[] bin = new int[count];
            double[] lo = new double[Bins], hi = new double[Bins];
            for (int b = 0; b < Bins; b++)
            {
                int first = (int)((long)b * count / Bins), next = (int)((long)(b + 1) * count / Bins);
                // Edges halfway between the last vertex of one bin and the first of the next, so no
                // vertex sits exactly on an edge where it could not move.
                lo[b] = first == 0 ? min : (rho[order[first - 1]] + rho[order[first]]) / 2;
                hi[b] = next >= count ? max : (rho[order[next - 1]] + rho[order[next]]) / 2;
                for (int r = first; r < next; r++) bin[order[r]] = b;
            }
            layout = new Layout { Cx = cx, Cy = cy, Cz = cz, Min = min, Max = max, Rho = rho, Lo = lo, Hi = hi, Bin = bin };
            return true;
        }

        private static bool EmbedPass(float[] positions, bool[] bits)
        {
            if (!Measure(positions, out Layout layout)) return false;
            int count = layout.Rho.Length;
            double cap = MaxMove * (layout.Max - layout.Min) / Bins;
            List<int>[] members = new List<int>[Bins];
            for (int b = 0; b < Bins; b++) members[b] = new List<int>();
            for (int i = 0; i < count; i++) members[layout.Bin[i]].Add(i);
            int carried = 0;
            for (int pair = 0; pair < Bins / 2; pair++)
            {
                int a = pair * 2, b = a + 1;
                if (members[a].Count < MinPerBin || members[b].Count < MinPerBin) continue;
                double[] na = Normalised(layout, members[a], a), nb = Normalised(layout, members[b], b);
                if (na == null || nb == null) continue;
                double middle = (Mean(na) + Mean(nb)) / 2;
                double push = bits[pair % PayloadBits] ? Strength : -Strength;
                Move(positions, layout, members[a], a, na, middle + push, cap);
                Move(positions, layout, members[b], b, nb, middle - push, cap);
                carried++;
            }
            return carried > 0;
        }

        private static double[] Normalised(Layout layout, List<int> inBin, int bin)
        {
            double lo = layout.Lo[bin], width = layout.Hi[bin] - lo;
            if (!(width > 0)) return null;
            double[] normalised = new double[inBin.Count];
            for (int j = 0; j < inBin.Count; j++) normalised[j] = Clamp01((layout.Rho[inBin[j]] - lo) / width);
            return normalised;
        }

        private static double Mean(double[] values)
        {
            double sum = 0;
            for (int i = 0; i < values.Length; i++) sum += values[i];
            return sum / values.Length;
        }

        // Moves one bin's vertices along their rays so the bin's normalised mean nears target,
        // never moving any vertex further than cap.
        private static void Move(float[] positions, Layout layout, List<int> inBin, int bin, double[] normalised, double target, double cap)
        {
            double lo = layout.Lo[bin], width = layout.Hi[bin] - lo;
            // |x^k - x| <= |ln k| / e over [0, 1], so this keeps every move under the cap.
            double limit = Math.Min(Math.Log(MaxExponent), Math.E * cap / width);
            double k = SolveExponent(normalised, target, limit);
            for (int j = 0; j < inBin.Count; j++)
            {
                int i = inBin[j];
                double r = layout.Rho[i];
                if (r <= 0) continue;
                double scale = (lo + Math.Pow(normalised[j], k) * width) / r;
                positions[i * 3] = (float)(layout.Cx + (positions[i * 3] - layout.Cx) * scale);
                positions[i * 3 + 1] = (float)(layout.Cy + (positions[i * 3 + 1] - layout.Cy) * scale);
                positions[i * 3 + 2] = (float)(layout.Cz + (positions[i * 3 + 2] - layout.Cz) * scale);
            }
        }

        // Mean of x^k over the bin equals target; the mean falls as k grows, so bisect on log k,
        // within the exponent limit.
        private static double SolveExponent(double[] values, double target, double limit)
        {
            double lo = -limit, hi = limit;
            for (int step = 0; step < 48; step++)
            {
                double mid = (lo + hi) / 2;
                double k = Math.Exp(mid);
                double mean = 0;
                for (int i = 0; i < values.Length; i++) mean += Math.Pow(values[i], k);
                mean /= values.Length;
                if (mean > target) lo = mid;
                else hi = mid;
            }
            return Math.Exp((lo + hi) / 2);
        }

        private static bool AddEvidence(float[] positions, double[] evidence)
        {
            if (!Measure(positions, out Layout layout)) return false;
            double[] sum = new double[Bins];
            int[] counts = new int[Bins];
            for (int i = 0; i < layout.Rho.Length; i++)
            {
                int b = layout.Bin[i];
                double width = layout.Hi[b] - layout.Lo[b];
                sum[b] += width > 0 ? Clamp01((layout.Rho[i] - layout.Lo[b]) / width) : 0.5;
                counts[b]++;
            }
            double uniform = (layout.Max - layout.Min) / Bins;
            for (int pair = 0; pair < Bins / 2; pair++)
            {
                int a = pair * 2, b = a + 1;
                if (counts[a] < MinPerBin || counts[b] < MinPerBin) continue;
                double difference = sum[a] / counts[a] - sum[b] / counts[b];
                // Weight by vertex count (a mean over more vertices is harder to knock across) and by
                // how narrow the bins are: the move cap leaves wide bins, out at the extremes, barely
                // marked, so their natural skew should not outvote the well-marked pairs.
                double widest = Math.Max(layout.Hi[a] - layout.Lo[a], layout.Hi[b] - layout.Lo[b]);
                double narrow = widest > uniform ? uniform / widest : 1;
                evidence[pair % PayloadBits] += difference * Math.Sqrt(Math.Min(counts[a], counts[b])) * narrow * narrow;
            }
            return true;
        }

        private static double Clamp01(double value) => value < 0 ? 0 : value > 1 ? 1 : value;
    }
}
