using System;
using System.Collections.Generic;

namespace Basis.Provenance
{
    /// <summary>
    /// Perceptual fingerprints of avatar content: values measured from what a mesh or texture
    /// looks like, not from its file bytes, so a ripped copy that was re-exported, re-ordered,
    /// moved, rotated, rescaled, recompressed or watermarked still matches the original.
    /// Compared by Hamming distance; see <see cref="ShapeMatches"/> and <see cref="ImageMatches"/>.
    ///
    /// Shape (512 bits): built from the surface, weighted by triangle area so retriangulating a
    /// face does not change it. A ripped mesh keeps its geometry exactly, so the descriptor can be
    /// fine enough to tell apart avatars that share a base body but were edited.
    ///  - 127 bits: rising/falling steps of the histogram of distances from the centroid (D1).
    ///  - 216 bits: which cells of a 6x6x6 grid laid along the principal axes hold more than the
    ///    median surface area. Axis signs are fixed by the third moment, or folded when it is too
    ///    small to trust, so mirroring and rotating do not matter.
    ///  - 168 bits: rising/falling steps of the area histogram along each principal axis.
    ///  - 1 bit: whether the two leading axes are clearly apart in spread.
    /// Image (64 bits): dHash, the brightness steps of a 9x8 grey thumbnail.
    ///
    /// Pure C#, no Unity types.
    /// </summary>
    public static class BasisContentFingerprint
    {
        public const int ShapeBytes = 64, ImageBytes = 8;
        /// Most differing bits two fingerprints of the same content may have.
        // Shape: about 3%. Exact copies, moved, rotated, rescaled, reordered or watermarked meshes
        // measure 0-2; edited variants of one body 30 or more. A remeshed (decimated) copy does not
        // match: that changes the geometry, and the image fingerprints have to catch it.
        public const int ShapeTolerance = 16, ImageTolerance = 10;
        public const int MinTriangles = 64;
        private const int RadialBins = 128, Grid = 6, AxisBins = 57;

        /// Fingerprint of a mesh; null when it is too small or degenerate to say anything.
        /// <paramref name="positions"/> is x, y, z per vertex; <paramref name="triangles"/> three
        /// vertex indices per triangle.
        public static byte[] Shape(float[] positions, int[] triangles)
        {
            if (positions == null || triangles == null || positions.Length % 3 != 0 || triangles.Length % 3 != 0) return null;
            int vertexCount = positions.Length / 3, triangleCount = triangles.Length / 3;
            if (triangleCount < MinTriangles) return null;
            double[] area = new double[triangleCount];
            double[] cx = new double[triangleCount], cy = new double[triangleCount], cz = new double[triangleCount];
            double total = 0, mx = 0, my = 0, mz = 0;
            for (int t = 0; t < triangleCount; t++)
            {
                int a = triangles[t * 3], b = triangles[t * 3 + 1], c = triangles[t * 3 + 2];
                if ((uint)a >= (uint)vertexCount || (uint)b >= (uint)vertexCount || (uint)c >= (uint)vertexCount) return null;
                double ax = positions[a * 3], ay = positions[a * 3 + 1], az = positions[a * 3 + 2];
                double ux = positions[b * 3] - ax, uy = positions[b * 3 + 1] - ay, uz = positions[b * 3 + 2] - az;
                double vx = positions[c * 3] - ax, vy = positions[c * 3 + 1] - ay, vz = positions[c * 3 + 2] - az;
                double nx = uy * vz - uz * vy, ny = uz * vx - ux * vz, nz = ux * vy - uy * vx;
                double s = 0.5 * Math.Sqrt(nx * nx + ny * ny + nz * nz);
                if (double.IsNaN(s) || double.IsInfinity(s)) return null;
                area[t] = s;
                cx[t] = ax + (ux + vx) / 3;
                cy[t] = ay + (uy + vy) / 3;
                cz[t] = az + (uz + vz) / 3;
                total += s;
                mx += s * cx[t];
                my += s * cy[t];
                mz += s * cz[t];
            }
            if (!(total > 0)) return null;
            mx /= total;
            my /= total;
            mz /= total;

            // Area-weighted covariance for the principal axes, and the RMS radius for scale.
            double xx = 0, xy = 0, xz = 0, yy = 0, yz = 0, zz = 0, rms = 0;
            for (int t = 0; t < triangleCount; t++)
            {
                double dx = cx[t] - mx, dy = cy[t] - my, dz = cz[t] - mz, w = area[t];
                xx += w * dx * dx; xy += w * dx * dy; xz += w * dx * dz;
                yy += w * dy * dy; yz += w * dy * dz; zz += w * dz * dz;
            }
            rms = Math.Sqrt((xx + yy + zz) / total);
            if (!(rms > 0)) return null;
            double[,] axes = PrincipalAxes(xx / total, xy / total, xz / total, yy / total, yz / total, zz / total);

            double[] radial = new double[RadialBins];
            double radialRange = 3.0 * rms;
            double[] skew = new double[3];
            double[] pu = new double[triangleCount], pv = new double[triangleCount], pw = new double[triangleCount];
            for (int t = 0; t < triangleCount; t++)
            {
                double dx = cx[t] - mx, dy = cy[t] - my, dz = cz[t] - mz, w = area[t];
                double r = Math.Sqrt(dx * dx + dy * dy + dz * dz);
                Spread(radial, r / radialRange * RadialBins, w);
                pu[t] = dx * axes[0, 0] + dy * axes[0, 1] + dz * axes[0, 2];
                pv[t] = dx * axes[1, 0] + dy * axes[1, 1] + dz * axes[1, 2];
                pw[t] = dx * axes[2, 0] + dy * axes[2, 1] + dz * axes[2, 2];
                skew[0] += w * pu[t] * pu[t] * pu[t];
                skew[1] += w * pv[t] * pv[t] * pv[t];
                skew[2] += w * pw[t] * pw[t] * pw[t];
            }
            // Flip each axis so its third moment is positive; fold it (|p|) when the moment is too
            // small for its sign to survive a re-export.
            bool[] fold = new bool[3];
            double[] sign = new double[3];
            for (int k = 0; k < 3; k++)
            {
                double normalised = skew[k] / (total * rms * rms * rms);
                fold[k] = Math.Abs(normalised) < 0.02;
                sign[k] = skew[k] < 0 ? -1 : 1;
            }
            double[] cells = new double[Grid * Grid * Grid];
            double extent = 2.0 * rms;
            for (int t = 0; t < triangleCount; t++)
            {
                int gu = Cell(pu[t] * sign[0], fold[0], extent), gv = Cell(pv[t] * sign[1], fold[1], extent), gw = Cell(pw[t] * sign[2], fold[2], extent);
                cells[(gu * Grid + gv) * Grid + gw] += area[t];
            }
            double[] sorted = (double[])cells.Clone();
            Array.Sort(sorted);
            double median = (sorted[sorted.Length / 2 - 1] + sorted[sorted.Length / 2]) / 2;

            double[][] along = { new double[AxisBins], new double[AxisBins], new double[AxisBins] };
            double[][] projected = { pu, pv, pw };
            for (int k = 0; k < 3; k++)
            {
                for (int t = 0; t < triangleCount; t++)
                {
                    double p = projected[k][t] * sign[k];
                    double x = fold[k] ? Math.Abs(p) / extent : (p + extent) / (2 * extent);
                    Spread(along[k], x * AxisBins, area[t]);
                }
            }

            List<bool> bits = new List<bool>(ShapeBytes * 8);
            Steps(radial, bits);
            for (int i = 0; i < cells.Length; i++) bits.Add(cells[i] > median);
            for (int k = 0; k < 3; k++) Steps(along[k], bits);
            double e0 = Variance(pu, area, total), e1 = Variance(pv, area, total);
            bits.Add(e0 > 1.5 * e1);
            return Pack(bits, ShapeBytes);
        }

        /// dHash of an image given as RGBA, 4 bytes per pixel, row by row. Callers pass textures
        /// the way Unity stores them (bottom row first) so the same texture always reads the same.
        public static byte[] Image(byte[] rgba, int width, int height)
        {
            if (rgba == null || width < 9 || height < 8 || rgba.Length < width * height * 4) return null;
            const int w = 9, h = 8;
            double[] grey = new double[w * h];
            for (int ty = 0; ty < h; ty++)
            {
                int y0 = ty * height / h, y1 = Math.Max(y0 + 1, (ty + 1) * height / h);
                for (int tx = 0; tx < w; tx++)
                {
                    int x0 = tx * width / w, x1 = Math.Max(x0 + 1, (tx + 1) * width / w);
                    double sum = 0;
                    int n = 0;
                    for (int y = y0; y < y1; y++)
                    {
                        int row = y * width;
                        for (int x = x0; x < x1; x++)
                        {
                            int p = (row + x) * 4;
                            sum += 0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2];
                            n++;
                        }
                    }
                    grey[ty * w + tx] = sum / n;
                }
            }
            List<bool> bits = new List<bool>(64);
            for (int ty = 0; ty < h; ty++)
            {
                for (int tx = 0; tx < w - 1; tx++) bits.Add(grey[ty * w + tx] < grey[ty * w + tx + 1]);
            }
            return Pack(bits, ImageBytes);
        }

        public static int Distance(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return int.MaxValue;
            int distance = 0;
            for (int i = 0; i < a.Length; i++)
            {
                int x = a[i] ^ b[i];
                while (x != 0)
                {
                    x &= x - 1;
                    distance++;
                }
            }
            return distance;
        }

        public static bool ShapeMatches(byte[] a, byte[] b) => a != null && a.Length == ShapeBytes && Distance(a, b) <= ShapeTolerance;
        public static bool ImageMatches(byte[] a, byte[] b) => a != null && a.Length == ImageBytes && Distance(a, b) <= ImageTolerance;

        // Linear split of one weighted sample over its two nearest bins, so a value sitting on a
        // bin edge does not flip a bit when it moves a hair.
        private static void Spread(double[] histogram, double position, double weight)
        {
            double centre = position - 0.5;
            if (centre < 0) centre = 0;
            int lo = (int)Math.Floor(centre);
            if (lo >= histogram.Length - 1)
            {
                histogram[histogram.Length - 1] += weight;
                return;
            }
            double f = centre - lo;
            histogram[lo] += weight * (1 - f);
            histogram[lo + 1] += weight * f;
        }

        // Grid cell along one axis: [-extent, extent] in Grid steps, or [0, extent] when folded.
        private static int Cell(double p, bool fold, double extent)
        {
            double x = fold ? Math.Abs(p) / extent : (p + extent) / (2 * extent);
            int cell = (int)Math.Floor(x * Grid);
            return cell < 0 ? 0 : cell >= Grid ? Grid - 1 : cell;
        }

        private static double Variance(double[] p, double[] weight, double total)
        {
            double sum = 0;
            for (int i = 0; i < p.Length; i++) sum += weight[i] * p[i] * p[i];
            return sum / total;
        }

        private static void Steps(double[] histogram, List<bool> bits)
        {
            for (int i = 0; i < histogram.Length - 1; i++) bits.Add(histogram[i] < histogram[i + 1]);
        }

        private static byte[] Pack(List<bool> bits, int bytes)
        {
            byte[] packed = new byte[bytes];
            for (int i = 0; i < bits.Count && i < bytes * 8; i++)
            {
                if (bits[i]) packed[i >> 3] |= (byte)(0x80 >> (i & 7));
            }
            return packed;
        }

        // Eigenvectors of the symmetric 3x3 covariance (Jacobi), rows ordered by falling eigenvalue.
        private static double[,] PrincipalAxes(double xx, double xy, double xz, double yy, double yz, double zz)
        {
            double[,] a = { { xx, xy, xz }, { xy, yy, yz }, { xz, yz, zz } };
            double[,] v = { { 1, 0, 0 }, { 0, 1, 0 }, { 0, 0, 1 } };
            for (int sweep = 0; sweep < 32; sweep++)
            {
                double off = Math.Abs(a[0, 1]) + Math.Abs(a[0, 2]) + Math.Abs(a[1, 2]);
                if (off < 1e-15) break;
                for (int p = 0; p < 2; p++)
                {
                    for (int q = p + 1; q < 3; q++)
                    {
                        if (Math.Abs(a[p, q]) < 1e-300) continue;
                        double theta = (a[q, q] - a[p, p]) / (2 * a[p, q]);
                        double t = Math.Sign(theta) / (Math.Abs(theta) + Math.Sqrt(theta * theta + 1));
                        if (theta == 0) t = 1;
                        double c = 1 / Math.Sqrt(t * t + 1), s = t * c;
                        for (int k = 0; k < 3; k++)
                        {
                            double akp = a[k, p], akq = a[k, q];
                            a[k, p] = c * akp - s * akq;
                            a[k, q] = s * akp + c * akq;
                        }
                        for (int k = 0; k < 3; k++)
                        {
                            double apk = a[p, k], aqk = a[q, k];
                            a[p, k] = c * apk - s * aqk;
                            a[q, k] = s * apk + c * aqk;
                        }
                        for (int k = 0; k < 3; k++)
                        {
                            double vkp = v[k, p], vkq = v[k, q];
                            v[k, p] = c * vkp - s * vkq;
                            v[k, q] = s * vkp + c * vkq;
                        }
                    }
                }
            }
            int[] order = { 0, 1, 2 };
            Array.Sort(order, (i, j) => a[j, j].CompareTo(a[i, i]));
            double[,] axes = new double[3, 3];
            for (int r = 0; r < 3; r++)
            {
                for (int k = 0; k < 3; k++) axes[r, k] = v[k, order[r]];
            }
            return axes;
        }
    }
}
