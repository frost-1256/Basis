using System;
using System.Collections.Generic;
using Basis.Network.Core;
using Basis.Provenance;
using UnityEngine;
using UnityEngine.Rendering;

namespace Basis.Scripts.Avatar
{
    /// <summary>
    /// Reads what the provenance check needs from a loaded avatar: the bind-pose vertex positions
    /// and triangles of its meshes (not the animated pose, so every client and the author read the
    /// same shape) and small thumbnails of its textures. <see cref="Capture"/> runs on the main
    /// thread and only copies data; <see cref="Analyse"/> does the maths and can run anywhere.
    /// Meshes that are not CPU-readable, as asset bundles usually ship them, are read back from
    /// their GPU vertex and index buffers.
    /// </summary>
    public static class BasisProvenanceScan
    {
        public const int Thumbnail = 32;

        public sealed class Sample
        {
            public readonly List<float[]> Positions = new List<float[]>();
            public readonly List<int[]> Triangles = new List<int[]>();
            public readonly List<byte[]> Thumbnails = new List<byte[]>();
            public int SkippedMeshes;
        }

        public static Sample Capture(GameObject root)
        {
            Sample sample = new Sample();
            if (root == null) return sample;
            List<Mesh> meshes = new List<Mesh>();
            HashSet<Mesh> seenMeshes = new HashSet<Mesh>();
            List<Texture> textures = new List<Texture>();
            HashSet<Texture> seenTextures = new HashSet<Texture>();
            List<Material> materials = new List<Material>();
            foreach (Renderer renderer in root.GetComponentsInChildren<Renderer>(true))
            {
                Mesh mesh = renderer is SkinnedMeshRenderer skinned ? skinned.sharedMesh
                    : renderer.TryGetComponent(out MeshFilter filter) ? filter.sharedMesh : null;
                if (mesh != null && seenMeshes.Add(mesh)) meshes.Add(mesh);
                materials.Clear();
                renderer.GetSharedMaterials(materials);
                foreach (Material material in materials)
                {
                    Texture texture = MainTexture(material);
                    if (texture != null && seenTextures.Add(texture)) textures.Add(texture);
                }
            }
            // The biggest meshes say the most and are the ones a watermark rides on.
            meshes.Sort((a, b) => b.vertexCount.CompareTo(a.vertexCount));
            foreach (Mesh mesh in meshes)
            {
                if (sample.Positions.Count >= BasisProvenanceRecord.MaxShapes) break;
                if (mesh.vertexCount < 3 || TriangleIndexCount(mesh) < BasisContentFingerprint.MinTriangles * 3) continue;
                float[] positions = ReadPositions(mesh);
                int[] triangles = positions != null ? ReadTriangles(mesh) : null;
                if (positions == null || triangles == null)
                {
                    sample.SkippedMeshes++;
                    continue;
                }
                sample.Positions.Add(positions);
                sample.Triangles.Add(triangles);
            }
            foreach (Texture texture in textures)
            {
                if (sample.Thumbnails.Count >= BasisProvenanceRecord.MaxImages) break;
                byte[] thumbnail = ReadThumbnail(texture);
                if (thumbnail != null) sample.Thumbnails.Add(thumbnail);
            }
            return sample;
        }

        /// The watermark id found (0 if none) and the avatar's fingerprints.
        public static (ulong WorkId, byte[][] Shapes, byte[][] Images) Analyse(Sample sample)
        {
            BasisMeshWatermark.TryExtract(sample.Positions, out ulong workId);
            List<byte[]> shapes = new List<byte[]>();
            for (int index = 0; index < sample.Positions.Count; index++)
            {
                byte[] shape = BasisContentFingerprint.Shape(sample.Positions[index], sample.Triangles[index]);
                if (shape != null) shapes.Add(shape);
            }
            List<byte[]> images = new List<byte[]>();
            foreach (byte[] thumbnail in sample.Thumbnails)
            {
                byte[] image = BasisContentFingerprint.Image(thumbnail, Thumbnail, Thumbnail);
                if (image != null) images.Add(image);
            }
            return (workId, shapes.ToArray(), images.ToArray());
        }

        private static Texture MainTexture(Material material)
        {
            if (material == null) return null;
            if (material.HasProperty("_BaseMap") && material.GetTexture("_BaseMap") is Texture baseMap && baseMap != null) return baseMap;
            if (material.HasProperty("_MainTex") && material.GetTexture("_MainTex") is Texture mainTex && mainTex != null) return mainTex;
            return null;
        }

        private static int TriangleIndexCount(Mesh mesh)
        {
            int count = 0;
            for (int index = 0; index < mesh.subMeshCount; index++)
            {
                SubMeshDescriptor sub = mesh.GetSubMesh(index);
                if (sub.topology == MeshTopology.Triangles) count += sub.indexCount;
            }
            return count;
        }

        private static float[] ReadPositions(Mesh mesh)
        {
            int count = mesh.vertexCount;
            float[] positions = new float[count * 3];
            if (mesh.isReadable)
            {
                List<Vector3> vertices = new List<Vector3>(count);
                mesh.GetVertices(vertices);
                if (vertices.Count != count) return null;
                for (int index = 0; index < count; index++)
                {
                    positions[index * 3] = vertices[index].x;
                    positions[index * 3 + 1] = vertices[index].y;
                    positions[index * 3 + 2] = vertices[index].z;
                }
                return positions;
            }
            try
            {
                if (mesh.GetVertexAttributeFormat(VertexAttribute.Position) != VertexAttributeFormat.Float32 || mesh.GetVertexAttributeDimension(VertexAttribute.Position) < 3) return null;
                int stream = mesh.GetVertexAttributeStream(VertexAttribute.Position);
                int offset = mesh.GetVertexAttributeOffset(VertexAttribute.Position);
                int stride = mesh.GetVertexBufferStride(stream);
                mesh.vertexBufferTarget |= GraphicsBuffer.Target.Raw;
                using (GraphicsBuffer buffer = mesh.GetVertexBuffer(stream))
                {
                    if (buffer == null) return null;
                    byte[] raw = new byte[stride * count];
                    if ((long)buffer.count * buffer.stride < raw.Length) return null;
                    buffer.GetData(raw, 0, 0, raw.Length);
                    for (int index = 0; index < count; index++)
                    {
                        int at = index * stride + offset;
                        positions[index * 3] = BitConverter.ToSingle(raw, at);
                        positions[index * 3 + 1] = BitConverter.ToSingle(raw, at + 4);
                        positions[index * 3 + 2] = BitConverter.ToSingle(raw, at + 8);
                    }
                }
                return positions;
            }
            catch (Exception exception)
            {
                BasisDebug.LogWarning($"Provenance: could not read the vertices of {mesh.name}: {exception.Message}", BasisDebug.LogTag.Avatar);
                return null;
            }
        }

        private static int[] ReadTriangles(Mesh mesh)
        {
            List<int> triangles = new List<int>(TriangleIndexCount(mesh));
            if (mesh.isReadable)
            {
                List<int> indices = new List<int>();
                for (int index = 0; index < mesh.subMeshCount; index++)
                {
                    if (mesh.GetSubMesh(index).topology != MeshTopology.Triangles) continue;
                    mesh.GetTriangles(indices, index, true);
                    triangles.AddRange(indices);
                }
                return triangles.ToArray();
            }
            try
            {
                bool wide = mesh.indexFormat == IndexFormat.UInt32;
                int size = wide ? 4 : 2, total = 0;
                for (int index = 0; index < mesh.subMeshCount; index++)
                {
                    SubMeshDescriptor sub = mesh.GetSubMesh(index);
                    total = Math.Max(total, sub.indexStart + sub.indexCount);
                }
                mesh.indexBufferTarget |= GraphicsBuffer.Target.Raw;
                using (GraphicsBuffer buffer = mesh.GetIndexBuffer())
                {
                    if (buffer == null) return null;
                    long available = (long)buffer.count * buffer.stride;
                    int length = (total * size + 3) & ~3;
                    if (length > available) length = (int)available;
                    if (length < total * size) return null;
                    byte[] raw = new byte[length];
                    buffer.GetData(raw, 0, 0, length);
                    int vertexCount = mesh.vertexCount;
                    for (int index = 0; index < mesh.subMeshCount; index++)
                    {
                        SubMeshDescriptor sub = mesh.GetSubMesh(index);
                        if (sub.topology != MeshTopology.Triangles) continue;
                        for (int at = sub.indexStart; at < sub.indexStart + sub.indexCount; at++)
                        {
                            int value = (wide ? (int)BitConverter.ToUInt32(raw, at * 4) : BitConverter.ToUInt16(raw, at * 2)) + sub.baseVertex;
                            if (value < 0 || value >= vertexCount) return null;
                            triangles.Add(value);
                        }
                    }
                }
                return triangles.ToArray();
            }
            catch (Exception exception)
            {
                BasisDebug.LogWarning($"Provenance: could not read the triangles of {mesh.name}: {exception.Message}", BasisDebug.LogTag.Avatar);
                return null;
            }
        }

        /// A Thumbnail x Thumbnail RGBA copy of the texture, read through the GPU so compressed
        /// and non-readable textures work alike.
        private static byte[] ReadThumbnail(Texture texture)
        {
            RenderTexture target = RenderTexture.GetTemporary(Thumbnail, Thumbnail, 0, RenderTextureFormat.ARGB32, RenderTextureReadWrite.sRGB);
            RenderTexture previous = RenderTexture.active;
            Texture2D read = null;
            try
            {
                Graphics.Blit(texture, target);
                RenderTexture.active = target;
                read = new Texture2D(Thumbnail, Thumbnail, TextureFormat.RGBA32, false);
                read.ReadPixels(new Rect(0, 0, Thumbnail, Thumbnail), 0, 0, false);
                read.Apply(false);
                return read.GetRawTextureData();
            }
            catch (Exception exception)
            {
                BasisDebug.LogWarning($"Provenance: could not read texture {texture.name}: {exception.Message}", BasisDebug.LogTag.Avatar);
                return null;
            }
            finally
            {
                RenderTexture.active = previous;
                RenderTexture.ReleaseTemporary(target);
                if (read != null) UnityEngine.Object.Destroy(read);
            }
        }
    }
}
