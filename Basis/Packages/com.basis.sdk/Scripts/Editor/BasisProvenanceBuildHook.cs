using System.Collections.Generic;
using Basis.Provenance;
using Basis.Scripts.BasisSdk;
using UnityEditor;
using UnityEngine;

/// <summary>
/// Embeds the avatar's work id (<see cref="BasisProvenanceIds"/>) into its larger meshes while it
/// is built. Only the build clone is touched: each mesh is copied into the build's temporary
/// storage, marked there, and the clone's renderers are pointed at the copies, so the creator's
/// own assets never change. Meshes too small to carry the id are left as they are.
/// </summary>
public static class BasisProvenanceBuildHook
{
    [InitializeOnLoadMethod]
    private static void Initialize()
    {
        BasisAssetBundlePipeline.OnBeforeBuildPrefab -= HandleBeforeBuildPrefab;
        BasisAssetBundlePipeline.OnBeforeBuildPrefab += HandleBeforeBuildPrefab;
    }

    private static void HandleBeforeBuildPrefab(GameObject prefabRoot, BasisAssetBundleObject settings)
    {
        if (prefabRoot == null || settings == null || !prefabRoot.TryGetComponent(out BasisAvatar avatar)) return;
        string groupId = avatar.BasisBundleDescription != null ? avatar.BasisBundleDescription.ContentGroupId : null;
        ulong workId = BasisProvenanceIds.WorkIdFor(groupId);
        if (workId == 0)
        {
            BasisDebug.LogWarning("Provenance: the avatar has no content group id, so its meshes are not watermarked.");
            return;
        }
        int marked = Mark(prefabRoot, workId, settings.TemporaryStorage);
        BasisDebug.Log($"Provenance: watermarked {marked} meshes with work id {workId:x12}.");
    }

    /// Marks every mesh of <paramref name="root"/> big enough to carry the id; returns how many.
    public static int Mark(GameObject root, ulong workId, string storage)
    {
        if (!AssetDatabase.IsValidFolder(storage))
        {
            TemporaryStorageHandler.EnsureDirectoryExists(storage);
            AssetDatabase.Refresh(ImportAssetOptions.ForceSynchronousImport);
        }
        Dictionary<Mesh, Mesh> copies = new Dictionary<Mesh, Mesh>();
        int marked = 0;
        foreach (SkinnedMeshRenderer skinned in root.GetComponentsInChildren<SkinnedMeshRenderer>(true))
        {
            Mesh copy = Copy(skinned.sharedMesh, workId, storage, copies, ref marked);
            if (copy != null) skinned.sharedMesh = copy;
        }
        foreach (MeshFilter filter in root.GetComponentsInChildren<MeshFilter>(true))
        {
            Mesh copy = Copy(filter.sharedMesh, workId, storage, copies, ref marked);
            if (copy != null) filter.sharedMesh = copy;
        }
        if (copies.Count > 0) AssetDatabase.SaveAssets();
        return marked;
    }

    private static Mesh Copy(Mesh source, ulong workId, string storage, Dictionary<Mesh, Mesh> copies, ref int marked)
    {
        if (source == null || source.vertexCount < BasisMeshWatermark.MinVertices) return null;
        if (copies.TryGetValue(source, out Mesh existing)) return existing;
        Vector3[] vertices = source.vertices;
        float[] positions = new float[vertices.Length * 3];
        for (int index = 0; index < vertices.Length; index++)
        {
            positions[index * 3] = vertices[index].x;
            positions[index * 3 + 1] = vertices[index].y;
            positions[index * 3 + 2] = vertices[index].z;
        }
        if (!BasisMeshWatermark.Embed(positions, workId))
        {
            copies[source] = null;
            return null;
        }
        for (int index = 0; index < vertices.Length; index++)
        {
            vertices[index] = new Vector3(positions[index * 3], positions[index * 3 + 1], positions[index * 3 + 2]);
        }
        Mesh copy = Object.Instantiate(source);
        copy.name = source.name;
        copy.vertices = vertices;
        copy.bounds = source.bounds;
        string path = AssetDatabase.GenerateUniqueAssetPath($"{storage}/{source.name}_wm.asset");
        AssetDatabase.CreateAsset(copy, path);
        // Keep the source's Read/Write setting: a copy made at edit time is readable, which would
        // otherwise keep a CPU copy of every marked mesh in memory on every client.
        SerializedObject serialized = new SerializedObject(copy);
        SerializedProperty readable = serialized.FindProperty("m_IsReadable");
        if (readable != null)
        {
            readable.boolValue = source.isReadable;
            serialized.ApplyModifiedPropertiesWithoutUndo();
        }
        copies[source] = copy;
        marked++;
        return copy;
    }
}
