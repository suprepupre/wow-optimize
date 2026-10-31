#include "config.h"
#include <windows.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstring>

extern "C" void Log(const char* fmt, ...);

namespace Config {
    Settings g_settings;

    // Which file the settings above actually came from. A bug report is only as
    // good as knowing what was switched on, and twice now a log and the ini sent
    // with it disagreed - once because a launcher button had overridden a switch,
    // once with no explanation available at all, because nothing recorded where
    // the DLL had read from or what it concluded.
    static std::string g_loadedFrom;

    // Set when the config was relocated during this run. Reported by DumpToLog,
    // because Load() happens before the log file is open.
    static const char* g_migrationNote = nullptr;

// Generated from the reads in Load(): every boolean setting, the ini section and
// key it comes from, and the field it lands in.
struct BoolSetting {
    const char*   section;
    const char*   key;
    bool Settings::* field;
};

static const BoolSetting kBoolSettings[] = {
    { "General", "SleepPrecision", &Settings::OptSleepPrecision },
    { "General", "TimerResolution", &Settings::OptTimerResolution },
    { "General", "SessionLogs", &Settings::OptSessionLogs },
    { "UI_Lua", "LuaStackFast", &Settings::OptLuaStackFast },
    { "Graphics_Sound", "QualityGovernor", &Settings::OptQualityGovernor },
    { "General", "MemoryPressure", &Settings::OptMemoryPressure },
    { "General", "HeapOptimization", &Settings::OptHeapOptimization },
    { "General", "AsyncPollSpin", &Settings::OptAsyncPollSpin },
    { "General", "FastExit", &Settings::OptFastExit },
    { "General", "FastTimerCalibration", &Settings::OptFastTimerCalibration },
    { "General", "FastNetworkInit", &Settings::OptFastNetworkInit },
    { "General", "ExtraReaderThread", &Settings::OptExtraReaderThread },
    { "General", "ExtraReaderThird", &Settings::OptExtraReaderThird },
    { "General", "ExtraReaderFourth", &Settings::OptExtraReaderFourth },
    { "General", "LoadingFrameCap", &Settings::OptLoadingFrameCap },
    { "General", "NoWebProxy", &Settings::OptNoWebProxy },
    { "General", "ClientCodeAudit", &Settings::OptClientCodeAudit },
    { "General", "FileAttrCensus", &Settings::OptFileAttrCensus },
    { "UI_Lua", "LoadingCollectSkip", &Settings::OptLoadingCollectSkip },
    { "General", "HeapCompactor", &Settings::OptHeapCompactor },
    { "General", "DefragLf", &Settings::OptDefragLf },
    { "General", "VulkanDXVK", &Settings::OptVulkanDXVK },
    { "General", "TimingFix", &Settings::OptTimingFix },
    { "General", "CvarNullGuard", &Settings::OptCvarNullGuard },
    { "General", "DeviceCbGuard", &Settings::OptDeviceCbGuard },
    { "General", "WowPerfHooks", &Settings::OptWowPerfHooks },
    { "General", "WowExtendedHooks", &Settings::OptWowExtendedHooks },
    { "General", "LockTuning", &Settings::OptLockTuning },
    { "General", "LockTuningInitHook", &Settings::OptLockTuningInitHook },
    { "General", "SystemHooksClientOnly", &Settings::OptSystemHooksClientOnly },
    { "General", "AsyncMpqIo", &Settings::OptAsyncMpqIo },
    { "General", "ThreadIdCache", &Settings::OptThreadIdCache },
    { "General", "PriorityGuard", &Settings::OptPriorityGuard },
    { "UI_Lua", "LuaVmOpt", &Settings::OptLuaVmOpt },
    { "UI_Lua", "LuaGcManual", &Settings::OptLuaGcManual },
    { "Graphics_Sound", "D3d9StateManager", &Settings::OptD3d9StateManager },
    { "UI_Lua", "LayoutRelinkFast", &Settings::OptLayoutRelinkFast },
    { "General", "TimingCvarPin", &Settings::OptTimingCvarPin },
    { "General", "FrameLimiter", &Settings::OptFrameLimiter },
    { "General", "ObjVisCache", &Settings::OptObjVisCache },
    { "General", "OomGovernor", &Settings::OptOomGovernor },
    { "General", "HardwareCursor", &Settings::OptHardwareCursor },
    { "General", "SamplingProfiler", &Settings::OptSamplingProfiler },
    { "General", "MimallocLarge", &Settings::OptMimallocLarge },
    { "General", "VaArena", &Settings::OptVaArena },
    { "General", "CompatMode", &Settings::OptCompatMode },
    { "General", "NoClientPatches", &Settings::OptNoClientPatches },
    { "General", "FlightRecorder", &Settings::OptFlightRecorder },
    { "General", "CameraReplay", &Settings::OptCameraReplay },
    { "General", "AbTest", &Settings::OptAbTest },
    { "Graphics_Sound", "SimdGeometry", &Settings::OptSimdGeometry },
    { "General", "AsyncWorkerPool", &Settings::OptAsyncWorkerPool },
    { "General", "ThreadAffinity", &Settings::OptThreadAffinity },
    { "UI_Lua", "UIFrameBatch", &Settings::OptUIFrameBatch },
    { "UI_Lua", "AddonDispatcher", &Settings::OptAddonDispatcher },
    { "UI_Lua", "UIFrameAccessorFast", &Settings::OptUIFrameAccessorFast },
    { "UI_Lua", "FontMetricsFast", &Settings::OptFontMetricsFast },
    { "UI_Lua", "ModuleHandleCache", &Settings::OptModuleHandleCache },
    { "UI_Lua", "FrameScriptDispatch", &Settings::OptFrameScriptDispatch },
    { "UI_Lua", "LuaNumConvFast", &Settings::OptLuaNumConvFast },
    { "UI_Lua", "LuaOpcache", &Settings::OptLuaOpcache },
    { "UI_Lua", "LuaOpcacheTables", &Settings::OptLuaOpcacheTables },
    { "UI_Lua", "LuaOpcacheStrings", &Settings::OptLuaOpcacheStrings },
    { "UI_Lua", "LuaOpcacheWrites", &Settings::OptLuaOpcacheWrites },
    { "UI_Lua", "LuaOpcacheReads", &Settings::OptLuaOpcacheReads },
    { "UI_Lua", "LuaGcCoalesce", &Settings::OptLuaGcCoalesce },
    { "UI_Lua", "LuaGetTimeFast", &Settings::OptLuaGetTimeFast },
    // AsyncTexLoader and MipBiasGovernor are read from Graphics_Sound because
    // that is the section the launcher writes them to. They used to be read from
    // UI_Lua, which the launcher never writes for these two keys, so the switch
    // was inert: whatever you set, the DLL read the absent-key default of off and
    // neither feature could be turned on by anyone.
    { "Graphics_Sound", "AsyncTexLoader", &Settings::OptAsyncTexLoader },
    { "UI_Lua", "RcuObjMgr", &Settings::OptRcuObjMgr },
    { "UI_Lua", "ObjMgrEnumFast", &Settings::OptObjMgrEnumFast },
    { "General", "FreezeCatcher", &Settings::OptFreezeCatcher },
    { "General", "MpqOpenCensus", &Settings::OptMpqOpenCensus },
    { "General", "MpqNegativeCache", &Settings::OptMpqNegativeCache },
    { "Graphics_Sound", "MipBiasGovernor", &Settings::OptMipBiasGovernor },
    { "Combat_Net", "CombatLogLeakFix", &Settings::OptCombatLogLeakFix },
    { "Combat_Net", "CombatLogParser", &Settings::OptCombatLogParser },
    { "Combat_Net", "CombatLogIncremental", &Settings::OptCombatLogIncremental },
    { "Combat_Net", "EventCoalescer", &Settings::OptEventCoalescer },
    { "Combat_Net", "NetAddonCoalescer", &Settings::OptNetAddonCoalescer },
    { "Combat_Net", "SavedVarsAsync", &Settings::OptSavedVarsAsync },
    { "Combat_Net", "SavedVarsPretoken", &Settings::OptSavedVarsPretoken },
    { "Combat_Net", "UnitAuraFast", &Settings::OptUnitAuraFast },
    { "Combat_Net", "NetworkGuidSse2", &Settings::OptNetworkGuidSse2 },
    { "Combat_Net", "ApiCache", &Settings::OptApiCache },
    { "Combat_Net", "GuidLookupCache", &Settings::OptGuidLookupCache },
    { "Combat_Net", "PacketOffload", &Settings::OptPacketOffload },
    { "Combat_Net", "NameplateMT", &Settings::OptNameplateMT },
    { "Graphics_Sound", "FastMemsetOpt", &Settings::OptFastMemsetOpt },
    { "UI_Lua", "FastStrnicmpOpt", &Settings::OptFastStrnicmpOpt },
    { "UI_Lua", "LuaSNewLstrFast", &Settings::OptLuaSNewLstrFast },
    { "Graphics_Sound", "StrStrSse2", &Settings::OptStrStrSse2 },
    { "Graphics_Sound", "StrCatFast", &Settings::OptStrCatFast },
    { "Graphics_Sound", "SoundMixerOpt", &Settings::OptSoundMixerOpt },
    { "Graphics_Sound", "AudioDecodeMt", &Settings::OptAudioDecodeMt },
    { "Graphics_Sound", "DbcLookupCache", &Settings::OptDbcLookupCache },
    { "General", "FileIoHooks", &Settings::OptFileIoHooks },
    { "General", "TerrainPrefetch", &Settings::OptTerrainPrefetch },
    { "Graphics_Sound", "TickListPrefetch", &Settings::OptTickListPrefetch },
    { "UI_Lua", "LuaGcStockPace", &Settings::OptLuaGcStockPace },
    { "UI_Lua", "LuaGcPace", &Settings::OptLuaGcPace },
    { "UI_Lua", "LuaTableCensus", &Settings::OptLuaTableCensus },
    { "UI_Lua", "UiScriptHandlerCache", &Settings::OptUiScriptHandlerCache },
    { "UI_Lua", "UnitApiFastPath", &Settings::OptUnitApiFastPath },
    { "UI_Lua", "LuaTypeFast", &Settings::OptLuaTypeFast },
    { "General", "Win32ApiCaches", &Settings::OptWin32ApiCaches },
    { "General", "DebugApiHooks", &Settings::OptDebugApiHooks },
    { "General", "LockSpinHooks", &Settings::OptLockSpinHooks },
    { "UI_Lua", "LuaAddonProfile", &Settings::OptLuaAddonProfile },
    { "General", "CpuTopology", &Settings::OptCpuTopology },
    { "General", "PinMainThread", &Settings::OptPinMainThread },
    { "UI_Lua", "LuaMemPoolFast", &Settings::OptLuaMemPoolFast },
    { "Graphics_Sound", "VertexFmtInline", &Settings::OptVertexFmtInline },
    { "General", "ObjMgrFindFast", &Settings::OptObjMgrFindFast },
    { "Graphics_Sound", "QuatLerpSse2", &Settings::OptQuatLerpSse2 },
    { "UI_Lua", "LuaProtoCache", &Settings::OptLuaProtoCache },
    { "UI_Lua", "LuaVmFast", &Settings::OptLuaVmFast },
    { "UI_Lua", "LuaBytecodeStore", &Settings::OptLuaBytecodeStore },
    { "UI_Lua", "LuaThisFast", &Settings::OptLuaThisFast },
    { "Graphics_Sound", "AnimLod", &Settings::OptAnimLod },
    { "Graphics_Sound", "CollisionOutcode", &Settings::OptCollisionOutcode },
    { "Graphics_Sound", "CollisionModelCache", &Settings::OptCollisionModelCache },
    { "Graphics_Sound", "CollisionRayOutcode", &Settings::OptCollisionRayOutcode },
    { "Graphics_Sound", "RayTriangleSse2", &Settings::OptRayTriangleSse2 },
    { "Graphics_Sound", "OccluderSphere", &Settings::OptOccluderSphere },
    { "Graphics_Sound", "M2AnimFindKey", &Settings::OptM2AnimFindKey },
    { "Graphics_Sound", "BoneMatrixUpload", &Settings::OptBoneMatrixUpload },
    { "Graphics_Sound", "UiBatchFill", &Settings::OptUiBatchFill },
    { "Graphics_Sound", "ParticleFill", &Settings::OptParticleFill },
    { "General", "MimallocHighArena", &Settings::OptMimallocHighArena },
    { "General", "VaCensus", &Settings::OptVaCensus },
    { "General", "AllocTagCensus", &Settings::OptAllocTagCensus },
    { "General", "HighPlacementModules", &Settings::OptHighPlacementModules },
    { "General", "HighPlacementClient", &Settings::OptHighPlacementClient },
    { "General", "ProcessTopDown", &Settings::OptProcessTopDown },
    { "General", "HighPlacementHeapGrowth", &Settings::OptHighPlacementHeapGrowth },
    { "General", "ClientWriteBatch", &Settings::OptClientWriteBatch },
    { "Graphics_Sound", "AabbOverlap", &Settings::OptAabbOverlap },
    { "SimdMath", "AngleNormalizeFast", &Settings::OptAngleNormalizeFast },
    { "SimdMath", "RayBoundingBoxFast", &Settings::OptRayBoundingBoxFast },
    { "Graphics_Sound", "AabbTransform", &Settings::OptAabbTransform },
    { "Graphics_Sound", "ColorUnpack", &Settings::OptColorUnpack },
    { "Graphics_Sound", "AnimQuatUnpack", &Settings::OptAnimQuatUnpack },
    { "UI_Lua", "LuaPoolFast", &Settings::OptLuaPoolFast },
    { "Graphics_Sound", "AnimVec3Track", &Settings::OptAnimVec3Track },
    { "Graphics_Sound", "M2SortKey", &Settings::OptM2SortKey },
    { "Graphics_Sound", "M2BatchSort", &Settings::OptM2BatchSort },
    { "Graphics_Sound", "SMemSortFast", &Settings::OptSMemSortFast },
    { "Graphics_Sound", "CollisionPolyClip", &Settings::OptCollisionPolyClip },
    { "Graphics_Sound", "SkyTextureReuse", &Settings::OptSkyTextureReuse },
    { "Graphics_Sound", "WorldVisTraverse", &Settings::OptWorldVisTraverse },
    { "UI_Lua", "UIStrataOpt", &Settings::OptUIStrataOpt },
    { "Graphics_Sound", "ParticleTrackEval", &Settings::OptParticleTrackEval },
    { "Graphics_Sound", "ShaderConstDedup", &Settings::OptShaderConstDedup },
    { "Graphics_Sound", "BatchColourConvert", &Settings::OptBatchColourConvert },
    { "Graphics_Sound", "FloorSplit", &Settings::OptFloorSplit },
    { "Graphics_Sound", "SkyCloudTexels", &Settings::OptSkyCloudTexels },
    { "Graphics_Sound", "FrustumAabb", &Settings::OptFrustumAabb },
    { "Graphics_Sound", "SegmentAabb", &Settings::OptSegmentAabb },
    { "UI_Lua", "LuaHGetDispatch", &Settings::OptLuaHGetDispatch },
    { "UI_Lua", "LuaChainCensus", &Settings::OptLuaChainCensus },
    { "Graphics_Sound", "ShadowCascadeHold", &Settings::OptShadowCascadeHold },
    { "Graphics_Sound", "MatrixVectorSse2", &Settings::OptMatrixVectorSse2 },
    { "Graphics_Sound", "WorldStateCoalesce", &Settings::OptWorldStateCoalesce },
    { "Graphics_Sound", "D3d9RenderThread", &Settings::OptD3d9RenderThread },
    { "Graphics_Sound", "RenderStateDedup", &Settings::OptRenderStateDedup },
    { "Combat_Net", "CombatLogFilter", &Settings::OptCombatLogFilter },
    { "Graphics_Sound", "SoundVolumeLimit", &Settings::OptSoundVolumeLimit },
    { "Graphics_Sound", "TerrainHeightCache", &Settings::OptTerrainHeightCache },
    { "Graphics_Sound", "TextureUnloadDelay", &Settings::OptTextureUnloadDelay },
    { "Graphics_Sound", "M2MatrixSimd", &Settings::OptM2MatrixSimd },
    { "Graphics_Sound", "SimdMatrixTransform", &Settings::OptSimdMatrixTransform },
    { "Graphics_Sound", "SpellEffectCulling", &Settings::OptSpellEffectCulling },
    { "Graphics_Sound", "RenderNullGuard", &Settings::OptRenderNullGuard },
    { "Graphics_Sound", "StrncmpSse2", &Settings::OptStrncmpSse2 },
    { "UI_Lua", "AddonProfiler", &Settings::OptAddonProfiler },
    { "UI_Lua", "LuaCompileCensus", &Settings::OptLuaCompileCensus },
    { "Graphics_Sound", "ShadowStateProbe", &Settings::OptShadowStateProbe },
    { "Graphics_Sound", "QuatNormalizeSse2", &Settings::OptQuatNormalizeSse2 },
    { "Graphics_Sound", "MatrixMultiplySse2", &Settings::OptMatrixMultiplySse2 },
    { "Graphics_Sound", "DrawCensus", &Settings::OptDrawCensus },
    { "Graphics_Sound", "DrawMerge", &Settings::OptDrawMerge },
    { "Graphics_Sound", "M2MatrixSlotSse2", &Settings::OptM2MatrixSlotSse2 },
    { "Graphics_Sound", "M2BatchMatrixSse2", &Settings::OptM2BatchMatrixSse2 },
    { "Graphics_Sound", "AnimScalarTrack", &Settings::OptAnimScalarTrack },
    { "Graphics_Sound", "AnimSplineTrack", &Settings::OptAnimSplineTrack },
    { "Graphics_Sound", "M2AnimStride", &Settings::OptM2AnimStride },
    { "Graphics_Sound", "M2AnimReuse", &Settings::OptM2AnimReuse },
    { "UI_Lua", "LuaAllocCensus", &Settings::OptLuaAllocCensus },
    { "Graphics_Sound", "AnimCensus", &Settings::OptAnimCensus },
    { "Graphics_Sound", "AnimTrackCensus", &Settings::OptAnimTrackCensus },
    { "Graphics_Sound", "HorizonOcclusionSse2", &Settings::OptHorizonOcclusionSse2 },
    { "Combat_Net", "NetDiag", &Settings::OptNetDiag },
    { "General", "CrtFreeMsize", &Settings::OptCrtFreeMsize },
    { "General", "CrtAllocMsize", &Settings::OptCrtAllocMsize },
    { "General", "CrtMimalloc", &Settings::OptCrtMimalloc },
    { "General", "MouseClipRelease", &Settings::OptMouseClipRelease },
    { "General", "SavedVarsBackup", &Settings::OptSavedVarsBackup },
    { "Graphics_Sound", "SoundCoalescer", &Settings::OptSoundCoalescer },
    { "General", "VertexBufferPrealloc", &Settings::OptVertexBufferPrealloc },
    { "Graphics_Sound", "CollisionRayVerts", &Settings::OptCollisionRayVerts },
    { "Graphics_Sound", "FmodParamEq", &Settings::OptFmodParamEq },
    { "UI_Lua", "UIRectSubdivide", &Settings::OptUIRectSubdivide },
    { "Graphics_Sound", "SceneVisTraverse", &Settings::OptSceneVisTraverse },
    { "Graphics_Sound", "ParticlePhysics", &Settings::OptParticlePhysics },
    { "Graphics_Sound", "CollisionResetVisited", &Settings::OptCollisionResetVisited },
    { "UI_Lua", "UIStrataCompact", &Settings::OptUIStrataCompact },
    { "General", "DbcFastRle", &Settings::OptDbcFastRle },
    { "UI_Lua", "UIFrameRemove", &Settings::OptUIFrameRemove },
    { "Graphics_Sound", "M2BatchCmpTransparent", &Settings::OptM2BatchCmpTransparent },
    { "Graphics_Sound", "M2BatchCmpSolid", &Settings::OptM2BatchCmpSolid },
    { "Graphics_Sound", "ParticleQuad", &Settings::OptParticleQuad },
    { "Graphics_Sound", "DetailDoodadVertices", &Settings::OptDetailDoodadVertices },
    { "Graphics_Sound", "M2ShadowBatchFast", &Settings::OptM2ShadowBatchFast },
    { "Graphics_Sound", "ParallelParticles", &Settings::OptParallelParticles },
    { "Graphics_Sound", "M2ParallelRoots", &Settings::OptM2ParallelRoots },
    { "Graphics_Sound", "M2ParallelChildren", &Settings::OptM2ParallelChildren },
    { "Graphics_Sound", "NameplateParallel", &Settings::OptNameplateParallel },
    { "Graphics_Sound", "GrassParallel", &Settings::OptGrassParallel },
    { "Graphics_Sound", "TerrainVertexFast", &Settings::OptTerrainVertexFast },
    { "Graphics_Sound", "ParticleFillFast", &Settings::OptParticleFillFast },
    { "Graphics_Sound", "RibbonEdgeLoop", &Settings::OptRibbonEdgeLoop },
    { "Graphics_Sound", "BoneTrackPrefetch", &Settings::OptBoneTrackPrefetch },
    { "Graphics_Sound", "BatchChainPrefetch", &Settings::OptBatchChainPrefetch },
    { "Graphics_Sound", "ParticleLoopPrefetch", &Settings::OptParticleLoopPrefetch },
    { "UI_Lua", "AddonMemoryWalk", &Settings::OptAddonMemoryWalk },
    { "Graphics_Sound", "HorizonTestAABB", &Settings::OptHorizonTestAABB },
    { "Graphics_Sound", "M2SkinProjection", &Settings::OptM2SkinProjection },
    { "General", "SStrHashFast", &Settings::OptSStrHashFast },
    { "Graphics_Sound", "ReverbClearFast", &Settings::OptReverbClearFast },
    { "UI_Lua", "UILayoutRectFast", &Settings::OptUILayoutRectFast },
    { "UI_Lua", "UIStrataOverlapFast", &Settings::OptUIStrataOverlapFast },
    { "Graphics_Sound", "ParticleIntegrateFast", &Settings::OptParticleIntegrateFast },
    { "Graphics_Sound", "FastSinCos", &Settings::OptFastSinCos },
    { "Graphics_Sound", "M2BatchCmpTop", &Settings::OptM2BatchCmpTop },
    { "Graphics_Sound", "ParticleEmitterActive", &Settings::OptParticleEmitterActive },
    { "Graphics_Sound", "CollisionFaceClip", &Settings::OptCollisionFaceClip },
    { "Graphics_Sound", "CollisionPolyCopy", &Settings::OptCollisionPolyCopy },
    { "Graphics_Sound", "M2SphereRayGather", &Settings::OptM2SphereRayGather },
    { "Graphics_Sound", "Mat3RotAxis", &Settings::OptMat3RotAxis },
    { "Graphics_Sound", "M2MeshPickFast", &Settings::OptM2MeshPickFast },
    { "Graphics_Sound", "M2CollisionOutcode", &Settings::OptM2CollisionOutcode },
    { "Graphics_Sound", "CollisionTriTest", &Settings::OptCollisionTriTest },
    { "Graphics_Sound", "CollisionBoxTri", &Settings::OptCollisionBoxTri },
    { "Graphics_Sound", "M2RayHitSort", &Settings::OptM2RayHitSort },
    { "Graphics_Sound", "TerrainPointOutcode", &Settings::OptTerrainPointOutcode },
    { "Graphics_Sound", "CollisionBspTraverse", &Settings::OptCollisionBspTraverse },
    { "Graphics_Sound", "SceneLightGrid", &Settings::OptSceneLightGrid },
    { "Graphics_Sound", "CollisionSweptBsp", &Settings::OptCollisionSweptBsp },
    { "Graphics_Sound", "TerrainChunkSort", &Settings::OptTerrainChunkSort },
    { "Graphics_Sound", "CollisionFrustumBsp", &Settings::OptCollisionFrustumBsp },
    { "Graphics_Sound", "CollisionSweptTri", &Settings::OptCollisionSweptTri },
    { "Graphics_Sound", "SceneEntityCollect", &Settings::OptSceneEntityCollect },
    { "Graphics_Sound", "M2BatchCmpSkin", &Settings::OptM2BatchCmpSkin },
    { "Graphics_Sound", "CollisionBspLeaf", &Settings::OptCollisionBspLeaf },
    { "Graphics_Sound", "CollisionSweptLeaf", &Settings::OptCollisionSweptLeaf },
    { "Graphics_Sound", "CollisionSegmentBsp", &Settings::OptCollisionSegmentBsp },
    { "Graphics_Sound", "CollisionSegmentLeaf", &Settings::OptCollisionSegmentLeaf },
    { "General", "ServerSyncCompat", &Settings::OptServerSyncCompat },
    { "Graphics_Sound", "SoundGroupGuard", &Settings::OptSoundGroupGuard },
    { "Graphics_Sound", "WmoGroupBounds", &Settings::OptWmoGroupBounds },
    { "Graphics_Sound", "TextureGetGxTexFast", &Settings::OptTextureGetGxTexFast },
    { "Graphics_Sound", "SceneAttachFast", &Settings::OptSceneAttachFast },
    { "UI_Lua", "UiTextureVertexFast", &Settings::OptUiTextureVertexFast },
    { "Graphics_Sound", "SceneQueryCellFast", &Settings::OptSceneQueryCellFast },
    { "Graphics_Sound", "M2BatchDedupeCmp", &Settings::OptM2BatchDedupeCmp },
    { "Graphics_Sound", "SplineInterpFast", &Settings::OptSplineInterpFast },
    { "Graphics_Sound", "SplineDerivFast", &Settings::OptSplineDerivFast },
    { "Graphics_Sound", "PlaneFromPointsFast", &Settings::OptPlaneFromPointsFast },
    { "Graphics_Sound", "MatrixAdjugateFast", &Settings::OptMatrixAdjugateFast },
    { "Graphics_Sound", "SplineSegLengthFast", &Settings::OptSplineSegLengthFast },
    { "Graphics_Sound", "MapObjQueryFast", &Settings::OptMapObjQueryFast },
    { "UI_Lua", "LuaTableTraverseFast", &Settings::OptLuaTableTraverseFast },
    { "UI_Lua", "LuaGCSweeplistFast", &Settings::OptLuaGCSweeplistFast },
    { "UI_Lua", "UIFrameLevelFast", &Settings::OptUIFrameLevelFast },
    { "System", "AsyncTimeFast", &Settings::OptAsyncTimeFast },
    { "UI_Lua", "UIAnimUpdateFast", &Settings::OptUIAnimUpdateFast },
    { "Graphics_Sound", "GxDeviceTextureFast", &Settings::OptGxDeviceTextureFast },
    { "UI_Lua", "UIRenderCoordFast", &Settings::OptUIRenderCoordFast },
    { "Graphics_Sound", "GxTextureWrapFast", &Settings::OptGxTextureWrapFast },
    { "UI_Lua", "UIAnchorCheckFast", &Settings::OptUIAnchorCheckFast },
    { "Graphics_Sound", "FogStateDedup", &Settings::OptFogStateDedup },
    { "UI_Lua", "LuaFuncBoundsFast", &Settings::OptLuaFuncBoundsFast },
    { "Graphics_Sound", "SceneNodeActiveFast", &Settings::OptSceneNodeActiveFast },
    { "Graphics_Sound", "GxDeviceStateFast", &Settings::OptGxDeviceStateFast },
    { "UI_Lua", "UIFrameAlphaFast", &Settings::OptUIFrameAlphaFast },
    { "Graphics_Sound", "DoodadCullExterior", &Settings::OptDoodadCullExterior },
    { "Graphics_Sound", "TerrainChunkAlphaFade", &Settings::OptTerrainChunkAlphaFade },
    { "UI_Lua", "UIAnchorDependentsFast", &Settings::OptUIAnchorDependentsFast },
    { "Graphics_Sound", "M2ParticleEmitterMatrixFast", &Settings::OptM2ParticleEmitterMatrixFast },
    { "UI_Lua", "UIStrataOcclusionFast", &Settings::OptUIStrataOcclusionFast },
    { "Graphics_Sound", "M2SkinningFast", &Settings::OptM2SkinningFast },
    { "Graphics_Sound", "M2Skinning40BFast", &Settings::OptM2Skinning40BFast },
    { "Graphics_Sound", "DistanceFast", &Settings::OptDistanceFast },
    { "Graphics_Sound", "TransformDirectionFast", &Settings::OptTransformDirectionFast },
    { "Graphics_Sound", "M2BoneBlendFast", &Settings::OptM2BoneBlendFast },
    { "Graphics_Sound", "TrigApproxFast", &Settings::OptTrigApproxFast },
    { "Graphics_Sound", "GxBlitFast", &Settings::OptGxBlitFast },
    { "Graphics_Sound", "InsideFrustumFast", &Settings::OptInsideFrustumFast },
    { "Graphics_Sound", "AaBoxOpsFast", &Settings::OptAaBoxOpsFast },
    { "Graphics_Sound", "M2LightingMatchFast", &Settings::OptM2LightingMatchFast },
    { "Graphics_Sound", "CameraNearestCornerFast", &Settings::OptCameraNearestCornerFast },
    { "Graphics_Sound", "MatrixDeterminantFast", &Settings::OptMatrixDeterminantFast },
    { "Graphics_Sound", "RectOpsFast", &Settings::OptRectOpsFast },
    { "Graphics_Sound", "AaSphereOpsFast", &Settings::OptAaSphereOpsFast },
    { "Graphics_Sound", "VectorRayOpsFast", &Settings::OptVectorRayOpsFast },
    { "Graphics_Sound", "Mat33QuatOpsFast", &Settings::OptMat33QuatOpsFast },
    { "Graphics_Sound", "AaBoxMultiOpsFast", &Settings::OptAaBoxMultiOpsFast },
    { "Graphics_Sound", "Mat44AffineOpsFast", &Settings::OptMat44AffineOpsFast },
    { "Graphics_Sound", "TerrainChunkIntersectFast", &Settings::OptTerrainChunkIntersectFast },
    { "Graphics_Sound", "CollisionClipVertsBox", &Settings::OptCollisionClipVertsBox },
    { "Graphics_Sound", "TerrainAlphaUnpackFast", &Settings::OptTerrainAlphaUnpackFast },
    { "Graphics_Sound", "SplineCatmullRomFast", &Settings::OptSplineCatmullRomFast },
    { "Graphics_Sound", "UIFontRenderFast", &Settings::OptUIFontRenderFast },
    { "Combat_Net", "ScriptEventsFast", &Settings::OptScriptEventsFast },
    { "Graphics_Sound", "GxStateSyncFast", &Settings::OptGxStateSyncFast },
    { "Graphics_Sound", "CollisionBspRejectFast", &Settings::OptCollisionBspRejectFast },
    { "Graphics_Sound", "M2SkinningSse2Fast", &Settings::OptM2SkinningSse2Fast },
    { "Graphics_Sound", "AnimLodFast", &Settings::OptAnimLodFast },
    { "UI_Lua", "UIFrameCullFast", &Settings::OptUIFrameCullFast },
    { "Graphics_Sound", "TextureStreamFast", &Settings::OptTextureStreamFast },
    { "General", "HeapSizeFast", &Settings::OptHeapSizeFast },
    { "Combat_Net", "MpqInflateFast", &Settings::OptMpqInflateFast },
    { "General", "AsyncPollFast", &Settings::OptAsyncPollFast },
};


static const int kBoolSettingCount = (int)(sizeof(kBoolSettings) / sizeof(kBoolSettings[0]));

    static void ReportDuplicateKeys(const char* path);

    void DumpToLog() {
        Log("[Config] Read from: %s", g_loadedFrom.empty() ? "(none)" : g_loadedFrom.c_str());
        if (g_migrationNote) Log("[Config]   (%s)", g_migrationNote);

        // This used to print the ini file and call it "Effective contents". It was
        // neither effective nor complete: a setting the launcher never wrote is
        // absent from the file, so it silently took its compiled default and left
        // no trace in the log at all. Four tester logs were read on the assumption
        // that a key's absence meant the feature was not in play, when it actually
        // meant the feature was running on a default nobody had chosen.
        // SavedVarsPretoken - which by itself gates the whole Win32 file-hook suite
        // and the CDataStore batcher - was invisible in every one of them.
        //
        // So report the resolved value of every setting and say where it came from.
        // Present-and-on, present-and-off, and absent-so-defaulted are three
        // different states, and the log has to keep them apart.
        const char* path = g_loadedFrom.c_str();
        bool haveFile = !g_loadedFrom.empty() &&
                        GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
        if (!haveFile) {
            Log("[Config] No ini file was read - every value below is a default.");
        }

        Log("[Config] Resolved settings (%d); \"default\" means absent from the file:",
            kBoolSettingCount);

        int fromFile = 0, defaulted = 0;
        for (int i = 0; i < kBoolSettingCount; i++) {
            const BoolSetting& e = kBoolSettings[i];
            bool value = g_settings.*(e.field);

            // Asking twice with opposite defaults is how absence is detected: a key
            // that is present returns its own value both times.
            bool present = false;
            if (haveFile) {
                present = GetPrivateProfileIntA(e.section, e.key, 0, path) ==
                          GetPrivateProfileIntA(e.section, e.key, 1, path);
            }
            if (present) fromFile++; else defaulted++;

            Log("[Config]   [%s] %s=%d%s", e.section, e.key, value ? 1 : 0,
                present ? "" : "   (default - not in file)");
        }

        Log("[Config]   [General] SleepPrecisionValue=%d", g_settings.SleepPrecisionValue);
        Log("[Config]   [Graphics_Sound] TextureStreamBudgetMB=%u", g_settings.TextureStreamBudgetMB);
        Log("[Config]   [General] FlightRecorderKey=0x%02X", g_settings.FlightRecorderKey);
        Log("[Config]   [General] CameraReplayKey=0x%02X", g_settings.CameraReplayKey);
        Log("[Config]   [General] AbTestSubject='%s' every %d ms",
            g_settings.AbTestSubject, g_settings.AbTestPeriodMs);
        Log("[Config]   [General] LogFolder='%s'%s", g_settings.LogFolder,
            g_settings.LogFolder[0] ? "" : "   (default - Logs\\ and Crashes\\ beside the game)");
        Log("[Config]   [General] SessionLogsToKeep=%d", g_settings.SessionLogsToKeep);
        Log("[Config]   [General] HighPlacementMinKB=%d", g_settings.HighPlacementMinKB);
        Log("[Config] %d set in the file, %d left at defaults.", fromFile, defaulted);

        // The settings with no tickbox.
        //
        // Every one of these is read above and can be set, and none of them has
        // an entry in the launcher - so a tester who is asked to try one has no
        // way to find it, and until this session the launcher's Save deleted the
        // line if they wrote it by hand. Listing them is not an invitation to
        // turn them all on: they are off by default because several have frozen
        // or crashed a client, and the two that did are named.
        //
        // Kept in step by the release check that compares the launcher's
        // SettingItem list against the keys Config::Load reads. A name here that
        // has since gained a tickbox is wrong in the harmless direction; one
        // missing from here is the defect the check exists to catch.
        Log("[Config] Settings with no launcher entry, set by hand in the ini "
            "and now preserved when the launcher saves: AddonDispatcher, "
            "CrtMimalloc, MimallocLarge, "
            "NameplateMT, PacketOffload, RcuObjMgr, "
            "SavedVarsAsync, UnitAuraFast, VaArena, WorldStateCoalesce. "
            "MimallocLarge has a known heap crash; the rest are off because "
            "nothing has measured them, not because they are known bad.");

        if (haveFile) ReportDuplicateKeys(path);
    }

    // A key written twice in one section is not a hypothetical. A tester's ini
    // carried LuaGcManual=1 near the top of [UI_Lua] and LuaGcManual=0 at the
    // bottom, and spent a session believing the collector was on manual when
    // GetPrivateProfileInt had answered from the first one. Everything above
    // reports the resolved value correctly and still cannot show that, because
    // the losing line never reaches this code.
    //
    // Reads the file directly rather than through the profile API, which is what
    // hides the duplicate in the first place.
    static void ReportDuplicateKeys(const char* path) {
        FILE* f = nullptr;
        if (fopen_s(&f, path, "rb") != 0 || !f) return;

        struct Seen { std::string section; std::string key; int line; };
        std::vector<Seen> seen;
        std::string section;
        char buf[512];
        int lineNo = 0, reported = 0;

        while (fgets(buf, sizeof(buf), f)) {
            lineNo++;
            char* s = buf;
            while (*s == ' ' || *s == '\t') s++;
            if (*s == ';' || *s == '#' || *s == '\r' || *s == '\n' || *s == 0) continue;

            if (*s == '[') {
                char* end = strchr(s, ']');
                if (end) section.assign(s + 1, end - s - 1);
                continue;
            }

            char* eq = strchr(s, '=');
            if (!eq) continue;
            std::string key(s, eq - s);
            while (!key.empty() && (key.back() == ' ' || key.back() == '\t')) key.pop_back();
            if (key.empty()) continue;

            bool dup = false;
            for (size_t i = 0; i < seen.size(); i++) {
                if (seen[i].section == section && _stricmp(seen[i].key.c_str(), key.c_str()) == 0) {
                    if (reported == 0) {
                        Log("[Config] This file sets the same key more than once. Windows "
                            "answers with the first one it finds, so the later line does "
                            "nothing and a setting you believe you changed has not "
                            "changed:");
                    }
                    Log("[Config]   [%s] %s - line %d wins, line %d is ignored",
                        section.c_str(), key.c_str(), seen[i].line, lineNo);
                    reported++;
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                Seen e; e.section = section; e.key = key; e.line = lineNo;
                seen.push_back(e);
            }
        }
        fclose(f);
    }

    static bool FileExists(const std::string& p) {
        return GetFileAttributesA(p.c_str()) != INVALID_FILE_ATTRIBUTES;
    }

    static bool DirExists(const std::string& p) {
        DWORD a = GetFileAttributesA(p.c_str());
        return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
    }

    // The folder Wow.exe lives in, with a trailing separator.
    static std::string GameRoot() {
        char path[MAX_PATH];
        DWORD n = GetModuleFileNameA(NULL, path, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return std::string();
        std::string s(path);
        size_t lastSlash = s.find_last_of("\\/");
        return (lastSlash == std::string::npos) ? std::string()
                                                : s.substr(0, lastSlash + 1);
    }

    // Where wow_opt.ini lives, in the order the file is looked for:
    //
    //   1. WOW_OPT_CONFIG, so wow_loader can point each client of a multi-client
    //      setup at its own profile. Only honoured if the file is really there.
    //   2. WTF\wow_opt.ini, next to Config.wtf and the account folders.
    //   3. wow_opt.ini beside Wow.exe, which is where it has always lived.
    //
    // WTF is the folder people carry across when they replace a client, so a
    // config that lives there survives a reinstall and one in the root does not.
    // That is the reason for the move; tidiness on its own would not be worth it.
    //
    // Nothing is ever silently abandoned. An existing root config is copied into
    // WTF the first time this runs and the old file renamed to wow_opt.ini.moved,
    // because the alternative - looking in the new place, finding nothing and
    // writing a fresh default - would reset everyone's settings at once and read,
    // from the outside, exactly like features switching themselves off.
    static std::string ResolveIniPath() {
        char envPath[MAX_PATH];
        DWORD envLen = GetEnvironmentVariableA("WOW_OPT_CONFIG", envPath, MAX_PATH);
        if (envLen > 0 && envLen < MAX_PATH && FileExists(envPath)) {
            return std::string(envPath);
        }

        std::string root = GameRoot();
        if (root.empty()) return "wow_opt.ini";

        std::string wtfDir  = root + "WTF";
        std::string wtfPath = wtfDir + "\\wow_opt.ini";
        std::string rootPath = root + "wow_opt.ini";

        if (FileExists(wtfPath)) return wtfPath;

        if (FileExists(rootPath)) {
            // Migrate, but only when there is a WTF folder to migrate into and
            // the copy actually succeeds. If either fails, keep using the file
            // where it already is rather than losing the player's settings.
            if (DirExists(wtfDir) && CopyFileA(rootPath.c_str(), wtfPath.c_str(), TRUE)) {
                std::string moved = rootPath + ".moved";
                DeleteFileA(moved.c_str());
                if (!MoveFileA(rootPath.c_str(), moved.c_str())) {
                    // Could not rename the original. Two files that both look
                    // live is worse than not moving at all, so undo the copy.
                    DeleteFileA(wtfPath.c_str());
                    return rootPath;
                }
                // Not Log() - Load() runs before LogOpen(), so anything printed
                // from here goes nowhere. DumpToLog reports it once logging is up,
                // which is the same reason g_loadedFrom exists.
                g_migrationNote = "moved here from the game folder on this run; "
                                  "the old copy is now wow_opt.ini.moved";
                return wtfPath;
            }
            return rootPath;
        }

        // Nothing anywhere: create it in WTF when that folder exists, otherwise
        // fall back to the root so a client without a WTF folder still works.
        return DirExists(wtfDir) ? wtfPath : rootPath;
    }

    void Load() {
        std::string iniPath = ResolveIniPath();

        // Check if the file exists, if not, write the default template
        DWORD attribs = GetFileAttributesA(iniPath.c_str());
        if (attribs == INVALID_FILE_ATTRIBUTES) {
            // Write default ini template with safe defaults (mostly 0 except core/stable guards)
            // General
            WritePrivateProfileStringA("General", "SleepPrecision", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "SleepPrecisionValue", "8", iniPath.c_str());
            WritePrivateProfileStringA("General", "SessionLogs", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaStackFast", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "QualityGovernor", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "SessionLogsToKeep", "10", iniPath.c_str());
            WritePrivateProfileStringA("General", "MemoryPressure", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "HeapCompactor", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "DefragLf", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "VulkanDXVK", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "TimingFix", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "CvarNullGuard", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "DeviceCbGuard", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "WowPerfHooks", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "WowExtendedHooks", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "LockTuning", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "AsyncMpqIo", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "ThreadIdCache", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "PriorityGuard", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaVmOpt", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaGcManual", "1", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "D3d9StateManager", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LayoutRelinkFast", "1", iniPath.c_str());
            WritePrivateProfileStringA("General", "FrameLimiter", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "ObjVisCache", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "DbcPreload", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "OomGovernor", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "HardwareCursor", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "SamplingProfiler", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "MimallocLarge", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "VaArena", "0", iniPath.c_str());  // EXPERIMENTAL, opt-in
            WritePrivateProfileStringA("General", "CompatMode", "0", iniPath.c_str());  // set 1 on VMs/HyperV if the game can't connect


            // UI & Lua
            WritePrivateProfileStringA("UI_Lua", "UIFrameBatch", "0", iniPath.c_str());  // #36: artifacting/flicker — off by default
            WritePrivateProfileStringA("UI_Lua", "AddonDispatcher", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "UIFrameAccessorFast", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "FontMetricsFast", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "ModuleHandleCache", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "FrameScriptDispatch", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaNumConvFast", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaOpcache", "0", iniPath.c_str());  // #37: slow loads + Lua errors — off by default
            WritePrivateProfileStringA("UI_Lua", "LuaOpcacheTables", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaOpcacheStrings", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaOpcacheWrites", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaOpcacheReads", "1", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaGcCoalesce", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaJIT", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "LuaGetTimeFast", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "AsyncTexLoader", "0", iniPath.c_str());
            WritePrivateProfileStringA("UI_Lua", "RcuObjMgr", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "MipBiasGovernor", "0", iniPath.c_str());

            // Combat & Network
            WritePrivateProfileStringA("Combat_Net", "CombatLogLeakFix", "1", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "CombatLogParser", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "CombatLogIncremental", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "EventCoalescer", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "NetAddonCoalescer", "1", iniPath.c_str());  // Addon message frame-boundary coalescing & deduplication
            WritePrivateProfileStringA("Combat_Net", "SavedVarsSerializer", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "SavedVarsAsync", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "SavedVarsPretoken", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "UnitAuraFast", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "NetworkGuidSse2", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "PacketOffload", "0", iniPath.c_str());
            WritePrivateProfileStringA("Combat_Net", "NameplateMT", "0", iniPath.c_str());

            // Graphics & Sound
            WritePrivateProfileStringA("Graphics_Sound", "StrStrSse2", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "StrCatFast", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "SoundMixerOpt", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "AudioDecodeMt", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "DbcLookupCache", "0", iniPath.c_str());  // #35: crash while loading — off by default
            WritePrivateProfileStringA("Graphics_Sound", "WorldStateCoalesce", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "D3d9RenderThread", "0", iniPath.c_str());

            // 10 new features defaults
            WritePrivateProfileStringA("Combat_Net", "CombatLogFilter", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "SoundVolumeLimit", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "TerrainHeightCache", "0", iniPath.c_str());

            WritePrivateProfileStringA("Graphics_Sound", "TextureUnloadDelay", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "M2MatrixSimd", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "SimdMatrixTransform", "0", iniPath.c_str());
            WritePrivateProfileStringA("Graphics_Sound", "SpellEffectCulling", "0", iniPath.c_str());
            WritePrivateProfileStringA("General", "CrtMimalloc", "0", iniPath.c_str());
        }

        // Read all settings
        // General
        g_settings.OptSleepPrecision      = GetPrivateProfileIntA("General", "SleepPrecision", 1, iniPath.c_str()) != 0;
        // Defaults on, because it already ran for everyone with no switch at
        // all. A new key defaulting off would take a running feature away
        // from every user who never wrote it, which is the 3.18.1 regression.
        g_settings.OptTimerResolution     = GetPrivateProfileIntA("General", "TimerResolution", 1, iniPath.c_str()) != 0;
        g_settings.SleepPrecisionValue    = GetPrivateProfileIntA("General", "SleepPrecisionValue", 8, iniPath.c_str());
        g_settings.OptSessionLogs         = GetPrivateProfileIntA("General", "SessionLogs", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaStackFast        = GetPrivateProfileIntA("UI_Lua", "LuaStackFast", 0, iniPath.c_str()) != 0;
        g_settings.OptQualityGovernor     = GetPrivateProfileIntA("Graphics_Sound", "QualityGovernor", 0, iniPath.c_str()) != 0;
        g_settings.SessionLogsToKeep      = GetPrivateProfileIntA("General", "SessionLogsToKeep", 10, iniPath.c_str());
        g_settings.OptMemoryPressure      = GetPrivateProfileIntA("General", "MemoryPressure", 1, iniPath.c_str()) != 0;
        g_settings.OptHeapOptimization    = GetPrivateProfileIntA("General", "HeapOptimization", 1, iniPath.c_str()) != 0;
        g_settings.OptAsyncPollSpin       = GetPrivateProfileIntA("General", "AsyncPollSpin", 0, iniPath.c_str()) != 0;
        g_settings.OptFastExit            = GetPrivateProfileIntA("General", "FastExit", 0, iniPath.c_str()) != 0;
        g_settings.OptFastTimerCalibration = GetPrivateProfileIntA("General", "FastTimerCalibration", 0, iniPath.c_str()) != 0;
        g_settings.OptFastNetworkInit     = GetPrivateProfileIntA("General", "FastNetworkInit", 0, iniPath.c_str()) != 0;
        g_settings.OptExtraReaderThread   = GetPrivateProfileIntA("General", "ExtraReaderThread", 1, iniPath.c_str()) != 0;
        g_settings.OptExtraReaderThird    = GetPrivateProfileIntA("General", "ExtraReaderThird", 0, iniPath.c_str()) != 0;
        g_settings.OptExtraReaderFourth   = GetPrivateProfileIntA("General", "ExtraReaderFourth", 0, iniPath.c_str()) != 0;
        g_settings.OptLoadingFrameCap     = GetPrivateProfileIntA("General", "LoadingFrameCap", 0, iniPath.c_str()) != 0;
        g_settings.OptNoWebProxy          = GetPrivateProfileIntA("General", "NoWebProxy", 0, iniPath.c_str()) != 0;
        g_settings.OptClientCodeAudit     = GetPrivateProfileIntA("General", "ClientCodeAudit", 1, iniPath.c_str()) != 0;
        g_settings.OptFileAttrCensus      = GetPrivateProfileIntA("General", "FileAttrCensus", 1, iniPath.c_str()) != 0;
        g_settings.OptLoadingCollectSkip  = GetPrivateProfileIntA("UI_Lua", "LoadingCollectSkip", 0, iniPath.c_str()) != 0;
        g_settings.OptHeapCompactor       = GetPrivateProfileIntA("General", "HeapCompactor", 1, iniPath.c_str()) != 0;
        g_settings.OptDefragLf            = GetPrivateProfileIntA("General", "DefragLf", 0, iniPath.c_str()) != 0;
        g_settings.OptVulkanDXVK          = GetPrivateProfileIntA("General", "VulkanDXVK", 0, iniPath.c_str()) != 0;
        g_settings.OptTimingFix           = GetPrivateProfileIntA("General", "TimingFix", 0, iniPath.c_str()) != 0;
        g_settings.OptCvarNullGuard       = GetPrivateProfileIntA("General", "CvarNullGuard", 1, iniPath.c_str()) != 0;
        g_settings.OptDeviceCbGuard       = GetPrivateProfileIntA("General", "DeviceCbGuard", 1, iniPath.c_str()) != 0;
        g_settings.OptWowPerfHooks       = GetPrivateProfileIntA("General", "WowPerfHooks", 1, iniPath.c_str()) != 0;
        g_settings.OptWowExtendedHooks   = GetPrivateProfileIntA("General", "WowExtendedHooks", 1, iniPath.c_str()) != 0;
        g_settings.OptLockTuning         = GetPrivateProfileIntA("General", "LockTuning", 1, iniPath.c_str()) != 0;
        g_settings.OptLockTuningInitHook = GetPrivateProfileIntA("General", "LockTuningInitHook", 0, iniPath.c_str()) != 0;
        g_settings.OptSystemHooksClientOnly = GetPrivateProfileIntA("General", "SystemHooksClientOnly", 1, iniPath.c_str()) != 0;
        g_settings.OptAsyncMpqIo         = GetPrivateProfileIntA("General", "AsyncMpqIo", 1, iniPath.c_str()) != 0;
        g_settings.OptThreadIdCache      = GetPrivateProfileIntA("General", "ThreadIdCache", 1, iniPath.c_str()) != 0;
        g_settings.OptPriorityGuard      = GetPrivateProfileIntA("General", "PriorityGuard", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaVmOpt           = GetPrivateProfileIntA("UI_Lua", "LuaVmOpt", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaGcManual        = GetPrivateProfileIntA("UI_Lua", "LuaGcManual", 1, iniPath.c_str()) != 0;
        g_settings.OptD3d9StateManager    = GetPrivateProfileIntA("Graphics_Sound", "D3d9StateManager", 1, iniPath.c_str()) != 0;
        g_settings.OptLayoutRelinkFast    = GetPrivateProfileIntA("UI_Lua", "LayoutRelinkFast", 1, iniPath.c_str()) != 0;
        g_settings.OptTimingCvarPin       = GetPrivateProfileIntA("General", "TimingCvarPin", 1, iniPath.c_str()) != 0;
        g_settings.OptFrameLimiter        = GetPrivateProfileIntA("General", "FrameLimiter", 0, iniPath.c_str()) != 0;
        g_settings.OptObjVisCache         = GetPrivateProfileIntA("General", "ObjVisCache", 0, iniPath.c_str()) != 0;
        g_settings.OptOomGovernor         = GetPrivateProfileIntA("General", "OomGovernor", 0, iniPath.c_str()) != 0;
        g_settings.OptHardwareCursor      = GetPrivateProfileIntA("General", "HardwareCursor", 0, iniPath.c_str()) != 0;
        g_settings.OptSamplingProfiler    = GetPrivateProfileIntA("General", "SamplingProfiler", 0, iniPath.c_str()) != 0;
        g_settings.OptMimallocLarge       = GetPrivateProfileIntA("General", "MimallocLarge", 0, iniPath.c_str()) != 0;
        g_settings.OptVaArena             = GetPrivateProfileIntA("General", "VaArena", 0, iniPath.c_str()) != 0;
        g_settings.OptCompatMode          = GetPrivateProfileIntA("General", "CompatMode", 0, iniPath.c_str()) != 0;
        g_settings.OptNoClientPatches     = GetPrivateProfileIntA("General", "NoClientPatches", 0, iniPath.c_str()) != 0;
        g_settings.OptFlightRecorder      = GetPrivateProfileIntA("General", "FlightRecorder", 1, iniPath.c_str()) != 0;
        g_settings.OptAbTest              = GetPrivateProfileIntA("General", "AbTest", 0, iniPath.c_str()) != 0;
        // Inheriting DefragLf when absent. A new key defaulting to zero would
        // silently remove a running feature from everyone who never wrote it,
        // which is exactly the 3.18.1 regression.
        {
            const int inherit = g_settings.OptDefragLf ? 1 : 0;
            g_settings.OptAsyncWorkerPool = GetPrivateProfileIntA("General", "AsyncWorkerPool", inherit, iniPath.c_str()) != 0;
            g_settings.OptThreadAffinity  = GetPrivateProfileIntA("General", "ThreadAffinity", inherit, iniPath.c_str()) != 0;
        }
        g_settings.AbTestPeriodMs         = GetPrivateProfileIntA("General", "AbTestPeriodMs", 20000, iniPath.c_str());
        GetPrivateProfileStringA("General", "AbTestSubject", "",
                                 g_settings.AbTestSubject,
                                 sizeof(g_settings.AbTestSubject), iniPath.c_str());
        GetPrivateProfileStringA("General", "LogFolder", "",
                                 g_settings.LogFolder,
                                 sizeof(g_settings.LogFolder), iniPath.c_str());
        {
            // So "<folder>\wow_optimize.log" never doubles the separator - the
            // launcher's folder browser never leaves one, but a hand-edited ini
            // can.
            size_t len = strlen(g_settings.LogFolder);
            while (len > 0 && (g_settings.LogFolder[len - 1] == '\\' || g_settings.LogFolder[len - 1] == '/'))
                g_settings.LogFolder[--len] = '\0';
        }
        // 0x91 is Scroll Lock. The client binds no action to it, and a key
        // works on a loading screen and at character select, where no addon is
        // running and where two of the open defects appear.
        g_settings.FlightRecorderKey      = GetPrivateProfileIntA("General", "FlightRecorderKey", 0x91, iniPath.c_str());
        g_settings.OptCameraReplay        = GetPrivateProfileIntA("General", "CameraReplay", 0, iniPath.c_str()) != 0;
        g_settings.CameraReplayKey        = GetPrivateProfileIntA("General", "CameraReplayKey", 0x13, iniPath.c_str());
        if (g_settings.CameraReplayKey < 1 || g_settings.CameraReplayKey > 0xFE)
            g_settings.CameraReplayKey = 0x13;
        // HARD-DISABLED regardless of ini: in tester logs the arena was active
        // on machines with zero fragmentation (2GB+ largest free block), so it
        // used ~0.2MB of its 64MB and delivered no benefit - while still routing
        // EVERY process VirtualAlloc/VirtualFree through our global hook + lock.
        // It correlated with repeated 10-14s main-thread freezes and an
        // exit-time crash, and it is unproven. Keep the (corrected) code for a
        // future, fragmentation-gated retry, but do not activate it now.
        g_settings.OptVaArena = false;


        // UI & Lua
        g_settings.OptUIFrameBatch        = GetPrivateProfileIntA("UI_Lua", "UIFrameBatch", 0, iniPath.c_str()) != 0;
        g_settings.OptAddonDispatcher     = GetPrivateProfileIntA("UI_Lua", "AddonDispatcher", 0, iniPath.c_str()) != 0;
        g_settings.OptUIFrameAccessorFast = GetPrivateProfileIntA("UI_Lua", "UIFrameAccessorFast", 0, iniPath.c_str()) != 0;
        g_settings.OptFontMetricsFast     = GetPrivateProfileIntA("UI_Lua", "FontMetricsFast", 0, iniPath.c_str()) != 0;
        g_settings.OptModuleHandleCache   = GetPrivateProfileIntA("UI_Lua", "ModuleHandleCache", 0, iniPath.c_str()) != 0;
        g_settings.OptFrameScriptDispatch = GetPrivateProfileIntA("UI_Lua", "FrameScriptDispatch", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaNumConvFast      = GetPrivateProfileIntA("UI_Lua", "LuaNumConvFast", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaOpcache          = GetPrivateProfileIntA("UI_Lua", "LuaOpcache", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaOpcacheTables   = GetPrivateProfileIntA("UI_Lua", "LuaOpcacheTables", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaOpcacheStrings  = GetPrivateProfileIntA("UI_Lua", "LuaOpcacheStrings", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaOpcacheWrites   = GetPrivateProfileIntA("UI_Lua", "LuaOpcacheWrites", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaOpcacheReads    = GetPrivateProfileIntA("UI_Lua", "LuaOpcacheReads", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaGcCoalesce       = GetPrivateProfileIntA("UI_Lua", "LuaGcCoalesce", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaGetTimeFast      = GetPrivateProfileIntA("UI_Lua", "LuaGetTimeFast", 0, iniPath.c_str()) != 0;
        g_settings.OptAsyncTexLoader      = GetPrivateProfileIntA("Graphics_Sound", "AsyncTexLoader", 0, iniPath.c_str()) != 0;
        g_settings.OptRcuObjMgr           = GetPrivateProfileIntA("UI_Lua", "RcuObjMgr", 0, iniPath.c_str()) != 0;
        g_settings.OptObjMgrEnumFast      = GetPrivateProfileIntA("UI_Lua", "ObjMgrEnumFast", 1, iniPath.c_str()) != 0;
        g_settings.OptFreezeCatcher       = GetPrivateProfileIntA("General", "FreezeCatcher", 1, iniPath.c_str()) != 0;
        g_settings.OptMpqOpenCensus       = GetPrivateProfileIntA("General", "MpqOpenCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptMpqNegativeCache    = GetPrivateProfileIntA("General", "MpqNegativeCache", 0, iniPath.c_str()) != 0;
        g_settings.OptMipBiasGovernor     = GetPrivateProfileIntA("Graphics_Sound", "MipBiasGovernor", 0, iniPath.c_str()) != 0;

        // Combat & Network
        g_settings.OptCombatLogLeakFix    = GetPrivateProfileIntA("Combat_Net", "CombatLogLeakFix", 1, iniPath.c_str()) != 0;
        g_settings.OptCombatLogParser     = GetPrivateProfileIntA("Combat_Net", "CombatLogParser", 0, iniPath.c_str()) != 0;
        g_settings.OptCombatLogIncremental = GetPrivateProfileIntA("Combat_Net", "CombatLogIncremental", 0, iniPath.c_str()) != 0;
        g_settings.OptEventCoalescer      = GetPrivateProfileIntA("Combat_Net", "EventCoalescer", 0, iniPath.c_str()) != 0;
        g_settings.OptNetAddonCoalescer   = GetPrivateProfileIntA("Combat_Net", "NetAddonCoalescer", 1, iniPath.c_str()) != 0;
        // Back to 0. Both modules are inert - see the notes in config.h - so a 1
        // here only makes the config dump read as though something is running.
        g_settings.OptSavedVarsAsync      = GetPrivateProfileIntA("Combat_Net", "SavedVarsAsync", 0, iniPath.c_str()) != 0;
        g_settings.OptSavedVarsPretoken   = GetPrivateProfileIntA("Combat_Net", "SavedVarsPretoken", 0, iniPath.c_str()) != 0;
        g_settings.OptUnitAuraFast        = GetPrivateProfileIntA("Combat_Net", "UnitAuraFast", 0, iniPath.c_str()) != 0;
        g_settings.OptNetworkGuidSse2     = GetPrivateProfileIntA("Combat_Net", "NetworkGuidSse2", 0, iniPath.c_str()) != 0;
        g_settings.OptApiCache   = GetPrivateProfileIntA("Combat_Net", "ApiCache", 1, iniPath.c_str()) != 0;
        g_settings.OptGuidLookupCache   = GetPrivateProfileIntA("Combat_Net", "GuidLookupCache", 0, iniPath.c_str()) != 0;
        g_settings.OptPacketOffload       = GetPrivateProfileIntA("Combat_Net", "PacketOffload", 0, iniPath.c_str()) != 0;
        g_settings.OptNameplateMT         = GetPrivateProfileIntA("Combat_Net", "NameplateMT", 0, iniPath.c_str()) != 0;

        // Graphics & Sound
        g_settings.OptFastMemsetOpt       = GetPrivateProfileIntA("Graphics_Sound", "FastMemsetOpt", 0, iniPath.c_str()) != 0;
        g_settings.OptFastStrnicmpOpt     = GetPrivateProfileIntA("UI_Lua", "FastStrnicmpOpt", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaSNewLstrFast     = GetPrivateProfileIntA("UI_Lua", "LuaSNewLstrFast", 1, iniPath.c_str()) != 0;
        g_settings.OptStrStrSse2          = GetPrivateProfileIntA("Graphics_Sound", "StrStrSse2", 0, iniPath.c_str()) != 0;
        // Inherits StrStrSse2 when absent, and must be read AFTER it - placed
        // earlier in this function it would have inherited the struct
        // initialiser rather than the value in the file, which is the same
        // defect this key exists to fix.
        g_settings.OptSimdGeometry        = GetPrivateProfileIntA("Graphics_Sound", "SimdGeometry",
                                                g_settings.OptStrStrSse2 ? 1 : 0, iniPath.c_str()) != 0;
        g_settings.OptStrCatFast          = GetPrivateProfileIntA("Graphics_Sound", "StrCatFast", 0, iniPath.c_str()) != 0;
        g_settings.OptSoundMixerOpt       = GetPrivateProfileIntA("Graphics_Sound", "SoundMixerOpt", 0, iniPath.c_str()) != 0;
        g_settings.OptAudioDecodeMt       = GetPrivateProfileIntA("Graphics_Sound", "AudioDecodeMt", 0, iniPath.c_str()) != 0;
        g_settings.OptDbcLookupCache      = GetPrivateProfileIntA("Graphics_Sound", "DbcLookupCache", 0, iniPath.c_str()) != 0;
        // Inherits DbcLookupCache when absent, which is exactly what these
        // hooks were gated on before they had a switch of their own. An
        // existing wow_opt.ini therefore keeps the behaviour it had.
        g_settings.OptFileIoHooks         = GetPrivateProfileIntA("General", "FileIoHooks", g_settings.OptDbcLookupCache ? 1 : 0, iniPath.c_str()) != 0;
        g_settings.OptLuaTypeFast         = GetPrivateProfileIntA("UI_Lua", "LuaTypeFast", g_settings.OptDbcLookupCache ? 1 : 0, iniPath.c_str()) != 0;
        // Deliberately not inheriting FileIoHooks. See config.h: this one has
        // never executed, so defaulting it off takes nothing away from anyone.
        g_settings.OptTerrainPrefetch     = GetPrivateProfileIntA("General", "TerrainPrefetch", 0, iniPath.c_str()) != 0;
        g_settings.OptTickListPrefetch    = GetPrivateProfileIntA("Graphics_Sound", "TickListPrefetch", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaGcStockPace      = GetPrivateProfileIntA("UI_Lua", "LuaGcStockPace", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaGcPace           = GetPrivateProfileIntA("UI_Lua", "LuaGcPace", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaTableCensus      = GetPrivateProfileIntA("UI_Lua", "LuaTableCensus", 0, iniPath.c_str()) != 0;
        // Inherit UIFrameBatch when absent, which is what these two were
        // gated on before they had switches of their own.
        g_settings.OptUiScriptHandlerCache = GetPrivateProfileIntA("UI_Lua", "UiScriptHandlerCache", g_settings.OptUIFrameBatch ? 1 : 0, iniPath.c_str()) != 0;
        g_settings.OptUnitApiFastPath      = GetPrivateProfileIntA("UI_Lua", "UnitApiFastPath", g_settings.OptUIFrameBatch ? 1 : 0, iniPath.c_str()) != 0;
        // Same inheritance rule as FileIoHooks: each takes the switch it used to
        // hang off as its default, so an existing wow_opt.ini keeps behaving the
        // way it did until its owner writes the new key.
        g_settings.OptWin32ApiCaches      = GetPrivateProfileIntA("General", "Win32ApiCaches", g_settings.OptTimingFix ? 1 : 0, iniPath.c_str()) != 0;
        g_settings.OptDebugApiHooks       = GetPrivateProfileIntA("General", "DebugApiHooks", g_settings.OptCvarNullGuard ? 1 : 0, iniPath.c_str()) != 0;
        g_settings.OptLockSpinHooks       = GetPrivateProfileIntA("General", "LockSpinHooks", g_settings.OptDefragLf ? 1 : 0, iniPath.c_str()) != 0;
        // There is nothing to charge samples to without the sampler running.
        g_settings.OptLuaAddonProfile     = GetPrivateProfileIntA("UI_Lua", "LuaAddonProfile", g_settings.OptSamplingProfiler ? 1 : 0, iniPath.c_str()) != 0;
        g_settings.OptCpuTopology         = GetPrivateProfileIntA("General", "CpuTopology", 1, iniPath.c_str()) != 0;
        g_settings.OptPinMainThread       = GetPrivateProfileIntA("General", "PinMainThread", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaMemPoolFast      = GetPrivateProfileIntA("UI_Lua", "LuaMemPoolFast", 0, iniPath.c_str()) != 0;
        g_settings.OptVertexFmtInline     = GetPrivateProfileIntA("Graphics_Sound", "VertexFmtInline", 0, iniPath.c_str()) != 0;
        g_settings.OptObjMgrFindFast      = GetPrivateProfileIntA("General", "ObjMgrFindFast", 1, iniPath.c_str()) != 0;
        g_settings.OptQuatLerpSse2        = GetPrivateProfileIntA("Graphics_Sound", "QuatLerpSse2", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaProtoCache       = GetPrivateProfileIntA("UI_Lua", "LuaProtoCache", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaVmFast           = GetPrivateProfileIntA("UI_Lua", "LuaVmFast", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaBytecodeStore    = GetPrivateProfileIntA("UI_Lua", "LuaBytecodeStore", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaThisFast         = GetPrivateProfileIntA("UI_Lua", "LuaThisFast", 1, iniPath.c_str()) != 0;
        g_settings.OptAnimLod             = GetPrivateProfileIntA("Graphics_Sound", "AnimLod", 0, iniPath.c_str()) != 0;
        g_settings.OptCollisionOutcode    = GetPrivateProfileIntA("Graphics_Sound", "CollisionOutcode", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionModelCache = GetPrivateProfileIntA("Graphics_Sound", "CollisionModelCache", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionRayOutcode = GetPrivateProfileIntA("Graphics_Sound", "CollisionRayOutcode", 1, iniPath.c_str()) != 0;
        g_settings.OptRayTriangleSse2     = GetPrivateProfileIntA("Graphics_Sound", "RayTriangleSse2", 1, iniPath.c_str()) != 0;
        g_settings.OptOccluderSphere      = GetPrivateProfileIntA("Graphics_Sound", "OccluderSphere", 1, iniPath.c_str()) != 0;
        g_settings.OptM2AnimFindKey       = GetPrivateProfileIntA("Graphics_Sound", "M2AnimFindKey", 1, iniPath.c_str()) != 0;
        g_settings.OptBoneMatrixUpload    = GetPrivateProfileIntA("Graphics_Sound", "BoneMatrixUpload", 1, iniPath.c_str()) != 0;
        g_settings.OptUiBatchFill         = GetPrivateProfileIntA("Graphics_Sound", "UiBatchFill", 1, iniPath.c_str()) != 0;
        g_settings.OptParticleFill        = GetPrivateProfileIntA("Graphics_Sound", "ParticleFill", 1, iniPath.c_str()) != 0;
        g_settings.OptMimallocHighArena   = GetPrivateProfileIntA("General", "MimallocHighArena", 0, iniPath.c_str()) != 0;
        g_settings.OptClientWriteBatch    = GetPrivateProfileIntA("General", "ClientWriteBatch", 1, iniPath.c_str()) != 0;
        g_settings.MimallocHighArenaMB    = GetPrivateProfileIntA("General", "MimallocHighArenaMB", 256, iniPath.c_str());
        if (g_settings.MimallocHighArenaMB < 8)    g_settings.MimallocHighArenaMB = 8;
        if (g_settings.MimallocHighArenaMB > 1024) g_settings.MimallocHighArenaMB = 1024;
        // 1024 was the old default and it was also, by coincidence, exactly
        // what the module's own half-of-the-high-region rule allowed, so both
        // limits landed on the same number and the allocator hit it early. A
        // field session had it at "ceiling 1023 MB" against 1552 MB committed.
        // The fraction rule in mimalloc_high_arena.cpp is the real limit now;
        // this is the manual override above it.
        g_settings.MimallocHighArenaMaxMB = GetPrivateProfileIntA("General", "MimallocHighArenaMaxMB", 2048, iniPath.c_str());
        if (g_settings.MimallocHighArenaMaxMB < g_settings.MimallocHighArenaMB)
            g_settings.MimallocHighArenaMaxMB = g_settings.MimallocHighArenaMB;
        if (g_settings.MimallocHighArenaMaxMB > 2048) g_settings.MimallocHighArenaMaxMB = 2048;
        g_settings.OptVaCensus             = GetPrivateProfileIntA("General", "VaCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptAllocTagCensus       = GetPrivateProfileIntA("General", "AllocTagCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptHighPlacementModules = GetPrivateProfileIntA("General", "HighPlacementModules", 0, iniPath.c_str()) != 0;
        g_settings.OptHighPlacementClient  = GetPrivateProfileIntA("General", "HighPlacementClient", 0, iniPath.c_str()) != 0;
        g_settings.OptHighPlacementHeapGrowth = GetPrivateProfileIntA("General", "HighPlacementHeapGrowth", 1, iniPath.c_str()) != 0;
        g_settings.HighPlacementMinKB      = GetPrivateProfileIntA("General", "HighPlacementMinKB", 1024, iniPath.c_str());
        g_settings.OptProcessTopDown       = GetPrivateProfileIntA("General", "ProcessTopDown", 1, iniPath.c_str()) != 0;
        g_settings.ProcessTopDownBelowMB   = GetPrivateProfileIntA("General", "ProcessTopDownBelowMB", 1024, iniPath.c_str());
        if (g_settings.ProcessTopDownBelowMB < 64)   g_settings.ProcessTopDownBelowMB = 64;
        if (g_settings.ProcessTopDownBelowMB > 2048) g_settings.ProcessTopDownBelowMB = 2048;
        if (g_settings.HighPlacementMinKB < 64)    g_settings.HighPlacementMinKB = 64;
        if (g_settings.HighPlacementMinKB > 65536) g_settings.HighPlacementMinKB = 65536;
        g_settings.OptAabbOverlap         = GetPrivateProfileIntA("Graphics_Sound", "AabbOverlap", 0, iniPath.c_str()) != 0;
        g_settings.OptAngleNormalizeFast  = GetPrivateProfileIntA("SimdMath", "AngleNormalizeFast", 1, iniPath.c_str()) != 0;
        g_settings.OptRayBoundingBoxFast  = GetPrivateProfileIntA("SimdMath", "RayBoundingBoxFast", 1, iniPath.c_str()) != 0;
        g_settings.OptAabbTransform       = GetPrivateProfileIntA("Graphics_Sound", "AabbTransform", 1, iniPath.c_str()) != 0;
        g_settings.OptColorUnpack         = GetPrivateProfileIntA("Graphics_Sound", "ColorUnpack", 0, iniPath.c_str()) != 0;
        g_settings.OptAnimQuatUnpack      = GetPrivateProfileIntA("Graphics_Sound", "AnimQuatUnpack", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaPoolFast     = GetPrivateProfileIntA("UI_Lua", "LuaPoolFast", 1, iniPath.c_str()) != 0;
        g_settings.OptAnimVec3Track   = GetPrivateProfileIntA("Graphics_Sound", "AnimVec3Track", 1, iniPath.c_str()) != 0;
        g_settings.OptM2SortKey       = GetPrivateProfileIntA("Graphics_Sound", "M2SortKey", 0, iniPath.c_str()) != 0;
        g_settings.OptM2BatchSort     = GetPrivateProfileIntA("Graphics_Sound", "M2BatchSort", 1, iniPath.c_str()) != 0;
        g_settings.OptSMemSortFast    = GetPrivateProfileIntA("Graphics_Sound", "SMemSortFast", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionPolyClip = GetPrivateProfileIntA("Graphics_Sound", "CollisionPolyClip", 1, iniPath.c_str()) != 0;
        g_settings.OptSkyTextureReuse  = GetPrivateProfileIntA("Graphics_Sound", "SkyTextureReuse", 0, iniPath.c_str()) != 0;
        g_settings.OptWorldVisTraverse = GetPrivateProfileIntA("Graphics_Sound", "WorldVisTraverse", 0, iniPath.c_str()) != 0;
        g_settings.OptUIStrataOpt     = GetPrivateProfileIntA("UI_Lua", "UIStrataOpt", 0, iniPath.c_str()) != 0;
        g_settings.OptParticleTrackEval = GetPrivateProfileIntA("Graphics_Sound", "ParticleTrackEval", 1, iniPath.c_str()) != 0;
        g_settings.OptShaderConstDedup = GetPrivateProfileIntA("Graphics_Sound", "ShaderConstDedup", 0, iniPath.c_str()) != 0;
        g_settings.OptBatchColourConvert = GetPrivateProfileIntA("Graphics_Sound", "BatchColourConvert", 1, iniPath.c_str()) != 0;
        g_settings.OptFloorSplit      = GetPrivateProfileIntA("Graphics_Sound", "FloorSplit", 1, iniPath.c_str()) != 0;
        g_settings.OptSkyCloudTexels  = GetPrivateProfileIntA("Graphics_Sound", "SkyCloudTexels", 0, iniPath.c_str()) != 0;
        g_settings.OptFrustumAabb     = GetPrivateProfileIntA("Graphics_Sound", "FrustumAabb", 1, iniPath.c_str()) != 0;
        g_settings.OptSegmentAabb     = GetPrivateProfileIntA("Graphics_Sound", "SegmentAabb", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaHGetDispatch = GetPrivateProfileIntA("UI_Lua", "LuaHGetDispatch", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaChainCensus = GetPrivateProfileIntA("UI_Lua", "LuaChainCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptShadowCascadeHold = GetPrivateProfileIntA("Graphics_Sound", "ShadowCascadeHold", 0, iniPath.c_str()) != 0;
        g_settings.OptMatrixVectorSse2  = GetPrivateProfileIntA("Graphics_Sound", "MatrixVectorSse2", 0, iniPath.c_str()) != 0;
        g_settings.OptWorldStateCoalesce  = GetPrivateProfileIntA("Graphics_Sound", "WorldStateCoalesce", 0, iniPath.c_str()) != 0;
        g_settings.OptD3d9RenderThread    = GetPrivateProfileIntA("Graphics_Sound", "D3d9RenderThread", 0, iniPath.c_str()) != 0;
        // Skipping a SetRenderState that changes nothing has nothing to do with
        // running under a translation layer, so it has its own key. An absent key
        // inherits the pair it used to be gated on, which keeps an existing ini
        // behaving the same.
        g_settings.OptRenderStateDedup    = GetPrivateProfileIntA("Graphics_Sound", "RenderStateDedup",
                                              (g_settings.OptVulkanDXVK || g_settings.OptD3d9RenderThread) ? 1 : 0,
                                              iniPath.c_str()) != 0;
        // The first render thread was hard-disabled here: it queued calls onto a
        // device that was not created D3DCREATE_MULTITHREADED and did not put
        // resource creation, locks or Reset behind the queue. gx_render_thread
        // replaces it and creates the device MULTITHREADED itself, so the key is
        // read as written. It is still forced off under Wine/Rosetta and with
        // No Client Patches, which GxRT::Init checks.

        // Parse Features 21-30
        g_settings.OptCombatLogFilter    = GetPrivateProfileIntA("Combat_Net", "CombatLogFilter", 0, iniPath.c_str()) != 0;
        g_settings.OptSoundVolumeLimit   = GetPrivateProfileIntA("Graphics_Sound", "SoundVolumeLimit", 0, iniPath.c_str()) != 0;
        g_settings.OptTerrainHeightCache = GetPrivateProfileIntA("Graphics_Sound", "TerrainHeightCache", 0, iniPath.c_str()) != 0;

        // Parse Features 31-50
        g_settings.OptTextureUnloadDelay = GetPrivateProfileIntA("Graphics_Sound", "TextureUnloadDelay", 0, iniPath.c_str()) != 0;
        g_settings.OptM2MatrixSimd = GetPrivateProfileIntA("Graphics_Sound", "M2MatrixSimd", 0, iniPath.c_str()) != 0;
        g_settings.OptSimdMatrixTransform = GetPrivateProfileIntA("Graphics_Sound", "SimdMatrixTransform", 0, iniPath.c_str()) != 0;
        g_settings.OptSpellEffectCulling = GetPrivateProfileIntA("Graphics_Sound", "SpellEffectCulling", 0, iniPath.c_str()) != 0;
        g_settings.OptRenderNullGuard = GetPrivateProfileIntA("Graphics_Sound", "RenderNullGuard", 1, iniPath.c_str()) != 0;
        g_settings.OptStrncmpSse2 = GetPrivateProfileIntA("Graphics_Sound", "StrncmpSse2", 1, iniPath.c_str()) != 0;
        g_settings.OptAddonProfiler = GetPrivateProfileIntA("UI_Lua", "AddonProfiler", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaCompileCensus = GetPrivateProfileIntA("UI_Lua", "LuaCompileCensus", 1, iniPath.c_str()) != 0;
        g_settings.OptShadowStateProbe = GetPrivateProfileIntA("Graphics_Sound", "ShadowStateProbe", 0, iniPath.c_str()) != 0;
        g_settings.OptQuatNormalizeSse2 = GetPrivateProfileIntA("Graphics_Sound", "QuatNormalizeSse2", 1, iniPath.c_str()) != 0;
        g_settings.OptMatrixMultiplySse2 = GetPrivateProfileIntA("Graphics_Sound", "MatrixMultiplySse2", 1, iniPath.c_str()) != 0;
        g_settings.OptDrawCensus = GetPrivateProfileIntA("Graphics_Sound", "DrawCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptDrawMerge = GetPrivateProfileIntA("Graphics_Sound", "DrawMerge", 1, iniPath.c_str()) != 0;
        g_settings.OptM2MatrixSlotSse2 = GetPrivateProfileIntA("Graphics_Sound", "M2MatrixSlotSse2", 1, iniPath.c_str()) != 0;
        g_settings.OptM2BatchMatrixSse2 = GetPrivateProfileIntA("Graphics_Sound", "M2BatchMatrixSse2", 1, iniPath.c_str()) != 0;
        g_settings.OptAnimScalarTrack = GetPrivateProfileIntA("Graphics_Sound", "AnimScalarTrack", 1, iniPath.c_str()) != 0;
        g_settings.OptAnimSplineTrack = GetPrivateProfileIntA("Graphics_Sound", "AnimSplineTrack", 0, iniPath.c_str()) != 0;
        g_settings.OptM2AnimStride = GetPrivateProfileIntA("Graphics_Sound", "M2AnimStride", 0, iniPath.c_str()) != 0;
        g_settings.OptM2AnimReuse  = GetPrivateProfileIntA("Graphics_Sound", "M2AnimReuse", 0, iniPath.c_str()) != 0;
        g_settings.OptLuaAllocCensus = GetPrivateProfileIntA("UI_Lua", "LuaAllocCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptAnimCensus = GetPrivateProfileIntA("Graphics_Sound", "AnimCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptAnimTrackCensus = GetPrivateProfileIntA("Graphics_Sound", "AnimTrackCensus", 0, iniPath.c_str()) != 0;
        g_settings.OptHorizonOcclusionSse2 = GetPrivateProfileIntA("Graphics_Sound", "HorizonOcclusionSse2", 1, iniPath.c_str()) != 0;
        g_settings.OptNetDiag = GetPrivateProfileIntA("Combat_Net", "NetDiag", 1, iniPath.c_str()) != 0;
        g_settings.OptCrtFreeMsize = GetPrivateProfileIntA("General", "CrtFreeMsize", 1, iniPath.c_str()) != 0;
        g_settings.OptCrtAllocMsize = GetPrivateProfileIntA("General", "CrtAllocMsize", 1, iniPath.c_str()) != 0;
        g_settings.OptCrtMimalloc = GetPrivateProfileIntA("General", "CrtMimalloc", 0, iniPath.c_str()) != 0;

        // Previously Init'd unconditionally - now read from their launcher keys.
        // Default 1 preserves the old always-on behavior; they are now disableable.
        g_settings.OptMouseClipRelease     = GetPrivateProfileIntA("General", "MouseClipRelease", 0, iniPath.c_str()) != 0;
        g_settings.OptSavedVarsBackup      = GetPrivateProfileIntA("General", "SavedVarsBackup", 0, iniPath.c_str()) != 0;
        g_settings.OptSoundCoalescer       = GetPrivateProfileIntA("Graphics_Sound", "SoundCoalescer", 0, iniPath.c_str()) != 0;

        g_loadedFrom = iniPath;
        g_settings.OptVertexBufferPrealloc = GetPrivateProfileIntA("General", "VertexBufferPrealloc", 0, iniPath.c_str()) != 0;
        g_settings.OptCollisionRayVerts    = GetPrivateProfileIntA("Graphics_Sound", "CollisionRayVerts", 0, iniPath.c_str()) != 0;
        g_settings.OptFmodParamEq          = GetPrivateProfileIntA("Graphics_Sound", "FmodParamEq", 0, iniPath.c_str()) != 0;
        g_settings.OptUIRectSubdivide      = GetPrivateProfileIntA("UI_Lua", "UIRectSubdivide", 0, iniPath.c_str()) != 0;
        g_settings.OptSceneVisTraverse     = GetPrivateProfileIntA("Graphics_Sound", "SceneVisTraverse", 0, iniPath.c_str()) != 0;
        g_settings.OptParticlePhysics      = GetPrivateProfileIntA("Graphics_Sound", "ParticlePhysics", 0, iniPath.c_str()) != 0;
        g_settings.OptCollisionResetVisited = GetPrivateProfileIntA("Graphics_Sound", "CollisionResetVisited", 1, iniPath.c_str()) != 0;
        g_settings.OptUIStrataCompact      = GetPrivateProfileIntA("UI_Lua", "UIStrataCompact", 0, iniPath.c_str()) != 0;
        g_settings.OptDbcFastRle           = GetPrivateProfileIntA("General", "DbcFastRle", 0, iniPath.c_str()) != 0;
        g_settings.OptUIFrameRemove        = GetPrivateProfileIntA("UI_Lua", "UIFrameRemove", 0, iniPath.c_str()) != 0;
        g_settings.OptM2BatchCmpTransparent = GetPrivateProfileIntA("Graphics_Sound", "M2BatchCmpTransparent", 1, iniPath.c_str()) != 0;
        g_settings.OptM2BatchCmpSolid       = GetPrivateProfileIntA("Graphics_Sound", "M2BatchCmpSolid", 1, iniPath.c_str()) != 0;
        g_settings.OptParticleQuad         = GetPrivateProfileIntA("Graphics_Sound", "ParticleQuad", 0, iniPath.c_str()) != 0;
        g_settings.OptDetailDoodadVertices = GetPrivateProfileIntA("Graphics_Sound", "DetailDoodadVertices", 0, iniPath.c_str()) != 0;
        g_settings.OptM2ShadowBatchFast    = GetPrivateProfileIntA("Graphics_Sound", "M2ShadowBatchFast", 1, iniPath.c_str()) != 0;
        g_settings.OptParallelParticles    = GetPrivateProfileIntA("Graphics_Sound", "ParallelParticles", 1, iniPath.c_str()) != 0;
        g_settings.OptM2ParallelRoots      = GetPrivateProfileIntA("Graphics_Sound", "M2ParallelRoots", 1, iniPath.c_str()) != 0;
        g_settings.OptM2ParallelChildren   = GetPrivateProfileIntA("Graphics_Sound", "M2ParallelChildren", 1, iniPath.c_str()) != 0;
        g_settings.OptNameplateParallel    = GetPrivateProfileIntA("Graphics_Sound", "NameplateParallel", 1, iniPath.c_str()) != 0;
        g_settings.OptGrassParallel        = GetPrivateProfileIntA("Graphics_Sound", "GrassParallel", 0, iniPath.c_str()) != 0;
        g_settings.OptTerrainVertexFast    = GetPrivateProfileIntA("Graphics_Sound", "TerrainVertexFast", 0, iniPath.c_str()) != 0;
        g_settings.OptParticleFillFast     = GetPrivateProfileIntA("Graphics_Sound", "ParticleFillFast", 0, iniPath.c_str()) != 0;
        g_settings.OptRibbonEdgeLoop       = GetPrivateProfileIntA("Graphics_Sound", "RibbonEdgeLoop", 0, iniPath.c_str()) != 0;
        g_settings.OptBoneTrackPrefetch    = GetPrivateProfileIntA("Graphics_Sound", "BoneTrackPrefetch", 1, iniPath.c_str()) != 0;
        g_settings.OptBatchChainPrefetch   = GetPrivateProfileIntA("Graphics_Sound", "BatchChainPrefetch", 1, iniPath.c_str()) != 0;
        g_settings.OptParticleLoopPrefetch = GetPrivateProfileIntA("Graphics_Sound", "ParticleLoopPrefetch", 0, iniPath.c_str()) != 0;
        g_settings.OptAddonMemoryWalk = GetPrivateProfileIntA("UI_Lua", "AddonMemoryWalk", 0, iniPath.c_str()) != 0;
        g_settings.OptHorizonTestAABB      = GetPrivateProfileIntA("Graphics_Sound", "HorizonTestAABB", 1, iniPath.c_str()) != 0;
        g_settings.OptM2SkinProjection     = GetPrivateProfileIntA("Graphics_Sound", "M2SkinProjection", 0, iniPath.c_str()) != 0;
        g_settings.OptSStrHashFast         = GetPrivateProfileIntA("General", "SStrHashFast", 1, iniPath.c_str()) != 0;
        g_settings.OptReverbClearFast      = GetPrivateProfileIntA("Graphics_Sound", "ReverbClearFast", 0, iniPath.c_str()) != 0;
        g_settings.OptUILayoutRectFast     = GetPrivateProfileIntA("UI_Lua", "UILayoutRectFast", 1, iniPath.c_str()) != 0;
        g_settings.OptUIStrataOverlapFast  = GetPrivateProfileIntA("UI_Lua", "UIStrataOverlapFast", 0, iniPath.c_str()) != 0;
        g_settings.OptParticleIntegrateFast = GetPrivateProfileIntA("Graphics_Sound", "ParticleIntegrateFast", 1, iniPath.c_str()) != 0;
        g_settings.OptFastSinCos            = GetPrivateProfileIntA("Graphics_Sound", "FastSinCos", 1, iniPath.c_str()) != 0;
        g_settings.OptM2BatchCmpTop         = GetPrivateProfileIntA("Graphics_Sound", "M2BatchCmpTop", 1, iniPath.c_str()) != 0;
        g_settings.OptParticleEmitterActive = GetPrivateProfileIntA("Graphics_Sound", "ParticleEmitterActive", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionFaceClip     = GetPrivateProfileIntA("Graphics_Sound", "CollisionFaceClip", 0, iniPath.c_str()) != 0;
        g_settings.OptCollisionPolyCopy     = GetPrivateProfileIntA("Graphics_Sound", "CollisionPolyCopy", 1, iniPath.c_str()) != 0;
        g_settings.OptM2SphereRayGather     = GetPrivateProfileIntA("Graphics_Sound", "M2SphereRayGather", 1, iniPath.c_str()) != 0;
        g_settings.OptMat3RotAxis           = GetPrivateProfileIntA("Graphics_Sound", "Mat3RotAxis", 1, iniPath.c_str()) != 0;
        g_settings.OptM2MeshPickFast        = GetPrivateProfileIntA("Graphics_Sound", "M2MeshPickFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2CollisionOutcode    = GetPrivateProfileIntA("Graphics_Sound", "M2CollisionOutcode", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionTriTest      = GetPrivateProfileIntA("Graphics_Sound", "CollisionTriTest", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionBoxTri       = GetPrivateProfileIntA("Graphics_Sound", "CollisionBoxTri", 1, iniPath.c_str()) != 0;
        g_settings.OptM2RayHitSort          = GetPrivateProfileIntA("Graphics_Sound", "M2RayHitSort", 1, iniPath.c_str()) != 0;
        g_settings.OptTerrainPointOutcode   = GetPrivateProfileIntA("Graphics_Sound", "TerrainPointOutcode", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionBspTraverse  = GetPrivateProfileIntA("Graphics_Sound", "CollisionBspTraverse", 1, iniPath.c_str()) != 0;
        g_settings.OptSceneLightGrid        = GetPrivateProfileIntA("Graphics_Sound", "SceneLightGrid", 0, iniPath.c_str()) != 0;
        g_settings.OptCollisionSweptBsp     = GetPrivateProfileIntA("Graphics_Sound", "CollisionSweptBsp", 1, iniPath.c_str()) != 0;
        g_settings.OptTerrainChunkSort      = GetPrivateProfileIntA("Graphics_Sound", "TerrainChunkSort", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionFrustumBsp   = GetPrivateProfileIntA("Graphics_Sound", "CollisionFrustumBsp", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionSweptTri     = GetPrivateProfileIntA("Graphics_Sound", "CollisionSweptTri", 1, iniPath.c_str()) != 0;
        g_settings.OptSceneEntityCollect    = GetPrivateProfileIntA("Graphics_Sound", "SceneEntityCollect", 1, iniPath.c_str()) != 0;
        g_settings.OptM2BatchCmpSkin        = GetPrivateProfileIntA("Graphics_Sound", "M2BatchCmpSkin", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionBspLeaf      = GetPrivateProfileIntA("Graphics_Sound", "CollisionBspLeaf", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionSweptLeaf    = GetPrivateProfileIntA("Graphics_Sound", "CollisionSweptLeaf", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionSegmentBsp  = GetPrivateProfileIntA("Graphics_Sound", "CollisionSegmentBsp", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionSegmentLeaf = GetPrivateProfileIntA("Graphics_Sound", "CollisionSegmentLeaf", 1, iniPath.c_str()) != 0;
        g_settings.OptServerSyncCompat     = GetPrivateProfileIntA("General", "ServerSyncCompat", 0, iniPath.c_str()) != 0;
        g_settings.OptSoundGroupGuard      = GetPrivateProfileIntA("Graphics_Sound", "SoundGroupGuard", 0, iniPath.c_str()) != 0;
        g_settings.OptWmoGroupBounds       = GetPrivateProfileIntA("Graphics_Sound", "WmoGroupBounds", 1, iniPath.c_str()) != 0;
        g_settings.OptTextureGetGxTexFast  = GetPrivateProfileIntA("Graphics_Sound", "TextureGetGxTexFast", 1, iniPath.c_str()) != 0;
        g_settings.OptSceneAttachFast      = GetPrivateProfileIntA("Graphics_Sound", "SceneAttachFast", 1, iniPath.c_str()) != 0;
        g_settings.OptUiTextureVertexFast  = GetPrivateProfileIntA("UI_Lua", "UiTextureVertexFast", 1, iniPath.c_str()) != 0;
        g_settings.OptSceneQueryCellFast   = GetPrivateProfileIntA("Graphics_Sound", "SceneQueryCellFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2BatchDedupeCmp     = GetPrivateProfileIntA("Graphics_Sound", "M2BatchDedupeCmp", 1, iniPath.c_str()) != 0;
        g_settings.OptSplineInterpFast     = GetPrivateProfileIntA("Graphics_Sound", "SplineInterpFast", 1, iniPath.c_str()) != 0;
        g_settings.OptSplineDerivFast      = GetPrivateProfileIntA("Graphics_Sound", "SplineDerivFast", 1, iniPath.c_str()) != 0;
        g_settings.OptPlaneFromPointsFast  = GetPrivateProfileIntA("Graphics_Sound", "PlaneFromPointsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptMatrixAdjugateFast   = GetPrivateProfileIntA("Graphics_Sound", "MatrixAdjugateFast", 1, iniPath.c_str()) != 0;
        g_settings.OptSplineSegLengthFast  = GetPrivateProfileIntA("Graphics_Sound", "SplineSegLengthFast", 1, iniPath.c_str()) != 0;
        g_settings.OptMapObjQueryFast      = GetPrivateProfileIntA("Graphics_Sound", "MapObjQueryFast", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaTableTraverseFast = GetPrivateProfileIntA("UI_Lua", "LuaTableTraverseFast", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaGCSweeplistFast   = GetPrivateProfileIntA("UI_Lua", "LuaGCSweeplistFast", 1, iniPath.c_str()) != 0;
        g_settings.OptUIFrameLevelFast     = GetPrivateProfileIntA("UI_Lua", "UIFrameLevelFast", 0, iniPath.c_str()) != 0;
        g_settings.OptAsyncTimeFast        = GetPrivateProfileIntA("System", "AsyncTimeFast", 1, iniPath.c_str()) != 0;
        g_settings.OptUIAnimUpdateFast     = GetPrivateProfileIntA("UI_Lua", "UIAnimUpdateFast", 1, iniPath.c_str()) != 0;
        g_settings.OptGxDeviceTextureFast  = GetPrivateProfileIntA("Graphics_Sound", "GxDeviceTextureFast", 0, iniPath.c_str()) != 0;
        g_settings.OptUIRenderCoordFast    = GetPrivateProfileIntA("UI_Lua", "UIRenderCoordFast", 1, iniPath.c_str()) != 0;
        g_settings.OptGxTextureWrapFast    = GetPrivateProfileIntA("Graphics_Sound", "GxTextureWrapFast", 0, iniPath.c_str()) != 0;
        g_settings.OptUIAnchorCheckFast    = GetPrivateProfileIntA("UI_Lua", "UIAnchorCheckFast", 1, iniPath.c_str()) != 0;
        g_settings.OptFogStateDedup        = GetPrivateProfileIntA("Graphics_Sound", "FogStateDedup", 1, iniPath.c_str()) != 0;
        g_settings.OptLuaFuncBoundsFast    = GetPrivateProfileIntA("UI_Lua", "LuaFuncBoundsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptSceneNodeActiveFast  = GetPrivateProfileIntA("Graphics_Sound", "SceneNodeActiveFast", 1, iniPath.c_str()) != 0;
        g_settings.OptGxDeviceStateFast    = GetPrivateProfileIntA("Graphics_Sound", "GxDeviceStateFast", 0, iniPath.c_str()) != 0;
        g_settings.OptUIFrameAlphaFast     = GetPrivateProfileIntA("UI_Lua", "UIFrameAlphaFast", 1, iniPath.c_str()) != 0;
        g_settings.OptDoodadCullExterior   = GetPrivateProfileIntA("Graphics_Sound", "DoodadCullExterior", 1, iniPath.c_str()) != 0;
        g_settings.OptTerrainChunkAlphaFade = GetPrivateProfileIntA("Graphics_Sound", "TerrainChunkAlphaFade", 1, iniPath.c_str()) != 0;
        g_settings.OptUIAnchorDependentsFast = GetPrivateProfileIntA("UI_Lua", "UIAnchorDependentsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2ParticleEmitterMatrixFast = GetPrivateProfileIntA("Graphics_Sound", "M2ParticleEmitterMatrixFast", 1, iniPath.c_str()) != 0;
        g_settings.OptUIStrataOcclusionFast = GetPrivateProfileIntA("UI_Lua", "UIStrataOcclusionFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2SkinningFast = GetPrivateProfileIntA("Graphics_Sound", "M2SkinningFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2Skinning40BFast = GetPrivateProfileIntA("Graphics_Sound", "M2Skinning40BFast", 1, iniPath.c_str()) != 0;
        g_settings.OptDistanceFast   = GetPrivateProfileIntA("Graphics_Sound", "DistanceFast", 1, iniPath.c_str()) != 0;
        g_settings.OptTransformDirectionFast = GetPrivateProfileIntA("Graphics_Sound", "TransformDirectionFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2BoneBlendFast = GetPrivateProfileIntA("Graphics_Sound", "M2BoneBlendFast", 1, iniPath.c_str()) != 0;
        g_settings.OptTrigApproxFast = GetPrivateProfileIntA("Graphics_Sound", "TrigApproxFast", 1, iniPath.c_str()) != 0;
        g_settings.OptGxBlitFast = GetPrivateProfileIntA("Graphics_Sound", "GxBlitFast", 1, iniPath.c_str()) != 0;
        g_settings.OptInsideFrustumFast = GetPrivateProfileIntA("Graphics_Sound", "InsideFrustumFast", 1, iniPath.c_str()) != 0;
        g_settings.OptAaBoxOpsFast = GetPrivateProfileIntA("Graphics_Sound", "AaBoxOpsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2LightingMatchFast = GetPrivateProfileIntA("Graphics_Sound", "M2LightingMatchFast", 1, iniPath.c_str()) != 0;
        g_settings.OptCameraNearestCornerFast = GetPrivateProfileIntA("Graphics_Sound", "CameraNearestCornerFast", 1, iniPath.c_str()) != 0;
        g_settings.OptMatrixDeterminantFast = GetPrivateProfileIntA("Graphics_Sound", "MatrixDeterminantFast", 1, iniPath.c_str()) != 0;
        g_settings.OptRectOpsFast = GetPrivateProfileIntA("Graphics_Sound", "RectOpsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptAaSphereOpsFast = GetPrivateProfileIntA("Graphics_Sound", "AaSphereOpsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptVectorRayOpsFast = GetPrivateProfileIntA("Graphics_Sound", "VectorRayOpsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptMat33QuatOpsFast = GetPrivateProfileIntA("Graphics_Sound", "Mat33QuatOpsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptAaBoxMultiOpsFast = GetPrivateProfileIntA("Graphics_Sound", "AaBoxMultiOpsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptMat44AffineOpsFast = GetPrivateProfileIntA("Graphics_Sound", "Mat44AffineOpsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptTerrainChunkIntersectFast = GetPrivateProfileIntA("Graphics_Sound", "TerrainChunkIntersectFast", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionClipVertsBox = GetPrivateProfileIntA("Graphics_Sound", "CollisionClipVertsBox", 1, iniPath.c_str()) != 0;
        g_settings.OptTerrainAlphaUnpackFast = GetPrivateProfileIntA("Graphics_Sound", "TerrainAlphaUnpackFast", 1, iniPath.c_str()) != 0;
        g_settings.OptSplineCatmullRomFast = GetPrivateProfileIntA("Graphics_Sound", "SplineCatmullRomFast", 1, iniPath.c_str()) != 0;
        g_settings.OptUIFontRenderFast = GetPrivateProfileIntA("Graphics_Sound", "UIFontRenderFast", 1, iniPath.c_str()) != 0;
        g_settings.OptScriptEventsFast = GetPrivateProfileIntA("Combat_Net", "ScriptEventsFast", 1, iniPath.c_str()) != 0;
        g_settings.OptGxStateSyncFast = GetPrivateProfileIntA("Graphics_Sound", "GxStateSyncFast", 1, iniPath.c_str()) != 0;
        g_settings.OptCollisionBspRejectFast = GetPrivateProfileIntA("Graphics_Sound", "CollisionBspRejectFast", 1, iniPath.c_str()) != 0;
        g_settings.OptM2SkinningSse2Fast = GetPrivateProfileIntA("Graphics_Sound", "M2SkinningSse2Fast", 1, iniPath.c_str()) != 0;
        g_settings.OptAnimLodFast = GetPrivateProfileIntA("Graphics_Sound", "AnimLodFast", 1, iniPath.c_str()) != 0;
        g_settings.OptUIFrameCullFast = GetPrivateProfileIntA("UI_Lua", "UIFrameCullFast", 1, iniPath.c_str()) != 0;
        g_settings.TextureStreamBudgetMB = GetPrivateProfileIntA("Graphics_Sound", "TextureStreamBudgetMB", 64, iniPath.c_str());
        g_settings.OptTextureStreamFast = GetPrivateProfileIntA("Graphics_Sound", "TextureStreamFast", 1, iniPath.c_str()) != 0;
        g_settings.OptHeapSizeFast = GetPrivateProfileIntA("General", "HeapSizeFast", 1, iniPath.c_str()) != 0;
        g_settings.OptMpqInflateFast = false; // Permanently retired to protect archive integrity
        g_settings.OptAsyncPollFast = GetPrivateProfileIntA("General", "AsyncPollFast", 1, iniPath.c_str()) != 0;
    }

}

// lua_optimize.cpp has a file-scope object named Config, so it cannot include
// config.h. It reads these two settings through here instead.
extern "C" bool WowOpt_LuaVmOptEnabled()    { return Config::g_settings.OptLuaVmOpt; }
extern "C" bool WowOpt_LuaGcManualEnabled() { return Config::g_settings.OptLuaGcManual; }

namespace Config {

// CreateDirectoryA makes one level; a folder picked from the browser can be several
// levels below anything that already exists ("D:\New\Sub\Deep"). Walks the string in
// place, creating each prefix up to every backslash. An already-existing segment is
// ERROR_ALREADY_EXISTS, which this does not check for - a directory call that fails
// because it is already there and one that fails for any other reason are both
// followed by the same next CreateDirectoryA, and the one that matters is the last.
static void EnsureDirectoryTree(char* path) {
    for (char* p = path + 1; *p; ++p) {
        if (*p == '\\' || *p == '/') {
            const char saved = *p;
            *p = '\0';
            CreateDirectoryA(path, NULL);
            *p = saved;
        }
    }
    CreateDirectoryA(path, NULL);
}

const char* LogDir() {
    static char dir[260] = {};
    if (g_settings.LogFolder[0]) {
        lstrcpynA(dir, g_settings.LogFolder, sizeof(dir));
    } else {
        lstrcpynA(dir, "Logs", sizeof(dir));
    }
    EnsureDirectoryTree(dir);
    return dir;
}

const char* CrashDir() {
    static char dir[260] = {};
    if (g_settings.LogFolder[0]) {
        _snprintf(dir, sizeof(dir), "%s\\Crashes", g_settings.LogFolder);
        dir[sizeof(dir) - 1] = '\0';
    } else {
        lstrcpynA(dir, "Crashes", sizeof(dir));
    }
    EnsureDirectoryTree(dir);
    return dir;
}

}  // namespace Config
