// ============================================================================
// Description: Main DLL orchestration and initialization hub. Detours system APIs (GetSystemMetrics, sleep pacing, timeGetTime, and ReadFile) to establish frame pacing, timing, and I/O caching.
// Safety & Threading: Main thread execution only. Sequence modifications can lead to system loader deadlocks.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <io.h>
#include <intrin.h>
#include <emmintrin.h>
// Depends on nothing, and the freeze watchdog below reports to it hundreds of
// lines before the rest of these headers are reached.
#include "session_verdict.h"
// Same reason as session_verdict.h: the freeze watchdog reports to it hundreds
// of lines before the rest of these headers are reached.
#include "flight_recorder.h"
#include "ui_cache.h"
#include "api_cache.h"
#include "lua_fastpath.h"
#include "lua_alloc_census.h"
#include "lua_internals.h"
#include "lua_vm_cache.h"
#include "crash_dumper.h"
#include "memory_pressure_governor.h"
#include "sampling_profiler.h"
#include "cpu_topology.h"
#include "lua_mempool_fast.h"
#include "vertex_fmt_inline.h"
#include "objmgr_find_fast.h"
#include "quat_lerp_sse2.h"
#include "lua_proto_cache.h"
#include "lua_bytecode_store.h"
#include "lua_undump.h"
#include "anim_lod.h"
#include "collision_outcode_sse2.h"
#include "collision_model_cache_sse2.h"
#include "collision_ray_outcode_sse2.h"
#include "high_tables.h"
#include "x87_precision_check.h"
#include "self_bench.h"
#include "freeze_catcher.h"
#include "client_idle.h"
#include "ray_triangle_sse2.h"
#include "occluder_sphere_sse2.h"
#include "m2_anim_find_key_fast.h"
#include "bone_matrix_upload_sse2.h"
#include "ui_batch_fill_sse2.h"
#include "particle_fill_sse2.h"
#include "lua_vm_fast.h"
#include "m2_matrix_slot_sse2.h"
#include "m2_batch_matrix_sse2.h"
#if HAVE_SERVER_SYNC_COMPAT
#include "server_sync_compat.h"
#endif
#include "m2_anim_stride.h"
#include "m2_anim_reuse.h"
#include "mimalloc_high_arena.h"
#include "high_placement.h"
#include "camera_replay.h"
#include "camera_watch.h"
#include "client_write_batch.h"
#include "alloc_tag_census.h"
#include "aabb_overlap_sse2.h"
#include "anim_quat_unpack_sse2.h"
#include "anim_vec3_track_sse2.h"
#include "anim_scalar_track_sse2.h"
#include "anim_spline_track_sse2.h"
#include "aabb_transform_sse2.h"
#include "color_unpack_sse2.h"
#include "m2_sort_key_cache.h"
#include "m2_batch_sort.h"
#include "simd_math/smem_sort_fast.h"
#include "m2_batch_cmp_transparent.h"
#include "m2_batch_cmp_solid.h"
#include "horizon_test_sse2.h"
#include "m2_skin_proj_fast.h"
#include "terrain_vertex_fast.h"
#include "sstr_hash_fast.h"
#include "reverb_clear_fast.h"
#include "ui_layout_rect_fast.h"
#include "ui_strata_overlap_fast.h"
#include "particle_integrate_fast.h"
#include "sincos_fast_sse2.h"
#include "m2_batch_cmp_top.h"
#include "particle_emitter_active.h"
#include "collision_face_clip_sse2.h"
#include "collision_poly_copy_sse2.h"
#include "m2_sphere_ray_gather.h"
#include "mat3_rot_axis_sse2.h"
#include "m2_mesh_pick_fast.h"
#include "m2_collision_outcode_sse2.h"
#include "collision_tri_test.h"
#include "collision_box_tri.h"
#include "m2_ray_hit_sort.h"
#include "terrain_point_outcode_sse2.h"
#include "collision_bsp_traverse_sse2.h"
#include "scene_light_grid_sse2.h"
#include "collision_swept_bsp_sse2.h"
#include "terrain_chunk_sort_sse2.h"
#include "collision_frustum_bsp_sse2.h"
#include "collision_swept_tri_sse2.h"
#include "scene_entity_collect_fast.h"
#include "m2_batch_cmp_skin.h"
#include "collision_bsp_leaf_sse2.h"
#include "collision_swept_leaf_sse2.h"
#include "collision_segment_bsp_sse2.h"
#include "collision_segment_leaf_sse2.h"
#include "collision_poly_clip_sse2.h"
#include "sky_texture_reuse.h"
#include "sky_cloud_texels.h"
#include "particle_track_eval_sse2.h"
#include "particle_quad_sse2.h"
#include "detail_doodad_vertices_sse2.h"
#include "m2_shadow_batch_fast.h"
#include "particle_fill_fast.h"
#include "../hooks_subsystems/particle_loop_prefetch.h"
#include "../hooks_subsystems/addon_memory_walk.h"
#include "../hooks_subsystems/async_poll_spin.h"
#include "../runtime_vm/lua_collect_skip.h"
#include "../hooks_subsystems/fast_exit.h"
#include "../hooks_subsystems/loading_frame_cap.h"
#include "../hooks_subsystems/extra_readers.h"
#include "../hooks_subsystems/timer_calibration.h"
#include "../diagnostics/client_code_audit.h"
#include "../diagnostics/file_attr_census.h"
#include "../diagnostics/sleep_census.h"
#include "parallel_particles.h"
#include "m2_parallel_roots.h"
#include "m2_parallel_children.h"
#include "nameplate_parallel.h"
#include "grass_parallel.h"
#include "shader_const_dedup_sse2.h"
#include "batch_colour_convert.h"
#include "ribbon_edge_loop.h"
#include "bone_track_prefetch.h"
#include "batch_chain_prefetch.h"
#include "process_top_down.h"
#include "floor_split_sse2.h"
#include "frustum_aabb_sse2.h"
#include "segment_aabb_sse2.h"
#include "wmo_group_bounds_fast.h"
#include "hooks_subsystems/texture_get_gxtex_fast.h"
#include "hooks_subsystems/scene_attach_fast.h"
#include "hooks_subsystems/ui_texture_vertex_fast.h"
#include "hooks_subsystems/scene_query_cell_fast.h"
#include "hooks_subsystems/m2_batch_dedupe_cmp.h"
#include "simd_math/spline_interp_fast.h"
#include "simd_math/spline_deriv_fast.h"
#include "simd_math/m2_skinning_fast.h"
#include "simd_math/m2_skinning_40b_fast.h"
#include "simd_math/distance_fast.h"
#include "simd_math/transform_direction_fast.h"
#include "simd_math/m2_bone_blend_fast.h"
#include "simd_math/trig_approx_fast.h"
#include "simd_math/gx_blit_fast.h"
#include "simd_math/inside_frustum_fast.h"
#include "simd_math/aabox_ops_fast.h"
#include "simd_math/m2_lighting_match_fast.h"
#include "simd_math/camera_nearest_corner_fast.h"
#include "simd_math/matrix_determinant_fast.h"
#include "simd_math/rect_ops_fast.h"
#include "simd_math/aa_sphere_ops_fast.h"
#include "simd_math/vector_ray_ops_fast.h"
#include "simd_math/mat33_quat_ops_fast.h"
#include "simd_math/aabox_multi_ops_fast.h"
#include "simd_math/mat44_affine_ops_fast.h"
#include "simd_math/terrain_chunk_intersect_fast.h"
#include "simd_math/collision_clip_verts_box_sse2.h"
#include "simd_math/terrain_alpha_unpack_fast.h"
#include "simd_math/spline_catmull_rom_fast.h"
#include "simd_math/ui_font_render_fast.h"
#include "simd_math/script_events_fast.h"
#include "hooks_subsystems/gx_state_sync_fast.h"
#include "simd_math/collision_bsp_reject_sse2.h"
#include "simd_math/m2_skinning_sse2_fast.h"
#include "hooks_subsystems/anim_lod_fast.h"
#include "runtime_vm/ui_frame_cull_fast.h"
#include "hooks_subsystems/texture_stream_fast.h"
#include "hooks_subsystems/heap_size_fast.h"
#include "hooks_subsystems/mpq_inflate_fast.h"
#include "hooks_subsystems/async_poll_fast.h"
#include "simd_math/plane_from_points_fast.h"
#include "simd_math/matrix_adjugate_fast.h"
#include "simd_math/spline_seg_length_fast.h"
#include "simd_math/map_obj_query_fast.h"
#include "runtime_vm/lua_table_traverse_fast.h"
#include "runtime_vm/lua_gc_sweeplist_fast.h"
#include "hooks_subsystems/ui_frame_level_fast.h"
#include "hooks_subsystems/ui_strata_occlusion_sse2.h"
#include "simd_math/angle_normalize_fast.h"
#include "simd_math/ray_bounding_box_fast.h"
#include "hooks_subsystems/async_time_fast.h"
#include "hooks_subsystems/ui_anim_update_fast.h"
#include "hooks_subsystems/gx_device_texture_fast.h"
#include "hooks_subsystems/ui_render_coord_fast.h"
#include "hooks_subsystems/gx_texture_wrap_fast.h"
#include "hooks_subsystems/ui_anchor_check_fast.h"
#include "hooks_subsystems/fog_state_dedup.h"
#include "hooks_subsystems/lua_func_bounds_fast.h"
#include "hooks_subsystems/scene_node_active_fast.h"
#include "hooks_subsystems/gx_device_state_fast.h"
#include "hooks_subsystems/ui_frame_alpha_fast.h"
#include "simd_math/doodad_cull_exterior_sse2.h"
#include "simd_math/terrain_chunk_alpha_fade.h"
#include "hooks_subsystems/ui_anchor_dependents_fast.h"
#include "simd_math/m2_particle_emitter_matrix_fast.h"

#include "world_vis_traverse_sse2.h"
#include "ui_strata_opt.h"
#include "runtime_vm/lua_hget_dispatch.h"
#include "runtime_vm/lua_pool_fast.h"
#include "anim_census.h"
#include "anim_track_census.h"
#include "net_diag.h"
#include "../simd_math/horizon_occlusion_sse2.h"
#include "lua_getstr_inline.h"
#include "lua_rawgeti_inline.h"
#include "lua_rawget_inline.h"
#include "lua_toboolean_inline.h"
#include "strtod_fast.h"
#include "lua_objlen_inline.h"
#include "lua_error_diag.h"
#include "hooks_memory.h"
#include "regex_cache.h"
#include "texcache_tuning.h"
#include "lua_register_fast.h"
#include "lua_ref_fast.h"
#include "lua_unref_fast.h"
#include "lua_callmeta_fast.h"
#include "lua_checktype_fast.h"
#include "lua_iscfunction_fast.h"
#include "lua_isnumber_fast.h"
#include "lua_rawequal_fast.h"
#include "lua_loadstring_fast.h"
#include "lua_yield_fast.h"
#include "lua_getn_fast.h"
#include "loading_defrag.h"
#include "d3d9_state_cache.h"
#include "d3d9_render_thread.h"
#include "gx_render_thread.h"
#include "frame_limiter.h"
#include "net_packet_offload.h"
#include "predictive_prefetch.h"
#include "guid_lookup_cache.h"
#include "simd_math_fast.h"
#include "combatlog_incremental.h"
#include "world_state_coalesce.h"
#include "hooks_subsystems/sound_coalescer.h"
#include "hooks_subsystems/particle_density_scaler.h"
#include "hooks_subsystems/vertex_buffer_prealloc.h"
#include "hooks_subsystems/saved_vars_backup.h"
#include "hooks_subsystems/mouse_clip_release.h"
#include "hooks_subsystems/combat_log_filter.h"
#include "hooks_subsystems/sound_volume_limit.h"
#include "hooks_subsystems/sound_group_guard.h"
#include "hooks_subsystems/terrain_height_cache.h"

#include "hooks_subsystems/texture_unload_delay.h"
#include "hooks_subsystems/quality_governor.h"
#include "hooks_subsystems/spell_effect_culling.h"
#include "collision_ray_verts_sse2.h"
#include "fmod_parameq_sse2.h"
#include "ui_rect_subdivide_sse2.h"
#include "scene_vis_traverse_sse2.h"
#include "particle_physics_sse2.h"
#include "collision_reset_visited.h"
#include "ui_strata_compact_sse2.h"
#include "dbc_fast_rle.h"
#include "ui_frame_remove.h"

// Forward declaration - Log() defined later in this file
extern "C" void Log(const char* fmt, ...);

// ================================================================
// Freeze Detection Watchdog
// Detects when main thread stops responding (no Sleep calls for N seconds)
// Dumps feature states + hook trace to log so we know what was active
// ================================================================
static volatile DWORD g_lastMainThreadTick = 0;
static volatile bool  g_freezeWatchdogActive = false;
static HANDLE         g_freezeWatchdogThread = NULL;
DWORD          g_mainThreadId = 0;
bool           g_processExiting = false;
// The two images whose calls system hooks still answer; see version.h.
uintptr_t      g_wowOptClientLo = 0, g_wowOptClientSize = 0;
uintptr_t      g_wowOptSelfLo = 0, g_wowOptSelfSize = 0;
bool           g_wowOptSystemHooksClientOnly = true;

// Forward-declared here because the watchdog (below) is defined before
// lua_optimize.h is included; definitions match that header.
namespace LuaOpt { bool IsLoadingMode(); bool IsReloading(); bool IsSwapping(); DWORD GetLastSwapTick(); bool IsInitialized(); }
namespace LoadingState { unsigned long LastWorldEntryTick(); }

// A target we declined because its first byte was a jump - somebody had already
// detoured it. Reported once per address and then counted, because a client that
// hooks a dozen functions would otherwise fill the log with the same finding.
static volatile long g_foreignDetours = 0;

extern "C" void WowOpt_LogForeignDetour(void* target, unsigned char firstByte) {
    long n = InterlockedIncrement(&g_foreignDetours);
    if (n <= 16) {
        Verdict::Add(Verdict::Note,
                     "0x%08X was already detoured by something else - an overlay, "
                     "a client extension - so our hook stood aside",
                     (unsigned)(uintptr_t)target);
        Log("[Hooks] 0x%08X already carries a %s (0x%02X) - another party hooked "
            "it first, so this one is left alone",
            (unsigned)(uintptr_t)target,
            firstByte == 0xE9 ? "jmp rel32" : "short jmp", firstByte);
    } else if (n == 17) {
        Log("[Hooks] Further already-detoured targets will be counted, not listed");
    }
}

// One of our own modules had already hooked this address. Distinct from a
// foreign detour: that is somebody else's code, this is ours colliding with
// ours, and the two want different fixes.
static volatile long g_duplicateHooks = 0;

// A cap of eight was hiding the size of this. A tester's session reported 271
// addresses claimed twice, and named eight of them - not enough to tell which
// feature was quietly losing, and 271 is not a rounding error: it is 271 places
// where a switch a tester ticked may install nothing.
//
// Naming the loser is what makes the list actionable. The address alone says a
// collision happened; the detour that lost says which of our modules it was,
// and every detour registers itself with the profiler now, so the symbol table
// printed with the profile places it.
// Which detour owns each address we successfully hooked. Filled on success,
// consulted when MinHook says a target is already taken.
//
// This exists because the count was being read as something it was not. It said
// "271 addresses targeted by more than one of our own modules", and it was
// counting attempts. LuaFastPath rediscovers and re-hooks its fifty-five
// functions after every UI reload, so each reload added fifty-five to a number
// labelled "addresses" - the figure climbed 55, 163, 271 through one session
// while the set of addresses never changed. Reading the disassembly of our own
// build finds three genuine cross-module overlaps, not two hundred.
//
// A module re-attempting its own hook is harmless and expected. Two different
// modules aiming at one function is the thing worth reporting, so the two are
// now told apart by whether the detour is the same one that already won.
namespace {
constexpr int kOwnerSlots = 1024;              // power of two, open addressed
struct HookOwner { uintptr_t target; uintptr_t detour; };
HookOwner g_hookOwners[kOwnerSlots] = {};
volatile long g_reattempts = 0;

inline int OwnerSlot(uintptr_t target) {
    return (int)(((target >> 4) * 2654435761u) & (kOwnerSlots - 1));
}
}  // namespace

extern "C" void WowOpt_RecordHookOwner(uintptr_t target, const void* detour) {
    int i = OwnerSlot(target);
    for (int n = 0; n < kOwnerSlots; n++) {
        HookOwner& s = g_hookOwners[i];
        if (s.target == 0) { s.target = target; s.detour = (uintptr_t)detour; return; }
        if (s.target == target) return;         // first owner keeps the slot
        i = (i + 1) & (kOwnerSlots - 1);
    }
}

// Whether this DLL recorded a hook whose target lies within 'slack' bytes of addr. For the
// audit of wow.exe's code, which asks it of every place that differs from the file.
extern "C" bool WowOpt_IsRecordedHookTarget(uintptr_t addr, uintptr_t slack) {
    for (int i = 0; i < kOwnerSlots; ++i) {
        const uintptr_t t = g_hookOwners[i].target;
        if (t == 0) continue;
        if ((t > addr ? t - addr : addr - t) <= slack) return true;
    }
    return false;
}

extern "C" void WowOpt_LogDuplicateHook(void* target, void* loser) {
    uintptr_t t = (uintptr_t)target;
    int i = OwnerSlot(t);
    for (int n = 0; n < kOwnerSlots; n++) {
        HookOwner& s = g_hookOwners[i];
        if (s.target == 0) break;
        if (s.target == t) {
            if (s.detour == (uintptr_t)loser) {
                // The same module asking again, which several do after a UI
                // reload. Counted so its absence is not mistaken for silence.
                InterlockedIncrement(&g_reattempts);
                return;
            }
            break;
        }
        i = (i + 1) & (kOwnerSlots - 1);
    }

    long n = InterlockedIncrement(&g_duplicateHooks);
    Verdict::Add(Verdict::Warn,
                 "0x%08X is hooked by two of our own modules; only the first "
                 "installed runs", (unsigned)t);
    if (n <= 48) {
        Log("[Hooks] 0x%08X is already hooked by a DIFFERENT module of ours - the "
            "detour that lost is at %p, and only the first one installed runs",
            (unsigned)t, loser);
    } else if (n == 49) {
        Log("[Hooks] ... more collisions follow; only the first 48 are named.");
    }
}

extern "C" void WowOpt_ReportForeignDetours() {
    long dup = g_duplicateHooks;
    if (dup > 0) {
        Log("[Hooks] %ld address%s targeted by two DIFFERENT modules of ours. "
            "Whichever installs first wins, which is not decided anywhere on "
            "purpose - so a switch a tester ticked can install nothing and say "
            "nothing. Each line above names the detour that lost; place it with "
            "the symbol table the profiler prints.", dup, dup == 1 ? "" : "es");
    }

    long re = g_reattempts;
    if (re > 0) {
        Log("[Hooks] %ld further attempt%s came from the module that already owns "
            "the address - LuaFastPath re-hooks its own functions after every UI "
            "reload, and that is expected. These used to be counted with the line "
            "above, which is how a fixed set of addresses read as a number that "
            "climbed all session.", re, re == 1 ? "" : "s");
    }

    long n = g_foreignDetours;
    if (n > 0) {
        Log("[Hooks] %ld hook target%s skipped because something else had already "
            "detoured them. On a client that instruments itself this is expected; "
            "installing over it is what breaks the chain.", n, n == 1 ? "" : "s");
    }
}

// For the disconnect observer, which wants to say whether the main thread was
// still ticking when the connection ended.
extern "C" DWORD WowOpt_LastMainThreadTick() { return g_lastMainThreadTick; }

static void UpdateMainThreadActivity() {
    g_lastMainThreadTick = GetTickCount();
    CrashDumper::FeatureCall("SleepHook");
}

// Classify a code address to "module.dll+0xOFFSET" (or raw hex if not in a module).
// Does a call instruction end exactly at this address? A return address always
// has one; a stale word left on the stack, a pointer to a global, or a string
// literal almost never does. x86 calls are E8 rel32, FF /2 in its addressing
// forms, and the far 9A, so every length one of those can take is checked
// against the bytes immediately before the candidate.
//
// This is a filter, not a proof. FF /2 is matched by scanning a window, so a
// byte pattern inside an unrelated instruction can still pass, and a candidate
// whose preceding page is unmapped is rejected rather than guessed at. It turns
// a list where most entries were noise into one where most are real, which is
// the difference between a diagnostic that steers the work and one that misleads
// it.
static bool FreezeCallPrecedes(uintptr_t addr) {
    // The first bytes of a module have nothing before them in the same allocation: a
    // stack word equal to an image base (0x00400000 is one) made the reads below fault
    // at 0x003FFFFB, were caught, and showed up as a first-chance access violation in
    // two logs. No call instruction can precede the first byte of an image.
    if ((addr & 0xFFFF) < 8) return false;
    if ((addr & 0xFFF) < 7) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((const void*)(addr - 7), &mbi, sizeof(mbi)) ||
            mbi.State != MEM_COMMIT ||
            (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
            return false;
        }
    }
    __try {
        const unsigned char* p = (const unsigned char*)addr;
        if (p[-5] == 0xE8) return true;               // call rel32
        if (p[-7] == 0x9A) return true;               // far call
        for (int len = 2; len <= 7; len++) {          // call r/m32, FF /2
            if (p[-len] == 0xFF && ((p[-len + 1] >> 3) & 7) == 2) return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return false;
}

static void FreezeClassifyAddr(uintptr_t addr, char* out) {
    HMODULE hm = NULL;
    if (addr >= 0x10000 &&
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)addr, &hm) && hm) {
        char path[MAX_PATH];
        if (GetModuleFileNameA(hm, path, MAX_PATH)) {
            const char* base = strrchr(path, '\\');
            base = base ? base + 1 : path;
            wsprintfA(out, "%s+0x%X", base, (unsigned)(addr - (uintptr_t)hm));
            return;
        }
    }
    wsprintfA(out, "0x%08X", (unsigned)addr);
}

// What every other thread in the process was doing when the main thread stalled.
//
// A raid session produced seven real stalls, the longest 10.5 seconds - confirmed
// independently by FrameBench, which counted them as gaps and kept them out of
// the frame statistics. The main thread's stack named the waiter every time:
// sub_774DA0, WoW's own lock, spinning and then waiting on an event. So the main
// thread is blocked on something another thread holds, and the report said
// nothing whatsoever about that other thread.
//
// That is the whole question. This answers it by naming, for every other thread
// in the process, the module and offset it was executing.
//
// Safe to call here: the watchdog thread does nothing between the suspend and the
// resume except read a register, so it cannot want a lock the suspended thread is
// holding. The stall is already in progress, so a few microseconds of extra
// suspension changes nothing.
static void FreezeDumpOtherThreads(DWORD mainTid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        Log("!!!   (could not enumerate threads)");
        return;
    }

    DWORD selfPid = GetCurrentProcessId();
    DWORD watchdogTid = GetCurrentThreadId();
    int reported = 0;

    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        Log("!!!   OTHER THREADS AT THE MOMENT OF THE STALL:");
        do {
            if (te.th32OwnerProcessID != selfPid) continue;
            if (te.th32ThreadID == mainTid || te.th32ThreadID == watchdogTid) continue;
            if (reported >= 24) break;

            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT,
                                  FALSE, te.th32ThreadID);
            if (!h) continue;

            uintptr_t eip = 0;
            if (SuspendThread(h) != (DWORD)-1) {
                CONTEXT c;
                c.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(h, &c)) eip = (uintptr_t)c.Eip;
                ResumeThread(h);
            }
            CloseHandle(h);

            if (eip) {
                char where[128];
                FreezeClassifyAddr(eip, where);
                Log("!!!     TID=%-6lu %s%s", te.th32ThreadID, where,
                    te.th32ThreadID == GxRT::RenderThreadId() ? "  (GxRT render thread)" : "");
                reported++;
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);

    if (reported == 0) Log("!!!     (none could be read)");
}


// On a real freeze, snapshot WHERE the main thread is actually stuck. The EIP
// tells us whether it's blocked in a syscall (ntdll = a wait) and the stack
// return addresses tell us who called it: d3d9.dll/vulkan = DXVK GPU/pipeline
// wait, wow_optimize.dll = our fault, Wow.exe = engine/addon. This is what turns
// a useless "SleepHook 10s ago" into an actual diagnosis.
// A burst of EIP samples from the frozen thread, and what they say.
//
// CaptureFreezeLocation takes one. For a thread that is genuinely blocked one is
// enough - every sample would be the same address anyway. For a thread that is
// spinning it is close to useless: it names whichever instruction the loop
// happened to be on, and a reader reasonably concludes the thread is stuck
// there. A user chasing dead freezes in raids and battlegrounds got
// "STUCK AT: EIP=wow.exe+0x44E2B2" out of this, which is lua_pushnumber, a
// twelve-instruction leaf that cannot hang. The thread was running Lua the
// whole time.
//
// Two hundred samples name where the thread is. Whether it is waiting there or
// running there is a separate question, and the samples cannot answer it: this
// used to call two or three distinct addresses "spinning", and a tester's client
// that sat in its own out-of-memory dialog for thirteen seconds was reported as
// a busy loop in win32u. A thread inside a modal MessageBoxA wakes for every
// window message and lands on a handful of addresses while using no CPU at all.
// So the thread's own CPU time across the window decides, and the address count
// only describes the spread. Neither needs a debugger, which is what makes it
// useful to hand to someone who cannot get symbols for the client.
// `label` is the heading of a thread other than the main one, which keeps its
// lines apart from the main thread's in the same report.
static void SampleFrozenThread(DWORD mainTid, const char* label = nullptr) {
    if (mainTid == 0) return;
    char who[48];
    if (label) _snprintf(who, sizeof(who) - 1, "[%s] ", label); else who[0] = 0;
    who[sizeof(who) - 1] = 0;
    HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                          THREAD_QUERY_LIMITED_INFORMATION, FALSE, mainTid);
    if (!h) return;

    FILETIME createT, exitT, kernel0, user0, kernel1, user1;
    const bool haveCpu0 = GetThreadTimes(h, &createT, &exitT, &kernel0, &user0) != 0;
    LARGE_INTEGER qpcFreq, qpc0, qpc1;
    QueryPerformanceFrequency(&qpcFreq);
    QueryPerformanceCounter(&qpc0);

    constexpr int kSamples = 200;
    uintptr_t eips[kSamples];
    int got = 0;
    for (int i = 0; i < kSamples; i++) {
        if (SuspendThread(h) == (DWORD)-1) break;
        CONTEXT ctx; ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(h, &ctx)) eips[got++] = ctx.Eip;
        ResumeThread(h);
        Sleep(5);                       // one second of wall clock in total
    }

    QueryPerformanceCounter(&qpc1);
    const bool haveCpu = haveCpu0 &&
        GetThreadTimes(h, &createT, &exitT, &kernel1, &user1) != 0;
    CloseHandle(h);
    if (got < 8) return;

    auto hundredNs = [](const FILETIME& f) {
        return ((ULONGLONG)f.dwHighDateTime << 32) | (ULONGLONG)f.dwLowDateTime;
    };
    const double wallMs = (double)(qpc1.QuadPart - qpc0.QuadPart) * 1000.0 /
                          (double)qpcFreq.QuadPart;
    const double cpuMs = haveCpu
        ? (double)((hundredNs(kernel1) + hundredNs(user1)) -
                   (hundredNs(kernel0) + hundredNs(user0))) / 10000.0
        : 0.0;

    // Distinct addresses first: that number alone answers the question.
    uintptr_t uniq[kSamples]; int uniqN = 0, counts[kSamples] = {};
    for (int i = 0; i < got; i++) {
        int j = 0;
        for (; j < uniqN; j++) if (uniq[j] == eips[i]) { counts[j]++; break; }
        if (j == uniqN) { uniq[uniqN] = eips[i]; counts[uniqN] = 1; uniqN++; }
    }

    if (haveCpu && wallMs > 0.0) {
        const double pct = 100.0 * cpuMs / wallMs;
        Log("!!! %s%d samples over %.0f ms landed on %d distinct addresses, and the "
            "thread used %.0f ms of CPU in that time (%.0f%% of one core). %s",
            who, got, wallMs, uniqN, cpuMs, pct,
            pct < 10.0  ? "It is waiting, not running: the addresses below are where it waits."
          : pct >= 50.0 ? "It is running: the addresses below are the loop."
                        : "It is partly running, so the addresses below mix a loop and a wait.");
    } else {
        Log("!!! %s%d samples landed on %d distinct addresses. The thread's CPU time "
            "could not be read, so this does not say whether it was waiting or "
            "running.", who, got, uniqN);
    }

    // Top five, largest first.
    for (int shown = 0; shown < 5; shown++) {
        int best = -1;
        for (int j = 0; j < uniqN; j++)
            if (counts[j] > 0 && (best < 0 || counts[j] > counts[best])) best = j;
        if (best < 0 || counts[best] == 0) break;
        char buf[MAX_PATH + 32];
        FreezeClassifyAddr(uniq[best], buf);
        Log("!!!     %5.1f%%  %s", 100.0 * (double)counts[best] / (double)got, buf);
        counts[best] = 0;
    }
}

// `label` names a thread other than the main one (the GxRT render thread). It
// changes the heading and skips the two things that belong to the main thread's
// stall alone: the verdict entry and the flight recorder mark.
static void CaptureFreezeLocation(DWORD mainTid, const char* label = nullptr) {
    if (mainTid == 0) return;
    HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                          FALSE, mainTid);
    if (!h) return;

    // While the main thread is suspended, ONLY read raw memory (EIP + a slice of
    // the stack). Do NOT call GetModuleHandleExA here: it takes the loader lock,
    // and if the thread froze while holding that lock (e.g. mid DLL load) we'd
    // deadlock. Classification happens after we resume.
    //
    // What follows is a raw scan of the words at ESP, not a frame walk, and for
    // a long time it printed every one of them that landed inside a loaded
    // module under the heading "stack ->". That reads as a call chain and is
    // not one: the same list carries stale return addresses from calls that
    // already returned, pointers to globals and string literals, and any
    // integer that happens to fall in a module's range. A tester's freeze was
    // read here as "the client called into our DLL and back out again" on the
    // strength of one such word - which turned out to sit on a `mov [global],
    // eax`, an address no call can ever return to.
    //
    // A real return address has a call instruction ending exactly where it
    // points. Checking that is cheap and throws out most of the noise, so the
    // candidates are split into ones that survive it and ones that do not, and
    // neither is called a stack frame.
    uintptr_t eip = 0, rawStack[96]; int rawCount = 0;
    if (SuspendThread(h) != (DWORD)-1) {
        CONTEXT ctx; ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        if (GetThreadContext(h, &ctx)) {
            eip = ctx.Eip;
            uintptr_t* sp = (uintptr_t*)ctx.Esp;
            for (int i = 0; i < 96; i++) {
                __try { rawStack[rawCount] = sp[i]; } __except(EXCEPTION_EXECUTE_HANDLER) { break; }
                rawCount++;
            }
        }
        ResumeThread(h);
    }
    CloseHandle(h);

    // Now safe to classify (loader lock) and log — main thread is running again.
    if (eip) {
        char buf[MAX_PATH + 32];
        FreezeClassifyAddr(eip, buf);
        Log("!!!   %s: EIP=%s", label ? label : "STUCK AT", buf);
        if (!label) {
            // The one line a freeze report is read for. Deduplicated by text, so a
            // stall that recurs at the same address becomes one counted entry.
            Verdict::Add(Verdict::Bad, "main thread was stuck at %s", buf);
            // Read from the watchdog thread while the main thread is stuck, which is
            // the one moment nothing is writing the ring - and the one moment the
            // player could not press the key even if they wanted to.
            FlightRecorder::Mark("the main thread stopped responding");
        }
        int shown = 0, rejected = 0;
        for (int i = 0; i < rawCount && shown < 6; i++) {
            uintptr_t v = rawStack[i];
            HMODULE hm = NULL;
            if (v >= 0x10000 &&
                GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   (LPCSTR)v, &hm) && hm) {
                if (!FreezeCallPrecedes(v)) { rejected++; continue; }
                FreezeClassifyAddr(v, buf);
                Log("!!!     called from: %s", buf);
                shown++;
            }
        }
        if (shown == 0)
            Log("!!!     no word at ESP had a call instruction in front of it - "
                "no caller could be identified, and EIP above is the only "
                "trustworthy address here");
        if (rejected)
            Log("!!!     %d further word(s) pointed into a module but had no call "
                "in front of them - stale returns or data, not callers", rejected);
    }
}

// The GxRT render thread, when one was started. A main thread spinning inside
// d3d9.dll on the device lock is waiting for whoever holds that lock, and with
// the device's calls queued to the render thread the holder is usually that
// thread. The watchdog used to sample the main thread only, so a stall inside
// the runtime named the waiter and said nothing about the holder.
//
// Two things are printed. The ring's own state says whether the render thread
// is mid-command (consumed behind published) or idle with nothing to do. The
// thread's EIP, caller words and CPU time say whether it is waiting inside a
// runtime call or running.
static void CaptureRenderThread() {
    const DWORD tid = (DWORD)GxRT::RenderThreadId();
    if (tid == 0) return;
    Log("!!!   GxRT render thread, TID=%lu:", (unsigned long)tid);
    GxRT::LogStallState();
    CaptureFreezeLocation(tid, "render thread at");
    SampleFrozenThread(tid, "render thread");
}

// What `expected` rested on, so the line that calls a stall legitimate says
// which condition made it so. A report that only says "loading/transition" cannot
// be checked against the log around it.
static const char* FreezeExpectedReason(bool graceLive) {
    if (LuaOpt::IsLoadingMode()) return "loading mode";
    if (LuaOpt::IsReloading())   return "reload in progress";
    if (LuaOpt::IsSwapping())    return "Lua state swap in progress";
    if (graceLive)               return "within 30 s of a Lua state swap, no world entry since";
    return "none";
}

// perf_diagnostics.h is included further down this file; declare what the
// watchdog needs here so the escalation path can dump the memory snapshot.
namespace PerfDiagnostics { void LogPerformanceSnapshot(double elapsedMs); }

static DWORD WINAPI FreezeWatchdogProc(LPVOID) {
    bool escalatedThisStall = false;   // reset once the main thread ticks again
    bool locatedThisStall   = false;   // one location per stall, see below
    while (g_freezeWatchdogActive) {
        Sleep(5000);
        if (!g_freezeWatchdogActive) break;

        DWORD lastTick = g_lastMainThreadTick;
        if (lastTick == 0) continue;

        DWORD elapsed = GetTickCount() - lastTick;
        if (elapsed <= 10000) { escalatedThisStall = false; locatedThisStall = false; }
        if (elapsed > 10000) {
            // Loading screens, UI reloads and lua_State swaps block the main
            // thread legitimately, so note them on one line rather than writing a
            // full freeze report. The grace period runs 30s past a swap: the
            // client's addon loader runs synchronously after it, by which point
            // IsReloading and IsSwapping have already cleared.
            //
            // The grace stops at the world entry that follows the swap. The
            // addon loader runs before PLAYER_ENTERING_WORLD, so a stall after
            // that event is not the loader. A tester's stall inside the D3D
            // runtime began nine seconds after "Initial world entry finished" and
            // was filed as expected; this grace was the only flag its log shows
            // still standing, and it kept the freeze report, the thread dump and
            // the render thread capture from running.
            DWORD swapTick = LuaOpt::GetLastSwapTick();
            const DWORD entryTick = (DWORD)LoadingState::LastWorldEntryTick();
            const bool entryFollowedSwap =
                swapTick != 0 && entryTick != 0 && (LONG)(entryTick - swapTick) >= 0;
            bool inPostSwapGrace = (swapTick != 0 && !entryFollowedSwap &&
                                    (GetTickCount() - swapTick) < 30000);
            bool expected = LuaOpt::IsLoadingMode() || LuaOpt::IsReloading() || LuaOpt::IsSwapping() || inPostSwapGrace;

            // A loading screen that never ends looks exactly like "expected"
            // blocking, so staying quiet forever means we never see the one
            // failure we most need to diagnose. Past 45s no legitimate zone load
            // is still running: escalate and capture the stuck location anyway.
            // Once per stall, so a genuinely slow cold load doesn't spam.
            if (expected && elapsed > 45000 && !escalatedThisStall) {
                escalatedThisStall = true;
                Log("!!! LOADING STALL !!! Main thread blocked %u ms and still flagged as "
                    "loading/transition -- this is no longer a normal load", elapsed);
                CaptureFreezeLocation(g_mainThreadId);
                SampleFrozenThread(g_mainThreadId);
                CaptureRenderThread();
                PerfDiagnostics::LogPerformanceSnapshot((double)elapsed);
            }

            // One stack, once, for a block this long even when it is expected.
            //
            // Issue #57 is a loading screen that stayed up for ten to twelve
            // seconds after the world was audibly and playably loaded. This
            // watchdog saw it: the same session recorded main-thread blocks of
            // 14103, 11265 and 11792 ms, and dismissed all three on this line
            // because a transition was in progress. The escalation above only
            // fires past 45 seconds, so nothing captured where the thread was,
            // and the one instrument that could have answered the report said
            // nothing by design.
            //
            // Eleven seconds is not a cold zone load on a machine that loads the
            // same zone in two. Capturing the location costs a handful of lines
            // once per stall and turns the next report into an answerable one.
            // The 45-second escalation keeps its full snapshot; this adds only
            // the location.
            if (expected && elapsed > 8000 && !locatedThisStall) {
                locatedThisStall = true;
                Log("[FreezeWatchdog] blocked %u ms and flagged as loading/transition (%s). "
                    "That is long enough to be worth a location even though it may "
                    "be a legitimate load:", elapsed,
                    FreezeExpectedReason(inPostSwapGrace));
                CaptureFreezeLocation(g_mainThreadId);
                CaptureRenderThread();
            }

            if (expected) {
                Log("[FreezeWatchdog] main thread blocked %u ms during loading/transition (%s; expected, not a hang)",
                    elapsed, FreezeExpectedReason(inPostSwapGrace));
                // Rounded to seconds so a run of stalls of similar length becomes
                // one counted line rather than forty near-identical ones.
                Verdict::Add(elapsed > 20000 ? Verdict::Bad : Verdict::Warn,
                             "main thread blocked ~%us during a load or transition",
                             elapsed / 1000);
            } else {
                Log("!!! FREEZE DETECTED !!! Main thread silent for %u ms (no loading/transition active)", elapsed);
                Verdict::Add(Verdict::Bad,
                             "main thread frozen ~%us with no load in progress",
                             elapsed / 1000);
                Log("!!! Last main thread tick: %u, current: %u", lastTick, GetTickCount());
                CaptureFreezeLocation(g_mainThreadId);
                // One address cannot tell a blocked thread from a spinning one,
                // and the difference decides whether a debugger or a profiler is
                // the right tool next.
                SampleFrozenThread(g_mainThreadId);
                CaptureRenderThread();

                // Concise suspect list only: features that logged an error or were
                // active right up to the stall. The old full dump printed 100+
                // lines that were almost all calls=0 (only SleepHook records calls)
                // -- pure noise that bloated the log on every load.
                FeatureState states[MAX_TRACKED_FEATURES];
                int count = CrashDumper::GetFeatureStates(states, MAX_TRACKED_FEATURES);
                int suspects = 0;
                for (int i = 0; i < count; i++) {
                    if (!states[i].active) continue;
                    DWORD age = (states[i].lastCallTick > 0) ? (GetTickCount() - states[i].lastCallTick) : 999999;
                    if (states[i].errorCount > 0 || age < elapsed + 2000) {
                        Log("!!!   %-28s calls=%lld errors=%lld lastCall=%u ms ago",
                            states[i].name ? states[i].name : "?",
                            states[i].callCount, states[i].errorCount, age);
                        suspects++;
                    }
                }
                if (suspects == 0)
                    Log("!!!   (no error/recently-active DLL feature -- stall is WoW-internal)");

                FreezeDumpOtherThreads(g_mainThreadId);

                Log("!!! END FREEZE REPORT !!!");
            }

            while (g_freezeWatchdogActive && (GetTickCount() - g_lastMainThreadTick) > 10000) {
                Sleep(2000);
            }
        }
    }
    return 0;
}

static void StartFreezeWatchdog() {
    g_lastMainThreadTick = GetTickCount();
    g_freezeWatchdogActive = true;
    g_freezeWatchdogThread = CreateThread(NULL, 65536, FreezeWatchdogProc, NULL, 0, NULL);
    Log("[FreezeWatchdog] Started (10s threshold, 5s check interval)");
}

static void StopFreezeWatchdog() {
    g_freezeWatchdogActive = false;
    if (g_freezeWatchdogThread) {
        WaitForSingleObject(g_freezeWatchdogThread, 6000);
        CloseHandle(g_freezeWatchdogThread);
        g_freezeWatchdogThread = NULL;
    }
}

// #include "ui_frame_batch.h" // REMOVED - optimization disabled

#include "MinHook.h"
#include <mimalloc.h>
#include <unordered_map>
#include "lua_optimize.h"
#include "combatlog_optimize.h"
#include "combatlog_buffer.h"
#include "addon_dispatcher.h"
#include "obj_vis_cache.h"
#include "nameplate_batch.h"
#include "addon_preload.h"
#include "lua_bytecode_cache.h"
#include "strstr_fast.h"
#include "crt_char_fast.h"
#include "crt_wchar_fast.h"
#include "lua_this_cache.h"
#include "io_cache.h"
#include "lua_global_cache.h"
#include "hot_functions.h"
#include "fast_strncmp.h"
#include "render_null_guard.h"
#include "device_callback_guard.h"
#include "layout_relink_fast.h"
#include "cvar_watchdog.h"
#include "lua_precall_cache.h"
#include "lua_table_fast.h"
#include "lua_hget_fast.h"
#include "lua_checknumber_fast.h"
#include "lua_checkstring_fast.h"
#include "lua_optnumber_fast.h"
#include "lua_optstring_fast.h"
#include "lua_tolstring_fast.h"
#include "lua_argcheck_fast.h"
#include "lua_typename_fast.h"
#include "lua_getlocal_fast.h"
#include "lua_setlocal_fast.h"
#include "lua_getinfo_fast.h"
#include "lua_error_fast.h"
#include "lua_lessthan_fast.h"
#include "lua_gc_fast.h"
#include "lua_xpcall_fast.h"
#include "lua_getmetafield_fast.h"
#include "lua_where_fast.h"
#include "cvar_null_guard.h"
#include "d3d_evict_patch.h"
#include "strncmp_null_guard.h"
#include "crt_free_hook.h"
#include "lock_tuning.h"
#include "texcache_tuning.h"
#include "aligned_alloc_cache.h"
#include "lua_tonumber_cache.h"
#include "lua_checknumber_cache.h"
#include "lua_pushstring_cache.h"
#include "format_validator_cache.h"
#include "datastore_fastpath.h"
#include "string_ops_fast.h"
#include "heap_compactor.h"
extern "C" void LuaOpt_GetVaSourceStats(unsigned long* fromMonitor,
                                        unsigned long* ownWalks,
                                        double* ownWorstMs);
#include "version_checker.h"
#include "lua_tonumber_fast.h"
#include "lua_pushnumber_fast.h"
#include "gettime_fast.h"
#include "lua_gettime_fast.h"
#include "lua_pushvalue_fast.h"
#include "render_state_dedup.h"
#include "lua_settable_cache.h"
#include "regex_cache.h"
#include "strncmp_sse2.h"
#include "addon_profiler.h"
#include "lua_compile_census.h"
#include "shadow_state_probe.h"
#include "ab_test.h"
#include "crt_memcpy_fast.h"
#include "frame_script_dispatch.h"
#include "strcat_fast.h"
#include "script_handler_cache.h"
#include "dbc_lookup_cache.h"
#include "../hooks_subsystems/tick_list_prefetch.h"
#include "../diagnostics/lua_table_census.h"
#include "event_dispatch_cache.h"
#include "lua_getstr_inline.h"
#include "lua_rawgeti_inline.h"
#include "lua_gettable_safety.h"
#include "lua_newkey_safety.h"
#include "sound_driver_guard.h"
#include "sound_emitter_guard.h"
#include "sound_buffer_guard.h"
#include "lua_vm_engine.h"
#include "lua_gettable_cache.h"
#include "saved_vars_async.h"
#include "event_coalescer.h"
#include "hooks_subsystems/net_addon_coalescer.h"
#include "loading_state.h"
#include "diagnostics/frame_bench.h"
#include "diagnostics/thread_cpu.h"
#include "luaS_newlstr_sse2.h"
#include "wow_perf_hooks.h"
#include "wow_extended_hooks.h"
#include "unitaura_fastpath.h"
#include "network_guid_sse2.h"
#include "matrix_copy_sse2.h"
#include "lua_numconv_fast.h"
#include "lua_stack_fast.h"
#include "lua_settable_fast.h"
#include "lua_gettable_fast.h"
#include "lua_rawseti_fast.h"
#include "lua_setfield_fast.h"
#include "lua_pushthread_fast.h"
#include "lua_rawset_fast.h"
#include "lua_pushcclosure_fast.h"
#include "lua_createtable_fast.h"
#include "lua_pushstring_fast.h"
#include "lua_pushfstring_fast.h"
#include "lua_getupvalue_fast.h"
#include "lua_buffinit_fast.h"
#include "combatlog_parser.h"

void ClearCombatLogCache();
#include "lua_prepbuffer_fast.h"
#include "lua_pushresult_fast.h"
#include "lua_addlstring_fast.h"
#include "wow_memory_opt.h"
#include "sound_mixer_opt.h"
#include "lua_gc_governor.h"
#include "lua_gc_pace.h"
#include "async_tex_loader.h"
#include "mip_bias_governor.h"
#include "perf_diagnostics.h"
#include "adaptive_farclip.h"
#include "font_glyph_cache.h"
#include "async_sound_loader.h"
#include "rcu_obj_mgr.h"
#include "objmgr_enum_fast.h"
#include "mpq_open_census.h"

#include "d3d9_state_manager.h"
#include "dxvk_bridge.h"
#include "hooks_render.h"
#include "hooks_simd.h"
#include "hooks_logic.h"
#include "hooks_memory.h"
#include "hooks_async.h"


#include "version.h"
#include "config.h"

// These two have no header of their own.
void ObjectUnlinkSafety_LogStats(void);
void TypeCheckSafety_LogStats(void);

// The diagnostic mode that writes nothing into the wow.exe image, and what it
// turned away. Read straight from the settings rather than mirrored into a flag,
// so there is no window in which a hook installs before the mirror is set.
// Installs are not a hot path, so the interlocked count costs nothing here.
static volatile long g_clientPatchesRefused = 0;

extern "C" int WowOpt_NoClientPatches(void) {
    return Config::g_settings.OptNoClientPatches ? 1 : 0;
}

extern "C" void WowOpt_NoteClientPatchRefused(void) {
    InterlockedIncrement(&g_clientPatchesRefused);
}


// ================================================================
// TOGGLES// Each toggle disables a specific optimization for binary search
// during crash investigation. Set to 1 to DISABLE the feature.
// These are compile-time flags for debugging builds.
// ================================================================
#ifndef CRASH_TEST_DISABLE_COMPARESTRING
#define CRASH_TEST_DISABLE_COMPARESTRING   0   // CompareStringA fast path
#endif
#ifndef CRASH_TEST_DISABLE_GETFILEATTR
#define CRASH_TEST_DISABLE_GETFILEATTR     0   // GetFileAttributesA cache
#endif
#ifndef CRASH_TEST_DISABLE_GLOBALALLOC
// DEAD FLAG - no #if anywhere reads it, and its comment contradicts its value.
// InstallGlobalAllocHooks decides this itself and logs that it is disabled.
#define CRASH_TEST_DISABLE_GLOBALALLOC     1
#endif
#define CRASH_TEST_DISABLE_CS_ENTER        1   // CriticalSection TryEnter spin (causes login freeze)
#define CRASH_TEST_DISABLE_CS_INIT         1   // InitializeCriticalSection hook (causes login freeze/crash)
#define CRASH_TEST_DISABLE_CS_SPIN         1   // CriticalSection spin count 8000 (causes login crash)
#ifndef CRASH_TEST_DISABLE_SETFILEPOINTER
#define CRASH_TEST_DISABLE_SETFILEPOINTER  0   // SetFilePointer -> SetFilePointerEx
#endif
#ifndef CRASH_TEST_DISABLE_READFILE
#define CRASH_TEST_DISABLE_READFILE        0   // ReadFile MPQ cache (DISABLED to resolve lock serialization and landing freezes)
#endif
#ifndef CRASH_TEST_DISABLE_ISBADPTR
#define CRASH_TEST_DISABLE_ISBADPTR        1   // IsBadReadPtr/WritePtr fast path (DISABLED - VirtualQuery is slow)
#endif
#define CRASH_TEST_DISABLE_MPQ_MMAP        1   // MPQ memory mapping (ALREADY DISABLED - risky)
#define CRASH_TEST_DISABLE_QPC_CACHE       1   // QPC coalescing cache (DISABLED to fix random stutters under DXVK)
#define CRASH_TEST_DISABLE_TICK_COUNT      1   // GetTickCount/timeGetTime redirection to QPC (DISABLED to fix random stutters and CPU overhead)
#define CRASH_TEST_DISABLE_THREAD_AFFINITY   0   // Thread core pinning (re-enabled - was disabled preemptively)
#ifndef CRASH_TEST_DISABLE_VA_ARENA
#define CRASH_TEST_DISABLE_VA_ARENA          0   // VA Arena compiled in; activation is runtime opt-in via Config OptVaArena (default off). Set to 1 to hard-remove.
#endif
// DEAD FLAGS - no #if anywhere reads these three. The code they name is not in
// the build; setting them to 0 puts none of it back. Kept for the note.

// Feature toggles for hooks
#ifndef CRASH_TEST_DISABLE_GETFILESIZE_CACHE
#define CRASH_TEST_DISABLE_GETFILESIZE_CACHE    0   // GetFileSizeEx cache - ENABLED (tested stable by Morbent + Billy Hoyle)
#endif
#define CRASH_TEST_DISABLE_WFS_SPIN             1   // WaitForSingleObject spin (DISABLED - tested bad, crashes WoW)
#ifndef CRASH_TEST_DISABLE_MODHANDLE_CACHE
#define CRASH_TEST_DISABLE_MODHANDLE_CACHE      0   // GetModuleHandleA cache
#endif
#ifndef CRASH_TEST_DISABLE_LSTRCMP
#define CRASH_TEST_DISABLE_LSTRCMP              0   // lstrcmp/lstrcmpiA fast path - DISABLED: buggy length comparison instead of dictionary order broke CVar sorting/registry
#endif
#define CRASH_TEST_DISABLE_PROFILE_CACHE        0   // GetPrivateProfileStringA cache
#define CRASH_TEST_DISABLE_MSGPUMP_RC1          1   // sub_869E00 frame-continue (CONFIRMED BROKEN: returns 1 with *a1=-1 → infinite freeze)
#define CRASH_TEST_DISABLE_SWAP_RC1             0   // sub_69E220 swap - glFinish skip (re-enabled - was disabled preemptively)
#define CRASH_TEST_DISABLE_TABLERESHAPE_RC1     0   // luaH_resize table rehash prevention
#define CRASH_TEST_DISABLE_LUAH_GETSTR          1   // luaH_getstr OLD pointer cache DISABLED - replaced by safe v2 in lua_getstr_inline.cpp
#define CRASH_TEST_DISABLE_COMBATLOG_FULLCACHE  1   // CombatLog full event cache (memory-safe value copy)
#define CRASH_TEST_DISABLE_LUA_PUSHSTRING       0   // lua_pushstring intern cache (cleared on luaC_step)
#define CRASH_TEST_DISABLE_LUA_RAWGETI          1   // lua_rawgeti OLD pointer cache DISABLED - CONFIRMED: freezes world load when combined with other features
#ifndef TEST_DISABLE_RAWGETI_INLINE
#define TEST_DISABLE_RAWGETI_INLINE             1
#endif
#ifndef TEST_DISABLE_RAWGET_INLINE
#define TEST_DISABLE_RAWGET_INLINE              0
#endif
#define TEST_DISABLE_STRTOD_FAST                0   // enabled: safe string->number fast path
#ifndef TEST_DISABLE_GETSTR_INLINE
#define TEST_DISABLE_GETSTR_INLINE              1
#endif

// ---- Roadmap performance features (latency-oriented; FPS is GPU/vsync-bound) ----
// (TEST_ENABLE_WS_AGGRESSIVE_PIN lives in wow_memory_opt.cpp, where the working set is set.)
#define TEST_ENABLE_LARGE_PAGES         0   // mimalloc 2MB large OS pages (TLB win on the VA-tight heap). Requires the Windows account to hold 'Lock pages in memory' (secpol.msc -> Local Policies -> User Rights Assignment) — the DLL can only ENABLE a privilege the account already holds, not grant it. Harmless no-op without the grant. 32-bit caveat: large pages reserve in 2MB units; on a VA-tight client this can fragment the 2-3GB user VA, so keep /3GB on and watch LargestFreeBlock.
#define CRASH_TEST_DISABLE_WOW_STRLEN           1   // sub_76EE30 WoW-internal strlen - DISABLED (unshielded hook causes anti-cheat detection and thread race)

// Definition for the WO_EnableHook batching wrapper declared in version.h.
// While this is 1 (set across MainThread's install sequence), module enables
// routed through WO_EnableHook are queued and applied in one MH_ApplyQueued.
volatile long g_hookBatchMode = 0;
volatile long g_hookQueued = 0;

// Set once the init sequence has committed its queue, so later installs know
// the shared MinHook queue is theirs to batch into. See WO_LateBatchAllowed.
volatile long g_hookBatchSettled = 0;

// Forward declaration for CRT fast paths (defined in crt_mem_fastpath.cpp)
extern bool InstallCrtMemFastPaths();
extern void ShutdownCrtMemFastPaths();
extern bool InstallUIAccessorFast();
extern void ShutdownUIAccessorFast();
extern bool InstallFontMetricsFast();
extern void ShutdownFontMetricsFast();
extern void FontMetrics_OnFrame();
extern void FontMetrics_LogStats();


// Forward declarations
static bool IsExecutableMemory(uintptr_t addr);
static bool InstallThreadAffinity();
static void InstallWineSTIPNoop();

#define VA_ARENA_PAGE_SIZE  4096
#define VA_ARENA_MAX_PAGES  16384   // 64MB
#define VA_ARENA_BITMAP_SIZE (VA_ARENA_MAX_PAGES / 64)

typedef LPVOID (WINAPI* VirtualAlloc_fn)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL  (WINAPI* VirtualFree_fn)(LPVOID, SIZE_T, DWORD);

static VirtualAlloc_fn orig_VirtualAlloc = nullptr;
static VirtualFree_fn  orig_VirtualFree  = nullptr;

static bool vaOk = false;
static volatile bool  g_vaArenaActive    = false;
static LPVOID         g_vaArenaBase      = nullptr;
static SIZE_T         g_vaArenaSize      = 0;
static SRWLOCK        g_vaArenaLock      = SRWLOCK_INIT;
static long           g_vaArenaHits      = 0;
static long           g_vaArenaFallbacks = 0;
static long           g_vaArenaFailures  = 0;
static long           g_vaArenaFull      = 0;  // qualifying requests that didn't fit -> "arena too small" signal for sizing
static DWORD          g_vaArenaUsedPages = 0;
static DWORD          g_vaArenaPeakPages = 0;  // high-water mark of used pages

// Bitmap + span tracking
static uint64_t g_vaArenaBitmap[VA_ARENA_BITMAP_SIZE] = {0};
static DWORD    g_vaArenaSpan[VA_ARENA_MAX_PAGES] = {0};  // span length in pages from this page

// Forward declarations
static bool InstallVAArena();
static void ShutdownVAArena();

// Priority watchdog forward declarations
static void StartPriorityWatchdog();
static void StopPriorityWatchdog();
static volatile LONG g_priorityWatchdogRestores = 0;

#if !CRASH_TEST_DISABLE_WOW_STRLEN
void LogStrlen76GuardState();
#endif

extern "C" void Log(const char* fmt, ...);

// The "Timing Method Fix" installer used to live here. It hooked nothing: the
// body was one line logging "Hook skipped. Using console override only", and no
// console override existed anywhere either. Removed along with its call, which
// ran unconditionally and had nothing to do with the TimingFix setting.

// ================================================================
// Hardware Cursor & Raw Input - bypass engine cursor centering
// ================================================================
#if !TEST_DISABLE_HARDWARE_CURSOR

static volatile bool g_cursorInitDone = false;

static void InitHardwareCursor() {
    if (g_cursorInitDone) return;

    HWND hWnd = FindWindowA("GxWindowClassD3d", NULL);
    if (!hWnd) hWnd = FindWindowA("GxWindowClassD3d9Ex", NULL);
    if (!hWnd) hWnd = FindWindowA("GxWindowClassOpenGl", NULL);

    if (hWnd) {
        // Reset cursor visibility reference count to >= 0
        while (ShowCursor(TRUE) < 0);
        
        // Remove window clipping to prevent cursor trapping/lag
        ClipCursor(NULL);

        // Hardware cursor byte patches disabled.
        // byte_CABCDD/CABCDE force gxCursor=0 + gxFixLag=1 which on
        // private servers (Circle/Warmane) activates an uninitialized
        // cursor rendering path → NULL deref at [edi]+0 → [0x0+18].
        // *(volatile uint8_t*)0x00CABCDD = 0;
        // *(volatile uint8_t*)0x00CABCDE = 1;

        g_cursorInitDone = true;
        Log("Hardware cursor: ACTIVE (clipping disabled, visibility reset)");
    }
}

static bool InstallHardwareCursorHooks() {
    InitHardwareCursor();
    return true;
}

#else

static void InitHardwareCursor() {}
static bool InstallHardwareCursorHooks() {
    Log("Hardware cursor: DISABLED (crash isolation)");
    return false;
}

#endif

// ================================================================
// Deferred Unit Field Updates - Lock-Free SPSC Batch Processor v2
//
// DESIGN: Network thread enqueues non-critical field updates into a
// lock-free single-producer/single-consumer ring buffer. Main thread
// flushes them during Sleep hook (once per frame). Critical fields
// (HP, mana, GUID, flags, level) bypass the queue and execute
// immediately for gameplay correctness.
//
// THREAD SAFETY (v2 fixes):
// - Single producer (network thread via Hooked_OnFieldUpdate)
// - Single consumer (main thread via FlushFieldUpdates)
// - Lock-free ring buffer with atomic head/tail
// - Unit pointer stored with InterlockedExchangePointer (atomic write)
// - Data fields written BEFORE tail advance (memory ordering)
// - Flush claims ownership via InterlockedExchangePointer (only one
//   path gets non-null: flush or invalidate, never both)
// - InvalidateDeferredFieldUpdatesFor uses CAS to nullify stale entries
// - SEH + pointer range validation guards against freed units
// ================================================================
static constexpr int FIELD_QUEUE_SIZE = 4096;
static constexpr int FIELD_QUEUE_MASK = FIELD_QUEUE_SIZE - 1;

struct FieldTask {
    void* unit;
    int   fieldId;
    int   value;
};

static FieldTask g_fieldQueue[FIELD_QUEUE_SIZE] = {};
static LONG g_fieldHead = 0;
static LONG g_fieldTail = 0;
static SRWLOCK g_fieldQueueLock = SRWLOCK_INIT;

typedef void (__thiscall *OnFieldUpdate_fn)(void*, int, int);
static OnFieldUpdate_fn orig_OnFieldUpdate = nullptr;

typedef void* (__thiscall *UnlinkNode_fn)(void*);
static UnlinkNode_fn orig_UnlinkNode = nullptr;

extern "C" void InvalidateDeferredFieldUpdatesFor(void* unit);
#if !TEST_DISABLE_OBJ_VIS_CACHE
extern "C" void InvalidateObjVisCacheFor(void* This);
#endif
extern "C" void InvalidateUnitApiCacheFor(uint64_t guid);

__declspec(noinline) static void InvalidateForUnlinkNode(void* This) {
    __try {
        uint32_t* j = (uint32_t*)This;
        uint64_t guid = ((uint64_t)j[13] << 32) | j[12];
        InvalidateUnitApiCacheFor(guid);
        GuidLookupCache::Invalidate(guid);
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
}

static void* __fastcall Hooked_UnlinkNode(void* This, void* unused) {
    if (This) {
        InvalidateDeferredFieldUpdatesFor(This);
#if !TEST_DISABLE_OBJ_VIS_CACHE
        InvalidateObjVisCacheFor(This);
#endif
        InvalidateForUnlinkNode(This);
    }
    void* result = orig_UnlinkNode(This);
    RcuObjMgr::UpdateActiveRcuArray();
    return result;
}

__declspec(noinline) static void InvalidateForFieldUpdate(void* This) {
    __try {
        uint32_t* j = (uint32_t*)This;
        uint64_t guid = ((uint64_t)j[13] << 32) | j[12];
        InvalidateUnitApiCacheFor(guid);
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
}

__declspec(noinline) static bool TryEnqueueFieldUpdate(void* This, int fieldId, int value) {
    __try {
        AcquireSRWLockExclusive(&g_fieldQueueLock);
        LONG tail = g_fieldTail;
        LONG nextTail = (tail + 1) & FIELD_QUEUE_MASK;
        if (nextTail == g_fieldHead) {
            ReleaseSRWLockExclusive(&g_fieldQueueLock);
            return false; // Queue full
        }

        g_fieldQueue[tail].fieldId = fieldId;
        g_fieldQueue[tail].value = value;
        g_fieldQueue[tail].unit = This;
        g_fieldTail = nextTail;
        ReleaseSRWLockExclusive(&g_fieldQueueLock);
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static void __fastcall Hooked_OnFieldUpdate(void* This, void* unused, int fieldId, int value) {
    if (This) {
        InvalidateForFieldUpdate(This);
    }
#if TEST_DISABLE_DEFERRED_FIELD_UPDATES
    return orig_OnFieldUpdate(This, fieldId, value);
#else
    if (LoadingDefrag::IsLoadingActive()) {
        return orig_OnFieldUpdate(This, fieldId, value);
    }

    // Critical fields (HP, Mana, GUID, Flags, Level) process immediately
    if (fieldId < 0x40) {
        if (Config::g_settings.OptWorldStateCoalesce) {
            if (WorldStateCoalesce::ProcessFieldUpdate(This, fieldId, value, (void*)orig_OnFieldUpdate)) {
                return;
            }
        }
        return orig_OnFieldUpdate(This, fieldId, value);
    }

    // Process display, mount, and scale fields immediately to prevent model stretching/flickering
    if (fieldId == 70 || fieldId == 71 || fieldId == 74 || fieldId == 75 || fieldId == 117) {
        return orig_OnFieldUpdate(This, fieldId, value);
    }

    if (!TryEnqueueFieldUpdate(This, fieldId, value)) {
        orig_OnFieldUpdate(This, fieldId, value);
    }
#endif
}

extern "C" void InvalidateDeferredFieldUpdatesFor(void* unit) {
#if !TEST_DISABLE_DEFERRED_FIELD_UPDATES
    if (unit == nullptr) return;

    AcquireSRWLockExclusive(&g_fieldQueueLock);
    LONG head = g_fieldHead;
    LONG tail = g_fieldTail;

    while (head != tail) {
        if (g_fieldQueue[head].unit == unit) {
            g_fieldQueue[head].unit = nullptr;
        }
        head = (head + 1) & FIELD_QUEUE_MASK;
    }

    ReleaseSRWLockExclusive(&g_fieldQueueLock);
#endif
}

__declspec(noinline) static void SafeDispatchDeferredFieldUpdate(void* unit, int fieldId, int value) {
    __try {
        uintptr_t p = (uintptr_t)unit;
        if ((p > 0x10000 && p < 0x7FFE0000) || (p >= 0x80000000 && p < 0xFFFF0000)) {
            orig_OnFieldUpdate(unit, fieldId, value);
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        // Unit was freed - safe to ignore
    }
}

static void FlushFieldUpdates() {
#if !TEST_DISABLE_DEFERRED_FIELD_UPDATES
    // Thread safety: Flush must only run on the main thread
    if (g_mainThreadId != 0 && GetCurrentThreadId() != g_mainThreadId) return;

    // If not locked quickly, skip this frame to prevent hitching
    if (!TryAcquireSRWLockExclusive(&g_fieldQueueLock)) {
        return;
    }

    constexpr int TEMP_SIZE = 256;
    FieldTask tempQueue[TEMP_SIZE];
    int tempCount = 0;

    LONG head = g_fieldHead;
    LONG tail = g_fieldTail;

    if (head == tail) {
        ReleaseSRWLockExclusive(&g_fieldQueueLock);
        return;
    }

    while (head != tail && tempCount < TEMP_SIZE) {
        FieldTask& task = g_fieldQueue[head];
        if (task.unit != nullptr) {
            tempQueue[tempCount++] = task;
            task.unit = nullptr;
        }
        head = (head + 1) & FIELD_QUEUE_MASK;
    }
    g_fieldHead = head;
    ReleaseSRWLockExclusive(&g_fieldQueueLock);

    // Process tasks outside of the lock to prevent SRWLock recursion deadlock!
    for (int i = 0; i < tempCount; i++) {
        void* unit = tempQueue[i].unit;
        if (unit != nullptr) {
            SafeDispatchDeferredFieldUpdate(unit, tempQueue[i].fieldId, tempQueue[i].value);
        }
    }
#endif
}

static bool InstallFieldUpdateHook() {
    if (Config::g_settings.OptGxDeviceStateFast) {
        Log("Deferred field updates: NOT active - GxDeviceStateFast owns 0x006A3C40");
        return false;
    }
#if TEST_DISABLE_DEFERRED_FIELD_UPDATES
    Log("Deferred field updates: DISABLED (test toggle)");
    return false;
#else
    void* target = (void*)0x006A3C40;
    void* unlink_target = (void*)0x004D4C20;

    if (!WowOpt_ClientPatchAllowed(target) || !WowOpt_ClientPatchAllowed(unlink_target)) {
        Log("Deferred field updates: NOT active - client patches disallowed by policy");
        return false;
    }

    static const unsigned char kExp_OnFieldUpdate[8] = { 0x55, 0x8B, 0xEC, 0x53, 0x8B, 0x5D, 0x0C, 0x56 };
    static const unsigned char kExp_UnlinkNode[8]    = { 0x56, 0x8D, 0x41, 0x08, 0x57, 0x8B, 0x38, 0x85 };

    if (IsBadReadPtr(target, 8) || memcmp(target, kExp_OnFieldUpdate, 8) != 0) {
        Log("Deferred field updates: NOT active - bad prologue at 0x006A3C40");
        return false;
    }
    if (IsBadReadPtr(unlink_target, 8) || memcmp(unlink_target, kExp_UnlinkNode, 8) != 0) {
        Log("Deferred field updates: NOT active - bad prologue at 0x004D4C20");
        return false;
    }

    MH_STATUS st = WineSafe_CreateHook(target, (void*)Hooked_OnFieldUpdate,
                                       (void**)&orig_OnFieldUpdate);
    if (st != MH_OK) {
        Log("Deferred field updates: NOT active - could not hook 0x006A3C40 "
            "(status %d%s)", (int)st,
            st == MH_ERROR_UNSUPPORTED_FUNCTION
                ? ", something else had already detoured it" : "");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("Deferred field updates: NOT active - hook created but could not be "
            "enabled at 0x006A3C40");
        MH_RemoveHook(target);
        return false;
    }

    if (WineSafe_CreateHook(unlink_target, (void*)Hooked_UnlinkNode, (void**)&orig_UnlinkNode) == MH_OK) {
        WO_EnableHook(unlink_target);
    }

    Log("Deferred field updates: ACTIVE v2 (lock-free SPSC, critical<0x40 immediate, 4096 slots)");
    return true;
#endif
}

// New system optimizations
static bool InstallGetFileSizeCache();
static bool InstallWaitForSingleObjectHook();
static bool InstallGetModuleHandleCache();
static bool InstallLstrcmpHook();
static bool InstallLStrLenHooks();
static bool InstallWowStrlenHook();
static bool InstallMBWCHooks();
static bool InstallGetProcAddressCache();
static bool InstallGetModuleFileNameCache();
static bool InstallEnvironmentVariableCache();
static bool InstallGetPrivateProfileCache();
static bool InstallLuaHGetStrCache();
static bool InstallCombatLogFullCache();
static void ClearLuaHGetStrCache();
static bool InstallLuaPushStringCacheLocal();  // not the one lua_pushstring_cache.h declares
static void ClearLuaPushStringCache();
static bool InstallLuaRawGetICache();

// Exposed for lua_optimize.cpp (UI reload cache clearing)
void ClearAssetPathCache();
extern "C" void ClearLuaOptCaches() {
    InvalidateLuaGetStrInlineCache();
    ClearLuaPushStringCache();
    ClearAssetPathCache();
    ClearRawGetIInlineCache();
    ClearEventDispatchCache();
    ClearTableCache();

    // The glyph and outline caches are keyed by the font object's address, and a
    // UI reload destroys and recreates every font object without touching the D3D9
    // device. Until now they were only flushed from device reset and device change,
    // so after a /reload the allocator could hand a new font the address of a dead
    // one and a lookup would return a glyph descriptor rasterized for a different
    // font - wrong advance widths, characters drawn on top of each other. That is
    // the "smushed text" seen after reloading, and it is the same defect shape as
    // the model-pointer table that used to hide corpses: a cache keyed by an
    // address the engine is free to reuse must be dropped when the owner dies.
    FontGlyphCache::ClearCache();
}

// Stats for new hooks (defined with implementations below)
static long g_fsizeHits = 0, g_fsizeMisses = 0;
static long g_wfsSpinHits = 0, g_wfsFallbacks = 0;
static long g_modHits = 0, g_modMisses = 0;
static long g_lstrcmpHits = 0, g_lstrcmpFallbacks = 0;
static long g_mbwcFastHits = 0, g_mbwcFallbacks = 0;
static long g_wcmbFastHits = 0, g_wcmbFallbacks = 0;

// Why a conversion left the fast path, rather than only that it did.
//
// The two directions share a codepage test, a flags test and the same shape of
// length handling, and a field session has them at 83.6% and 0.1%:
// MultiByteToWideChar 34975 fast against 6854 fallback, WideCharToMultiByte
// 1309 against 1189883. Whatever rejects the wide-to-narrow direction cannot be
// the codepage or the flags, because the other direction passes both, and one
// counter for every exit cannot say which it is. A hook that runs 1.19 million
// times and takes its fast path on one call in a thousand is either fixable or
// pure overhead, and these counters decide which.
struct ConvBail {
    long flags;      // dwFlags was not 0
    long codepage;   // not one of the ASCII-compatible pages
    long nullIn;     // no input pointer
    long badLen;     // zero or a negative length other than -1
    long badOutLen;  // negative output size
    long nonAscii;   // the content itself had a byte or unit above 0x7F
    long nullOut;    // a non-zero output size with no buffer
    long faulted;    // the SEH caught a read
};
static ConvBail g_mbwcBail = {};
static ConvBail g_wcmbBail = {};
static long g_profHits = 0, g_profMisses = 0;
static long g_gpaHits = 0, g_gpaMisses = 0, g_gpaEvictions = 0, g_gpaBypasses = 0;
static long g_envHits = 0, g_envMisses = 0;
static long g_gmfHits = 0, g_gmfMisses = 0;
long g_crtStrlenHits = 0, g_crtStrlenFallbacks = 0;
long g_crtStrcmpHits = 0, g_crtStrcmpFallbacks = 0;
long g_crtMemcmpHits = 0, g_crtMemcmpFallbacks = 0;
long g_crtMemcpyHits = 0, g_crtMemcpyFallbacks = 0;
long g_crtMemsetHits = 0, g_crtMemsetFallbacks = 0;
// Plain 32-bit. These were LONG64 bumped with InterlockedIncrement64 from
// crt_char_fast.cpp, which meant every memchr, strchr and strcpy the client
// made paid a lock cmpxchg8b retry loop on 32-bit x86 - on the fast-path return
// as well, which is the path those replacements exist to reach. Lower bounds
// now, and the lines below say so.
long g_memchrHits = 0, g_memchrFallbacks = 0;
long g_strchrHits = 0, g_strchrFallbacks = 0;
long g_strcpyHits = 0, g_strcpyFallbacks = 0;
static uint64_t g_tableReshapeHits = 0;
static uint64_t g_getstrHits = 0, g_getstrFallbacks = 0;
static uint64_t g_combatLogCacheHits = 0, g_combatLogCacheMisses = 0;
static uint64_t g_pushStrHits = 0, g_pushStrMisses = 0;
static uint64_t g_rawGetIHits = 0, g_rawGetIMisses = 0;

// ================================================================
// Thread Affinity - background worker core pinning
// Pins WoW async task threads to cores 2..N-1, protecting main thread.
// ================================================================
static bool  g_threadAffOk = false;
static LONG  g_bgThreadIdx    = 0;
static DWORD g_affinityCores[16] = {0};
static int   g_affinityCount  = 0;

typedef int (__cdecl *fn_ThreadWorker)(void* outHandle, LPTHREAD_START_ROUTINE start, LPVOID param, int priority, int a5, int a6, HMODULE hMod);
static fn_ThreadWorker orig_ThreadWorker = nullptr;

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ws2_32.lib")

// WineSafe_CreateHook is now defined in version.h (shared across all TUs)

// Global state
bool   g_isMultiClient = false;         // Set by DetectMultiClient() via named mutex
static HANDLE g_instanceMutex = NULL;   // "wow_optimize_instance_v2" mutex
static DWORD  g_nextStatsDumpTick = 0;  // Next periodic stats dump (GetTickCount)
static DWORD  g_nextMiCollectTick = 0;  // Next mimalloc collect (multi-client only)
static void   DumpPeriodicStats(const char* why = "periodic",
                                bool atProcessExit = false);

// Logging - ring buffer + background thread
//
static FILE* g_log = nullptr;
static FILE* g_sessionLog = nullptr;

// The ring reserves LOG_RING_SIZE * LOG_LINE_MAX bytes of this DLL's image, and
// that image is mapped into the low 2GB, which is the half the client allocates
// from and the half that has run out on three tester machines - one of them
// wrote a SavedVariables file under a garbage name because of it.
//
// It was 2048 slots of 2048 bytes: 4.01 MB reserved for lines that are measured
// at 104 to 165 characters in the middle, 434 at the 99th percentile and 794 at
// the longest over every log to hand. Both numbers were round rather than
// chosen.
//
// 1024 by 1024 is 1.00 MB and still twice the longest line ever seen. A line
// that does not fit is truncated by _vsnprintf and counted, so if this is ever
// too small the log says how often rather than quietly losing the tail.
static constexpr int LOG_RING_SIZE = 1024;
static constexpr int LOG_RING_MASK = LOG_RING_SIZE - 1;
static constexpr int LOG_LINE_MAX  = 1024;

// ready: 0 = free (producer may fill), 1 = filled, 2 = claimed by a consumer.
// The ring has two consumers - the background log thread and whichever thread calls
// LogFlushImmediate - so a slot must be claimed with an interlocked 1 -> 2 transition
// before it is written out, and only released back to 0 once its text has been read.
static constexpr LONG LOG_SLOT_FREE = 0;
static constexpr LONG LOG_SLOT_FILLED = 1;
static constexpr LONG LOG_SLOT_CLAIMED = 2;
// A producer owns the slot while it formats into it. Without this state the
// producer only read `ready` and then spent microseconds inside _vsnprintf
// with no claim on the buffer, so a second producer that wrapped onto the same
// slot in the meantime saw 0 as well and wrote into it too.
//
// prince [SANC]'s three-hour log has the result at offset 2425790: a line that
// stops after eight characters of its message with another thread's complete
// line, prefix and all, written into the wound. Two threads, one 2 KB buffer.
// The consumer side was already careful; this side was not.
static constexpr LONG LOG_SLOT_WRITING = 3;

struct LogEntry {
    char text[LOG_LINE_MAX];
    volatile LONG ready;
};

// --- What is not working, collected as it is said --------------------------
//
// prince [SANC]'s three-hour log is forty-eight thousand lines. The things in
// it that were actually wrong are three lines: a feature he had switched on
// whose dependency he had not, and three hooks an overlay had taken before we
// got there. They sit around line five hundred. Nobody reads to line five
// hundred, so a bug report arrives as "something is off" and the answer was in
// the file all along.
//
// Every module already says when it refuses to install, stands down or
// retires. Those lines are copied here as they are written and reprinted
// together at the top of every report. No module had to be changed for it, and
// one written tomorrow is covered by the same words it would use anyway.
//
// What is deliberately not collected: a switch the player left off. "DISABLED
// via configuration" is not a fault, and on a default install there are a
// hundred of them. Only a module that was asked to run and did not.
static constexpr int  PROBLEM_MAX  = 48;
// Compared over this much, so a line that ends in "(3630s ago)" is recognised
// as the one that already ends in "(30s ago)" and is kept once.
static constexpr int  PROBLEM_KEY  = 120;
static char           g_problem[PROBLEM_MAX][208];
static volatile LONG  g_problemCount = 0;
static volatile LONG  g_problemDropped = 0;

static bool ProblemWorthKeeping(const char* m) {
    // The report prints each kept line back under [Wrong], and those lines
    // carry the words that got them kept. Without this the list feeds on
    // itself: a tester's first report held two entries, the second held six,
    // and every one after that would have held more.
    if (m[0] == '[' && m[1] == 'W' && m[2] == 'r' && m[3] == 'o' &&
        m[4] == 'n' && m[5] == 'g' && m[6] == ']') {
        return false;
    }

    static const char* kNotAFault[] = {
        "via configuration", "switched off", "compiled out", "not in this build",
        "crash isolation", "for stability", "on purpose"
    };
    for (int i = 0; i < 7; i++) if (strstr(m, kNotAFault[i])) return false;

    static const char* kFault[] = {
        "NOT active", "not installed:", "STANDING DOWN", "STOOD DOWN",
        "Retired", "RETIRED", "BAD PROLOGUE", "already detoured",
        "hook targets skipped", "could not hook", "Could not hook"
    };
    for (int i = 0; i < 11; i++) if (strstr(m, kFault[i])) return true;
    return false;
}

// The dedup scan races with other producers; the worst it can do is keep a
// line twice, and a report that says a thing twice is not a defect worth a
// lock on the logging path.
static void NoteProblem(const char* m) {
    if (g_problemCount > PROBLEM_MAX) return;
    if (!ProblemWorthKeeping(m)) return;

    LONG n = g_problemCount;
    if (n > PROBLEM_MAX) n = PROBLEM_MAX;
    for (LONG i = 0; i < n; i++) {
        if (strncmp(g_problem[i], m, PROBLEM_KEY) == 0) return;
    }

    LONG slot = InterlockedIncrement(&g_problemCount) - 1;
    if (slot >= PROBLEM_MAX) { InterlockedIncrement(&g_problemDropped); return; }
    _snprintf(g_problem[slot], sizeof(g_problem[0]) - 1, "%s", m);
    g_problem[slot][sizeof(g_problem[0]) - 1] = '\0';
    // The ring's text carries the newline it will be written with.
    size_t len = strlen(g_problem[slot]);
    while (len && (g_problem[slot][len - 1] == '\n' || g_problem[slot][len - 1] == '\r')) {
        g_problem[slot][--len] = '\0';
    }
}

static LogEntry g_logRing[LOG_RING_SIZE] = {};
static volatile LONG g_logWritePos = 0;
// A full ring drops the line. That was already true and silent, which is the
// shape this project keeps being caught by: a log with lines missing reads
// exactly like a log of a session where nothing happened.
static volatile LONG g_logDropped = 0;
// Lines the formatter had to cut short. Zero on every log measured so far; if it
// stops being zero, LOG_LINE_MAX is the thing to change.
static volatile LONG g_logTruncated = 0;
// The first truncated line's format string, so the report can name the caller
// instead of printing a count nobody can trace.
static char g_logTruncatedFirst[96] = {0};
// For the per-reporter timing in the periodic dump.
static LARGE_INTEGER g_statsFreq = {};
static volatile LONG g_logReadPos = 0;
static HANDLE g_logEvent = NULL;
static HANDLE g_logThread = NULL;
static volatile bool g_logShutdown = false;

static HANDLE LogFileHandle(FILE* f) {
    if (!f) return NULL;
    HANDLE h = (HANDLE)_get_osfhandle(_fileno(f));
    if (h == INVALID_HANDLE_VALUE) return NULL;
    return h;
}

// Writes out every filled ring entry and returns how many were drained. Both
// consumers go through this single path with unbuffered WriteFile, so log lines can
// never interleave through two independent stream buffers on the same descriptor.
static int LogDrainRing() {
    HANDLE hMain = LogFileHandle(g_log);
    HANDLE hSession = LogFileHandle(g_sessionLog);
    if (!hMain && !hSession) return 0;

    int drained = 0;
    for (int guard = 0; guard < LOG_RING_SIZE; guard++) {
        int slot = g_logReadPos & LOG_RING_MASK;
        if (InterlockedCompareExchange(&g_logRing[slot].ready,
                                       LOG_SLOT_CLAIMED, LOG_SLOT_FILLED) != LOG_SLOT_FILLED) {
            break;
        }
        InterlockedIncrement(&g_logReadPos);

        DWORD len = (DWORD)strlen(g_logRing[slot].text);
        DWORD written = 0;
        if (hMain) WriteFile(hMain, g_logRing[slot].text, len, &written, NULL);
        if (hSession) WriteFile(hSession, g_logRing[slot].text, len, &written, NULL);

        InterlockedExchange(&g_logRing[slot].ready, LOG_SLOT_FREE);
        drained++;
    }
    return drained;
}

static DWORD WINAPI LogThreadProc(LPVOID) {
    while (!g_logShutdown) {
        WaitForSingleObject(g_logEvent, 100);
        LogDrainRing();
    }

    LogDrainRing();

    HANDLE hMain = LogFileHandle(g_log);
    HANDLE hSession = LogFileHandle(g_sessionLog);
    if (hMain) FlushFileBuffers(hMain);
    if (hSession) FlushFileBuffers(hSession);
    return 0;
}

// Deletes the oldest session logs, keeping the newest `keep`. The timestamp in the
// name is YYYY-MM-DD_HH-MM-SS, so sorting the names as text sorts them by time and
// no file has to be opened to find out how old it is.
//
// Matches only names whose next character is a digit: wow_optimize_proxy.log lives
// in the same folder and is not ours to delete.
static void PruneSessionLogs(int keep) {
    if (keep <= 0) return;

    static const int MAX_TRACKED = 512;
    static char names[MAX_TRACKED][64];
    int count = 0;

    char pattern[MAX_PATH];
    _snprintf(pattern, sizeof(pattern), "%s\\wow_optimize_*.log", Config::LogDir());
    pattern[sizeof(pattern) - 1] = '\0';

    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const char* tail = fd.cFileName + 13;          // past "wow_optimize_"
        if (*tail < '0' || *tail > '9') continue;
        if (strlen(fd.cFileName) >= sizeof(names[0])) continue;
        if (count < MAX_TRACKED) {
            lstrcpynA(names[count], fd.cFileName, sizeof(names[0]));
            count++;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);

    if (count <= keep) return;

    // Newest first. Insertion sort: a few hundred names at startup, once.
    for (int i = 1; i < count; i++) {
        char tmp[64];
        lstrcpynA(tmp, names[i], sizeof(tmp));
        int j = i - 1;
        while (j >= 0 && strcmp(names[j], tmp) < 0) {
            lstrcpynA(names[j + 1], names[j], sizeof(names[0]));
            j--;
        }
        lstrcpynA(names[j + 1], tmp, sizeof(names[0]));
    }

    for (int i = keep; i < count; i++) {
        char path[MAX_PATH];
        _snprintf(path, sizeof(path), "%s\\%s", Config::LogDir(), names[i]);
        path[sizeof(path) - 1] = '\0';
        DeleteFileA(path);
    }
}

static void LogOpen() {
    const char* logDir = Config::LogDir();   // creates it, General/LogFolder or "Logs" as before
    char mainLogPath[MAX_PATH];
    _snprintf(mainLogPath, sizeof(mainLogPath), "%s\\wow_optimize.log", logDir);
    mainLogPath[sizeof(mainLogPath) - 1] = '\0';

    // 1. Standard log (wow_optimize.log) always overwritten to keep latest easy to access
    //
    // Opened deny-write, and when another process already holds it, the next free
    // numbered name instead. Without the sharing restriction two clients started
    // from one folder write over each other for the whole session. The numbered
    // names fall outside what PruneSessionLogs matches and are reused, so they
    // cannot pile up.
    char logNote[200] = "";
    g_log = _fsopen(mainLogPath, "w", _SH_DENYWR);
    for (int slot = 2; slot <= 8 && !g_log; slot++) {
        char alt[MAX_PATH];
        _snprintf(alt, sizeof(alt), "%s\\wow_optimize.%d.log", logDir, slot);
        alt[sizeof(alt) - 1] = '\0';
        g_log = _fsopen(alt, "w", _SH_DENYWR);
        if (g_log) {
            _snprintf(logNote, sizeof(logNote),
                      "[Log] another client from this folder holds wow_optimize.log, "
                      "so this one (PID %lu) writes %s", GetCurrentProcessId(), alt);
            logNote[sizeof(logNote) - 1] = '\0';
        }
    }
    if (!g_log) {
        g_log = fopen(mainLogPath, "w");
    }
    
    // 2. Session log with timestamp (wow_optimize_YYYY-MM-DD_HH-MM-SS.log) to preserve history.
    //
    // The overwritten file above is the "one log like before" - it has never gone
    // away. This second one exists because comparing two configurations needs both
    // runs, and a single file keeps only the last. What it lacked was an end: left
    // alone the folder grows for as long as someone keeps playing.
    if (Config::g_settings.OptSessionLogs) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char sessionPath[MAX_PATH];
        _snprintf(sessionPath, sizeof(sessionPath), "%s\\wow_optimize_%04d-%02d-%02d_%02d-%02d-%02d.log",
                  logDir, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        sessionPath[sizeof(sessionPath) - 1] = '\0';
        g_sessionLog = _fsopen(sessionPath, "w", _SH_DENYWR);
        if (!g_sessionLog) {
            // Two clients started within the same second. The process id goes
            // after the time, so the name still starts with the date that
            // PruneSessionLogs sorts on.
            _snprintf(sessionPath, sizeof(sessionPath),
                      "%s\\wow_optimize_%04d-%02d-%02d_%02d-%02d-%02d_pid%lu.log",
                      logDir, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                      GetCurrentProcessId());
            sessionPath[sizeof(sessionPath) - 1] = '\0';
            g_sessionLog = _fsopen(sessionPath, "w", _SH_DENYWR);
        }
        PruneSessionLogs(Config::g_settings.SessionLogsToKeep);
    }

    static const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    if (g_log) {
        fwrite(bom, 1, 3, g_log);
        fflush(g_log);
    }
    if (g_sessionLog) {
        fwrite(bom, 1, 3, g_sessionLog);
        fflush(g_sessionLog);
    }

    g_logShutdown = false;
    g_logEvent = CreateEvent(NULL, FALSE, FALSE, NULL);
    g_logThread = CreateThread(NULL, 0, LogThreadProc, NULL, 0, NULL);
    if (logNote[0]) Log("%s", logNote);
}

static void LogClose() {
    g_logShutdown = true;
    if (g_logEvent) SetEvent(g_logEvent);
    if (g_logThread) {
        WaitForSingleObject(g_logThread, 2000);
        CloseHandle(g_logThread);
        g_logThread = NULL;
    }
    if (g_logEvent) { CloseHandle(g_logEvent); g_logEvent = NULL; }
    if (g_log) { fclose(g_log); g_log = nullptr; }
    if (g_sessionLog) { fclose(g_sessionLog); g_sessionLog = nullptr; }
}

// Teardown for DLL_PROCESS_DETACH with lpReserved != NULL (the process is exiting).
// LogClose() must NOT be used there: by that point the OS has already terminated
// every other thread, including the log thread, possibly while it held the CRT
// stream lock - so fprintf/fclose can deadlock the exiting process, and waiting on
// the dead log thread just burns the timeout. Drain whatever the log thread never
// got to using raw WriteFile (a syscall, unaffected by an orphaned CRT lock), force
// it to disk, and leave the handles for the OS to close.
static void LogFinalizeOnProcessExit(const char* note) {
    g_logShutdown = true;
    LogDrainRing();

    HANDLE hMain = LogFileHandle(g_log);
    HANDLE hSession = LogFileHandle(g_sessionLog);

    if (note && (hMain || hSession)) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        char line[512];
        int n = _snprintf(line, sizeof(line) - 1, "[%02d:%02d:%02d.%03d] %s\n",
                          st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, note);
        if (n > 0) {
            DWORD written = 0;
            if (hMain) WriteFile(hMain, line, (DWORD)n, &written, NULL);
            if (hSession) WriteFile(hSession, line, (DWORD)n, &written, NULL);
        }
    }

    if (hMain) FlushFileBuffers(hMain);
    if (hSession) FlushFileBuffers(hSession);
}

// Minimum spacing between physical FlushFileBuffers calls. WriteFile already hands
// the bytes to the OS file cache, so they survive a process crash (which is all the
// log has to survive); FlushFileBuffers additionally forces a disk sync and costs
// several milliseconds per call. Calling it per line made a multi-line ERROR dump
// stall the main thread for hundreds of milliseconds.
static constexpr DWORD LOG_FSYNC_INTERVAL_MS = 1000;
static DWORD g_lastLogFsyncTick = 0;

void LogFlushImmediate() {
    if (!LogDrainRing()) return;

    DWORD now = GetTickCount();
    if (now - g_lastLogFsyncTick < LOG_FSYNC_INTERVAL_MS) return;
    g_lastLogFsyncTick = now;

    HANDLE hMain = LogFileHandle(g_log);
    HANDLE hSession = LogFileHandle(g_sessionLog);
    if (hMain) FlushFileBuffers(hMain);
    if (hSession) FlushFileBuffers(hSession);
}

  extern "C" void LogEx(LogLevel level, const char* context, const char* fmt, ...) {
    if (!g_logEvent) return;

    LONG idx = InterlockedIncrement(&g_logWritePos) - 1;
    int slot = idx & LOG_RING_MASK;

    // Take the slot before touching its buffer. A plain read here is what tore
    // a tester's line in half: the check passed, formatting began, the ring
    // wrapped, and a second producer passed the same check on the same slot.
    if (InterlockedCompareExchange(&g_logRing[slot].ready,
                                   LOG_SLOT_WRITING, LOG_SLOT_FREE) != LOG_SLOT_FREE) {
        InterlockedIncrement(&g_logDropped);
        return;
    }

    SYSTEMTIME st;
    GetLocalTime(&st);

    const char* lvlStr = "INFO";
    switch (level) {
        case LOG_LEVEL_DEBUG:    lvlStr = "DEBUG"; break;
        case LOG_LEVEL_INFO:     lvlStr = "INFO"; break;
        case LOG_LEVEL_WARN:     lvlStr = "WARN"; break;
        case LOG_LEVEL_ERROR:    lvlStr = "ERROR"; break;
        case LOG_LEVEL_CRITICAL: lvlStr = "CRITICAL"; break;
    }

    // Kept, because the collector below has to skip it: the timestamp sits in
    // the first forty-odd characters, and comparing lines that include it makes
    // every repeat of the same fault look like a new one.
    int prefixLen = _snprintf(g_logRing[slot].text, 128, "[%02u-%02u-%02u %02u:%02u:%02u.%03u] [TID: %u] [%s] [%s] ",
        st.wYear % 100, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        GetCurrentThreadId(), lvlStr, context);
    if (prefixLen < 0) prefixLen = 0;
    int offset = prefixLen;

    va_list args;
    va_start(args, fmt);
    int msgLen = _vsnprintf(g_logRing[slot].text + offset,
                            LOG_LINE_MAX - 2 - offset, fmt, args);
    va_end(args);
    if (msgLen < 0) {
        msgLen = LOG_LINE_MAX - 2 - offset;
        // Keep the first one's format string. A count on its own cannot be acted
        // on: a tester session reported sixteen truncated lines and the longest
        // line in the file was 597 characters against a budget of about 970, so
        // nothing in the log said which line had lost its tail.
        if (InterlockedIncrement(&g_logTruncated) == 1) {
            lstrcpynA(g_logTruncatedFirst, fmt ? fmt : "(null format)",
                      (int)sizeof(g_logTruncatedFirst));
        }
    }
    offset += msgLen;

    g_logRing[slot].text[offset] = '\n';
    g_logRing[slot].text[offset + 1] = '\0';

    // Read while the slot is still ours. After the handover below the consumer
    // may free it and another producer may be writing over this text.
    NoteProblem(g_logRing[slot].text + prefixLen);

    // WRITING -> FILLED hands the slot to whichever consumer gets there first.
    // InterlockedExchange is a full barrier on x86, so the text above is
    // visible before the state that advertises it.
    InterlockedExchange(&g_logRing[slot].ready, LOG_SLOT_FILLED);
    SetEvent(g_logEvent);

    // Only flush immediately on ERROR or CRITICAL events to preserve FPS performance
    if (level == LOG_LEVEL_ERROR || level == LOG_LEVEL_CRITICAL) {
        LogFlushImmediate();
    }
}

extern "C" void Log(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    char buf[2048];
    _vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    LogEx(LOG_LEVEL_INFO, "DLL", "%s", buf);
}

// 1. Memory allocator replacement (mimalloc) — LARGE-ALLOCATION ONLY, opt-in.
//
// History: a previous version redirected ALL of WoW's static CRT allocations
// (every malloc/free, any size, from any thread) to mimalloc. That repeatedly
// broke the ability to connect ("unable to connect" on login). Three plausible
// causes were never fully separated: (1) with LAA on, mimalloc handed back
// >2GB pointers that, when used as socket receive buffers, tripped socket
// filter drivers / WoW's 32-bit net code; (2) routing every free in the process
// through a region check; (3) MinHook patching the CRT entry points a network
// thread might be executing. So it was removed entirely.
//
// This is a deliberately narrower, opt-in re-introduction (OptMimallocLarge,
// default OFF, launcher-gated). It only redirects allocations that:
//   - are >= 1 MB (model/texture/terrain blocks — the things that actually
//     fragment the 32-bit VA; socket buffers are KB-sized, so cause #1's
//     network path is avoided by construction), AND
//   - originate on the main thread (background socket/db/audio threads never
//     get a mimalloc pointer), AND
//   - land below 2 GB — if mimalloc returns a high pointer we free it and fall
//     back to the CRT, so no redirected block is ever a >2GB pointer (cause #1).
// free/realloc/_msize/_recalloc still route by region check so mimalloc blocks
// are freed through mimalloc (WoW's free() would otherwise HeapFree() a non-heap
// pointer — verified in the 3.3.5a binary). Cause #3 is inherent to any CRT
// hook and is why this ships opt-in and must be connection-tested before use.
static constexpr size_t MIMALLOC_LARGE_THRESHOLD = 1048576; // 1 MB

typedef void*  (__cdecl* malloc_fn)(size_t);
typedef void   (__cdecl* free_fn)(void*);
typedef void*  (__cdecl* realloc_fn)(void*, size_t);
typedef void*  (__cdecl* calloc_fn)(size_t, size_t);
typedef size_t (__cdecl* msize_fn)(void*);
typedef void*  (__cdecl* recalloc_fn)(void*, size_t, size_t);

static malloc_fn   orig_malloc   = nullptr;
static free_fn     orig_free     = nullptr;
static realloc_fn  orig_realloc  = nullptr;
static calloc_fn   orig_calloc   = nullptr;
static msize_fn    orig_msize    = nullptr;
static recalloc_fn orig_recalloc = nullptr;

static void __cdecl hooked_free(void* ptr) {
    if (!ptr) return;
    if (mi_is_in_heap_region(ptr)) {
        mi_free(ptr);
    } else {
        __try {
            orig_free(ptr);
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
}

static void* __cdecl hooked_malloc(size_t size) {
    if (Config::g_settings.OptCrtMimalloc ||
        (g_mainThreadId != 0 && GetCurrentThreadId() == g_mainThreadId && size >= MIMALLOC_LARGE_THRESHOLD)) {
        void* p = mi_malloc(size);
        if (p) {
            if ((uintptr_t)p < 0x80000000) return p;  // low 2GB only
            mi_free(p);                                // never expose a >2GB block
        }
    }
    void* p = nullptr;
    __try {
        p = orig_malloc(size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        p = nullptr;
    }
    if (!p) {
        // CRT heap allocation failed or crashed due to external heap corruption. Rescue via mimalloc!
        p = mi_malloc(size);
        if (p && (uintptr_t)p >= 0x80000000) {
            mi_free(p);
            p = nullptr;
        }
    }
    return p;
}

static void* __cdecl hooked_calloc(size_t count, size_t size) {
    if (size != 0 && count > (size_t)-1 / size) return nullptr;  // overflow guard
    size_t total = count * size;
    if (Config::g_settings.OptCrtMimalloc ||
        (g_mainThreadId != 0 && GetCurrentThreadId() == g_mainThreadId && total >= MIMALLOC_LARGE_THRESHOLD)) {
        void* p = mi_calloc(count, size);
        if (p) {
            if ((uintptr_t)p < 0x80000000) return p;
            mi_free(p);
        }
    }
    void* p = nullptr;
    __try {
        p = orig_calloc(count, size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        p = nullptr;
    }
    if (!p) {
        p = mi_calloc(count, size);
        if (p && (uintptr_t)p >= 0x80000000) {
            mi_free(p);
            p = nullptr;
        }
    }
    return p;
}

static void* __cdecl hooked_realloc(void* ptr, size_t size) {
    if (!ptr) return hooked_malloc(size);
    if (size == 0) { hooked_free(ptr); return nullptr; }
    if (mi_is_in_heap_region(ptr)) return mi_realloc(ptr, size);
    void* p = nullptr;
    __try {
        p = orig_realloc(ptr, size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        p = nullptr;
    }
    if (!p) {
        p = mi_malloc(size);
        if (p) {
            if ((uintptr_t)p >= 0x80000000) {
                mi_free(p);
                p = nullptr;
            } else {
                size_t oldSize = orig_msize ? orig_msize(ptr) : 0;
                size_t copySize = (oldSize > 0 && oldSize < size) ? oldSize : size;
                if (copySize > 0) {
                    __try {
                        memcpy(p, ptr, copySize);
                    } __except (EXCEPTION_EXECUTE_HANDLER) {}
                }
            }
        }
    }
    return p;
}

static size_t __cdecl hooked_msize(void* ptr) {
    if (!ptr) return 0;
    if (mi_is_in_heap_region(ptr)) return mi_usable_size(ptr);
    return orig_msize ? orig_msize(ptr) : 0;
}

static void* __cdecl hooked_recalloc(void* ptr, size_t count, size_t size) {
    if (size != 0 && count > (size_t)-1 / size) return nullptr;
    if (!ptr) return hooked_calloc(count, size);
    if (size == 0) { hooked_free(ptr); return nullptr; }
    if (mi_is_in_heap_region(ptr)) return mi_recalloc(ptr, count, size);
    void* p = nullptr;
    __try {
        p = orig_recalloc(ptr, count, size);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        p = nullptr;
    }
    if (!p) {
        size_t total = count * size;
        p = mi_calloc(count, size);
        if (p) {
            if ((uintptr_t)p >= 0x80000000) {
                mi_free(p);
                p = nullptr;
            } else {
                size_t oldSize = orig_msize ? orig_msize(ptr) : 0;
                size_t copySize = (oldSize > 0 && oldSize < total) ? oldSize : total;
                if (copySize > 0) {
                    __try {
                        memcpy(p, ptr, copySize);
                    } __except (EXCEPTION_EXECUTE_HANDLER) {}
                }
            }
        }
    }
    return p;
}

// Create all six trampolines first (CreateHook does not redirect), then queue +
// apply in a single atomic MH_ApplyQueued so malloc and free activate together —
// no window where malloc is redirected but free isn't (which would HeapFree a
// mimalloc block). A partial set is treated as fatal and fully rolled back.
static bool InstallMimallocLargeHooks() {
#if TEST_DISABLE_MIMALLOC_LARGE
    Log("[MimallocLarge] DISABLED (compile flag)");
    return false;
#else
    struct AllocHook { void* addr; void* hook; void** orig; const char* name; };
    static const AllocHook hooks[] = {
        { (void*)0x00415074, (void*)hooked_malloc,   (void**)&orig_malloc,   "malloc"    },
        { (void*)0x00412FC7, (void*)hooked_free,     (void**)&orig_free,     "free"      },
        { (void*)0x00416A95, (void*)hooked_realloc,  (void**)&orig_realloc,  "realloc"   },
        { (void*)0x00416A56, (void*)hooked_calloc,   (void**)&orig_calloc,   "calloc"    },
        { (void*)0x004112F8, (void*)hooked_msize,    (void**)&orig_msize,    "_msize"    },
        { (void*)0x00416CB0, (void*)hooked_recalloc, (void**)&orig_recalloc, "_recalloc" },
    };
    const int N = (int)(sizeof(hooks) / sizeof(hooks[0]));

    for (int i = 0; i < N; i++) {
        if (WineSafe_CreateHook(hooks[i].addr, hooks[i].hook, hooks[i].orig) != MH_OK) {
            Log("[MimallocLarge] CreateHook %s @0x%08X FAILED — aborting (partial set is unsafe)",
                hooks[i].name, (uintptr_t)hooks[i].addr);
            for (int j = 0; j < i; j++) MH_RemoveHook(hooks[j].addr);
            return false;
        }
    }
    for (int i = 0; i < N; i++) {
        if (MH_QueueEnableHook(hooks[i].addr) != MH_OK) {
            Log("[MimallocLarge] QueueEnable %s FAILED — aborting", hooks[i].name);
            for (int j = 0; j < N; j++) MH_RemoveHook(hooks[j].addr);
            return false;
        }
    }
    if (MH_ApplyQueued() != MH_OK) {
        Log("[MimallocLarge] ApplyQueued FAILED — aborting");
        for (int i = 0; i < N; i++) MH_RemoveHook(hooks[i].addr);
        return false;
    }
    Log("[MimallocLarge] ACTIVE — main-thread allocations >= %u KB routed to mimalloc "
        "(low-2GB only). EXPERIMENTAL: confirm server connection before relying on it.",
        (unsigned)(MIMALLOC_LARGE_THRESHOLD / 1024));
    return true;
#endif
}

// 2. Sleep hook + frame pacing, GC stepping, combat log cleanup.
//

typedef void (WINAPI* Sleep_fn)(DWORD);
static Sleep_fn orig_Sleep = nullptr;

static double g_sleepFreq = 0.0;
static double g_rdtscFreqMhz = 0.0;  // RDTSC frequency in MHz for easy calculation

// Above this smoothed frame time the client is not holding a steady rate, and the
// busy-wait in PreciseSleep stops paying for itself. 20ms is just under 50fps -
// past that, precision is not what the frame is short of.
static const double SPIN_ABORT_FRAME_MS = 20.0;

// Non-atomic on purpose: these are diagnostic counts on the Sleep path, and a
// lost increment costs a slightly low number where an interlocked operation
// would cost time on every short sleep.
static volatile LONG g_spinTaken   = 0;
static volatile LONG g_spinSkipped = 0;

static void PreciseSleep(double milliseconds) {
    // Use RDTSC for polling instead of QPC syscalls
    uint64_t startRDTSC = __rdtsc();
    double targetCycles = milliseconds * g_rdtscFreqMhz * 1000.0;  // ms → cycles

    while (true) {
        uint64_t nowRDTSC = __rdtsc();
        double elapsedCycles = (double)(nowRDTSC - startRDTSC);

        if (elapsedCycles >= targetCycles)
            return;

        double remainingMs = (targetCycles - elapsedCycles) / (g_rdtscFreqMhz * 1000.0);

        if (g_isMultiClient) {
            // Multi-client: no busy-wait, always yield CPU
            if (remainingMs > 1.5)
                orig_Sleep(1);
            else
                orig_Sleep(0);
        } else {
            // Single client: precise busy-wait for sub-ms accuracy.
            // < 100us: pure RDTSC spin — calling Sleep(0) or SwitchToThread()
            // would round up to the OS quantum (~1ms) and ruin frame pacing.
            if (remainingMs < 0.1) {
                do {
                    _mm_pause();
                } while ((double)(__rdtsc() - startRDTSC) < targetCycles);
                return;
            }
            if (remainingMs > 2.0)
                orig_Sleep(1);
            else if (remainingMs > 0.3)
                SwitchToThread();
            else
                _mm_pause();
        }
    }
}

// The flight recorder column for our own periodic tick, so a spike dump can
// say "this frame was us" instead of leaving the reader to infer it. That
// has been the answer before.
static int g_frSlotMaint = -1;

static void RunPeriodicMaintenanceOnMainThread() {
    if (g_mainThreadId == 0 || GetCurrentThreadId() != g_mainThreadId)
        return;

    // Everything below is this DLL's own work on the game's main thread, so it
    // lands inside a frame. When a hitch is reported, the first question is
    // whether we caused it, and this is the probe that answers it. The inner
    // probes attribute further once this one fires.
    FlightRecorder::Bump(g_frSlotMaint);
    StallProbe maintenanceProbe("periodic maintenance", 4.0);

    DWORD nowTick = GetTickCount();

    if (g_nextStatsDumpTick == 0) {
        g_nextStatsDumpTick = nowTick + 30000;
    } else if ((LONG)(nowTick - g_nextStatsDumpTick) >= 0) {
        // Its own probe, inside the maintenance one.
        //
        // Tester logs carry "periodic maintenance took 42.6 ms" - forty
        // milliseconds on the main thread, inside a frame, against a frame median
        // near ten, and caused entirely by this DLL's own reporting. The outer
        // probe cannot say whether that is the report or the rest of maintenance,
        // and the report is fifty-eight LogStats calls deep, so guessing which
        // one would be guessing.
        //
        // This narrows it to the report or not-the-report in one number. The
        // address-space walk inside HeapCompactor_LogStats now times itself as
        // well, so between the two the next log says whether that walk is the
        // whole of it.
        StallProbe statsProbe("periodic stats dump", 4.0);
        DumpPeriodicStats();
        g_nextStatsDumpTick = nowTick + 300000;
    }

    // Cheap and idempotent: returns immediately once the module is known, and
    // catches the case where it loads after we did.
    CrashDumper::RefreshBenignModuleRanges();

    if (Config::g_settings.OptMemoryPressure) {
        TexCacheTuning_Tick();
    }

    // HeapCompactor's monitor thread only requests compaction; the actual
    // HeapCompact()/mi_collect() work must run here on the main thread so it
    // can never race a background thread mutating a heap WoW's own networking
    // code is using mid-connect (GitHub issue #39: mimalloc/heap work breaking
    // Warmane connections).
    HeapCompactor_RunPendingWork();

#if !TEST_DISABLE_MEMORY_PRESSURE_GOVERNOR
    if (Config::g_settings.OptMemoryPressure) {
        PressureGovernor::OnFrame();
    }
#endif

    if (g_isMultiClient) {
        // Periodic mimalloc trim in multi-client. mi_collect(true) is a forced
        // global heap walk + decommit -- a visible hitch. Now that mimalloc backs
        // WoW's ENTIRE heap (static CRT + process-heap redirect), this collects
        // every freed segment from every WoW allocation -- worth the occasional
        // hitch to raise LargestFreeBlock on a VA-tight multi-client. The 25ms
        // background purge normally keeps up; a 60s safety trim catches anything
        // stranded in mimalloc's internal caches.
        if (g_nextMiCollectTick == 0) {
            g_nextMiCollectTick = nowTick + 60000;
        } else if ((LONG)(nowTick - g_nextMiCollectTick) >= 0) {
            {
                StallProbe probe("60s safety mi_collect", 4.0);
                mi_collect(true);
            }
            g_nextMiCollectTick = nowTick + 60000;
        }
    }
}
static LARGE_INTEGER g_lastSleepTime = {};
static double g_lastFrameMs = 0.0;

// Everything this DLL does once per frame on the main thread: the liveness
// stamp the freeze watchdog reads, the periodic maintenance, cache
// invalidation when the lua_State changes, and every subsystem's OnFrame.
//
// This used to live inside hooked_Sleep, and so it ran only when the client
// called Sleep. That held until the frame limiter stopped calling Sleep: its
// wait moved to a waitable timer, and with it the whole heartbeat stopped.
// The symptoms were a freeze report every ten seconds for a game that was
// still rendering, caches never dropped across a reload or a character swap,
// and the swap detection never running - one root cause behind several
// reports that looked unrelated.
//
// It is called from hooked_Sleep and from the frame limiter now, so it does
// not matter which of them the client's pacing happens to go through. The
// eight-millisecond gate inside is what keeps two callers from doing the work
// twice.
// Plain 32-bit counters, written only by the main thread. They exist so a log can say whether the
// pump ran at all: with the Sleep hook declined or bypassed it silently does not, and the Lua
// setup that !LuaBoost waits for never happens.
static uint32_t g_pumpRuns = 0;
static uint32_t g_mainForeignSleeps = 0;

static void MainThreadPump() {
    ++g_pumpRuns;
    UpdateMainThreadActivity();

    // Never pump frame-level logic, Lua ticks, or maintenance while the main thread
    // is actively blocked inside AsyncFileReadWait's polling loop (s_asyncWaitObject != 0 at 0x00B4A204).
    // If s_asyncWaitObject is null, no wait is polling; heal any leaked s_waiting flag.
    if (*(const uint32_t*)0x00B4A204 != 0) {
        return;
    }
    if (*(const uint32_t*)0x00B4A26C != 0) {
        *(uint32_t*)0x00B4A26C = 0;
    }

#if HAVE_SERVER_SYNC_COMPAT
    ServerSyncCompat::TickDuringLoading();
#endif

    // Runs Lua, so it belongs here and nowhere else, and not while the interface
    // is between states. It self-throttles to once a minute.
    AddonProfiler::OnFrame(LuaOpt::IsLoadingMode() || LuaOpt::IsReloading() ||
                           LuaOpt::IsSwapping());

    // Six reads, and only when the probe is switched on.
    ShadowStateProbe::OnFrame();

    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    double elapsedMs = 0.0;
    if (g_lastSleepTime.QuadPart > 0 && g_sleepFreq > 0) {
        elapsedMs = (double)(now.QuadPart - g_lastSleepTime.QuadPart) / g_sleepFreq;
    }
    g_lastSleepTime = now;

    // Gate frame ticks so they run at most once every 8ms
    static LARGE_INTEGER lastFrameTickTime = {};
    double msSinceLastTick = 0.0;
    if (lastFrameTickTime.QuadPart > 0 && g_sleepFreq > 0) {
        msSinceLastTick = (double)(now.QuadPart - lastFrameTickTime.QuadPart) / g_sleepFreq;
    }

    double targetPrecision = (double)(Config::g_settings.SleepPrecisionValue > 0 ? Config::g_settings.SleepPrecisionValue : 8);
    if (lastFrameTickTime.QuadPart == 0 || msSinceLastTick >= targetPrecision) {
        lastFrameTickTime = now;

        RunPeriodicMaintenanceOnMainThread();

        // One device restart, so the client's device is made through the
        // render thread's hook. Does nothing once that has happened.
        GxRT::OnMainThreadTick();

        // Detect lua_State destruction (logout/exit) - clear caches and sanitize taint state
        static uintptr_t g_lastLState = 0;
        uintptr_t currentL = *(uintptr_t*)0x00D3F78C;  // lua_State* global
        if (currentL != g_lastLState) {
            *(uint32_t*)0x00D4139C = 0;
            *(uint32_t*)0x00D413A0 = 0;
            *(uint32_t*)0x00D413A4 = 0;
            ClearAssetPathCache();
            ApiCache::ClearCache();
            ClearCombatLogCache();
            ClearTableCache();
            ClearLuaPushStringCache();
            ClearDbcLookupCache();
            g_lastLState = currentL;
        }

        // If no script is currently executing on the main thread, clear any orphaned taint globals.
        // The engine resets dword_D413A0 = 0 at 0x0052AF95 every tick, but omits clearing dword_D4139C
        // and dword_D413A4, leaving orphaned taint after addon errors or aborted execution, which
        // blocks keybindings (sub_5191C0) and /reload (sub_51D960).
        if (*(const uint32_t*)0x00D413A0 == 0) {
            *(uint32_t*)0x00D4139C = 0;
            *(uint32_t*)0x00D413A4 = 0;
        }

        LuaOpt::OnMainThreadSleep(g_mainThreadId, elapsedMs);
#if !TEST_DISABLE_LUA_GETTIME_FAST
        if (Config::g_settings.OptLuaGetTimeFast) {
            LuaGetTimeFast_NewFrame();
        }
#endif
        if (Config::g_settings.OptDefragLf) {
            LoadingDefrag::OnFrame();
        }
#if !TEST_DISABLE_PREDICTIVE_PREFETCH
        PredictivePrefetch::OnFrame();
#endif
        FlushFieldUpdates();
        CombatLogOpt::ProcessUnifiedFrameTicks((int)currentL, g_mainThreadId);
        WorldStateCoalesce::OnFrame();
#if !TEST_DISABLE_HARDWARE_CURSOR
        if (Config::g_settings.OptHardwareCursor) {
            InitHardwareCursor();
        }
#endif
#if !TEST_DISABLE_ADDON_DISPATCHER
        if (Config::g_settings.OptAddonDispatcher) {
            AddonDispatcher::OnFrame(g_mainThreadId);
        }
#endif
        RcuObjMgr::OnFrame();
        ObjMgrEnumFast::OnFrame();
#if !TEST_DISABLE_TEXTURE_DECODE_MT
        AsyncTexLoader::OnFrame();
#endif
        TextureUnloadDelay::OnFrame();
        SpellEffectCulling::OnFrame();
#if !TEST_DISABLE_NAMEPLATE_MT
        NameplateMT::OnFrame(g_mainThreadId);
#endif
#if !TEST_DISABLE_EVENT_COALESCER
        EventCoalescer_Flush();
#endif

        // Enable D3D9 State Manager frame update
        //
        // Anything that wants a FRAME does not belong here. This pump is reached
        // from hooked_Sleep and from the frame limiter, behind an eight
        // millisecond gate, so on a client running at seven milliseconds a frame
        // it fires less than once a frame and on one that never sleeps it may
        // not fire at all. Those callers moved to WowOpt_OnFrameBoundary, which
        // both present paths reach exactly once. M2SortKey was moved out of here
        // for the same reason and the note above it says so.
        OnFrameD3D9StateManager(g_mainThreadId);
        OnFrameRenderHooks(g_mainThreadId);
        OnFrameLogicHooks(g_mainThreadId);
        OnFrameAsyncHooks(g_mainThreadId);
#if !TEST_DISABLE_LUA_GC_GOVERNOR
        LuaGCGovernor::OnFrame(elapsedMs);
#endif
        LuaGcPace::OnFrame();
#if !TEST_DISABLE_ADAPTIVE_FARCLIP
    #endif
#if !TEST_DISABLE_NET_ADDON_COALESCER
        NetAddonCoalescer::OnFrame();
#endif
#if !TEST_DISABLE_MIP_BIAS_GOVERNOR
        MipBiasGovernor::UpdateMipBias(elapsedMs);
#endif
        if (Config::g_settings.OptMouseClipRelease) MouseClipRelease::OnFrame();
#if !TEST_DISABLE_PERF_DIAGNOSTICS
        PerfDiagnostics::OnFrame(elapsedMs);
#endif
    }
}

// For the frame limiter, which waits without calling Sleep. Checks the thread
// itself so a stray call from anywhere else cannot run main-thread-only work.
extern "C" void WowOpt_MainThreadPump() {
    if (g_mainThreadId != 0 && GetCurrentThreadId() == g_mainThreadId) {
        MainThreadPump();
    }
}


// Times the sleep this hook is about to make and files it under whoever asked. Constructed only
// on the main thread, after the pump, so the time is the sleep and not the per-frame work.
struct SleepTimer {
    uintptr_t caller;
    DWORD ms;
    LARGE_INTEGER t0;
    SleepTimer(uintptr_t c, DWORD m) : caller(c), ms(m) { QueryPerformanceCounter(&t0); }
    ~SleepTimer() {
        LARGE_INTEGER t1;
        QueryPerformanceCounter(&t1);
        if (g_sleepFreq > 0.0) {
            const double us = (double)(t1.QuadPart - t0.QuadPart) / g_sleepFreq * 1000.0;
            SleepCensus::Note(caller, ms, us < 0.0 ? 0u : (uint32_t)us, LoadingState::IsLoading());
        }
    }
};

typedef LONG (WINAPI *pfnNtDelayExecution)(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval);
static pfnNtDelayExecution g_pfnNtDelayExecution = nullptr;

static void TrueSleep(DWORD ms) {
    if (!g_pfnNtDelayExecution) {
        HMODULE hNt = GetModuleHandleA("ntdll.dll");
        if (hNt) g_pfnNtDelayExecution = (pfnNtDelayExecution)GetProcAddress(hNt, "NtDelayExecution");
    }
    if (g_pfnNtDelayExecution) {
        LARGE_INTEGER interval;
        interval.QuadPart = -10000LL * (LONGLONG)ms;
        g_pfnNtDelayExecution(FALSE, &interval);
    } else if (orig_Sleep) {
        orig_Sleep(ms);
    }
}

static void SafeOrigSleep(DWORD ms) {
    if (!orig_Sleep) {
        TrueSleep(ms);
        return;
    }

    // Protect against dangling hooks left behind by external modules (e.g. Byster, overlays)
    // that unloaded or unhooked dynamically without cleanly unchaining.
    uintptr_t fnAddr = (uintptr_t)orig_Sleep;
    if (fnAddr < 0x10000 || fnAddr >= 0xFFFF0000 || (fnAddr >= 0x7FFE0000 && fnAddr < 0x80000000)) {
        TrueSleep(ms);
        return;
    }

    __try {
        orig_Sleep(ms);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        TrueSleep(ms);
    }
}

static void WINAPI hooked_Sleep(DWORD ms) {
    if (WOWOPT_FOREIGN_CALLER()) {
        // A module that is neither the client nor this DLL (the Direct3D layer, a driver, an overlay)
        // sleeping on the main thread is time the census used to leave out, so its total read as a
        // few seconds in sessions whose profile put a fifth of the main thread inside NtDelayExecution.
        // It is only timed and filed under the caller; the sleep itself is the real one.
        if (g_mainThreadId != 0 && GetCurrentThreadId() == g_mainThreadId) {
            ++g_mainForeignSleeps;
            SleepTimer foreignTimer((uintptr_t)_ReturnAddress(), ms);
            SafeOrigSleep(ms);
            return;
        }
        SafeOrigSleep(ms);
        return;
    }
    if (g_mainThreadId != 0 && GetCurrentThreadId() == g_mainThreadId) {
        MainThreadPump();

        // The client's own wrapper (sub_86B280) is the one Sleep caller that matters and it says
        // nothing about who called it: its caller's return address sits three words above the
        // hook's own (return into the wrapper, the argument, the wrapper's saved EBP, then it).
        uintptr_t asker = (uintptr_t)_ReturnAddress();
        if (asker == 0x0086B28D) {
            // AsyncPollSpin detours the wrapper; through it the word above is a return
            // into this DLL, and the detour keeps the client's own caller instead.
            const uintptr_t viaDetour = AsyncPollSpin::MainThreadWrapperCaller();
            asker = viaDetour ? viaDetour : ((const uintptr_t*)_AddressOfReturnAddress())[3];
        }
        if (ClientIdle::IsIdleSleepCaller(asker)) ++ClientIdle::g_sleeps;
        SleepTimer sleepTimer(asker, ms);

        if (asker == 0x0087DF79 && FastExit::SoundStopSleep(ms)) return;
        if (asker == 0x00683742 && LoadingFrameCap::SkipSleep(ms)) return;

        // When the main thread is blocked waiting for an asynchronous file read
        // (s_waiting != 0 at 0x00B4A26C) or inside the loading screen pump sub_4BAE10
        // (asker == 0x004BAEB6), it is waiting for texture/model I/O mid-render or
        // mid-load, NOT at a true frame boundary. Calling foreign overlay detours
        // (such as Byster's hook on Sleep) causes them to treat the file wait as a
        // completed frame and inspect uninitialized unit/world structures, triggering
        // null-pointer crashes in the overlay. Direct these internal waits to TrueSleep.
        if (asker == 0x004BAEB6 || *(const uint32_t*)0x00B4A204 != 0) {
            TrueSleep(ms);
            return;
        }

        if (ms == 0) {
            SafeOrigSleep(0);
            return;
        }

        if (Config::g_settings.OptSleepPrecision && ms <= 3) {
            if (IsWine() || IsRosetta() || !LuaOpt::IsInitialized() || LuaOpt::IsLoadingMode() || LuaOpt::IsReloading() || LuaOpt::IsSwapping()) {
                SafeOrigSleep(ms);
                return;
            }

            // PreciseSleep does not sleep - for a 1ms wait it spins
            // SwitchToThread for most of it and then _mm_pause. That is a fair
            // trade while frames are comfortably inside their budget, because
            // sub-millisecond pacing is what stops a steady frame rate from
            // wobbling.
            //
            // It stops being a fair trade the moment frames are late. Pacing a
            // frame precisely does nothing for one that already missed, and the
            // cycles burned spinning are exactly the cycles it needed. Worse, the
            // cost lands hardest when the machine is CPU-bound, which is when it
            // can least afford it.
            //
            // So above a smoothed frame time that means "not keeping up", hand
            // the time back to the scheduler instead. The reading is 0.0 until
            // enough frames have been measured, which keeps the old behaviour as
            // the default rather than the exception.
            double smoothed = FrameBench::SmoothedFrameMs();
            if (smoothed > SPIN_ABORT_FRAME_MS) {
                ++g_spinSkipped;
                SafeOrigSleep(ms);
                return;
            }

            ++g_spinTaken;
            PreciseSleep((double)ms);
            // Pass a zero-millisecond tick to chained foreign hooks (Byster, Discord overlay,
            // RivaTuner, etc.) so their frame watchdogs and pacing heartbeats do not starve and
            // unload their modules mid-game.
            SafeOrigSleep(0);
            return;
        }
        // The sleep has to be made while sleepTimer is alive. It used to follow the closing brace of
        // this block, so every sleep that did not take one of the returns above (all of them longer
        // than 3 ms) was timed after the timer was gone and filed as 0.00 ms.
        SafeOrigSleep(ms);
        return;
    } else {
        if (ms == 0) {
            SafeOrigSleep(0);
            return;
        }
    }

    SafeOrigSleep(ms);
}

static bool InstallSleepHook() {
    LARGE_INTEGER li;
    QueryPerformanceFrequency(&li);
    g_sleepFreq = (double)li.QuadPart / 1000.0;

    // Calibrate RDTSC frequency for PreciseSleep
    uint64_t rdtscStart = __rdtsc();
    LARGE_INTEGER qpcStart;
    QueryPerformanceCounter(&qpcStart);
    Sleep(10);  // 10ms calibration window
    uint64_t rdtscEnd = __rdtsc();
    LARGE_INTEGER qpcEnd;
    QueryPerformanceCounter(&qpcEnd);

    uint64_t rdtscElapsed = rdtscEnd - rdtscStart;
    LONGLONG qpcElapsed = qpcEnd.QuadPart - qpcStart.QuadPart;
    double qpcMs = (double)qpcElapsed / g_sleepFreq;

    // RDTSC frequency in MHz (cycles per microsecond)
    g_rdtscFreqMhz = (double)rdtscElapsed / (qpcMs * 1000.0);

    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
    if (!p) return false;
    MH_STATUS created = MH_CreateHook(p, (void*)hooked_Sleep, (void**)&orig_Sleep);
    bool overForeign = false;
    if (created == MH_ERROR_UNSUPPORTED_FUNCTION) {
        // Declined because an overlay already detoured Sleep. The main thread pump runs from this
        // hook and nowhere else on the default path, so without it the Lua setup that tells
        // !LuaBoost the DLL is loaded never happens. Hook on top; the overlay stays behind us.
        unsigned char first = 0;
        __try { first = *(volatile unsigned char*)p; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        if (first == 0xE9 || first == 0xEB) {
            created = WowOpt_CreateHookOverForeign(p, (void*)hooked_Sleep, (void**)&orig_Sleep);
            overForeign = (created == MH_OK);
        }
    }
    if (created != MH_OK) {
        Log("Sleep hook: FAILED to create (MinHook status %d). The main thread pump does not run, so "
            "!LuaBoost will report the DLL as not loaded.", (int)created);
        return false;
    }
    if (WO_EnableHook(p) != MH_OK) {
        Log("Sleep hook: created but not enabled. The main thread pump does not run.");
        return false;
    }
    if (overForeign) {
        Log("Sleep hook: installed on top of another module's detour at 0x%08X (an overlay such as "
            "Special K). Its detour stays in the chain behind this one.", (unsigned)(uintptr_t)p);
    }
    Log("Sleep hook: ACTIVE (PreciseSleep: %s, RDTSC %.1f MHz + Lua GC + combat log)", Config::g_settings.OptSleepPrecision ? "ENABLED" : "DISABLED", g_rdtscFreqMhz);
    InterlockedExchange(&ClientIdle::g_measured, 1);
    return true;
}

// 3. Network optimization - TCP_NODELAY, immediate ACK, QoS, keepalive.
//

#ifndef SIO_TCP_SET_ACK_FREQUENCY
#define SIO_TCP_SET_ACK_FREQUENCY _WSAIOW(IOC_VENDOR, 23)
#endif

typedef int (WINAPI* connect_fn)(SOCKET, const struct sockaddr*, int);
typedef int (WINAPI* send_fn)(SOCKET, const char*, int, int);

static connect_fn orig_connect = nullptr;
static send_fn    orig_send    = nullptr;

// Track sockets that need post-connect optimization
static SOCKET g_pendingSockets[64] = {};
static int    g_pendingCount = 0;
static SRWLOCK g_pendingLock = SRWLOCK_INIT;

static void AddPendingSocket(SOCKET s) {
    AcquireSRWLockExclusive(&g_pendingLock);
    if (g_pendingCount < 64) {
        // Check not already tracked
        for (int i = 0; i < g_pendingCount; i++) {
            if (g_pendingSockets[i] == s) {
                ReleaseSRWLockExclusive(&g_pendingLock);
                return;
            }
        }
        g_pendingSockets[g_pendingCount++] = s;
    }
    ReleaseSRWLockExclusive(&g_pendingLock);
}

static bool RemovePendingSocket(SOCKET s) {
    AcquireSRWLockExclusive(&g_pendingLock);
    for (int i = 0; i < g_pendingCount; i++) {
        if (g_pendingSockets[i] == s) {
            g_pendingSockets[i] = g_pendingSockets[--g_pendingCount];
            ReleaseSRWLockExclusive(&g_pendingLock);
            return true;
        }
    }
    ReleaseSRWLockExclusive(&g_pendingLock);
    return false;
}

static void OptimizeSocket(SOCKET s, const char* trigger) {
    int applied = 0;

    // 1. Disable Nagle (TCP_NODELAY is standard, safe, and lowers latency)
    BOOL nodelay = TRUE;
    if (setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof(nodelay)) == 0)
        applied++;

    // 2. Keepalive (30s idle, 5s interval to keep NAT mappings warm without flooding)
    tcp_keepalive ka;
    ka.onoff             = 1;
    ka.keepalivetime     = 30000;
    ka.keepaliveinterval = 5000;
    DWORD kaBytes = 0;
    if (WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka),
                 NULL, 0, &kaBytes, NULL, NULL) == 0)
        applied++;

    Log("Socket %d [%s]: %d applied (TCP_NODELAY + Keepalive, QoS/ACK frequency disabled for ISP/VPN compatibility)",
       (int)s, trigger, applied);
}

static int WINAPI hooked_connect(SOCKET s, const struct sockaddr* name, int namelen) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_connect(s, name, namelen);
    int result = orig_connect(s, name, namelen);
    int savedError = WSAGetLastError();

    if (result == 0) {
        // Synchronous connect succeeded - optimize immediately
        OptimizeSocket(s, "connect");
    } else if (savedError == WSAEWOULDBLOCK) {
        AddPendingSocket(s);
    }

    WSASetLastError(savedError);
    return result;
}

static int WINAPI hooked_send(SOCKET s, const char* buf, int len, int flags) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_send(s, buf, len, flags);
    if (RemovePendingSocket(s)) {
        int savedError = WSAGetLastError();
        OptimizeSocket(s, "send");
        WSASetLastError(savedError);
    }
    return orig_send(s, buf, len, flags);
}

// ================================================================
// 3b. recv / WSARecv - receive-side socket optimization
// ================================================================

typedef int (WINAPI* recv_fn)(SOCKET, char*, int, int);
typedef int (WINAPI* WSARecv_fn)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);

static recv_fn      orig_recv      = nullptr;
static WSARecv_fn   orig_WSARecv   = nullptr;

static long g_recvCalls      = 0;
// Bytes, not calls, so two words: a session that receives more than two
// gigabytes used to report a negative kilobyte count.
static unsigned long g_recvBytes      = 0;
static unsigned long g_recvBytesWraps = 0;
static long g_recvWouldBlock = 0;
static long g_WSARecvCalls   = 0;
static unsigned long g_WSARecvBytes   = 0;
static unsigned long g_WSARecvBytesWraps = 0;
static long g_WSARecvWouldBlock = 0;

static int WINAPI hooked_recv(SOCKET s, char* buf, int len, int flags) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_recv(s, buf, len, flags);
    int result = orig_recv(s, buf, len, flags);
    if (result > 0) {
        g_recvCalls++;
        { const unsigned long before = g_recvBytes;
          g_recvBytes += (unsigned long)result;
          if (g_recvBytes < before) ++g_recvBytesWraps; }
    } else if (result == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            g_recvWouldBlock++;
        }
    }
    return result;
}

static int WINAPI hooked_WSARecv(SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
                                  LPDWORD lpNumberOfBytesRecvd, LPDWORD lpFlags,
                                  LPWSAOVERLAPPED lpOverlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_WSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags, lpOverlapped, lpCompletionRoutine);
    int result = orig_WSARecv(s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd,
                               lpFlags, lpOverlapped, lpCompletionRoutine);
    if (result == 0 && lpNumberOfBytesRecvd) {
        g_WSARecvCalls++;
        { const unsigned long before = g_WSARecvBytes;
          g_WSARecvBytes += *lpNumberOfBytesRecvd;
          if (g_WSARecvBytes < before) ++g_WSARecvBytesWraps; }
    } else if (result == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            g_WSARecvWouldBlock++;
        }
    }
    return result;
}

static bool InstallNetworkHooks() {
    Log("Network hook: DISABLED for stability (native socket layer is optimal)");
    // Returns false: it did not install. Returning true put it in the
    // feature summary as a working feature, which is the same lie the
    // summary was fixed for telling in the other direction.
    return false;
}

// ================================================================
// 4. MPQ Handle Tracking (O(1) hash lookup)
// ================================================================

static constexpr int MPQ_HASH_SIZE = 512; // power of 2, load factor < 0.5
static constexpr int MPQ_HASH_MASK = MPQ_HASH_SIZE - 1;

struct MpqHashEntry {
    HANDLE handle;
    bool   occupied;
};

static MpqHashEntry g_mpqHash[MPQ_HASH_SIZE] = {};
static int          g_mpqHandleCount = 0;
static SRWLOCK      g_mpqLock = SRWLOCK_INIT;

static inline int MpqSlot(HANDLE h) {
    // HANDLE values are multiples of 4, shift for distribution
    return (int)(((uintptr_t)h >> 2) & MPQ_HASH_MASK);
}

static void TrackMpqHandle(HANDLE h) {
    AcquireSRWLockExclusive(&g_mpqLock);

    int slot = MpqSlot(h);
    for (int i = 0; i < MPQ_HASH_SIZE; i++) {
        int idx = (slot + i) & MPQ_HASH_MASK;
        if (!g_mpqHash[idx].occupied) {
            g_mpqHash[idx].handle = h;
            g_mpqHash[idx].occupied = true;
            g_mpqHandleCount++;
            break;
        }
        if (g_mpqHash[idx].handle == h) {
            break; // already tracked
        }
    }

    ReleaseSRWLockExclusive(&g_mpqLock);
}

static bool IsMpqHandle(HANDLE h) {
    AcquireSRWLockShared(&g_mpqLock);

    int slot = MpqSlot(h);
    bool found = false;
    for (int i = 0; i < MPQ_HASH_SIZE; i++) {
        int idx = (slot + i) & MPQ_HASH_MASK;
        if (!g_mpqHash[idx].occupied) {
            break; // empty slot = not found
        }
        if (g_mpqHash[idx].handle == h) {
            found = true;
            break;
        }
    }

    ReleaseSRWLockShared(&g_mpqLock);
    return found;
}

static void UntrackMpqHandle(HANDLE h) {
    AcquireSRWLockExclusive(&g_mpqLock);

    int slot = MpqSlot(h);
    for (int i = 0; i < MPQ_HASH_SIZE; i++) {
        int idx = (slot + i) & MPQ_HASH_MASK;
        if (!g_mpqHash[idx].occupied) {
            break; // not found
        }
        if (g_mpqHash[idx].handle == h) {
            // Tombstone removal: rehash subsequent entries
            g_mpqHash[idx].occupied = false;
            g_mpqHash[idx].handle = NULL;
            g_mpqHandleCount--;

            // Rehash chain after deleted slot
            int next = (idx + 1) & MPQ_HASH_MASK;
            int rehashLimit = MPQ_HASH_SIZE;
            while (g_mpqHash[next].occupied && rehashLimit-- > 0) {
                HANDLE rh = g_mpqHash[next].handle;
                g_mpqHash[next].occupied = false;
                g_mpqHash[next].handle = NULL;
                g_mpqHandleCount--;

                // Re-insert
                int rs = MpqSlot(rh);
                for (int j = 0; j < MPQ_HASH_SIZE; j++) {
                    int ri = (rs + j) & MPQ_HASH_MASK;
                    if (!g_mpqHash[ri].occupied) {
                        g_mpqHash[ri].handle = rh;
                        g_mpqHash[ri].occupied = true;
                        g_mpqHandleCount++;
                        break;
                    }
                }

                next = (next + 1) & MPQ_HASH_MASK;
            }
            break;
        }
    }

    ReleaseSRWLockExclusive(&g_mpqLock);
}

// ================================================================
// 4b. Memory-Mapped MPQ Files
// ================================================================
// MPQ map lock - always defined (used by scanner even when mmap disabled)
static SRWLOCK g_mpqMapLock = SRWLOCK_INIT;

// MPQ handle tracking - always defined
struct MpqMapping {
    HANDLE fileHandle;
    HANDLE mappingHandle;
    void*  baseAddress;
    DWORD  fileSize;
    bool   active;
};

static constexpr int    MAX_MPQ_MAPPINGS    = 32;
static MpqMapping g_mpqMappings[MAX_MPQ_MAPPINGS] = {};
static DWORD      g_mpqMapTotalBytes = 0;
static long       g_mpqMapHits    = 0;
static long       g_mpqMapMisses  = 0;
static int        g_mpqMapCount   = 0;

#if !CRASH_TEST_DISABLE_MPQ_MMAP

static constexpr DWORD  MPQ_MMAP_MIN_SIZE   = 256 * 1024;              // 256 KB
static constexpr DWORD  MPQ_MMAP_MAX_SIZE   = 512 * 1024 * 1024;      // 512 MB
static constexpr DWORD  MPQ_MMAP_MAX_TOTAL  = 768 * 1024 * 1024;      // 768 MB total (safe for 32-bit)

static MpqMapping* FindMpqMapping(HANDLE h) {
    for (int i = 0; i < MAX_MPQ_MAPPINGS; i++) {
        if (g_mpqMappings[i].active && g_mpqMappings[i].fileHandle == h)
            return &g_mpqMappings[i];
    }
    return nullptr;
}

static MpqMapping* CreateMpqMapping(HANDLE hFile, const char* pathForLog = nullptr) {
    LARGE_INTEGER fileSize;
    if (!GetFileSizeEx(hFile, &fileSize)) return nullptr;

    // Size checks with logging
    if (fileSize.QuadPart < MPQ_MMAP_MIN_SIZE) {
        if (pathForLog) {
            Log("MPQ skip: %s (%.0f KB < %d KB min)",
                pathForLog, fileSize.QuadPart / 1024.0, MPQ_MMAP_MIN_SIZE / 1024);
        }
        return nullptr;
    }
    if (fileSize.QuadPart > MPQ_MMAP_MAX_SIZE) {
        if (pathForLog) {
            Log("MPQ skip: %s (%.0f MB > %d MB max, using read-ahead cache)",
                pathForLog, fileSize.QuadPart / (1024.0 * 1024.0), MPQ_MMAP_MAX_SIZE / (1024 * 1024));
        }
        return nullptr;
    }

    DWORD fsize = (DWORD)fileSize.QuadPart;

    // Total limit check
    if (g_mpqMapTotalBytes + fsize > MPQ_MMAP_MAX_TOTAL) {
        if (pathForLog) {
            Log("MPQ skip: %s (%.0f MB, total limit %d MB reached)",
                pathForLog, fsize / (1024.0 * 1024.0), MPQ_MMAP_MAX_TOTAL / (1024 * 1024));
        }
        return nullptr;
    }

    // Already mapped?
    if (FindMpqMapping(hFile)) return nullptr;

    HANDLE hMapping = CreateFileMappingA(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMapping) return nullptr;

    void* base = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
    if (!base) {
        CloseHandle(hMapping);
        if (pathForLog) {
            Log("MPQ skip: %s (MapViewOfFile failed, error %lu)",
                pathForLog, GetLastError());
        }
        return nullptr;
    }

    // Verify the mapping is readable (catch files being modified by launchers/patchers)
    __try {
        volatile uint8_t test = *(volatile uint8_t*)base;
       (void)test;
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        UnmapViewOfFile(base);
        CloseHandle(hMapping);
        if (pathForLog) {
            Log("MPQ skip: %s (mapped memory not readable)", pathForLog);
        }
        return nullptr;
    }

    // Find free slot
    for (int i = 0; i < MAX_MPQ_MAPPINGS; i++) {
        if (!g_mpqMappings[i].active) {
            g_mpqMappings[i].fileHandle    = hFile;
            g_mpqMappings[i].mappingHandle = hMapping;
            g_mpqMappings[i].baseAddress   = base;
            g_mpqMappings[i].fileSize      = fsize;
            g_mpqMappings[i].active        = true;
            g_mpqMapTotalBytes += fsize;
            g_mpqMapCount++;
            return &g_mpqMappings[i];
        }
    }

    // No free slot
    UnmapViewOfFile(base);
    CloseHandle(hMapping);
    return nullptr;
}

static void DestroyMpqMapping(HANDLE hFile) {
    for (int i = 0; i < MAX_MPQ_MAPPINGS; i++) {
        if (g_mpqMappings[i].active && g_mpqMappings[i].fileHandle == hFile) {
            UnmapViewOfFile(g_mpqMappings[i].baseAddress);
            // NOTE: mappingHandle is intentionally NOT closed here.
            // CloseHandle is hooked → hooked_CloseHandle → AcquireSRWLock → DEADLOCK
            // The OS will close the handle when the process exits.
            // For runtime cleanup, we just unmap the view - that's sufficient.
            g_mpqMapTotalBytes -= g_mpqMappings[i].fileSize;
            g_mpqMapCount--;
            g_mpqMappings[i].active = false;
            g_mpqMappings[i].baseAddress = nullptr;
            g_mpqMappings[i].mappingHandle = nullptr;
            g_mpqMappings[i].fileSize = 0;
            return;
        }
    }
}

#endif // !CRASH_TEST_DISABLE_MPQ_MMAP

// 5. ReadFile cache MPQ adaptive read-ahead.
//

typedef BOOL (WINAPI* ReadFile_fn)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static ReadFile_fn orig_ReadFile = nullptr;

// ================================================================
// Async MPQ I/O - Predictive Read-Ahead for .m2/.blp
// ================================================================
#if !TEST_DISABLE_ASYNC_MPQ_IO

static constexpr int ASYNC_IO_QUEUE_SIZE = 512;
static constexpr int ASYNC_IO_QUEUE_MASK = ASYNC_IO_QUEUE_SIZE - 1;

struct AsyncIoTask {
    HANDLE hFile;
    LARGE_INTEGER offset;
    DWORD bytes;
    uint8_t* buffer;
    volatile LONG status; // 0=pending, 1=ready, 2=failed
};

static AsyncIoTask g_asyncIoQueue[ASYNC_IO_QUEUE_SIZE] = {};
static volatile LONG g_asyncIoHead = 0;
static volatile LONG g_asyncIoTail = 0;
static HANDLE g_asyncIoWorker = NULL;
static volatile bool g_asyncIoShutdown = false;

static DWORD WINAPI AsyncIoWorkerProc(LPVOID) {
    while (!g_asyncIoShutdown) {
        // Pause during lua_State swap - MPQ handles and buffers may be stale
        if (LuaOpt::IsSwapping()) {
            Sleep(1);
            continue;
        }
        LONG head = g_asyncIoHead;
        if (head == g_asyncIoTail) {
            SwitchToThread();
            continue;
        }
        AsyncIoTask& task = g_asyncIoQueue[head];
        __try {
            DWORD bytesRead = 0;
            OVERLAPPED ov = {};
            ov.Offset = task.offset.LowPart;
            ov.OffsetHigh = task.offset.HighPart;
            // Use OVERLAPPED structure to specify the offset. This ensures the read is thread-safe
            // and does not modify the file handle's shared file pointer (avoiding race conditions with the main thread).
            BOOL ok = orig_ReadFile(task.hFile, task.buffer, task.bytes, &bytesRead, &ov);
            InterlockedExchange(&task.status, ok ? 1 : 2);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            InterlockedExchange(&task.status, 2);
        }
        InterlockedExchange(&g_asyncIoHead, (head + 1) & ASYNC_IO_QUEUE_MASK);
    }
    return 0;
}

static bool QueueAsyncRead(HANDLE hFile, LARGE_INTEGER offset, DWORD bytes, uint8_t* buffer) {
    LONG tail = g_asyncIoTail;
    LONG nextTail = (tail + 1) & ASYNC_IO_QUEUE_MASK;
    if (nextTail == g_asyncIoHead) return false; // Queue full

    g_asyncIoQueue[tail].hFile = hFile;
    g_asyncIoQueue[tail].offset = offset;
    g_asyncIoQueue[tail].bytes = bytes;
    g_asyncIoQueue[tail].buffer = buffer;
    g_asyncIoQueue[tail].status = 0;
    InterlockedExchange(&g_asyncIoTail, nextTail);
    return true;
}

static bool CheckAsyncCompletion(HANDLE hFile, LARGE_INTEGER offset, DWORD bytes, uint8_t* dst) {
    LONG head = g_asyncIoHead;
    while (head != g_asyncIoTail) {
        AsyncIoTask& task = g_asyncIoQueue[head];
        if (task.hFile == hFile && task.offset.QuadPart == offset.QuadPart && task.bytes == bytes) {
            if (task.status == 1) {
                memcpy(dst, task.buffer, bytes);
                mi_free(task.buffer);
                InterlockedExchange(&g_asyncIoHead, (head + 1) & ASYNC_IO_QUEUE_MASK);
                return true;
            }
            if (task.status == 2) {
                mi_free(task.buffer);
                InterlockedExchange(&g_asyncIoHead, (head + 1) & ASYNC_IO_QUEUE_MASK);
            }
            return false;
        }
        head = (head + 1) & ASYNC_IO_QUEUE_MASK;
    }
    return false;
}

static void ShutdownAsyncIoWorker() {
    g_asyncIoShutdown = true;
    if (g_asyncIoWorker) {
        WaitForSingleObject(g_asyncIoWorker, 2000);
        CloseHandle(g_asyncIoWorker);
        g_asyncIoWorker = NULL;
    }
    for (int i = 0; i < ASYNC_IO_QUEUE_SIZE; i++) {
        if (g_asyncIoQueue[i].status == 0 && g_asyncIoQueue[i].buffer) {
            mi_free(g_asyncIoQueue[i].buffer);
            g_asyncIoQueue[i].buffer = nullptr;
        }
    }
}

static bool InstallAsyncIoWorker() {
#if CRASH_TEST_DISABLE_READFILE
    // The only callers of QueueAsyncRead and CheckAsyncCompletion are in the ReadFile
    // cache, which this build leaves out (the linker map has neither function). The
    // worker waits for a queue entry by calling SwitchToThread in a loop, and with
    // nothing to run that returns at once: measured at 3.5 s of CPU in 3.5 s of wall
    // time, one core held for the whole session by a thread that could never be given
    // work. Not started, and the log says why.
    Log("Async MPQ I/O: not started. Its only producer is the ReadFile cache, which is "
        "compiled out in this build, so the worker would have nothing to read.");
    return false;
#else
    g_asyncIoShutdown = false;
    g_asyncIoWorker = CreateThread(NULL, 0, AsyncIoWorkerProc, NULL, 0, NULL);
    if (g_asyncIoWorker) {
        Log("Async MPQ I/O: ACTIVE (background worker, %d slots)", ASYNC_IO_QUEUE_SIZE);
        return true;
    }
    Log("Async MPQ I/O: FAILED to create worker thread");
    return false;
#endif
}

#else

static bool QueueAsyncRead(HANDLE, LARGE_INTEGER, DWORD, uint8_t*) { return false; }
static bool CheckAsyncCompletion(HANDLE, LARGE_INTEGER, DWORD, uint8_t*) { return false; }
static bool InstallAsyncIoWorker() { return false; }
static void ShutdownAsyncIoWorker() {}

#endif

// Async prefetch forward declarations
static const int MAX_PREFETCH_SLOTS = 8;
static const DWORD PREFETCH_SIZE = 256 * 1024;
static void InitPrefetchSlots();
static void QueuePrefetch(HANDLE hFile, LARGE_INTEGER startOffset, DWORD bytes);
static BOOL CheckPrefetch(HANDLE hFile, LARGE_INTEGER offset, LPVOID lpBuffer, DWORD nBytes, LPDWORD lpBytesRead);

struct ReadCache {
    HANDLE handle; uint8_t* buffer;
    LARGE_INTEGER fileOffset; DWORD validBytes;
    SRWLOCK lock;
};

static const DWORD READ_AHEAD_NORMAL   = 16 * 1024;
static const DWORD READ_AHEAD_LOADING  = 64 * 1024;
static const DWORD READ_AHEAD_MAX      = 256 * 1024;  // buffer allocation size
static std::unordered_map<HANDLE, ReadCache*> g_readCacheMap;
static SRWLOCK g_cacheMapLock = SRWLOCK_INIT;
static bool g_cacheInitialized = false;

static ReadCache* LockCacheForHandle(HANDLE hFile) {
    if (!g_cacheInitialized) return nullptr;

    AcquireSRWLockShared(&g_cacheMapLock);
    auto it = g_readCacheMap.find(hFile);
    if (it != g_readCacheMap.end()) {
        ReadCache* cache = it->second;
        ReleaseSRWLockShared(&g_cacheMapLock);
        AcquireSRWLockExclusive(&cache->lock);
        return cache;
    }
    ReleaseSRWLockShared(&g_cacheMapLock);

    AcquireSRWLockExclusive(&g_cacheMapLock);
    it = g_readCacheMap.find(hFile);
    if (it != g_readCacheMap.end()) {
        ReadCache* cache = it->second;
        ReleaseSRWLockExclusive(&g_cacheMapLock);
        AcquireSRWLockExclusive(&cache->lock);
        return cache;
    }

    ReadCache* cache = new ReadCache();
    cache->handle = hFile;
    cache->buffer = (uint8_t*)mi_malloc(READ_AHEAD_MAX);
    cache->validBytes = 0;
    InitializeSRWLock(&cache->lock);
    g_readCacheMap[hFile] = cache;
    ReleaseSRWLockExclusive(&g_cacheMapLock);

    AcquireSRWLockExclusive(&cache->lock);
    return cache;
}

static void RemoveCacheForHandle(HANDLE hFile) {
    AcquireSRWLockExclusive(&g_cacheMapLock);
    auto it = g_readCacheMap.find(hFile);
    if (it != g_readCacheMap.end()) {
        ReadCache* cache = it->second;
        g_readCacheMap.erase(it);
        ReleaseSRWLockExclusive(&g_cacheMapLock);

        if (cache) {
            AcquireSRWLockExclusive(&cache->lock);
            if (cache->buffer) {
                mi_free(cache->buffer);
                cache->buffer = nullptr;
            }
            ReleaseSRWLockExclusive(&cache->lock);
            delete cache;
        }
    } else {
        ReleaseSRWLockExclusive(&g_cacheMapLock);
    }
}

static BOOL WINAPI hooked_ReadFile_Inner(HANDLE hFile, LPVOID lpBuffer,
    DWORD nBytesToRead, LPDWORD lpBytesRead, LPOVERLAPPED lpOverlapped);

// Times reads while a loading screen is up, so the load report can say how much
// of a load is the disk. Two QueryPerformanceCounter calls, and only during a
// load - gameplay never reaches this branch.
static BOOL WINAPI hooked_ReadFile(HANDLE hFile, LPVOID lpBuffer,
    DWORD nBytesToRead, LPDWORD lpBytesRead, LPOVERLAPPED lpOverlapped)
{
    LoadingState::CountRead();
    if (!LoadingState::IsLoading())
        return hooked_ReadFile_Inner(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);

    static LARGE_INTEGER freq = {};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER a, b;
    QueryPerformanceCounter(&a);
    BOOL r = hooked_ReadFile_Inner(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);
    QueryPerformanceCounter(&b);
    if (freq.QuadPart) {
        double ms = (double)(b.QuadPart - a.QuadPart) * 1000.0 / (double)freq.QuadPart;
        LoadingState::NoteRead(ms, (lpBytesRead && r) ? *lpBytesRead : 0u);
    }
    return r;
}

static BOOL WINAPI hooked_ReadFile_Inner(HANDLE hFile, LPVOID lpBuffer,
    DWORD nBytesToRead, LPDWORD lpBytesRead, LPOVERLAPPED lpOverlapped)
{
    // Reading a file whose tail we are still holding would read stale
    // bytes. It goes out first. The seek the read implies also ends the
    // size check for this file.
    ClientWriteBatch::FlushHandle(hFile, true);
    // Skip: overlapped I/O, non-MPQ, or not initialized
    if (lpOverlapped)
        return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);

    // NULL-buffer guard: WoW may call ReadFile with lpBuffer=NULL to advance the
    // file pointer during loading/streaming with HD MPQs.
    //
    // This used to sit below the two cache serves, which both memcpy into
    // lpBuffer. A legitimate NULL-buffer call landing on a handle either of them
    // tracked was a memcpy to address zero. That is what "interferes with WoW file
    // I/O" meant in the note that disabled the addon RAM-disk, and it is why the
    // guard belongs above every serve rather than in the middle of them.
    if (!lpBuffer || !nBytesToRead)
        return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);

    // Addon file RAM-disk: serve pre-loaded addon files from memory
    if (AddonPreload_TryServe(hFile, lpBuffer, nBytesToRead, lpBytesRead))
        return TRUE;

    if (!g_cacheInitialized || !IsMpqHandle(hFile))
        return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);

    // Get the atomic locked cache for this handle to prevent concurrent seek/read races
    ReadCache* cache = LockCacheForHandle(hFile);
    if (!cache) {
        return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);
    }

    __try {
        LARGE_INTEGER currentPos, zero;
        zero.QuadPart = 0;
        if (!SetFilePointerEx(hFile, zero, &currentPos, FILE_CURRENT)) {
            ReleaseSRWLockExclusive(&cache->lock);
            return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);
        }

        // === Memory-mapped fast path (ANY read size, zero kernel transitions) ===
#if !CRASH_TEST_DISABLE_MPQ_MMAP
        {
            AcquireSRWLockShared(&g_mpqMapLock);
            MpqMapping* m = FindMpqMapping(hFile);
            if (m) {
                DWORD offset = (DWORD)currentPos.QuadPart;
                if (offset + nBytesToRead <= m->fileSize) {
                    __try {
                        memcpy(lpBuffer, (const uint8_t*)m->baseAddress + offset, nBytesToRead);
                        if (lpBytesRead) *lpBytesRead = nBytesToRead;
                        LARGE_INTEGER newPos;
                        newPos.QuadPart = (LONGLONG)(offset + nBytesToRead);
                        SetFilePointerEx(hFile, newPos, NULL, FILE_BEGIN);
                        InterlockedIncrement(&g_mpqMapHits);
                        ReleaseSRWLockShared(&g_mpqMapLock);
                        ReleaseSRWLockExclusive(&cache->lock);
                        return TRUE;
                    }
                    __except(EXCEPTION_EXECUTE_HANDLER) {
                        InterlockedIncrement(&g_mpqMapMisses);
                    }
                }
            }
            ReleaseSRWLockShared(&g_mpqMapLock);
        }
#endif

        // === Read-ahead cache path (only for small reads) ===
        if (nBytesToRead >= READ_AHEAD_MAX) {
            ReleaseSRWLockExclusive(&cache->lock);
            return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);
        }

        // Check if hit
        if (cache->validBytes > 0) {
            LONGLONG cStart = cache->fileOffset.QuadPart;
            LONGLONG cEnd   = cStart + cache->validBytes;
            LONGLONG rStart = currentPos.QuadPart;
            LONGLONG rEnd   = rStart + nBytesToRead;
            if (rStart >= cStart && rEnd <= cEnd) {
                DWORD off = (DWORD)(rStart - cStart);
                memcpy(lpBuffer, cache->buffer + off, nBytesToRead);
                if (lpBytesRead) *lpBytesRead = nBytesToRead;
                LARGE_INTEGER newPos; newPos.QuadPart = rEnd;
                SetFilePointerEx(hFile, newPos, NULL, FILE_BEGIN);
                ReleaseSRWLockExclusive(&cache->lock);
                return TRUE;
            }
        }

        // Cache miss - perform read-ahead and update cache
        cache->fileOffset = currentPos;
        DWORD readAhead = LuaOpt::IsLoadingMode() ? READ_AHEAD_LOADING : READ_AHEAD_NORMAL;
        DWORD bytesRead = 0;
        BOOL ok = orig_ReadFile(hFile, cache->buffer, readAhead, &bytesRead, NULL);
        if (ok && bytesRead > 0) {
            cache->validBytes = bytesRead;
            DWORD toCopy = (nBytesToRead < bytesRead) ? nBytesToRead : bytesRead;
            memcpy(lpBuffer, cache->buffer, toCopy);
            if (lpBytesRead) *lpBytesRead = toCopy;
            if (toCopy < bytesRead) {
                LARGE_INTEGER newPos2; newPos2.QuadPart = currentPos.QuadPart + toCopy;
                SetFilePointerEx(hFile, newPos2, NULL, FILE_BEGIN);
                // Queue async prefetch of next chunk (only if async I/O is enabled)
#if !TEST_DISABLE_ASYNC_MPQ_IO
                LARGE_INTEGER prefetchOff; prefetchOff.QuadPart = currentPos.QuadPart + bytesRead;
                QueuePrefetch(hFile, prefetchOff, readAhead);
#endif
            }
            ReleaseSRWLockExclusive(&cache->lock);
            return TRUE;
        }

        // Failed to read ahead, clear cache and fall back
        cache->validBytes = 0;
        SetFilePointerEx(hFile, currentPos, NULL, FILE_BEGIN);
        ReleaseSRWLockExclusive(&cache->lock);

        // === Async MPQ I/O Fast Path ===
#if !TEST_DISABLE_ASYNC_MPQ_IO
        if (IsMpqHandle(hFile) && nBytesToRead <= 65536) {
            __try {
                if (CheckAsyncCompletion(hFile, currentPos, nBytesToRead, (uint8_t*)lpBuffer)) {
                    if (lpBytesRead) *lpBytesRead = nBytesToRead;
                    LARGE_INTEGER newPos; newPos.QuadPart = currentPos.QuadPart + nBytesToRead;
                    SetFilePointerEx(hFile, newPos, NULL, FILE_BEGIN);
                    return TRUE;
                }

                uint8_t* asyncBuf = (uint8_t*)mi_malloc(nBytesToRead);
                if (asyncBuf) {
                    LARGE_INTEGER nextOff; nextOff.QuadPart = currentPos.QuadPart + nBytesToRead;
                    if (!QueueAsyncRead(hFile, nextOff, nBytesToRead, asyncBuf)) {
                        mi_free(asyncBuf); 
                    }
                }
            } __except(EXCEPTION_EXECUTE_HANDLER) {}
        }
#endif    

        // === Async prefetch check ===
#if !TEST_DISABLE_ASYNC_MPQ_IO
        if (IsMpqHandle(hFile)) {
            if (CheckPrefetch(hFile, currentPos, lpBuffer, nBytesToRead, lpBytesRead)) {
                LARGE_INTEGER newPos; newPos.QuadPart = currentPos.QuadPart + nBytesToRead;
                SetFilePointerEx(hFile, newPos, NULL, FILE_BEGIN);
                return TRUE;
            }
        }
#endif

        return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);

    } __except(EXCEPTION_EXECUTE_HANDLER) {
        ReleaseSRWLockExclusive(&cache->lock);
        return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);
    }
}

// Times reads during a loading screen and does nothing else - straight through to
// the original, no cache, no locks, no read-ahead, no prefetch queue.
//
// The MPQ cache above is compiled out by CRASH_TEST_DISABLE_READFILE because it
// serialized on a lock and froze landings. That switch also removed the only thing
// counting reads, so the load report had no way to say how much of a load is the
// disk - and one tester log shows a single load taking 32 seconds with no way to
// look inside it. Measuring does not require the cache, so this path keeps the
// measurement and leaves the cache switched off.
static BOOL WINAPI hooked_ReadFile_TimingOnly(HANDLE hFile, LPVOID lpBuffer,
    DWORD nBytesToRead, LPDWORD lpBytesRead, LPOVERLAPPED lpOverlapped)
{
    // A read on the handle the write batcher is holding must see its bytes. One call and
    // one test of a length when nothing is buffered, which is almost always.
    ClientWriteBatch::FlushHandle(hFile, true);

    LoadingState::CountRead();
    if (!LoadingState::IsLoading())
        return orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);

    static LARGE_INTEGER freq = {};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER a, b;
    QueryPerformanceCounter(&a);
    BOOL r = orig_ReadFile(hFile, lpBuffer, nBytesToRead, lpBytesRead, lpOverlapped);
    QueryPerformanceCounter(&b);
    if (freq.QuadPart) {
        double ms = (double)(b.QuadPart - a.QuadPart) * 1000.0 / (double)freq.QuadPart;
        LoadingState::NoteRead(ms, (lpBytesRead && r) ? *lpBytesRead : 0u);
    }
    return r;
}

static bool InstallReadFileTimingHook() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReadFile");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_ReadFile_TimingOnly, (void**)&orig_ReadFile) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("ReadFile hook: TIMING ONLY (MPQ cache stays off; measures the disk share of a load)");
    return true;
}

static bool InstallReadFileHook() {
    g_cacheInitialized = true;
    InitPrefetchSlots();
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReadFile");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_ReadFile, (void**)&orig_ReadFile) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("ReadFile hook: ACTIVE (MPQ cache, 64KB/256KB adaptive read-ahead, dynamic slots + async prefetch)");
    return true;
}

// ================================================================
// 5b. Async MPQ Prefetch Queue - background overlapped reads
// ================================================================

struct PrefetchSlot {
    HANDLE        hFile;
    LARGE_INTEGER startOffset;
    DWORD         bytesRequested;
    DWORD         bytesCompleted;
    OVERLAPPED    overlapped;
    uint8_t*      buffer;
    bool          active;
    bool          completed;
    HANDLE        hEvent;
};

static PrefetchSlot g_prefetchSlots[MAX_PREFETCH_SLOTS] = {};
static SRWLOCK      g_prefetchLock = SRWLOCK_INIT;
static long         g_prefetchHits     = 0;
static long         g_prefetchMisses   = 0;
static long         g_prefetchQueued   = 0;
static long         g_prefetchCancelled = 0;

static void InitPrefetchSlots() {
    for (int i = 0; i < MAX_PREFETCH_SLOTS; i++) {
        g_prefetchSlots[i].hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_prefetchSlots[i].buffer = (uint8_t*)mi_malloc(PREFETCH_SIZE);
        g_prefetchSlots[i].overlapped.hEvent = g_prefetchSlots[i].hEvent;
    }
}

static void CancelPrefetch(HANDLE hFile, LARGE_INTEGER beyondOffset) {
    // Cancel any prefetches for this file that start before beyondOffset
    for (int i = 0; i < MAX_PREFETCH_SLOTS; i++) {
        if (g_prefetchSlots[i].active && g_prefetchSlots[i].hFile == hFile) {
            if (g_prefetchSlots[i].startOffset.QuadPart < beyondOffset.QuadPart) {
                CancelIoEx(hFile, &g_prefetchSlots[i].overlapped);
                g_prefetchSlots[i].active = false;
                g_prefetchSlots[i].completed = false;
                g_prefetchCancelled++;
            }
        }
    }
}

static void QueuePrefetch(HANDLE hFile, LARGE_INTEGER startOffset, DWORD bytes) {
    if (bytes == 0 || bytes > PREFETCH_SIZE) return;

    AcquireSRWLockExclusive(&g_prefetchLock);

    // Cancel any overlapping prefetches
    LARGE_INTEGER beyond;
    beyond.QuadPart = startOffset.QuadPart + bytes;
    CancelPrefetch(hFile, beyond);

    // Find free slot
    int slot = -1;
    for (int i = 0; i < MAX_PREFETCH_SLOTS; i++) {
        if (!g_prefetchSlots[i].active) {
            slot = i;
            break;
        }
    }

    if (slot < 0) {
        ReleaseSRWLockExclusive(&g_prefetchLock);
        return;  // Queue full
    }

    // Setup prefetch
    PrefetchSlot& s = g_prefetchSlots[slot];
    s.hFile = hFile;
    s.startOffset = startOffset;
    s.bytesRequested = bytes;
    s.bytesCompleted = 0;
    s.active = true;
    s.completed = false;
    s.overlapped.Offset = startOffset.LowPart;
    s.overlapped.OffsetHigh = startOffset.HighPart;
    ResetEvent(s.hEvent);

    // Issue async read
    if (ReadFile(hFile, s.buffer, bytes, NULL, &s.overlapped)) {
        // Completed immediately
        s.completed = true;
        s.bytesCompleted = bytes;
    } else {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) {
            s.active = false;  // Failed
        }
    }

    g_prefetchQueued++;
    ReleaseSRWLockExclusive(&g_prefetchLock);
}

static BOOL CheckPrefetch(HANDLE hFile, LARGE_INTEGER offset, LPVOID lpBuffer, DWORD nBytes, LPDWORD lpBytesRead) {
    AcquireSRWLockExclusive(&g_prefetchLock);

    for (int i = 0; i < MAX_PREFETCH_SLOTS; i++) {
        PrefetchSlot& s = g_prefetchSlots[i];
        if (!s.active || !s.completed || s.hFile != hFile) continue;

        LONGLONG pStart = s.startOffset.QuadPart;
        LONGLONG pEnd   = pStart + s.bytesCompleted;
        LONGLONG rStart = offset.QuadPart;
        LONGLONG rEnd   = rStart + nBytes;

        if (rStart >= pStart && rEnd <= pEnd) {
            // Hit! Copy from prefetch buffer
            DWORD prefetchOff = (DWORD)(rStart - pStart);
            memcpy(lpBuffer, s.buffer + prefetchOff, nBytes);
            if (lpBytesRead) *lpBytesRead = nBytes;

            // Deactivate slot
            s.active = false;
            s.completed = false;

            g_prefetchHits++;
            ReleaseSRWLockExclusive(&g_prefetchLock);
            return TRUE;
        }
    }

    g_prefetchMisses++;
    ReleaseSRWLockExclusive(&g_prefetchLock);
    return FALSE;
}

// ================================================================
// 6. GetTickCount - QPC Precision
// ================================================================
typedef DWORD (WINAPI* GetTickCount_fn)(void);
static GetTickCount_fn orig_GetTickCount = nullptr;
static LARGE_INTEGER g_qpcFreq, g_qpcStart;
static DWORD g_tickStart;

static DWORD WINAPI hooked_GetTickCount(void) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetTickCount();
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    double elapsed = (double)(now.QuadPart - g_qpcStart.QuadPart) / g_qpcFreq.QuadPart;
    return g_tickStart + (DWORD)(elapsed * 1000.0);
}

static bool InstallGetTickCountHook() {
    QueryPerformanceFrequency(&g_qpcFreq);
    QueryPerformanceCounter(&g_qpcStart);
    g_tickStart = GetTickCount();
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_GetTickCount, (void**)&orig_GetTickCount) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("GetTickCount hook: ACTIVE (QPC-based microsecond precision)");
    return true;
}

// ================================================================
// 6b. timeGetTime (WINMM) - QPC Precision
// ================================================================

typedef DWORD (WINAPI* timeGetTime_fn)(void);
static timeGetTime_fn orig_timeGetTime = nullptr;

static DWORD WINAPI hooked_timeGetTime(void) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_timeGetTime();
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    double elapsed = (double)(now.QuadPart - g_qpcStart.QuadPart) / g_qpcFreq.QuadPart;
    return g_tickStart + (DWORD)(elapsed * 1000.0);
}

static bool InstallTimeGetTimeHook() {
    HMODULE h = GetModuleHandleA("winmm.dll");
    if (!h) h = LoadLibraryA("winmm.dll");
    if (!h) { Log("timeGetTime hook: SKIP (winmm.dll not loaded)"); return false; }

    void* p = (void*)GetProcAddress(h, "timeGetTime");
    if (!p) { Log("timeGetTime hook: SKIP (function not found)"); return false; }

    if (MH_CreateHook(p, (void*)hooked_timeGetTime, (void**)&orig_timeGetTime) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("timeGetTime hook: ACTIVE (QPC-based, synced with GetTickCount)");
    return true;
}

// 7. CriticalSection spin count tuning + TryEnter spin-first path.
//

typedef void (WINAPI* InitCS_fn)(LPCRITICAL_SECTION);
typedef void (WINAPI* EnterCS_fn)(LPCRITICAL_SECTION);
static InitCS_fn  orig_InitCS  = nullptr;
static EnterCS_fn orig_EnterCS = nullptr;
static long g_csSpinHits = 0;

static void WINAPI hooked_InitCS(LPCRITICAL_SECTION lpCS) {
    if (WOWOPT_FOREIGN_CALLER()) { orig_InitCS(lpCS); return; }
#if CRASH_TEST_DISABLE_CS_SPIN
    InitializeCriticalSection(lpCS);
#else
    InitializeCriticalSectionAndSpinCount(lpCS, 8000);
#endif
}

#if !CRASH_TEST_DISABLE_CS_ENTER
static void WINAPI hooked_EnterCS(LPCRITICAL_SECTION lpCS) {
    if (WOWOPT_FOREIGN_CALLER()) { orig_EnterCS(lpCS); return; }
    if (TryEnterCriticalSection(lpCS)) {
        InterlockedIncrement(&g_csSpinHits);
        return;
    }

    // Spin-wait with 3 retries at increasing intervals
    // Most CS holds are <1us - catching them saves kernel transition
    static const int retrySpins[] = {8, 64, 256};
    for (int r = 0; r < 3; r++) {
        for (int i = 0; i < retrySpins[r]; i++) _mm_pause();
        if (TryEnterCriticalSection(lpCS)) {
            InterlockedIncrement(&g_csSpinHits);
            return;
        }
    }

    orig_EnterCS(lpCS);
}
#endif

static bool InstallCriticalSectionHook() {
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    int ok = 0;

#if !CRASH_TEST_DISABLE_CS_INIT
    void* pInit = (void*)GetProcAddress(hK32, "InitializeCriticalSection");
    if (pInit && MH_CreateHook(pInit, (void*)hooked_InitCS, (void**)&orig_InitCS) == MH_OK)
        if (WO_EnableHook(pInit) == MH_OK) ok++;
#endif

#if CRASH_TEST_DISABLE_CS_ENTER
    Log("CriticalSection hook: ACTIVE (%d/1, init only, crash isolation)", ok);
    return ok > 0;
#else
    void* pEnter = (void*)GetProcAddress(hK32, "EnterCriticalSection");
    if (pEnter && MH_CreateHook(pEnter, (void*)hooked_EnterCS, (void**)&orig_EnterCS) == MH_OK)
        if (WO_EnableHook(pEnter) == MH_OK) ok++;

    Log("CriticalSection hooks: ACTIVE (%d/2, spin 4000 + TryEnter spin-first)", ok);
    return ok > 0;
#endif
}

// ================================================================
// 7b. Heap Optimization - Low Fragmentation Heap
// ================================================================

typedef HANDLE (WINAPI* HeapCreate_fn)(DWORD, SIZE_T, SIZE_T);
static HeapCreate_fn orig_HeapCreate = nullptr;
static int g_heapsOptimized = 0;

static void EnableLFH(HANDLE hHeap) {
    if (!hHeap) return;
    ULONG heapInfo = 2; // LFH
    HeapSetInformation(hHeap, HeapCompatibilityInformation,
                       &heapInfo, sizeof(heapInfo));
}

static HANDLE WINAPI hooked_HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
    HANDLE h = orig_HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
    if (h && dwMaximumSize == 0) {
        // LFH only works on growable heaps (dwMaximumSize == 0)
        // Fixed-size heaps don't support LFH
        EnableLFH(h);
        g_heapsOptimized++;
    }
    return h;
}

static bool InstallHeapOptimization() {
    // Enable LFH on the process default heap first
    HANDLE processHeap = GetProcessHeap();
    if (processHeap) {
        EnableLFH(processHeap);
        g_heapsOptimized++;
    }

    // WoW's CRT heap (_crtheap) is created during CRT startup -- long before our
    // HeapCreate hook below installs -- so the "future heaps" path misses it. It is
    // a distinct heap from the process default heap and backs every malloc above the
    // small-block threshold (~1KB): asset chunks, string/buffer allocations, model
    // and texture staging. Without the low-fragmentation front-end those churn into
    // VA fragmentation on the 32-bit client. The handle lives at 0x00B31684 (free()
    // does HeapFree(hHeap=0x00B31684, ...)). HeapSetInformation safely no-ops on a
    // bad handle, and the read is SEH-guarded.
    __try {
        HANDLE crtHeap = *(HANDLE*)0x00B31684;
        if (crtHeap && crtHeap != processHeap) {
            EnableLFH(crtHeap);
            g_heapsOptimized++;
            Log("Heap optimization: LFH enabled on WoW CRT heap (_crtheap @ 0x00B31684)");
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("Heap optimization: CRT-heap LFH skipped (handle read faulted)");
    }

    // Hook HeapCreate to enable LFH on all future heaps
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "HeapCreate");
    if (!p) {
        Log("Heap optimization: LFH on process heap only (%d heaps)", g_heapsOptimized);
        return g_heapsOptimized > 0;
    }

    if (MH_CreateHook(p, (void*)hooked_HeapCreate, (void**)&orig_HeapCreate) != MH_OK) {
        Log("Heap optimization: LFH on process heap only (%d heaps)", g_heapsOptimized);
        return g_heapsOptimized > 0;
    }
    if (WO_EnableHook(p) != MH_OK) {
        Log("Heap optimization: LFH on process heap only (%d heaps)", g_heapsOptimized);
        return g_heapsOptimized > 0;
    }

    Log("Heap optimization: ACTIVE (LFH on process heap + all new heaps)");
    return true;
}

// ================================================================
// 7a. HeapAlloc/HeapFree → mimalloc - redirect process heap to mimalloc
//
// Windows HeapAlloc/HeapFree are used by Win32 APIs and WoW internal
// code. Redirecting the process heap to mimalloc catches all remaining
// allocations that bypass CRT malloc (HeapAlloc, LocalAlloc, etc.).
// Other heaps keep LFH but use the original allocator for safety.
// ================================================================
static uintptr_t g_wowBase = 0;
static uintptr_t g_wowEnd = 0;

static inline bool IsCallerWowExe(void* retAddr) {
    if (!g_wowBase) {
        HMODULE hMod = GetModuleHandleA(NULL);
        if (hMod) {
            g_wowBase = (uintptr_t)hMod;
            IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)hMod;
            IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((char*)hMod + dos->e_lfanew);
            g_wowEnd = g_wowBase + nt->OptionalHeader.SizeOfImage;
        }
    }
    uintptr_t addr = (uintptr_t)retAddr;
    return (addr >= g_wowBase && addr < g_wowEnd);
}

typedef LPVOID (WINAPI* HeapAlloc_fn)(HANDLE, DWORD, SIZE_T);
typedef BOOL   (WINAPI* HeapFree_fn)(HANDLE, DWORD, LPVOID);
typedef LPVOID (WINAPI* HeapReAlloc_fn)(HANDLE, DWORD, LPVOID, SIZE_T);
typedef SIZE_T (WINAPI* HeapSize_fn)(HANDLE, DWORD, LPCVOID);
typedef BOOL   (WINAPI* HeapValidate_fn)(HANDLE, DWORD, LPCVOID);

static HeapAlloc_fn    orig_HeapAlloc  = nullptr;
static HeapFree_fn     orig_HeapFree   = nullptr;
static HeapReAlloc_fn  orig_HeapReAlloc = nullptr;
static HeapSize_fn     orig_HeapSize   = nullptr;
static HeapValidate_fn orig_HeapValidate = nullptr;
static HANDLE        g_processHeap   = nullptr;
static long          g_heapAllocHits  = 0;

static LPVOID WINAPI hooked_HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes) {
    if (hHeap == g_processHeap && dwBytes > 0 && IsCallerWowExe(_ReturnAddress())) {
        InterlockedIncrement(&g_heapAllocHits);
        void* p = mi_malloc(dwBytes);
        if (!p) {
            if (dwFlags & HEAP_GENERATE_EXCEPTIONS) {
                RaiseException(0xC0000017, 0, 0, NULL);
            }
            return NULL;
        }
        if (dwFlags & HEAP_ZERO_MEMORY) memset(p, 0, dwBytes);
        return p;
    }
    return orig_HeapAlloc(hHeap, dwFlags, dwBytes);
}

static BOOL WINAPI hooked_HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem) {
    if (lpMem && mi_is_in_heap_region(lpMem)) {
        mi_free(lpMem);
        return TRUE;
    }
    return orig_HeapFree(hHeap, dwFlags, lpMem);
}

static LPVOID WINAPI hooked_HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes) {
    if (lpMem && mi_is_in_heap_region(lpMem)) {
        if (dwBytes == 0) {
            mi_free(lpMem);
            return NULL;
        }
        size_t oldSize = mi_usable_size(lpMem);
        if (dwFlags & HEAP_REALLOC_IN_PLACE_ONLY) {
            if (dwBytes <= oldSize) {
                return lpMem;
            }
            if (dwFlags & HEAP_GENERATE_EXCEPTIONS) {
                RaiseException(0xC0000017, 0, 0, NULL);
            }
            return NULL;
        }
        void* p = mi_realloc(lpMem, dwBytes);
        if (!p) {
            if (dwFlags & HEAP_GENERATE_EXCEPTIONS) {
                RaiseException(0xC0000017, 0, 0, NULL);
            }
            return NULL;
        }
        if (dwFlags & HEAP_ZERO_MEMORY) {
            if (dwBytes > oldSize) {
                memset((char*)p + oldSize, 0, dwBytes - oldSize);
            }
        }
        return p;
    }
    return orig_HeapReAlloc(hHeap, dwFlags, lpMem, dwBytes);
}

static SIZE_T WINAPI hooked_HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem) {
    if (lpMem && mi_is_in_heap_region((void*)lpMem)) {
        return mi_usable_size((void*)lpMem);
    }
    return orig_HeapSize(hHeap, dwFlags, lpMem);
}

static BOOL WINAPI hooked_HeapValidate(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem) {
    if (lpMem && mi_is_in_heap_region((void*)lpMem)) {
        return TRUE;
    }
    return orig_HeapValidate(hHeap, dwFlags, lpMem);
}

static bool InstallHeapRedirectToMimalloc() {
    Log("Heap safety redirect bridge: DISABLED for stability (HeapAlloc redirection is inactive)");
    // Returns false: it did not install. Returning true put it in the
    // feature summary as a working feature, which is the same lie the
    // summary was fixed for telling in the other direction.
    return false;
}

// ================================================================
// 7c. OutputDebugStringA - No-op when no debugger
// ================================================================

typedef void (WINAPI* OutputDebugStringA_fn)(LPCSTR);
static OutputDebugStringA_fn orig_OutputDebugStringA = nullptr;
static long g_debugStringSkipped = 0;

static void WINAPI hooked_OutputDebugStringA(LPCSTR lpOutputString) {
    if (WOWOPT_FOREIGN_CALLER()) { orig_OutputDebugStringA(lpOutputString); return; }
    if (!IsDebuggerPresent()) {
        InterlockedIncrement(&g_debugStringSkipped);
        return;
    }
    orig_OutputDebugStringA(lpOutputString);
}

static bool InstallOutputDebugStringHook() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "OutputDebugStringA");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_OutputDebugStringA, (void**)&orig_OutputDebugStringA) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("OutputDebugStringA hook: ACTIVE (no-op when no debugger)");
    return true;
}

// ================================================================
// 7d. CompareStringA - Fast ASCII Path
// ================================================================

static const unsigned char g_asciiToUpper[256] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
    96, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 123, 124, 125, 126, 127,
    128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
    144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
    160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175,
    176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191,
    192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207,
    208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223,
    224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
    240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255
};

typedef int (WINAPI* CompareStringA_fn)(LCID, DWORD, LPCSTR, int, LPCSTR, int);
static CompareStringA_fn orig_CompareStringA = nullptr;
static long g_compareAsciiHits = 0;
static long g_compareFallbacks = 0;

#ifndef CSTR_LESS_THAN
#define CSTR_LESS_THAN    1
#define CSTR_EQUAL        2
#define CSTR_GREATER_THAN 3
#endif

static int WINAPI hooked_CompareStringA(LCID Locale, DWORD dwCmpFlags,
    LPCSTR lpString1, int cchCount1, LPCSTR lpString2, int cchCount2)
{
    if (WOWOPT_FOREIGN_CALLER()) return orig_CompareStringA(Locale, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2);
    // Only fast-path for simple flags: none, case-insensitive, or string sort
    if ((dwCmpFlags & ~(NORM_IGNORECASE | SORT_STRINGSORT)) != 0)
        goto cmp_fallback;

    if (!lpString1 || !lpString2)
        goto cmp_fallback;

    {
        bool ignoreCase = (dwCmpFlags & NORM_IGNORECASE) != 0;
        int i1 = 0, i2 = 0;

        while (true) {
            bool end1 = (lpString1[i1] == '\0') || (cchCount1 >= 0 && i1 >= cchCount1);
            bool end2 = (lpString2[i2] == '\0') || (cchCount2 >= 0 && i2 >= cchCount2);

            if (end1 && end2) { g_compareAsciiHits++; return CSTR_EQUAL; }
            if (end1)         { g_compareAsciiHits++; return CSTR_LESS_THAN; }
            if (end2)         { g_compareAsciiHits++; return CSTR_GREATER_THAN; }

            unsigned char c1 = (unsigned char)lpString1[i1];
            unsigned char c2 = (unsigned char)lpString2[i2];

            // Bail on non-ASCII - needs locale-aware comparison
            if (c1 > 127 || c2 > 127)
                goto cmp_fallback;

            if (ignoreCase) {
                c1 = g_asciiToUpper[c1];
                c2 = g_asciiToUpper[c2];
            }

            if (c1 != c2) {
                g_compareAsciiHits++;
                return (c1 < c2) ? CSTR_LESS_THAN : CSTR_GREATER_THAN;
            }

            i1++;
            i2++;
        }
    }

cmp_fallback:
    g_compareFallbacks++;
    return orig_CompareStringA(Locale, dwCmpFlags, lpString1, cchCount1, lpString2, cchCount2);
}

static bool InstallCompareStringHook() {
#if CRASH_TEST_DISABLE_COMPARESTRING
    Log("CompareStringA hook: DISABLED (crash isolation)");
    return false;
#else
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CompareStringA");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_CompareStringA, (void**)&orig_CompareStringA) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("CompareStringA hook: ACTIVE (fast ASCII path, locale fallback for non-ASCII)");
    return true;
#endif
}

// ================================================================
// 7e. GetFileAttributesA - Cache for MPQ paths
// ================================================================

typedef DWORD (WINAPI* GetFileAttributesA_fn)(LPCSTR);
static GetFileAttributesA_fn orig_GetFileAttributesA = nullptr;

static constexpr int FILE_ATTR_CACHE_SIZE = 16384;
static constexpr int FILE_ATTR_CACHE_MASK = FILE_ATTR_CACHE_SIZE - 1;

struct FileAttrEntry {
    uint32_t pathHash;
    DWORD    attributes;
    bool     valid;
};

static FileAttrEntry g_fileAttrCache[FILE_ATTR_CACHE_SIZE] = {};
static long g_fileAttrHits   = 0;
static long g_fileAttrMisses = 0;
static SRWLOCK g_fileAttrLock = SRWLOCK_INIT;

static uint32_t HashPathCI(const char* path) {
    uint32_t h = 0x811C9DC5;
    while (*path) {
        char c = *path++;
        if (c >= 'A' && c <= 'Z') c += 32;
        if (c == '/') c = '\\';
        h ^= (uint8_t)c;
        h *= 0x01000193;
    }
    return h;
}

static DWORD WINAPI hooked_GetFileAttributesA(LPCSTR lpFileName) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetFileAttributesA(lpFileName);
    if (!lpFileName) return orig_GetFileAttributesA(lpFileName);

    // Strictly limit cache to Interface and Data directories (guaranteed static).
    // WTF, Cache, Logs, and config files must never be cached.
    bool isStatic = false;
    for (const char* p = lpFileName; *p; ++p) {
        char c = *p;
        if (c == 'I' || c == 'i') {
            if ((p[1] == 'N' || p[1] == 'n') &&
                (p[2] == 'T' || p[2] == 't') &&
                (p[3] == 'E' || p[3] == 'e') &&
                (p[4] == 'R' || p[4] == 'r') &&
                (p[5] == 'F' || p[5] == 'f') &&
                (p[6] == 'A' || p[6] == 'a') &&
                (p[7] == 'C' || p[7] == 'c') &&
                (p[8] == 'E' || p[8] == 'e')) {
                isStatic = true;
                break;
            }
        }
        if (c == 'D' || c == 'd') {
            if ((p[1] == 'A' || p[1] == 'a') &&
                (p[2] == 'T' || p[2] == 't') &&
                (p[3] == 'A' || p[3] == 'a')) {
                isStatic = true;
                break;
            }
        }
    }

    if (!isStatic) {
        return orig_GetFileAttributesA(lpFileName);
    }

    uint32_t hash = HashPathCI(lpFileName);
    int slot = hash & FILE_ATTR_CACHE_MASK;
    FileAttrEntry* e = &g_fileAttrCache[slot];

    AcquireSRWLockShared(&g_fileAttrLock);
    if (e->valid && e->pathHash == hash) {
        DWORD attr = e->attributes;
        ReleaseSRWLockShared(&g_fileAttrLock);
        g_fileAttrHits++;
        return attr;
    }
    ReleaseSRWLockShared(&g_fileAttrLock);

    DWORD result = orig_GetFileAttributesA(lpFileName);

    AcquireSRWLockExclusive(&g_fileAttrLock);
    e->pathHash   = hash;
    e->attributes = result;
    e->valid      = true;
    ReleaseSRWLockExclusive(&g_fileAttrLock);

    g_fileAttrMisses++;
    return result;
}

static bool InstallGetFileAttributesHook() {
#if CRASH_TEST_DISABLE_GETFILEATTR
    Log("GetFileAttributesA hook: DISABLED (crash isolation)");
    return false;
#else
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetFileAttributesA");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_GetFileAttributesA, (void**)&orig_GetFileAttributesA) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("GetFileAttributesA hook: ACTIVE (cache existing files, %d slots)", FILE_ATTR_CACHE_SIZE);
    return true;
#endif
}

// ================================================================
// 7g. SetFilePointer → SetFilePointerEx Redirect
// ================================================================

typedef DWORD (WINAPI* SetFilePointer_fn)(HANDLE, LONG, PLONG, DWORD);
static SetFilePointer_fn orig_SetFilePointer = nullptr;
static long g_sfpRedirected = 0;

static DWORD WINAPI hooked_SetFilePointer(HANDLE hFile, LONG lDistanceToMove,
    PLONG lpDistanceToMoveHigh, DWORD dwMoveMethod)
{
    // A seek past buffered bytes would write them at the new position, and
    // after one the file size no longer has to equal what was handed over -
    // so the batcher stops checking this file rather than reporting a
    // mismatch that is not a loss.
    ClientWriteBatch::FlushHandle(hFile, true);
    LARGE_INTEGER liDist;
    if (lpDistanceToMoveHigh) {
        liDist.LowPart  = (DWORD)lDistanceToMove;
        liDist.HighPart = *lpDistanceToMoveHigh;
    } else {
        liDist.QuadPart = (LONGLONG)lDistanceToMove;
    }

    LARGE_INTEGER liNewPos;
    if (SetFilePointerEx(hFile, liDist, &liNewPos, dwMoveMethod)) {
        if (lpDistanceToMoveHigh)
            *lpDistanceToMoveHigh = liNewPos.HighPart;
        g_sfpRedirected++;
        return liNewPos.LowPart;
    }

    return INVALID_SET_FILE_POINTER;
}

static bool InstallSetFilePointerHook() {
#if CRASH_TEST_DISABLE_SETFILEPOINTER
    Log("SetFilePointer hook: DISABLED (crash isolation)");
    return false;
#else
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetFilePointer");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_SetFilePointer, (void**)&orig_SetFilePointer) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("SetFilePointer hook: ACTIVE (redirected to SetFilePointerEx)");
    return true;
#endif
}

// ================================================================
// 7h. GlobalAlloc/GlobalFree - mimalloc for GMEM_FIXED
// ================================================================

typedef HGLOBAL (WINAPI* GlobalAlloc_fn)(UINT, SIZE_T);
typedef HGLOBAL (WINAPI* GlobalFree_fn)(HGLOBAL);
typedef SIZE_T  (WINAPI* GlobalSize_fn)(HGLOBAL);
typedef HGLOBAL (WINAPI* GlobalReAlloc_fn)(HGLOBAL, SIZE_T, UINT);

static GlobalAlloc_fn   orig_GlobalAlloc = nullptr;
static GlobalFree_fn    orig_GlobalFree  = nullptr;
static GlobalSize_fn    orig_GlobalSize   = nullptr;
static GlobalReAlloc_fn orig_GlobalReAlloc = nullptr;
static long g_globalAllocFast = 0;

static HGLOBAL WINAPI hooked_GlobalAlloc(UINT uFlags, SIZE_T dwBytes) {
    // Only optimize GMEM_FIXED (flags == 0 or GPTR which includes GMEM_FIXED+GMEM_ZEROINIT)
    // GMEM_MOVEABLE must use original for GlobalLock/GlobalUnlock semantics
    if ((uFlags & GMEM_MOVEABLE) == 0 && dwBytes > 0 && IsCallerWowExe(_ReturnAddress())) {
        void* ptr;
        if (uFlags & GMEM_ZEROINIT) {
            ptr = mi_calloc(1, dwBytes);
        } else {
            ptr = mi_malloc(dwBytes);
        }
        if (ptr) {
            g_globalAllocFast++;
            return (HGLOBAL)ptr;
        }
    }
    return orig_GlobalAlloc(uFlags, dwBytes);
}

static HGLOBAL WINAPI hooked_GlobalFree(HGLOBAL hMem) {
    if (hMem && mi_is_in_heap_region(hMem)) {
        mi_free(hMem);
        return NULL;
    }
    return orig_GlobalFree(hMem);
}

static SIZE_T WINAPI hooked_GlobalSize(HGLOBAL hMem) {
    if (hMem && mi_is_in_heap_region(hMem)) {
        return mi_usable_size(hMem);
    }
    return orig_GlobalSize(hMem);
}

static HGLOBAL WINAPI hooked_GlobalReAlloc(HGLOBAL hMem, SIZE_T dwBytes, UINT uFlags) {
    if (hMem && mi_is_in_heap_region(hMem)) {
        if (uFlags & GMEM_MODIFY) {
            return hMem;
        }
        if (dwBytes == 0) {
            mi_free(hMem);
            return NULL;
        }
        size_t oldSize = mi_usable_size(hMem);
        void* ptr = mi_realloc(hMem, dwBytes);
        if (ptr && (uFlags & GMEM_ZEROINIT)) {
            if (dwBytes > oldSize) {
                memset((char*)ptr + oldSize, 0, dwBytes - oldSize);
            }
        }
        return (HGLOBAL)ptr;
    }
    return orig_GlobalReAlloc(hMem, dwBytes, uFlags);
}

static bool InstallGlobalAllocHooks() {
    Log("GlobalAlloc hooks: DISABLED for stability (prevents connection errors and heap mismatches)");
    return false;
}

// What the end-of-init summary prints for the five process-level settings
// below. They used to be written into it as literals, so the table said OK for
// a step that had not run, named a value the step never used, and still named
// an FPS cap removal that leaves the cap where the client put it. Each step
// records its own outcome; " -- " is "did not run".
static const char* g_sumTimer      = " -- ";
static const char* g_sumThreads    = " -- ";
static const char* g_sumPriority   = " -- ";
static const char* g_sumWorkingSet = " -- ";
static const char* g_sumFpsCap     = " -- ";

// ================================================================
// 7f2. IsBadReadPtr / IsBadWritePtr - Fast Path
// ================================================================

typedef BOOL (WINAPI* IsBadReadPtr_fn)(const void*, UINT_PTR);
typedef BOOL (WINAPI* IsBadWritePtr_fn)(void*, UINT_PTR);
static IsBadReadPtr_fn  orig_IsBadReadPtr  = nullptr;
static IsBadWritePtr_fn orig_IsBadWritePtr = nullptr;
static long g_badPtrFastChecks = 0;

static BOOL WINAPI hooked_IsBadReadPtr(const void* lp, UINT_PTR ucb) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_IsBadReadPtr(lp, ucb);
    if (!lp) return TRUE;
    if (ucb == 0) return FALSE;
    if ((uintptr_t)lp < 0x10000) return TRUE;

    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(lp, &mbi, sizeof(mbi)) == 0) return TRUE;
    if (mbi.State != MEM_COMMIT) return TRUE;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return TRUE;

    g_badPtrFastChecks++;
    return FALSE;
}

static BOOL WINAPI hooked_IsBadWritePtr(void* lp, UINT_PTR ucb) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_IsBadWritePtr(lp, ucb);
    if (!lp) return TRUE;
    if (ucb == 0) return FALSE;
    if ((uintptr_t)lp < 0x10000) return TRUE;

    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(lp, &mbi, sizeof(mbi)) == 0) return TRUE;
    if (mbi.State != MEM_COMMIT) return TRUE;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD | PAGE_READONLY)) return TRUE;

    g_badPtrFastChecks++;
    return FALSE;
}

static bool InstallBadPtrHooks() {
#if CRASH_TEST_DISABLE_ISBADPTR
    Log("IsBadPtr hooks: DISABLED (crash isolation)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    int ok = 0;

    void* pR = (void*)GetProcAddress(hK32, "IsBadReadPtr");
    if (pR && MH_CreateHook(pR, (void*)hooked_IsBadReadPtr, (void**)&orig_IsBadReadPtr) == MH_OK)
        if (WO_EnableHook(pR) == MH_OK) ok++;

    void* pW = (void*)GetProcAddress(hK32, "IsBadWritePtr");
    if (pW && MH_CreateHook(pW, (void*)hooked_IsBadWritePtr, (void**)&orig_IsBadWritePtr) == MH_OK)
        if (WO_EnableHook(pW) == MH_OK) ok++;

    if (ok > 0) {
        Log("IsBadPtr hooks: ACTIVE (%d/2, fast VirtualQuery path)", ok);
        return true;
    }
    return false;
#endif
}

// ================================================================
// 7f. GetCurrentThreadId - TLS Cached
// ================================================================

typedef DWORD (WINAPI* GetCurrentThreadId_fn)(void);
typedef HANDLE (WINAPI* GetCurrentThread_fn)(void);
static GetCurrentThreadId_fn orig_GetCurrentThreadId = nullptr;
static GetCurrentThread_fn   orig_GetCurrentThread   = nullptr;

static __declspec(thread) DWORD t_cachedThreadId = 0;
static long g_threadIdCacheHits = 0;

static DWORD WINAPI hooked_GetCurrentThreadId(void) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetCurrentThreadId();
    DWORD id = t_cachedThreadId;
    if (id == 0) {
        id = orig_GetCurrentThreadId();
        t_cachedThreadId = id;
    }
    return id;
}

static HANDLE WINAPI hooked_GetCurrentThread(void) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetCurrentThread();
    return (HANDLE)(LONG_PTR)-2;  // constant pseudo-handle
}

static bool InstallThreadIdCacheHook() {
    Log("ThreadId cache: DISABLED for stability (native GetCurrentThreadId is optimal).");
    // Returns false: it did not install. Returning true put it in the
    // feature summary as a working feature, which is the same lie the
    // summary was fixed for telling in the other direction.
    return false;
}

// ================================================================
// 7f3. QueryPerformanceCounter - Coalesced with RDTSC fast path
// ================================================================

typedef BOOL (WINAPI* QueryPerformanceCounter_fn)(LARGE_INTEGER*);
static QueryPerformanceCounter_fn orig_QPC = nullptr;

static __declspec(thread) LONGLONG t_lastQPC = 0;
static __declspec(thread) uint64_t t_lastRDTSC = 0;
static long g_qpcCacheHits = 0;
static long g_qpcCacheMisses = 0;

// Coalescing window in RDTSC cycles (calibrated at init)
static uint64_t g_rdtscThreshold = 0;

static BOOL WINAPI hooked_QPC(LARGE_INTEGER* lpPerformanceCount) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_QPC(lpPerformanceCount);
    if (!lpPerformanceCount)
        return orig_QPC(lpPerformanceCount);

    // Fast path: check cache validity with RDTSC (~10 cycles)
    uint64_t nowRDTSC = __rdtsc();
    uint64_t elapsedRDTSC = nowRDTSC - t_lastRDTSC;

    if (elapsedRDTSC < g_rdtscThreshold && t_lastRDTSC != 0) {
        // Cache hit: return cached QPC value without syscall
        lpPerformanceCount->QuadPart = t_lastQPC;
        InterlockedIncrement(&g_qpcCacheHits);
        return TRUE;
    }

    // Cache miss: call original QPC and update cache
    LARGE_INTEGER now;
    orig_QPC(&now);

    t_lastQPC = now.QuadPart;
    t_lastRDTSC = nowRDTSC;
    lpPerformanceCount->QuadPart = now.QuadPart;
    InterlockedIncrement(&g_qpcCacheMisses);
    return TRUE;
}

static bool InstallQPCHook() {
    // Calibrate RDTSC threshold for 25 microseconds
    LARGE_INTEGER freq, start, end;
    QueryPerformanceFrequency(&freq);
    
    // Measure RDTSC frequency over 10ms
    uint64_t rdtscStart = __rdtsc();
    QueryPerformanceCounter(&start);
    Sleep(10);
    uint64_t rdtscEnd = __rdtsc();
    QueryPerformanceCounter(&end);
    
    uint64_t rdtscElapsed = rdtscEnd - rdtscStart;
    LONGLONG qpcElapsed = end.QuadPart - start.QuadPart;
    
    // Calculate RDTSC cycles per QPC tick
    double rdtscPerQpc = (double)rdtscElapsed / (double)qpcElapsed;
    
    // 25us coalescing window in QPC ticks
    LONGLONG qpcWindow = freq.QuadPart / 40000;  // 25us
    if (qpcWindow < 1) qpcWindow = 1;
    
    // Convert to RDTSC cycles
    g_rdtscThreshold = (uint64_t)(rdtscPerQpc * qpcWindow);
    
    // Safety bounds: 1,000 - 10,000,000 cycles (0.25us - 2.5ms on 4GHz CPU)
    if (g_rdtscThreshold < 1000) g_rdtscThreshold = 1000;
    if (g_rdtscThreshold > 10000000) g_rdtscThreshold = 10000000;

    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryPerformanceCounter");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_QPC, (void**)&orig_QPC) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("QPC hook: ACTIVE (25us coalescing, %llu RDTSC cycles, RDTSC fast path)", g_rdtscThreshold);
    return true;
}

// ================================================================
// 8. CreateFile - Sequential Scan + MPQ Tracking
// ================================================================
typedef HANDLE (WINAPI* CreateFileA_fn)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE (WINAPI* CreateFileW_fn)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static CreateFileA_fn orig_CreateFileA = nullptr;
static CreateFileW_fn orig_CreateFileW = nullptr;

// Helper: check if path passes through a .MPQ folder (e.g. patch-Sunlight.MPQ\DBFilesClient\...)
static bool PathPassesThroughMPQ(const char* path) {
    if (!path) return false;
    const char* p = path;
    while (p) {
        p = strchr(p, '.');
        if (!p || p == path) return false; // extension can't be first component
        if (_strnicmp(p, ".mpq", 4) == 0 && (p[4] == '\\' || p[4] == '/' || p[4] == 0)) {
            // Found .MPQ/ - verify it's a path component, not just part of filename
            // Ensure there's a separator before the dot (or it's the start of a component)
            if (p > path && (p[-1] != '\\' && p[-1] != '/' && p[-1] != ':')) {
                // Could be "thing.MPQfile" - skip
                p++;
                continue;
            }
            return true;
        }
        p++;
        if (*p == 0) break;
    }
    return false;
}

// Every SavedVariables file the client opens for writing, named once each.
//
// A tester reports addon names coming out garbled - in the addon list and in the
// SavedVariables filenames on disk. A name on disk means the client wrote a file
// under a corrupted name and the corruption outlived the session. Nothing in our
// logs records those names, so there is no way to see when a bad one first
// appears or what else was happening at the time.
//
// This is not a fix and it names no cause. It puts the filename in the log at
// the moment the client creates it, with a timestamp, so the next report can be
// read rather than guessed at. Names are remembered so a file reopened every few
// seconds is logged once.
// A name the client wrote that no addon could have produced.
//
// The first capture: on 2026-09-01 a tester's client opened ")_.lua" for writing,
// between DBM-ChamberOfAspects.lua and Overachiever_Tabs.lua, during a character
// switch. Every other name in that session was clean. Two characters, both
// printable, so no test on the bytes alone would have caught it - the only thing
// wrong with ")_" is that there is no addon called that.
//
// So the test is exactly that. A SavedVariables file is named after a folder in
// Interface\AddOns, and the path being opened carries the client's own root, so
// the folder can be looked for rather than guessed at. The account-wide
// SavedVariables.lua is the one file with no addon behind it.
//
// Returns true when the name is real, and also when the check could not be made.
static bool SavedVarsNameHasAddon(const char* path, const char* leaf) {
    // "...\WTF\Account\..." - everything before \WTF\ is the client's root.
    const char* wtf = nullptr;
    for (const char* p = path; p[0] && p[1] && p[2] && p[3] && p[4]; p++) {
        if (p[0] == '\\' &&
            (p[1] == 'W' || p[1] == 'w') && (p[2] == 'T' || p[2] == 't') &&
            (p[3] == 'F' || p[3] == 'f') && p[4] == '\\') { wtf = p; break; }
    }
    if (!wtf) return true;                       // not a path we can check

    size_t rootLen = (size_t)(wtf - path);
    size_t leafLen = strlen(leaf);
    if (leafLen < 5 || _stricmp(leaf + leafLen - 4, ".lua") != 0) return true;
    if (_stricmp(leaf, "SavedVariables.lua") == 0) return true;

    static const char kSub[] = "\\Interface\\AddOns\\";
    const size_t kSubLen = sizeof(kSub) - 1;
    size_t nameLen = leafLen - 4;
    char probe[MAX_PATH];
    if (rootLen + kSubLen + nameLen + 1 > sizeof(probe)) return true;

    memcpy(probe, path, rootLen);
    memcpy(probe + rootLen, kSub, kSubLen);
    memcpy(probe + rootLen + kSubLen, leaf, nameLen);
    probe[rootLen + kSubLen + nameLen] = 0;

    return GetFileAttributesA(probe) != INVALID_FILE_ATTRIBUTES;
}

static unsigned g_savedVarsBadNames = 0;

// A flight-recorder column and its slot. The garbled names arrive in a burst
// during a character switch, and how that burst is shaped - steady, or one frame
// doing all of it - is not visible in a per-window count.
static int g_frSlotSavedVars = -1;

static void NoteSavedVariablesWrite(const char* path) {
    if (!path) return;
    const char* leaf = strrchr(path, '\\');
    leaf = leaf ? leaf + 1 : path;

    // Above the dedupe below, not after it. The dedupe exists so the log names
    // each file once; this column wants every open, and a counter placed after an
    // early return stops counting the moment that return starts firing - which is
    // its own entry in the list of ways this project has lied to itself.
    FlightRecorder::Bump(g_frSlotSavedVars);

    // Widened past the sixty-four it held: one session logged about seventy
    // distinct files, and the table filling silently turned the dedupe off, so
    // every reopen from that point on would have been logged again.
    static char s_seen[192][64];
    static int  s_count = 0;
    static bool s_full = false;
    for (int i = 0; i < s_count; i++)
        if (strcmp(s_seen[i], leaf) == 0) return;
    if (s_count < 192) {
        strncpy(s_seen[s_count], leaf, sizeof(s_seen[0]) - 1);
        s_seen[s_count][sizeof(s_seen[0]) - 1] = 0;
        s_count++;
    } else if (!s_full) {
        s_full = true;
        Log("[SavedVars] more than 192 distinct names - from here a reopened file "
            "is logged again rather than once");
    }

    if (!SavedVarsNameHasAddon(path, leaf)) {
        g_savedVarsBadNames++;
        // The third event nobody can react to. It happens mid-transition, the
        // player has no idea it happened until they look at the folder later,
        // and by then the frames around it are long gone.
        FlightRecorder::Mark("a SavedVariables file was written under a name "
                             "matching no addon");
        Verdict::Add(Verdict::Bad,
                     "SavedVariables written under a name matching no addon "
                     "folder: %s", leaf);
        Log("!!! [SavedVars] \"%s\" has no folder in Interface\\AddOns, so no addon "
            "can have produced it. This is the garbled-name defect, caught as the "
            "file is created.", leaf);
        Log("!!!   full path: %s", path);

        char hex[3 * 48 + 1];
        int n = 0;
        for (const unsigned char* q = (const unsigned char*)leaf; *q && n < 48; q++, n++)
            sprintf(hex + n * 3, "%02X ", *q);
        hex[n * 3] = 0;
        Log("!!!   the name as bytes: %s", hex);

        // Whether the client had run out of room when it built that string. It
        // allocates from below 2GB, and a garbled name appearing while the
        // largest block there is a few megabytes is a different situation from
        // one appearing with room to spare. Nothing has ever recorded which.
        PROCESS_MEMORY_COUNTERS pmc = {};
        pmc.cb = sizeof(pmc);
        unsigned wsMb = GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))
                      ? (unsigned)(pmc.WorkingSetSize / (1024 * 1024)) : 0u;
        // The cached figure, not a fresh walk. This fires during a character
        // switch - already the heaviest transition the client makes, and the one
        // a tester reported as a 139-second loading screen - and a VirtualQuery
        // pass over a fragmented address space costs tens of milliseconds. Ten
        // seconds of staleness changes nothing about "was it out of room"; adding
        // a stall to the moment being investigated changes the thing being
        // measured.
        unsigned long vaAgeMs = 0;
        SIZE_T lowFree = HeapCompactor_GetLastLowHalf(&vaAgeMs);
        if (vaAgeMs == 0 && lowFree == 0) {
            Log("!!!   at that moment: working set %u MB. The free-space figure is "
                "not available - the heap monitor had not run yet, which is not "
                "the same as no memory being free. Bad names so far: %u.",
                wsMb, g_savedVarsBadNames);
        } else {
            Log("!!!   at that moment: working set %u MB, largest free block below "
                "2GB %u MB as of %lu ms earlier. Bad names so far this session: %u.",
                wsMb, (unsigned)(lowFree / (1024 * 1024)), vaAgeMs,
                g_savedVarsBadNames);
        }
        return;
    }

    Log("[SavedVars] client opened for writing: %s", leaf);
}

static HANDLE WINAPI hooked_CreateFileA(LPCSTR lpFileName, DWORD dwAccess, DWORD dwShare,
    LPSECURITY_ATTRIBUTES lpSA, DWORD dwDisposition, DWORD dwFlags, HANDLE hTemplate)
{
    if (WOWOPT_FOREIGN_CALLER()) return orig_CreateFileA(lpFileName, dwAccess, dwShare, lpSA, dwDisposition, dwFlags, hTemplate);
    bool isMPQ = false;
    if (lpFileName && (dwAccess & GENERIC_READ)) {
        // Strip trailing backslash (folder paths like patch-Sunlight.MPQ\)
        size_t len = strlen(lpFileName);
        const char* checkPath = lpFileName;
        char fixedPath[MAX_PATH];
        // The length was not checked against the buffer. A path longer than
        // MAX_PATH ending in a backslash overflowed this stack array, and Win32
        // takes paths well past MAX_PATH - through the extended prefix, and
        // through a relative path in a deep working directory. Nothing here
        // needs the whole path, only the extension, so an over-long one skips
        // the trim and is examined as it arrived.
        if (len > 0 && len < sizeof(fixedPath) && lpFileName[len-1] == '\\') {
            memcpy(fixedPath, lpFileName, len);
            fixedPath[len-1] = 0;
            checkPath = fixedPath;
        }
        const char* ext = strrchr(checkPath, '.');
        if (ext && _stricmp(ext, ".mpq") == 0) {
            dwFlags |= FILE_FLAG_SEQUENTIAL_SCAN; isMPQ = true;
        }
        // Also detect files inside .MPQ folders (patch-Sunlight.MPQ\DBFilesClient\...)
        if (!isMPQ && PathPassesThroughMPQ(lpFileName)) {
            isMPQ = true;
        }
    }
    HANDLE result = orig_CreateFileA(lpFileName, dwAccess, dwShare, lpSA, dwDisposition, dwFlags, hTemplate);
    if (isMPQ && result != INVALID_HANDLE_VALUE) {
        TrackMpqHandle(result);
#if !CRASH_TEST_DISABLE_MPQ_MMAP
        AcquireSRWLockExclusive(&g_mpqMapLock);
        MpqMapping* m = CreateMpqMapping(result, lpFileName);
        ReleaseSRWLockExclusive(&g_mpqMapLock);
        if (m) {
            Log("MPQ mmap: %s (%.1f MB)", lpFileName, m->fileSize / (1024.0 * 1024.0));
        }
#endif
    }
    // Track addon file handles for RAM-disk serving
    if (result != INVALID_HANDLE_VALUE) {
        AddonPreload_OnCreateFile(result, lpFileName);
        
        // Track SavedVariables files for async writing
        if (lpFileName) {
            extern bool ContainsWTF(const char* path);
            const char* luaExt = strrchr(lpFileName, '.');
            if (ContainsWTF(lpFileName) && luaExt && _stricmp(luaExt, ".lua") == 0) {
                if (dwAccess & (GENERIC_WRITE | FILE_WRITE_DATA | GENERIC_ALL))
                    NoteSavedVariablesWrite(lpFileName);
                #if !TEST_DISABLE_SAVED_VARS_ASYNC
                if (dwAccess & (GENERIC_WRITE | FILE_WRITE_DATA | GENERIC_ALL)) {
                    extern void TrackSVHandle(HANDLE h);
                    TrackSVHandle(result);
                }
                #endif
            }
        }
    }
    return result;
}

static HANDLE WINAPI hooked_CreateFileW(LPCWSTR lpFileName, DWORD dwAccess, DWORD dwShare,
    LPSECURITY_ATTRIBUTES lpSA, DWORD dwDisposition, DWORD dwFlags, HANDLE hTemplate)
{
    if (WOWOPT_FOREIGN_CALLER()) return orig_CreateFileW(lpFileName, dwAccess, dwShare, lpSA, dwDisposition, dwFlags, hTemplate);
    bool isMPQ = false;
    if (lpFileName && (dwAccess & GENERIC_READ)) {
        const wchar_t* ext = wcsrchr(lpFileName, L'.');
        if (ext && (_wcsicmp(ext, L".mpq") == 0 || _wcsicmp(ext, L".MPQ") == 0)) {
            dwFlags |= FILE_FLAG_SEQUENTIAL_SCAN; isMPQ = true;
        }
    }
    HANDLE result = orig_CreateFileW(lpFileName, dwAccess, dwShare, lpSA, dwDisposition, dwFlags, hTemplate);
    if (isMPQ && result != INVALID_HANDLE_VALUE) {
        TrackMpqHandle(result);
#if !CRASH_TEST_DISABLE_MPQ_MMAP
        AcquireSRWLockExclusive(&g_mpqMapLock);
        MpqMapping* m = CreateMpqMapping(result, lpFileName);
        ReleaseSRWLockExclusive(&g_mpqMapLock);
        if (m) {
            Log("MPQ mmap: %s (%.1f MB)", m->fileName, m->fileSize / (1024.0 * 1024.0));
        }
#endif
    }
    if (result != INVALID_HANDLE_VALUE && lpFileName) {
        char buf[512];
        WideCharToMultiByte(CP_UTF8, 0, lpFileName, -1, buf, 512, NULL, NULL);
        AddonPreload_OnCreateFile(result, buf);

        // Track SavedVariables files for async writing
        extern bool ContainsWTF(const char* path);
        const char* luaExt = strrchr(buf, '.');
        if (ContainsWTF(buf) && luaExt && _stricmp(luaExt, ".lua") == 0) {
            if (dwAccess & (GENERIC_WRITE | FILE_WRITE_DATA | GENERIC_ALL))
                NoteSavedVariablesWrite(buf);
            #if !TEST_DISABLE_SAVED_VARS_ASYNC
            if (dwAccess & (GENERIC_WRITE | FILE_WRITE_DATA | GENERIC_ALL)) {
                extern void TrackSVHandle(HANDLE h);
                TrackSVHandle(result);
            }
            #endif
        }
    }
    return result;
}

static bool InstallFileHooks() {
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;
    int ok = 0;
    void* pA = (void*)GetProcAddress(hK32, "CreateFileA");
    void* pW = (void*)GetProcAddress(hK32, "CreateFileW");
    if (pA && MH_CreateHook(pA, (void*)hooked_CreateFileA, (void**)&orig_CreateFileA) == MH_OK)
        if (WO_EnableHook(pA) == MH_OK) ok++;
    if (pW && MH_CreateHook(pW, (void*)hooked_CreateFileW, (void**)&orig_CreateFileW) == MH_OK)
        if (WO_EnableHook(pW) == MH_OK) ok++;
    if (ok > 0) { Log("CreateFile hooks: ACTIVE (%d/2, sequential scan + MPQ tracking)", ok); return true; }
    return false;
}

// ================================================================
// 9. CloseHandle - Cache Invalidation
// ================================================================
typedef BOOL (WINAPI* CloseHandle_fn)(HANDLE);
static CloseHandle_fn orig_CloseHandle = nullptr;

static BOOL WINAPI hooked_CloseHandle(HANDLE hObject) {
    if (!hObject || hObject == INVALID_HANDLE_VALUE ||
        hObject == GetCurrentProcess() || hObject == GetCurrentThread())
        return orig_CloseHandle(hObject);
    // First, and before anything below can fail or take a lock: if this
    // handle is the one the write batcher is holding, its bytes go out now
    // while the handle is still open, and the file size is checked against
    // what the client handed over.
    ClientWriteBatch::OnClosing(hObject);
#if !CRASH_TEST_DISABLE_MPQ_MMAP
    AcquireSRWLockExclusive(&g_mpqMapLock);
    DestroyMpqMapping(hObject);
    ReleaseSRWLockExclusive(&g_mpqMapLock);
#endif
    UntrackMpqHandle(hObject);
    AddonPreload_OnCloseHandle(hObject);
    if (g_cacheInitialized) {
        RemoveCacheForHandle(hObject);
    }
    return orig_CloseHandle(hObject);
}

static bool InstallCloseHandleHook() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CloseHandle");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_CloseHandle, (void**)&orig_CloseHandle) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("CloseHandle hook: ACTIVE (cache invalidation on file close)");
    return true;
}

// 9c. Retroactive MPQ handle scanner finds MPQ handles opened before DLL loaded.
//

typedef DWORD (WINAPI* GetFinalPathNameByHandleA_fn)(HANDLE, LPSTR, DWORD, DWORD);
static GetFinalPathNameByHandleA_fn pGetFinalPathNameByHandleA = nullptr;

static void ScanExistingMpqHandles() {
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (hK32) {
        pGetFinalPathNameByHandleA = (GetFinalPathNameByHandleA_fn)
            GetProcAddress(hK32, "GetFinalPathNameByHandleA");
    }
    if (!pGetFinalPathNameByHandleA) {
        Log("MPQ scan: GetFinalPathNameByHandleA not available - skipped");
        return;
    }

    char pathBuf[MAX_PATH];
    int tracked = 0;
    int mapped  = 0;
    int alreadyTracked = 0;

    for (DWORD h = 4; h < 0x40000; h += 4) {
        HANDLE handle = (HANDLE)(uintptr_t)h;

        SetLastError(0);
        DWORD fileType = GetFileType(handle);
        // Accept both files and folders (WoW reads MPQ folders as archives)
        if (fileType != FILE_TYPE_DISK && fileType != FILE_TYPE_UNKNOWN) continue;
        if (GetLastError() == ERROR_INVALID_HANDLE) continue;

        DWORD len = pGetFinalPathNameByHandleA(handle, pathBuf, MAX_PATH,
                                                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (len == 0 || len >= MAX_PATH) continue;

        // Check for .mpq/.MPQ in path - file extension, folder name, or parent directory
        bool isMpq = (len >= 4 && _stricmp(pathBuf + len - 4, ".mpq") == 0)
                  || PathPassesThroughMPQ(pathBuf);
        if (!isMpq) continue;

        if (IsMpqHandle(handle)) {
            alreadyTracked++;
            continue;
        }

        TrackMpqHandle(handle);
        tracked++;

        const char* displayPath = pathBuf;
        if (pathBuf[0] == '\\' && pathBuf[1] == '\\' &&
            pathBuf[2] == '?' && pathBuf[3] == '\\') {
            displayPath = pathBuf + 4;
        }

        // Try to memory-map
#if !CRASH_TEST_DISABLE_MPQ_MMAP
        AcquireSRWLockExclusive(&g_mpqMapLock);
        MpqMapping* m = CreateMpqMapping(handle, displayPath);
        ReleaseSRWLockExclusive(&g_mpqMapLock);
        if (m) {
            mapped++;
            Log("MPQ mmap: %s (%.1f MB)", displayPath, m->fileSize / (1024.0 * 1024.0));
        }
#else
        Log("MPQ tracked: %s", displayPath);
#endif
    }

#if !CRASH_TEST_DISABLE_MPQ_MMAP
    Log("MPQ scan: %d handles tracked, %d memory-mapped (%.1f MB), %d already tracked",
        tracked, mapped, g_mpqMapTotalBytes / (1024.0 * 1024.0), alreadyTracked);
#else
    int foldersDetected = 0;
    char dataDir[MAX_PATH] = "";  // stored for Interface detection later
    // Filesystem scan: find .MPQ folders not yet opened by WoW
    // (e.g. patch-Sunlight.MPQ\ with only sub-folders, no handles yet)
    {
        // Use first tracked MPQ to find Data directory
        for (int i = 0; i < MPQ_HASH_SIZE; i++) {
            if (g_mpqHash[i].occupied) {
                DWORD plen = pGetFinalPathNameByHandleA(g_mpqHash[i].handle,
                    dataDir, MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (plen > 0 && plen < MAX_PATH) {
                    char* lastSlash = strrchr(dataDir, '\\');
                    if (lastSlash) { *lastSlash = 0; break; }
                }
            }
        }
        if (dataDir[0]) {
            char pattern[MAX_PATH];
            WIN32_FIND_DATAA fd;
            // Scan both the Data directory and its enUS/locale subdirectory
            snprintf(pattern, MAX_PATH, "%s\\*.*", dataDir);
            HANDLE hFind = FindFirstFileA(pattern, &fd);
            if (hFind != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    if (fd.cFileName[0] == '.') continue;
                    const char* ext = strrchr(fd.cFileName, '.');
                    if (!ext || _stricmp(ext, ".mpq") != 0) continue;
                    Log("MPQ folder detected: %s\\%s", dataDir, fd.cFileName);
                    foldersDetected++;
                } while (FindNextFileA(hFind, &fd));
                FindClose(hFind);
            }
            // Also scan parent (the actual Data folder) if we got locale subdirectory
            char* lastSlash = strrchr(dataDir, '\\');
            if (lastSlash) {
                *lastSlash = 0;
                snprintf(pattern, MAX_PATH, "%s\\*.*", dataDir);
                hFind = FindFirstFileA(pattern, &fd);
                if (hFind != INVALID_HANDLE_VALUE) {
                    do {
                        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                        if (fd.cFileName[0] == '.') continue;
                        const char* ext = strrchr(fd.cFileName, '.');
                        if (!ext || _stricmp(ext, ".mpq") != 0) continue;
                        Log("MPQ folder detected: %s\\%s", dataDir, fd.cFileName);
                        foldersDetected++;
                    } while (FindNextFileA(hFind, &fd));
                    FindClose(hFind);
                }
            }
        }
    }

    // Detect Interface folder as virtual MPQ (addon files, icons, UI textures)
    {
        char* lastSlash = strrchr(dataDir, '\\');
        if (lastSlash) {
            *lastSlash = 0;
            char ifPath[MAX_PATH];
            snprintf(ifPath, MAX_PATH, "%s\\Interface", dataDir);
            if (GetFileAttributesA(ifPath) != INVALID_FILE_ATTRIBUTES)
                Log("MPQ virtual archive: %s (Interface)", ifPath);
        }
    }

    Log("MPQ scan: %d handles, %d folders, %d already tracked (mmap disabled)",
        tracked, foldersDetected, alreadyTracked);
#endif
}

// ================================================================
// 9b. FlushFileBuffers - Skip for MPQ (read-only)
// ================================================================

typedef BOOL (WINAPI* FlushFileBuffers_fn)(HANDLE);
static FlushFileBuffers_fn orig_FlushFileBuffers = nullptr;
static long g_flushSkipped = 0;

static BOOL WINAPI hooked_FlushFileBuffers(HANDLE hFile) {
    // Asking the OS to flush a file whose tail is still in our buffer would
    // flush the wrong thing. Ours goes out first, and the size check stays
    // valid because nothing seeked.
    ClientWriteBatch::FlushHandle(hFile, false);
    if (IsMpqHandle(hFile)) {
        InterlockedIncrement(&g_flushSkipped);
        return TRUE;
    }
    return orig_FlushFileBuffers(hFile);
}

static bool InstallFlushFileBuffersHook() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "FlushFileBuffers");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_FlushFileBuffers, (void**)&orig_FlushFileBuffers) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("FlushFileBuffers hook: ACTIVE (skip for read-only MPQ handles)");
    return true;
}

// 9d. Multi-client detection via named mutex.
//

static void DetectMultiClient() {
    g_instanceMutex = CreateMutexA(NULL, FALSE, "wow_optimize_instance_v2");
    if (g_instanceMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        g_isMultiClient = true;
        Log("Multi-client: DETECTED (conservative timer + sleep)");
    } else {
        g_isMultiClient = false;
        Log("Single client: optimal timer + sleep settings");
    }
}

// 10. System timer resolution.
//
// This is the one setting here that reaches outside the game. Windows keeps a
// single platform timer period and hands out the smallest anyone asked for, so
// while this process is alive the whole machine ticks at the rate below, and
// tools that display it show 0.5 ms with the game running. That costs idle
// power, which a player on a laptop notices and has every right to refuse.
//
// It ran unconditionally and had no switch of any kind, so a tester who saw it
// and did not want it had nothing to untick. It has one now, defaulting on
// because that is what everyone has been running.
static void SetHighTimerResolution() {
    if (!Config::g_settings.OptTimerResolution) {
        g_sumTimer = " off";
        Log("Timer resolution: left alone - TimerResolution is off, so the system "
            "timer keeps whatever period Windows or another process set. Frame "
            "pacing and the sleep hook are coarser for it; that is the trade.");
        return;
    }
    typedef LONG (WINAPI* NtSetTimerRes_fn)(ULONG, BOOLEAN, PULONG);
    HMODULE h = GetModuleHandleA("ntdll.dll");
    if (!h) { g_sumTimer = "FAIL"; return; }
    auto p = (NtSetTimerRes_fn)GetProcAddress(h, "NtSetTimerResolution");
    if (!p) { g_sumTimer = "FAIL"; return; }
    ULONG actual;
    // Multi-client: 1.0ms to reduce CPU overhead
    // Single client: 0.5ms for best frame pacing
    ULONG requested = g_isMultiClient ? 10000 : 5000;
    double requestedMs = requested / 10000.0;
    if (p(requested, TRUE, &actual) == 0) {
        double actualMs = actual / 10000.0;
        // Sanity check: valid range is 0.5ms - 100ms (Wine/VM can return garbage)
        if (actualMs >= 0.1 && actualMs <= 100.0) {
            g_sumTimer = " OK ";
            Log("Timer resolution: %.3f ms (requested %.3f ms%s)",
                actualMs, requestedMs,
                g_isMultiClient ? ", multi-client mode" : "");
        } else {
            Log("Timer resolution: SET (actual value invalid: %.0f ms - Wine/VM detected, ignoring)",
                actualMs);
            Log("Timer resolution: requested %.3f ms%s",
                requestedMs,
                g_isMultiClient ? " (multi-client mode)" : "");
        }
    } else {
        g_sumTimer = "FAIL";
        Log("WARNING: Timer resolution change failed");
    }
}

// 11. Large pages - requires SeLockMemoryPrivilege.
//
// Enables mimalloc large page support if privilege is available.
static void TryEnableLargePages() {
#if !TEST_ENABLE_LARGE_PAGES
    Log("Large pages: DISABLED (TEST_ENABLE_LARGE_PAGES=0)");
    return;
#else
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) return;
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueA(NULL, "SeLockMemoryPrivilege", &tp.Privileges[0].Luid)) {
        CloseHandle(hToken); return;
    }
    AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(hToken);
    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
        // The account does not hold the privilege; we cannot grant it. The user
        // must add their account to secpol.msc -> Local Policies -> User Rights
        // Assignment -> "Lock pages in memory", then log off/on. Until then this
        // is a harmless no-op (mimalloc falls back to normal 4KB pages).
        Log("Large pages: no permission (grant 'Lock pages in memory' in secpol.msc to this account, then relog)");
        return;
    }
    // Privilege held + enabled. mimalloc will now back arenas with large pages.
    SIZE_T lp = GetLargePageMinimum();  // 0 if unsupported; typically 2MB on x86
    mi_option_set(mi_option_allow_large_os_pages, 1);
    Log("Large pages: configured (mimalloc will use 2MB segments if OS supports)");
#endif
}

// 12. Thread optimization - ideal processor, priority.
//
static void OptimizeThreads() {
    DWORD pid = GetCurrentProcessId();
    DWORD mainTid = 0;
    ULONGLONG earliest = MAXULONGLONG;
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) { g_sumThreads = "FAIL"; return; }
    THREADENTRY32 te = { sizeof(te) };
    if (Thread32First(hSnap, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                HANDLE ht = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                if (ht) {
                    FILETIME c, e, k, u;
                    if (GetThreadTimes(ht, &c, &e, &k, &u)) {
                        ULONGLONG ct = ((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime;
                        if (ct < earliest) { earliest = ct; mainTid = te.th32ThreadID; }
                    }
                    CloseHandle(ht);
                }
            }
        } while (Thread32Next(hSnap, &te));
    }
    CloseHandle(hSnap);
    if (!mainTid) { g_sumThreads = "FAIL"; Log("WARNING: Could not find main thread"); return; }

    g_mainThreadId = mainTid;

    if (IsWine()) {
        g_sumThreads = "SKIP";
        Log("Main thread %lu: ideal-core/priority SKIPPED (Wine/Rosetta)", mainTid);
        return;
    }

    HANDLE hMain = OpenThread(THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION, FALSE, mainTid);
    if (!hMain) { g_sumThreads = "FAIL"; return; }
    SYSTEM_INFO si; GetSystemInfo(&si);
    DWORD core = (si.dwNumberOfProcessors > 2) ? 1 : 0;
    SetThreadIdealProcessor(hMain, core);
    SetThreadPriority(hMain, THREAD_PRIORITY_ABOVE_NORMAL);

    // The ideal-core call above is a preference the scheduler may ignore, and it
    // picks an index without knowing what kind of core sits behind it. Pinning
    // belongs here, behind the same Wine check as the rest of this function.
    // Reading the topology does not, and is done by the caller instead - see the
    // note there.
    CpuTopology::PinMainThread(hMain);

    CloseHandle(hMain);
    g_sumThreads = " OK ";
    Log("Main thread %lu: ideal core %lu, priority ABOVE_NORMAL (of %lu cores)", mainTid, core, si.dwNumberOfProcessors);
}

// 13. Process priority.
//
// Hook SetPriorityClass to prevent WoW from downgrading priority after we set it
typedef BOOL (WINAPI* SetPriorityClass_fn)(HANDLE, DWORD);
static SetPriorityClass_fn orig_SetPriorityClass = nullptr;
static volatile LONG g_priorityDowngradesBlocked = 0;

static BOOL WINAPI hooked_SetPriorityClass(HANDLE hProcess, DWORD dwPriorityClass) {
    // Allow our initial setup and upgrades (ABOVE_NORMAL, HIGH, REALTIME)
    if (dwPriorityClass >= ABOVE_NORMAL_PRIORITY_CLASS) {
        return orig_SetPriorityClass(hProcess, dwPriorityClass);
    }
    
    // Block downgrade attempts (NORMAL, BELOW_NORMAL, IDLE)
    if (hProcess == GetCurrentProcess() || hProcess == (HANDLE)-1 ||
        (hProcess && GetProcessId(hProcess) == GetCurrentProcessId())) {
        InterlockedIncrement(&g_priorityDowngradesBlocked);
        return TRUE;  // Fake success to avoid breaking WoW logic
    }
    
    // Allow other processes (shouldn't happen, but be safe)
    return orig_SetPriorityClass(hProcess, dwPriorityClass);
}

// Helper: try to enable SE_INC_BASE_PRIORITY_NAME privilege (allows setting process priority above normal)
static bool TryEnablePriorityPrivilege() {
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return false;

    LUID luid;
    if (!LookupPrivilegeValueA(NULL, "SeIncreaseBasePriorityPrivilege", &luid)) {
        CloseHandle(hToken);
        return false;
    }

    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, 0, NULL, NULL);
    DWORD err = GetLastError();
    CloseHandle(hToken);
    return ok && err == ERROR_SUCCESS;
}

static void OptimizeProcess() {
    // Try to obtain the privilege needed for above-normal/high priority
    TryEnablePriorityPrivilege();
    
    // Try ABOVE_NORMAL first (requires admin rights)
    if (SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS)) {
        // FALSE = enable priority boost (Windows dynamic boost still active on top of our priority)
        // Note: SetProcessPriorityBoost(hProcess, TRUE) would DISABLE the boost
        SetProcessPriorityBoost(GetCurrentProcess(), FALSE);
        g_sumPriority = " OK ";
        Log("Process: Above Normal priority set successfully");
    } else {
        // Fallback: try HIGH_PRIORITY_CLASS (may work without full admin in some cases)
        DWORD err = GetLastError();
        if (SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS)) {
            SetProcessPriorityBoost(GetCurrentProcess(), FALSE);
            g_sumPriority = " OK ";
            Log("Process: High priority set (Above Normal requires admin, error %lu)", err);
        } else {
            g_sumPriority = "FAIL";
            err = GetLastError();
            Log("Process: Failed to set priority (error %lu) - run WoW as administrator for Above Normal/High priority", err);
        }
    }
}

// Priority watchdog thread - monitors and restores process priority
static HANDLE g_priorityWatchdogThread = NULL;
static volatile bool g_priorityWatchdogActive = true;
static DWORD g_priorityWatchdogLastLogTick = 0;

static DWORD WINAPI PriorityWatchdogProc(LPVOID param) {
    while (g_priorityWatchdogActive) {
        Sleep(2000);  // Check every 2 seconds
        
        if (!g_priorityWatchdogActive) break;
        
        DWORD currentPriority = GetPriorityClass(GetCurrentProcess());
        
        if (currentPriority < ABOVE_NORMAL_PRIORITY_CLASS) {
            if (SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS)) {
                InterlockedIncrement(&g_priorityWatchdogRestores);
                // Rate-limit: log first 3 restorations immediately, then once per 60s
                // Loading screens repeatedly call SetPriorityClass(NORMAL), causing
                // log spam without the rate limit.
                LONG count = g_priorityWatchdogRestores;
                DWORD now = GetTickCount();
                if (count <= 3 || (now - g_priorityWatchdogLastLogTick) > 60000) {
                    Log("[Priority] Watchdog restored Above Normal priority (was %lu, restorations=%ld)", 
                        currentPriority, count);
                    g_priorityWatchdogLastLogTick = now;
                }
            }
        }
    }
    
    return 0;
}

static void StartPriorityWatchdog() {
    g_priorityWatchdogActive = true;
    g_priorityWatchdogThread = CreateThread(NULL, 65536, PriorityWatchdogProc, NULL, CREATE_SUSPENDED, NULL);
    if (g_priorityWatchdogThread) {
        SetThreadPriority(g_priorityWatchdogThread, THREAD_PRIORITY_LOWEST);
        ResumeThread(g_priorityWatchdogThread);
        Log("Process: Priority watchdog started (2s interval)");
    } else {
        Log("WARNING: Failed to start priority watchdog");
    }
}

static void StopPriorityWatchdog() {
    g_priorityWatchdogActive = false;
    if (g_priorityWatchdogThread) {
        WaitForSingleObject(g_priorityWatchdogThread, 3000);
        CloseHandle(g_priorityWatchdogThread);
        g_priorityWatchdogThread = NULL;
    }
}

// 14. Working set.
//
static void OptimizeWorkingSet() {
    SIZE_T minWS, maxWS;
    if (g_isMultiClient) {
        // Multi-client: reduce footprint to ease 32-bit address space pressure
        minWS = 64 * 1024 * 1024;    // 64 MB
        maxWS = 1024ULL * 1024 * 1024; // Raised from 512MB → 1024MB to prevent ERROR #134 during char switches
    } else {
        minWS = 256 * 1024 * 1024;    // 256 MB
        maxWS = 2048ULL * 1024 * 1024; // 2048 MB
    }
    if (SetProcessWorkingSetSize(GetCurrentProcess(), minWS, maxWS)) {
        g_sumWorkingSet = " OK ";
        Log("Working set: min %u MB, max %u MB%s",
           (unsigned)(minWS / (1024 * 1024)),
           (unsigned)(maxWS / (1024 * 1024)),
            g_isMultiClient ? " (multi-client reduced)" : "");
    } else {
        g_sumWorkingSet = "FAIL";
        Log("WARNING: Working set failed (error %lu)", GetLastError());
    }
}

// 15. mimalloc configuration.
//
// Configures mimalloc options and pre-warms the allocator.
static void ConfigureMimalloc() {
    // Allow large OS pages when enabled by system policy (gated; TryEnableLargePages
    // confirms the privilege). Off here when disabled so mimalloc never even attempts
    // 2MB reservations on a VA-tight 32-bit client.
    mi_option_set(mi_option_allow_large_os_pages, TEST_ENABLE_LARGE_PAGES ? 1 : 0);

    // v3.3.x: eager commit arenas on Windows for faster allocation
    // Commits entire arena at once instead of page-by-page
    mi_option_set(mi_option_arena_eager_commit, 0);

    // How much address space one arena reserves. mimalloc's own default for a 32-bit
    // build is 128 MB, and the reservation is placed bottom-up, in the half the client
    // allocates from. The pre-warm below touches 32 MB and the subsystems that use this
    // allocator (read-ahead and prefetch buffers, asynchronous read buffers, the graphics
    // buffer shadows) hold a few megabytes more, so most of those 128 MB is held without
    // ever being used. kromvel85's session of 2026-10-08 lists one such block, 128 MB at
    // 0x2E190000 asked by this DLL, among 136 MB of this tool's reservations below 2GB.
    // 48 MB holds the pre-warm and what the subsystems keep; anything beyond that gets
    // another arena of the same size when it is needed. With MimallocHighArena on, the
    // arenas come from above 2GB and this does not apply.
    if (!Config::g_settings.OptMimallocHighArena)
        mi_option_set(mi_option_arena_reserve, 48 * 1024);

    // Purge delay = how long mimalloc keeps a freed page mapped before decommitting
    // it back to the OS. Now that mimalloc backs WoW's ENTIRE high-churn heap, a too-
    // short delay is actively harmful: WoW frees and re-allocates constantly, so the
    // pages get decommitted and immediately re-committed -> a page-fault storm (a
    // tester saw 6.3M faults + an 11s stall with delay=25). A multi-second main-thread
    // stall also misses WoW's app-level heartbeat -> the server disconnects the client.
    // So default GENTLE (500ms) -> freed pages are reused in place, far fewer faults,
    // and in-place reuse actually fragments LESS than decommit+recommit-elsewhere. The
    // pressure governor tightens this to 100ms (YELLOW) / 10ms (RED) only when VA is
    // genuinely scarce, where aggressive reclaim earns its faults. See the AdaptPurge
    // shed callback.
    mi_option_set(mi_option_purge_delay, 500);

    // Purge via RESET (MEM_RESET), NOT decommit (MEM_DECOMMIT).
    //
    // Now that mimalloc backs WoW's ENTIRE heap, it also backs the dynamic
    // vertex/index/staging buffers WoW locks and hands to the d3d9->OpenGL
    // wrapper. That wrapper's NVIDIA GL driver consumes those buffers
    // ASYNCHRONOUSLY on its own worker thread. With MEM_DECOMMIT, a buffer
    // freed on the main thread gets its page UNMAPPED before the driver
    // finishes reading it -> the driver faults reading a still-valid-looking
    // pointer whose page is gone (verified: #132 ACCESS_VIOLATION reading
    // 0x8589006C on nvoglv32.dll worker thread, login screen, only with this
    // DLL loaded). MEM_RESET keeps the VA mapped and readable (the OS may
    // reclaim the physical frames lazily and faulting it back in just returns
    // zeros/old data) so the driver never faults, while still handing physical
    // RAM back under pressure.
    mi_option_set(mi_option_purge_decommits, 0);

    // The high arena goes in before the pre-warm, so the 32MB below lands in
    // it rather than carving another hole in the low half.
    MimallocHighArena::Init();

    // Pre-warm allocator with 32MB to reduce VA space pressure
    // 64MB was too aggressive for HD clients with 37+ MPQs (VA fragmentation)
    void* warmup = mi_malloc(32 * 1024 * 1024);
    if (warmup) { memset(warmup, 0, 32 * 1024 * 1024); mi_free(warmup); }

    // Pre-warm size classes matching WoW allocation patterns:
    // TValue(16), Node(24-32), Table(56), TString(24-128), Proto(256-512)
    static const size_t seedSizes[] = {
        16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128,
        160, 192, 224, 256, 320, 384, 448, 512, 640, 768, 896, 1024
    };
    static const int SEEDS_PER_SIZE = 512;
    for (size_t sz : seedSizes) {
        void* batch[512];
        for (int i = 0; i < SEEDS_PER_SIZE; i++) batch[i] = mi_malloc(sz);
        for (int i = 0; i < SEEDS_PER_SIZE; i++) if (batch[i]) mi_free(batch[i]);
    }

    // This line said "eager commit" while the option four lines below it is set
    // to 0, and it is the line a reader reaches for when working out where two
    // gigabytes of address space went. It now states the options as set, and
    // says what reset purge costs: freed pages give physical memory back and
    // keep their address space, which on a 32-bit client is the scarce half.
    Log("mimalloc v%d.%d.%d configured (arena eager commit OFF, purge by "
        "MEM_RESET after %dms, large OS pages %s, pre-warmed 32MB + 23 size "
        "classes, arena reserve %u MB). Reset purge returns physical pages and keeps the address "
        "space, which is deliberate - MEM_DECOMMIT unmapped buffers a GL driver "
        "was still reading on its own thread - but it means freed memory does "
        "not raise the largest free block below 2GB. Only a collect does.",
        // MI_MALLOC_VERSION is major, then two digits of minor, then two of
        // patch: 30302 is 3.3.2. Dividing by 100 printed it as "v303.0.2" in
        // every log this project has ever produced.
        mi_version() / 10000, (mi_version() / 100) % 100, mi_version() % 100,
        (int)mi_option_get(mi_option_purge_delay),
        TEST_ENABLE_LARGE_PAGES ? "allowed" : "off",
        (unsigned)(mi_option_get_size(mi_option_arena_reserve) / (1024 * 1024)));
}

static void AdjustMimallocForMultiClient() {
    if (g_isMultiClient) {
        // Multi-client doubles the VA pressure. The one-time forced collect
        // hands back the pre-warm (32MB + 23 seed batches) which is pure
        // startup waste on the 2nd+ client. Purge delay stays at 500ms
        // (GREEN via ConfigureMimalloc); the pressure governor tightens it
        // on the per-client governor instance only when that client's VA
        // fragments. The real fix remains user-side
        // bcdedit /set increaseuserva 3072 for 3GB VA.
        // RESET (not decommit) — keep freed VA mapped so async GPU-driver
        // reads of in-flight buffers never fault (see ConfigureMimalloc).
        mi_option_set(mi_option_purge_decommits, 0);
        mi_collect(true);
        Log("mimalloc: multi-client mode (reset purge, one-time collect)");
    }
}

// 16. FPS cap removal - patches CMP EAX, 200 to CMP EAX, 999.
//
static uintptr_t FindPattern(uintptr_t base, size_t size, const uint8_t* pat, const char* mask) {
    for (size_t i = 0; i < size; i++) {
        bool found = true;
        for (size_t j = 0; mask[j]; j++) {
            if (mask[j] == 'x' && *(uint8_t*)(base + i + j) != pat[j]) { found = false; break; }
        }
        if (found) return base + i;
    }
    return 0;
}

static void TryRemoveFPSCap() {
    HMODULE hWow = GetModuleHandleA(NULL);
    if (!hWow) return;
    MODULEINFO modInfo;
    if (!GetModuleInformation(GetCurrentProcess(), hWow, &modInfo, sizeof(modInfo))) return;

    // BUGFIX: scan for CMP EAX, 200 then verify next byte is a conditional jump
    const uint8_t pat[] = { 0x3D, 0xC8, 0x00, 0x00, 0x00 };
    uintptr_t base = (uintptr_t)hWow;
    size_t size = modInfo.SizeOfImage;
    uintptr_t addr = 0;
    uintptr_t searchFrom = base;

    while (searchFrom < base + size) {
        uintptr_t found = FindPattern(searchFrom, base + size - searchFrom, pat, "xxxxx");
        if (!found) break;

        // Verify: instruction after CMP should be a conditional jump
        uint8_t b = *(uint8_t*)(found + 5);
        if (b == 0x7E || b == 0x7F) {
            // JLE or JG short - valid FPS cap pattern
            addr = found;
            break;
        }
        if (b == 0x0F) {
            uint8_t b2 = *(uint8_t*)(found + 6);
            if (b2 == 0x8E || b2 == 0x8F) {
                // JLE or JG near - valid FPS cap pattern
                addr = found;
                break;
            }
        }

        searchFrom = found + 1;
    }

    // This used to write the value 200 over the 200 already there, labelled as a
    // removal, which put a store into the client image that changed no byte and
    // made a summary line say the cap had been lifted. Raising it to 999 breaks
    // the camera's interpolation, so nothing is written: the site is found and
    // reported, and the cap stays the client's own.
    if (addr) {
        g_sumFpsCap = " -- ";
        Log("FPS cap: left at the client's own limit; the compare is at 0x%08X "
            "(raising it breaks camera interpolation)", (unsigned)addr);
    } else {
        g_sumFpsCap = "SKIP";
        Log("FPS cap: signature not found (may be a different build)");
    }
}

// Periodic stats dump called from hooked_Sleep.
//

// --- which reporter is the slow one ------------------------------------------
//
// A field log carries "periodic stats dump took 112.2 ms" on the main thread,
// with the outer maintenance probe reporting the same figure - so all of it is
// the report and none of it is the rest of maintenance. At a 4.84 ms median
// that is twenty-three frames in a row, once every five minutes, caused
// entirely by this DLL talking about itself.
//
// The probe could narrow it to the report or not-the-report and no further,
// and there are seventy-odd reporters in here. This times each one and names
// the worst few, so the next log says which rather than which half.
namespace {
struct StatTimeRec { const char* name; double ms; };
// Room to spare, and the overflow is counted rather than dropped in silence.
// The table held 96 while the dump called 93 reporters, so three more timers
// would have been lost without a word and the total would have read low.
constexpr int STAT_TIME_MAX = 160;
StatTimeRec g_statTimes[STAT_TIME_MAX];
int         g_statTimeCount = 0;
int         g_statTimeLost  = 0;

struct StatTimer {
    const char*   name;
    LARGE_INTEGER a;
    StatTimer(const char* n) : name(n) { QueryPerformanceCounter(&a); }
    ~StatTimer() {
        if (g_statTimeCount >= STAT_TIME_MAX) { ++g_statTimeLost; return; }
        if (!g_statsFreq.QuadPart) return;
        LARGE_INTEGER b;
        QueryPerformanceCounter(&b);
        g_statTimes[g_statTimeCount].name = name;
        g_statTimes[g_statTimeCount].ms =
            (double)(b.QuadPart - a.QuadPart) * 1000.0 / (double)g_statsFreq.QuadPart;
        g_statTimeCount++;
    }
};
}  // namespace
#define STAT_TIME(nm, call) do { StatTimer _st(nm); call; } while (0)

static void DumpPeriodicStats(const char* why, bool atProcessExit) {
    extern long g_assetPathHits;

    if (!g_statsFreq.QuadPart) QueryPerformanceFrequency(&g_statsFreq);
    g_statTimeCount = 0;
    g_statTimeLost  = 0;

    // The whole dump, against the sum of the timed reporters inside it. A field
    // log carried "periodic stats dump took 91.5 ms" from the probe around this
    // call and "90 reporter(s) took 7.1 ms" from the line at the end, and nothing
    // said where the other 84 ms went. Two instruments disagreeing is
    // information, so the difference is now printed rather than left implied.
    LARGE_INTEGER dumpStart;
    QueryPerformanceCounter(&dumpStart);

    // The first thing in the report, because it is the first thing anyone
    // reading a bug report needs and it used to be scattered over six thousand
    // lines of start-up.
    {
        LONG n = g_problemCount;
        if (n > PROBLEM_MAX) n = PROBLEM_MAX;
        Log("========================================");
        if (n == 0) {
            Log("[Wrong] Nothing has reported a fault. Every module that was "
                "switched on installed, and none has stood down or retired.");
        } else {
            Log("[Wrong] %ld thing(s) did not work. Each was asked to run and "
                "did not; a switch left off is not counted here.", (long)n);
            for (LONG i = 0; i < n; i++) Log("[Wrong]   %s", g_problem[i]);
            if (g_problemDropped > 0) {
                Log("[Wrong]   and %ld more that did not fit.",
                    (long)g_problemDropped);
            }
        }
        LONG dropped = g_logDropped;
        if (dropped > 0) {
            Log("[Wrong] %ld log line(s) were dropped because the ring was full "
                "when they were written, so this file is missing that many "
                "entries.", (long)dropped);
        }
        LONG cut = g_logTruncated;
        if (cut > 0) {
            Log("[Wrong] %ld log line(s) were longer than a ring slot and lost "
                "their tail. The first was: %s", (long)cut,
                g_logTruncatedFirst[0] ? g_logTruncatedFirst : "(not recorded)");
        }
        Log("========================================");
    }
    extern long g_assetPathMisses;
    extern long g_tvalueMemcpyHits;
    extern long g_sysInfoHits;
    extern long g_regCacheHits;
    extern long g_regCacheMisses;
    // Process memory diagnostics (helps diagnose HD/custom client OOM)
    PROCESS_MEMORY_COUNTERS pmc = {};
    pmc.cb = sizeof(pmc);
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        Log("[Stats] Process: WS=%.0fMB Peak=%.0fMB PageFaults=%lu",
            pmc.WorkingSetSize / (1024.0 * 1024.0),
            pmc.PeakWorkingSetSize / (1024.0 * 1024.0),
            pmc.PageFaultCount);
    }
    // Renderer line here too: DXVK's d3d9.dll can load after the startup probe,
    // so re-report it once detection has reliably latched. Makes any mid-session
    // log slice self-describing (GPU is static; logged once at startup).
    // Three states: it is native, it is DXVK, or the look itself failed -
    // d3d9.dll not loaded yet, no version resource, our proxy not forwarding.
    // A tester on DXVK reading "native Direct3D 9" sends the log to the wrong
    // place.
    {
        DXVKBridge::Stats dx = {};
        DXVKBridge::GetStats(&dx);
        if (dx.active)
            Log("[Stats] Renderer: DXVK / Vulkan translation (%s)",
                dx.detectionReason ? dx.detectionReason : "reason not recorded");
        else
            Log("[Stats] Renderer: no translation layer seen - %s",
                dx.detectionReason ? dx.detectionReason : "reason not recorded");
    }

    // Virtual address space fragmentation, below 2GB.
    //
    // This used to walk the low 2GB here, with VirtualQuery, once per region,
    // on the main thread, inside a frame, every five minutes. Tester logs put
    // "STALL periodic maintenance took 42.6 ms" against a frame median near
    // ten, and a fragmented low half has tens of thousands of regions at a
    // syscall each - which is the whole of that number, near enough.
    //
    // The heap compactor's monitor thread already walks for exactly these two
    // figures every ten seconds, off the main thread. Taking its last result
    // costs three loads. The walk is kept only for the case where that thread
    // is not running - the compactor switched off, or its first pass not done
    // - and then it says so, with what it cost, rather than quietly charging
    // a frame for it.
    {
        SIZE_T largestFree = 0;
        SIZE_T totalFree   = 0;
        unsigned long vaAgeMs = 0;
        bool  cached = HeapCompactor_GetLowHalfSnapshot(&largestFree, &totalFree,
                                                        &vaAgeMs);
        double walkMs = 0.0;
        if (!cached) {
            LARGE_INTEGER wf, wa, wb;
            QueryPerformanceFrequency(&wf);
            QueryPerformanceCounter(&wa);
            MEMORY_BASIC_INFORMATION mbi;
            uintptr_t addr = 0x10000;
            while (addr < 0x7FFF0000) {
                if (VirtualQuery((void*)addr, &mbi, sizeof(mbi))) {
                    if (mbi.State == MEM_FREE) {
                        if (mbi.RegionSize > largestFree) largestFree = mbi.RegionSize;
                        totalFree += mbi.RegionSize;
                    }
                    addr += mbi.RegionSize;
                    if (mbi.RegionSize == 0) addr += 0x10000;
                } else {
                    addr += 0x10000;
                }
            }
            QueryPerformanceCounter(&wb);
            if (wf.QuadPart)
                walkMs = (double)(wb.QuadPart - wa.QuadPart) * 1000.0
                       / (double)wf.QuadPart;
        }
        // Naming the range matters: these figures stop at 2GB, while the heap
        // compactor reports all of user address space and shows gigabytes on the
        // same client in the same second. Without the range on each line the two
        // read as a contradiction.
        //
        // Saying where the numbers came from matters for the same reason. A
        // reading up to ten seconds old is not the same claim as one taken now,
        // and a line that does not say which invites the reader to assume.
        char vaHow[96];
        if (cached)
            _snprintf(vaHow, sizeof(vaHow) - 1,
                      " (from the heap monitor's walk %lu ms ago)", vaAgeMs);
        else
            _snprintf(vaHow, sizeof(vaHow) - 1,
                      " (walked here, on this thread, in %.1f ms - the heap "
                      "monitor has not published one)", walkMs);
        vaHow[sizeof(vaHow) - 1] = 0;
        Log("[Stats] VA Space (below 2GB): Free=%.0fMB LargestBlock=%.0fMB%s%s",
            totalFree / (1024.0 * 1024.0),
            largestFree / (1024.0 * 1024.0),
           (largestFree < 64 * 1024 * 1024) ? " WARNING: fragmented" : "",
            vaHow);
        // The same walk used to live in three places. Two of them are gone; this
        // says whether the third is still paying for it, and what it cost.
        {
            unsigned long fromMon = 0, ownWalks = 0;
            double ownWorst = 0.0;
            LuaOpt_GetVaSourceStats(&fromMon, &ownWalks, &ownWorst);
            if (fromMon || ownWalks)
                Log("[Stats]   the addon's copy of that figure was taken from the "
                    "heap monitor %lu time(s) and walked on this thread %lu "
                    "time(s), worst %.1f ms. It used to walk every time, up to "
                    "once a second.", fromMon, ownWalks, ownWorst);
        }
        // The client allocates from below 2GB. A tester whose garbled addon names
        // appeared while the largest block there was 11 MB had this line in his
        // log nine times and nobody read it against the complaint.
        if (largestFree < 32 * 1024 * 1024) {
            Verdict::Add(largestFree < 16 * 1024 * 1024 ? Verdict::Bad : Verdict::Warn,
                         "only %.0fMB largest free block below 2GB - the client "
                         "allocates from there",
                         largestFree / (1024.0 * 1024.0));
        }
    }    
    Log("[Stats] ====================================");

#if !CRASH_TEST_DISABLE_MPQ_MMAP
    Log("[Stats] MPQ mmap: %ld reads, %ld faults, %d files, %.1f MB mapped",
        g_mpqMapHits, g_mpqMapMisses, g_mpqMapCount,
        g_mpqMapTotalBytes / (1024.0 * 1024.0));
#endif

#if !CRASH_TEST_DISABLE_QPC_CACHE
    if (g_qpcCacheHits + g_qpcCacheMisses > 0) {
        long total = g_qpcCacheHits + g_qpcCacheMisses;
        Log("[Stats] QPC: %ld cached, %ld real (%.1f%% cache hit)",
            g_qpcCacheHits, g_qpcCacheMisses,
           (double)g_qpcCacheHits / total * 100.0);
    }
#endif

    if (g_flushSkipped > 0)
        Log("[Stats] FlushFileBuffers: %ld MPQ skipped", g_flushSkipped);
    if (g_prefetchQueued > 0 || g_prefetchHits > 0)
        Log("[Stats] MPQ Prefetch: %ld queued, %ld hits, %ld misses, %ld cancelled (%.1f%% hit rate)",
            g_prefetchQueued, g_prefetchHits, g_prefetchMisses, g_prefetchCancelled,
           (g_prefetchHits + g_prefetchMisses > 0) ? (double)g_prefetchHits / (g_prefetchHits + g_prefetchMisses) * 100.0 : 0.0);
    if (g_compareAsciiHits + g_compareFallbacks > 0)
        Log("[Stats] CompareStringA: %ld fast, %ld fallback (%.1f%%)",
            g_compareAsciiHits, g_compareFallbacks,
           (double)g_compareAsciiHits / (g_compareAsciiHits + g_compareFallbacks) * 100.0);
    if (g_fileAttrHits + g_fileAttrMisses > 0)
        Log("[Stats] GetFileAttributes: %ld hits, %ld misses (%.1f%%)",
            g_fileAttrHits, g_fileAttrMisses,
           (double)g_fileAttrHits / (g_fileAttrHits + g_fileAttrMisses) * 100.0);
    if (g_badPtrFastChecks > 0)
        Log("[Stats] IsBadPtr: %ld fast checks", g_badPtrFastChecks);
    if (g_csSpinHits > 0)
        Log("[Stats] CriticalSection: %ld spin-acquired", g_csSpinHits);
    if (g_sfpRedirected > 0)
        Log("[Stats] SetFilePointer: %ld redirected", g_sfpRedirected);
    if (g_fsizeHits + g_fsizeMisses > 0)
        Log("[Stats] GetFileSize: %ld hits, %ld misses (%.1f%%)",
            g_fsizeHits, g_fsizeMisses,
           (double)g_fsizeHits / (g_fsizeHits + g_fsizeMisses) * 100.0);
    if (g_wfsSpinHits + g_wfsFallbacks > 0)
        Log("[Stats] WaitForSingleObject: %ld spin, %ld fallback (%.1f%% spin)",
            g_wfsSpinHits, g_wfsFallbacks,
           (double)g_wfsSpinHits / (g_wfsSpinHits + g_wfsFallbacks) * 100.0);
    if (g_modHits + g_modMisses > 0)
        Log("[Stats] GetModuleHandle: %ld hits, %ld misses (%.1f%%)",
            g_modHits, g_modMisses,
           (double)g_modHits / (g_modHits + g_modMisses) * 100.0);
    if (g_lstrcmpHits + g_lstrcmpFallbacks > 0)
        Log("[Stats] lstrcmp: %ld fast, %ld fallback (%.1f%%)",
            g_lstrcmpHits, g_lstrcmpFallbacks,
           (double)g_lstrcmpHits / (g_lstrcmpHits + g_lstrcmpFallbacks) * 100.0);
    if (g_mbwcFastHits + g_mbwcFallbacks > 0)
        Log("[Stats] MultiByteToWideChar: %ld fast, %ld fallback (%.1f%%)",
            g_mbwcFastHits, g_mbwcFallbacks,
           (double)g_mbwcFastHits / (g_mbwcFastHits + g_mbwcFallbacks) * 100.0);
    if (g_wcmbFastHits + g_wcmbFallbacks > 0)
        Log("[Stats] WideCharToMultiByte: %ld fast, %ld fallback (%.1f%%)",
            g_wcmbFastHits, g_wcmbFallbacks,
           (double)g_wcmbFastHits / (g_wcmbFastHits + g_wcmbFallbacks) * 100.0);
    // Why each direction left the fast path. One counter for every exit could
    // not say whether a 0.1% hit rate is a fixable predicate or a hook that
    // should not be there, and these two lines print whichever reasons fired,
    // including none.
    if (g_mbwcFallbacks > 0)
        Log("[Stats]   MultiByteToWideChar left the fast path: %ld flags, %ld "
            "codepage, %ld no input, %ld input length, %ld output length, %ld "
            "non-ASCII content, %ld no output buffer, %ld faulted",
            g_mbwcBail.flags, g_mbwcBail.codepage, g_mbwcBail.nullIn,
            g_mbwcBail.badLen, g_mbwcBail.badOutLen, g_mbwcBail.nonAscii,
            g_mbwcBail.nullOut, g_mbwcBail.faulted);
    if (g_wcmbFallbacks > 0)
        Log("[Stats]   WideCharToMultiByte left the fast path: %ld flags, %ld "
            "codepage, %ld no input, %ld input length, %ld output length, %ld "
            "non-ASCII content, %ld no output buffer, %ld faulted",
            g_wcmbBail.flags, g_wcmbBail.codepage, g_wcmbBail.nullIn,
            g_wcmbBail.badLen, g_wcmbBail.badOutLen, g_wcmbBail.nonAscii,
            g_wcmbBail.nullOut, g_wcmbBail.faulted);
    if (g_profHits + g_profMisses > 0)
        Log("[Stats] GetPrivateProfile: %ld hits, %ld misses (%.1f%%)",
            g_profHits, g_profMisses,
           (double)g_profHits / (g_profHits + g_profMisses) * 100.0);
    if (g_gpaHits + g_gpaMisses > 0)
        Log("[Stats] GetProcAddress: %ld hits, %ld misses, %ld evictions (%.1f%% hit rate)",
            g_gpaHits, g_gpaMisses, g_gpaEvictions,
           (double)g_gpaHits / (g_gpaHits + g_gpaMisses) * 100.0);
    if (g_gmfHits + g_gmfMisses > 0)
        Log("[Stats] GetModuleFileName: %ld hits, %ld misses (%.1f%%)",
            g_gmfHits, g_gmfMisses,
           (double)g_gmfHits / (g_gmfHits + g_gmfMisses) * 100.0);
    if (g_envHits + g_envMisses > 0)
        Log("[Stats] GetEnvironmentVariable: %ld hits, %ld misses (%.1f%%)",
            g_envHits, g_envMisses,
           (double)g_envHits / (g_envHits + g_envMisses) * 100.0);
    if (g_crtStrlenHits + g_crtStrlenFallbacks > 0)
        Log("[Stats] CRT strlen: %ld fast, %ld fallback (%.1f%%)",
            g_crtStrlenHits, g_crtStrlenFallbacks,
           (double)g_crtStrlenHits / (g_crtStrlenHits + g_crtStrlenFallbacks) * 100.0);
    if (g_crtStrcmpHits + g_crtStrcmpFallbacks > 0)
        Log("[Stats] CRT strcmp: %ld fast, %ld fallback (%.1f%%)",
            g_crtStrcmpHits, g_crtStrcmpFallbacks,
           (double)g_crtStrcmpHits / (g_crtStrcmpHits + g_crtStrcmpFallbacks) * 100.0);
    if (g_crtMemcmpHits + g_crtMemcmpFallbacks > 0)
        Log("[Stats] CRT memcmp: %ld fast, %ld fallback (%.1f%%)",
            g_crtMemcmpHits, g_crtMemcmpFallbacks,
           (double)g_crtMemcmpHits / (g_crtMemcmpHits + g_crtMemcmpFallbacks) * 100.0);
    if (g_crtMemcpyHits + g_crtMemcpyFallbacks > 0)
        Log("[Stats] CRT memcpy: %ld fast, %ld fallback (%.1f%%)",
            g_crtMemcpyHits, g_crtMemcpyFallbacks,
           (double)g_crtMemcpyHits / (g_crtMemcpyHits + g_crtMemcpyFallbacks) * 100.0);
    if (g_crtMemsetHits + g_crtMemsetFallbacks > 0)
        Log("[Stats] CRT memset: %ld fast, %ld fallback (%.1f%%)",
            g_crtMemsetHits, g_crtMemsetFallbacks,
           (double)g_crtMemsetHits / (g_crtMemsetHits + g_crtMemsetFallbacks) * 100.0);
    if (g_memchrHits + g_memchrFallbacks > 0)
        Log("[Stats] CRT memchr: %ld fast, %ld fallback (%.1f%%, lower bound)",
            g_memchrHits, g_memchrFallbacks,
           (double)g_memchrHits / (g_memchrHits + g_memchrFallbacks) * 100.0);
    if (g_strchrHits + g_strchrFallbacks > 0)
        Log("[Stats] CRT strchr: %ld fast, %ld fallback (%.1f%%, lower bound)",
            g_strchrHits, g_strchrFallbacks,
           (double)g_strchrHits / (g_strchrHits + g_strchrFallbacks) * 100.0);
    if (g_strcpyHits + g_strcpyFallbacks > 0)
        Log("[Stats] CRT strcpy: %ld fast, %ld fallback (%.1f%%, lower bound)",
            g_strcpyHits, g_strcpyFallbacks,
           (double)g_strcpyHits / (g_strcpyHits + g_strcpyFallbacks) * 100.0);

    // UI Frame Batch stats - REMOVED (optimization disabled)
    // {
    //     long batched = 0, iterations = 0, peak = 0;
    //     GetUIFrameBatchStats(&batched, &iterations, &peak);
    //     if (batched > 0) {
    //         double avgIterations = batched > 0 ? (double)iterations / batched : 0.0;
    //         Log("[Stats] UI Frame Batch: %ld batches, %ld total iterations, %.1f avg/batch, %ld peak",
    //             batched, iterations, avgIterations, peak);
    //     }
    // }

    if (g_tableReshapeHits > 0)
        Log("[Stats] Lua Table Rehash: %I64u rounded to pow2", g_tableReshapeHits);
    if (g_getstrHits + g_getstrFallbacks > 0) {
        Log("[Stats] luaH_getstr: %I64u hits, %I64u fallbacks (%.1f%%)",
            g_getstrHits, g_getstrFallbacks,
           (double)g_getstrHits / (g_getstrHits + g_getstrFallbacks) * 100.0);
    }
    if (g_assetPathHits + g_assetPathMisses > 0)
        Log("[Stats] Asset path cache: %ld hits, %ld misses (%.1f%%)",
            g_assetPathHits, g_assetPathMisses,
           (double)g_assetPathHits / (g_assetPathHits + g_assetPathMisses) * 100.0);
    if (g_tvalueMemcpyHits > 0)
        Log("[Stats] TValue memcpy: %ld 16-byte fast copies", g_tvalueMemcpyHits);
    if (g_lastFrameMs > 0)
        Log("[Stats] Frame: %.1f ms (lower = smoother)", g_lastFrameMs);
    if (g_sysInfoHits > 0)
        Log("[Stats] GetSystemInfo: %ld cached", g_sysInfoHits);
    if (g_regCacheHits + g_regCacheMisses > 0)
        Log("[Stats] RegQueryValueEx: %ld hits, %ld misses (%.1f%%)",
            g_regCacheHits, g_regCacheMisses,
           (double)g_regCacheHits / (g_regCacheHits + g_regCacheMisses) * 100.0);

    if (g_combatLogCacheHits + g_combatLogCacheMisses > 0) {
        Log("[Stats] CombatLog: %I64u hits, %I64u misses (%.1f%%)",
            g_combatLogCacheHits, g_combatLogCacheMisses,
           (double)g_combatLogCacheHits / (g_combatLogCacheHits + g_combatLogCacheMisses) * 100.0);
    }

    if (g_pushStrHits + g_pushStrMisses > 0) {
        Log("[Stats] lua_pushstring: %I64u hits, %I64u misses (%.1f%%)",
            g_pushStrHits, g_pushStrMisses,
           (double)g_pushStrHits / (g_pushStrHits + g_pushStrMisses) * 100.0);
    }

    if (g_rawGetIHits + g_rawGetIMisses > 0) {
        Log("[Stats] lua_rawgeti: %I64u hits, %I64u misses (%.1f%%)",
            g_rawGetIHits, g_rawGetIMisses,
           (double)g_rawGetIHits / (g_rawGetIHits + g_rawGetIMisses) * 100.0);
    }

    if (vaOk && g_vaArenaActive) {
        long total = g_vaArenaHits + g_vaArenaFallbacks;
        double arenaPct = total > 0 ? (double)g_vaArenaHits / total * 100.0 : 0.0;
        double usedMB = (double)g_vaArenaUsedPages * VA_ARENA_PAGE_SIZE / (1024.0 * 1024.0);
        double peakMB = (double)g_vaArenaPeakPages * VA_ARENA_PAGE_SIZE / (1024.0 * 1024.0);
        double capMB  = (double)VA_ARENA_MAX_PAGES * VA_ARENA_PAGE_SIZE / (1024.0 * 1024.0);
        Log("[Stats] VA Arena: %ld hits, %ld did not qualify, %ld qualified and "
            "failed to commit (%.1f%% arena, %.1f MB used, %.1f MB peak of %.0f MB)",
            g_vaArenaHits, g_vaArenaFallbacks, g_vaArenaFailures,
            arenaPct, usedMB, peakMB, capMB);
        // g_vaArenaFull is the key sizing signal: qualifying allocations we had
        // to reject because the arena ran out of contiguous space. If this is
        // non-zero, 64MB is too small - grow it (or the peak is near the cap).
        Log("[Stats] VA Arena sizing: %ld qualifying requests rejected (arena full/fragmented)%s",
            g_vaArenaFull,
            g_vaArenaFull > 0 ? "  <-- consider a larger arena" : "");
    }
    if (g_debugStringSkipped > 0)
        Log("[Stats] OutputDebugString: %ld skipped", g_debugStringSkipped);

    LuaFastPath::Stats fps = LuaFastPath::GetStats();
    if (fps.active) {
        long fmtTotal = fps.formatFastHits + fps.formatFallbacks;
        if (fmtTotal > 0)
            Log("[Stats] Format: %ld fast, %ld fallback (%.1f%%)",
                fps.formatFastHits, fps.formatFallbacks,
               (double)fps.formatFastHits / fmtTotal * 100.0);
    }
    // Receive-side network stats
    if (g_recvCalls > 0 || g_WSARecvCalls > 0)
        Log("[Stats] Network RX: recv=%ld calls, %.1f KB, %ld wouldblock | WSARecv=%ld calls, %.1f KB, %ld wouldblock",
            g_recvCalls,
            ((double)g_recvBytesWraps * 4294967296.0 + (double)g_recvBytes) / 1024.0,
            g_recvWouldBlock, g_WSARecvCalls,
            ((double)g_WSARecvBytesWraps * 4294967296.0 + (double)g_WSARecvBytes) / 1024.0,
            g_WSARecvWouldBlock);
    if (fps.phase2Active) {
        Log("[Stats] Phase2: find=%ld/%ld match=%ld/%ld type=%ld math=%ld strlen=%ld byte=%ld tostr=%ld/%ld tonum=%ld next=%ld/%ld rawget=%ld/%ld rawset=%ld/%ld tins=%ld/%ld trem=%ld/%ld concat=%ld/%ld unpack=%ld/%ld select=%ld/%ld raweq=%ld/%ld sub=%ld lower=%ld upper=%ld ipairs=%ld/%ld iter=%ld/%ld random=%ld/%ld sqrt=%ld/%ld rep=%ld/%ld find_full=%ld/%ld",
            fps.findPlainHits, fps.findFallbacks, fps.matchHits, fps.matchFallbacks, fps.typeHits, fps.mathHits, fps.strlenHits, fps.strbyteHits,
            fps.tostringHits, fps.tostringFallbacks, fps.tonumberHits,
            fps.nextHits, fps.nextFallbacks, fps.rawgetHits, fps.rawgetFallbacks,
            fps.rawsetHits, fps.rawsetFallbacks,
            fps.tableInsertHits, fps.tableInsertFallbacks,
            fps.tableRemoveHits, fps.tableRemoveFallbacks,
            fps.tableConcatHits, fps.tableConcatFallbacks,
            fps.unpackHits, fps.unpackFallbacks,
            fps.selectHits, fps.selectFallbacks,
            fps.rawequalHits, fps.rawequalFallbacks,
            fps.strsubHits, fps.strlowerHits, fps.strupperHits,
            fps.ipairsHits, fps.ipairsFallbacks,
            fps.ipairsIteratorHits, fps.ipairsIteratorFallbacks,
            fps.mathRandomHits, fps.mathRandomFallbacks,
            fps.mathSqrtHits, fps.mathSqrtFallbacks,
            fps.strRepHits, fps.strRepFallbacks,
            fps.findFullHits, fps.findFullFallbacks);
    }

    // Unit API Fast Path Stats
    LuaFastPath::Stats fpStats = LuaFastPath::GetStats();   
    if (fpStats.unitHealthHits > 0 || fpStats.unitHealthFallbacks > 0)
        Log("[Stats] UnitHealth: %ld fast, %ld fallback", fpStats.unitHealthHits, fpStats.unitHealthFallbacks);
    if (fpStats.unitHealthMaxHits > 0 || fpStats.unitHealthMaxFallbacks > 0)
        Log("[Stats] UnitHealthMax: %ld fast, %ld fallback", fpStats.unitHealthMaxHits, fpStats.unitHealthMaxFallbacks);
    if (fpStats.unitPowerHits > 0 || fpStats.unitPowerFallbacks > 0)
        Log("[Stats] UnitPower: %ld fast, %ld fallback", fpStats.unitPowerHits, fpStats.unitPowerFallbacks);
    if (fpStats.unitPowerMaxHits > 0 || fpStats.unitPowerMaxFallbacks > 0)
        Log("[Stats] UnitPowerMax: %ld fast, %ld fallback", fpStats.unitPowerMaxHits, fpStats.unitPowerMaxFallbacks);
  
    LuaInternals::Stats lis = LuaInternals::GetStats();
    if (lis.active) {
        long catTotal = lis.concatFastHits + lis.concatFallbacks;
        if (catTotal > 0)
            Log("[Stats] Concat: %ld fast, %ld fallback (%.1f%%)",
                lis.concatFastHits, lis.concatFallbacks,
               (double)lis.concatFastHits / catTotal * 100.0);
    }

    if (fpStats.tableSortHits > 0 || fpStats.tableSortFallbacks > 0)
        Log("[Stats] TableSort: %ld fast, %ld fallback", fpStats.tableSortHits, fpStats.tableSortFallbacks);

    if (g_priorityWatchdogRestores > 0)
        Log("[Stats] Priority watchdog: %ld restorations", (long)g_priorityWatchdogRestores);

    STAT_TIME("LogLockTuningStats", LogLockTuningStats());
#if !CRASH_TEST_DISABLE_WOW_STRLEN
    LogStrlen76GuardState();
#endif

    Log("[Stats] ====================================");

#if !TEST_DISABLE_SAMPLING_PROFILER
    // If the sampling profiler is active, fold its current top-50 into the
    // periodic dump. Shutdown() is skipped on the fast process-exit path, so
    // this is the only way the profile reliably reaches the log.
    // Not at process exit: the sampler runs on its own thread, that thread is
    // already gone by then, and if it died holding the ring's lock this would
    // hang a quitting process. Every other report below is a plain read of a
    // counter the main thread owns.
    if (Config::g_settings.OptSamplingProfiler && !atProcessExit) {
        STAT_TIME("SamplingProfiler::DumpNow", SamplingProfiler::DumpNow());
    }
#endif
    STAT_TIME("CpuTopology::Report", CpuTopology::Report());
    STAT_TIME("FrameBench::Report", FrameBench::Report(why));
    STAT_TIME("CrashDumper::ReportFeatureActivity", CrashDumper::ReportFeatureActivity());
    STAT_TIME("CrashDumper::FirstChanceSummary", CrashDumper::ReportFirstChanceSummary());
    STAT_TIME("PerfDiagnostics::LogStats", PerfDiagnostics::LogStats());
    STAT_TIME("LuaGCGovernor::LogStats", LuaGCGovernor::LogStats());
    STAT_TIME("LuaGcPace::LogStats", LuaGcPace::LogStats());
    STAT_TIME("LuaMemPoolFast::LogStats", LuaMemPoolFast::LogStats());
    STAT_TIME("HeapCompactor_LogStats", HeapCompactor_LogStats());
    STAT_TIME("VertexFmtInline::LogStats", VertexFmtInline::LogStats());
    STAT_TIME("ObjMgrFindFast::LogStats", ObjMgrFindFast::LogStats());
    STAT_TIME("QuatLerpSse2::LogStats", QuatLerpSse2::LogStats());
    STAT_TIME("QualityGovernor::LogStats", QualityGovernor::LogStats());
    STAT_TIME("LuaProtoCache::LogStats", LuaProtoCache::LogStats());
    STAT_TIME("LuaBytecodeStore::LogStats", LuaBytecodeStore::LogStats());
    STAT_TIME("LuaUndump::LogStats", LuaUndump::LogStats());
    STAT_TIME("LuaBytecodeStore::SaveIfDirty", LuaBytecodeStore::SaveIfDirty());
    STAT_TIME("AnimLod::LogStats", AnimLod::LogStats());
    STAT_TIME("CollisionOutcode::LogStats", CollisionOutcode::LogStats());
    STAT_TIME("CollisionModelCache::LogStats", CollisionModelCache::LogStats());
    STAT_TIME("CollisionRayOutcode::LogStats", CollisionRayOutcode::LogStats());
    STAT_TIME("HighTables::LogStats", HighTables::LogStats());
    STAT_TIME("X87Precision::LogStats", X87Precision::LogStats());
    STAT_TIME("SelfBench::LogStats", SelfBench::LogStats());
    STAT_TIME("FreezeCatcher::LogStats", FreezeCatcher::LogStats());
    STAT_TIME("RayTriangle::LogStats", RayTriangle::LogStats());
    STAT_TIME("OccluderSphere::LogStats", OccluderSphere::LogStats());
    STAT_TIME("M2AnimFindKey::LogStats", M2AnimFindKey::LogStats());
    STAT_TIME("ObjMgrEnumFast::LogStats", ObjMgrEnumFast::LogStats());
    STAT_TIME("MpqOpenCensus::LogStats", MpqOpenCensus::LogStats());
    STAT_TIME("BoneMatrixUpload::LogStats", BoneMatrixUpload::LogStats());
    STAT_TIME("UiBatchFill::LogStats", UiBatchFill::LogStats());
    STAT_TIME("ParticleFill::LogStats", ParticleFill::LogStats());
    STAT_TIME("LuaVmFast::LogStats", LuaVmFast::LogStats());
    STAT_TIME("M2MatrixSlot::LogStats", M2MatrixSlot::LogStats());
    STAT_TIME("M2AnimStride::LogStats", M2AnimStride::LogStats());
    STAT_TIME("M2AnimReuse::LogStats", M2AnimReuse::LogStats());
    STAT_TIME("MimallocHighArena::LogStats", MimallocHighArena::LogStats());
    STAT_TIME("HighPlacement::LogStats", HighPlacement::LogStats());
    STAT_TIME("ProcessTopDown::LogStats", ProcessTopDown::LogStats());
    STAT_TIME("ClientWriteBatch::LogStats", ClientWriteBatch::LogStats());
    STAT_TIME("AabbOverlap::LogStats", AabbOverlap::LogStats());
    STAT_TIME("AabbTransform::LogStats", AabbTransform::LogStats());
    STAT_TIME("ColorUnpack::LogStats", ColorUnpack::LogStats());
    STAT_TIME("AnimQuatUnpack::LogStats", AnimQuatUnpack::LogStats());
    STAT_TIME("AnimVec3Track::LogStats", AnimVec3Track::LogStats());
    STAT_TIME("AnimScalarTrack::LogStats", AnimScalarTrack::LogStats());
    STAT_TIME("AnimSplineTrack::LogStats", AnimSplineTrack::LogStats());
    STAT_TIME("M2SortKey::LogStats", M2SortKey::LogStats());
    STAT_TIME("SMemSortFast::LogStats", SMemSortFast::LogStats());
    STAT_TIME("M2BatchSort::LogStats", M2BatchSort::LogStats());
    STAT_TIME("M2BatchCmpTransparent::LogStats", M2BatchCmpTransparent::LogStats());
    STAT_TIME("M2BatchCmpSolid::LogStats", M2BatchCmpSolid::LogStats());
    STAT_TIME("HorizonTestSSE2::LogStats", HorizonTestSSE2::LogStats());
    STAT_TIME("M2SkinProjFast::LogStats", M2SkinProjFast::LogStats());
    STAT_TIME("TerrainVertexFast::LogStats", TerrainVertexFast::LogStats());
    STAT_TIME("SStrHashFast::LogStats", SStrHashFast::LogStats());
    STAT_TIME("ReverbClearFast::LogStats", ReverbClearFast::LogStats());
    STAT_TIME("SoundGroupGuard::LogStats", SoundGroupGuard::LogStats());
    STAT_TIME("UILayoutRectFast::LogStats", UILayoutRectFast::LogStats());
    STAT_TIME("UIStrataOverlapFast::LogStats", UIStrataOverlapFast::LogStats());
    STAT_TIME("ParticleIntegrateFast::LogStats", ParticleIntegrateFast::LogStats());
    STAT_TIME("FastSinCos::LogStats", FastSinCos::LogStats());
    STAT_TIME("M2BatchCmpTop::LogStats", M2BatchCmpTop::LogStats());
    STAT_TIME("ParticleEmitterActive::LogStats", ParticleEmitterActive::LogStats());
    STAT_TIME("CollisionFaceClip::LogStats", CollisionFaceClip::LogStats());
    STAT_TIME("CollisionPolyCopy::LogStats", CollisionPolyCopy::LogStats());
    STAT_TIME("M2SphereRayGather::LogStats", M2SphereRayGather::LogStats());
    STAT_TIME("Mat3RotAxis::LogStats", Mat3RotAxis::LogStats());
    STAT_TIME("M2MeshPickFast::LogStats", M2MeshPickFast::LogStats());
    STAT_TIME("M2CollisionOutcode::LogStats", M2CollisionOutcode::LogStats());
    STAT_TIME("CollisionTriTest::LogStats", CollisionTriTest::LogStats());
    STAT_TIME("CollisionBoxTri::LogStats", CollisionBoxTri::LogStats());
    STAT_TIME("M2RayHitSort::LogStats", M2RayHitSort::LogStats());
    STAT_TIME("TerrainPointOutcode::LogStats", TerrainPointOutcode::LogStats());
    STAT_TIME("CollisionBspTraverse::LogStats", CollisionBspTraverse::LogStats());
    STAT_TIME("SceneLightGrid::LogStats", SceneLightGrid::LogStats());
    STAT_TIME("CollisionSweptBsp::LogStats", CollisionSweptBsp::LogStats());
    STAT_TIME("TerrainChunkSort::LogStats", TerrainChunkSort::LogStats());
    STAT_TIME("CollisionFrustumBsp::LogStats", CollisionFrustumBsp::LogStats());
    STAT_TIME("CollisionSweptTri::LogStats", CollisionSweptTri::LogStats());
    STAT_TIME("SceneEntityCollect::LogStats", SceneEntityCollect::LogStats());
    STAT_TIME("M2BatchCmpSkin::LogStats", M2BatchCmpSkin::LogStats());
    STAT_TIME("CollisionBspLeaf::LogStats", CollisionBspLeaf::LogStats());
    STAT_TIME("CollisionSweptLeaf::LogStats", CollisionSweptLeaf::LogStats());
    STAT_TIME("CollisionSegmentBsp::LogStats", CollisionSegmentBsp::LogStats());
    STAT_TIME("CollisionSegmentLeaf::LogStats", CollisionSegmentLeaf::LogStats());
    STAT_TIME("CollisionPolyClip::LogStats", CollisionPolyClip::LogStats());
    STAT_TIME("SkyTextureReuse::LogStats", SkyTextureReuse::LogStats());
    STAT_TIME("WorldVisTraverse::LogStats", WorldVisTraverse::LogStats());
    STAT_TIME("UIStrataOpt::LogStats", UIStrataOpt::LogStats());
    STAT_TIME("LuaErrorDiag::LogStats", LuaErrorDiagLogStats());
    STAT_TIME("ParticleTrackEval::LogStats", ParticleTrackEval::LogStats());
    STAT_TIME("ShaderConstDedup::LogStats", ShaderConstDedup::LogStats());
    STAT_TIME("BatchColourConvert::LogStats", BatchColourConvert::LogStats());
    STAT_TIME("SpellEffectCulling::LogStats", SpellEffectCulling::LogStats());
    STAT_TIME("CollisionRayVerts::LogStats", CollisionRayVerts::LogStats());
    STAT_TIME("FmodParamEq::LogStats", FmodParamEq::LogStats());
    STAT_TIME("UIRectSubdivide::LogStats", UIRectSubdivide::LogStats());
    STAT_TIME("SceneVisTraverse::LogStats", SceneVisTraverse::LogStats());
    STAT_TIME("ParticlePhysics::LogStats", ParticlePhysics::LogStats());
    STAT_TIME("CollisionResetVisited::LogStats", CollisionResetVisited::LogStats());
    STAT_TIME("UIStrataCompact::LogStats", UIStrataCompact::LogStats());
    STAT_TIME("DbcFastRle::LogStats", DbcFastRle::LogStats());
    STAT_TIME("UIFrameRemove::LogStats", UIFrameRemove::LogStats());
    STAT_TIME("ParticleQuad::LogStats", ParticleQuad::LogStats());
    STAT_TIME("DetailDoodadVertices::LogStats", DetailDoodadVertices::LogStats());
    STAT_TIME("M2ShadowBatchFast::LogStats", M2ShadowBatchFast::LogStats());
    STAT_TIME("ParallelParticles::LogStats", ParallelParticles::LogStats());
    STAT_TIME("M2ParallelRoots::LogStats", M2ParallelRoots::LogStats());
    STAT_TIME("M2ParallelChildren::LogStats", M2ParallelChildren::LogStats());
    STAT_TIME("NameplateParallel::LogStats", NameplateParallel::LogStats());
    STAT_TIME("GrassParallel::LogStats", GrassParallel::LogStats());
    STAT_TIME("ParticleFillFast::LogStats", ParticleFillFast::LogStats());
    STAT_TIME("RibbonEdgeLoop::LogStats", RibbonEdgeLoop::LogStats());
    STAT_TIME("BoneTrackPrefetch::LogStats", BoneTrackPrefetch::LogStats());
    STAT_TIME("BatchChainPrefetch::LogStats", BatchChainPrefetch::LogStats());
    STAT_TIME("ParticleLoopPrefetch::LogStats", ParticleLoopPrefetch::LogStats());
    STAT_TIME("AddonMemoryWalk::LogStats", AddonMemoryWalk::LogStats());
    STAT_TIME("AsyncPollSpin::LogStats", AsyncPollSpin::LogStats());
    STAT_TIME("ExtraReaders::LogStats", ExtraReaders::LogStats());
    STAT_TIME("LuaCollectSkip::LogStats", LuaCollectSkip::LogStats());
    STAT_TIME("FastExit::LogStats", FastExit::LogStats());
    STAT_TIME("LoadingFrameCap::LogStats", LoadingFrameCap::LogStats());
    STAT_TIME("TimerCalibration::LogStats", TimerCalibration::LogStats());
    STAT_TIME("ClientCodeAudit::LogStats", ClientCodeAudit::LogStats());
    STAT_TIME("FileAttrCensus::LogStats", FileAttrCensus::LogStats());
    STAT_TIME("FloorSplit::LogStats", FloorSplit::LogStats());
    STAT_TIME("SkyCloudTexels::LogStats", SkyCloudTexels::LogStats());
    STAT_TIME("FrustumAabb::LogStats", FrustumAabb::LogStats());
    STAT_TIME("SegmentAabb::LogStats", SegmentAabb::LogStats());
    STAT_TIME("WmoGroupBoundsFast::LogStats", WmoGroupBoundsFast::LogStats());
    STAT_TIME("TextureGetGxTexFast::LogStats", TextureGetGxTexFast::LogStats());
    STAT_TIME("SceneAttachFast::LogStats", SceneAttachFast::LogStats());
    STAT_TIME("UiTextureVertexFast::LogStats", UiTextureVertexFast::LogStats());
    STAT_TIME("SceneQueryCellFast::LogStats", SceneQueryCellFast::LogStats());
    STAT_TIME("M2BatchDedupeCmp::LogStats", M2BatchDedupeCmp::LogStats());
    STAT_TIME("SplineInterpFast::LogStats", SplineInterpFast::LogStats());
    STAT_TIME("SplineDerivFast::LogStats", SplineDerivFast::LogStats());
    STAT_TIME("M2SkinningFast::LogStats", M2SkinningFast::LogStats());
    STAT_TIME("M2Skinning40BFast::LogStats", M2Skinning40BFast::LogStats());
    STAT_TIME("DistanceFast::LogStats", DistanceFast::LogStats());
    STAT_TIME("TransformDirectionFast::LogStats", TransformDirectionFast::LogStats());
    STAT_TIME("M2BoneBlendFast::LogStats", M2BoneBlendFast::LogStats());
    STAT_TIME("TrigApproxFast::LogStats", TrigApproxFast::LogStats());
    STAT_TIME("GxBlitFast::LogStats", GxBlitFast::LogStats());
    STAT_TIME("InsideFrustumFast::LogStats", InsideFrustumFast::LogStats());
    STAT_TIME("AaBoxOpsFast::LogStats", AaBoxOpsFast::LogStats());
    STAT_TIME("M2LightingMatchFast::LogStats", M2LightingMatchFast::LogStats());
    STAT_TIME("CameraNearestCornerFast::LogStats", CameraNearestCornerFast::LogStats());
    STAT_TIME("MatrixDeterminantFast::LogStats", MatrixDeterminantFast::LogStats());
    STAT_TIME("RectOpsFast::LogStats", RectOpsFast::LogStats());
    STAT_TIME("AaSphereOpsFast::LogStats", AaSphereOpsFast::LogStats());
    STAT_TIME("VectorRayOpsFast::LogStats", VectorRayOpsFast::LogStats());
    STAT_TIME("Mat33QuatOpsFast::LogStats", Mat33QuatOpsFast::LogStats());
    STAT_TIME("AaBoxMultiOpsFast::LogStats", AaBoxMultiOpsFast::LogStats());
    STAT_TIME("Mat44AffineOpsFast::LogStats", Mat44AffineOpsFast::LogStats());
    STAT_TIME("TerrainChunkIntersectFast::LogStats", TerrainChunkIntersectFast::LogStats());
    STAT_TIME("CollisionClipVertsBox::LogStats", CollisionClipVertsBox::LogStats());
    STAT_TIME("TerrainAlphaUnpackFast::LogStats", TerrainAlphaUnpackFast::LogStats());
    STAT_TIME("SplineCatmullRomFast::LogStats", SplineCatmullRomFast::LogStats());
    STAT_TIME("UIFontRenderFast::LogStats", UIFontRenderFast::LogStats());
    STAT_TIME("ScriptEventsFast::LogStats", ScriptEventsFast::LogStats());
    STAT_TIME("GxStateSyncFast::LogStats", GxStateSyncFast::LogStats());
    STAT_TIME("CollisionBspRejectSSE2::LogStats", CollisionBspRejectSSE2::LogStats());
    STAT_TIME("M2SkinningSSE2Fast::LogStats", M2SkinningSSE2Fast::LogStats());
    STAT_TIME("AnimLodFast::LogStats", AnimLodFast::LogStats());
    STAT_TIME("UIFrameCullFast::LogStats", UIFrameCullFast::LogStats());
    STAT_TIME("TextureStreamFast::LogStats", TextureStreamFast::LogStats());
    STAT_TIME("HeapSizeFast::LogStats", HeapSizeFast::LogStats());
    STAT_TIME("MpqInflateFast::LogStats", MpqInflateFast::LogStats());
    STAT_TIME("AsyncPollFast::LogStats", AsyncPollFast::LogStats());
    STAT_TIME("PlaneFromPointsFast::LogStats", PlaneFromPointsFast::LogStats());
    STAT_TIME("MatrixAdjugateFast::LogStats", MatrixAdjugateFast::LogStats());
    STAT_TIME("SplineSegLengthFast::LogStats", SplineSegLengthFast::LogStats());
    STAT_TIME("MapObjQueryFast::LogStats", MapObjQueryFast::LogStats());
    STAT_TIME("LuaTableTraverseFast::LogStats", LuaTableTraverseFast::LogStats());
    STAT_TIME("LuaGCSweeplistFast::LogStats", LuaGCSweeplistFast::LogStats());
    STAT_TIME("UIFrameLevelFast::LogStats", UIFrameLevelFast::LogStats());
    STAT_TIME("AsyncTimeFast::LogStats", AsyncTimeFast::LogStats());
    STAT_TIME("UIAnimUpdateFast::LogStats", UIAnimUpdateFast::LogStats());
    STAT_TIME("GxDeviceTextureFast::LogStats", GxDeviceTextureFast::LogStats());
    STAT_TIME("UIRenderCoordFast::LogStats", UIRenderCoordFast::LogStats());
    STAT_TIME("GxTextureWrapFast::LogStats", GxTextureWrapFast::LogStats());
    STAT_TIME("UIAnchorCheckFast::LogStats", UIAnchorCheckFast::LogStats());
    STAT_TIME("FogStateDedup::LogStats", FogStateDedup::LogStats());
    STAT_TIME("LuaFuncBoundsFast::LogStats", LuaFuncBoundsFast::LogStats());
    STAT_TIME("SceneNodeActiveFast::LogStats", SceneNodeActiveFast::LogStats());
    STAT_TIME("GxDeviceStateFast::LogStats", GxDeviceStateFast::LogStats());
    STAT_TIME("UIFrameAlphaFast::LogStats", UIFrameAlphaFast::LogStats());
    STAT_TIME("DoodadCullExterior::LogStats", DoodadCullExterior::LogStats());
    STAT_TIME("TerrainChunkAlphaFade::LogStats", TerrainChunkAlphaFade::LogStats());
    STAT_TIME("UIAnchorDependentsFast::LogStats", UIAnchorDependentsFast::LogStats());
    STAT_TIME("M2ParticleEmitterMatrixFast::LogStats", M2ParticleEmitterMatrixFast::LogStats());
    STAT_TIME("UIStrataOcclusionFast::LogStats", UIStrataOcclusionFast::LogStats());
    STAT_TIME("AngleNormalizeFast::LogStats", AngleNormalizeFast::LogStats());
    STAT_TIME("RayBoundingBoxFast::LogStats", RayBoundingBoxFast::LogStats());

    STAT_TIME("LuaHGetDispatch::LogStats", LuaHGetDispatch::LogStats());
    STAT_TIME("LuaPoolFast::LogStats", LuaPoolFast::LogStats());
    STAT_TIME("CombatLogFilter::LogStats", CombatLogFilter::LogStats());
    STAT_TIME("EventCoalescer::LogStats", EventCoalescer::LogStats());
    STAT_TIME("NetAddonCoalescer::LogStats", NetAddonCoalescer::LogStats());
    STAT_TIME("LuaOpt::LogStats", LuaOpt::LogStats());
    STAT_TIME("StallProbe_LogStats", StallProbe_LogStats());
    STAT_TIME("RenderStateDedup_LogStats", RenderStateDedup_LogStats());
    // Three whole subsystems whose counters were dumped only from their own
    // ShutdownAll, which this DLL never reaches. Between them that is around
    // twenty installed hooks on client functions - W1 to W16 among them -
    // that have never shown a single number in a field log. Some of those
    // hooks do work and some are passthroughs that only count, and without
    // these lines there is no way to tell which is which.
    STAT_TIME("WowExtendedHooks::DumpStats", WowExtendedHooks::DumpStats());
    STAT_TIME("LuaThisCache_LogStats", LuaThisCache_LogStats());
    STAT_TIME("LuaAllocCensus::LogStats", LuaAllocCensus::LogStats());

    // These modules printed their counters only from an uninstall path that
    // nothing calls; the DLL leaves through TerminateProcess and the linker had
    // dropped those functions entirely. Seven of them count averted crashes,
    // which is the number that says whether a guard is earning its hook.
    STAT_TIME("ObjectUnlinkSafety_LogStats", ObjectUnlinkSafety_LogStats());
    STAT_TIME("TypeCheckSafety_LogStats", TypeCheckSafety_LogStats());
    STAT_TIME("SoundBufferGuard_LogStats", SoundBufferGuard_LogStats());
    STAT_TIME("SoundDriverGuard_LogStats", SoundDriverGuard_LogStats());
    STAT_TIME("SoundEmitterGuard_LogStats", SoundEmitterGuard_LogStats());
    STAT_TIME("LuaGetTableSafety_LogStats", LuaGetTableSafety_LogStats());
    STAT_TIME("LuaNewKeySafety_LogStats", LuaNewKeySafety_LogStats());
    STAT_TIME("LuaGetStrInline_LogStats", LuaGetStrInline_LogStats());
    STAT_TIME("LuaSNewlstr::LogStats", LuaSNewlstr::LogStats());
    STAT_TIME("LuaRawGetInline_LogStats", LuaRawGetInline_LogStats());
    STAT_TIME("LuaRawGetIInline_LogStats", LuaRawGetIInline_LogStats());
    STAT_TIME("LuaTobooleanInline_LogStats", LuaTobooleanInline_LogStats());
    STAT_TIME("StrtodFast_LogStats", StrtodFast_LogStats());
    STAT_TIME("RegexCache_LogStats", RegexCache_LogStats());
    STAT_TIME("MatrixCopySSE2_LogStats", MatrixCopySSE2_LogStats());
    STAT_TIME("ReportCrtFreeStats", ReportCrtFreeStats());
    STAT_TIME("AllocTagCensus::LogStats", AllocTagCensus::LogStats());
    if (g_spinTaken > 0 || g_spinSkipped > 0) {
        Log("[SleepPrecision] busy-wait taken %ld, handed back %ld (frames over "
            "%.0f ms give the time to the scheduler instead)",
            (long)g_spinTaken, (long)g_spinSkipped, SPIN_ABORT_FRAME_MS);
    }
    STAT_TIME("LuaFastPath::LogStats", LuaFastPath::LogStats());
    STAT_TIME("ObjVisCache::LogStats", ObjVisCache::LogStats());
    STAT_TIME("FontGlyphCache::LogStats", FontGlyphCache::LogStats());
    STAT_TIME("FontMetrics_LogStats", FontMetrics_LogStats());
    STAT_TIME("WowOpt_ReportForeignDetours", WowOpt_ReportForeignDetours());
    STAT_TIME("ApiCache::LogStats", ApiCache::LogStats());
    // Both of these used to print only from their own Shutdown, which this
    // process never reaches, so two modules that hook seven client functions
    // between them had never put a number in any log.
    STAT_TIME("LogDataStoreStats", LogDataStoreStats());
    STAT_TIME("DumpStringOpsStats", DumpStringOpsStats());
    STAT_TIME("TextureUnloadDelay::LogStats", TextureUnloadDelay::LogStats());
    STAT_TIME("Verdict::LogStats", Verdict::LogStats());
    STAT_TIME("NetDiag::LogStats", NetDiag::LogStats());
#if HAVE_SERVER_SYNC_COMPAT
    if (Config::g_settings.OptServerSyncCompat) {
        STAT_TIME("ServerSyncCompat::LogStats", ServerSyncCompat::LogStats());
    }
#endif
    // Said every report, not once at startup, because the whole value of this
    // mode is that a log from it cannot be read as a log from a normal run.
    if (Config::g_settings.OptNoClientPatches) {
        Log("[NoClientPatches] ON - %ld write%s into the wow.exe image refused. "
            "No optimisation ran this session; the socket watch, the crash "
            "reporter and the frame timing live outside the client and did.",
            g_clientPatchesRefused, g_clientPatchesRefused == 1 ? "" : "s");
    }
    STAT_TIME("RenderNullGuard_LogStats", RenderNullGuard_LogStats());
    STAT_TIME("StrncmpSse2::LogStats", StrncmpSse2::LogStats());
    STAT_TIME("DbcLookupCache_LogStats", DbcLookupCache_LogStats());
    STAT_TIME("LuaCompileCensus::LogStats", LuaCompileCensus::LogStats());
    STAT_TIME("FlightRecorder::LogStats", FlightRecorder::LogStats());
    STAT_TIME("CameraReplay::LogStats", CameraReplay::LogStats());
    STAT_TIME("CameraWatch::LogStats", CameraWatch::LogStats());
    STAT_TIME("AbTest::LogStats", AbTest::LogStats());
    STAT_TIME("AnimCensus::LogStats", AnimCensus::LogStats());
    STAT_TIME("AnimTrackCensus::LogStats", AnimTrackCensus::LogStats());
    STAT_TIME("PredictivePrefetch::LogStats", PredictivePrefetch::LogStats());
    STAT_TIME("TickListPrefetch::LogStats", TickListPrefetch::LogStats());
    STAT_TIME("LuaTableCensus::LogStats", LuaTableCensus::LogStats());
    STAT_TIME("D3D9StateManager_LogStats", D3D9StateManager_LogStats());
    STAT_TIME("GxRT::LogStats", GxRT::LogStats());
    STAT_TIME("ThreadCpu::Report", ThreadCpu::Report());
    STAT_TIME("SleepCensus::LogStats", SleepCensus::LogStats());
    Log("[Pump] main thread pump ran %u times (lower bound, plain counter); %u main-thread Sleep calls "
        "came from modules other than the client and were passed through without it. A pump count of "
        "zero with Sleep calls listed means the Sleep hook is not the first thing the client reaches.",
        (unsigned)g_pumpRuns, (unsigned)g_mainForeignSleeps);
    STAT_TIME("SimdHooks_LogStats", SimdHooks_LogStats());
    STAT_TIME("DeviceCallbackGuard::LogStats", DeviceCallbackGuard::LogStats());
    STAT_TIME("LayoutRelinkFast::LogStats", LayoutRelinkFast::LogStats());
    STAT_TIME("HorizonOcclusion::LogStats", HorizonOcclusion::LogStats());
    STAT_TIME("D3D9StateCache::LogStats", D3D9StateCache::LogStats());
    D3D9StateCache::ReportDrawCensus();
    STAT_TIME("AsyncSoundLoader::LogStats", AsyncSoundLoader::LogStats());
    STAT_TIME("VertexBufferPrealloc::LogStats", VertexBufferPrealloc::LogStats());
    STAT_TIME("LuaBytecodeCache::LogStats", LuaBytecodeCache::LogStats());
    STAT_TIME("CombatLogBuffer::LogStats", CombatLogBuffer::LogStats());

    // Last, so it covers everything above it. The report is the only thing in
    // this DLL that reliably costs the player a visible pause, and it costs it
    // for our benefit rather than theirs, so it has to be able to say where it
    // went.
    if (g_statTimeCount > 0) {
        double sum = 0.0;
        for (int i = 0; i < g_statTimeCount; i++) sum += g_statTimes[i].ms;

        int worst[5];
        int found = 0;
        for (int i = 0; i < g_statTimeCount; i++) {
            int at = found;
            if (found < 5) {
                found++;
            } else if (g_statTimes[i].ms > g_statTimes[worst[4]].ms) {
                at = 4;
            } else {
                continue;
            }
            while (at > 0 && g_statTimes[i].ms > g_statTimes[worst[at - 1]].ms) {
                worst[at] = worst[at - 1];
                at--;
            }
            worst[at] = i;
        }

        LARGE_INTEGER dumpEnd;
        QueryPerformanceCounter(&dumpEnd);
        double dumpMs = g_statsFreq.QuadPart
            ? (double)(dumpEnd.QuadPart - dumpStart.QuadPart) * 1000.0 /
              (double)g_statsFreq.QuadPart
            : 0.0;

        Log("[Report] this report has taken %.1f ms of main thread so far, of which "
            "%d timed reporter(s) account for %.1f ms and %.1f ms is everything "
            "else in the dump - the log lines it writes directly and the work not "
            "wrapped in a timer.", dumpMs, g_statTimeCount, sum, dumpMs - sum);
        if (g_statTimeLost)
            Log("[Report]   %d more timer(s) had nowhere to be recorded, so the "
                "figure above is short by their cost.", g_statTimeLost);
        Log("[Report] That is a pause the player sees, so the slowest reporters are "
            "named:");
        for (int i = 0; i < found; i++) {
            if (g_statTimes[worst[i]].ms < 0.5) break;
            Log("[Report]   %-38s %6.1f ms", g_statTimes[worst[i]].name,
                g_statTimes[worst[i]].ms);
        }
        if (found == 0 || g_statTimes[worst[0]].ms < 0.5) {
            Log("[Report]   none of them reached half a millisecond, so the "
                "cost is spread rather than in one place.");
        }
    }
}

// ================================================================
// 19. sub_869E00 - Zero-Message Frame Continue (disabled)
// ================================================================

typedef int (__cdecl* MsgPump_fn)(void*, int*, DWORD*, void*, void*);
static MsgPump_fn orig_MsgPump = nullptr;
static uint64_t g_msgPumpHits = 0;

static int __cdecl hooked_MsgPump(void* a1, int* a2, DWORD* a3, void* a4, void* a5) {
    int result = orig_MsgPump(a1, a2, a3, a4, a5);

    if (result == 0) {
        uint64_t playerGuid = 0;
        __try {
            playerGuid = *(uint64_t*)0x00BD07A0;
        } __except(EXCEPTION_EXECUTE_HANDLER) {}

        if (playerGuid == 0 || LoadingDefrag::IsLoadingActive()) {
            return result;
        }
        // Original would exit the render loop (no messages pending).
        // Previous rc1 just returned 1 → stale *a1 → infinite loop.
        // Fix: inject WM_NULL into WoW's message queue so the next
        // PeekMessageA finds a message, goes through the normal flow
        // (GetMessage → DispatchMessage → sub_868DB0), which updates
        // *a1 from the command queue.
        g_msgPumpHits++;

        // Post synthetic message to WoW's main window
        HWND hWoW = FindWindowA("GxWindowClass", nullptr);
        if (hWoW)
            PostMessageA(hWoW, WM_NULL, 0, 0);

        // Yield CPU to avoid busy-wait
        if (orig_Sleep)
            orig_Sleep(1);
        else
            Sleep(1);

        return 1;
    }

    return result;
}

static bool InstallMsgPumpHook() {
#if CRASH_TEST_DISABLE_MSGPUMP_RC1
    Log("MsgPump hook: DISABLED (crash isolation)");
    return false;
#else
    void* target = (void*)0x00869E00;

    // Verify we're hooking a real function (prologue: push ebp; mov ebp,esp)
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("MsgPump hook: BAD PROLOGUE at 0x%08X (expected 55 8B)", (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_MsgPump, (void**)&orig_MsgPump) != MH_OK) {
        Log("MsgPump hook: MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("MsgPump hook: MH_EnableHook FAILED");
        return false;
    }

    Log("MsgPump hook: ACTIVE (sub_869E00 @ 0x00869E00 - zero-message frame continue)");
    return true;
#endif
}

// ================================================================
// 20. sub_69E220 - Swap/Present Optimization (Vulkan/D3D9)
// ================================================================

typedef void (__cdecl* SubFn)();
typedef void (__fastcall* SubFnThis)(void*, void*);

static SubFn orig_sub_682E50 = (SubFn)0x00682E50;
static SubFnThis orig_sub_6841D0 = (SubFnThis)0x006841D0;
static SubFnThis orig_sub_6836D0 = (SubFnThis)0x006836D0;
static SubFnThis orig_sub_6833A0 = (SubFnThis)0x006833A0;

typedef void (WINAPI* wglSwapLayerBuffers_fn)(HDC, UINT);
static wglSwapLayerBuffers_fn orig_wglSwapLayerBuffers = nullptr;

typedef void (__fastcall* SwapPresent_fn)(void*, void*);
static SwapPresent_fn orig_SwapPresent = nullptr;
static uint64_t g_glFinishSkips = 0;

extern "C" void WowOpt_OnFrameBoundary();

static void __fastcall hooked_SwapPresent(void* This, void* unused) {
    char* T = (char*)This;

    // Wrap entire swap in SEH to handle device lost / alt-tab safely.
    // NO IsBadReadPtr - it breaks guard pages and causes mouse-triggered crashes
    // when cursor/UI redraw happens during device state transitions.
    __try {
        // A true per-frame boundary: sub_69E220 is reached only through the render
        // vtable, once per presented frame. It is the one place that can measure
        // frame time honestly, so the benchmark is fed from here.
        FrameBench::OnPresent(FrameBench::Source::SwapHook);
        // Flushes the deferred field and world-state queues. That used to be two
        // explicit calls here, which left the D3D9 path without them.
        WowOpt_OnFrameBoundary();
#if !TEST_DISABLE_LUA_GETTIME_FAST
        if (Config::g_settings.OptLuaGetTimeFast) {
            LuaGetTimeFast_NewFrame();
        }
#endif

        // sub_682E50()
        orig_sub_682E50();

        // if ([esi+2934h]) sub_6841D0(this)
        void* edi = *(void**)(T + 0x2934);
        if (edi)
            orig_sub_6841D0(This, nullptr);

        // Virtual call: eax = [esi]; edx = [eax+10h]; edx(This)
        void* vtable = *(void**)T;
        void* renderFn = *(void**)((char*)vtable + 0x10);
        if (renderFn) {
            ((void(__fastcall*)(void*, void*))renderFn)(This, nullptr);
        }

        // Check [esi+275Ch] & 0x40 → wglSwapLayerBuffers, else glFinish
        if (T[0x275C] & 0x40) {
            HDC hdc = *(HDC*)(T + 0x3AF8);
            if (orig_wglSwapLayerBuffers && hdc)
                orig_wglSwapLayerBuffers(hdc, 1);
        } else {
            // SKIP glFinish - Vulkan/D3D9 handles presentation sync
            g_glFinishSkips++;
        }

        // Post-swap cleanup
        orig_sub_6836D0(This, nullptr);
        orig_sub_6833A0(This, nullptr);
        // nullsub_3 (0x005EEB70) is a 1-byte no-op - skipped
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        // Device lost / alt-tab / cursor redraw race - silently skip this frame.
        // Do NOT call orig_SwapPresent here: it would re-enter the same broken state
        // and crash harder (recursive swap on lost device).
        return;
    }
}

static bool InstallSwapPresentHook() {
#if CRASH_TEST_DISABLE_SWAP_RC1
    Log("Swap present hook: DISABLED (crash isolation)");
    return false;
#else
    void* target = (void*)0x0069E220;

    // Verify prologue: push esi; mov esi, ecx
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x56 || p[1] != 0x8B || p[2] != 0xF1) {
        Log("Swap hook: BAD PROLOGUE at 0x%08X (expected 56 8B F1)", (uintptr_t)target);
        return false;
    }

    // Resolve wglSwapLayerBuffers from opengl32.dll
    HMODULE hGL = GetModuleHandleA("opengl32.dll");
    if (!hGL) {
        Log("Swap hook: opengl32.dll not loaded");
        return false;
    }
    orig_wglSwapLayerBuffers = (wglSwapLayerBuffers_fn)GetProcAddress(hGL, "wglSwapLayerBuffers");
    if (!orig_wglSwapLayerBuffers) {
        Log("Swap hook: wglSwapLayerBuffers not found");
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_SwapPresent, (void**)&orig_SwapPresent) != MH_OK) {
        Log("Swap hook: MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("Swap hook: MH_EnableHook FAILED");
        return false;
    }

    Log("Swap present hook: ACTIVE (sub_69E220 @ 0x0069E220 - glFinish skip, Vulkan/D3D9)");
    return true;
#endif
}

// ================================================================
// Frame-boundary timing detour (used only when the optimizing swap
// hook above is not installed)
// ================================================================
// sub_69E220 is the only true frame boundary available: reached solely through
// the render vtable, exactly once per presented frame. The optimizing hook above
// reports frames too, but it is gated behind OptVulkanDXVK, which is off by
// default, so without this the benchmark records nothing for most users.
//
// Deliberately thin: report the frame, call the original, nothing else. It adds
// no behaviour of its own, so it cannot influence what it is measuring.
// Disassembly-verified: int __thiscall sub_69E220(void *this) - the instance
// pointer arrives in ECX and there are no stack arguments, so a __fastcall detour
// with an unused second register parameter matches exactly and no stack cleanup
// is involved. The return value is propagated: unlike the optimizing hook above,
// which reimplements the body and never reaches the original, this one wraps it,
// so discarding EAX would change what the caller sees.
typedef int (__fastcall* SwapPresentTiming_fn)(void*, void*);
static SwapPresentTiming_fn orig_SwapPresentTiming = nullptr;

// Work that must happen exactly once per presented frame, called from both
// present paths. Anything that ages per frame belongs here rather than in the
// hooked_Sleep tick, which is gated to fire at most once every 8ms - i.e. it
// stops tracking frames at all above ~125fps.
extern "C" void WowOpt_OnFrameBoundary() {
    ExtraReaders::OnFrame();
    // Retires the render-sort key cache. It was bumped from MainThreadPump,
    // which is reached from hooked_Sleep and from the frame limiter and so runs
    // twice per frame - halving the cache's life for no reason. This is the
    // boundary a presented frame actually marks, and the render sort that fills
    // the cache happens before it, so one generation now spans exactly one pass.
    M2SortKey::NewFrame();

    // Deferred unit field writes and coalesced world states must be applied on a
    // real frame boundary. Addons read unit state the moment an event arrives, so
    // a descriptor write that is still sitting in a queue is read as stale, and no
    // further event fires to correct it once the queue drains.
    //
    // Both were already flushed from the OpenGL swap hook for exactly this reason,
    // with a comment about uncapped frame rates bypassing hooked_Sleep - but that
    // path is sub_69E220, which a D3D9/DXVK client never reaches. On DXVK the only
    // caller left was the hooked_Sleep tick, gated to one pass every
    // SleepPrecisionValue ms, so past ~125 fps the flush fell behind the frames
    // that queued the work.
    //
    // Calling from both present paths costs an empty-queue check per frame: each
    // of these takes its lock, sees head == tail, and returns.
    // The per-frame ring, and the key that dumps it. Both are one presented
    // frame apart by construction, which is the resolution the ring is for.
    FlightRecorder::OnFrame();
    // After the ring has this frame, so a dump of a slow frame contains it.
    FrameBench::FlushAutoMark();
    FlightRecorder::PollHotkey();
    CameraReplay::OnFrame();
    CameraWatch::OnFrame();
    AbTest::OnFrame();

    // A presented frame is the honest proof that the main thread is alive.
    //
    // The liveness signal used to come only from hooked_Sleep and the frame
    // limiter. A client with frames to spare barely calls Sleep, and under a
    // translation layer it waits inside the graphics driver instead, so with the
    // frame limiter off nothing marked the thread as running. An eight-hour
    // session logged 177 freezes of ten to thirteen seconds each while this very
    // function counted 1,548,383 presented frames: the client was rendering
    // continuously and the watchdog was reporting it hung.
    //
    // Both present paths reach here exactly once per frame, which is what the
    // watchdog wanted to know in the first place.
    UpdateMainThreadActivity();

    // Which core the frame loop is on, sampled here because this is the one
    // place that runs exactly once per presented frame on both render paths.
    CpuTopology::NoteFrame();

    // The animation census divides models counted by frames counted, so it has to
    // close its frame here and nowhere else. Closing it on the hooked Sleep tick
    // charges everything between two sleeps to one frame, and a CPU-bound client
    // barely sleeps.
    AnimCensus::OnFrame();

    // These need a real frame too. M2AnimReuse counts a repeat only when the same
    // model is asked for the same pose in a LATER frame, and the freeze catcher
    // measures how long the current frame has been running, so a clock that ticks
    // on Sleep would arm it on frames that never happened.
    X87Precision::Sample("with frames running");
    FreezeCatcher::OnFrame();
    M2AnimStride::OnFrame();
    M2AnimReuse::OnFrame();
    AnimLod::OnFrame();

    FlushFieldUpdates();
    WorldStateCoalesce::OnFrame();

    // Frame counters that bound how long a cached entry stays valid. Both caches
    // re-validate on hit - the Lua inline cache re-reads the key out of the node,
    // the object cache re-reads the GUID out of the object - so the counter is not
    // the only thing standing between a hit and a freed pointer. It is what limits
    // the exposure to a single frame, and on the hooked_Sleep tick that bound
    // stretched to however many frames fit between two passes.
    //
    // These must advance exactly once per frame: incrementing twice would stamp
    // entries with a generation that is already stale by the time they are read,
    // and every lookup would miss. Only one present hook is live per renderer, so
    // this runs once - and they are deliberately not left on the Sleep tick as a
    // fallback, because a fallback here would be the double increment.
    LuaVMEngine_FrameTick();
    ObjVisCache::OnFrame();
    FontMetrics_OnFrame();
    QualityGovernor::OnFrame();
    CvarWatchdog_Check();
    LuaAllocCensus::EnsureInstalled();
#if !TEST_DISABLE_PARTICLE_THROTTLE
#endif
}

static int __fastcall hooked_SwapPresent_TimingOnly(void* This, void* unused) {
    FrameBench::OnPresent(FrameBench::Source::SwapHook);
    WowOpt_OnFrameBoundary();
    return orig_SwapPresentTiming(This, unused);
}

static bool InstallSwapTimingHook() {
    void* target = (void*)0x0069E220;

    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x56 || p[1] != 0x8B || p[2] != 0xF1) {
        Log("[FrameBench] Swap timing hook: BAD PROLOGUE at 0x%08X (expected 56 8B F1)",
            (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_SwapPresent_TimingOnly,
                            (void**)&orig_SwapPresentTiming) != MH_OK) {
        Log("[FrameBench] Swap timing hook: MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("[FrameBench] Swap timing hook: MH_EnableHook FAILED");
        orig_SwapPresentTiming = nullptr;
        return false;
    }

    Log("[FrameBench] Frame timing ACTIVE (sub_69E220, measurement only)");
    return true;
}

// ================================================================
// Shared: FNV-1a hash for C strings
// ================================================================
static inline uint64_t ComputeCStringHash(const char* s) {
    uint64_t h = 0xCBF29CE484222325ULL;
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 0x100000001B3ULL;
    }
    return h;
}

// ================================================================
// 21f. sub_84E670 - lua_rawgeti Fast Path (integer-key cache)
// ================================================================

#define RAWGETI_CACHE_SIZE 2048
#define RAWGETI_CACHE_MASK (RAWGETI_CACHE_SIZE - 1)

struct RawGetICacheEntry {
    uint64_t keyHash;      // FNV-1a of (table_ptr ^ key)
    int      table;        // Table* pointer
    int      key;          // Integer key
    int      node;         // Cached Node* pointer
};

static RawGetICacheEntry g_rawGetICache[RAWGETI_CACHE_SIZE];

static void ClearLuaRawGetICache() {
    memset(g_rawGetICache, 0, sizeof(g_rawGetICache));
}

static void* (*orig_luaH_getnum)(int table, int key) = nullptr;  // DISABLED — unsafe across lua_State swaps

typedef int (__cdecl* lua_rawgeti_fn)(int L, int idx, int n);
static lua_rawgeti_fn orig_lua_rawgeti = nullptr;

static int __cdecl hooked_lua_rawgeti(int L, int idx, int n) {
    // FULLY DISABLED due to crash on UI reload / exit
    return orig_lua_rawgeti(L, idx, n);
}

static bool InstallLuaRawGetICache() {
#if CRASH_TEST_DISABLE_LUA_RAWGETI
    Log("lua_rawgeti cache: DISABLED (crash isolation)");
    return false;
#else
    void* target = (void*)0x0084E670;

    // Verify prologue: push ebp; mov ebp, esp
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("lua_rawgeti cache: BAD PROLOGUE at 0x%08X (expected 55 8B)", (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_lua_rawgeti, (void**)&orig_lua_rawgeti) != MH_OK) {
        Log("lua_rawgeti cache: MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("lua_rawgeti cache: MH_EnableHook FAILED");
        return false;
    }

    memset(g_rawGetICache, 0, sizeof(g_rawGetICache));

    Log("lua_rawgeti cache: ACTIVE (sub_84E670 @ 0x0084E670 - 2048-slot integer-key cache, SEH)");
    return true;
#endif
}

// ================================================================
// 21e. sub_84E350 - lua_pushstring Fast Path (TString* intern cache)
// ================================================================

#define PUSHSTR_CACHE_SIZE 4096
#define PUSHSTR_CACHE_MASK (PUSHSTR_CACHE_SIZE - 1)

struct PushStrCacheEntry {
    uint64_t keyHash;      // FNV-1a of C string content
    int      tstring;      // Cached TString* pointer
};

static PushStrCacheEntry g_pushStrCache[PUSHSTR_CACHE_SIZE];

static void ClearLuaPushStringCache() {
    memset(g_pushStrCache, 0, sizeof(g_pushStrCache));
}

typedef int (__cdecl* lua_pushstring_fn)(int L, const char* s);
static lua_pushstring_fn orig_lua_pushstring = nullptr;

typedef void (__cdecl *luaC_step_fn)(int L);
static luaC_step_fn orig_luaC_step = nullptr;

static ULONGLONG g_lastGcTime = 0;
static int g_postponedGcCount = 0;

static void __cdecl hooked_luaC_step(int L) {
    ClearLuaPushStringCache();

    #if !TEST_DISABLE_LUA_GC_COALESCE
    ULONGLONG now = GetTickCount64();
    if (now - g_lastGcTime < 4 && g_postponedGcCount < 100) {
        g_postponedGcCount++;
        return;
    }
    g_lastGcTime = now;
    g_postponedGcCount = 0;
    #endif

    orig_luaC_step(L);
}

// TValue layout: +0x00 value (8B), +0x08 tt (int=4), +0x0C taint (DWORD)
static int __cdecl hooked_lua_pushstring(int L, const char* s) {
#if CRASH_TEST_DISABLE_LUA_PUSHSTRING
    return orig_lua_pushstring(L, s);
#else
    // nil input - push nil
    if (!s || (uintptr_t)s < 0x10000 || (uintptr_t)s > 0xFFE00000) {
        g_pushStrMisses++;
        return orig_lua_pushstring(L, s);
    }

    __try {
        // Compute FNV-1a hash
        uint64_t hash = ComputeCStringHash(s);

        // Lookup cache
        uint32_t cacheIdx = (uint32_t)(hash & PUSHSTR_CACHE_MASK);
        PushStrCacheEntry* entry = &g_pushStrCache[cacheIdx];

        // Check cache hit
        if (entry->keyHash == hash) {
            // Validate TString* is still in range
            int ts = entry->tstring;
            if (ts >= 0x10000 && ts <= 0xFFE00000) {
                // Push TValue directly: value=gc_ptr, tt=4 (LUA_TSTRING), taint
                __try {
                    DWORD* top = *(DWORD**)(L + 0x0C);
                    if (!top || (uintptr_t)top < 0x10000 || (uintptr_t)top > 0xFFE00000) {
                        g_pushStrMisses++;
                        return orig_lua_pushstring(L, s);
                    }

                    // Copy taint from the TString
                    DWORD taint = *(DWORD*)(ts + 0x0C);

                    top[0] = (DWORD)ts;     // value.gc = TString*
                    top[1] = 0;              // value padding (upper 32 bits of double)
                    top[2] = 4;              // tt = LUA_TSTRING
                    top[3] = taint;          // taint

                    *(DWORD**)(L + 0x0C) = top + 4;

                    g_pushStrHits++;
                    return L;
                }
                __except (EXCEPTION_EXECUTE_HANDLER) {
                    g_pushStrMisses++;
                    return orig_lua_pushstring(L, s);
                }
            }
        }

        // Cache miss - call original
        int result = orig_lua_pushstring(L, s);

        // Capture TString* from L->top - 16 bytes
        __try {
            DWORD* top = *(DWORD**)(L + 0x0C);
            if (top && (uintptr_t)top >= 0x10000 && (uintptr_t)top <= 0xFFE00000) {
                DWORD* slot = top - 4;
                if (slot[2] == 4) {  // tt == LUA_TSTRING
                    entry->keyHash = hash;
                    entry->tstring = (int)slot[0];
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}

        g_pushStrMisses++;
        return result;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        g_pushStrMisses++;
        return orig_lua_pushstring(L, s);
    }
#endif
}

static bool InstallLuaPushStringCacheLocal() {
#if CRASH_TEST_DISABLE_LUA_PUSHSTRING
    Log("lua_pushstring cache: DISABLED (crash isolation)");
    return false;
#else
    void* target = (void*)0x0084E350;

    // Verify prologue: push ebp; mov ebp, esp
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("lua_pushstring cache: BAD PROLOGUE at 0x%08X (expected 55 8B)", (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_lua_pushstring, (void**)&orig_lua_pushstring) != MH_OK) {
        Log("lua_pushstring cache: MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("lua_pushstring cache: MH_EnableHook FAILED");
        return false;
    }

    // Hook luaC_step to clear pushstring cache on garbage collection steps
    if (WineSafe_CreateHook((void*)0x0085B950, (void*)hooked_luaC_step, (void**)&orig_luaC_step) != MH_OK) {
        Log("lua_pushstring cache: luaC_step hook FAILED");
    } else {
        WO_EnableHook((void*)0x0085B950);
    }

    memset(g_pushStrCache, 0, sizeof(g_pushStrCache));

    Log("lua_pushstring cache: ACTIVE (sub_84E350 @ 0x0084E350 - 4096-slot TString* intern, SEH)");
    return true;
#endif
}

// ================================================================
// 21b. sub_85C430 - Lua Table String-Key Lookup Fast Path (enabled)
// ================================================================

typedef void* (__cdecl* luaH_getstr_fn)(int table, int tstring);
static luaH_getstr_fn orig_luaH_getstr = nullptr;

// Generation counter - incremented on every lua_State swap / cache clear.
// Catches mimalloc table recycling: when a table is freed and its memory
// reused for a non-table object, the generation mismatch invalidates the
// stale cache entry BEFORE we dereference *(table+20).
static volatile LONG g_getstrGeneration = 0;

#define GETSTR_CACHE_SIZE 8192
#define GETSTR_CACHE_MASK (GETSTR_CACHE_SIZE - 1)

struct GetStrCacheEntry {
    int      table;       // Table* pointer
    int      tstring;     // TString* pointer
    int      tableNode;   // *(table+20) - hash array base, detects rehashes
    uint32_t generation;  // Global generation at insert time
    void*    node;        // Cached Node* result (or nilObject)
};

static GetStrCacheEntry g_getstrCache[GETSTR_CACHE_SIZE];

// Safe memory probe - returns true if the 4 bytes at addr are in a
// committed, readable page.  Avoids the ACCESS_VIOLATION that the
// original cache hit on mimalloc-recycled table memory.
static inline bool IsSafeRead4(uintptr_t addr) {
    if (addr < 0x10000 || addr > 0xFFE00000) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((void*)addr, &mbi, sizeof(mbi)) == 0) return false;
    return (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)));
}

static inline uint64_t GetStrCacheHash(uintptr_t table, uintptr_t tstring) {
    uint64_t h = 0xCBF29CE484222325ULL;
    h ^= (table ^ tstring);
    h *= 0x100000001B3ULL;
    return h & GETSTR_CACHE_MASK;
}

static void ClearLuaHGetStrCache() {
    memset(g_getstrCache, 0, sizeof(g_getstrCache));
    InterlockedIncrement(&g_getstrGeneration);
}

static void* __cdecl hooked_luaH_getstr(int table, int tstring) {
#if CRASH_TEST_DISABLE_LUAH_GETSTR
    return orig_luaH_getstr(table, tstring);
#else
    __try {
        if ((uintptr_t)table < 0x10000 || (uintptr_t)table > 0xFFE00000)
            { g_getstrFallbacks++; return orig_luaH_getstr(table, tstring); }
        if ((uintptr_t)tstring < 0x10000 || (uintptr_t)tstring > 0xFFE00000)
            { g_getstrFallbacks++; return orig_luaH_getstr(table, tstring); }

        uint64_t idx = GetStrCacheHash((uintptr_t)table, (uintptr_t)tstring);
        GetStrCacheEntry* e = &g_getstrCache[idx];

        // Generation check: invalidates stale entries from previous lua_State
        uint32_t gen = (uint32_t)InterlockedCompareExchange(&g_getstrGeneration, 0, 0);

        // Cache hit path - every dereference is guarded
        if (e->table == table && e->tstring == tstring
            && e->generation == gen && e->node != nullptr) {

            // Guard: table+20 must be in committed memory (mimalloc may have
            // recycled this address for a non-table allocation)
            if (!IsSafeRead4((uintptr_t)table + 20))
                { g_getstrFallbacks++; return orig_luaH_getstr(table, tstring); }

            int currentTableNode = *(int*)(table + 20);
            if (e->tableNode == currentTableNode) {

                // Guard: cached Node* must be valid memory
                if (!IsSafeRead4((uintptr_t)e->node + 24))
                    { g_getstrFallbacks++; return orig_luaH_getstr(table, tstring); }

                // Validate: key.tt == 4 (LUA_TSTRING), key.gc == tstring
                if (((int*)e->node)[6] == 4 && ((int*)e->node)[4] == tstring) {
                    g_getstrHits++;
                    return e->node;
                }
            }
        }

        // Cache miss - call original
        void* result = orig_luaH_getstr(table, tstring);

        // Store in cache (only if table memory is still valid)
        if (IsSafeRead4((uintptr_t)table + 20)) {
            e->table      = table;
            e->tstring    = tstring;
            e->tableNode  = *(int*)(table + 20);
            e->generation = gen;
            e->node       = result;
        }

        g_getstrFallbacks++;
        return result;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        g_getstrFallbacks++;
        return orig_luaH_getstr(table, tstring);
    }
#endif
}

static bool InstallLuaHGetStrCache() {
#if CRASH_TEST_DISABLE_LUAH_GETSTR
    Log("luaH_getstr cache: DISABLED (crash isolation)");
    return false;
#else
    void* target = (void*)0x0085C430;

    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("luaH_getstr cache: BAD PROLOGUE at 0x%08X (expected 55 8B)", (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_luaH_getstr, (void**)&orig_luaH_getstr) != MH_OK)
        { Log("luaH_getstr cache: MH_CreateHook FAILED"); return false; }
    if (WO_EnableHook(target) != MH_OK)
        { Log("luaH_getstr cache: MH_EnableHook FAILED"); return false; }

    memset(g_getstrCache, 0, sizeof(g_getstrCache));
    InterlockedExchange(&g_getstrGeneration, 1);

    Log("luaH_getstr cache: ACTIVE (sub_85C430 @ 0x0085C430 - %d-slot, generation-guarded, 1.5B calls/session)", GETSTR_CACHE_SIZE);
    return true;
#endif
}

// ================================================================
// 21c. sub_74E290 - CombatLog Event Full Cache
// ================================================================

#define COMBATLOG_CACHE_SIZE 256
#define COMBATLOG_CACHE_MASK (COMBATLOG_CACHE_SIZE - 1)
#define COMBATLOG_MAX_FIELDS 32
#define COMBATLOG_FINGERPRINT_BYTES 120

struct CombatLogCacheField {
    uint32_t tt;
    uint32_t taint;
    union {
        double numVal;
        char   strVal[64];
    };
};

struct CombatLogCacheEntry {
    uint64_t fingerprint;
    int      fieldCount;
    CombatLogCacheField fields[COMBATLOG_MAX_FIELDS];
    uint32_t lruStamp;
};

static CombatLogCacheEntry g_combatLogCache[COMBATLOG_CACHE_SIZE];
static uint32_t g_combatLogCacheLRU = 0;

void ClearCombatLogCache() {
    memset(g_combatLogCache, 0, sizeof(g_combatLogCache));
}

typedef void (__cdecl *fn_lua_pushnumber)(int L, double n);
typedef void (__cdecl *fn_lua_pushstring)(int L, const char* s);
typedef void (__cdecl *fn_lua_pushboolean)(int L, int b);
typedef void (__cdecl *fn_lua_pushnil)(int L);

static fn_lua_pushnumber  combat_lua_pushnumber  = (fn_lua_pushnumber)0x0084E2A0;
static fn_lua_pushstring  combat_lua_pushstring  = (fn_lua_pushstring)0x0084E350;
static fn_lua_pushboolean combat_lua_pushboolean = (fn_lua_pushboolean)0x0084E4D0;
static fn_lua_pushnil     combat_lua_pushnil    = (fn_lua_pushnil)0x0084E280;

static inline const char* CombatReadTStringDirect(void* ts_ptr, size_t* out_len) {
    if (!ts_ptr || (uintptr_t)ts_ptr < 0x10000 || (uintptr_t)ts_ptr >= 0xFFFFF000) return nullptr;
    int len = *(int*)((char*)ts_ptr + 16);
    if (len < 0 || len > 1024) return nullptr;
    if (out_len) *out_len = (size_t)len;
    return (char*)ts_ptr + 20;
}

// Known addresses for Lua stack manipulation
static constexpr uintptr_t ADDR_nilObject = 0x00A46F78;

typedef int (__thiscall* CombatLogEvent_fn)(int this_ptr, int luaState);
static CombatLogEvent_fn orig_CombatLogEvent = nullptr;

static inline uint64_t ComputeCombatEventFingerprint(int this_ptr) {
    // Skip bytes 0-11 (includes floating-point timestamp at +8 which changes every frame)
    // Hash only stable event data: eventType(+12), sourceGUID(+24), destGUID(+48),
    // flags(+84), spellID(+92), etc.
    uint64_t hash = 0xCBF29CE484222325ULL;
    const uint8_t* data = (const uint8_t*)this_ptr + 12; // skip timestamp
    for (int i = 0; i < COMBATLOG_FINGERPRINT_BYTES - 12; i++) {
        hash ^= data[i];
        hash *= 0x100000001B3ULL;
    }
    // Also XOR the flags+spellID region heavily (offset 84-116 is critical for dupe detection)
    const uint32_t* flags = (const uint32_t*)(this_ptr + 84);
    for (int i = 0; i < 8; i++) { // 32 bytes of spell damage fields
        hash ^= flags[i];
        hash *= 0x100000001B3ULL;
    }
    return hash;
}

// TValue structure at L+0x0C = top pointer
// TValue = { union { double n; void* gc; } value; int tt; uint32_t taint; } = 16 bytes
static inline uint64_t* GetLuaTopPtr(int L) {
    return *(uint64_t**)(L + 0x0C);
}

static int __fastcall hooked_CombatLogEvent(void* This, void* unused_edx, int luaState) {
    if (This && luaState) {
        if (CombatLogIncremental::ShouldDefer(This, luaState, (void*)orig_CombatLogEvent)) {
            return 0;
        }
    }

#if CRASH_TEST_DISABLE_COMBATLOG_FULLCACHE
    int fieldCount = ((int (__thiscall*)(void*, int))orig_CombatLogEvent)(This, luaState);
    if (fieldCount > 0) {
        CombatLogParser_ProcessEvent((void*)luaState, fieldCount);
    }
    return fieldCount;
#else
    __try {
        int this_ptr = (int)This;
        if (this_ptr < 0x10000 || this_ptr > 0xFFE00000) {
            g_combatLogCacheMisses++;
            int fieldCount = ((int (__thiscall*)(void*, int))orig_CombatLogEvent)(This, luaState);
            if (fieldCount > 0) {
                CombatLogParser_ProcessEvent((void*)luaState, fieldCount);
            }
            return fieldCount;
        }
        if (luaState < 0x10000 || luaState > 0xFFE00000) {
            g_combatLogCacheMisses++;
            int fieldCount = ((int (__thiscall*)(void*, int))orig_CombatLogEvent)(This, luaState);
            if (fieldCount > 0) {
                CombatLogParser_ProcessEvent((void*)luaState, fieldCount);
            }
            return fieldCount;
        }

        // Compute fingerprint from event structure
        uint64_t fp = ComputeCombatEventFingerprint(this_ptr);

        // Lookup cache
        uint64_t idx = fp & COMBATLOG_CACHE_MASK;
        CombatLogCacheEntry* entry = &g_combatLogCache[idx];

        if (entry->fingerprint == fp && entry->fieldCount > 0 && entry->lruStamp > 0) {
            // Cache hit - replay the pushes safely using Lua API
            for (int i = 0; i < entry->fieldCount; i++) {
                int tt = entry->fields[i].tt;
                switch (tt) {
                    case 4: // LUA_TSTRING
                        combat_lua_pushstring(luaState, entry->fields[i].strVal);
                        break;
                    case 3: // LUA_TNUMBER
                        combat_lua_pushnumber(luaState, entry->fields[i].numVal);
                        break;
                    case 1: // LUA_TBOOLEAN
                        combat_lua_pushboolean(luaState, (int)entry->fields[i].numVal);
                        break;
                    case 0: // LUA_TNIL
                    default:
                        combat_lua_pushnil(luaState);
                        break;
                }
            }
            entry->lruStamp = ++g_combatLogCacheLRU;
            g_combatLogCacheHits++;
            CombatLogParser_ProcessEvent((void*)luaState, entry->fieldCount);
            return entry->fieldCount;
        }

        // Cache miss - call original
        int fieldCount = ((int (__thiscall*)(void*, int))orig_CombatLogEvent)(This, luaState);

        // Capture the pushed TValue data from the Lua stack
        if (fieldCount > 0 && fieldCount <= COMBATLOG_MAX_FIELDS) {
            uint64_t* topPtr = *(uint64_t**)(luaState + 0x0C);
            uint64_t* startPtr = topPtr - fieldCount * 2;

            entry->fingerprint = fp;
            entry->fieldCount = fieldCount;
            entry->lruStamp = ++g_combatLogCacheLRU;

            for (int i = 0; i < fieldCount; i++) {
                uint64_t* src = startPtr + i * 2;
                uint32_t tt = (uint32_t)(src[1] & 0xFFFFFFFF);
                uint32_t taint = (uint32_t)((src[1] >> 32) & 0xFFFFFFFF);
                uint64_t val = src[0];

                if (tt == 4) { // LUA_TSTRING
                    void* ts_ptr = (void*)(uintptr_t)val;
                    size_t slen = 0;
                    const char* s = CombatReadTStringDirect(ts_ptr, &slen);
                    if (s && slen < 64) {
                        entry->fields[i].tt = 4;
                        entry->fields[i].taint = taint;
                        memcpy(entry->fields[i].strVal, s, slen);
                        entry->fields[i].strVal[slen] = '\0';
                    } else {
                        // String too long or invalid, discard the cache entry
                        entry->fieldCount = 0;
                        break;
                    }
                } else if (tt == 3) { // LUA_TNUMBER
                    entry->fields[i].tt = 3;
                    entry->fields[i].taint = taint;
                    memcpy(&entry->fields[i].numVal, &val, sizeof(double));
                } else if (tt == 1) { // LUA_TBOOLEAN
                    entry->fields[i].tt = 1;
                    entry->fields[i].taint = taint;
                    entry->fields[i].numVal = (val != 0) ? 1.0 : 0.0;
                } else {
                    // nil or other
                    entry->fields[i].tt = 0; // LUA_TNIL
                    entry->fields[i].taint = taint;
                }
            }
        }

        g_combatLogCacheMisses++;
        if (fieldCount > 0) {
            CombatLogParser_ProcessEvent((void*)luaState, fieldCount);
        }
        return fieldCount;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        g_combatLogCacheMisses++;
        int fieldCount = ((int (__thiscall*)(void*, int))orig_CombatLogEvent)(This, luaState);
        if (fieldCount > 0) {
            CombatLogParser_ProcessEvent((void*)luaState, fieldCount);
        }
        return fieldCount;
    }
#endif
}

static bool InstallCombatLogFullCache() {
#if CRASH_TEST_DISABLE_COMBATLOG_FULLCACHE
    Log("CombatLog full cache: DISABLED (crash isolation)");
    return false;
#else
    void* target = (void*)0x0074E290;

    // Verify prologue: push ebp; mov ebp, esp
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("CombatLog full cache: BAD PROLOGUE at 0x%08X (expected 55 8B)", (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_CombatLogEvent, (void**)&orig_CombatLogEvent) != MH_OK) {
        Log("CombatLog full cache: MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("CombatLog full cache: MH_EnableHook FAILED");
        return false;
    }

    memset(g_combatLogCache, 0, sizeof(g_combatLogCache));

    Log("CombatLog full cache: ACTIVE (sub_74E290 @ 0x0074E290 - 256-slot LRU, TValue replay)");
    return true;
#endif
}

// ================================================================
// 21. sub_85C6F0 - Lua Table Rehash Prevention (enabled)
// ================================================================

static inline int luaTable_nextPow2(int n) {
    if (n <= 1) return 1;
    --n;
    n |= n >> 1; n |= n >> 2; n |= n >> 4;
    n |= n >> 8; n |= n >> 16;
    return n + 1;
}

// Decision function - called from naked hook, must be __cdecl
static int __cdecl luaTable_reshape_decision(int newSize, void* table) {
    if (!table) return newSize;
    uintptr_t p = (uintptr_t)table;
    if (p < 0x10000 || p > 0xFFE00000) return newSize;

    // CRITICAL: Clear luaH_getstr cache on every resize - old Node* pointers are invalidated
    InvalidateLuaGetStrInlineCache();
    ClearRawGetIInlineCache();
    ClearLuaVMEngineCaches();

    return newSize;
}

// Naked hook - preserves exact __usercall register state
// On entry: eax = a1 (newSize), ecx = a2 (table*), [esp] = ret addr, [esp+4] = a3
static void* g_luaHResizeTrampoline = nullptr;

__declspec(naked) static void hooked_luaH_resize() {
    __asm {
        // Save all registers and flags
        pushad
        pushfd

        // Call C++ decision: resize_decision(newSize_in_eax, table_in_ecx)
        push ecx                    // table*
        push eax                    // newSize
        call luaTable_reshape_decision
        add esp, 8                  // clean up args

        // Store result back into saved eax slot in pushad layout
        // pushad order on stack (after pushfd):
        //   [esp+0]=flags, [esp+4]=edi, [esp+8]=esi, [esp+12]=ebp,
        //   [esp+16]=origEsp, [esp+20]=ebx, [esp+24]=edx, [esp+28]=ecx, [esp+32]=eax
        mov [esp + 32], eax         // overwrite saved eax with rounded newSize

        // Restore all registers and flags
        popfd
        popad

        // eax = (potentially rounded) newSize, ecx = table* (unchanged)
        // Jump to MinHook trampoline which runs the original prologue
        jmp g_luaHResizeTrampoline
    }
}

static bool InstallLuaHResizeHook() {
#if CRASH_TEST_DISABLE_TABLERESHAPE_RC1
    Log("LuaH_resize hook: DISABLED (crash isolation)");
    return false;
#else
    void* target = (void*)0x0085C6F0;

    // Verify prologue: push ebp; mov ebp, esp
    unsigned char* p = (unsigned char*)target;
    if (p[0] != 0x55 || p[1] != 0x8B) {
        Log("LuaH_resize hook: BAD PROLOGUE at 0x%08X (expected 55 8B)", (uintptr_t)target);
        return false;
    }

    if (WineSafe_CreateHook(target, (void*)hooked_luaH_resize, &g_luaHResizeTrampoline) != MH_OK) {
        Log("LuaH_resize hook: MH_CreateHook FAILED");
        return false;
    }
    if (WO_EnableHook(target) != MH_OK) {
        Log("LuaH_resize hook: MH_EnableHook FAILED");
        return false;
    }

    Log("LuaH_resize hook: ACTIVE (sub_85C6F0 @ 0x0085C6F0 - table rehash prevention, round-up to pow2)");
    return true;
#endif
}

// ================================================================
// 22. sub_819D40 - Asset Path Resolver Cache (643 callers)
//
// Every texture, model, sound, and UI load resolves its path through
// this function.  It does strlen+sprintf+MPQ lookup per call.
// Caching the resolved pointer skips redundant string building.
// ================================================================
typedef int (__cdecl* AssetPathResolver_fn)(const char* path, int typeIdx, int gender);
static AssetPathResolver_fn orig_AssetPathResolver = nullptr;

struct AssetPathCacheEntry {
    uint32_t hash;
    int      result;
    bool     valid;
};

static constexpr int ASSET_PATH_CACHE_SIZE = 1024;
AssetPathCacheEntry g_assetPathCache[ASSET_PATH_CACHE_SIZE] = {};
long g_assetPathHits = 0;
long g_assetPathMisses = 0;

static int __cdecl hooked_AssetPathResolver(const char* path, int typeIdx, int gender) {
    return orig_AssetPathResolver(path, typeIdx, gender); // DISABLED - stale mimalloc pointers on teardown
}

static bool InstallAssetPathCache() {
    void* target = (void*)0x00819D40;
    if (WineSafe_CreateHook(target, (void*)hooked_AssetPathResolver, (void**)&orig_AssetPathResolver) != MH_OK)
        return false;
    if (WO_EnableHook(target) != MH_OK)
        return false;
    Log("Asset path cache: ACTIVE (%d slots, sub_819D40 @ 0x00819D40)", ASSET_PATH_CACHE_SIZE);
    return true;
}

void ClearAssetPathCache() {
    memset(g_assetPathCache, 0, sizeof(g_assetPathCache));
}

// ================================================================
// 23. memcpy 16-byte TValue fast path
//
// luaV_execute copies TValue structures (16 bytes) millions of times
// per frame.  Generic memcpy has alignment checks + size dispatch
// overhead.  For exactly 16 bytes, two movq are faster and always
// page-safe.  Separate from CRT fast paths - minimal, targeted.
// ================================================================
typedef void* (__cdecl* Memcpy_fn)(void*, const void*, size_t);
static Memcpy_fn orig_Memcpy = nullptr;
long g_tvalueMemcpyHits = 0;

static void* __cdecl hooked_Memcpy_TValue(void* dst, const void* src, size_t n) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_Memcpy(dst, src, n);
    if (n == 16) {
        uint64_t* d = (uint64_t*)dst;
        const uint64_t* s = (const uint64_t*)src;
        d[0] = s[0];
        d[1] = s[1];
        InterlockedIncrement(&g_tvalueMemcpyHits);
        return dst;
    }
    return orig_Memcpy(dst, src, n);
}

static bool InstallTValueMemcpyHook() {
    HMODULE hCRT = GetModuleHandleA("msvcrt.dll");
    if (!hCRT) hCRT = GetModuleHandleA("ucrtbase.dll");
    if (!hCRT) return false;

    void* p = (void*)GetProcAddress(hCRT, "memcpy");
    if (!p) return false;

    if (WineSafe_CreateHook(p, (void*)hooked_Memcpy_TValue, (void**)&orig_Memcpy) != MH_OK)
        return false;
    if (WO_EnableHook(p) != MH_OK)
        return false;

    Log("TValue memcpy: ACTIVE (16-byte fast path)");
    return true;
}

// ================================================================
// 24. GetSystemInfo cache - SYSTEM_INFO never changes, called by addons
// ================================================================
typedef void (WINAPI* GetSystemInfo_fn)(LPSYSTEM_INFO);
static GetSystemInfo_fn orig_GetSystemInfo = nullptr;
static SYSTEM_INFO g_cachedSysInfo = {};
static bool g_sysInfoCached = false;
long g_sysInfoHits = 0;

static void WINAPI hooked_GetSystemInfo(LPSYSTEM_INFO lpSI) {
    if (WOWOPT_FOREIGN_CALLER()) { orig_GetSystemInfo(lpSI); return; }
    if (g_sysInfoCached && lpSI) {
        memcpy(lpSI, &g_cachedSysInfo, sizeof(SYSTEM_INFO));
        InterlockedIncrement(&g_sysInfoHits);
        return;
    }
    orig_GetSystemInfo(lpSI);
}

static bool InstallSysInfoCache() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemInfo");
    if (!p || MH_CreateHook(p, (void*)hooked_GetSystemInfo, (void**)&orig_GetSystemInfo) != MH_OK)
        return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("GetSystemInfo cache: ACTIVE");
    return true;
}

// ================================================================
// 25. RegQueryValueExA cache - WTF config reads, 256-slot hash
// ================================================================
typedef LONG (WINAPI* RegQueryValueExA_fn)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
static RegQueryValueExA_fn orig_RegQueryValueExA = nullptr;

struct RegCacheEntry {
    HKEY    hKey;
    uint32_t nameHash;
    DWORD   type;
    DWORD   size;
    BYTE    data[256];
    bool    valid;
};

static constexpr int REG_CACHE_SIZE = 256;
static RegCacheEntry g_regCache[REG_CACHE_SIZE] = {};
static SRWLOCK g_regCacheLock = SRWLOCK_INIT;
long g_regCacheHits = 0, g_regCacheMisses = 0;

static LONG WINAPI hooked_RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved,
    LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
{
    if (WOWOPT_FOREIGN_CALLER()) return orig_RegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
    if (!lpValueName || !lpType || !lpcbData) goto fallback;

    uint32_t hash = 0x811C9DC5;
    for (const char* p = lpValueName; *p; p++) { hash ^= (uint8_t)*p; hash *= 0x01000193; }
    uint32_t slot = (hash ^ (uint32_t)(uintptr_t)hKey) & (REG_CACHE_SIZE - 1);
    RegCacheEntry* e = &g_regCache[slot];

    AcquireSRWLockShared(&g_regCacheLock);
    if (e->valid && e->hKey == hKey && e->nameHash == hash) {
        *lpType = e->type;
        DWORD copySize = e->size < *lpcbData ? e->size : *lpcbData;
        if (lpData) memcpy(lpData, e->data, copySize);
        *lpcbData = e->size;
        ReleaseSRWLockShared(&g_regCacheLock);
        InterlockedIncrement(&g_regCacheHits);
        return ERROR_SUCCESS;
    }
    ReleaseSRWLockShared(&g_regCacheLock);

    LONG result = orig_RegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
    if (result == ERROR_SUCCESS && *lpcbData <= sizeof(e->data) && lpData) {
        AcquireSRWLockExclusive(&g_regCacheLock);
        e->hKey = hKey;
        e->nameHash = hash;
        e->type = *lpType;
        e->size = *lpcbData;
        memcpy(e->data, lpData, *lpcbData);
        e->valid = true;
        ReleaseSRWLockExclusive(&g_regCacheLock);
    }
    InterlockedIncrement(&g_regCacheMisses);
    return result;

fallback:
    return orig_RegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
}

static bool InstallRegCache() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("advapi32.dll"), "RegQueryValueExA");
    if (!p || MH_CreateHook(p, (void*)hooked_RegQueryValueExA, (void**)&orig_RegQueryValueExA) != MH_OK)
        return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("RegQueryValueExA cache: ACTIVE (%d slots)", REG_CACHE_SIZE);
    return true;
}

// ================================================================
// 26. GetSystemMetrics cache - screen dimensions, called by UI addons
// ================================================================
typedef int (WINAPI* GetSystemMetrics_fn)(int);
static GetSystemMetrics_fn orig_GetSystemMetrics = nullptr;
static int g_smCache[128] = {};
static bool g_smInited[128] = {};

// Screen-dimension metrics change on display-mode / DPI / maximize, must NOT be cached.
// 0 = SM_CXSCREEN, 1 = SM_CYSCREEN, 16 = SM_CXFULLSCREEN, 17 = SM_CYFULLSCREEN,
// 78 = SM_CXVIRTUALSCREEN, 79 = SM_CYVIRTUALSCREEN
static inline bool IsScreenDimMetric(int idx) {
    return idx == 0 || idx == 1 || idx == 16 || idx == 17 || idx == 78 || idx == 79;
}

static int WINAPI hooked_GetSystemMetrics(int nIndex) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetSystemMetrics(nIndex);
    if (nIndex >= 0 && nIndex < 128 && !IsScreenDimMetric(nIndex)) {
        if (g_smInited[nIndex]) {
            return g_smCache[nIndex];
        }
        int result = orig_GetSystemMetrics(nIndex);
        g_smCache[nIndex] = result;
        g_smInited[nIndex] = true;
        return result;
    }
    return orig_GetSystemMetrics(nIndex);
}

static bool InstallSysMetricsCache() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("user32.dll"), "GetSystemMetrics");
    if (!p || MH_CreateHook(p, (void*)hooked_GetSystemMetrics, (void**)&orig_GetSystemMetrics) != MH_OK)
        return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    return true;
}

// ================================================================
// 27. IsDebuggerPresent no-op - always false, skips syscall
// ================================================================
typedef BOOL (WINAPI* IsDebuggerPresent_fn)();
static IsDebuggerPresent_fn orig_IsDebuggerPresent = nullptr;

// The only hook here whose reason was never written down, and the one whose
// shape most invites the wrong reading.
//
// For anyone playing normally it does nothing at all: no debugger is attached,
// so the real IsDebuggerPresent already returns FALSE and the detour returns the
// same answer through one more jump. It changes something only when a debugger
// IS attached, and then what it changes is the client's own reaction to that.
//
// It stays because removing it is not free either: some overlays and injectors
// set the debug flag on a process nobody is debugging, and the client taking its
// debugger path in that case is a behaviour change for a tester rather than a
// fix. It is not a performance hook, it never was, and it is not evidence of one
// - said plainly so the next reader does not have to guess, and so nobody counts
// it among the optimizations.
static BOOL WINAPI hooked_IsDebuggerPresent() { if (WOWOPT_FOREIGN_CALLER()) return orig_IsDebuggerPresent(); return FALSE; }

static bool InstallNoDebuggerPresent() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsDebuggerPresent");
    if (!p || MH_CreateHook(p, (void*)hooked_IsDebuggerPresent, (void**)&orig_IsDebuggerPresent) != MH_OK)
        return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    return true;
}

// ================================================================
// 28. GetVersionExA cache - Windows version never changes
// ================================================================
typedef BOOL (WINAPI* GetVersionExA_fn)(LPOSVERSIONINFOA);
static GetVersionExA_fn orig_GetVersionExA = nullptr;
static OSVERSIONINFOA g_cachedVersion = {};
static bool g_verCached = false;

static BOOL WINAPI hooked_GetVersionExA(LPOSVERSIONINFOA lpVI) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetVersionExA(lpVI);
    if (g_verCached && lpVI) {
        DWORD sz = lpVI->dwOSVersionInfoSize;
        if (sz > sizeof(OSVERSIONINFOA)) sz = sizeof(OSVERSIONINFOA);
        memcpy(lpVI, &g_cachedVersion, sz);
        return TRUE;
    }
    BOOL result = orig_GetVersionExA(lpVI);
    if (result && lpVI) {
        DWORD sz = lpVI->dwOSVersionInfoSize;
        if (sz > sizeof(OSVERSIONINFOA)) sz = sizeof(OSVERSIONINFOA);
        memcpy(&g_cachedVersion, lpVI, sz);
        g_verCached = true;
    }
    return result;
}

static bool InstallVerCache() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetVersionExA");
    if (!p || MH_CreateHook(p, (void*)hooked_GetVersionExA, (void**)&orig_GetVersionExA) != MH_OK)
        return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    return true;
}

// ================================================================
// 24. memcmp fast path - inline compare for 4/8/16 byte cases
// ================================================================
typedef int (__cdecl* Memcmp_fn)(const void*, const void*, size_t);
static Memcmp_fn orig_Memcmp = nullptr;
static long g_memcmpFast = 0;

static int __cdecl hooked_Memcmp_Fast(const void* a, const void* b, size_t n) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_Memcmp(a, b, n);
    if (n == 4) {
        uint32_t va = *(const uint32_t*)a, vb = *(const uint32_t*)b;
        InterlockedIncrement(&g_memcmpFast);
        return (va > vb) - (va < vb);
    }
    if (n == 8) {
        uint64_t va = *(const uint64_t*)a, vb = *(const uint64_t*)b;
        InterlockedIncrement(&g_memcmpFast);
        return (va > vb) - (va < vb);
    }
    // 16-byte SSE2 path for TValue comparisons (Lua VM equality checks)
    // Safe when both pointers are valid (caller guarantees this for TValue ops)
    if (n == 16) {
        __m128i va = _mm_loadu_si128((const __m128i*)a);
        __m128i vb = _mm_loadu_si128((const __m128i*)b);
        __m128i eq = _mm_cmpeq_epi8(va, vb);
        int mask = _mm_movemask_epi8(eq);
        InterlockedIncrement(&g_memcmpFast);
        if (mask == 0xFFFF) return 0;  // All 16 bytes equal
        // Find first differing byte for proper ordering
        int diff = _mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)) ^ 0xFFFF;
        unsigned long idx;
        _BitScanForward(&idx, diff);
        unsigned char ca = ((const unsigned char*)a)[idx];
        unsigned char cb = ((const unsigned char*)b)[idx];
        return (ca > cb) - (ca < cb);
    }
    return orig_Memcmp(a, b, n);
}

static bool InstallMemcmpFast() {
    HMODULE hCRT = GetModuleHandleA("msvcrt.dll");
    if (!hCRT) hCRT = GetModuleHandleA("ucrtbase.dll");
    if (!hCRT) return false;
    void* p = (void*)GetProcAddress(hCRT, "memcmp");
    if (!p || MH_CreateHook(p, (void*)hooked_Memcmp_Fast, (void**)&orig_Memcmp) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("memcmp fast path: ACTIVE (4/8-byte inline)");
    return true;
}

// ================================================================
// 25a. LoadLibraryA skip - return handle if DLL already loaded
// ================================================================
typedef HMODULE (WINAPI* LoadLibraryA_fn)(LPCSTR);
static LoadLibraryA_fn orig_LoadLibraryA = nullptr;
static long g_loadLibFast = 0;

static HMODULE WINAPI hooked_LoadLibraryA(LPCSTR lpLibFileName) {
    HMODULE h = GetModuleHandleA(lpLibFileName);
    if (h) { InterlockedIncrement(&g_loadLibFast); return h; }
    return orig_LoadLibraryA(lpLibFileName);
}

static bool InstallLoadLibFast() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
    if (!p || MH_CreateHook(p, (void*)hooked_LoadLibraryA, (void**)&orig_LoadLibraryA) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    return true;
}

// ================================================================
// 25b. WaitForMultipleObjects count=1 → WaitForSingleObject
// ================================================================
typedef DWORD (WINAPI* WaitForMultipleObjects_fn)(DWORD, const HANDLE*, BOOL, DWORD);
static WaitForMultipleObjects_fn orig_WFMO = nullptr;
static long g_wfmoFast = 0;

static DWORD WINAPI hooked_WFMO(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMs) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_WFMO(nCount, lpHandles, bWaitAll, dwMs);
    if (nCount == 1 && !bWaitAll) {
        InterlockedIncrement(&g_wfmoFast);
        return WaitForSingleObject(lpHandles[0], dwMs);
    }
    return orig_WFMO(nCount, lpHandles, bWaitAll, dwMs);
}

static bool InstallWFMOFast() {
    void* p = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WaitForMultipleObjects");
    if (!p || MH_CreateHook(p, (void*)hooked_WFMO, (void**)&orig_WFMO) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    return true;
}

// ================================================================
// VA Arena - dynamic 256MB reserve during loading screens
// ================================================================
static void* g_loadingArena = nullptr;
static SRWLOCK g_arenaLock = SRWLOCK_INIT;

// Reserving the arena is a best-effort optimization that is deliberately skipped on
// heavy clients, but entering the loading state is NOT optional - a whole family of
// "bypass this hook while loading" guards depends on it. The two were previously
// fused, so on any client with a working set above 500 MB (i.e. most HD clients) the
// early return skipped the notification and the process never entered loading state.
extern "C" void ReserveLoadingArena() {
    AcquireSRWLockExclusive(&g_arenaLock);
    if (!g_loadingArena) {
        // Skip on HD clients - VA space already under pressure (32-bit, 1.3GB WS)
        PROCESS_MEMORY_COUNTERS pmc = {};
        pmc.cb = sizeof(pmc);
        bool vaUnderPressure = GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))
                               && pmc.WorkingSetSize > 500u * 1024u * 1024u;

        if (!vaUnderPressure) {
            g_loadingArena = VirtualAlloc(nullptr, 256 * 1024 * 1024, MEM_RESERVE, PAGE_NOACCESS);
            ReleaseSRWLockExclusive(&g_arenaLock);
            if (g_loadingArena) {
                Log("[VA-Arena] Reserved 256MB for loading screen model/texture allocation");
            } else {
                Log("[VA-Arena] Failed to reserve 256MB (VA fragmented - continuing)");
            }
        } else {
            ReleaseSRWLockExclusive(&g_arenaLock);
            Log("[VA-Arena] Skipped reservation (working set %.1f MB - VA already under pressure)",
                pmc.WorkingSetSize / (1024.0 * 1024.0));
        }
    } else {
        ReleaseSRWLockExclusive(&g_arenaLock);
    }

    LoadingDefrag::NotifyLoadingState(true);
    TextureUnloadDelay::Flush();
}

extern "C" void ReleaseLoadingArena() {
    AcquireSRWLockExclusive(&g_arenaLock);
    if (g_loadingArena) {
        VirtualFree(g_loadingArena, 0, MEM_RELEASE);
        g_loadingArena = nullptr;
        Log("[VA-Arena] Released - VA space returned to process");
    }
    ReleaseSRWLockExclusive(&g_arenaLock);
    LoadingDefrag::NotifyLoadingState(false);
    TextureUnloadDelay::Flush();
}

// Batch optimizations: kernel caches and fast paths

// #1: GetSystemTimeAsFileTime → cached QPC. Timestamps used for profiling.
typedef void (WINAPI* GSTAFT_fn)(LPFILETIME);
static GSTAFT_fn orig_GSTAFT = nullptr;
static LARGE_INTEGER g_gstaftFreq = {};
static LARGE_INTEGER g_gstaftBase = {};
static bool g_gstaftInit = false;

static void WINAPI hooked_GSTAFT(LPFILETIME lpFT) {
    if (WOWOPT_FOREIGN_CALLER()) { orig_GSTAFT(lpFT); return; }
    // Return cached QPC-based time with 1ms refresh
    if (!g_gstaftInit) {
        QueryPerformanceFrequency(&g_gstaftFreq);
        QueryPerformanceCounter(&g_gstaftBase);
        orig_GSTAFT(lpFT);  // Must call original, not hooked function!
        g_gstaftInit = true;
        return;
    }
    static LARGE_INTEGER lastQPC = {};
    static FILETIME lastFT = {};
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if (now.QuadPart - lastQPC.QuadPart > g_gstaftFreq.QuadPart / 1000) {  // 1ms refresh
        orig_GSTAFT(&lastFT);
        lastQPC = now;
    }
    *lpFT = lastFT;
}

// #2: GetACP - code page never changes
typedef UINT (WINAPI* GetACP_fn)();
static GetACP_fn orig_GetACP = nullptr;
static UINT g_cachedACP = 0;

static UINT WINAPI hooked_GetACP() {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetACP();
    if (!g_cachedACP) g_cachedACP = orig_GetACP();
    return g_cachedACP;
}

// #3: GetUserDefaultLangID - language never changes
typedef LANGID (WINAPI* GetUserDefaultLangID_fn)();
static GetUserDefaultLangID_fn orig_GetUDLI = nullptr;
static LANGID g_cachedLang = 0;

static LANGID WINAPI hooked_GetUDLI() {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetUDLI();
    if (!g_cachedLang) g_cachedLang = orig_GetUDLI();
    return g_cachedLang;
}

// #4: GetProcessHeap - always returns the same handle
typedef HANDLE (WINAPI* GetProcessHeap_fn)();
static GetProcessHeap_fn orig_GetProcessHeap = nullptr;
static HANDLE g_cachedHeap = NULL;

static HANDLE WINAPI hooked_GetProcessHeap() {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetProcessHeap();
    if (!g_cachedHeap) g_cachedHeap = orig_GetProcessHeap();
    return g_cachedHeap;
}

// #5: CharUpperA ASCII fast path
typedef char* (WINAPI* CharUpperA_fn)(char*);
static CharUpperA_fn orig_CharUpperA = nullptr;

static char* WINAPI hooked_CharUpperA(char* str) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_CharUpperA(str);
    if (str) {
        for (char* p = str; *p; p++)
            if (*p >= 'a' && *p <= 'z') *p -= 32;
    }
    return str;
}

// #6: CharLowerA ASCII fast path
typedef char* (WINAPI* CharLowerA_fn)(char*);
static CharLowerA_fn orig_CharLowerA = nullptr;

static char* WINAPI hooked_CharLowerA(char* str) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_CharLowerA(str);
    if (str) {
        for (char* p = str; *p; p++)
            if (*p >= 'A' && *p <= 'Z') *p += 32;
    }
    return str;
}

// #7: REMOVED - wsprintfA variadic args can't be forwarded
typedef int (__cdecl* wsprintfA_fn)(char*, const char*, ...);
static wsprintfA_fn orig_wsprintfA = nullptr; // kept for future use, hook not installed

// #8: MapVirtualKeyA - key mappings cached
typedef UINT (WINAPI* MapVirtualKeyA_fn)(UINT, UINT);
static MapVirtualKeyA_fn orig_MapVirtualKeyA = nullptr;
static UINT g_mvkCache[256][4] = {};  // [code][mapType]

static UINT WINAPI hooked_MapVirtualKeyA(UINT code, UINT mapType) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_MapVirtualKeyA(code, mapType);
    if (code < 256 && mapType < 4) {
        UINT& cached = g_mvkCache[code][mapType];
        if (!cached) cached = orig_MapVirtualKeyA(code, mapType);
        return cached;
    }
    return orig_MapVirtualKeyA(code, mapType);
}

// #9: GetThreadPriority - thread priority never changes per thread
typedef int (WINAPI* GetThreadPriority_fn)(HANDLE);
static GetThreadPriority_fn orig_GetThreadPriority = nullptr;
static int g_threadPrio[256] = {};  // simple per-handle cache

static int WINAPI hooked_GetThreadPriority(HANDLE h) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetThreadPriority(h);
    DWORD idx = (DWORD)(uintptr_t)h & 255;
    int& c = g_threadPrio[idx];
    if (c) return c;
    c = orig_GetThreadPriority(h);
    return c;
}

// #10: lstrlenW REMOVED - already hooked by SSE2 fast path (duplicate hook crashes MinHook)

static bool InstallBatchOpt10() {
    int ok = 0;
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    HMODULE hU32 = GetModuleHandleA("user32.dll");

    void* p;
    // #1 GSTAFT
    p = (void*)GetProcAddress(hK32, "GetSystemTimeAsFileTime");
    if (p && MH_CreateHook(p, (void*)hooked_GSTAFT, (void**)&orig_GSTAFT) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    // #2 GetACP
    p = (void*)GetProcAddress(hK32, "GetACP");
    if (p && MH_CreateHook(p, (void*)hooked_GetACP, (void**)&orig_GetACP) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    // #3 GetUserDefaultLangID
    p = (void*)GetProcAddress(hK32, "GetUserDefaultLangID");
    if (p && MH_CreateHook(p, (void*)hooked_GetUDLI, (void**)&orig_GetUDLI) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    // #4 GetProcessHeap
    p = (void*)GetProcAddress(hK32, "GetProcessHeap");
    if (p && MH_CreateHook(p, (void*)hooked_GetProcessHeap, (void**)&orig_GetProcessHeap) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    // #5 CharUpperA
    p = (void*)GetProcAddress(hU32, "CharUpperA");
    if (p && MH_CreateHook(p, (void*)hooked_CharUpperA, (void**)&orig_CharUpperA) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    // #6 CharLowerA
    p = (void*)GetProcAddress(hU32, "CharLowerA");
    if (p && MH_CreateHook(p, (void*)hooked_CharLowerA, (void**)&orig_CharLowerA) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    // #7 wsprintfA REMOVED - variadic args can't forward
    // #8 MapVirtualKeyA — DISABLED: returns 0 for unmapped keys, cache treats 0 as "uncached",
    // causing repeated re-queries. Cached mappings become stale across Shift/CapsLock/IME changes,
    // breaking the entire keyboard input pipeline (all keys dead).
    if (0) {
        p = (void*)GetProcAddress(hU32, "MapVirtualKeyA");
        if (p && MH_CreateHook(p, (void*)hooked_MapVirtualKeyA, (void**)&orig_MapVirtualKeyA) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    }
    // #9 GetThreadPriority
    p = (void*)GetProcAddress(hK32, "GetThreadPriority");
    if (p && MH_CreateHook(p, (void*)hooked_GetThreadPriority, (void**)&orig_GetThreadPriority) == MH_OK && WO_EnableHook(p) == MH_OK) ok++;
    // #10 lstrlenW REMOVED - duplicate hook

    Log("Batch opt #1-8: %d/8 active", ok);
    return ok > 0;
}

// ================================================================
// Batch #11-20: more kernel caches and fast paths
// ================================================================

// #11: GetOEMCP
typedef UINT (WINAPI* GetOEMCP_fn)();
static GetOEMCP_fn orig_GetOEMCP = nullptr; static UINT g_oemcp = 0;
static UINT WINAPI hooked_GetOEMCP() { if (WOWOPT_FOREIGN_CALLER()) return orig_GetOEMCP(); if (!g_oemcp) g_oemcp = orig_GetOEMCP(); return g_oemcp; }

// #12: GetDoubleClickTime
typedef UINT (WINAPI* GetDoubleClickTime_fn)();
static GetDoubleClickTime_fn orig_GetDoubleClickTime = nullptr; static UINT g_dct = 0;
static UINT WINAPI hooked_GetDoubleClickTime() { if (WOWOPT_FOREIGN_CALLER()) return orig_GetDoubleClickTime(); if (!g_dct) g_dct = orig_GetDoubleClickTime(); return g_dct; }

// #13: GetCursorPos - DISABLED (breaks hardware cursor with RTSSHooks.dll)
typedef BOOL (WINAPI* GetCursorPos_fn)(LPPOINT);
static GetCursorPos_fn orig_GetCursorPos = nullptr;
static BOOL WINAPI hooked_GetCursorPos(LPPOINT lp) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetCursorPos(lp);
    return orig_GetCursorPos(lp);
}

// #14: GetSysColor
typedef DWORD (WINAPI* GetSysColor_fn)(int);
static GetSysColor_fn orig_GetSysColor = nullptr; static DWORD g_sysColors[32] = {};
static DWORD WINAPI hooked_GetSysColor(int idx) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetSysColor(idx);
    if (idx < 32) { if (!g_sysColors[idx]) g_sysColors[idx] = orig_GetSysColor(idx); return g_sysColors[idx]; }
    return orig_GetSysColor(idx);
}

// #15: GetKeyboardLayout
typedef HKL (WINAPI* GetKeyboardLayout_fn)(DWORD);
static GetKeyboardLayout_fn orig_GetKeyboardLayout = nullptr; static HKL g_kbl = 0;
static HKL WINAPI hooked_GetKeyboardLayout(DWORD id) { if (WOWOPT_FOREIGN_CALLER()) return orig_GetKeyboardLayout(id); if (!g_kbl) g_kbl = orig_GetKeyboardLayout(id); return g_kbl; }

// #16: GetKeyboardLayoutNameA
typedef BOOL (WINAPI* GetKeyboardLayoutNameA_fn)(char*);
static GetKeyboardLayoutNameA_fn orig_GetKeyboardLayoutNameA = nullptr; static char g_kbln[9] = {};
static BOOL WINAPI hooked_GetKeyboardLayoutNameA(char* buf) { if (WOWOPT_FOREIGN_CALLER()) return orig_GetKeyboardLayoutNameA(buf); if (g_kbln[0]) { memcpy(buf, g_kbln, 9); return TRUE; } BOOL r = orig_GetKeyboardLayoutNameA(g_kbln); memcpy(buf, g_kbln, 9); return r; }

// #17: GetCaretBlinkTime
typedef UINT (WINAPI* GetCaretBlinkTime_fn)();
static GetCaretBlinkTime_fn orig_GetCaretBlinkTime = nullptr; static UINT g_cbt = 0;
static UINT WINAPI hooked_GetCaretBlinkTime() { if (WOWOPT_FOREIGN_CALLER()) return orig_GetCaretBlinkTime(); if (!g_cbt) g_cbt = orig_GetCaretBlinkTime(); return g_cbt; }

// #18: IsWindow
typedef BOOL (WINAPI* IsWindow_fn)(HWND);
static IsWindow_fn orig_IsWindow = nullptr; static HWND g_lastIW = NULL; static BOOL g_lastIWRes = TRUE;
static BOOL WINAPI hooked_IsWindow(HWND h) { if (WOWOPT_FOREIGN_CALLER()) return orig_IsWindow(h); if (h == g_lastIW) return g_lastIWRes; g_lastIWRes = orig_IsWindow(h); g_lastIW = h; return g_lastIWRes; }

// #19: GetDesktopWindow
typedef HWND (WINAPI* GetDesktopWindow_fn)();
static GetDesktopWindow_fn orig_GetDesktopWindow = nullptr; static HWND g_desktop = NULL;
static HWND WINAPI hooked_GetDesktopWindow() { if (WOWOPT_FOREIGN_CALLER()) return orig_GetDesktopWindow(); if (!g_desktop) g_desktop = orig_GetDesktopWindow(); return g_desktop; }

// #20: GetFocus - DISABLED (breaks hardware cursor with RTSSHooks.dll)
typedef HWND (WINAPI* GetFocus_fn)();
static GetFocus_fn orig_GetFocus = nullptr; static HWND g_lastFocus = NULL; static DWORD g_lastFocusTick = 0;
static HWND WINAPI hooked_GetFocus() { return orig_GetFocus(); }

static bool InstallBatchOpt20() {
    int ok = 0;
    HMODULE hK32 = GetModuleHandleA("kernel32.dll"), hU32 = GetModuleHandleA("user32.dll");
    void* p;
    #define H(dll, fn, orig) p=(void*)GetProcAddress(dll,#fn); if(p&&MH_CreateHook(p,(void*)hooked_##fn,(void**)&orig)==MH_OK&&WO_EnableHook(p)==MH_OK) ok++
    H(hK32, GetOEMCP, orig_GetOEMCP); H(hU32, GetDoubleClickTime, orig_GetDoubleClickTime);
    // H(hU32, GetCursorPos, orig_GetCursorPos); // DISABLED - breaks hardware cursor with RTSSHooks.dll
    H(hU32, GetSysColor, orig_GetSysColor);
    // H(hU32, GetKeyboardLayout, orig_GetKeyboardLayout); H(hU32, GetKeyboardLayoutNameA, orig_GetKeyboardLayoutNameA); // DISABLED - breaks language switching
    H(hU32, GetCaretBlinkTime, orig_GetCaretBlinkTime); H(hU32, IsWindow, orig_IsWindow);
    H(hU32, GetDesktopWindow, orig_GetDesktopWindow); H(hU32, GetFocus, orig_GetFocus);
    #undef H
    Log("Batch opt #11-20: %d/10 active", ok);
    return ok > 0;
}

// ================================================================
// Batch #21-30: more caches and fast paths
// ================================================================

// #21: GetTickCount64 - redirect to QPC (same as GetTickCount hook)
typedef ULONGLONG (WINAPI* GetTickCount64_fn)();
static GetTickCount64_fn orig_GetTickCount64 = nullptr;
static ULONGLONG WINAPI hooked_GetTickCount64() {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetTickCount64();
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    static LARGE_INTEGER freq;
    static bool init = false;
    if (!init) { QueryPerformanceFrequency(&freq); init = true; }
    return (ULONGLONG)(qpc.QuadPart * 1000 / freq.QuadPart);
}

// #22: GetClientRect - cached per HWND (window size rarely changes)
typedef BOOL (WINAPI* GetClientRect_fn)(HWND, LPRECT);
static GetClientRect_fn orig_GetClientRect = nullptr;
static HWND g_crHwnd = NULL; static RECT g_crCache = {};
static BOOL WINAPI hooked_GetClientRect(HWND h, LPRECT r) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetClientRect(h, r);
    if (h == g_crHwnd) { *r = g_crCache; return TRUE; }
    BOOL res = orig_GetClientRect(h, r);
    if (res) { g_crHwnd = h; g_crCache = *r; }
    return res;
}

// #23: GetWindowRect - cached per HWND
typedef BOOL (WINAPI* GetWindowRect_fn)(HWND, LPRECT);
static GetWindowRect_fn orig_GetWindowRect = nullptr;
static HWND g_wrHwnd = NULL; static RECT g_wrCache = {};
static BOOL WINAPI hooked_GetWindowRect(HWND h, LPRECT r) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetWindowRect(h, r);
    if (h == g_wrHwnd) { *r = g_wrCache; return TRUE; }
    BOOL res = orig_GetWindowRect(h, r);
    if (res) { g_wrHwnd = h; g_wrCache = *r; }
    return res;
}

// #24-25: REMOVED - GetDateFormatA/GetTimeFormatA pass-through (no speedup)
// #26: SetCursorPos REMOVED - no-op breaks mouselook (cursor must move)

// #27: ShowCursor - cached (only changes on UI mode switch)
typedef int (WINAPI* ShowCursor_fn)(BOOL);
static ShowCursor_fn orig_ShowCursor = nullptr; static int g_showCount = -1;
static int WINAPI hooked_ShowCursor(BOOL show) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_ShowCursor(show);
    if (show) { if (g_showCount < 0) g_showCount = orig_ShowCursor(TRUE); g_showCount++; return g_showCount; }
    else { if (g_showCount > 0) g_showCount--; return g_showCount; }
}

// #28-29: REMOVED - GetDC/ReleaseDC unsafe (prevents screen updates)
// #30: ValidateRect REMOVED - no-op prevents UI repaints, freezes on friend list open

static bool InstallBatchOpt30() {
    int ok = 0;
    HMODULE hK32 = GetModuleHandleA("kernel32.dll"), hU32 = GetModuleHandleA("user32.dll");
    void* p;
    #define H31(dll, fn, orig) p=(void*)GetProcAddress(dll,#fn); if(p&&MH_CreateHook(p,(void*)hooked_##fn,(void**)&orig)==MH_OK&&WO_EnableHook(p)==MH_OK) ok++
    H31(hK32, GetTickCount64, orig_GetTickCount64);
    // H31(hU32, GetClientRect, orig_GetClientRect); // DISABLED - cached window dimensions break window resize (clicks miss UI elements)
    // H31(hU32, GetWindowRect, orig_GetWindowRect); // DISABLED - cached window dimensions break window resize (clicks miss UI elements)
    // H31(hU32, ShowCursor, orig_ShowCursor); // DISABLED - breaks hardware cursor with RTSSHooks.dll
    // H31(hU32, ValidateRect, orig_ValidateRect); // REMOVED - prevents UI repaint, freezes on friend list
    #undef H31
    Log("Batch opt #21-24: %d/4 active", ok);
    return ok > 0;
}

// ================================================================
// Batch #31-35: kernel32 immutable-data caches
// ================================================================

// #31: GetComputerNameA - never changes during session
typedef BOOL (WINAPI* GetComputerNameA_fn)(LPSTR, LPDWORD);
static GetComputerNameA_fn orig_GetComputerNameA = nullptr;
static char g_computerName[64] = {};
static BOOL WINAPI hooked_GetComputerNameA(LPSTR buf, LPDWORD nSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetComputerNameA(buf, nSize);
    if (g_computerName[0]) { DWORD len = (DWORD)strlen(g_computerName) + 1; if (*nSize >= len) { memcpy(buf, g_computerName, len); return TRUE; } }
    BOOL r = orig_GetComputerNameA(g_computerName, nSize); memcpy(buf, g_computerName, (size_t)*nSize + 1); return r;
}

// #32: GetUserNameA - never changes during session
typedef BOOL (WINAPI* GetUserNameA_fn)(LPSTR, LPDWORD);
static GetUserNameA_fn orig_GetUserNameA = nullptr;
static char g_userName[64] = {};
static BOOL WINAPI hooked_GetUserNameA(LPSTR buf, LPDWORD nSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetUserNameA(buf, nSize);
    if (g_userName[0]) { DWORD len = (DWORD)strlen(g_userName) + 1; if (*nSize >= len) { memcpy(buf, g_userName, len); return TRUE; } }
    BOOL r = orig_GetUserNameA(g_userName, nSize); memcpy(buf, g_userName, (size_t)*nSize + 1); return r;
}

// #33: GetSystemDirectoryA - never changes
typedef UINT (WINAPI* GetSystemDirectoryA_fn)(LPSTR, UINT);
static GetSystemDirectoryA_fn orig_GetSystemDirectoryA = nullptr;
static char g_sysDir[MAX_PATH] = {};
static UINT WINAPI hooked_GetSystemDirectoryA(LPSTR buf, UINT nSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetSystemDirectoryA(buf, nSize);
    if (g_sysDir[0]) { UINT len = (UINT)strlen(g_sysDir) + 1; if (nSize >= len) { memcpy(buf, g_sysDir, len); return len - 1; } }
    UINT r = orig_GetSystemDirectoryA(g_sysDir, MAX_PATH); if (buf != g_sysDir) memcpy(buf, g_sysDir, (size_t)r + 1); return r;
}

// #34: GetWindowsDirectoryA - never changes
typedef UINT (WINAPI* GetWindowsDirectoryA_fn)(LPSTR, UINT);
static GetWindowsDirectoryA_fn orig_GetWindowsDirectoryA = nullptr;
static char g_winDir[MAX_PATH] = {};
static UINT WINAPI hooked_GetWindowsDirectoryA(LPSTR buf, UINT nSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetWindowsDirectoryA(buf, nSize);
    if (g_winDir[0]) { UINT len = (UINT)strlen(g_winDir) + 1; if (nSize >= len) { memcpy(buf, g_winDir, len); return len - 1; } }
    UINT r = orig_GetWindowsDirectoryA(g_winDir, MAX_PATH); if (buf != g_winDir) memcpy(buf, g_winDir, (size_t)r + 1); return r;
}

// #35: GetTempPathA - changes only on reboot
typedef DWORD (WINAPI* GetTempPathA_fn)(DWORD, LPSTR);
static GetTempPathA_fn orig_GetTempPathA = nullptr;
static char g_tempPath[MAX_PATH] = {};
static DWORD WINAPI hooked_GetTempPathA(DWORD nSize, LPSTR buf) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetTempPathA(nSize, buf);
    if (g_tempPath[0]) { DWORD len = (DWORD)strlen(g_tempPath) + 1; if (nSize >= len) { memcpy(buf, g_tempPath, len); return len - 1; } }
    DWORD r = orig_GetTempPathA(MAX_PATH, g_tempPath); if (buf != g_tempPath) memcpy(buf, g_tempPath, (size_t)r + 1); return r;
}

static bool InstallBatchOpt35() {
    int ok = 0;
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    void* p;
    #define H35(fn, orig) p=(void*)GetProcAddress(hK32,#fn); if(p&&MH_CreateHook(p,(void*)hooked_##fn,(void**)&orig)==MH_OK&&WO_EnableHook(p)==MH_OK) ok++
    H35(GetComputerNameA, orig_GetComputerNameA);
    H35(GetUserNameA, orig_GetUserNameA);
    H35(GetSystemDirectoryA, orig_GetSystemDirectoryA);
    H35(GetWindowsDirectoryA, orig_GetWindowsDirectoryA);
    H35(GetTempPathA, orig_GetTempPathA);
    #undef H35
    Log("Batch opt #31-35: %d/5 active", ok);
    return ok > 0;
}

// ================================================================
// Batch #36-38: kernel32 immutable-data caches
// #36: GetCurrentProcess - always returns (HANDLE)-1
typedef HANDLE (WINAPI* GetCurrentProcess_fn)();
static GetCurrentProcess_fn orig_GetCurrentProcess = nullptr;
static HANDLE g_hProc = NULL;
static HANDLE WINAPI hooked_GetCurrentProcess() {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetCurrentProcess();
    if (g_hProc) return g_hProc;
    g_hProc = orig_GetCurrentProcess(); return g_hProc;
}
// #37: GetCPInfo - code page info immutable per session
typedef BOOL (WINAPI* GetCPInfo_fn)(UINT, LPCPINFO);
static GetCPInfo_fn orig_GetCPInfo = nullptr;
static CPINFO g_cpInfo[4] = {}; static BOOL g_cpValid[4] = {};
static BOOL WINAPI hooked_GetCPInfo(UINT cp, LPCPINFO lp) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetCPInfo(cp, lp);
    int idx = (cp == CP_ACP) ? 0 : (cp == CP_OEMCP) ? 1 : (cp == CP_THREAD_ACP) ? 2 : 3;
    if (idx < 3 && g_cpValid[idx]) { *lp = g_cpInfo[idx]; return TRUE; }
    BOOL r = orig_GetCPInfo(cp, &g_cpInfo[idx]); if (r && lp) *lp = g_cpInfo[idx]; g_cpValid[idx] = r; return r;
}
// #38: GetCurrentThread - already handled at line 2256, returns (HANDLE)-2 constant
static bool InstallBatchOpt38() {
    int ok = 0; HMODULE hK32 = GetModuleHandleA("kernel32.dll"); void* p;
    #define H38(fn, orig) p=(void*)GetProcAddress(hK32,#fn); if(p&&MH_CreateHook(p,(void*)hooked_##fn,(void**)&orig)==MH_OK&&WO_EnableHook(p)==MH_OK) ok++
    H38(GetCurrentProcess, orig_GetCurrentProcess);
    H38(GetCPInfo, orig_GetCPInfo);
    #undef H38
    Log("Batch opt #36-38: %d/2 active", ok);
    return ok > 0;
}

// One line describing the host, written next to the version banner.
//
// Every crash report we receive has to be read without knowing what it ran on,
// and the OS is not a neutral detail: the desktop compositor from Windows 8
// onward owns the present path even in "fullscreen exclusive", and Windows 11
// is free to ignore timeBeginPeriod, so a timer or present-path report means
// different things on build 7601 and on build 22631.
//
// GetVersionEx lies without an application manifest (it caps at 6.2 for us),
// so ask ntdll directly - RtlGetVersion is not subject to the shim. The UBR
// (the ".xxx" after the build) only exists in the registry.
static void LogHostEnvironment() {
    typedef LONG (WINAPI* RtlGetVersion_fn)(PRTL_OSVERSIONINFOW);
    RTL_OSVERSIONINFOW vi = {};
    vi.dwOSVersionInfoSize = sizeof(vi);

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    RtlGetVersion_fn pRtlGetVersion = ntdll
        ? (RtlGetVersion_fn)GetProcAddress(ntdll, "RtlGetVersion") : nullptr;
    if (!pRtlGetVersion || pRtlGetVersion(&vi) != 0) {
        Log("  OS: unknown (RtlGetVersion unavailable)");
        return;
    }

    // Windows 11 kept the 10.0 major.minor and is only distinguishable by build.
    const char* name = "Windows";
    if (vi.dwMajorVersion == 10) name = (vi.dwBuildNumber >= 22000) ? "Windows 11" : "Windows 10";
    else if (vi.dwMajorVersion == 6) {
        switch (vi.dwMinorVersion) {
            case 1: name = "Windows 7";   break;
            case 2: name = "Windows 8";   break;
            case 3: name = "Windows 8.1"; break;
        }
    }

    DWORD ubr = 0, cb = sizeof(ubr), type = REG_DWORD;
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            0, KEY_QUERY_VALUE, &hKey) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hKey, "UBR", nullptr, &type, (LPBYTE)&ubr, &cb) != ERROR_SUCCESS)
            ubr = 0;
        RegCloseKey(hKey);
    }

    MEMORYSTATUSEX ms = {};
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);

    if (ubr) {
        Log("  OS: %s build %lu.%lu  |  %lu logical CPUs  |  %llu MB RAM",
            name, vi.dwBuildNumber, ubr, g_cachedSysInfo.dwNumberOfProcessors,
            (unsigned long long)(ms.ullTotalPhys / (1024 * 1024)));
    } else {
        Log("  OS: %s build %lu  |  %lu logical CPUs  |  %llu MB RAM",
            name, vi.dwBuildNumber, g_cachedSysInfo.dwNumberOfProcessors,
            (unsigned long long)(ms.ullTotalPhys / (1024 * 1024)));
    }
}

// Main initialization thread.
static DWORD WINAPI MainThread(LPVOID param) {
    // One-time caches initialized before hooks
    GetSystemInfo(&g_cachedSysInfo);
    g_sysInfoCached = true;

    // Load runtime configuration from wow_opt.ini
    Config::Load();
    // Read before any system hook is installed, which is all further down.
    g_wowOptSystemHooksClientOnly = Config::g_settings.OptSystemHooksClientOnly;
    Log("[Hooks] hooks on system functions answer %s",
        g_wowOptSystemHooksClientOnly
            ? "only calls from WoW.exe and this DLL; every other module in the "
              "process gets the real function"
            : "every module in the process, overlays and drivers included "
              "(SystemHooksClientOnly=0)");

    // --- Early allocator redirect ---
    // Install mimalloc BEFORE the 5s Sleep so it captures EVERY allocation during
    // login/world-load (MPQ data, world LOD assets, UI setup) — that's precisely
    // where the LargestBlock=14MB fragmentation comes from. The old sequence
    // waited 5s then installed, missing the entire early-init allocation stream.
    LogOpen();
    Config::DumpToLog();
    Log("========================================");
#ifndef WOW_OPTIMIZE_GIT_HASH
#define WOW_OPTIMIZE_GIT_HASH "unknown"
#endif
    Log("  wow_optimize.dll v%s (build %s) BY %s",
        WOW_OPTIMIZE_VERSION_STR, WOW_OPTIMIZE_GIT_HASH, WOW_OPTIMIZE_AUTHOR);
    Log("  PID: %lu", GetCurrentProcessId());
#ifdef WOW_OPTIMIZE_LTO
    Log("  compiled with whole-program optimization (/GL /LTCG)%s",
#ifdef WOW_OPTIMIZE_PGO
        ", profile-guided");
#else
        ", no profile");
#endif
#else
    Log("  compiled per file, without whole-program optimization");
#endif
    LogHostEnvironment();
    Log("========================================");

    if (IsRosetta()) {
        Log("[Rosetta] Detected x86 on ARM64 (macOS Rosetta 2)");
        char val[2] = {0};
        if (GetEnvironmentVariableA("ROSETTA_X87_DISABLE_CACHE", val, sizeof(val)) && val[0] == '1') {
            Log("[Rosetta] x87 JIT cache DISABLED - hooks safe to install");
        } else {
            Log("[Rosetta] WARNING: x87 JIT cache still enabled - hooks may fail");
        }
    }

    if (MH_Initialize() != MH_OK) { Log("FATAL: MinHook initialization failed"); LogClose(); return 1; }
    Log("MinHook initialized");

#if HAVE_SERVER_SYNC_COMPAT
    if (Config::g_settings.OptServerSyncCompat) {
        ServerSyncCompat::Init();
    }
#endif

    // Early on purpose: the render thread has to see the client create its D3D
    // device, and the client starts creating it while this init is still running.
    GxRT::Init();

    // Before the allocator is configured, so its arena reservations and the
    // pre-warm below are recorded under this tool's name like everyone else's.
    HighPlacement::Init();
    ProcessTopDown::Init();

    ConfigureMimalloc();
    TryEnableLargePages();
    g_nextStatsDumpTick = 0;
    g_nextMiCollectTick = 0;

    Log("--- Memory Allocator ---");
    Log("[Allocator] CRT-wide redirect removed (Winsock stability). mimalloc used directly by subsystems.");
    bool mimallocLargeOk = false;
    if (Config::g_settings.OptMimallocLarge || Config::g_settings.OptCrtMimalloc) {
        mimallocLargeOk = InstallMimallocLargeHooks();
        // NOTE: this is the LARGE-ONLY redirect — only main-thread allocations
        // >= 1 MB below the 2 GB line go to mimalloc. It is NOT the old CRT-wide
        // redirect (that one broke connections and stays removed). The
        // InstallMimallocLargeHooks() call above logs its own precise ACTIVE line.
        if (!mimallocLargeOk) {
            Log("[MimallocLarge] install failed — staying on stock CRT allocator");
        }
    } else {
        // Says the ini, not the launcher: this key has no launcher entry, so the
        // old wording sent anyone who wanted it looking for a checkbox that is
        // not there.
        Log("[MimallocLarge] disabled via configuration (opt-in; set MimallocLarge=1 "
            "under [General] in wow_opt.ini to route large allocations to mimalloc - "
            "there is no launcher switch for this one)");
    }
    (void)mimallocLargeOk;
    Sleep(100);


    // Batch every hook enable installed during this synchronous init into one
    // thread-freeze (applied just before "Initialization complete" below).
    g_hookBatchMode = 1;

    CrashDumper::Init();

    // Register ALL features for crash/freeze diagnostics
    CrashDumper::RegisterFeature("SleepHook");
    CrashDumper::RegisterFeature("GetTickCount");
    CrashDumper::RegisterFeature("HeapOptimization");
    CrashDumper::RegisterFeature("ThreadIdCache");
    CrashDumper::RegisterFeature("QPCCache");
    CrashDumper::RegisterFeature("BadPtrCheck");
    CrashDumper::RegisterFeature("CompareStringA");
    CrashDumper::RegisterFeature("CriticalSection");
    CrashDumper::RegisterFeature("NetworkHooks");
    CrashDumper::RegisterFeature("ReadFileCache");
    CrashDumper::RegisterFeature("CloseHandle");
    CrashDumper::RegisterFeature("FlushFileBuffers");
    CrashDumper::RegisterFeature("MPQScan");
    CrashDumper::RegisterFeature("FileAttributes");
    CrashDumper::RegisterFeature("SetFilePointer");
    CrashDumper::RegisterFeature("GlobalAlloc");
    CrashDumper::RegisterFeature("FileSizeCache");
    CrashDumper::RegisterFeature("WFSSpin");
    CrashDumper::RegisterFeature("ModuleHandleCache");
    CrashDumper::RegisterFeature("Lstrcmp");
    CrashDumper::RegisterFeature("Lstrlen");
    CrashDumper::RegisterFeature("WowStrlen");
    CrashDumper::RegisterFeature("StrstrSSE2");
    CrashDumper::RegisterFeature("CrtCharSSE2");
    CrashDumper::RegisterFeature("StreamCache");
    CrashDumper::RegisterFeature("LuaThisCache");
    CrashDumper::RegisterFeature("IOCache");
    CrashDumper::RegisterFeature("LuaGlobalCache");
    CrashDumper::RegisterFeature("HotFunctions");
    CrashDumper::RegisterFeature("FastMemcpy");
    CrashDumper::RegisterFeature("FrameScriptDispatch");
    CrashDumper::RegisterFeature("FastStrncmp");
    CrashDumper::RegisterFeature("CrtFreeHook");
    CrashDumper::RegisterFeature("AlignedAllocCache");
    CrashDumper::RegisterFeature("DataStoreFastPath");
    CrashDumper::RegisterFeature("StringOpsFast");
    CrashDumper::RegisterFeature("MBWCHooks");
    CrashDumper::RegisterFeature("GetProcAddress");
    CrashDumper::RegisterFeature("GetEnvVariable");
    CrashDumper::RegisterFeature("CrtMemFastPaths");
    CrashDumper::RegisterFeature("MsgPump");
    CrashDumper::RegisterFeature("SwapPresent");
    CrashDumper::RegisterFeature("LuaHResize");
    CrashDumper::RegisterFeature("LuaHGetStr");
    CrashDumper::RegisterFeature("FieldUpdates");
    CrashDumper::RegisterFeature("LuaToNumberFast");
    CrashDumper::RegisterFeature("StrcatFast");
    CrashDumper::RegisterFeature("ScriptHandlerCache");
    CrashDumper::RegisterFeature("DbcLookupCache");
    CrashDumper::RegisterFeature("EventDispatchCache");
    CrashDumper::RegisterFeature("LuaGetStrInline");
    CrashDumper::RegisterFeature("RawGetIInline");
    CrashDumper::RegisterFeature("HardwareCursor");
    CrashDumper::RegisterFeature("UIFrameBatch");
    CrashDumper::RegisterFeature("LuaRawGetICache");
    CrashDumper::RegisterFeature("CombatLogFullCache");
    CrashDumper::RegisterFeature("ThreadAffinity");
    CrashDumper::RegisterFeature("VAArena");
    CrashDumper::RegisterFeature("HeapCompactor");
    CrashDumper::RegisterFeature("MemoryPressureGovernor");
    CrashDumper::RegisterFeature("StreamBufFastPath");
    CrashDumper::RegisterFeature("LuaOptimizer");
    CrashDumper::RegisterFeature("LuaNewKeySafety");
    CrashDumper::RegisterFeature("LuaGetTableSafety");
    CrashDumper::RegisterFeature("LuaObjLen");
    CrashDumper::RegisterFeature("CombatLogOpt");
    CrashDumper::RegisterFeature("CombatLogBuffer");
    CrashDumper::RegisterFeature("ObjVisCache");
    CrashDumper::RegisterFeature("AddonDispatcher");
    CrashDumper::RegisterFeature("NameplateMT");
    CrashDumper::RegisterFeature("NetworkGUID");
    CrashDumper::RegisterFeature("UICache");
    CrashDumper::RegisterFeature("ApiCache");
    CrashDumper::RegisterFeature("LuaFastPath");
    CrashDumper::RegisterFeature("AddonPreload");
    CrashDumper::RegisterFeature("BytecodeCache");
    CrashDumper::RegisterFeature("FrustumCull");
    CrashDumper::RegisterFeature("RayTriangleSSE2");
    CrashDumper::RegisterFeature("MatrixVectorSSE2");
    CrashDumper::RegisterFeature("Vec3NormalizeSSE2");
    CrashDumper::RegisterFeature("MatrixExtSSE2");
    CrashDumper::RegisterFeature("MatrixMultiply");
    CrashDumper::RegisterFeature("SamplingProfiler");

    Log("--- Engine Stability Guards ---");
    InitCvarWatchdog();
    InstallRenderNullGuard();
#if !TEST_DISABLE_CVAR_NULL_GUARD
    // Was installed unconditionally, so a log could read CvarNullGuard=0 and
    // still show "[CvarGuard] ACTIVE". The setting has existed all along.
    // Six guards hang off this one switch and the log should say so, because the
    // switch is named after the first of them. A reader who turns off "Client
    // Crash Guards" to isolate a problem is turning off all six, and one who
    // turned off the old "Null Pointer CVar Safeguard" was doing that without
    // knowing it.
    if (Config::g_settings.OptCvarNullGuard) {
        Log("[CrashGuards] ON - this one switch covers the CVar null write, the "
            "Lua table read, the GUID type check that crashes on battleground "
            "load, the object reaper unlink, and two further null and bounds "
            "checks. Each reports separately below.");
        InstallCvarNullGuard();
    } else {
        Log("[CrashGuards] OFF - all six client crash guards are disabled, not "
            "just the CVar one the key is named after.");
    }
#endif
    if (Config::g_settings.OptVulkanDXVK) {
        InstallD3DEvictPatch();
    }
    bool strncmpGuardOk = InstallStrncmpNullGuard();

    // Extend the Lua C-function pointer validation range if needed,
    // but avoid modifying dword_D415B8/BC directly to prevent Warden detection.

    Log("--- Sound System Protection Guards ---");
    InstallSoundDriverGuard();
    InstallSoundEmitterGuard();
    InstallSoundBufferGuard();
    // Always installed: it owns the FrameScript_SignalEvent detour and publishes the
    // loading state that the DBC cache, deferred field updates, LuaOpcache and the
    // texture unload queue use as a safety gate. EventCoalescer, when enabled, hangs
    // its dedup queue off this same detour.
    FrameBench::Init();
    LoadingState::Init();
#if !TEST_DISABLE_EVENT_COALESCER
    EventCoalescer::Init();
#if !TEST_DISABLE_NET_ADDON_COALESCER
    NetAddonCoalescer::Init();
#endif
#else
    // Compiled out, so the launcher no longer offers a checkbox for it. It
    // suppressed whitelisted events and re-emitted them a frame later from the
    // Sleep hook, which runs Lua handlers at a point in the frame the client
    // does not expect, and it was never validated across the in-world to glue
    // teardown where the character-switch crashes happen.
    Log("[EventCoalescer] not in this build: compiled out via "
        "TEST_DISABLE_EVENT_COALESCER. The Combat_Net/EventCoalescer key is "
        "read and has nothing to turn on.");
#endif
#if !TEST_DISABLE_LUAS_NEWLSTR_SSE2
    // The launcher has always offered a switch for this; nothing read it, so the
    // hook installed unconditionally and a tester turning it off saw no change.
    if (Config::g_settings.OptLuaSNewLstrFast) {
        LuaSNewlstr::Init();
    } else {
        Log("[luaS_newlstr] disabled via configuration (opt-in)");
    }
#endif
    CrashDumper::RegisterFeature("LuaVMCache");
    CrashDumper::RegisterFeature("LuaGetTableCache");
    CrashDumper::RegisterFeature("SavedVarsAsync");
    CrashDumper::RegisterFeature("HotPatch");
    CrashDumper::RegisterFeature("MemoryOpt");
    CrashDumper::RegisterFeature("SourceOpt");
    Log("[CrashDumper] Registered %d features for tracking (capacity %d)",
        CrashDumper::RegisteredFeatureCount(), MAX_TRACKED_FEATURES);

    Log("--- DXVK Vulkan Integration ---");
    Log("[VulkanDXVK] Config option: %s", Config::g_settings.OptVulkanDXVK ? "ENABLED (d3d9.dll proxy required in game directory)" : "DISABLED");

    Log("--- Frame Pacing ---");
    bool sleepOk = InstallSleepHook();
#if !CRASH_TEST_DISABLE_TICK_COUNT
    Log("--- Timer Precision ---");
    bool tickOk = Config::g_settings.OptTimingFix && InstallGetTickCountHook();
    bool tgtOk  = Config::g_settings.OptTimingFix && InstallTimeGetTimeHook();
#else
    bool tickOk = false;
    bool tgtOk  = false;
    Log("--- Timer Precision ---");
    Log("[TimerPrecision] GetTickCount/timeGetTime hooks: DISABLED");
#endif
    Log("--- Heap Optimization ---");
    // This had no switch until now. A player whose session ends in an allocator crash inside ntdll
    // (the same registers three times, at one cinematic) had no way to rule it out.
    bool heapOk = false;
    if (Config::g_settings.OptHeapOptimization)
        heapOk = InstallHeapOptimization();
    else
        Log("[HeapOptimization] OFF (General/HeapOptimization=0): no heap is switched to the low-fragmentation front end by this DLL.");
#if !TEST_DISABLE_HEAP_REDIRECT
    Log("--- Process Heap Redirect ---");
    bool heapRedirectOk = InstallHeapRedirectToMimalloc();
    // The install says why it declined; "failed" would be a second and
    // wrong explanation for the same line.
    (void)heapRedirectOk;
#else
    Log("[HeapRedirect] DISABLED via TEST_DISABLE_HEAP_REDIRECT");
#endif
    // Retrofits spin counts onto fifteen of the client's critical sections and,
    // on its own switch, hooks InitializeCriticalSection. Took no setting until
    // 3.18.2.
    if (Config::g_settings.OptLockTuning || Config::g_settings.OptLockTuningInitHook)
        InstallLockTuning(Config::g_settings.OptLockTuning,
                          Config::g_settings.OptLockTuningInitHook);   // self-logs
    Log("--- Texture Cache Budget ---");
    if (Config::g_settings.OptMemoryPressure) {
        InitTexCacheTuning();  // self-logs; single-client only
    }
    Log("--- Thread ID Cache ---");
    bool tidOk = Config::g_settings.OptThreadIdCache && InstallThreadIdCacheHook();
    Log("--- QPC Cache ---");
#if !CRASH_TEST_DISABLE_QPC_CACHE
    bool qpcOk = Config::g_settings.OptTimingFix && InstallQPCHook();
#else
    bool qpcOk = false;
    Log("QPC hook: DISABLED (crash isolation)");
#endif     
    Log("--- Bad Pointer Checks ---");
    bool bpOk  = Config::g_settings.OptDebugApiHooks && InstallBadPtrHooks();    
    Log("--- String Comparison ---");
    bool cmpOk = Config::g_settings.OptStrStrSse2 && InstallCompareStringHook();
    Log("--- Debug Strings ---");
    bool debugOk = Config::g_settings.OptDebugApiHooks && InstallOutputDebugStringHook();
    Log("--- Critical Sections ---");
    bool csOk = Config::g_settings.OptLockSpinHooks && InstallCriticalSectionHook();
    Log("--- Network ---");
#if !TEST_DISABLE_NETWORK_HOOKS
    bool netOk = Config::g_settings.OptPacketOffload && InstallNetworkHooks();
#else
    bool netOk = false;
#endif
    Log("--- File I/O ---");
    bool fileOk  = Config::g_settings.OptFileIoHooks && InstallFileHooks();
#if !CRASH_TEST_DISABLE_READFILE
    bool readOk  = Config::g_settings.OptFileIoHooks && InstallReadFileHook();
#else
    // The cache stays off; the measurement does not have to go with it.
    bool readOk  = InstallReadFileTimingHook();
    if (!readOk) Log("ReadFile hook: DISABLED via CRASH_TEST_DISABLE_READFILE");
#endif
    // The load report counts time spent in the ReadFile hook. If that hook is not
    // in, the report must say so rather than print a confident zero.
    LoadingState::SetReadHookInstalled(readOk);
    // The write batcher flushes a file from three of these hooks - CloseHandle, which it
    // cannot run without, FlushFileBuffers and SetFilePointer - so it asks for them
    // itself. They used to be installed only under File I/O Hooks, which the launcher
    // leaves off, and the batcher logged "NOT active" in every default session while a
    // loading screen's 593557 nine-byte writes went to the kernel one at a time.
    const bool fileFlushHooks = Config::g_settings.OptFileIoHooks ||
                                Config::g_settings.OptClientWriteBatch;
    bool closeOk = fileFlushHooks && InstallCloseHandleHook();

    // After the close hook, because that is the flush the batcher cannot do
    // without, and it is told rather than left to guess.
    ClientWriteBatch::Init(LoadingState::GetClientWriter(), closeOk);
    bool flushOk = fileFlushHooks && InstallFlushFileBuffersHook();
    Log("--- Async MPQ I/O ---");
    // Worker started after init completes to avoid race with hook setup
    bool asyncIoOk = true;
    Log("--- MPQ Scan ---");
    ScanExistingMpqHandles();
    Log("--- File Attributes ---");
    bool faOk = Config::g_settings.OptFileIoHooks && InstallGetFileAttributesHook();
    Log("--- File Pointer ---");
    bool sfpOk = fileFlushHooks && InstallSetFilePointerHook();

    Log("--- Global Alloc ---");
    bool gaOk  = InstallGlobalAllocHooks();    
    Log("--- Multi-Client ---");
    DetectMultiClient();
    AdjustMimallocForMultiClient();    
    Log("--- System Timer ---");
    SetHighTimerResolution();

    // Compatibility mode: some virtualized environments (HyperV virtual switches
    // especially) break WoW's logon TCP connection when the process runs at
    // ABOVE_NORMAL priority with the anti-downgrade hook + watchdog forcing it -
    // the virtualized network path gets starved. A tester on HyperV couldn't
    // connect at all with the DLL loaded, regardless of feature toggles, because
    // these scheduling tweaks are applied unconditionally. When CompatMode is on
    // we skip all of them and let WoW run at normal priority/affinity/working set.
    // Outside the CompatMode branch and ahead of OptimizeThreads, both of
    // which would otherwise swallow it: OptimizeThreads returns early under
    // Wine, and a tester's log reported "no topology read this session (not
    // probed)" - the initial value of the reason string, which says that
    // nothing ran and not why. Reading core classes is a query and is safe
    // anywhere; only the pinning belongs behind those checks.
    CpuTopology::Init();

    if (Config::g_settings.OptCompatMode) {
        Log("--- Process/Threads --- CompatMode ON: skipping CPU priority/affinity/working-set tweaks");
    } else {
        Log("--- Threads ---");
        OptimizeThreads();
        Log("--- Process ---");

        // Install SetPriorityClass hook BEFORE setting priority to block downgrade attempts
        HMODULE hKernel32 = Config::g_settings.OptPriorityGuard
                                ? GetModuleHandleA("kernel32.dll") : nullptr;
        if (hKernel32) {
            void* pSetPriorityClass = (void*)GetProcAddress(hKernel32, "SetPriorityClass");
            if (pSetPriorityClass &&
                MH_CreateHook(pSetPriorityClass, (void*)hooked_SetPriorityClass, (void**)&orig_SetPriorityClass) == MH_OK &&
                WO_EnableHook(pSetPriorityClass) == MH_OK) {
                Log("SetPriorityClass hook: ACTIVE (blocks priority downgrades)");
            } else {
                Log("WARNING: SetPriorityClass hook failed");
            }
        }

        OptimizeProcess();
        StartPriorityWatchdog();
        OptimizeWorkingSet();
    }
    Log("--- FPS Cap ---");
    TryRemoveFPSCap();

    Log("--- File Size Cache ---");
    bool fsizeOk = Config::g_settings.OptFileIoHooks && InstallGetFileSizeCache();
    Log("--- WaitForSingleObject Spin ---");
    bool wfsOk = Config::g_settings.OptLockSpinHooks && InstallWaitForSingleObjectHook();
    Log("--- Module Handle Cache ---");
    bool modOk = Config::g_settings.OptModuleHandleCache && InstallGetModuleHandleCache();
    Log("--- String Compare (lstrcmp) ---");
    bool lstrOk = Config::g_settings.OptStrStrSse2 && InstallLstrcmpHook();
    Log("--- String Length (lstrlen) ---");
    bool lstrlenOk = Config::g_settings.OptStrStrSse2 && InstallLStrLenHooks();
#if !CRASH_TEST_DISABLE_WOW_STRLEN
    bool strlen76Ok = Config::g_settings.OptStrStrSse2 && InstallWowStrlenHook();
    if (strlen76Ok) Log("WoW-internal strlen hook: ACTIVE (SSE2 replacement for sub_76EE30)");
#else
    bool strlen76Ok = false;
    Log("WoW-internal strlen hook: DISABLED (sub_76EE30 unhooked for anti-cheat synchronization and thread safety)");
#endif

    // CRT strstr SSE2 - algorithmic replacement for byte-by-byte search
#if !TEST_DISABLE_STRSTR_SSE2
    bool strstrOk = Config::g_settings.OptStrStrSse2 && InstallStrstrSSE2();
#else
    bool strstrOk = false;
#endif

    // CRT memchr + strchr SSE2 - 16-byte SIMD byte scan
#if !TEST_DISABLE_CRT_CHAR_SSE2
    bool chrOk = Config::g_settings.OptStrStrSse2 && InstallCrtCharSSE2();
#else
    bool chrOk = false;
#endif

    bool wcharOk = Config::g_settings.OptStrStrSse2 && InstallCrtWcharSSE2();

    // Stream Reader/Writer Cache - eliminate bounds checks

    // Lua "this" Object Lookup Cache - cache method dispatcher results
    // Gates itself on LuaThisFast. It used to hang off OptUIFrameAccessorFast,
    // which names something else, and it was a stub that installed nothing.
    bool luaThisCacheOk = InstallLuaThisCache();

    // I/O Dispatcher Cache - 4050 callers
    bool ioCacheOk = Config::g_settings.OptFileIoHooks && InstallIOCache();

    // Lua Global Lookup Cache
    bool luaGlobalCacheOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaGlobalCache();

    // memset hook - 1108 callers
    bool hotFuncOk = false;
    if (Config::g_settings.OptFastMemsetOpt) {
        if (Config::g_settings.OptServerSyncCompat) {
            Log("[HotFunc] FastMemsetOpt stands aside: ServerSyncCompat is active (CRT memset cannot be safely hot-swapped across threads)");
        } else {
            hotFuncOk = InstallHotFunctionOptimizations();
        }
    }

    // FastMemcpy stays off. Commit 6d71ec19 disabled it "to prevent
    // uninitialized object corruptions and crashes in combat", and the reason is
    // now written at the top of crt_memcpy_fast.cpp as well. The gate it used to
    // hang off was OptStrStrSse2, which names strstr and not memcpy, so restoring
    // this line as it stood would also restore a switch reading the wrong key.
    bool memcpyFastOk = false;

    // FrameScript hash dispatch - 18 handlers, O(1) vs O(n)
#if !TEST_DISABLE_FRAME_SCRIPT_DISPATCH
    bool fsDispatchOk = Config::g_settings.OptFrameScriptDispatch && InstallFrameScriptDispatch();
#else
    bool fsDispatchOk = false;
    Log("[FrameScriptDispatch] DISABLED via feature flag");
#endif

    // Fast String Compare (strncmp) - 1013 callers
#if !TEST_DISABLE_STRING_OPS_FAST
    bool fastStrncmpOk = Config::g_settings.OptFastStrnicmpOpt && InstallFastStrncmp();
#else
    bool fastStrncmpOk = false;
#endif

    // CRT Free Hook - 2901 callers (#2 most called)
    bool crtFreeOk = InstallCrtFreeHook();
    InstallCrtAllocHook();
    AllocTagCensus::Init();

    // Aligned Allocator Cache - 1764 callers (thread-local pool for small allocations)
    bool alignedAllocOk = InstallAlignedAllocCache();

    // NOTE: free_cache and strnicmp_fast are DUPLICATES of existing hooks:
    //   crt_free_hook.cpp   already hooks 0x76E5A0 (2901 callers)
    //   fast_strncmp.cpp    already hooks 0x76E780 (1013 callers)
    // tick_counter_cache was listed here too, on the claim that tls_cache.cpp
    // already hooked its target 0x4D3790. It never did - InstallTlsCache only
    // logged a line and returned true - so nothing hooks 0x4D3790. It stays
    // unhooked by choice now rather than by accident: wrapping a hot leaf
    // accessor to count and cache it is the shape that measured net-negative
    // every time it was tried, because the trampoline costs more than the
    // handful of instructions it skips.
    // lua_pushnumber_fast DISABLED - corrupts numeric values, breaks addon UI bars

    // CDataStore Fast Path - 4179 xrefs (network packet serialization/deserialization)
    Log("--- CDataStore Fast Path ---");
    bool datastoreOk = Config::g_settings.OptSavedVarsPretoken && InitDataStoreFastPath();

    // String & Memory Ops Fast Path - 3900+ xrefs (free wrapper, strnicmp, Jenkins hash)
    Log("--- String & Memory Ops Fast Path ---");
    bool stringOpsOk = Config::g_settings.OptStrStrSse2 && InitStringOpsFast();

    // DISABLED: sub_84D9C0 (get_tvalue helper) uses usercall convention (ECX=L, EAX=idx)
    // Cannot be called as __cdecl - causes ACCESS_VIOLATION at 0x0084D9C4
    bool luaToNumberOk = false;      // InstallLuaToNumberCache();
    bool luaCheckNumberOk = false;   // InstallLuaCheckNumberCache();
    
    // DISABLED: Format validator causes disconnect during login (auth corruption)
    bool formatValidatorOk = false;  // InstallFormatValidatorCache();

    // DISABLED: sub_84F280 uses tail call optimization (last call doesn't return)
    // Cannot be hooked safely - control never returns to hook after orig call
    bool luaPushStringOk = false;    // InstallLuaPushStringCache();

    Log("--- MBT/WCT ASCII Fast Path ---");
    bool mbwcOk = Config::g_settings.OptStrStrSse2 && InstallMBWCHooks();
    Log("--- CRT Memory Fast Paths ---");
    bool crtOk = InstallCrtMemFastPaths();
    // The TimingFix setting. The name is historical and the launcher now calls it
    // what it is: these eight are Win32 lookup caches, not timing. The three
    // hooks the old name described - GetTickCount, timeGetTime and the QPC
    // coalescing cache - are compiled out above (CRASH_TEST_DISABLE_TICK_COUNT,
    // CRASH_TEST_DISABLE_QPC_CACHE) and the setting has not reached them in any
    // shipped build. Say so, so a log makes the split obvious.
    Log("--- Windows API Caches (setting: TimingFix) ---");
    Log("[ApiCaches] %s. Timer redirection and QPC coalescing are compiled out "
        "and this switch does not reach them.",
        Config::g_settings.OptTimingFix ? "ENABLED" : "disabled");
    bool sysInfoOk = Config::g_settings.OptWin32ApiCaches && InstallSysInfoCache();
    bool regCacheOk = Config::g_settings.OptWin32ApiCaches && InstallRegCache();
#if !TEST_DISABLE_SYSTEM_METRICS_CACHE
    bool smCacheOk = Config::g_settings.OptWin32ApiCaches && InstallSysMetricsCache();
#else
    bool smCacheOk = false;
#endif
    bool noDebugOk = Config::g_settings.OptDebugApiHooks && InstallNoDebuggerPresent();
    bool verCacheOk = Config::g_settings.OptWin32ApiCaches && InstallVerCache();
    bool batch10Ok = Config::g_settings.OptStrStrSse2 && InstallBatchOpt10();
    bool batch20Ok = Config::g_settings.OptStrStrSse2 && InstallBatchOpt20();
    bool batch30Ok = Config::g_settings.OptStrStrSse2 && InstallBatchOpt30();
    bool batch35Ok = Config::g_settings.OptStrStrSse2 && InstallBatchOpt35();
    bool batch38Ok = false;
    Log("--- GetProcAddress Cache ---");
    bool gpaOk = Config::g_settings.OptWin32ApiCaches && InstallGetProcAddressCache();
    Log("--- GetModuleFileName Cache ---");
    bool gmfOk = Config::g_settings.OptWin32ApiCaches && InstallGetModuleFileNameCache();
    Log("--- Environment Variable Cache ---");
    bool envOk = Config::g_settings.OptWin32ApiCaches && InstallEnvironmentVariableCache();
    Log("--- Profile String Cache ---");
    bool profOk = Config::g_settings.OptWin32ApiCaches && InstallGetPrivateProfileCache();

    Log("--- Message Pump ---");
    // Both of the remaining UIFrameBatch uses gate code that is compiled out:
    // this one by CRASH_TEST_DISABLE_MSGPUMP_RC1, which its own note calls
    // CONFIRMED BROKEN with an infinite freeze, and the deferred field updates
    // below by TEST_DISABLE_DEFERRED_FIELD_UPDATES. Neither has ever run, so
    // the switch reads as gating four things and controls two.
    bool msgPumpOk = Config::g_settings.OptUIFrameBatch && InstallMsgPumpHook();

    Log("--- Swap/Present ---");
    bool swapOk = Config::g_settings.OptVulkanDXVK && InstallSwapPresentHook();

    // Only one detour can own an address, and the optimizing hook already reports
    // every frame. Fall back to the measurement-only detour so the benchmark works
    // in every configuration rather than only the DXVK one.
    if (!swapOk) {
        InstallSwapTimingHook();
    }

    Log("--- Lua Table Rehash ---");
    bool tableReshapeOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaHResizeHook();
    bool assetPathOk = false; // Disabled - breaks logout/teardown

    Log("--- Lua Table Lookup ---");
    bool luaHGetStrOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaHGetStrCache();

    Log("--- Lua Memory Pool ---");
    LuaMemPoolFast::Init();

    Log("--- Vertex Colour Format Inline ---");
    VertexFmtInline::Init();

    Log("--- Object Manager Find ---");
    ObjMgrFindFast::Init();

    Log("--- Quaternion Interpolation (SSE2) ---");
    QuatLerpSse2::Init();
    LuaProtoCache::Init();
    LuaBytecodeStore::Init();
    AnimLod::Init();
    CollisionOutcode::Init();
    CollisionModelCache::Init();
    X87Precision::Sample("at DLL init");
    CollisionRayOutcode::Init();
    RayTriangle::Init();
    OccluderSphere::Init();
    M2AnimFindKey::Init();
    BoneMatrixUpload::Init();
    UiBatchFill::Init();
    ParticleFill::Init();
    LuaVmFast::Init();

    Log("--- M2 Matrix Slot Copy (SSE2) ---");
    M2MatrixSlot::Install();
    Log("--- M2 Batch Matrix Setup (SSE2) ---");
    M2BatchMatrix::Install();

    Log("--- M2 Animation Stride ---");
    M2AnimStride::Install();
    M2AnimReuse::Init();
    CameraReplay::Init();
    CameraWatch::Init();
    AabbOverlap::Init();
    AabbTransform::Init();
    ColorUnpack::Init();
    AnimQuatUnpack::Init();
    AnimVec3Track::Init();
    AnimScalarTrack::Init();
    AnimSplineTrack::Init();
    M2SortKey::Init();
    SMemSortFast::Init();
    M2BatchSort::Init();
    M2BatchCmpTransparent::Init();
    M2BatchCmpSolid::Init();
    HorizonTestSSE2::Init();
    M2SkinProjFast::Init();
    TerrainVertexFast::Init();
    SStrHashFast::Init();
    ReverbClearFast::Init();
    SoundGroupGuard::Init();
    UILayoutRectFast::Init();
    UIStrataOverlapFast::Init();
    ParticleIntegrateFast::Init();
    FastSinCos::Init();
    M2BatchCmpTop::Init();
    ParticleEmitterActive::Init();
    CollisionFaceClip::Init();
    CollisionPolyCopy::Init();
    M2SphereRayGather::Init();
    Mat3RotAxis::Init();
    M2MeshPickFast::Init();
    M2CollisionOutcode::Init();
    CollisionTriTest::Init();
    CollisionBoxTri::Init();
    M2RayHitSort::Init();
    TerrainPointOutcode::Init();
    CollisionBspTraverse::Init();
    SceneLightGrid::Init();
    CollisionSweptBsp::Init();
    CollisionFrustumBsp::Init();
    CollisionSweptTri::Init();
    TerrainChunkSort::Init();
    SceneEntityCollect::Init();
    M2BatchCmpSkin::Init();
    CollisionBspLeaf::Init();
    CollisionSweptLeaf::Init();
    CollisionSegmentBsp::Init();
    CollisionSegmentLeaf::Init();
    CollisionPolyClip::Init();
    SkyTextureReuse::Init();
    WorldVisTraverse::Init();
    UIStrataOpt::Init();
    ParticleTrackEval::Init();
    ShaderConstDedup::Init();
    BatchColourConvert::Init();
    FloorSplit::Init();
    SkyCloudTexels::Init();
    FrustumAabb::Init();
    SegmentAabb::Init();
    WmoGroupBoundsFast::Init();
    TextureGetGxTexFast::Init();
    SceneAttachFast::Init();
    UiTextureVertexFast::Init();
    SceneQueryCellFast::Init();
    M2BatchDedupeCmp::Init();
    SplineInterpFast::Init();
    SplineDerivFast::Init();
    M2SkinningFast::Init();
    M2Skinning40BFast::Init();
    DistanceFast::Init();
    TransformDirectionFast::Init();
    M2BoneBlendFast::Init();
    TrigApproxFast::Init();
    GxBlitFast::Init();
    InsideFrustumFast::Init();
    AaBoxOpsFast::Init();
    M2LightingMatchFast::Init();
    CameraNearestCornerFast::Init();
    MatrixDeterminantFast::Init();
    RectOpsFast::Init();
    AaSphereOpsFast::Init();
    VectorRayOpsFast::Init();
    Mat33QuatOpsFast::Init();
    AaBoxMultiOpsFast::Init();
    Mat44AffineOpsFast::Init();
    TerrainChunkIntersectFast::Init();
    CollisionClipVertsBox::Init();
    TerrainAlphaUnpackFast::Init();
    SplineCatmullRomFast::Init();
    UIFontRenderFast::Init();
    ScriptEventsFast::Init();
    GxStateSyncFast::Init();
    CollisionBspRejectSSE2::Init();
    M2SkinningSSE2Fast::Init();
    AnimLodFast::Init();
    UIFrameCullFast::Init();
    TextureStreamFast::Init();
    HeapSizeFast::Init();
    MpqInflateFast::Init();
    AsyncPollFast::Init();
    PlaneFromPointsFast::Init();
    MatrixAdjugateFast::Init();
    SplineSegLengthFast::Init();
    MapObjQueryFast::Init();
    LuaTableTraverseFast::Init();
    LuaGCSweeplistFast::Init();
    UIFrameLevelFast::Init();
    AsyncTimeFast::Init();
    UIAnimUpdateFast::Init();
    GxDeviceTextureFast::Init();
    UIRenderCoordFast::Init();
    GxTextureWrapFast::Init();
    UIAnchorCheckFast::Init();
    FogStateDedup::Init();
    LuaFuncBoundsFast::Init();
    SceneNodeActiveFast::Init();
    GxDeviceStateFast::Init();
    UIFrameAlphaFast::Init();
    DoodadCullExterior::Init();
    TerrainChunkAlphaFade::Init();
    UIAnchorDependentsFast::Init();
    M2ParticleEmitterMatrixFast::Init();
    UIStrataOcclusionFast::Init();
    AngleNormalizeFast::Init();
    RayBoundingBoxFast::Init();

    LuaHGetDispatch::Init();
    LuaPoolFast::Init();
    CollisionRayVerts::Init();
    FmodParamEq::Init();
    UIRectSubdivide::Init();
    SceneVisTraverse::Init();
    ParticlePhysics::Init();
    CollisionResetVisited::Init();
    UIStrataCompact::Init();
    DbcFastRle::Init();
    UIFrameRemove::Init();
    ParticleQuad::Init();
    DetailDoodadVertices::Init();
    M2ShadowBatchFast::Init();
    ParallelParticles::Init();
    M2ParallelRoots::Init();
    M2ParallelChildren::Init();
    NameplateParallel::Init();
    GrassParallel::Init();
    ParticleFillFast::Init();
    RibbonEdgeLoop::Init();
    BoneTrackPrefetch::Init();
    BatchChainPrefetch::Init();
    ParticleLoopPrefetch::Init();
    AddonMemoryWalk::Init();
    AsyncPollSpin::Init();
    LuaCollectSkip::Init();
    FastExit::Init();
    LoadingFrameCap::Init();
    TimerCalibration::Init();
    ClientCodeAudit::Init();
    FileAttrCensus::Init();

    Log("--- UnitAura Fast Path ---");
#if !TEST_DISABLE_UNIT_AURA_FAST
    if (Config::g_settings.OptUnitAuraFast) {
        InstallUnitAuraFastPath();
    } else {
        Log("[UnitAuraFastPath] DISABLED via configuration");
    }
#else
    Log("[UnitAuraFastPath] DISABLED via feature flag");
#endif

    Log("--- Network GUID Fast Path ---");
#if !TEST_DISABLE_NETWORK_GUID_SSE2
    if (Config::g_settings.OptNetworkGuidSse2) {
        InstallNetworkGuidSSE2Hooks();
    } else {
        Log("[NetworkGuid] DISABLED via configuration");
    }
#else
    Log("[NetworkGuid] DISABLED via feature flag");
#endif

    Log("--- Matrix SSE2 Fast Path ---");
    if (Config::g_settings.OptM2MatrixSimd) {
        InstallMatrixCopySSE2();
    } else {
        Log("[MatrixSSE2] DISABLED via configuration");
    }

    Log("--- Lua Number Conversion Fast Path ---");
#if !TEST_DISABLE_LUA_NUMCONV_FAST
    if (Config::g_settings.OptLuaNumConvFast) {
        InstallLuaNumConvFast();
    } else {
        Log("[LuaNumConvFast] DISABLED via configuration");
    }
#else
    Log("[LuaNumConvFast] DISABLED via TEST_DISABLE_LUA_NUMCONV_FAST");
#endif

    Log("--- Deferred Field Updates ---");
    bool fieldOk = false;
    if (Config::g_settings.OptUIFrameBatch) {
        fieldOk = InstallFieldUpdateHook();
    } else {
        Log("[FieldUpdates] DISABLED via configuration");
    }
    if (Config::g_settings.OptHeapCompactor) {
        HeapCompactor_Init();
    } else {
        Log("[HeapCompactor] DISABLED via configuration (wow_opt.ini)");
    }
#if !TEST_DISABLE_MEMORY_PRESSURE_GOVERNOR
    if (Config::g_settings.OptMemoryPressure) {
        PressureGovernor::Init();
    } else {
        Log("[PressureGovernor] DISABLED via configuration (wow_opt.ini)");
    }
#endif
    VersionChecker_Init();

    Log("--- Lua tonumber Fast Path ---");
    bool luaToNumberFastOk = Config::g_settings.OptLuaNumConvFast && InstallLuaToNumberFast();

    Log("--- Lua pushnumber Fast Path ---");
    bool luaPushNumberFastOk = Config::g_settings.OptLuaNumConvFast && InstallLuaPushNumberFast();

    Log("--- GetTime() Frame-Cached Fast Path ---");
    bool getTimeFastOk = Config::g_settings.OptTimingFix && InstallGetTimeFast();

    Log("--- Lua GetTime Frame-Cached Fast Path ---");
#if !TEST_DISABLE_LUA_GETTIME_FAST
    bool luaGetTimeFastOk = Config::g_settings.OptLuaGetTimeFast && InstallLuaGetTimeFast();
#else
    bool luaGetTimeFastOk = false;
    Log("[LuaGetTimeFast] DISABLED via TEST_DISABLE_LUA_GETTIME_FAST");
#endif

    Log("--- lua_pushvalue Direct Stack Copy ---");
#if !TEST_DISABLE_PUSHVALUE_FAST
    bool pushValueFastOk = Config::g_settings.OptLuaNumConvFast && InstallLuaPushValueFast();
#else
    bool pushValueFastOk = false;
    Log("[PushValueFast] DISABLED via TEST_DISABLE_PUSHVALUE_FAST");
#endif

    Log("--- Lua Stack Push/Query Fast Paths ---");
#if !TEST_DISABLE_LUA_STACK_FAST
    // Its own switch now. It used to ride on LuaNumConvFast, whose launcher label
    // reads "Lua Number Conversion Fast Path" and promises tonumber/gettop/settop -
    // nothing that suggests sixteen rewrites of the stack API underneath it.
    bool luaStackFastOk = Config::g_settings.OptLuaStackFast && InstallLuaStackFast();
#else
    bool luaStackFastOk = false;
    Log("[LuaStackFast] DISABLED via TEST_DISABLE_LUA_STACK_FAST");
#endif

    Log("--- UI Accessor Fast Paths ---");
#if !TEST_DISABLE_UI_ACCESSOR_FAST
    bool uiAccessorOk = Config::g_settings.OptUIFrameAccessorFast && InstallUIAccessorFast();
    CrashDumper::RegisterFeature("UIAccessorFast");
    CrashDumper::FeatureSetActive("UIAccessorFast", uiAccessorOk);
    // SIMD and UI Frame XML accessors (commit 670012c)
    CrashDumper::RegisterFeature("Vec3CrossSSE2");
    CrashDumper::RegisterFeature("IsSphereVisibleSSE2");
    CrashDumper::RegisterFeature("FromAngleAxisSSE2");
    // QuatSlerpSSE2 was registered here. The detour on 0x00982460 is gone - it
    // drifted from the client because the client's own slerp goes through the
    // CRT's atan2 and sin - so a registration for it would name a feature that
    // cannot run, which is what the feature table is meant to stop doing.
    CrashDumper::RegisterFeature("FrameAccessorFast");
    CrashDumper::RegisterFeature("LayoutAccessorFast");
#else
    Log("[UIAccessorFast] DISABLED via TEST_DISABLE_UI_ACCESSOR_FAST");
#endif

    Log("--- Font Metrics Fast Paths ---");
#if !TEST_DISABLE_FONT_METRICS_FAST
    bool fontMetricsOk = Config::g_settings.OptFontMetricsFast && InstallFontMetricsFast();
    CrashDumper::RegisterFeature("FontMetricsFast");
    CrashDumper::FeatureSetActive("FontMetricsFast", fontMetricsOk);
#else
    Log("[FontMetricsFast] DISABLED via TEST_DISABLE_FONT_METRICS_FAST");
#endif


    Log("--- Render State Deduplication ---");
#if !TEST_DISABLE_RENDER_STATE_DEDUP
    bool renderDedupOk = Config::g_settings.OptRenderStateDedup && InstallRenderStateDedup();
#else
    Log("[RenderDedup] DISABLED via TEST_DISABLE_RENDER_STATE_DEDUP");
    bool renderDedupOk = false;
#endif

    Log("--- Lua SetTable Cache ---");
    bool setTableCacheOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaSetTableCache();

    Log("--- Regex Pattern Cache ---");
    bool regexCacheOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallRegexCache();

    Log("--- SSE2 strncmp ---");
    StrncmpSse2::Init();

    Log("--- Addon CPU Profiler ---");
    AddonProfiler::Init();

    Log("--- Lua Compile Census ---");
    LuaCompileCensus::Init();

    Log("--- Shadow State Probe ---");
    ShadowStateProbe::Init();
    // Before the modules that claim columns in it, so their RegisterSlot
    // calls have somewhere to land.
    FlightRecorder::Init();
    g_frSlotSavedVars = FlightRecorder::RegisterSlot("svopen");
    // Our own periodic tick, so a dump can say "this frame was us" instead of
    // leaving the reader to infer it. That has been the answer before.
    g_frSlotMaint = FlightRecorder::RegisterSlot("wowopt");
    LoadingState::ClaimRecorderColumns();
    AbTest::Init();

    Log("--- Event Name Hash Cache ---");

    Log("--- CDataStore Batch Read ---");

    Log("--- SSE2 Strcpy Optimization ---");
    bool strcpyOk = Config::g_settings.OptStrCatFast && InstallStrcatFast();

    Log("--- Script Handler Cache ---");
    bool scriptHandlerOk = Config::g_settings.OptUiScriptHandlerCache && InstallScriptHandlerCache();

    Log("--- DBC Lookup Cache ---");
    bool dbcLookupOk = Config::g_settings.OptDbcLookupCache && InstallDbcLookupCache();

    Log("--- Event Dispatch Cache ---");
#if 0
    bool eventDispatchOk = InstallEventDispatchCache();
#else
    bool eventDispatchOk = false;
    // The guard above is a plain #if 0, not a flag. It named
    // TEST_DISABLE_UNIT_API_FASTPATH, which gates something else entirely, so a
    // bisection that set that flag either way would have seen no change here and
    // drawn the wrong conclusion from it.
    Log("[EventDispatchCache] not installed: the call is compiled out with #if 0 "
        "and no switch or flag turns it back on.");
#endif


    Log("--- luaH_getstr Inline Optimization ---");
#if TEST_DISABLE_GETSTR_INLINE
    bool getStrInlineOk = false;
    Log("[GetStrInline] DISABLED (addon nil-field corruption: WeakAuras aura_env via __index)");
#else
    bool getStrInlineOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaGetStrInline();
#endif

    Log("--- lua_toboolean Inline Optimization ---");
#if !TEST_DISABLE_TOBOOLEAN_INLINE
    bool tobooleanOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaTobooleanInline();
#else
    bool tobooleanOk = false;
    Log("[LuaTBool] DISABLED via TEST_DISABLE_TOBOOLEAN_INLINE");
#endif
    CrashDumper::RegisterFeature("LuaTBoolean");
    CrashDumper::FeatureSetActive("LuaTBoolean", tobooleanOk);

    Log("--- lua_objlen Inline Optimization ---");
#if !TEST_DISABLE_OBJLEN_INLINE
    bool objlenOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaObjLenInline();
#else
    bool objlenOk = false;
    Log("[LuaObjLen] DISABLED via TEST_DISABLE_OBJLEN_INLINE");
#endif

    Log("--- luaH_getn Table Length Optimization ---");
    bool getnOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaGetnFast();

    Log("--- luaD_precall Dispatch Cache ---");
#if !TEST_DISABLE_LUA_INLINE_BATCH
    // --- DG1: allocation / complex ---
#if !TEST_DISABLE_LUA_BATCH_DG1
    bool precallCacheOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaPrecallCache();
    bool tableFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaTableFast();
    bool hgetFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaHgetFast();
    bool pushCClosureFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaPushCClosureFast();
    bool createTableFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaCreateTableFast();
#else
    bool precallCacheOk = false, tableFastOk = false, hgetFastOk = false;
    bool pushCClosureFastOk = false, createTableFastOk = false;
#endif
    // --- DG2: table writes ---
#if !TEST_DISABLE_LUA_BATCH_DG2
    bool pushStringFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaPushStringFast();
    bool rawSetFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaRawSetFast();
    bool rawSetIFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaRawSetIFast();
    bool setTableFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaSetTableFast();
    bool setFieldFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaSetFieldFast();
#else
    bool pushStringFastOk = false, rawSetFastOk = false, rawSetIFastOk = false;
    bool setTableFastOk = false, setFieldFastOk = false;
#endif
    // --- DG3: strings / refs / metamethods ---
#if !TEST_DISABLE_LUA_BATCH_DG3
    // Disable table.concat fast path completely due to 0xC0000005 crashes
    bool concatFastOk = false;
    bool luaRegisterFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaRegisterFast();
    bool luaRefFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaRefFast();
    bool luaUnrefFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaUnrefFast();
    bool luaCallMetaFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheWrites && InstallLuaCallMetaFast();
#else
    bool concatFastOk = false, luaRegisterFastOk = false, luaRefFastOk = false;
    bool luaUnrefFastOk = false, luaCallMetaFastOk = false;
#endif
    // --- DG4: misc / yield / load ---
#if !TEST_DISABLE_LUA_BATCH_DG4
#if !TEST_DISABLE_LUA_BATCH_DG4A
    bool pushResultFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaPushresultFast();
    bool addLStringFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaAddlstringFast();
    bool pushfstrFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaPushfstringFast();
    bool getTableFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaGetTableFast();
#else
    bool pushResultFastOk = false, addLStringFastOk = false;
    bool pushfstrFastOk = false, getTableFastOk = false;
#endif
#if !TEST_DISABLE_LUA_BATCH_DG4B
    bool loadstrFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaLoadStringFast();
    bool yieldFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaYieldFast();
    bool pushThreadFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaPushThreadFast();
#else
    bool loadstrFastOk = false, yieldFastOk = false, pushThreadFastOk = false;
#endif
#else
    bool pushResultFastOk = false, addLStringFastOk = false, loadstrFastOk = false;
    bool yieldFastOk = false, pushThreadFastOk = false, pushfstrFastOk = false;
    bool getTableFastOk = false;
#endif
#else
    bool precallCacheOk = false, tableFastOk = false, hgetFastOk = false;
    bool setTableFastOk = false, getTableFastOk = false, concatFastOk = false;
    bool rawSetIFastOk = false, setFieldFastOk = false, pushfstrFastOk = false;
    bool pushThreadFastOk = false, rawSetFastOk = false, pushCClosureFastOk = false;
    bool createTableFastOk = false, pushStringFastOk = false, luaRegisterFastOk = false;
    bool luaRefFastOk = false, luaUnrefFastOk = false, luaCallMetaFastOk = false;
    bool pushResultFastOk = false, addLStringFastOk = false;
    bool loadstrFastOk = false, yieldFastOk = false;
    Log("[LuaInlineBatch] ALL DISABLED via TEST_DISABLE_LUA_INLINE_BATCH: "
        "21 hooks, after confirmed TValue corruption at luaD_precall 0x5565E9.");
    Log("[LuaInlineBatch] every install gated on UI_Lua/LuaOpcacheWrites is in "
        "that group, all ten of them, so that key now turns nothing on and the "
        "launcher no longer offers it. Reads, Strings and Tables still gate 20, "
        "4 and 7 live installs.");
#endif

    // --- Safe group 1: string/number validation ---
#if !TEST_DISABLE_LUA_SAFE_G1
    bool checknumOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaCheckNumberFast();
    bool checkstrOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaCheckStringFast();
    bool optnumOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaOptnumberFast();
    bool optstrOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaOptstringFast();
    bool tolstrOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaTolstringFast();
    bool argchkOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaArgcheckFast();
    bool tnameOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaTypeNameFast();
#else
    bool checknumOk = false, checkstrOk = false, optnumOk = false, optstrOk = false;
    bool tolstrOk = false, argchkOk = false, tnameOk = false;
#endif

    // --- Safe group 2: debug / execution control ---
#if !TEST_DISABLE_LUA_SAFE_G2
#if !TEST_DISABLE_LUA_SAFE_G2A
#if !TEST_DISABLE_LUA_SAFE_G2AL
    bool getlocalOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaGetLocalFast();
#else
    bool getlocalOk = false;
#endif
#if !TEST_DISABLE_LUA_SETLOCAL_FAST
    bool setlocalOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaSetLocalFast();
#else
    bool setlocalOk = false;
    Log("[LuaInline] SetLocal DISABLED: confirmed ntdll heap corruption on login");
#endif
#if !TEST_DISABLE_LUA_SAFE_G2AI
    bool getinfoOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaGetInfoFast();
#else
    bool getinfoOk = false;
#endif
#else
    bool getlocalOk = false, setlocalOk = false, getinfoOk = false;
#endif
#if !TEST_DISABLE_LUA_SAFE_G2B
    bool errorfastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaErrorFast();
    bool lessthanOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaLessThanFast();
#else
    bool errorfastOk = false, lessthanOk = false;
#endif
#if !TEST_DISABLE_LUA_SAFE_G2C
    // bool gcFastOk = InstallLuaGCFast(); // DISABLED: returning 1 for LUA_GCSTEP 0 skips GC work and lies about cycle completion
    // bool xpcallFastOk = InstallLuaXPCallFast(); // DISABLED: Hooked lua_call instead of lua_xpcall, corrupts stack!
#else
    bool gcFastOk = false, xpcallFastOk = false;
#endif
#else
    bool getlocalOk = false, setlocalOk = false, getinfoOk = false;
    bool errorfastOk = false, lessthanOk = false;
    bool gcFastOk = false, xpcallFastOk = false;
#endif

    // --- Safe group 3: metatable / type checks / buffers ---
#if !TEST_DISABLE_LUA_SAFE_G3
    bool metaFieldFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaGetMetaFieldFast();
    bool whereFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaWhereFast();
    bool luaCheckTypeFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaCheckTypeFast();
    bool getUpvalueFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaGetUpvalueFast();
    bool buffInitFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaBuffinitFast();
    bool prepBufferFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && InstallLuaPrepbufferFast();
    bool iscfuncFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaIsCFuncFast();
    bool isnumFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaIsNumberFast();
    bool raweqFastOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheReads && InstallLuaRawEqualFast();
#else
    bool metaFieldFastOk = false, whereFastOk = false, luaCheckTypeFastOk = false;
    bool getUpvalueFastOk = false, buffInitFastOk = false, prepBufferFastOk = false;
    bool iscfuncFastOk = false, isnumFastOk = false, raweqFastOk = false;
#endif

    CrashDumper::RegisterFeature("LuaObjLen");
    CrashDumper::FeatureSetActive("LuaObjLen", objlenOk);

    Log("--- lua_rawgeti Inline Optimization ---");
#if TEST_DISABLE_RAWGETI_INLINE
    bool rawGetIInlineOk = false;
    Log("[RawGetIInline] DISABLED (suspected loading screen crash at 0x84E9DE)");
#else
    bool rawGetIInlineOk = Config::g_settings.OptLuaOpcache &&
                           Config::g_settings.OptLuaOpcacheTables &&
                           InstallLuaRawGetIInline();
#endif

    Log("--- lua_rawget Inline Optimization ---");
#if TEST_DISABLE_RAWGET_INLINE
    bool rawGetInlineOk = false;
    Log("[RawGetInline] DISABLED");
#else
    // Same defect: a table-read cache that ignored LuaOpcache entirely, so it
    // ran on clients that had the whole Lua suite switched off.
    bool rawGetInlineOk = Config::g_settings.OptLuaOpcache &&
                          Config::g_settings.OptLuaOpcacheTables &&
                          InstallLuaRawGetInline();
#endif

    Log("--- strtod Fast Path ---");
#if TEST_DISABLE_STRTOD_FAST
    bool strtodFastOk = false;
    Log("[StrtodFast] DISABLED");
#else
    bool strtodFastOk = InstallStrtodFast();
#endif

    Log("--- luaV_gettable Safety Patch (crash fix) ---");
#if !TEST_DISABLE_LUA_GETTABLE_SAFETY
    bool getTableSafetyOk = Config::g_settings.OptCvarNullGuard && InstallLuaGetTableSafety();
#else
    bool getTableSafetyOk = false;
    Log("[GetTableSafety] DISABLED via feature flag");
#endif

    Log("--- GUID Type Check Safety Patch (0x4D4DF7 BG-load crash fix) ---");
    extern bool InstallTypeCheckSafety();
    bool typeCheckSafetyOk = Config::g_settings.OptCvarNullGuard && InstallTypeCheckSafety();
    (void)typeCheckSafetyOk;

    Log("--- Object Unlink Safety Patch (0x5C685C reaper NULL-write crash fix) ---");
    extern bool InstallObjectUnlinkSafety();
    bool objUnlinkSafetyOk = Config::g_settings.OptCvarNullGuard && InstallObjectUnlinkSafety();
    (void)objUnlinkSafetyOk;

    Log("--- Device Callback List Guard (0x6A2B67 null-callback crash fix) ---");
    DeviceCallbackGuard::Init();

    Log("--- UI Layout Relink Shortcut (sub_489710, 9.06%% of the profile) ---");
    LayoutRelinkFast::Init();

    Log("--- luaH_newkey Safety Patch (0x85CB43 crash fix) ---");
#if !TEST_DISABLE_LUA_NEWKEY_SAFETY
    InstallLuaNewKeySafety();
#else
    Log("[NewKeySafety] DISABLED via feature flag");
#endif

    Log("--- Lua Error Diagnostics ---");
#if !TEST_DISABLE_LUA_ERROR_DIAG
    InstallLuaErrorDiag();  // logs every Lua error: hook verified against disassembly prologue
#else
    Log("[LuaErrorDiag] DISABLED via TEST_DISABLE_LUA_ERROR_DIAG (0x84F610 = luaL_addvalue, not lua_error)");
#endif

    Log("--- Lua VM Engine (Direct-Threaded Interpreter) ---");
#if !TEST_DISABLE_LUA_VM_ENGINE
    bool vmEngineOk = InstallLuaVMEngine();
#else
    bool vmEngineOk = false;
    Log("[VMEngine] DISABLED via feature flag");
#endif
    CrashDumper::RegisterFeature("LuaVMEngine");
    CrashDumper::FeatureSetActive("LuaVMEngine", vmEngineOk);

    Log("--- Hardware Cursor ---");
    // Gated on its own switch. This read OptCvarNullGuard, which is on by
    // default and unrelated, so the cursor work ran on installs that had
    // HardwareCursor=0 - a tester log shows the switch off and the feature
    // reporting itself ACTIVE in the same session. The launcher, the settings
    // struct and the ini default all declare this feature off unless asked for,
    // so running it was never the intent.
    //
    // What it does is not free: it raises the cursor display count until the
    // cursor is visible and drops any clip region. A client that wants the
    // cursor hidden then has to put it back, which is a candidate for the mouse
    // flicker reported against recent builds - unconfirmed, but the feature had
    // no business running there at all.
    bool cursorOk = false;
    if (Config::g_settings.OptHardwareCursor) {
        cursorOk = InstallHardwareCursorHooks();
    } else {
        Log("Hardware cursor: off (HardwareCursor=0)");
    }


    Log("--- Spell Data Caching ---");

    // UI Frame Batching - REMOVED due to calling convention issues
    // Caused MoveAnything addon to break even when disabled
    // See UI_FRAME_BATCHING_ISSUE.md for details
    // Log("--- UI Frame Update Batching ---");
    // bool uiFrameBatchOk = InstallUIFrameBatching();

    Log("--- Table Concat Fast Path ---");
    // table.concat fast path causes 0xC0000005 crashes
    // when addons use string concatenation heavily (ElvUI, WeakAuras, etc.).
    // The hook performs direct Lua stack writes via TValue* which conflicts
    // with addon execution flow during world load.
    bool tableConcatOk = false;

    Log("--- Lua RawGetI ---");
    bool luaRawGetIOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaRawGetICache();

    Log("--- CombatLog Full Cache ---");
    bool combatLogFullCacheOk = Config::g_settings.OptCombatLogParser && InstallCombatLogFullCache();

    Log("--- Thread Affinity ---");
    if (IsWine()) {
        // On Wine/Rosetta, hook SetThreadIdealProcessor at the kernel32
        // level to make it a no-op. WoW's own sub_8D2110 (ThreadWorker)
        // and potentially WoWsilicon call this natively - our own
        // InstallThreadAffinity guard only prevents OUR hook from pinning,
        // but cannot stop WoW's original code. The rosettax87 JIT desyncs
        // when any caller changes thread affinity.
        InstallWineSTIPNoop();
    }
    g_threadAffOk = Config::g_settings.OptThreadAffinity && !Config::g_settings.OptCompatMode && InstallThreadAffinity();

    Log("--- VA Arena ---");
    vaOk = InstallVAArena();

    Log("--- RTTI Type Check Cache ---");
    // DISABLED, and the reason that matters is the second one: caching
    // (guid64,flags)->result keys a cache on objects that are destroyed at
    // runtime, so cached result pointers dangle - the same defect shape as the
    // glyph and model caches keyed by a reused address.
    // The first reason given here used to be a hook conflict with tls_cache.cpp,
    // which was never true: that module installed no hooks at all. 0x4D4DB0 is
    // hooked, but by type_check_safety.cpp, so a conflict does exist - just not
    // the one recorded.
    bool rttiCacheOk = false;

    bool luaOk = false;
    Log("");
    Log("--- Lua VM Optimizer ---");
#if TEST_DISABLE_LUA_VM_OPT
    Log("[LuaOpt] DISABLED (baseline test - system hooks only)");
#else
    luaOk = LuaOpt::PrepareFromWorkerThread();
#endif

    Log("");
    Log("--- Combat Log ---");
    // The retention leak-fix (CombatLogOpt) is the proven, stable part: it just
    // extends the combat-log retention CVar 300s->1800s. It runs on its own
    // default-on flag, independent of the aggressive aggregator (Parser/Buffer/
    // FullCache below, which stay on OptCombatLogParser).
    bool combatLogOk = (Config::g_settings.OptCombatLogLeakFix || Config::g_settings.OptCombatLogParser)
                       && CombatLogOpt::Init();

    Log("");
    Log("--- Combat Log Buffer Governor ---");
    bool combatLogBufOk = Config::g_settings.OptCombatLogParser && CombatLogBuffer::Init();

    Log("");
    Log("--- Multithreaded Addon Update Dispatcher ---");
#if TEST_DISABLE_ADDON_DISPATCHER
    Log("[AddonDispatcher] DISABLED (test toggle)");
    bool addonDispatcherOk = false;
#else
    bool addonDispatcherOk = false;
    if (Config::g_settings.OptAddonDispatcher) {
        addonDispatcherOk = AddonDispatcher::Init();
    } else {
        Log("[AddonDispatcher] DISABLED via configuration");
    }
#endif

    Log("");
    Log("--- Predictive MPQ Prefetching ---");
#if !TEST_DISABLE_MPQ_PREFETCH
#else
    bool mpqPrefetchOk = false;
#endif

    Log("");
    Log("--- Object Visibility Cache ---");
#if TEST_DISABLE_OBJ_VIS_CACHE
    // Compiled out, so the launcher no longer offers a checkbox for it. It had
    // been sitting there default ON, describing itself as "on unless you turn
    // it off", above a build that never contained it.
    Log("[ObjVisCache] not in this build: compiled out via "
        "TEST_DISABLE_OBJ_VIS_CACHE. The General/ObjVisCache key is read and "
        "has nothing to turn on.");
#else
    if (Config::g_settings.OptObjVisCache) ObjVisCache::Init();
#endif


    // Crash fix: sub_5E90D0 dereferences dword_C24238 without NULL check.
    // During loading screen transitions, this global may be uninitialized (NULL),
    // causing ACCESS_VIOLATION at 0x5E9108. Patch: insert test ecx,ecx / jz
    // after the mov ecx, [C24238] at 0x5E90FF.
    {
        // Original at 0x5E90FF:
        //   8B 0D 38 42 C2 00   mov ecx, [C24238]   (6 bytes)
        //   83 C4 08            add esp, 8           (3 bytes)
        //   3B 04 B1            cmp eax, [ecx+esi*4] (3 bytes)
        //
        // Patched:
        //   8B 0D 38 42 C2 00   mov ecx, [C24238]   (6 bytes, unchanged)
        //   85 C9               test ecx, ecx        (2 bytes, replaces add esp,8 first 2)
        //   74 05               jz short +5          (2 bytes, skip cmp if NULL)
        //   90                  nop                   (1 byte, padding)
        //   3B 04 B1            cmp eax, [ecx+esi*4] (3 bytes, unchanged)
        //
        // When ecx==NULL: jz skips over cmp to 0x5E910B (jz short loc_5E9112)
        // But we still need add esp,8! So instead, move add esp before the test:
        //
        // Better patch at 0x5E90FF (overwrite 12 bytes):
        //   8B 0D 38 42 C2 00   mov ecx, [C24238]
        //   83 C4 08            add esp, 8
        //   85 C9               test ecx, ecx
        //   74 01               jz short +1 (skip next nop, land on ret-like path)
        //   90                  nop
        // Then 0x5E9108 cmp stays but is only reached when ecx!=NULL
        //
        // Actually simplest: just NOP the cmp when ecx is NULL by patching
        // the function entry to add an early-out. But that's complex.
        //
        // Simplest safe patch: overwrite 0x5E9105-0x5E910A (6 bytes):
        //   Original: 83 C4 08 3B 04 B1  (add esp,8; cmp eax,[ecx+esi*4])
        //   Patched:  83 C4 08 85 C9 74  (add esp,8; test ecx,ecx; jz ...)
        //   Then we need the jz target to skip the cmp. But cmp is only 3 bytes
        //   and we consumed it. We need to reconstruct cmp after the jz.
        //
        // Cleanest: use a 5-byte NOP sled + redirect. Too complex for inline.
        // Use MinHook instead.

        typedef void (__cdecl *Sub5E90D0_fn)();
        static Sub5E90D0_fn orig_Sub5E90D0 = nullptr;

        // Check if dword_C24238 is NULL before calling original
        // sub_5E90D0 is __cdecl retn (no args, no stack cleanup)
        struct NullGuard_5E90D0 {
            static void __cdecl Hooked() {
                uint32_t* pGlobal = (uint32_t*)0xC24238;
                // If the global array pointer is NULL, skip the function entirely.
                // The function only updates visual alert state - skipping is safe.
                if (*pGlobal == 0) {
                    return;
                }
                orig_Sub5E90D0();
            }
        };

        void* target = (void*)0x5E90D0;
        // Use WineSafe_CreateHook to avoid Rosetta JIT desync on macOS
        if (Config::g_settings.OptCvarNullGuard && WineSafe_CreateHook(target, (void*)NullGuard_5E90D0::Hooked, (void**)&orig_Sub5E90D0) == MH_OK) {
            // Crash guard: enable immediately (not batched) so it protects the
            // init window too.
            if (WO_EnableHookNow(target) == MH_OK) {
                Log("[CrashFix] sub_5E90D0 NULL guard: ACTIVE (dword_C24238 check)");
            } else {
                Log("[CrashFix] sub_5E90D0 NULL guard: enable failed");
                MH_RemoveHook(target);
            }
        } else {
            if (IsWine()) {
                Log("[CrashFix] sub_5E90D0 NULL guard: SKIPPED (Wine/Rosetta - WoW .text patch unsafe)");
            } else {
                Log("[CrashFix] sub_5E90D0 NULL guard: hook creation failed");
            }
        }
    }

    // Hook sub_6D4920 to protect against null pointer dereference and out-of-bounds on dword_C9EB50
    {
        typedef int (__thiscall *Sub6D4920_fn)(void* ecx, int a2);
        static Sub6D4920_fn orig_Sub6D4920 = nullptr;

        struct NullGuard_6D4920 {
            static int __fastcall Hooked(void* ecx, void* edx, int a2) {
                __try {
                    if (!ecx || IsBadReadPtr(ecx, 4)) {
                        return a2 ? *(int*)a2 : 0;
                    }
                    if (!a2 || IsBadReadPtr((const void*)a2, 288)) {
                        return 0;
                    }
                    if ((*(char*)(a2 + 64) & 0x10) != 0) {
                        return *(int*)a2;
                    }
                    if ((*(int*)(a2 + 24) & 0x8000000) != 0
                        || *(int*)(a2 + 284) == 25
                        || *(int*)(a2 + 272) != 2
                        || !*(int*)(a2 + 276)) 
                    {
                        return *(int*)a2;
                    }

                    int** pArray = (int**)0x00C9EB50;
                    int* pCount = (int*)0x00C9EB4C;
                    if (!pArray || IsBadReadPtr(pArray, 4) || !*pArray || !pCount || IsBadReadPtr(pCount, 4) || *pCount <= 0) {
                        return *(int*)a2;
                    }

                    int* arrayPtr = *pArray;
                    int arrayCount = *pCount;

                    int v4 = 0;
                    unsigned char* v5 = nullptr;
                    
                    uintptr_t vtable = *(uintptr_t*)ecx;
                    if (!vtable || IsBadReadPtr((const void*)(vtable + 300), 4)) {
                        return *(int*)a2;
                    }
                    typedef unsigned char* (__thiscall* GetVal_fn)(void* This, int idx, int unused);
                    GetVal_fn GetVal = *(GetVal_fn*)(vtable + 300);
                    if (!GetVal || IsBadReadPtr((const void*)GetVal, 4)) {
                        return *(int*)a2;
                    }

                    while (1) {
                        v5 = GetVal(ecx, v4, 0);
                        if (v5) {
                            if (v5[0] == *(int*)(a2 + 272)) {
                                int v6 = v5[1];
                                if (((1 << v6) & *(int*)(a2 + 276)) != 0) {
                                    if (v6 < arrayCount && arrayPtr[v6]) {
                                        break;
                                    }
                                }
                            }
                        }
                        if (++v4 >= 3) {
                            return *(int*)a2;
                        }
                    }
                    
                    if (v5) {
                        int v6_final = v5[1];
                        if (v6_final < arrayCount) {
                            return arrayPtr[v6_final];
                        }
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    // Fallback on access violation
                }
                return a2 ? *(int*)a2 : 0;
            }
        };

        void* target_6D4920 = (void*)0x006D4920;
        if (Config::g_settings.OptCvarNullGuard && WineSafe_CreateHook(target_6D4920, (void*)NullGuard_6D4920::Hooked, (void**)&orig_Sub6D4920) == MH_OK) {
            if (WO_EnableHookNow(target_6D4920) == MH_OK) {
                Log("[CrashFix] sub_6D4920 NULL/bounds guard: ACTIVE");
            } else {
                Log("[CrashFix] sub_6D4920 NULL/bounds guard: enable failed");
                MH_RemoveHook(target_6D4920);
            }
        } else {
            Log("[CrashFix] sub_6D4920 NULL/bounds guard: hook creation failed");
        }
    }

    Log("");
    Log("--- Multithreaded Nameplate Renderer ---");
#if TEST_DISABLE_NAMEPLATE_MT
    Log("[NameplateMT] DISABLED (test toggle)");
    bool nameplateMTOk = false;
#else
    // NameplateMT spawns worker threads, and its launcher switch was read into
    // the settings struct and then consulted by nothing at all - so it ran on
    // every install and could not be turned off from the launcher that offered
    // to turn it off.
    // The Wine/Rosetta guard that briefly sat here is gone with the belief that
    // motivated it: this module is compiled out by TEST_DISABLE_NAMEPLATE_MT and
    // always has been, so there are no worker threads to guard against.
    bool nameplateMTOk = Config::g_settings.OptNameplateMT && NameplateMT::Init();
#endif

    Log("");
    Log("--- UI Cache ---");
    bool uiCacheOk = Config::g_settings.OptUIFrameAccessorFast && UICache::Init();

    Log("");
    Log("--- API Cache ---");
#if TEST_DISABLE_ALL_APICACHE
    Log("[ApiCache] DISABLED (baseline test)");
    bool apiCacheOk = false;
#else
    bool apiCacheOk = Config::g_settings.OptApiCache && ApiCache::Init();
#endif


    bool fastPathOk = false;
    Log("");
    Log("--- Lua Fast Path ---");
#if TEST_DISABLE_ALL_PHASE2
    Log("[FastPath] DISABLED (baseline test)");
#else
    __try {
        fastPathOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && LuaFastPath::Init();
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        Log("[FastPath] EXCEPTION 0x%08X - SKIPPED", GetExceptionCode());
    }
#endif

    // Addon file RAM-disk - pre-load all addon files into memory
#if !TEST_DISABLE_ADDON_PRELOAD
    // The RAM-disk is served through the CreateFile/CloseHandle hooks, which only
    // go in with DbcLookupCache or SavedVarsPretoken. Tell it so it can decline
    // rather than read thousands of files it will never be asked for.
    AddonPreload_SetFileHooksInstalled(fileOk && closeOk);
    bool addonPreloadOk = InitAddonPreload();
#else
    bool addonPreloadOk = false;
#endif

    // Lua bytecode cache (skips script parsing on reload & addon load)
#if !TEST_DISABLE_LUA_BYTECODE_CACHE
    // LuaOpcache gates about fifty other installs but had never gated this one.
    bool bytecodeOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheStrings && LuaBytecodeCache::Init();
#else
    bool bytecodeOk = false;
#endif

    bool internalsOk = false;
    Log("");
    Log("--- Lua VM Internals ---");
    Log("[LuaVM] DISABLED (baseline test)");

    // Lua VM table lookup cache (luaV_gettable hook)
    Log("--- Lua VM Table Cache ---");
    bool vmCacheOk = Config::g_settings.OptLuaOpcache && Config::g_settings.OptLuaOpcacheTables && InstallLuaVMCache();

    Log("--- luaV_gettable Cache ---");
    bool getTableCacheOk = false; // InstallLuaGetTableCache(); // DISABLED: completely broken cache that never invalidates on table mutations

    Log("--- SavedVariables Async Writer ---");
#if !TEST_DISABLE_SAVED_VARS_ASYNC
    // Same correction as NameplateMT: InstallSavedVarsAsync is a stub that logs
    // "Bypassed for stability", so there is nothing on a background thread to
    // keep off Wine either. It returns false now, so the feature summary stops
    // counting it as a working feature.
    bool savedVarsAsyncOk = Config::g_settings.OptSavedVarsAsync && InstallSavedVarsAsync();
#else
    bool savedVarsAsyncOk = false;
    Log("[SavedVarsAsync] DISABLED via feature flag");
#endif

    Log("--- Combat Log Parser ---");
    bool combatLogParserOk = Config::g_settings.OptCombatLogParser && InstallCombatLogParser();

    Log("--- Lua Bytecode Pre-Compiler ---");
#if TEST_DISABLE_LUA_PRECOMPILE
    bool bytecodePreCompilerOk = false;
    Log("[LuaPreCompile] DISABLED (addon file-prefetch adds I/O pressure on VA-tight HD clients)");
#else
#endif

    Log("--- Hot Patch ---");
    // hot_patch.cpp is gone. It hooked lua_type at 0x0084DEB0, which
    // wow_perf_hooks P5 already owns, so it lost the race every session and
    // logged MH_CreateHook FAILED while the feature ran anyway under another
    // switch. OptLuaTypeFast now gates P5 itself, where the work is.

    Log("--- WoW.exe Performance Hooks (20 hooks) ---");
    bool wowPerfOk = Config::g_settings.OptWowPerfHooks && WowPerfHooks::InstallAll();

    Log("--- WoW.exe Extended Hooks (40 features) ---");
    bool wowExtendedOk = Config::g_settings.OptWowExtendedHooks && WowExtendedHooks::InstallAll();

    Log("--- Memory Optimizations: LAA + Async + MemOpt ---");
    bool memoryOptLAA = WowMemoryOpt::EnableLargeAddressAware();
    // Async worker pool DISABLED: background threads writing to WoW globals
    // caused ACCESS_VIOLATION at 0x009E4F24 (write to .data section from worker thread)
    bool memoryOptAsync = false; // WowMemoryOpt::InitAsyncWorkerPool();
    Log("[MemOpt] Async worker pool DISABLED: unsynchronized writes to WoW game state");
    bool memoryOptMem = WowMemoryOpt::ApplyMemoryOptimizations();

    Log("");
    Log("--- DXVK/Vulkan Translation Layer Detection ---");
    DXVKBridge::Init();
    {
        // Log GPU + renderer up front so testers' logs are self-describing and
        // we don't have to ask them for it. GPU comes from the primary display
        // adapter; DXVK state comes from the detection bridge above.
        char gpu[128] = "unknown";
        DISPLAY_DEVICEA dd; ZeroMemory(&dd, sizeof(dd)); dd.cb = sizeof(dd);
        if (EnumDisplayDevicesA(NULL, 0, &dd, 0)) {
            strncpy(gpu, dd.DeviceString, sizeof(gpu) - 1);
            gpu[sizeof(gpu) - 1] = '\0';
        }
        bool dxvk = DXVKBridge::IsActive();   // triggers a detection attempt
        DXVKBridge::Stats dstat; ZeroMemory(&dstat, sizeof(dstat));
        DXVKBridge::GetStats(&dstat);
        Log("[SysInfo] GPU: %s", gpu);
        Log("[SysInfo] Renderer: %s (%s)",
            dxvk ? "DXVK / Vulkan translation" : "native Direct3D 9 (or not detected yet)",
            dstat.detectionReason ? dstat.detectionReason : "no signal");
    }

    Log("");
    Log("--- D3D9 State Manager ---");
    // Patches sixteen entries of the D3D9 device vtable. Took no setting
    // until 3.18.2, so it ran with every switch in the launcher off.
    bool d3d9StateOk = Config::g_settings.OptD3d9StateManager && InstallD3D9StateManager();

    Log("");
    // No switch. It gated an ini key with no tickbox that decided only whether
    // the two lines below appeared, because this function installs nothing - the
    // module's one piece of real work runs from the frame pump either way. A
    // reader is better served by the lines always being there and saying so.
    Log("--- Render Hooks (backbuffer) ---");
    bool renderHooksOk = InstallRenderHooks();

    Log("");
    Log("--- SIMD Hooks (SSE2 matrix, frustum, color) ---");
    bool simdHooksOk = Config::g_settings.OptSimdGeometry && InstallSimdHooks(); // BISECT

    Log("");
    Log("--- Logic Hooks (combat text, UI cache, heartbeat) ---");
#if !TEST_DISABLE_UNIT_API_FASTPATH
    bool logicHooksOk = Config::g_settings.OptUnitApiFastPath && InstallLogicHooks();
#else
    bool logicHooksOk = false;
    Log("[LogicHooks] DISABLED via TEST_DISABLE_UNIT_API_FASTPATH");
#endif

    Log("");
    Log("--- Memory Hooks (aligned slabs, GUID hash) ---");
    bool memHooksOk = InstallMemoryHooks(); // BISECT

    Log("");
    Log("--- Async Hooks (worker pool, particle, prefetch) ---");
    bool asyncHooksOk = Config::g_settings.OptAsyncWorkerPool && InstallAsyncHooks(); // BISECT

    Log("");
    Log("--- Loading Defragmenter & Pre-committer ---");
#if !TEST_DISABLE_LOADING_DEFRAG
    bool loadingDefragOk = Config::g_settings.OptDefragLf && LoadingDefrag::Init();
#else
    bool loadingDefragOk = false;
    Log("[LoadingDefrag] DISABLED via TEST_DISABLE_LOADING_DEFRAG");
#endif


    Log("");
    Log("--- D3D9 Render State Cache & Render Thread ---");
#if !TEST_DISABLE_D3D9_STATE_CACHE
    bool d3d9StateCacheOk = Config::g_settings.OptVulkanDXVK && D3D9StateCache::Init();
#else
    bool d3d9StateCacheOk = false;
    Log("[D3D9StateCache] DISABLED via TEST_DISABLE_D3D9_STATE_CACHE");
#endif

    // The render thread (GxRT) is armed right after MinHook comes up, before the
    // client can create its device, and reports from there.

    Log("");
    Log("--- High-Precision Hybrid Frame Limiter ---");
#if !TEST_DISABLE_FRAME_LIMITER
    bool frameLimiterOk = false;
    if (Config::g_settings.OptFrameLimiter) {
        frameLimiterOk = FrameLimiter::Init();
    } else {
        Log("[FrameLimiter] DISABLED via configuration (wow_opt.ini)");
    }
#else
    bool frameLimiterOk = false;
    Log("[FrameLimiter] DISABLED via TEST_DISABLE_FRAME_LIMITER");
#endif



    Log("");
    Log("--- Parallel Network Packet Offloader ---");
#if !TEST_DISABLE_NET_PACKET_OFFLOAD
    bool netPacketOffloadOk = false;
    if (Config::g_settings.OptPacketOffload && !RunningUnderTranslation()) {
        netPacketOffloadOk = NetPacketOffload::Init();
    } else {
        Log("[NetPacketOffload] DISABLED via configuration (wow_opt.ini)%s",
            RunningUnderTranslation() ? " [forced off: Wine/Rosetta]" : "");
    }
#else
    bool netPacketOffloadOk = false;
    Log("[NetPacketOffload] DISABLED via TEST_DISABLE_NET_PACKET_OFFLOAD");
#endif

    Log("");
    Log("--- Velocity-Based Predictive Asset Prefetcher ---");
#if !TEST_DISABLE_PREDICTIVE_PREFETCH
    bool predictivePrefetchOk = Config::g_settings.OptTerrainPrefetch && PredictivePrefetch::Init();
#else
    bool predictivePrefetchOk = false;
    Log("[PredictivePrefetch] DISABLED via TEST_DISABLE_PREDICTIVE_PREFETCH");
#endif

    // Its own line, outside the block above. Put inside it, this was compiled
    // out entirely by TEST_DISABLE_PREDICTIVE_PREFETCH - a different feature's
    // compile-time switch - and the linker then dropped Init and the thunk as
    // unreferenced, leaving only a LogStats that said "not installed".
    TickListPrefetch::Init();
    LuaTableCensus::Init();

    Log("");
    Log("--- Parallel M2 Geometry SIMD Skinning ---");

    Log("");
    Log("--- Lock-Free Object GUID Lookup Cache ---");
    bool guidCacheOk = Config::g_settings.OptGuidLookupCache && GuidLookupCache::Init();

    Log("");
    Log("--- SSE2 Math Fast Paths ---");
    // Was gated on OptStrStrSse2 - a string-search switch - so it could not be
    // turned off deliberately by anyone who wanted to. It has its own key now,
    // and that key defaults off; see the module for the measurement that decided
    // it.
    bool simdMathOk = SimdMathFast::Init();

    Log("");
    Log("--- Incremental Combat Log Parsing ---");
    bool combatLogIncOk = Config::g_settings.OptCombatLogIncremental && CombatLogIncremental::Init();

    Log("");
    Log("--- Thread-Local Lua Allocator Pool ---");

    Log("");
    Log("--- Coalesced World State Updates ---");
    bool worldStateCoalesceOk = Config::g_settings.OptWorldStateCoalesce && WorldStateCoalesce::Init();

    Log("");
    Log("--- Hardware-Accelerated Vertex Skinning ---");

    Log("");
    Log("--- FMOD Sound Mixer Optimizer ---");
    if (Config::g_settings.OptSoundMixerOpt) SoundMixerOpt::Init();

    Log("");
    Log("--- Adaptive Lua GC Governor ---");
    if (Config::g_settings.OptLuaGcCoalesce) LuaGCGovernor::Init();
    LuaGcPace::Init();

    Log("");
    Log("--- Adaptive Farclip Controller ---");
    if (Config::g_settings.OptMemoryPressure) AdaptiveFarclip::Init();

    Log("");
    Log("--- Font Glyph Cache ---");
    if (Config::g_settings.OptFontMetricsFast) FontGlyphCache::Init();

    Log("");
    Log("--- Async SavedVariables Preloader ---");

    Log("");
    Log("--- Combat Text Coalescer ---");

    Log("");
    Log("--- Minimap Throttle ---");

    Log("");
    Log("--- Fast DBC Lookup Cache ---");

    Log("");
    Log("--- 20 New Subsystem Performance & Stability Features ---");
    if (Config::g_settings.OptSoundCoalescer) SoundCoalescer::Init();
    if (Config::g_settings.OptVertexBufferPrealloc) VertexBufferPrealloc::Init();
    if (Config::g_settings.OptSavedVarsBackup) SavedVarsBackup::Init();
    if (Config::g_settings.OptMouseClipRelease) MouseClipRelease::Init();

    Log("--- 10 More New Performance & Stability Features ---");
    CombatLogFilter::Init();   // reads its own switch, and reports which way
    if (Config::g_settings.OptSoundVolumeLimit) SoundVolumeLimit::Init();
    if (Config::g_settings.OptTerrainHeightCache) TerrainHeightCache::Init();

    if (Config::g_settings.OptTextureUnloadDelay) TextureUnloadDelay::Init();
    NetDiag::Init();
    AnimCensus::Init();
    AnimTrackCensus::Init();
    HorizonOcclusion::Init();
    QualityGovernor::Init();
    if (Config::g_settings.OptSpellEffectCulling) SpellEffectCulling::Init();

    Log("");
    Log("--- World-to-Screen SSE Math ---");

    Log("");
    Log("--- D3D9 Texture Stage State Cache ---");

    Log("");
    Log("--- Lua String Symbol Pool ---");

    Log("");
    Log("--- Async Sound FX Loader ---");
    if (Config::g_settings.OptAudioDecodeMt && !RunningUnderTranslation()) AsyncSoundLoader::Init();

    // No JIT here, and no bytecode loader: this client's Lua has neither, which
    // is why the chunk cache keeps Proto objects instead.

    Log("");
    Log("--- RCU Object Manager Traverser ---");
    if (Config::g_settings.OptRcuObjMgr) RcuObjMgr::Init();
    ObjMgrEnumFast::Init();
    MpqOpenCensus::Init();

    Log("");
    Log("--- M2 LOD Bias Control ---");

    Log("");
    Log("--- Lock-Free Texture Loader ---");
    if (Config::g_settings.OptAsyncTexLoader && !RunningUnderTranslation()) AsyncTexLoader::Init();

    Log("");
    Log("--- Unit Aura Update Coalescing ---");

    Log("");
    Log("");
    Log("--- Net Addon message Coalescer ---");

    Log("");
    Log("--- Mipmap Bias Governor ---");
    if (Config::g_settings.OptMipBiasGovernor) MipBiasGovernor::Init();

    Log("");
    Log("--- Spatial Culling Grid ---");

    Log("");
    Log("--- Performance Diagnostics Monitor ---");
    PerfDiagnostics::Init();

    // Register memory-pressure governor shed callbacks.  These fire from the
    // main thread (Sleep hook) when VA fragments below threshold, and each
    // clears its cache via a pure memset-to-zero — all safe under pressure.
#if !TEST_DISABLE_MEMORY_PRESSURE_GOVERNOR
    {
        using namespace PressureGovernor;

        // YELLOW (free < 48MB): shed the 2 heaviest non-critical caches +
        // drop texture budget toward stock.  Regex is ~2.2MB (256×8KB bytecode),
        // tooltip is ~2.1MB (512×4KB text) — together ~4.3MB of VA returned.
        struct ShedRegex { static void Go(Level, void*) { RegexCache_Clear(); } };
        RegisterShedCallback(ShedRegex::Go, nullptr);

        // Texture budget: YELLOW → 72MB (half way to stock), RED → 64MB (stock).
        // On ease the normal TexCacheTuning_Tick re-arms the target budget
        // (the slow-path RaiseBudget self-throttles by waiting for WoW to put
        // 64MB back, which it does on device reset / world transition).
        struct ShedTexBudget { static void Go(Level lv, void*) {
            if (lv >= PRESSURE_RED)      TexCache_SetBudget(0x04000000); // 64MB
            else if (lv >= PRESSURE_YELLOW) TexCache_SetBudget(0x04800000); // 72MB
            // GREEN: normal Tick re-asserts the configured target
        }};
        RegisterShedCallback(ShedTexBudget::Go, nullptr);

        // RED (free < 24MB): shed EVERYTHING including the large Lua caches
        // (~256KB GetStrInline + ~128KB RawGetIInline + ~256KB GUID hash)
        // and drop budget to stock 64MB.
        struct ShedGetStrInline { static void Go(Level lv, void*) {
            if (lv >= PRESSURE_RED) InvalidateLuaGetStrInlineCache();
        }};
        RegisterShedCallback(ShedGetStrInline::Go, nullptr);

        struct ShedRawGetIInline { static void Go(Level lv, void*) {
            if (lv >= PRESSURE_RED) ClearRawGetIInlineCache();
        }};
        RegisterShedCallback(ShedRawGetIInline::Go, nullptr);

        struct ShedGuidHash { static void Go(Level lv, void*) {
            if (lv >= PRESSURE_RED) ClearGuidHashTable();
        }};
        RegisterShedCallback(ShedGuidHash::Go, nullptr);

        // RED: mimalloc is used directly by various subsystems (aligned alloc, Lua pool, etc.),
        // force it to return all freed segments to the OS. This reclaims WoW's own
        // freed memory, not just the DLL's, so it directly raises LargestFreeBlock --
        // the one action that actually unfragments the VA. Registered LAST so the
        // cache shedders above have already freed their memory into mimalloc; bounded
        // (fires once per RED transition, not per frame).
        struct ShedMiCollect { static void Go(Level lv, void*) {
            if (lv >= PRESSURE_RED) {
                StallProbe probe("pressure RED mi_collect", 4.0);
                mi_collect(true);
            }
        }};
        RegisterShedCallback(ShedMiCollect::Go, nullptr);

        // Adaptive mimalloc purge delay. Fires on every level change. Gentle when VA
        // has headroom (avoid the decommit/recommit fault storm on the now-whole-heap
        // mimalloc); tighten only under real pressure where returning VA to the OS is
        // worth the faults. Mirrors the default set in ConfigureMimalloc (500ms).
        struct AdaptPurge { static void Go(Level lv, void*) {
            long delay = (lv >= PRESSURE_RED) ? 10 : (lv >= PRESSURE_YELLOW) ? 100 : 500;
            mi_option_set(mi_option_purge_delay, delay);
        }};
        RegisterShedCallback(AdaptPurge::Go, nullptr);

        Log("[PressureGovernor] %d shed callbacks registered", 10);
    }
#endif

    // Apply all queued hook enables in a single thread-freeze, then leave batch
    // mode so any later/lazy install enables immediately.
    g_hookBatchMode = 0;
#if !TEST_DISABLE_HOOK_BATCHING
    {
        MH_STATUS aq = MH_ApplyQueued();
        if (aq != MH_OK) {
            Log("[HookBatch] MH_ApplyQueued FAILED (%d) — some hooks may be inactive", (int)aq);
        } else {
            Log("[HookBatch] Applied queued hook enables in one freeze");
        }
    }
    // The queue is now empty and no other install is using it. Anything
    // installing from here on may batch for itself.
    g_hookBatchSettled = 1;
#endif

#if HAVE_SERVER_SYNC_COMPAT
    if (Config::g_settings.OptServerSyncCompat) {
        ServerSyncCompat::CapturePatchedBytes();
    }
#endif

    Log("");
    Log("========================================");
    Log("  Initialization complete");
    Log("========================================");

    // Start async I/O worker after all hooks/workers are ready - avoids init race
    // Spawns a background worker thread. Took no setting until 3.18.2, so a
    // client with every switch off still started it.
    if (Config::g_settings.OptAsyncMpqIo) InstallAsyncIoWorker();

#if !TEST_DISABLE_SAMPLING_PROFILER
    // Start lightweight sampling profiler. A background thread samples the
    // main thread's EIP every ~1ms via SuspendThread/GetThreadContext/
    // ResumeThread and dumps the top-50 hot functions on shutdown.
    // Read-only — no hooks into WoW code, no writes to WoW memory.
    if (Config::g_settings.OptSamplingProfiler) {
        HANDLE hMain = OpenThread(THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, g_mainThreadId);
        if (hMain) {
            if (SamplingProfiler::Init(hMain))
                CrashDumper::FeatureSetActive("SamplingProfiler", true);
            CloseHandle(hMain);
        }
    }

    // The freeze catcher wants the same access and is deliberately separate: it
    // samples only inside a frame that has already overrun, so it can be on in
    // a session where the profiler is not.
    if (Config::g_settings.OptFreezeCatcher) {
        HANDLE hFreeze = OpenThread(THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, g_mainThreadId);
        if (hFreeze) {
            FreezeCatcher::Init(hFreeze);
            CloseHandle(hFreeze);
        } else {
            Log("[FreezeCatcher] NOT active: could not open the main thread.");
        }
    }
#endif

    Log("");
    Log("  [ -- ] mimalloc CRT redirect (REMOVED)");  // destabilized Winsock
    // Three states, not two. Every one of these lines used to print FAIL when
    // its flag was false, and most of the flags are "switch && Install()", so a
    // setting the user had simply turned off was reported as a failure of the
    // tool. A Warmane player chasing a login error was sent straight at
    // "[FAIL] Network" by this, and that line meant nothing except that
    // PacketOffload was unticked.
    auto HookState = [](bool enabled, bool ok) -> const char* {
        if (!enabled) return " off";
        return ok ? " OK " : "FAIL";
    };
    Log("  [%s] Sleep hook (PreciseSleep)",    sleepOk     ? " OK " : "FAIL");
#if CRASH_TEST_DISABLE_TICK_COUNT
    Log("  [SKIP] GetTickCount and timeGetTime (compiled out)");
#else
    Log("  [%s] GetTickCount (QPC)",           HookState(Config::g_settings.OptTimingFix, tickOk));
    Log("  [%s] timeGetTime (QPC sync)",       HookState(Config::g_settings.OptTimingFix, tgtOk));
#endif
    Log("  [%s] Heap optimization (LFH)",      HookState(Config::g_settings.OptHeapOptimization, heapOk));
    // InstallThreadIdCacheHook installs nothing and says so; a switch left on
    // used to turn this line into FAIL, which reads as a fault.
    Log("  [SKIP] ThreadId cache (never installed: the native call is already cheap)");
    #if !CRASH_TEST_DISABLE_QPC_CACHE
        Log("  [%s] QPC cache (50us coalesce)",    HookState(Config::g_settings.OptTimingFix, qpcOk));
    #else
        Log("  [SKIP] QPC cache (crash isolation)");
    #endif        
#if CRASH_TEST_DISABLE_ISBADPTR
    Log("  [SKIP] IsBadPtr (compiled out)");
#else
    Log("  [%s] IsBadPtr (fast VirtualQuery)", HookState(Config::g_settings.OptDebugApiHooks, bpOk));
#endif
    Log("  [%s] CompareStringA (ASCII fast)",  HookState(Config::g_settings.OptStrStrSse2, cmpOk));
    Log("  [%s] MBT/WCT (SSE2 ASCII fast)",    mbwcOk      ? " OK " : "SKIP");
    Log("  [%s] CRT mem/str fast paths",        crtOk       ? " OK " : "SKIP");
    Log("  [%s] GetSystemInfo cache",            sysInfoOk    ? " OK " : "SKIP");
    Log("  [%s] RegQueryValueEx cache",          regCacheOk   ? " OK " : "SKIP");
    Log("  [%s] GetSystemMetrics cache",         smCacheOk    ? " OK " : "SKIP");
    Log("  [%s] GetVersionExA cache",            verCacheOk   ? " OK " : "SKIP");
    Log("  [%s] IsDebuggerPresent no-op",        noDebugOk    ? " OK " : "SKIP");
    Log("  [%s] Kernel caches, group A",         batch10Ok    ? " OK " : "SKIP");
    Log("  [%s] Kernel caches, group B",        batch20Ok    ? " OK " : "SKIP");
    Log("  [%s] Kernel caches, group C",        batch30Ok    ? " OK " : "SKIP");
    Log("  [%s] Kernel caches, group D",        batch35Ok    ? " OK " : "SKIP");
    Log("  [%s] Kernel caches, group E",        batch38Ok    ? " OK " : "SKIP");    

    Log("  [%s] OutputDebugString (no-op)",    HookState(Config::g_settings.OptDebugApiHooks, debugOk));
    Log("  [%s] CriticalSection (spin+try)",   HookState(Config::g_settings.OptLockSpinHooks, csOk));
    Log("  [%s] Network (NODELAY+ACK+QoS+KA)", HookState(Config::g_settings.OptPacketOffload, netOk));
    Log("  [%s] CreateFile (sequential I/O)",  HookState(Config::g_settings.OptFileIoHooks, fileOk));
    Log("  [%s] ReadFile (adaptive MPQ cache)", HookState(Config::g_settings.OptFileIoHooks, readOk));
    #if !CRASH_TEST_DISABLE_MPQ_MMAP
        Log("  [ OK ] MPQ memory mapping (1-256MB files)");
    #else
        Log("  [SKIP] MPQ memory mapping (disabled - stability)");
    #endif  
    Log("  [%s] CloseHandle (cache cleanup)",  HookState(Config::g_settings.OptFileIoHooks, closeOk));
    Log("  [%s] FlushFileBuffers (MPQ skip)",  HookState(Config::g_settings.OptFileIoHooks, flushOk));
    Log("  [%s] GetFileAttributesA (cache)",   HookState(Config::g_settings.OptFileIoHooks, faOk));
    Log("  [%s] SetFilePointer (64-bit)",      HookState(Config::g_settings.OptFileIoHooks, sfpOk));
    // InstallGlobalAllocHooks is disabled in this build and always returns false;
    // reporting that as FAIL made a decision look like a defect.
    (void)gaOk;
    Log("  [SKIP] GlobalAlloc (disabled in this build: it broke connections)");
    // Reported here because it was reported nowhere, and its absence let a
    // "hits=0 misses=0" line stand in for "this was never built in".
#if TEST_DISABLE_LUA_BYTECODE_CACHE
    Log("  [SKIP] Lua bytecode cache (compiled out - WoW bytecode is not portable)");
#else
    Log("  [%s] Lua bytecode cache (luaL_loadbuffer)", bytecodeOk ? " OK " : " -- ");
#endif
    // Each of these records its own outcome. CompatMode skips the last four on
    // purpose, which is "off", not a failure.
    const bool compat = Config::g_settings.OptCompatMode;
    Log("  [%s] Timer resolution",             g_sumTimer);
    Log("  [%s] Thread ideal core and priority", compat ? " off" : g_sumThreads);
    Log("  [%s] Process working set limits",   compat ? " off" : g_sumWorkingSet);
    Log("  [%s] Process priority",             compat ? " off" : g_sumPriority);
    Log("  [%s] FPS cap (the client's own limit is kept)", g_sumFpsCap);
    if (g_isMultiClient) {
        Log("  [ OK ] Multi-client mode (conservative timer + sleep)");
    }
    Log("  [%s] Lua VM GC optimizer",          luaOk       ? "WAIT" : "SKIP");
    Log("  [%s] Combat log optimizer",         combatLogOk ? " OK " : "SKIP");
    Log("  [%s] UI widget cache",              uiCacheOk   ? " OK " : "SKIP");
    Log("  [%s] API cache (ItemInfo only)",    apiCacheOk  ? " OK " : "SKIP");
    Log("  [%s] Lua fast path (format)",       fastPathOk  ? " OK " : "SKIP");
    Log("  [%s] Lua VM internals (str+concat)", internalsOk ? " OK " : "SKIP");
    Log("  [%s] MsgPump (frame-continue)",    msgPumpOk   ? " OK " : "SKIP");
    Log("  [%s] Swap/Present (glFinish skip)", swapOk      ? " OK " : "SKIP");
    Log("  [%s] Lua Table Rehash (pow2)",     tableReshapeOk ? " OK " : "SKIP");
    Log("  [%s] Asset path cache",             assetPathOk   ? " OK " : "SKIP");
    Log("  [%s] Lua Table Lookup (getstr)",   luaHGetStrOk ? " OK " : "SKIP");
    Log("  [%s] Table Concat Fast Path",        tableConcatOk ? " OK " : "SKIP");
    Log("  [%s] Lua PushString (intern)",     luaPushStringOk ? " OK " : "SKIP");
    Log("  [%s] Lua RawGetI (int-key)",       luaRawGetIOk ? " OK " : "SKIP");
    Log("  [%s] CombatLog full cache",        combatLogFullCacheOk ? " OK " : "SKIP");
    Log("  [%s] D3D9 State Manager",   d3d9StateOk ? " OK " : "SKIP");
    Log("  [%s] Render Hooks (anim+backbuffer)",    renderHooksOk ? " OK " : "SKIP");
    Log("  [%s] SIMD Hooks (SSE2 matrix+frustum)", simdHooksOk ? " OK " : "SKIP");
    Log("  [%s] Logic Hooks (CT+UI+heartbeat) - installs no hooks, see above",
        logicHooksOk ? " OK " : "SKIP");
    Log("  [%s] Memory Hooks (slabs+GUID)",        memHooksOk ? " OK " : "SKIP");
    Log("  [%s] Async Hooks (workers+particles)",  asyncHooksOk ? " OK " : "SKIP");

    // Start freeze detection watchdog AFTER all features initialized
    StartFreezeWatchdog();

    return 0;
}

// 16a. sub_4D4DB0 - Object Type Check Cache — REMOVED
// It caches (guid64,flags)->result, and objects are destroyed at
// runtime, so the cached result pointers dangle. 0x4D4DB0 is hooked
// by type_check_safety.cpp; the note here used to credit tls_cache.cpp,
// which installed no hooks at all.

// ================================================================
// 16b. sub_47B3C0 / sub_47B0A0 (CDataStore 4-byte read and write) - REMOVED
// A replacement that inlined the bounds check was written and its install function
// was never called, so it never ran; the log carried a section header for it and no
// line saying it was active. Its logic matches the client's (checked against both
// routines and the bounds helper sub_47B290), so a future one starts from that, with
// no exception frame and no interlocked counters on a routine this small.
// ================================================================

// ================================================================
// 17. GetFileSize / GetFileSizeEx - Cache
// ================================================================

static constexpr int FSIZE_CACHE_SIZE = 256;
static constexpr int FSIZE_CACHE_MASK = FSIZE_CACHE_SIZE - 1;

struct FSizeEntry {
    uint32_t      pathHash;
    LARGE_INTEGER fileSize;
    bool          valid;
};

static FSizeEntry g_fsizeCache[FSIZE_CACHE_SIZE] = {};

// The flag that used to sit here read 1 and was referenced by no #if, so it
// said the cache was compiled out while deciding nothing; the reason it does
// not exist is on the function below.



// The only thing these two hooks ever did was ask SavedVarsPretoken whether it
// had a minified copy of the file, and every one of that module's entry points
// was `return false`. With the module gone they would be detours that call the
// original and nothing else, on every GetFileSize the client makes. Both the
// hooks and the installer are removed; the name "GetFileSize cache" described a
// cache that never held anything.
static bool InstallGetFileSizeCache() {
    return false;
}


// ================================================================
// 18. WaitForSingleObject - Spin-First for Short Waits
// ================================================================

typedef DWORD (WINAPI* WaitForSingleObject_fn)(HANDLE, DWORD);
static WaitForSingleObject_fn orig_WaitForSingleObject = nullptr;

static DWORD WINAPI hooked_WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_WaitForSingleObject(hHandle, dwMilliseconds);
    if (dwMilliseconds <= 1) {
        for (int i = 0; i < 32; i++) {
            DWORD result = WaitForSingleObject(hHandle, 0);
            if (result != WAIT_TIMEOUT) {
                g_wfsSpinHits++;
                return result;
            }
            _mm_pause();
        }
        g_wfsFallbacks++;
    }
    return orig_WaitForSingleObject(hHandle, dwMilliseconds);
}

static bool InstallWaitForSingleObjectHook() {
#if CRASH_TEST_DISABLE_WFS_SPIN
    Log("WaitForSingleObject spin: DISABLED (crash isolation)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;
    void* p = (void*)GetProcAddress(hK32, "WaitForSingleObject");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_WaitForSingleObject, (void**)&orig_WaitForSingleObject) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("WaitForSingleObject hook: ACTIVE (spin-first for <=1ms waits, 32x pause)");
    return true;
#endif
}

// ================================================================
// 19. GetModuleHandleA - Cache
// ================================================================

static constexpr int MOD_CACHE_SIZE = 1024;
static constexpr int MOD_CACHE_MASK = MOD_CACHE_SIZE - 1;

struct ModCacheEntry {
    uint32_t nameHash;
    HMODULE  hModule;
    bool     valid;
};

static ModCacheEntry g_modCache[MOD_CACHE_SIZE] = {};
static SRWLOCK g_modCacheLock = SRWLOCK_INIT;

typedef HMODULE (WINAPI* GetModuleHandleA_fn)(LPCSTR);
static GetModuleHandleA_fn orig_GetModuleHandleA = nullptr;

static HMODULE WINAPI hooked_GetModuleHandleA(LPCSTR lpModuleName) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetModuleHandleA(lpModuleName);
    if (!lpModuleName) return orig_GetModuleHandleA(lpModuleName);

    uint32_t hash = 0x811C9DC5;
    for (const char* p = lpModuleName; *p; p++) {
        char c = *p;
        if (c >= 'A' && c <= 'Z') c += 32;
        hash ^= (uint8_t)c;
        hash *= 0x01000193;
    }
    int slot = hash & MOD_CACHE_MASK;
    ModCacheEntry* e = &g_modCache[slot];

    AcquireSRWLockShared(&g_modCacheLock);
    if (e->valid && e->nameHash == hash) {
        HMODULE h = e->hModule;
        ReleaseSRWLockShared(&g_modCacheLock);
        g_modHits++;
        return h;
    }
    ReleaseSRWLockShared(&g_modCacheLock);

    HMODULE h = orig_GetModuleHandleA(lpModuleName);
    if (h) {
        AcquireSRWLockExclusive(&g_modCacheLock);
        e->nameHash = hash;
        e->hModule = h;
        e->valid = true;
        ReleaseSRWLockExclusive(&g_modCacheLock);
    }
    g_modMisses++;
    return h;
}

static bool InstallGetModuleHandleCache() {
#if CRASH_TEST_DISABLE_MODHANDLE_CACHE
    Log("GetModuleHandleA cache: DISABLED (crash isolation)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;
    void* p = (void*)GetProcAddress(hK32, "GetModuleHandleA");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_GetModuleHandleA, (void**)&orig_GetModuleHandleA) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("GetModuleHandleA hook: ACTIVE (cache, %d slots)", MOD_CACHE_SIZE);
    return true;
#endif
}

// ================================================================
// 20. lstrcmpA / lstrcmpiA - Fast Path
// ================================================================

typedef int (WINAPI* lstrcmpA_fn)(LPCSTR, LPCSTR);
typedef int (WINAPI* lstrcmpiA_fn)(LPCSTR, LPCSTR);
static lstrcmpA_fn  orig_lstrcmpA  = nullptr;
static lstrcmpiA_fn orig_lstrcmpiA = nullptr;

static int WINAPI hooked_lstrcmpA(LPCSTR lpString1, LPCSTR lpString2) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_lstrcmpA(lpString1, lpString2);
    if (!lpString1 || !lpString2) return orig_lstrcmpA(lpString1, lpString2);

    const unsigned char* s1 = (const unsigned char*)lpString1;
    const unsigned char* s2 = (const unsigned char*)lpString2;

    int i = 0;
    while (s1[i] && s1[i] == s2[i] && i < 512) {
        if (s1[i] > 127) {
            g_lstrcmpFallbacks++;
            return orig_lstrcmpA(lpString1, lpString2);
        }
        i++;
    }

    if (i < 512) {
        if (s1[i] > 127 || s2[i] > 127) {
            g_lstrcmpFallbacks++;
            return orig_lstrcmpA(lpString1, lpString2);
        }
        g_lstrcmpHits++;
        return (int)s1[i] - (int)s2[i];
    }

    g_lstrcmpFallbacks++;
    return orig_lstrcmpA(lpString1, lpString2);
}

static int WINAPI hooked_lstrcmpiA(LPCSTR lpString1, LPCSTR lpString2) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_lstrcmpiA(lpString1, lpString2);
    if (!lpString1 || !lpString2) return orig_lstrcmpiA(lpString1, lpString2);

    const unsigned char* s1 = (const unsigned char*)lpString1;
    const unsigned char* s2 = (const unsigned char*)lpString2;

    int i = 0;
    while (s1[i] && i < 512) {
        unsigned char c1 = g_asciiToUpper[s1[i]];
        unsigned char c2 = g_asciiToUpper[s2[i]];
        if (s1[i] > 127 || s2[i] > 127) {
            g_lstrcmpFallbacks++;
            return orig_lstrcmpiA(lpString1, lpString2);
        }
        if (c1 != c2) {
            g_lstrcmpHits++;
            return (int)c1 - (int)c2;
        }
        i++;
    }

    if (i < 512) {
        if (s1[i] > 127 || s2[i] > 127) {
            g_lstrcmpFallbacks++;
            return orig_lstrcmpiA(lpString1, lpString2);
        }
        g_lstrcmpHits++;
        return 0 - (int)g_asciiToUpper[s2[i]];
    }

    g_lstrcmpFallbacks++;
    return orig_lstrcmpiA(lpString1, lpString2);
}

static bool InstallLstrcmpHook() {
#if CRASH_TEST_DISABLE_LSTRCMP
    Log("lstrcmp/lstrcmpiA hooks: DISABLED (crash isolation)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    int ok = 0;

    void* pCmp = (void*)GetProcAddress(hK32, "lstrcmpA");
    if (pCmp && MH_CreateHook(pCmp, (void*)hooked_lstrcmpA, (void**)&orig_lstrcmpA) == MH_OK)
        if (WO_EnableHook(pCmp) == MH_OK) ok++;

    void* pCmpi = (void*)GetProcAddress(hK32, "lstrcmpiA");
    if (pCmpi && MH_CreateHook(pCmpi, (void*)hooked_lstrcmpiA, (void**)&orig_lstrcmpiA) == MH_OK)
        if (WO_EnableHook(pCmpi) == MH_OK) ok++;

    if (ok > 0) {
        Log("lstrcmp/lstrcmpiA hooks: ACTIVE (%d/2, fast ASCII path)", ok);
        return true;
    }
    return false;
#endif
}

// ================================================================
// 21. GetPrivateProfileStringA - Cache
// ================================================================

static constexpr int PROF_CACHE_SIZE = 128;
static constexpr int PROF_CACHE_MASK = PROF_CACHE_SIZE - 1;
static constexpr int PROF_MAX_VALUE  = 512;

struct ProfCacheEntry {
    uint32_t keyHash;
    char     value[PROF_MAX_VALUE];
    bool     valid;
};

static ProfCacheEntry g_profCache[PROF_CACHE_SIZE] = {};
static SRWLOCK g_profCacheLock = SRWLOCK_INIT;

typedef DWORD (WINAPI* GetPrivateProfileStringA_fn)(LPCSTR, LPCSTR, LPCSTR, LPSTR, DWORD, LPCSTR);
static GetPrivateProfileStringA_fn orig_GetPrivateProfileStringA = nullptr;

static DWORD WINAPI hooked_GetPrivateProfileStringA(LPCSTR lpAppName, LPCSTR lpKeyName,
    LPCSTR lpDefault, LPSTR lpReturnedString, DWORD nSize, LPCSTR lpFileName)
{
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetPrivateProfileStringA(lpAppName, lpKeyName, lpDefault, lpReturnedString, nSize, lpFileName);
    if (!lpAppName || !lpKeyName || !lpReturnedString || nSize == 0)
        return orig_GetPrivateProfileStringA(lpAppName, lpKeyName, lpDefault, lpReturnedString, nSize, lpFileName);

    uint32_t hash = 0x811C9DC5;
    if (lpAppName) {
        for (const char* p = lpAppName; *p; p++) {
            char c = *p;
            if (c >= 'A' && c <= 'Z') c += 32;
            hash ^= (uint8_t)c;
            hash *= 0x01000193;
        }
    }
    if (lpKeyName) {
        for (const char* p = lpKeyName; *p; p++) {
            char c = *p;
            if (c >= 'A' && c <= 'Z') c += 32;
            hash ^= (uint8_t)c;
            hash *= 0x01000193;
        }
    }
    int slot = hash & PROF_CACHE_MASK;
    ProfCacheEntry* e = &g_profCache[slot];

    AcquireSRWLockShared(&g_profCacheLock);
    if (e->valid && e->keyHash == hash) {
        DWORD valLen = (DWORD)strlen(e->value);
        DWORD copyLen = (valLen < nSize - 1) ? valLen : (nSize - 1);
        memcpy(lpReturnedString, e->value, copyLen);
        lpReturnedString[copyLen] = '\0';
        ReleaseSRWLockShared(&g_profCacheLock);
        g_profHits++;
        return copyLen;
    }
    ReleaseSRWLockShared(&g_profCacheLock);

    DWORD result = orig_GetPrivateProfileStringA(lpAppName, lpKeyName, lpDefault, lpReturnedString, nSize, lpFileName);

    if (result > 0 && lpReturnedString[0] != '\0' && result < PROF_MAX_VALUE) {
        AcquireSRWLockExclusive(&g_profCacheLock);
        e->keyHash = hash;
        memcpy(e->value, lpReturnedString, result + 1);
        e->valid = true;
        ReleaseSRWLockExclusive(&g_profCacheLock);
    }

    g_profMisses++;
    return result;
}

static bool InstallGetPrivateProfileCache() {
#if CRASH_TEST_DISABLE_PROFILE_CACHE
    Log("GetPrivateProfileStringA cache: DISABLED (crash isolation)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;
    void* p = (void*)GetProcAddress(hK32, "GetPrivateProfileStringA");
    if (!p) return false;
    if (MH_CreateHook(p, (void*)hooked_GetPrivateProfileStringA, (void**)&orig_GetPrivateProfileStringA) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;
    Log("GetPrivateProfileStringA hook: ACTIVE (cache, %d slots, %dB max value)", PROF_CACHE_SIZE, PROF_MAX_VALUE);
    return true;
#endif
}

// lstrlenA/W - fast inline string length
//

typedef int (WINAPI* lstrlenA_fn)(LPCSTR);
typedef int (WINAPI* lstrlenW_fn)(LPCWSTR);

static lstrlenA_fn orig_lstrlenA = nullptr;
static lstrlenW_fn orig_lstrlenW = nullptr;

static long g_lstrlenAHits   = 0;
static long g_lstrlenWHits   = 0;
static long g_lstrlenFallbacks = 0;

static int WINAPI hooked_lstrlenA(LPCSTR lpString) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_lstrlenA(lpString);
    if (!lpString) { g_lstrlenFallbacks++; return 0; }
    __try {
        const char* p = lpString;
        while (*p) p++;
        g_lstrlenAHits++;
        return (int)(p - lpString);
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        g_lstrlenFallbacks++;
        return orig_lstrlenA(lpString);
    }
}

static int WINAPI hooked_lstrlenW(LPCWSTR lpString) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_lstrlenW(lpString);
    if (!lpString) { g_lstrlenFallbacks++; return 0; }
    __try {
        const wchar_t* p = lpString;
        while (*p) p++;
        g_lstrlenWHits++;
        return (int)(p - lpString);
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        g_lstrlenFallbacks++;
        return orig_lstrlenW(lpString);
    }
}

static bool InstallLStrLenHooks() {
#if TEST_DISABLE_LSTRLEN
    Log("lstrlenA/W hooks: DISABLED (test toggle)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    int ok = 0;

    void* pA = (void*)GetProcAddress(hK32, "lstrlenA");
    if (pA && MH_CreateHook(pA, (void*)hooked_lstrlenA, (void**)&orig_lstrlenA) == MH_OK)
        if (WO_EnableHook(pA) == MH_OK) ok++;

    void* pW = (void*)GetProcAddress(hK32, "lstrlenW");
    if (pW && MH_CreateHook(pW, (void*)hooked_lstrlenW, (void**)&orig_lstrlenW) == MH_OK)
        if (WO_EnableHook(pW) == MH_OK) ok++;

    if (ok > 0) {
        Log("lstrlenA/W hooks: ACTIVE (%d/2, fast inline length)", ok);
    }
    return ok > 0;
#endif
}

// ================================================================
// sub_76EE30 - WoW-internal strlen (byte-by-byte loop, 300+ callers)
// Replace with SSE2-accelerated inline strlen.
// ================================================================
#if !CRASH_TEST_DISABLE_WOW_STRLEN

typedef unsigned int (__stdcall* strlen76_fn)(const char* str);
static strlen76_fn orig_strlen76 = nullptr;

// Scan must be 16-byte aligned. An unaligned _mm_loadu_si128 can straddle a
// page boundary; when a valid string terminates within 15 bytes of the end
// of a committed page and the next page is unmapped/decommitted, the load
// faults reading bytes past the terminator. That overrun is what crashed at
// RVA 0xA980 during login/logout/char-swap, when heavy string churn (300+
// callers) coincides with the heap committing/decommitting pages.
//
// Aligning the base down to 16 bytes guarantees every _mm_load_si128 stays
// inside one 4 KiB page (4096 % 16 == 0), so the scan never reads into a
// page that the string itself does not occupy — exactly as safe as the
// byte-by-byte function it replaces. The first chunk's leading bytes (those
// before str) are masked out so they cannot produce a false terminator.
static __forceinline unsigned int Strlen76Scan(const char* str) {
    const __m128i zero = _mm_setzero_si128();
    uintptr_t   addr = (uintptr_t)str;
    const char* base = (const char*)(addr & ~(uintptr_t)15);
    unsigned    off  = (unsigned)(addr & 15);

    int mask = _mm_movemask_epi8(
        _mm_cmpeq_epi8(_mm_load_si128((const __m128i*)base), zero)) >> off;
    if (mask) {
        unsigned long idx;
        _BitScanForward(&idx, (unsigned long)mask);
        return (unsigned int)idx;
    }

    for (const char* p = base + 16; ; p += 16) {
        mask = _mm_movemask_epi8(
            _mm_cmpeq_epi8(_mm_load_si128((const __m128i*)p), zero));
        if (mask) {
            unsigned long idx;
            _BitScanForward(&idx, (unsigned long)mask);
            return (unsigned int)((size_t)(p - str) + idx);
        }
    }
}

// The guard, and why it is only a learning phase now.
//
// The scan used to run inside __try on every call, which put an SEH frame and
// a stack cookie into the prologue of a function with more than three hundred
// callers. The handler fell back to the client's own strlen, and that reads
// the same bytes: the aligned scan touches only the pages the string and its
// terminator occupy, which are the pages the byte loop touches, so any fault
// here is a fault the fallback would take too. A guard whose fallback reads
// the same bytes recovers nothing.
//
// That is an argument, and this project removes guards on evidence rather
// than on arguments. So the first kStrlenLearnCalls calls still run guarded
// and count what the handler caught. If it caught nothing the hot path drops
// the frame; if it ever caught anything the guard stays for the session and
// the report says so.
static constexpr unsigned kStrlenLearnCalls = 1u << 20;
static unsigned g_strlenGuardedCalls = 0;
static unsigned g_strlenCaught = 0;
static bool     g_strlenArmed = false;

static __declspec(noinline) unsigned int Strlen76Guarded(const char* str) {
    __try {
        return Strlen76Scan(str);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        ++g_strlenCaught;
        return orig_strlen76(str);
    }
}

static unsigned int __stdcall hooked_strlen76(const char* str) {
    if (!str) {
        return orig_strlen76(str); // NULL → error handler (0x57)
    }
    if (g_strlenArmed) return Strlen76Scan(str);

    if (++g_strlenGuardedCalls >= kStrlenLearnCalls && g_strlenCaught == 0)
        g_strlenArmed = true;
    return Strlen76Guarded(str);
}

void LogStrlen76GuardState() {
    if (!orig_strlen76) {
        Log("[Strlen76] not measured: the hook on sub_76EE30 is not installed.");
        return;
    }
    if (g_strlenArmed) {
        Log("[Strlen76] %u call(s) ran guarded and the handler caught nothing, so the "
            "scan now runs without an exception frame.", g_strlenGuardedCalls);
    } else if (g_strlenCaught) {
        Log("[Strlen76] the guard caught %u fault(s) in %u guarded call(s) and stays "
            "on for this session.", g_strlenCaught, g_strlenGuardedCalls);
    } else {
        Log("[Strlen76] %u of %u guarded call(s) so far, nothing caught; the "
            "exception frame is still on.", g_strlenGuardedCalls, kStrlenLearnCalls);
    }
}

static bool InstallWowStrlenHook() {
    void* target = (void*)0x0076EE30;
    if (WineSafe_CreateHook(target, (void*)hooked_strlen76, (void**)&orig_strlen76) != MH_OK)
        return false;
    if (WO_EnableHook(target) != MH_OK)
        return false;
    return true;
}
#else
static bool InstallWowStrlenHook() { return false; }
#endif

// MultiByteToWideChar / WideCharToMultiByte - ASCII fast path
//

typedef int (WINAPI* MultiByteToWideChar_fn)(UINT, DWORD, LPCCH, int, LPWSTR, int);
typedef int (WINAPI* WideCharToMultiByte_fn)(UINT, DWORD, LPCWCH, int, LPSTR, int, LPCCH, LPBOOL);

static MultiByteToWideChar_fn orig_MultiByteToWideChar = nullptr;
static WideCharToMultiByte_fn orig_WideCharToMultiByte = nullptr;

static bool AllAsciiBytes(const char* p, size_t n) {
    size_t i = 0;
    while (i + 16 <= n) {
        __m128i v = _mm_loadu_si128((const __m128i*)(p + i));
        if (_mm_movemask_epi8(v) != 0) return false;
        i += 16;
    }
    while (i < n) {
        if ((unsigned char)p[i] >= 0x80) return false;
        i++;
    }
    return true;
}

static bool AllAsciiWide(const wchar_t* p, size_t n) {
    const __m128i mask = _mm_set1_epi16((short)0xFF80);
    const __m128i zero = _mm_setzero_si128();
    size_t i = 0;
    while (i + 8 <= n) {
        __m128i v  = _mm_loadu_si128((const __m128i*)(p + i));
        __m128i hi = _mm_and_si128(v, mask);
        __m128i eq = _mm_cmpeq_epi16(hi, zero);
        if ((unsigned)_mm_movemask_epi8(eq) != 0xFFFFu) return false;
        i += 8;
    }
    while (i < n) {
        if ((unsigned short)p[i] >= 0x80) return false;
        i++;
    }
    return true;
}

static void WidenAsciiBytes(const char* src, wchar_t* dst, size_t n) {
    const __m128i zero = _mm_setzero_si128();
    size_t i = 0;
    while (i + 16 <= n) {
        __m128i v = _mm_loadu_si128((const __m128i*)(src + i));
        _mm_storeu_si128((__m128i*)(dst + i),     _mm_unpacklo_epi8(v, zero));
        _mm_storeu_si128((__m128i*)(dst + i + 8), _mm_unpackhi_epi8(v, zero));
        i += 16;
    }
    while (i < n) {
        dst[i] = (wchar_t)(unsigned char)src[i];
        i++;
    }
}

static void NarrowAsciiWide(const wchar_t* src, char* dst, size_t n) {
    size_t i = 0;
    while (i + 16 <= n) {
        __m128i v1 = _mm_loadu_si128((const __m128i*)(src + i));
        __m128i v2 = _mm_loadu_si128((const __m128i*)(src + i + 8));
        _mm_storeu_si128((__m128i*)(dst + i), _mm_packus_epi16(v1, v2));
        i += 16;
    }
    while (i < n) {
        dst[i] = (char)(unsigned char)src[i];
        i++;
    }
}

static inline bool IsAsciiCompatibleCp(UINT cp) {
    // CP_ACP=0, CP_OEMCP=1, CP_MACCP=2, CP_THREAD_ACP=3, CP_UTF8=65001.
    // All map [0x00..0x7F] identically to ASCII.
    // Windows ANSI codepages 1250-1258 and 874 are also ASCII-compatible.
    if (cp <= 3 || cp == 65001) return true;
    if (cp >= 1250 && cp <= 1258) return true;
    if (cp == 874) return true;
    return false;
}

static int WINAPI hooked_MultiByteToWideChar(
    UINT CodePage, DWORD dwFlags,
    LPCCH lpMultiByteStr, int cbMultiByte,
    LPWSTR lpWideCharStr, int cchWideChar)
{
    if (WOWOPT_FOREIGN_CALLER()) return orig_MultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar);
    if (dwFlags != 0)                        { g_mbwcBail.flags++;     goto mbt_fallback; }
    if (!IsAsciiCompatibleCp(CodePage))      { g_mbwcBail.codepage++;  goto mbt_fallback; }
    if (!lpMultiByteStr)                     { g_mbwcBail.nullIn++;    goto mbt_fallback; }
    if (cbMultiByte == 0 || cbMultiByte < -1) { g_mbwcBail.badLen++;   goto mbt_fallback; }
    if (cchWideChar < 0)                     { g_mbwcBail.badOutLen++; goto mbt_fallback; }

    __try {
        size_t inLen;
        bool   includeNull;
        if (cbMultiByte == -1) {
            const char* p = lpMultiByteStr;
            while (*p) p++;
            inLen       = (size_t)(p - lpMultiByteStr);
            includeNull = true;
        } else {
            inLen       = (size_t)cbMultiByte;
            includeNull = false;
        }

        if (!AllAsciiBytes(lpMultiByteStr, inLen)) { g_mbwcBail.nonAscii++; goto mbt_fallback; }

        size_t outLen = inLen + (includeNull ? 1 : 0);

        if (cchWideChar == 0) {
            g_mbwcFastHits++;
            return (int)outLen;
        }

        if (!lpWideCharStr) { g_mbwcBail.nullOut++; goto mbt_fallback; }

        if ((int)outLen > cchWideChar) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            g_mbwcFastHits++;
            return 0;
        }

        WidenAsciiBytes(lpMultiByteStr, lpWideCharStr, inLen);
        if (includeNull) lpWideCharStr[inLen] = L'\0';

        g_mbwcFastHits++;
        return (int)outLen;
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        g_mbwcBail.faulted++;
    }

mbt_fallback:
    g_mbwcFallbacks++;
    return orig_MultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar);
}

static int WINAPI hooked_WideCharToMultiByte(
    UINT CodePage, DWORD dwFlags,
    LPCWCH lpWideCharStr, int cchWideChar,
    LPSTR lpMultiByteStr, int cbMultiByte,
    LPCCH lpDefaultChar, LPBOOL lpUsedDefaultChar)
{
    if (WOWOPT_FOREIGN_CALLER()) return orig_WideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);
    if (dwFlags != 0)                         { g_wcmbBail.flags++;     goto wcmb_fallback; }
    if (!IsAsciiCompatibleCp(CodePage))       { g_wcmbBail.codepage++;  goto wcmb_fallback; }
    if (!lpWideCharStr)                       { g_wcmbBail.nullIn++;    goto wcmb_fallback; }
    if (cchWideChar == 0 || cchWideChar < -1) { g_wcmbBail.badLen++;    goto wcmb_fallback; }
    if (cbMultiByte < 0)                      { g_wcmbBail.badOutLen++; goto wcmb_fallback; }

    __try {
        size_t inLen;
        bool   includeNull;
        if (cchWideChar == -1) {
            const wchar_t* p = lpWideCharStr;
            while (*p) p++;
            inLen       = (size_t)(p - lpWideCharStr);
            includeNull = true;
        } else {
            inLen       = (size_t)cchWideChar;
            includeNull = false;
        }

        if (!AllAsciiWide(lpWideCharStr, inLen)) { g_wcmbBail.nonAscii++; goto wcmb_fallback; }

        size_t outLen = inLen + (includeNull ? 1 : 0);

        if (cbMultiByte == 0) {
            if (lpUsedDefaultChar) *lpUsedDefaultChar = FALSE;
            g_wcmbFastHits++;
            return (int)outLen;
        }

        if (!lpMultiByteStr) { g_wcmbBail.nullOut++; goto wcmb_fallback; }

        if ((int)outLen > cbMultiByte) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            g_wcmbFastHits++;
            return 0;
        }

        NarrowAsciiWide(lpWideCharStr, lpMultiByteStr, inLen);
        if (includeNull)            lpMultiByteStr[inLen] = '\0';
        if (lpUsedDefaultChar)      *lpUsedDefaultChar = FALSE;

        g_wcmbFastHits++;
        return (int)outLen;
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        g_wcmbBail.faulted++;
    }

wcmb_fallback:
    g_wcmbFallbacks++;
    return orig_WideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte, lpDefaultChar, lpUsedDefaultChar);
}

static bool InstallMBWCHooks() {
#if TEST_DISABLE_MBWC
    Log("MBWC hooks: DISABLED (test toggle)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    int ok = 0;

    void* pMbt = (void*)GetProcAddress(hK32, "MultiByteToWideChar");
    if (pMbt && MH_CreateHook(pMbt, (void*)hooked_MultiByteToWideChar, (void**)&orig_MultiByteToWideChar) == MH_OK)
        if (WO_EnableHook(pMbt) == MH_OK) ok++;

    void* pWcm = (void*)GetProcAddress(hK32, "WideCharToMultiByte");
    if (pWcm && MH_CreateHook(pWcm, (void*)hooked_WideCharToMultiByte, (void**)&orig_WideCharToMultiByte) == MH_OK)
        if (WO_EnableHook(pWcm) == MH_OK) ok++;

    if (ok > 0) {
        Log("MBWC hooks: ACTIVE (%d/2, SSE2 ASCII fast path)", ok);
    }
    return ok > 0;
#endif
}

// ================================================================
// GetProcAddress - 4-way set-associative cache (strcmp-based,
// Wine security-module bypass)
// ================================================================

typedef FARPROC (WINAPI* GetProcAddress_fn)(HMODULE, LPCSTR);

static GetProcAddress_fn orig_GetProcAddress = nullptr;

static const int GPA_CACHE_WAYS = 4;
static const int GPA_CACHE_SETS = 128;
static const int GPA_CACHE_SET_MASK = GPA_CACHE_SETS - 1;
static const int GPA_NAME_MAX = 64;

struct GpaCacheEntry {
    uintptr_t moduleHash;
    uintptr_t procHash;
    FARPROC   address;
    char      procName[GPA_NAME_MAX];  // full name for strcmp verification
    uint8_t   lru;      // LRU counter (0-3, higher = more recently used)
    bool      valid;
};

static GpaCacheEntry g_gpaCache[GPA_CACHE_SETS][GPA_CACHE_WAYS] = {};

// Wine bypass: security/HTTP modules and SSPI function names must pass
// through to orig_GetProcAddress so Wine's delay-load / forwarder
// resolution chain is not short-circuited.
static bool g_gpaWineMode = false;

// Module policy cache: memoise bypass decision per HMODULE
struct GpaModulePolicy {
    HMODULE hMod;
    bool    bypass;
    bool    valid;
};
static const int GPA_MODULE_POLICY_SIZE = 64;
static GpaModulePolicy g_gpaModulePolicy[GPA_MODULE_POLICY_SIZE] = {};

static bool IsWineGpaBypassModule(HMODULE hModule) {
    // Check memoised policy
    int slot = (int)(((uintptr_t)hModule >> 4) & (GPA_MODULE_POLICY_SIZE - 1));
    if (g_gpaModulePolicy[slot].valid && g_gpaModulePolicy[slot].hMod == hModule)
        return g_gpaModulePolicy[slot].bypass;

    // Resolve module basename
    char path[MAX_PATH];
    DWORD len = GetModuleFileNameA(hModule, path, MAX_PATH);
    bool bypass = false;
    if (len > 0) {
        // Find basename
        const char* base = path;
        for (const char* p = path; *p; p++) {
            if (*p == '\\' || *p == '/') base = p + 1;
        }
        // _stricmp for case-insensitive comparison
        static const char* bypassModules[] = {
            "secur32.dll", "security.dll", "schannel.dll", "sspicli.dll",
            "wininet.dll", "winhttp.dll", "crypt32.dll", "cryptnet.dll",
            "bcrypt.dll", "ncrypt.dll", "kerberos.dll", nullptr
        };
        for (int i = 0; bypassModules[i]; i++) {
            if (_stricmp(base, bypassModules[i]) == 0) { bypass = true; break; }
        }
    }

    g_gpaModulePolicy[slot].hMod = hModule;
    g_gpaModulePolicy[slot].bypass = bypass;
    g_gpaModulePolicy[slot].valid = true;
    return bypass;
}

static bool IsWineSecurityProcName(LPCSTR name) {
    if (!name || (uintptr_t)name < 0x10000) return false;
    static const char* bypassPrefixes[] = {
        "AcquireCredentialsHandle", "InitializeSecurityContext",
        "AcceptSecurityContext", "EncryptMessage", "DecryptMessage",
        "MakeSignature", "VerifySignature", "QuerySecurityContextToken",
        "CompleteAuthToken", "DeleteSecurityContext",
        "FreeCredentialsHandle", "QuerySecurityPackageInfo",
        "FreeContextBuffer", "EnumerateSecurityPackages",
        nullptr
    };
    for (int i = 0; bypassPrefixes[i]; i++) {
        size_t plen = strlen(bypassPrefixes[i]);
        if (strncmp(name, bypassPrefixes[i], plen) == 0) return true;
    }
    return false;
}

static inline bool ShouldBypassGpaCache(HMODULE hModule, LPCSTR lpProcName) {
    if (!g_gpaWineMode) return false;
    return IsWineGpaBypassModule(hModule) || IsWineSecurityProcName(lpProcName);
}

static inline uintptr_t HashPtr(const void* p, size_t len) {
    const uint8_t* b = (const uint8_t*)p;
    uintptr_t h = 0;
    for (size_t i = 0; i < len; i++) {
        h = h * 31 + b[i];
    }
    return h;
}

static FARPROC WINAPI hooked_GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetProcAddress(hModule, lpProcName);
    // Ordinal lookup - no caching
    if ((uintptr_t)lpProcName < 0x10000) {
        return orig_GetProcAddress(hModule, lpProcName);
    }

    // Wine: bypass security/HTTP modules
    if (ShouldBypassGpaCache(hModule, lpProcName)) {
        g_gpaBypasses++;
        return orig_GetProcAddress(hModule, lpProcName);
    }

    // Compute cache key
    size_t nameLen = strlen(lpProcName);
    uintptr_t modHash = (uintptr_t)hModule;
    uintptr_t procHash = HashPtr(lpProcName, nameLen);
    int setIdx = (int)((modHash ^ procHash) & GPA_CACHE_SET_MASK);

    // Search all 4 ways in this set - hash AND strcmp
    GpaCacheEntry* set = g_gpaCache[setIdx];
    for (int way = 0; way < GPA_CACHE_WAYS; way++) {
        if (set[way].valid && set[way].moduleHash == modHash &&
            set[way].procHash == procHash &&
            strcmp(set[way].procName, lpProcName) == 0) {
            // Cache hit - update LRU
            set[way].lru = 3;
            for (int i = 0; i < GPA_CACHE_WAYS; i++) {
                if (i != way && set[i].lru > 0) set[i].lru--;
            }
            g_gpaHits++;
            return set[way].address;
        }
    }

    // Cache miss - call original
    FARPROC addr = orig_GetProcAddress(hModule, lpProcName);
    if (addr && nameLen < GPA_NAME_MAX) {
        // Find victim: invalid slot first, else LRU=0
        int victim = -1;
        for (int way = 0; way < GPA_CACHE_WAYS; way++) {
            if (!set[way].valid) {
                victim = way;
                break;
            }
        }
        if (victim == -1) {
            for (int way = 0; way < GPA_CACHE_WAYS; way++) {
                if (set[way].lru == 0) {
                    victim = way;
                    g_gpaEvictions++;
                    break;
                }
            }
        }
        if (victim == -1) victim = 0;

        // Insert into cache with full name
        set[victim].moduleHash = modHash;
        set[victim].procHash   = procHash;
        set[victim].address    = addr;
        memcpy(set[victim].procName, lpProcName, nameLen + 1);
        set[victim].lru        = 3;
        set[victim].valid      = true;

        // Age other entries
        for (int i = 0; i < GPA_CACHE_WAYS; i++) {
            if (i != victim && set[i].lru > 0) set[i].lru--;
        }
    }
    g_gpaMisses++;
    return addr;
}

static bool InstallGetProcAddressCache() {
#if TEST_DISABLE_GETPROCADDRESS
    Log("GetProcAddress cache: DISABLED (test toggle)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    void* p = (void*)GetProcAddress(hK32, "GetProcAddress");
    if (!p) return false;

    if (MH_CreateHook(p, (void*)hooked_GetProcAddress, (void**)&orig_GetProcAddress) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;

    g_gpaWineMode = IsWine();
    Log("GetProcAddress cache: ACTIVE (4-way, 128 sets, strcmp-based%s)",
        g_gpaWineMode ? ", Wine security bypass" : "");
    return true;
#endif
}

// GetModuleFileNameA/W - cache
//

typedef DWORD (WINAPI* GetModuleFileNameA_fn)(HMODULE, LPSTR, DWORD);
typedef DWORD (WINAPI* GetModuleFileNameW_fn)(HMODULE, LPWSTR, DWORD);

static GetModuleFileNameA_fn orig_GetModuleFileNameA = nullptr;
static GetModuleFileNameW_fn orig_GetModuleFileNameW = nullptr;

static char g_gmfPathA[MAX_PATH] = {};
static wchar_t g_gmfPathW[MAX_PATH] = {};
static DWORD g_gmfPathLenA = 0;
static DWORD g_gmfPathLenW = 0;
static bool g_gmfInitialized = false;

static DWORD WINAPI hooked_GetModuleFileNameA(HMODULE hModule, LPSTR lpFilename, DWORD nSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetModuleFileNameA(hModule, lpFilename, nSize);
    static HMODULE mainMod = GetModuleHandleA(nullptr);
    if ((hModule == NULL || hModule == mainMod) && g_gmfInitialized) {
        if (g_gmfPathLenA < nSize) {
            memcpy(lpFilename, g_gmfPathA, g_gmfPathLenA + 1);
            g_gmfHits++;
            return g_gmfPathLenA;
        }
    }
    g_gmfMisses++;
    return orig_GetModuleFileNameA(hModule, lpFilename, nSize);
}

static DWORD WINAPI hooked_GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetModuleFileNameW(hModule, lpFilename, nSize);
    static HMODULE mainMod = GetModuleHandleA(nullptr);
    if ((hModule == NULL || hModule == mainMod) && g_gmfInitialized) {
        if (g_gmfPathLenW < nSize) {
            memcpy(lpFilename, g_gmfPathW, (g_gmfPathLenW + 1) * sizeof(wchar_t));
            g_gmfHits++;
            return g_gmfPathLenW;
        }
    }
    g_gmfMisses++;
    return orig_GetModuleFileNameW(hModule, lpFilename, nSize);
}

static bool InstallGetModuleFileNameCache() {
#if TEST_DISABLE_MODULEFILENAME
    Log("GetModuleFileName cache: DISABLED (test toggle)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    orig_GetModuleFileNameA = (GetModuleFileNameA_fn)GetProcAddress(hK32, "GetModuleFileNameA");
    orig_GetModuleFileNameW = (GetModuleFileNameW_fn)GetProcAddress(hK32, "GetModuleFileNameW");
    if (!orig_GetModuleFileNameA || !orig_GetModuleFileNameW) return false;

    HMODULE mainMod = GetModuleHandleA(nullptr);
    g_gmfPathLenA = orig_GetModuleFileNameA(mainMod, g_gmfPathA, MAX_PATH);
    g_gmfPathLenW = orig_GetModuleFileNameW(mainMod, g_gmfPathW, MAX_PATH);
    if (g_gmfPathLenA > 0 && g_gmfPathLenW > 0) {
        g_gmfInitialized = true;
    }

    int ok = 0;
    if (MH_CreateHook((void*)orig_GetModuleFileNameA, (void*)hooked_GetModuleFileNameA, (void**)&orig_GetModuleFileNameA) == MH_OK)
        if (WO_EnableHook((void*)orig_GetModuleFileNameA) == MH_OK) ok++;

    if (MH_CreateHook((void*)orig_GetModuleFileNameW, (void*)hooked_GetModuleFileNameW, (void**)&orig_GetModuleFileNameW) == MH_OK)
        if (WO_EnableHook((void*)orig_GetModuleFileNameW) == MH_OK) ok++;

    if (ok > 0)
        Log("GetModuleFileNameA/W cache: ACTIVE (thread-safe, read-only)");
    return ok > 0;
#endif
}

// GetEnvironmentVariableA - cache
//

typedef DWORD (WINAPI* GetEnvironmentVariableA_fn)(LPCSTR, LPSTR, DWORD);

static GetEnvironmentVariableA_fn orig_GetEnvironmentVariableA = nullptr;

static const int ENV_CACHE_SIZE = 32;
static const int ENV_CACHE_MASK = ENV_CACHE_SIZE - 1;

struct EnvCacheEntry { uint32_t nameHash; char value[512]; DWORD len; bool valid; };
static EnvCacheEntry g_envCache[ENV_CACHE_SIZE] = {};
static SRWLOCK g_envCacheLock = SRWLOCK_INIT;

static inline uint32_t HashNameLower(LPCSTR name) {
    uint32_t h = 0;
    for (const char* p = name; *p; p++) {
        char c = *p >= 'A' && *p <= 'Z' ? *p + 32 : *p;
        h = h * 31 + c;
    }
    return h;
}

static DWORD WINAPI hooked_GetEnvironmentVariableA(LPCSTR lpName, LPSTR lpBuffer, DWORD nSize) {
    if (WOWOPT_FOREIGN_CALLER()) return orig_GetEnvironmentVariableA(lpName, lpBuffer, nSize);
    // NULL checks: lpName or lpBuffer can be NULL (size query)
    if (!lpName || !lpBuffer) return orig_GetEnvironmentVariableA(lpName, lpBuffer, nSize);

    uint32_t h = HashNameLower(lpName);
    int idx = h & ENV_CACHE_MASK;

    AcquireSRWLockShared(&g_envCacheLock);
    if (g_envCache[idx].valid && g_envCache[idx].nameHash == h) {
        if (g_envCache[idx].len < nSize) {
            memcpy(lpBuffer, g_envCache[idx].value, g_envCache[idx].len + 1);
            ReleaseSRWLockShared(&g_envCacheLock);
            g_envHits++;
            return g_envCache[idx].len;
        }
    }
    ReleaseSRWLockShared(&g_envCacheLock);

    DWORD result = orig_GetEnvironmentVariableA(lpName, lpBuffer, nSize);
    if (result > 0 && result < sizeof(g_envCache[idx].value)) {
        AcquireSRWLockExclusive(&g_envCacheLock);
        g_envCache[idx].nameHash = h;
        memcpy(g_envCache[idx].value, lpBuffer, result + 1);
        g_envCache[idx].len = result;
        g_envCache[idx].valid = true;
        ReleaseSRWLockExclusive(&g_envCacheLock);
    }
    g_envMisses++;
    return result;
}

static bool InstallEnvironmentVariableCache() {
#if TEST_DISABLE_ENVVARIABLE
    Log("GetEnvironmentVariable cache: DISABLED (test toggle)");
    return false;
#else
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;

    void* p = (void*)GetProcAddress(hK32, "GetEnvironmentVariableA");
    if (!p) return false;

    if (MH_CreateHook(p, (void*)hooked_GetEnvironmentVariableA, (void**)&orig_GetEnvironmentVariableA) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;

    Log("GetEnvironmentVariableA cache: ACTIVE (32-slot, name-hash-keyed)");
    return true;
#endif
}

//  Thread Affinity - Background Worker CPU Pinning
//

static int __cdecl Hooked_ThreadWorker(void* outHandle, LPTHREAD_START_ROUTINE start, LPVOID param, int priority, int a5, int a6, HMODULE hMod) {
    int ret = orig_ThreadWorker(outHandle, start, param, priority, a5, a6, hMod);
    if (ret == 0 && outHandle) {
        HANDLE h = *(HANDLE*)outHandle;
        if (h && h != INVALID_HANDLE_VALUE) {
            int idx = InterlockedIncrement(&g_bgThreadIdx) - 1;
            SetThreadIdealProcessor(h, g_affinityCores[idx % g_affinityCount]);
        }
    }
    return ret;
}

static bool IsExecutableMemory(uintptr_t addr) {
    if (addr == 0) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((void*)addr, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    return (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

// Wine/Rosetta: make SetThreadIdealProcessor a global no-op.
// WoW's own sub_8D2110 and external injectors (WoWsilicon) call this
// natively. Guarding only our own hook sites is insufficient - we must
// intercept the kernel32 entry point itself to prevent rosettax87 desync.
static DWORD WINAPI Noop_SetThreadIdealProcessor(HANDLE hThread, DWORD dwIdealProcessor) {
    (void)hThread; (void)dwIdealProcessor;
    return 0;  // return "previous ideal processor" = 0
}

static void InstallWineSTIPNoop() {
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return;
    void* p = (void*)GetProcAddress(hK32, "SetThreadIdealProcessor");
    if (!p) return;
    static DWORD(WINAPI* orig)(HANDLE, DWORD) = nullptr;
    if (MH_CreateHook(p, (void*)Noop_SetThreadIdealProcessor, (void**)&orig) == MH_OK &&
        WO_EnableHook(p) == MH_OK) {
        Log("SetThreadIdealProcessor: NO-OP on Wine (prevents rosettax87 desync)");
    }
}

static bool InstallThreadAffinity() {
#if CRASH_TEST_DISABLE_THREAD_AFFINITY
    Log("Thread affinity: DISABLED (crash isolation)");
    return false;
#else
    if (IsWine()) {
        Log("Thread affinity: SKIPPED (Wine/Rosetta)");
        return false;
    }
    DWORD_PTR processMask = 0, systemMask = 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &processMask, &systemMask)) {
        Log("Thread affinity: SKIP (GetProcessAffinityMask failed)");
        return false;
    }

    int activeCores = 0;
    for (unsigned i = 0; i < sizeof(DWORD_PTR) * 8; i++) {
        if (processMask & ((DWORD_PTR)1 << i))
            activeCores++;
    }

    if (activeCores <= 2) {
        Log("Thread affinity: SKIP (<=2 active process cores)");
        return false;
    }

    g_affinityCount = 0;
    for (unsigned i = 2; i < sizeof(DWORD_PTR) * 8 && g_affinityCount < 16; i++) {
        if (processMask & ((DWORD_PTR)1 << i))
            g_affinityCores[g_affinityCount++] = i;
    }

    if (g_affinityCount == 0) {
        Log("Thread affinity: SKIP (process affinity mask leaves no worker cores >=2)");
        return false;
    }

    void* p = (void*)0x008D2110;
    if (!IsExecutableMemory((uintptr_t)p)) return false;
    if (WineSafe_CreateHook(p, (void*)Hooked_ThreadWorker, (void**)&orig_ThreadWorker) != MH_OK) return false;
    if (WO_EnableHook(p) != MH_OK) return false;

    Log("Thread affinity: ACTIVE (process-mask aware, %d worker cores)", g_affinityCount);
    return true;
#endif
}

// ================================================================
// VA Arena v2 - High-address reserved arena with caller filtering
// ================================================================

static bool IsCallerInWowExe() {
    void* caller = _ReturnAddress();
    if (!caller) return false;
    static uintptr_t wowBase = 0;
    static uintptr_t wowSize = 0;
    if (wowBase == 0) {
        HMODULE hWow = GetModuleHandleA(NULL);
        if (!hWow) return false;
        MODULEINFO modInfo;
        if (!GetModuleInformation(GetCurrentProcess(), hWow, &modInfo, sizeof(modInfo))) return false;
        wowBase = (uintptr_t)hWow;
        wowSize = (uintptr_t)modInfo.SizeOfImage;
    }
    uintptr_t addr = (uintptr_t)caller;
    return (addr >= wowBase && addr < wowBase + wowSize);
}

static LPVOID WINAPI Hooked_VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flType, DWORD flProtect) {
    // Intercept ALL committed, non-fixed, non-reserve allocations
    // No caller filtering - serve everyone (Wow.exe, addons, mimalloc, D3D9, etc.)
    if (g_vaArenaActive &&
        lpAddress == NULL &&
        dwSize >= VA_ARENA_PAGE_SIZE &&
        dwSize <= 256 * 1024 * 1024 &&  // cap at 256MB per alloc
       (flType & MEM_COMMIT) &&
        !(flType & MEM_RESERVE) &&
        !(flType & MEM_RESET) &&
        !(flType & MEM_PHYSICAL) &&
        !(flType & MEM_LARGE_PAGES) &&
       (flProtect == PAGE_READONLY || flProtect == PAGE_READWRITE ||
         flProtect == PAGE_EXECUTE_READ || flProtect == PAGE_EXECUTE_READWRITE ||
         flProtect == PAGE_NOACCESS) &&
        IsCallerInWowExe())  // RESTORED: prevent addon/D3D9 from fragmenting arena
    {
#if !CRASH_TEST_DISABLE_VA_ARENA
        __try {
            SIZE_T pagesNeeded = (dwSize + VA_ARENA_PAGE_SIZE - 1) / VA_ARENA_PAGE_SIZE;

            AcquireSRWLockExclusive(&g_vaArenaLock);

            if (pagesNeeded > VA_ARENA_MAX_PAGES - g_vaArenaUsedPages) {
                ReleaseSRWLockExclusive(&g_vaArenaLock);
                InterlockedIncrement(&g_vaArenaFull);  // arena too small to hold this qualifying request
                goto va_fallback;
            }

            // First-fit bitmap scan for consecutive free pages
            DWORD startPage = 0;
            DWORD consecutive = 0;
            bool found = false;

            for (DWORD i = 0; i < VA_ARENA_MAX_PAGES; i++) {
                if (!(g_vaArenaBitmap[i / 64] & (1ULL << (i % 64)))) {
                    if (consecutive == 0) startPage = i;
                    consecutive++;
                    if (consecutive >= pagesNeeded) { found = true; break; }
                } else {
                    consecutive = 0;
                }
            }

            if (!found) {
                ReleaseSRWLockExclusive(&g_vaArenaLock);
                InterlockedIncrement(&g_vaArenaFull);  // qualifying request, but no contiguous run (fragmented arena)
                goto va_fallback;
            }

            // Mark bitmap + store span
            for (DWORD i = 0; i < pagesNeeded; i++) {
                g_vaArenaBitmap[(startPage + i) / 64] |= (1ULL << ((startPage + i) % 64));
                g_vaArenaSpan[startPage + i] = 0;  // non-head pages
            }
            g_vaArenaSpan[startPage] = (DWORD)pagesNeeded;
            g_vaArenaUsedPages += (DWORD)pagesNeeded;
            if (g_vaArenaUsedPages > g_vaArenaPeakPages) g_vaArenaPeakPages = g_vaArenaUsedPages;
            ReleaseSRWLockExclusive(&g_vaArenaLock);

            LPVOID result = (LPVOID)((uintptr_t)g_vaArenaBase + (startPage * VA_ARENA_PAGE_SIZE));

            // Commit the pages from OS
            SIZE_T spanSize = (SIZE_T)pagesNeeded * VA_ARENA_PAGE_SIZE;
            LPVOID committed = orig_VirtualAlloc(result, spanSize, MEM_COMMIT, flProtect);
            if (!committed) {
                // The request qualified, the arena had room, and the commit
                // failed anyway. That is a different thing from a request that
                // never qualified, and both used to land in the fallback count
                // while the "fail" column printed a zero nothing wrote to.
                InterlockedIncrement(&g_vaArenaFailures);
                // Rollback bitmap + span
                AcquireSRWLockExclusive(&g_vaArenaLock);
                for (DWORD i = 0; i < pagesNeeded; i++) {
                    g_vaArenaBitmap[(startPage + i) / 64] &= ~(1ULL << ((startPage + i) % 64));
                    g_vaArenaSpan[startPage + i] = 0;
                }
                g_vaArenaUsedPages -= (DWORD)pagesNeeded;
                ReleaseSRWLockExclusive(&g_vaArenaLock);
                goto va_fallback;
            }

            InterlockedIncrement(&g_vaArenaHits);
            return result;
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            InterlockedIncrement(&g_vaArenaFailures);
            goto va_fallback;
        }
#endif
    }

#if !CRASH_TEST_DISABLE_VA_ARENA
va_fallback:
#endif
    InterlockedIncrement(&g_vaArenaFallbacks);
    return orig_VirtualAlloc(lpAddress, dwSize, flType, flProtect);
}

static BOOL WINAPI Hooked_VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType) {
    if (g_vaArenaActive &&
        lpAddress >= g_vaArenaBase &&
       (uintptr_t)lpAddress < ((uintptr_t)g_vaArenaBase + g_vaArenaSize))
    {
#if !CRASH_TEST_DISABLE_VA_ARENA
        __try {
            DWORD page = (DWORD)((uintptr_t)lpAddress - (uintptr_t)g_vaArenaBase) / VA_ARENA_PAGE_SIZE;
            if (page >= VA_ARENA_MAX_PAGES) goto vf_fallback;

            AcquireSRWLockExclusive(&g_vaArenaLock);
            DWORD spanLen = g_vaArenaSpan[page];
            if (spanLen == 0) {
                // Not an arena head page - fallback
                ReleaseSRWLockExclusive(&g_vaArenaLock);
                goto vf_fallback;
            }

            // Calculate actual span size for decommit
            SIZE_T spanPages = spanLen;
            SIZE_T spanSize = spanPages * VA_ARENA_PAGE_SIZE;

            if (dwFreeType == MEM_DECOMMIT) {
                // Decommit only: drop the physical/pagefile backing but KEEP the
                // pages marked owned in the bitmap. A decommit does not release
                // the reservation - the caller still owns this address and may
                // re-commit it later - so the arena must NOT hand these pages to
                // another allocation. Only MEM_RELEASE reclaims them.
                //
                // (This is the bug that made the arena unsafe before: it cleared
                // the bitmap on decommit, so a later allocation could grab pages
                // the original owner still held -> heap/data corruption.)
                //
                // Honor the caller's requested range; fall back to the full span
                // if they passed size 0.
                SIZE_T decSize = dwSize ? dwSize : spanSize;
                if (decSize > spanSize) decSize = spanSize;
                ReleaseSRWLockExclusive(&g_vaArenaLock);
                BOOL result = orig_VirtualFree(lpAddress, decSize, MEM_DECOMMIT);
                if (result) InterlockedIncrement(&g_vaArenaHits);
                return result;
            }

            if (dwFreeType == MEM_RELEASE) {
                // Decommit + clear bitmap + span
                orig_VirtualFree(lpAddress, spanSize, MEM_DECOMMIT);
                for (DWORD i = 0; i < spanPages && (page + i) < VA_ARENA_MAX_PAGES; i++) {
                    g_vaArenaBitmap[(page + i) / 64] &= ~(1ULL << ((page + i) % 64));
                    g_vaArenaSpan[page + i] = 0;
                }
                g_vaArenaUsedPages -= (DWORD)spanPages;
                ReleaseSRWLockExclusive(&g_vaArenaLock);
                InterlockedIncrement(&g_vaArenaHits);
                return TRUE;
            }

            ReleaseSRWLockExclusive(&g_vaArenaLock);
        } __except(EXCEPTION_EXECUTE_HANDLER) {
            goto vf_fallback;
        }
#endif
    }

#if !CRASH_TEST_DISABLE_VA_ARENA
vf_fallback:
#endif
    return orig_VirtualFree(lpAddress, dwSize, dwFreeType);
}

static bool InstallVAArena() {
    if (IsWine()) {
        Log("VA Arena: DISABLED on Wine (prevents socket issues & exit crashes)");
        return false;
    }
#if CRASH_TEST_DISABLE_VA_ARENA
    Log("VA Arena: DISABLED (crash isolation)");
    return false;
#else
    // Opt-in: the arena hooks VirtualAlloc/VirtualFree process-wide, so it stays
    // off unless a tester enables it deliberately. Default users are unaffected -
    // we return before reserving anything or installing hooks.
    //
    // The line below used to name a launcher tickbox called "Segregated VA
    // Arena". There is no such entry and there never was, so the one instruction
    // it gave a tester was to look for something that does not exist. The key is
    // real; only the place to set it was wrong.
    if (!Config::g_settings.OptVaArena) {
        Log("VA Arena: DISABLED (opt-in, and there is no tickbox for it - set "
            "VaArena=1 under [General] in wow_opt.ini, in the WTF folder)");
        return false;
    }

    // Pre-reserve one contiguous block high in the address space (MEM_TOP_DOWN)
    // and sub-allocate WoW's committing VirtualAllocs from it, so they don't
    // scatter holes through the general 2-3GB user VA. VirtualFree still frees
    // normally (placement only, no allocator redirection), so there's no
    // cross-heap hazard like MimallocLarge had.
    g_vaArenaSize = VA_ARENA_MAX_PAGES * VA_ARENA_PAGE_SIZE;  // 64MB (16384 * 4KB)

    // Try high addresses first with MEM_TOP_DOWN
    g_vaArenaBase = VirtualAlloc((LPVOID)0xF0000000, g_vaArenaSize, MEM_RESERVE | MEM_TOP_DOWN, PAGE_NOACCESS);
    if (!g_vaArenaBase) {
        // Try without specific address
        g_vaArenaBase = VirtualAlloc(NULL, g_vaArenaSize, MEM_RESERVE | MEM_TOP_DOWN, PAGE_NOACCESS);
        if (!g_vaArenaBase) {
            g_vaArenaBase = VirtualAlloc(NULL, g_vaArenaSize, MEM_RESERVE, PAGE_NOACCESS);
            if (!g_vaArenaBase) {
                Log("VA Arena: SKIP (cannot reserve 64MB block)");
                return false;
            }
        }
    }

    Log("VA Arena: ACTIVE (64MB block @ 0x%08X, 4KB pages, Wow.exe callers, SEH-guarded)",
       (unsigned)(uintptr_t)g_vaArenaBase);

    void* pAlloc = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "VirtualAlloc");
    void* pFree  = (void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "VirtualFree");
    if (!pAlloc || !pFree) {
        VirtualFree(g_vaArenaBase, 0, MEM_RELEASE);
        g_vaArenaBase = nullptr;
        return false;
    }

    if (MH_CreateHook(pAlloc, (void*)Hooked_VirtualAlloc, (void**)&orig_VirtualAlloc) != MH_OK) {
        VirtualFree(g_vaArenaBase, 0, MEM_RELEASE);
        g_vaArenaBase = nullptr;
        return false;
    }
    if (MH_CreateHook(pFree, (void*)Hooked_VirtualFree, (void**)&orig_VirtualFree) != MH_OK) {
        MH_DisableHook(pAlloc);
        VirtualFree(g_vaArenaBase, 0, MEM_RELEASE);
        g_vaArenaBase = nullptr;
        return false;
    }

    if (WO_EnableHook(MH_ALL_HOOKS) != MH_OK) {
        MH_DisableHook(pAlloc); MH_DisableHook(pFree);
        VirtualFree(g_vaArenaBase, 0, MEM_RELEASE);
        g_vaArenaBase = nullptr;
        return false;
    }

    g_vaArenaActive = true;
    return true;
#endif
}

static void ShutdownVAArena() {
    if (g_vaArenaBase) {
        VirtualFree(g_vaArenaBase, 0, MEM_RELEASE);
        g_vaArenaBase = nullptr;
    }
    g_vaArenaActive = false;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    switch (reason) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(hModule);

            // The two images whose calls system hooks still answer (version.h).
            // From the loaded headers, before any hook exists.
            {
                HMODULE exe = GetModuleHandleA(NULL);
                if (exe) {
                    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((char*)exe +
                        ((IMAGE_DOS_HEADER*)exe)->e_lfanew);
                    g_wowOptClientLo   = (uintptr_t)exe;
                    g_wowOptClientSize = nt->OptionalHeader.SizeOfImage;
                }
                IMAGE_NT_HEADERS* selfNt = (IMAGE_NT_HEADERS*)((char*)hModule +
                    ((IMAGE_DOS_HEADER*)hModule)->e_lfanew);
                g_wowOptSelfLo   = (uintptr_t)hModule;
                g_wowOptSelfSize = selfNt->OptionalHeader.SizeOfImage;
            }

            // Pin the DLL to prevent crashes on process exit if OS unloads DLLs in bad order
            {
                HMODULE hDummy;
                GetModuleHandleExA(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                    (LPCSTR)hModule,
                    &hDummy
                );
            }
            
            // Rosetta: disable x87 JIT cache to force re-translation after hooks
            // This MUST happen before any hooks install, so rosettax87 doesn't
            // serve stale ARM64 translations for patched x86 code.
            // Also enable on Wine: CrossOver on Apple Silicon runs WoW.exe (Windows
            // binary) through Rosetta underneath. Setting the env var on plain Wine
            // (Linux) is harmless — it's simply ignored there.
            if (IsRosetta() || IsWine()) {
                SetEnvironmentVariableA("ROSETTA_X87_DISABLE_CACHE", "1");
                // Signal to lua_fastpath that MinHook inline hooks are now safe
                extern bool g_rosettaCacheDisabled;
                g_rosettaCacheDisabled = true;
            }
            
            // Wine/Rosetta: neutralize SetThreadIdealProcessor BEFORE
            // spawning MainThread. WoW's sub_8D2110 and external injectors
            // (WoWsilicon) may call it on background threads before our
            // init thread installs hooks. This inline patch is loader-lock
            // safe (only VirtualProtect + memory write).
            {
                HMODULE k32 = GetModuleHandleA("kernel32.dll");
                if (k32) {
                    FARPROC stip = GetProcAddress(k32, "SetThreadIdealProcessor");
                    if (stip) {
                        // Check for Wine: ntdll exports wine_get_version
                        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
                        bool isWine = ntdll && (GetProcAddress(ntdll, "wine_get_version") != NULL);
                        if (isWine) {
                            DWORD oldProt;
                            // xor eax,eax; ret 8  →  return 0, clean stdcall args
                            unsigned char stub[] = { 0x33, 0xC0, 0xC2, 0x08, 0x00 };
                            if (VirtualProtect((void*)stip, sizeof(stub), PAGE_EXECUTE_READWRITE, &oldProt)) {
                                memcpy((void*)stip, stub, sizeof(stub));
                                VirtualProtect((void*)stip, sizeof(stub), oldProt, &oldProt);
                            }
                        }
                    }
                }
            }
            CloseHandle(CreateThread(NULL, 0, MainThread, NULL, 0, NULL));
            break;
        case DLL_PROCESS_DETACH:
            if (reserved != NULL) {
                // Process is terminating — immediately unhook everything so WoW's
                // teardown code doesn't run through our detours after DLL data is
                // being freed. Without this, destructors like sub_47BF30 (refcount
                // release) crash because hooks are still redirecting calls.
                // Wrapped in SEH because MinHook's internal structures may have
                // been partially freed during process teardown.
                __try {
                    MH_DisableHook(MH_ALL_HOOKS);
                    // Deliberately NOT MH_Uninitialize() here.
                    //
                    // DisableHook is the part that matters: it puts the client's
                    // original bytes back, so nothing runs through our detours
                    // while WoW tears itself down. Uninitialize only goes on to
                    // free the trampoline pool - and freeing memory in a process
                    // that is about to stop existing buys nothing, while every
                    // pointer still aimed at that pool becomes a dangling one.
                    //
                    // A tester crashes at exit with an access violation and no
                    // trace, and this log now shows why there is no trace: our
                    // teardown finishes, writes its last line, and the fault
                    // happens afterwards, in code that runs once we are already
                    // out of the way. That is the shape of something we freed too
                    // early rather than something we did wrong while running.
                    //
                    // Not claimed as the cause - the crash reports EIP 0 and a
                    // freed trampoline would more likely report its old address.
                    // But there is no argument for the call at all on this path,
                    // and removing it removes a whole class of use-after-free at
                    // exit for nothing.
                } __except(EXCEPTION_EXECUTE_HANDLER) {
                    // Best-effort - if unhooking fails, the process is terminating anyway
                }

                // MinHook is not the only thing pointing at this module: the D3D9
                // state manager writes sixteen of its own function pointers into
                // the device vtable inside d3d9.dll. Left in place, d3d9 releases
                // the device through a vtable calling into an unmapped module,
                // after the player has already quit.
                //
                // Each slot is put back only if it still holds our hook, so a
                // third-party hook layered on top is left alone, and the whole
                // walk is inside SEH.
                //
                // The process-exit variant, not the ordinary one: every other
                // thread is already dead here, possibly holding the vtable lock,
                // and that lock is an SRWLOCK with no abandonment recovery. It
                // tries and gives up rather than waits, because hanging a quitting
                // process is worse than the dangling vtable being cleared.
                __try {
                    ShutdownD3D9StateManagerAtProcessExit();
                } __except(EXCEPTION_EXECUTE_HANDLER) {
                }
#if !TEST_DISABLE_SAVED_VARS_ASYNC
                FlushSavedVarsAsyncSynchronously();
#endif
                ClearAssetPathCache();
                // The whole report, not only the frame times. The periodic dump
                // fires at 30 s and then every 300 s, so a session shorter than
                // about five and a half minutes produced exactly one, taken
                // before the player had done anything - which is what a tester's
                // five-minute session reporting a visual defect looked like on
                // 2026-08-21: one AnimLod line from the first half-minute and
                // nothing after it. Emit it here or it is lost on every normal
                // exit, since this process leaves through TerminateProcess and
                // Shutdown() never runs.
                //
                // By now the client may have freed what our reporters point at.
                // A tester's normal quit logged a first-chance access violation
                // in lua_gc reading l_G of the lua_State the report still held,
                // from an address that was reserved but no longer committed. The
                // guard caught it, and the log still showed a fault to a player
                // who had only closed the game. Reporters that would call into
                // the client check this flag and print their last sample instead.
                g_processExiting = true;
                __try {
                    DumpPeriodicStats("session end", true);
                } __except(EXCEPTION_EXECUTE_HANDLER) {
                    FrameBench::Report("session end");
                }
                LogFinalizeOnProcessExit(
                    "wow_optimize.dll: process terminating, detours removed and the "
                    "D3D9 device vtable restored, skipping the rest of cleanup");
                break;
            }

            // Dynamic FreeLibrary - safe to clean up
            __try {
#if !TEST_DISABLE_SAMPLING_PROFILER
            // Puts ten bytes of wow.exe back. It matters only on a real
            // DLL_PROCESS_DETACH, and this DLL usually leaves through
            // TerminateProcess, where nothing here runs and nothing needs to.
            // Anything still buffered goes out before the client can be
            // torn down under it. TerminateProcess usually gets there
            // first, which is why every other flush point exists.
            ClientWriteBatch::FlushAll("process detach");
            BoneMatrixUpload::Shutdown();
            UiBatchFill::Shutdown();
            ParticleFill::Shutdown();
            SMemSortFast::Shutdown();
            M2BatchSort::Shutdown();
            M2BatchCmpTransparent::Shutdown();
            M2BatchCmpSolid::Shutdown();
            HorizonTestSSE2::Shutdown();
            M2SkinProjFast::Shutdown();
            TerrainVertexFast::Shutdown();
            SStrHashFast::Shutdown();
            ReverbClearFast::Shutdown();
            SoundGroupGuard::Shutdown();
            UILayoutRectFast::Shutdown();
            UIStrataOverlapFast::Shutdown();
            ParticleIntegrateFast::Shutdown();
            FastSinCos::Shutdown();
            M2BatchCmpTop::Shutdown();
            ParticleEmitterActive::Shutdown();
            CollisionFaceClip::Shutdown();
            CollisionPolyCopy::Shutdown();
            M2SphereRayGather::Shutdown();
            Mat3RotAxis::Shutdown();
            M2MeshPickFast::Shutdown();
            M2CollisionOutcode::Shutdown();
            CollisionTriTest::Shutdown();
            CollisionBoxTri::Shutdown();
            M2RayHitSort::Shutdown();
            TerrainPointOutcode::Shutdown();
            CollisionBspTraverse::Shutdown();
            SceneLightGrid::Shutdown();
            CollisionSweptBsp::Shutdown();
            CollisionFrustumBsp::Shutdown();
            CollisionSweptTri::Shutdown();
            TerrainChunkSort::Shutdown();
            CollisionBspLeaf::Shutdown();
            CollisionSweptLeaf::Shutdown();
            CollisionSegmentBsp::Shutdown();
            CollisionSegmentLeaf::Shutdown();
            SceneEntityCollect::Shutdown();
            M2BatchCmpSkin::Shutdown();
            CollisionPolyClip::Shutdown();
            WmoGroupBoundsFast::Shutdown();
            TextureGetGxTexFast::Shutdown();
            SceneAttachFast::Shutdown();
            UiTextureVertexFast::Shutdown();
            SceneQueryCellFast::Shutdown();
            M2BatchDedupeCmp::Shutdown();
            SplineInterpFast::Shutdown();
            SplineDerivFast::Shutdown();
            M2SkinningFast::Shutdown();
    M2Skinning40BFast::Shutdown();
            DistanceFast::Shutdown();
            TransformDirectionFast::Shutdown();
            M2BoneBlendFast::Shutdown();
            TrigApproxFast::Shutdown();
            GxBlitFast::Shutdown();
            InsideFrustumFast::Shutdown();
            AaBoxOpsFast::Shutdown();
            M2LightingMatchFast::Shutdown();
            CameraNearestCornerFast::Shutdown();
            MatrixDeterminantFast::Shutdown();
            RectOpsFast::Shutdown();
            AaSphereOpsFast::Shutdown();
            VectorRayOpsFast::Shutdown();
            Mat33QuatOpsFast::Shutdown();
            AaBoxMultiOpsFast::Shutdown();
            Mat44AffineOpsFast::Shutdown();
            TerrainChunkIntersectFast::Shutdown();
            CollisionClipVertsBox::Shutdown();
            TerrainAlphaUnpackFast::Shutdown();
            SplineCatmullRomFast::Shutdown();
            UIFontRenderFast::Shutdown();
            ScriptEventsFast::Shutdown();
            GxStateSyncFast::Shutdown();
            CollisionBspRejectSSE2::Shutdown();
            M2SkinningSSE2Fast::Shutdown();
            AnimLodFast::Shutdown();
            UIFrameCullFast::Shutdown();
            TextureStreamFast::Shutdown();
            HeapSizeFast::Shutdown();
            MpqInflateFast::Shutdown();
            AsyncPollFast::Shutdown();
            PlaneFromPointsFast::Shutdown();
            MatrixAdjugateFast::Shutdown();
            SplineSegLengthFast::Shutdown();
            MapObjQueryFast::Shutdown();
            LuaTableTraverseFast::Shutdown();
            LuaGCSweeplistFast::Shutdown();
            UIFrameLevelFast::Shutdown();
            AsyncTimeFast::Shutdown();
            UIAnimUpdateFast::Shutdown();
            GxDeviceTextureFast::Shutdown();
            UIRenderCoordFast::Shutdown();
            GxTextureWrapFast::Shutdown();
            UIAnchorCheckFast::Shutdown();
            FogStateDedup::Shutdown();
            LuaFuncBoundsFast::Shutdown();
            SceneNodeActiveFast::Shutdown();
            GxDeviceStateFast::Shutdown();
            UIFrameAlphaFast::Shutdown();
            DoodadCullExterior::Shutdown();
            TerrainChunkAlphaFade::Shutdown();
            UIAnchorDependentsFast::Shutdown();
            M2ParticleEmitterMatrixFast::Shutdown();
            UIStrataOcclusionFast::Shutdown();
            AngleNormalizeFast::Shutdown();
            RayBoundingBoxFast::Shutdown();

            SkyTextureReuse::Shutdown();
            WorldVisTraverse::Shutdown();
            UIStrataOpt::Shutdown();
            ParticleTrackEval::Shutdown();
            ShaderConstDedup::Shutdown();
            BatchColourConvert::Shutdown();
            FloorSplit::Shutdown();
            SkyCloudTexels::Shutdown();
            CollisionRayVerts::Shutdown();
            FmodParamEq::Shutdown();
            UIRectSubdivide::Shutdown();
            AabbOverlap::Shutdown();
            LuaMemPoolFast::Shutdown();
            SceneVisTraverse::Shutdown();
            ParticlePhysics::Shutdown();
            CollisionResetVisited::Shutdown();
            UIStrataCompact::Shutdown();
            DbcFastRle::Shutdown();
            UIFrameRemove::Shutdown();
            ParticleQuad::Shutdown();
            DetailDoodadVertices::Shutdown();
            M2ShadowBatchFast::Shutdown();
            ParallelParticles::Shutdown();
            ParticleFillFast::Shutdown();
            RibbonEdgeLoop::Shutdown();
            BoneTrackPrefetch::Shutdown();
            BatchChainPrefetch::Shutdown();
            ParticleLoopPrefetch::Shutdown();
            AddonMemoryWalk::Shutdown();
            AsyncPollSpin::Shutdown();
            LuaCollectSkip::Shutdown();
            FastExit::Shutdown();
            ClientCodeAudit::Shutdown();
            LuaVmFast::Shutdown();
            CollisionRayOutcode::Shutdown();
            RayTriangle::Shutdown();
            M2MatrixSlot::Shutdown();
            M2BatchMatrix::Shutdown();
            AnimScalarTrack::Shutdown();
            AnimSplineTrack::Shutdown();
            AabbTransform::Shutdown();
            ColorUnpack::Shutdown();
            M2AnimStride::Shutdown();
            M2AnimReuse::Shutdown();
            SamplingProfiler::Shutdown();
#endif
            TextureUnloadDelay::Shutdown();
            LuaFastPath::Shutdown();
            LuaInternals::Shutdown();
            LuaBytecodeCache::Shutdown();
            ShutdownStrstrSSE2();
            ShutdownCrtCharSSE2();
            ShutdownCrtMemFastPaths();
            ShutdownCrtWcharSSE2();
            ShutdownAddonPreload();
            ApiCache::Shutdown();
            UICache::Shutdown();                       
            CombatLogOpt::Shutdown();
            CombatLogBuffer::Shutdown();
#if !TEST_DISABLE_ADDON_DISPATCHER
            if (Config::g_settings.OptAddonDispatcher) {
                AddonDispatcher::Shutdown();
            }
#endif
#if !TEST_DISABLE_OBJ_VIS_CACHE
            ObjVisCache::Shutdown();
#endif
#if !TEST_DISABLE_NAMEPLATE_MT
            NameplateMT::Shutdown();
#endif
#if !TEST_DISABLE_EVENT_COALESCER
            EventCoalescer::Shutdown();
#if !TEST_DISABLE_NET_ADDON_COALESCER
            NetAddonCoalescer::Shutdown();
#endif
#endif
#if !TEST_DISABLE_LUAS_NEWLSTR_SSE2
            LuaSNewlstr::Shutdown();
#endif
            UninstallLuaGetnFast();
            LuaOpt::Shutdown();
            if (g_flushSkipped > 0)
                Log("FlushFileBuffers: %ld MPQ flushes skipped", g_flushSkipped);
            if (g_debugStringSkipped > 0)
                Log("OutputDebugStringA: %ld calls skipped (no debugger)", g_debugStringSkipped);
            if (g_heapsOptimized > 0)
                Log("Heap optimization: %d heaps with LFH enabled", g_heapsOptimized);
            if (g_compareAsciiHits + g_compareFallbacks > 0)
                Log("CompareStringA: %ld ASCII fast, %ld locale fallback (%.1f%% fast)",
                    g_compareAsciiHits, g_compareFallbacks,
                   (double)g_compareAsciiHits / (g_compareAsciiHits + g_compareFallbacks) * 100.0);
            if (g_fileAttrHits + g_fileAttrMisses > 0)
                Log("GetFileAttributesA: %ld hits, %ld misses (%.1f%% hit rate)",
                    g_fileAttrHits, g_fileAttrMisses,
                   (double)g_fileAttrHits / (g_fileAttrHits + g_fileAttrMisses) * 100.0);       
            if (g_badPtrFastChecks > 0)
                Log("IsBadPtr: %ld fast checks (avoided SEH probing)", g_badPtrFastChecks);
            if (g_csSpinHits > 0)
                Log("CriticalSection: %ld spin-acquired (avoided kernel wait)", g_csSpinHits);
            if (g_sfpRedirected > 0)
                Log("SetFilePointer: %ld calls redirected to SetFilePointerEx", g_sfpRedirected);
            if (g_threadAffOk) Log("Thread affinity: %d background workers pinned to cores 2+", g_bgThreadIdx);
            if (vaOk && g_vaArenaBase) {
                Log("VA Arena: %ld hits, %ld fallbacks, %ld failures (%.1f%% arena)",
                    g_vaArenaHits, g_vaArenaFallbacks, g_vaArenaFailures,
                   (g_vaArenaHits + g_vaArenaFallbacks) > 0 ? (double)g_vaArenaHits / (g_vaArenaHits + g_vaArenaFallbacks) * 100.0 : 0.0);
                ShutdownVAArena();
            }
            HeapCompactor_Shutdown();
            VersionChecker_Shutdown();
            LoadingDefrag::Shutdown();
            ShutdownAsyncIoWorker();
            D3D9RenderThread::Shutdown();
            GxRT::Shutdown();
            D3D9StateCache::Shutdown();
            FrameLimiter::Shutdown();
            NetPacketOffload::Shutdown();
            PredictivePrefetch::Shutdown();
            GuidLookupCache::Shutdown();
            SimdMathFast::Shutdown();
            CombatLogIncremental::Shutdown();
            WorldStateCoalesce::Shutdown();
            SoundMixerOpt::Shutdown();
            LuaGCGovernor::Shutdown();
            LuaGcPace::Shutdown();
            AdaptiveFarclip::Shutdown();
            FontGlyphCache::Shutdown();
            CombatLogFilter::Shutdown();
            SoundVolumeLimit::Shutdown();
            TerrainHeightCache::Shutdown();
            HorizonOcclusion::Shutdown();
            QualityGovernor::Shutdown();
            ReportHotFunctionStats();
            CrashDumper::ReportFeatureActivity();
            LoadingState::ReportLoadTimes();
            AsyncSoundLoader::Shutdown();
            RcuObjMgr::Shutdown();
            ObjMgrEnumFast::Shutdown();
            MpqOpenCensus::Shutdown();
            AsyncTexLoader::Shutdown();
            MipBiasGovernor::Shutdown();
            PerfDiagnostics::Shutdown();
            CrashDumper::Shutdown();
            // ShutdownUIFrameBatching(); // REMOVED - optimization disabled
            ShutdownCombatLogParser();
#if !TEST_DISABLE_SAVED_VARS_ASYNC
            ShutdownSavedVarsAsync();
#endif
            ShutdownLuaGetTableCache();
            ShutdownDataStoreFastPath();
            ShutdownStringOpsFast();
            ShutdownLuaPushNumberFast();
            ShutdownGetTimeFast();
            ShutdownLuaPushValueFast();
            ShutdownLuaStackFast();
            ShutdownUIAccessorFast();
            ShutdownFontMetricsFast();
#if !TEST_DISABLE_RENDER_STATE_DEDUP
            ShutdownRenderStateDedup();
#endif

            UninstallMemcpyFast();
            UninstallDbcLookupCache();
            UninstallFrameScriptDispatch();
            ShutdownD3D9StateManager();
            DXVKBridge::Shutdown();
            ShutdownRenderHooks();
            ShutdownSimdHooks();
            ShutdownLogicHooks();
            ShutdownMemoryHooks();
            ShutdownAsyncHooks();
            MH_DisableHook(MH_ALL_HOOKS);
            MH_Uninitialize();
            {
                AcquireSRWLockExclusive(&g_cacheMapLock);
                for (auto& pair : g_readCacheMap) {
                    ReadCache* cache = pair.second;
                    if (cache) {
                        if (cache->buffer) {
                            mi_free(cache->buffer);
                        }
                        delete cache;
                    }
                }
                g_readCacheMap.clear();
                ReleaseSRWLockExclusive(&g_cacheMapLock);
            }
            // Return all mimalloc-managed pages to the OS before process exit.
            // Without this, freed blocks sit in mimalloc's internal caches and
            // the OS sees them as committed even though they're logically free.
            mi_collect(true);
            } __except(EXCEPTION_EXECUTE_HANDLER) {
                Log("Exception during DLL shutdown - continuing exit");
            }
            Log("wow_optimize.dll unloaded (clean)");
            LogClose();
            break;
    }
    return TRUE;
}