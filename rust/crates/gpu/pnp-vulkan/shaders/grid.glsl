// The linear thread index, under the 2-D workgroup fold.
//
// `maxComputeWorkGroupCount[0]` is 65535 on a large share of the Android fleet
// — it is the Vulkan spec's mandated minimum and SwiftShader reports exactly
// that — and exceeding it is not a clamp: `vkCmdDispatch` with an out-of-range
// count is undefined behaviour, which in practice is a hang, a
// VK_ERROR_DEVICE_LOST, or silently missing output.
//
// This crate exceeds 65535 groups at sizes its own suite runs. With the default
// 8-bit signed window there are 32 windows, so n = 2^17 gives 4 194 304
// (point, window) pairs and, at a 64-wide workgroup, 65 536 groups — one over
// the limit. At the 2-bit window the differential suite also runs there are 128
// windows, and n = 32 768 reaches the same 65 536.
//
// So the host folds past the limit (`Gpu::grid_1d`) and every kernel computes
// its linear index HERE. A kernel that reads `gl_GlobalInvocationID.x` alone is
// correct until the first launch that needs folding and wrong after it, which
// is the worst failure shape there is. The y extent may overshoot the thread
// count, so each kernel's `if (gid >= total) return;` is mandatory, not
// defensive.

#ifndef PNP_GRID_GLSL
#define PNP_GRID_GLSL

uint pnp_gid() {
    return gl_GlobalInvocationID.y * (gl_NumWorkGroups.x * gl_WorkGroupSize.x)
         + gl_GlobalInvocationID.x;
}

#endif // PNP_GRID_GLSL
