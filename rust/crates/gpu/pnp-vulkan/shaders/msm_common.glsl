// Everything every MSM kernel shares: the field, the curve, the one descriptor
// set layout, the buffer helpers, the digit recoding, and the linear thread
// index.
//
// One descriptor set layout for every MSM kernel. A shader may leave bindings
// unused — Vulkan only requires the shader's used bindings to be a subset of
// the layout — so declaring them all here keeps the host side to a single
// layout, a single pipeline layout and a single descriptor set.
//
// `restrict` is deliberately absent: `bkt` and `part` alias nothing, but the
// verify kernels bind the same buffer to two slots.

#ifndef PNP_MSM_COMMON_GLSL
#define PNP_MSM_COMMON_GLSL

#include "fp.glsl"
#include "curve.glsl"

layout(std430, set = 0, binding = 0) buffer B0  { uint scalars[]; };
layout(std430, set = 0, binding = 1) buffer B1  { uint bases[];   };  // affine, 24 u32
layout(std430, set = 0, binding = 2) buffer B2  { uint counts[];  };  // M+1 entries
layout(std430, set = 0, binding = 3) buffer B3  { uint offs[];    };  // exclusive scan of counts
layout(std430, set = 0, binding = 4) buffer B4  { uint cursor[];  };  // bumped by scatter
layout(std430, set = 0, binding = 5) buffer B5  { uint sorted[];  };  // (point_index << 1) | sign
layout(std430, set = 0, binding = 6) buffer B6  { uint part[];    };  // sub-task partials, 36 u32
layout(std430, set = 0, binding = 7) buffer B7  { uint bkt[];     };  // buckets, 36 u32
layout(std430, set = 0, binding = 8) buffer B8  { uint outp[];    };  // reduce output, 36 u32
layout(std430, set = 0, binding = 9) buffer B9  { uint ntask[];   };  // M+1 entries
layout(std430, set = 0, binding = 10) buffer B10 { uint taskoff[]; }; // exclusive scan of ntask
layout(std430, set = 0, binding = 11) buffer B11 { uint indirect[]; };// vkCmdDispatchIndirect args

layout(push_constant) uniform PC {
    uint n;      // number of points
    uint a;      // kernel-specific
    uint b;      // kernel-specific
    uint c;      // kernel-specific
} pc;

// Set from the host at pipeline creation. Everything that depends on the window
// width is a specialization constant, so sweeping the width costs one pipeline,
// not one GLSL compile — and one build-time SPIR-V module covers every width.
layout(constant_id = 0) const uint WBITS    = 10u;
layout(constant_id = 1) const uint NWINDOWS = 26u;
layout(constant_id = 2) const uint NBUCKETS = 1023u;
layout(constant_id = 3) const uint SIGNED   = 0u;   // 1 => Booth signed digits

// Declared HERE, before grid.glsl, and not in each kernel: GLSL refuses to read
// `gl_WorkGroupSize` before a fixed workgroup size has been declared, and
// `pnp_gid()` needs it. Every MSM kernel is therefore `local_size` wide,
// including the two that only ever use their first thread — they early-return,
// which costs one workgroup of idle lanes once per MSM.
layout(local_size_x_id = 10) in;

#include "grid.glsl"

// ---------------------------------------------------------------------- memory

P1A load_base(uint i) { P1A r; P1A_LOAD(bases, i, r); return r; }
P1  load_bkt(uint i)  { P1 r;  P1_LOAD(bkt, i, r);    return r; }
void store_bkt(uint i, P1 v)  { P1_STORE(bkt, i, v); }
P1  load_part(uint i) { P1 r;  P1_LOAD(part, i, r);   return r; }
void store_part(uint i, P1 v) { P1_STORE(part, i, v); }
void store_out(uint i, P1 v)  { P1_STORE(outp, i, v); }

// ---------------------------------------------------------------------- digits
//
// Two recodings, chosen by the SIGNED specialization constant.
//
// Unsigned: the plain w-bit window, digits 0..2^w-1, NBUCKETS = 2^w - 1.
//
// Signed (radix-2^w Booth): d_i = ((u + (u & 1)) >> 1) - ((u >> w) << w), where
// u is the (w+1)-bit field of the scalar starting at bit w*i - 1 and bit -1 is
// zero. That is the closed form of
//     d_i = -b_{wi+w-1} 2^{w-1} + sum_{j<w-1} b_{wi+j} 2^j + b_{wi-1},
// so it is *local* — no carry has to be propagated between windows, which is
// what lets the histogram and the scatter compute the same digit independently.
// |d| <= 2^{w-1}, so NBUCKETS halves to 2^{w-1}, and the reduction sweep with
// it. NWINDOWS must satisfy NWINDOWS*w >= 256 so the top window's sign bit sits
// above bit 254; scalars are < 2^255, so the recoding is then exact.

void get_digit(uint sbase, uint w, out uint mag, out uint neg) {
    if (SIGNED != 0u) {
        uint u;
        int off = int(w * WBITS) - 1;
        if (off < 0) {
            u = (scalars[sbase] << 1) & ((1u << (WBITS + 1u)) - 1u);
        } else {
            uint word = uint(off) >> 5;
            uint sh = uint(off) & 31u;
            u = (word < 8u) ? (scalars[sbase + word] >> sh) : 0u;
            if (sh + WBITS + 1u > 32u) {
                uint w1 = word + 1u;
                uint hi = (w1 < 8u) ? scalars[sbase + w1] : 0u;
                u |= hi << (32u - sh);
            }
            u &= (1u << (WBITS + 1u)) - 1u;
        }
        uint d = (u + (u & 1u)) >> 1;
        if ((u >> WBITS) != 0u) {
            uint m = (1u << WBITS) - d;
            mag = m;
            neg = (m == 0u) ? 0u : 1u;
        } else {
            mag = d;
            neg = 0u;
        }
    } else {
        uint bit = w * WBITS;
        uint word = bit >> 5;
        uint sh = bit & 31u;
        uint v = (word < 8u) ? (scalars[sbase + word] >> sh) : 0u;
        if (sh + WBITS > 32u) {
            uint w1 = word + 1u;
            uint hi = (w1 < 8u) ? scalars[sbase + w1] : 0u;
            v |= hi << (32u - sh);
        }
        mag = v & ((1u << WBITS) - 1u);
        neg = 0u;
    }
}

#endif // PNP_MSM_COMMON_GLSL
