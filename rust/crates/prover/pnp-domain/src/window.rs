//! Host-free ABI of a numerator register program and its window inputs.
//! Field elements remain type-erased; the native host supplies 32-byte Fq.

/// Load a constant: `c` indexes the program's constants.
pub const OP_CONST: u8 = 0;
/// Load band `c` at rotation slot `a` of the program's rotations.
pub const OP_BAND: u8 = 1;
/// Load window-local input `c`: `l0`, `l_last`,
/// `l_active`, `beta_term`, at the window's row.
pub const OP_LOCAL: u8 = 2;
/// `dst = -a`.
pub const OP_NEG: u8 = 3;
/// `dst = a + b`.
pub const OP_ADD: u8 = 4;
/// `dst = a - b`.
pub const OP_SUB: u8 = 5;
/// `dst = a * b`.
pub const OP_MUL: u8 = 6;

/// How many window-local inputs there are.
pub const LOCALS: usize = 4;

/// One op: `code` is one of the `OP_*`, `dst` the register written, `a`
/// and `b` the registers read (or, for [`OP_BAND`], `a` the rotation
/// slot), `c` the constant, band or local index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct WOp {
    /// One of the `OP_*`.
    pub code: u8,
    /// The register written.
    pub dst: u16,
    /// First operand register, or the rotation slot of [`OP_BAND`].
    pub a: u16,
    /// Second operand register.
    pub b: u16,
    /// Constant, band or local index.
    pub c: u32,
}

impl WOp {
    /// The op as four 32-bit words — the wire form the device reads:
    /// `[code, dst, a | b << 16, c]`.
    pub fn words(&self) -> [u32; 4] {
        [
            self.code as u32,
            self.dst as u32,
            self.a as u32 | (self.b as u32) << 16,
            self.c,
        ]
    }
}

/// One window for the device, type-erased: 32-byte elements at the
/// pointers, counts in elements. The program's ops are given as is.
pub struct WindowCall<'a> {
    /// The program's ops.
    pub ops: &'a [WOp],
    /// The constants, `consts_len` elements of 32 bytes.
    pub consts: *const u8,
    /// How many constants.
    pub consts_len: usize,
    /// The rotation slots.
    pub rotations: &'a [i32],
    /// Registers the program needs.
    pub regs: usize,
    /// The register holding the row's value.
    pub out_reg: u16,
    /// Each band's rows (pointer, elements).
    pub bands: &'a [(*const u8, usize)],
    /// The four locals, each `rows` elements.
    pub locals: [*const u8; LOCALS],
    /// The bands' global row at index 0.
    pub base: usize,
    /// The domain size.
    pub n: usize,
    /// The window's first global row.
    pub start: usize,
    /// The window's rows.
    pub rows: usize,
    /// Where the window's `rows` elements go.
    pub out: *mut u8,
}
