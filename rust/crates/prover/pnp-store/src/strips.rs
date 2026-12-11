//! Where a column's rows are: in order, or as the four-step transform's
//! first two passes leave them — in its strips or in tiles of a window.
//!
//! The numerator's class columns are read once, by the window loop right
//! after the class transform wrote them. The transform's third pass — the
//! transpose — exists only to put the rows in order for that read: a
//! column volume read in runs of `B / N_b`, interleaved, and written again.
//! A window of a column the transpose has not run on is `N_b` contiguous
//! runs of that column, one per block of the transform, plus its reach —
//! so the window pass reads the runs and interleaves them into the band
//! itself ([`for_each_window_carried`](crate::for_each_window_carried)),
//! and the transpose's two volumes and their cipher are not paid. The band
//! the callback gets is the same rows either way.
//!
//! Where a window's run of one block is too short for that reader — a
//! column of many blocks, a window of few rows — the block pass can put a
//! window's rows together as it writes them instead: the column in
//! **tiles** of a window ([`ColLayout::Tiles`]), a tile one read of
//! consecutive rows whose `N_b` runs the window pass interleaves in memory
//! ([`class_tiles`](crate::class_tiles)). The strips are the tiles of two
//! blocks.

/// How a column's rows are laid out on the store.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ColLayout {
    /// Row `t` at row `t`.
    Natural,
    /// What passes 1 and 2 of the four-step at blocks of `2^log_block` rows
    /// leave (`N_b = n / B ≥ 2`): row `t = N_b·j1 + j2` at
    /// [`pos`](Self::pos)`(t)`.
    Strips {
        /// The transform's block, `B = 2^log_block`.
        log_block: u32,
    },
    /// What the four-step leaves when its block pass writes the column a
    /// tile of `2^log_tile` rows at a time (`pnp_domain`'s
    /// `fft_four_step_tiles_from`): the rows of tile `T` —
    /// `[T·tile, (T + 1)·tile)` — are the same rows of the store, `N_b`
    /// runs of `v = tile / N_b` rows one after another, run `j2` holding
    /// the tile's rows `N_b·q + j2`. A window that is a tile is one read of
    /// consecutive rows, as in a column in order; the transpose is the
    /// interleave of that read's runs ([`class_tiles`](crate::class_tiles)).
    /// `Strips` is this at a tile of two blocks.
    Tiles {
        /// The transform's block, `B = 2^log_block`.
        log_block: u32,
        /// The tile, `2^log_tile` rows: a multiple of `N_b`.
        log_tile: u32,
    },
}

impl ColLayout {
    /// The store row that holds row `t` of an `n`-row column. For
    /// `Strips`, with `w = 2B / N_b` the strip width: `(j1 div w)·2B +
    /// j2·w + (j1 mod w)`. `pnp_domain::strip_row` is the transform's own
    /// statement of it, held equal to this one by `pnp-domain`'s
    /// `tests/four_step.rs`. For `Tiles`, with `v = tile / N_b`:
    /// `(j1 div v)·tile + j2·v + (j1 mod v)` (`pnp_domain::tile_row`, held
    /// equal the same way).
    pub fn pos(self, n: usize, t: usize) -> usize {
        match self {
            ColLayout::Natural => t,
            ColLayout::Strips { log_block } => {
                let block = 1usize << log_block;
                let nb = n >> log_block;
                let w = 2 * block / nb;
                let (j1, j2) = (t / nb, t % nb);
                (j1 / w) * 2 * block + j2 * w + j1 % w
            }
            ColLayout::Tiles {
                log_block,
                log_tile,
            } => {
                let nb = n >> log_block;
                let tile = 1usize << log_tile;
                let v = tile / nb;
                let (j1, j2) = (t / nb, t % nb);
                (j1 / v) * tile + j2 * v + j1 % v
            }
        }
    }
}
