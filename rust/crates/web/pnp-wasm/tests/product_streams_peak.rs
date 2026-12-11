//! The product phases' allocator levels on the browser's configuration: the
//! bridge's flight (`Bridge::msm_g1_blocks` — block `j` with the agent
//! while the scan computes block `j + 1` and its words are made), a paged
//! SRS (its pooled `96·M` base block), and the rule's scan steps
//! (`Budget::product_streams`, reached through the Device path:
//! `stream::blocks_in_flight` answered by the installed bridge as
//! `pnpw_gpu_install` answers it).
//!
//! `pnp-prover`'s paged_peak bounds the streamed phases on the CPU backend
//! with a resident SRS at the forced step; nothing else measures this one.
//! One paged proof of the proxy at k=15 on one thread at the least budget
//! where the rule streams both kinds (2.5 MiB: MSM blocks of 2^13 rows,
//! scan steps of 2^12), in a child process of this binary, with the streams
//! on and then off (the host's switch, `stream::set_product_streams`). What
//! is held:
//!
//! - WHAT A STREAMED PRODUCT HOLDS. The agent's stand-in reads the
//!   allocator when a request is handed to it — the module's own bytes at
//!   that instant, none of the stand-in's. A product streamed from its scan
//!   stands, at its requests, where the same product committed after its
//!   scan stands, the scan's inputs higher (`2(d − 2)` blocks of the step,
//!   a lookup's four) and nothing else: the output block is the
//!   commitment's own scalar block. Every other lone column's stream stands
//!   where it stood. (Measured: 240 and 96 bytes off the scan's inputs.)
//! - NOTHING OF A BLOCK IS HELD TWICE. Between a request's submit and its
//!   wait the next block is read (or scanned) and its words made; the
//!   level then is the level at the submit, but for what the next block's
//!   words are larger by — the words of the block in flight are let go
//!   before the next are made. (Measured: 144 bytes.)
//! - THE PHASES. Each product phase's peak streamed is the vanishing
//!   phase's — one lone commitment beside the kept transform scratch —
//!   plus the scan's inputs, within the model's streamed term plus the
//!   fixed term, and within the same phase's peak with the streams off
//!   plus the scan's inputs and half an output block; with the streams off
//!   it is within the phase's term.
//! - THE BYTES. Both proofs are the resident prover's.
//!
//! What it cannot see: a scan kept through its product's transform. The
//! transform stands under the commitment by more than the scan's inputs,
//! so no peak moves, and no request is made while it runs.
//!
//! The counter is `pnp-metrics`' live-bytes tracker over the system
//! allocator: the crate's own (`track-alloc`, on by default) where it is
//! installed, this binary's where the crate is built without it — one
//! global allocator a process, the same counter either way.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use group::Group;
use midnight_curves::G1Projective;
use pnp_accel::{words, CpuBackend, MsmBackend, MsmBlocks, MsmJob, MsmManyBlocks};
use pnp_keygen::v2::{KeyHead, PagedSrs, SrsSource};
use pnp_metrics::wasm::{live_bytes, reset_peak_live};
use pnp_prover::diagnostics;
use pnp_store::{Blob, Budget, FileBlob, FloorOverheads, PhaseShape, Store};
use pnp_wasm::gpu::{Bridge, Flight};
use pnp_workload::dynamic;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

#[cfg(not(feature = "track-alloc"))]
#[global_allocator]
static ALLOC: pnp_metrics::wasm::Tracking<std::alloc::System> =
    pnp_metrics::wasm::Tracking::new(std::alloc::System);

/// The proxy's witness bytes (k=15: four MSM blocks a column at the
/// budget below, and a sixteenth of the files a k=17 proof rewrites) and
/// the seeds `pnp-prover`'s paged_peak proves its proxy with.
const WITNESS: usize = 512;
const SEED: u64 = 7;
const RNG_SEED: u64 = 11;
/// The threads the children run on (`RAYON_NUM_THREADS`), and so the
/// budget's: the rule's least scan step is a chunk a thread, and at a
/// small `k` the proxy's two product kinds both stream only at one thread
/// (2.5 to 10 MiB) or two (5 to 10 MiB; at four the lookups' alone, from
/// eight neither — the commitment's bucket scratch a thread takes the
/// room). One thread: the smallest budget, so the most blocks a column.
const THREADS: &str = "1";
/// Scalars the stand-in agent decodes and sums at a time.
const PIECE: usize = 1024;

fn mib(b: u64) -> f64 {
    b as f64 / 1048576.0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn scratch_dir() -> std::path::PathBuf {
    std::env::var_os("PNP_SCRATCH_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

/// The phase a stage boundary closes (`pnp-prover`'s paged_peak names).
fn phase_of(stage: &str) -> Option<&'static str> {
    Some(match stage {
        "products.done" => "products",
        "lookups.products.done" => "lookup_products",
        "vanishing.done" => "vanishing",
        _ => return None,
    })
}

/// The agent, standing in: a request is summed on the CPU from the words
/// it was handed at its submit and only the answers are kept, so the
/// bridge has its block in flight — it makes the next block and its words
/// before it waits — and none of the request stays in this process, as
/// the host's ring sits outside the module's linear memory. The words are
/// decoded `PIECE` scalars at a time, so what the stand-in allocates is
/// one piece's scalars and bases.
#[derive(Default)]
struct Agent {
    held: Mutex<Option<Vec<G1Projective>>>,
}

/// One lone column's stream through the bridge (`msm_g1_blocks`), as the
/// agent saw it: its requests, the rows of the largest, the allocator's
/// highest level at a request's submit — read as the agent is entered, so
/// the module's bytes and none of the stand-in's — and the most the level
/// rose between a request's submit and its wait beyond what the next
/// request's words are larger by (a column's first rows may be a block of
/// a few tens before its whole blocks: the words of the block after it are
/// made while it flies, and they are that much more).
#[derive(Clone, Copy, Default, Debug)]
struct Lone {
    requests: u32,
    rows: usize,
    level: u64,
    excess: i64,
}

static LONE: Mutex<Option<Lone>> = Mutex::new(None);
static LONES: Mutex<Vec<Lone>> = Mutex::new(Vec::new());
/// The request last submitted in the stream: its rows, the level at its
/// submit, and — once it was waited for — how far the level had risen.
static FLOWN: Mutex<Option<(usize, u64, Option<i64>)>> = Mutex::new(None);

/// The request before `next_rows` (0: the stream's end) is settled: its
/// rise, less the words the next request has more than it.
fn settle(l: &mut Lone, next_rows: usize) {
    if let Some((rows, _, Some(rise))) = FLOWN.lock().unwrap().take() {
        let more = next_rows.saturating_sub(rows) * words::SCALAR_WORDS * 4;
        l.excess = l.excess.max(rise - more as i64);
    }
}

impl Flight for Agent {
    fn submit(&self, scalars: &[u32], bases: &[u32], n: usize, jobs: usize) -> i32 {
        let level = live_bytes().expect("the tracking allocator is installed");
        if let Some(l) = LONE.lock().unwrap().as_mut() {
            settle(l, n);
            l.requests += 1;
            l.rows = l.rows.max(n);
            l.level = l.level.max(level);
            *FLOWN.lock().unwrap() = Some((n, level, None));
        }
        assert_eq!(
            (scalars.len(), bases.len()),
            (n * jobs * words::SCALAR_WORDS, n * words::BASE_WORDS)
        );
        let cpu = CpuBackend::default();
        let answers = scalars
            .chunks(n.max(1) * words::SCALAR_WORDS)
            .map(|job| {
                let mut acc = G1Projective::identity();
                for (s, b) in job
                    .chunks(PIECE * words::SCALAR_WORDS)
                    .zip(bases.chunks(PIECE * words::BASE_WORDS))
                {
                    let s = words::scalars_from_words(s).expect("canonical scalar words");
                    let b = words::bases_from_words(b).expect("whole bases");
                    acc += cpu.msm_g1(&s, &b);
                }
                acc
            })
            .collect();
        assert!(
            self.held.lock().unwrap().replace(answers).is_none(),
            "two requests in flight at once"
        );
        0
    }

    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn wait(&self, out: &mut [u32]) -> i32 {
        let level = live_bytes().expect("the tracking allocator is installed");
        if LONE.lock().unwrap().is_some() {
            if let Some((_, at, rise)) = FLOWN.lock().unwrap().as_mut() {
                *rise = Some(level as i64 - *at as i64);
            }
        }
        let answers = self
            .held
            .lock()
            .unwrap()
            .take()
            .expect("a wait with nothing in flight");
        assert_eq!(
            out.len(),
            answers.len() * words::POINT_WORDS,
            "room for every job's answer"
        );
        for (w, p) in out.chunks_exact_mut(words::POINT_WORDS).zip(answers) {
            w.copy_from_slice(&words::point_words(p));
        }
        0
    }
}

/// The bridge, every call handed to it as it came; a lone column's stream
/// marked for the agent.
struct Tap(&'static Bridge);

impl MsmBackend for Tap {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn msm_g1(
        &self,
        scalars: &[midnight_curves::Fq],
        bases: &[midnight_curves::G1Affine],
    ) -> G1Projective {
        self.0.msm_g1(scalars, bases)
    }
    fn msm_g1_many(&self, jobs: &[MsmJob<'_>]) -> Vec<G1Projective> {
        self.0.msm_g1_many(jobs)
    }
    fn fuses_batches(&self) -> bool {
        self.0.fuses_batches()
    }
    fn batches_distinct_bases(&self) -> bool {
        self.0.batches_distinct_bases()
    }
    fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
        assert!(
            LONE.lock()
                .unwrap()
                .replace(Lone {
                    excess: i64::MIN,
                    ..Lone::default()
                })
                .is_none(),
            "one stream at a time"
        );
        let p = self.0.msm_g1_blocks(blocks);
        let mut lone = LONE.lock().unwrap().take().expect("this stream's");
        settle(&mut lone, 0);
        LONES.lock().unwrap().push(lone);
        p
    }
    fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
        self.0.msm_g1_many_blocks(acc, blocks)
    }
}

static BRIDGE: OnceLock<&'static Bridge> = OnceLock::new();

/// The bridge over the stand-in agent as the MSM backend, and the paged
/// prover's question answered as `pnpw_gpu_install` answers it: a block is
/// left in flight until the agent is given up on.
fn install() -> &'static Bridge {
    let b: &'static Bridge = Box::leak(Box::new(
        Bridge::new(0, None).with_flight(Box::new(Agent::default())),
    ));
    assert!(
        pnp_accel::set_backend(Box::new(Tap(b))).is_ok(),
        "the slot is this process's"
    );
    assert!(BRIDGE.set(b).is_ok());
    assert!(
        pnp_prover::stream::set_blocks_in_flight(|| BRIDGE.get().is_some_and(|b| !b.stats().2)),
        "the question is this process's"
    );
    b
}

/// The least budget, in 16 KiB steps, at which the rule streams both
/// product kinds at `n`.
fn rule_budget(n: usize, shape: &PhaseShape, threads: usize) -> Budget {
    (1u64 << 20..64 << 20)
        .step_by(16 << 10)
        .map(|resident_bytes| Budget {
            resident_bytes,
            threads,
        })
        .find(|b| matches!(b.product_streams(n, shape), (Some(_), Some(_))))
        .expect("a budget where the rule streams both product kinds")
}

/// One paged proof of the proxy over the bridge, a paged SRS on a file,
/// the key index and the scratch on files, with the host's switch over the
/// product streams as `PNP_TEST_STREAMS` says (`on` / `off`). Prints each
/// product phase's allocator peak over the baseline (and the vanishing
/// phase's) as `PNP_PEAK_PHASE <name> <bytes>`, the model's terms as
/// `PNP_MODEL <name> <bytes>`, each lone column's stream as the agent saw
/// it as `PNP_LONE <requests> <rows> <level over the baseline> <excess>`,
/// the proof's SHA-256 as `PNP_PROOF`, and the products streamed, the
/// requests flown and whether the agent was given up on as `PNP_COUNT`. Run by
/// [`product_phases_on_the_bridge_stay_within_their_terms`].
#[test]
#[ignore = "a child of product_phases_on_the_bridge_stay_within_their_terms"]
fn product_streams_peak_child() {
    let streams = match std::env::var("PNP_TEST_STREAMS").as_deref() {
        Ok("on") => true,
        Ok("off") => false,
        other => panic!("PNP_TEST_STREAMS: {other:?}"),
    };
    // The key first, on blst: the bridge has no agent for a request that
    // is not a flight (a native build's imports answer "unavailable", and
    // one such answer gives the agent up), and keygen commits its columns
    // whole.
    let (k, srs, key) = dynamic::keygen_seeded(WITNESS, SEED);
    let n = 1usize << k;
    let dir = scratch_dir();
    let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(
        FileBlob::temp_in(&dir).expect("key index temp file"),
    ));
    let head = KeyHead::from_key(&key, &key_store).expect("key into the index");
    drop(key);
    // The SRS as the browser has it: the published layout in a file, read
    // a block at a time.
    let srs_file = FileBlob::temp_in(&dir).expect("SRS temp file");
    {
        let mut bytes = Vec::new();
        srs.write(
            &mut bytes,
            midnight_proofs::utils::SerdeFormat::RawBytesUnchecked,
        )
        .expect("the SRS's bytes");
        srs_file.write_at(0, &bytes).expect("the SRS into its file");
    }
    drop(srs);
    let srs = SrsSource::Paged(PagedSrs::open(Box::new(srs_file)).expect("open the paged SRS"));
    let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(
        FileBlob::temp_in(&dir).expect("scratch temp file"),
    ));
    assert!(
        !pnp_accel::backend_installed(),
        "the slot is this process's"
    );
    let bridge = install();
    pnp_prover::stream::set_product_streams(streams);

    let cs = &head.circuit;
    let products = cs.permutation_columns.chunks(cs.degree - 2).count();
    let bands = head.fixed_lagrange.len()
        + cs.num_advice
        + cs.num_instance
        + head.perm_lagrange.len()
        + products
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let reach = pnp_prover::core::NumeratorPlans::compile(cs).reach(cs.blinding_factors);
    let shape = PhaseShape {
        bands,
        reach,
        advice: cs.num_advice,
        lookups: cs.lookups.len(),
        degree: cs.degree,
        point_sets: 0,
    };
    let budget = rule_budget(n, &shape, rayon::current_num_threads());
    let (Some(sp), Some(sl)) = budget.product_streams(n, &shape) else {
        unreachable!("rule_budget")
    };
    let msm = budget.msm_block_rows_for(n, 1);
    assert!(
        !budget.commits_in_pairs(n) && n >= 2 * msm,
        "k={k}: the rule wants a column of two MSM blocks or more"
    );
    assert!(
        msm >= 4096,
        "the commitment's term is read off the vanishing phase's, which takes at least 4096 rows"
    );

    // The model's terms: the streamed phase is the scan's inputs at its
    // step (`2(d−2)` blocks, a lookup's four) beside one streamed
    // commitment — the vanishing phase's term without its transform
    // scratch — and the transform scratch; `phases` charges each phase the
    // larger of that and the scan's own blocks.
    let over = FloorOverheads::native();
    let phases = budget.phases(n, &shape, &over);
    let term = |name: &str| phases.iter().find(|p| p.0 == name).unwrap().1;
    let fft = 64 * budget.block_rows(n) as u64;
    let commit = term("vanishing") - fft;
    let (sp, sl) = (sp as u64, sl as u64);
    let scan = [
        ("products", 32 * 2 * (cs.degree as u64 - 2) * sp, sp),
        ("lookup_products", 32 * 4 * sl, sl),
    ];
    for (name, inputs, step) in scan {
        println!("PNP_MODEL {name}_scan {inputs}");
        println!("PNP_MODEL {name}_out {}", 32 * step);
        println!("PNP_MODEL {name} {}", inputs + commit + fft);
    }
    println!("PNP_MODEL products_phase {}", term("products"));
    println!(
        "PNP_MODEL lookup_products_phase {}",
        term("lookup products")
    );
    println!("PNP_MODEL fixed {}", budget.fixed_bytes(&over));
    println!("PNP_MODEL msm_block {msm}");
    println!("PNP_MODEL budget {}", budget.resident_bytes);
    eprintln!(
        "k={k}, {} threads, budget {:.2} MiB: msm block {msm}, transform block {}, scan steps {sp} / {sl}, products {products}, lookups {}",
        budget.threads,
        mib(budget.resident_bytes),
        budget.block_rows(n),
        cs.lookups.len()
    );

    let streamed = pnp_prover::stream::products_streamed();
    let flown = bridge.flown();
    diagnostics::clear();
    diagnostics::set_enabled(true);
    diagnostics::set_phase_peaks(true);
    reset_peak_live();
    let base = live_bytes().expect("the tracking allocator is installed");
    let proof = dynamic::prove_paged(
        WITNESS,
        k,
        &srs,
        &head,
        &key_store,
        &scratch,
        &budget,
        SEED,
        ChaCha8Rng::seed_from_u64(RNG_SEED),
    );
    diagnostics::set_phase_peaks(false);
    diagnostics::set_enabled(false);
    for s in diagnostics::take() {
        if let Some(name) = phase_of(s.stage) {
            println!(
                "PNP_PEAK_PHASE {name} {}",
                s.allocator_peak_bytes.unwrap_or(0).saturating_sub(base)
            );
        }
    }
    for l in LONES.lock().unwrap().iter() {
        println!(
            "PNP_LONE {} {} {} {}",
            l.requests,
            l.rows,
            l.level.saturating_sub(base),
            l.excess
        );
    }
    println!("PNP_PROOF {}", hex(&Sha256::digest(&proof)));
    println!(
        "PNP_COUNT streamed {}",
        pnp_prover::stream::products_streamed() - streamed
    );
    println!("PNP_COUNT products {products}");
    println!("PNP_COUNT lookups {}", cs.lookups.len());
    println!("PNP_COUNT flown {}", bridge.flown() - flown);
    println!("PNP_COUNT gave_up {}", bridge.stats().2 as u32);
}

/// What one child printed: its named values, its lone columns' streams in
/// the order they were committed, its proof.
struct Run {
    values: BTreeMap<String, u64>,
    lones: Vec<Lone>,
    proof: String,
}

impl std::ops::Index<&str> for Run {
    type Output = u64;
    fn index(&self, name: &str) -> &u64 {
        self.values
            .get(name)
            .unwrap_or_else(|| panic!("the child printed no {name}"))
    }
}

fn run(streams: &str) -> Run {
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("this test binary"));
    cmd.args([
        "--ignored",
        "--exact",
        "product_streams_peak_child",
        "--nocapture",
        "--test-threads=1",
    ]);
    cmd.env("PNP_TEST_STREAMS", streams)
        .env("RAYON_NUM_THREADS", THREADS);
    let out = cmd.output().expect("the child runs");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "child ({streams}) failed:\n{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    eprint!("{}", String::from_utf8_lossy(&out.stderr));
    let mut r = Run {
        values: BTreeMap::new(),
        lones: Vec::new(),
        proof: String::new(),
    };
    // The harness's `test … ` may share a line with the first print.
    for line in text.lines().filter_map(|l| l.find("PNP_").map(|i| &l[i..])) {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[..] {
            ["PNP_PROOF", h] => r.proof = h.to_owned(),
            ["PNP_LONE", requests, rows, level, excess] => r.lones.push(Lone {
                requests: requests.parse().unwrap(),
                rows: rows.parse().unwrap(),
                level: level.parse().unwrap(),
                excess: excess.parse().unwrap(),
            }),
            [kind @ ("PNP_PEAK_PHASE" | "PNP_MODEL" | "PNP_COUNT"), name, b] => {
                let key = match kind {
                    "PNP_MODEL" => format!("model {name}"),
                    "PNP_COUNT" => format!("count {name}"),
                    _ => name.to_owned(),
                };
                r.values.insert(key, b.parse().unwrap());
            }
            _ => {}
        }
    }
    assert!(!r.proof.is_empty(), "child ({streams}) printed no proof");
    r
}

/// A product streamed from its scan on the bridge, at the rule's steps,
/// over a paged SRS: at its requests it holds what the same product
/// committed after its scan holds, the scan's inputs higher and nothing
/// else; no stream holds more at a request's wait than at its submit; each
/// product phase peaks where a lone commitment's phase does, the scan's
/// inputs higher, within the model's streamed term plus the fixed term —
/// the bound `pnp-admit`'s paged_peak holds every phase to — and within
/// the phase's peak committed after the scans plus the scan's inputs and
/// half an output block (`pnp-prover`'s paged_peak's bound); committed
/// after the scans, within the phase's term. Every product streamed, every
/// request in flight while the next block was made, and both proofs the
/// resident prover's bytes.
#[test]
fn product_phases_on_the_bridge_stay_within_their_terms() {
    let (on, off) = (run("on"), run("off"));

    for (v, streams) in [(&on, "on"), (&off, "off")] {
        assert_eq!(
            v["count gave_up"], 0,
            "streams {streams}: the agent was given up on"
        );
        assert!(
            v["count flown"] > 0,
            "streams {streams}: no request was left in flight"
        );
    }
    let (products, lookups) = (on["count products"] as usize, on["count lookups"] as usize);
    assert!(
        products > 0 && lookups > 0,
        "the proxy has both kinds of product"
    );
    assert_eq!(
        on["count streamed"] as usize,
        products + lookups,
        "streams on: not every product streamed from its scan"
    );
    assert_eq!(off["count streamed"], 0, "streams off: a product streamed");

    let fixed = on["model fixed"];
    let msm = on["model msm_block"];
    eprintln!(
        "budget {:.2} MiB, msm block {msm}, fixed term {:.2} MiB",
        mib(on["model budget"]),
        mib(fixed)
    );
    // The scan's inputs and its output block, by kind.
    let kinds = [("products", products), ("lookup_products", lookups)].map(|(name, count)| {
        (
            name,
            count,
            on[&format!("model {name}_scan")],
            on[&format!("model {name}_out")],
        )
    });
    // What no level here may be off by: a quarter of the smaller output
    // block (a buffer of a scan step's rows is four of them).
    let slack = kinds.iter().map(|k| k.3).min().unwrap() / 4;

    // The lone columns' streams, as the agent saw them: the same streams
    // in both runs, the same requests.
    assert_eq!(
        on.lones.len(),
        off.lones.len(),
        "the two proofs commit the same lone columns"
    );
    let mut higher = Vec::new();
    for (i, (a, b)) in on.lones.iter().zip(&off.lones).enumerate() {
        assert_eq!(
            (a.requests, a.rows),
            (b.requests, b.rows),
            "lone stream {i}: not the same requests in both runs"
        );
        // Nothing of a block is held twice: a sixteenth of a block's words
        // (8 words a scalar) is more than anything measured, a block of
        // words kept across the flight sixteen times it.
        for (l, streams) in [(a, "on"), (b, "off")] {
            assert!(
                l.requests == 0 || l.excess <= (32 * msm / 16) as i64,
                "lone stream {i}, streams {streams}: {} bytes more at a request's wait than at its submit, beyond the next request's larger words ({l:?})",
                l.excess
            );
        }
        if a.level.abs_diff(b.level) > slack {
            higher.push(i);
        }
    }
    // The streams that stand elsewhere are the products', in their order.
    assert_eq!(
        higher.len(),
        products + lookups,
        "streams standing elsewhere with the products streamed: {higher:?}"
    );
    assert!(
        higher.windows(2).all(|w| w[1] == w[0] + 1),
        "the products' streams follow one another: {higher:?}"
    );
    let mut at = higher.iter();
    for (name, count, scan, out) in kinds {
        for &i in at.by_ref().take(count) {
            let (a, b) = (on.lones[i], off.lones[i]);
            assert!(
                a.requests >= 2,
                "{name}, lone stream {i}: a column of one block overlaps nothing"
            );
            assert!(
                a.level > b.level && (a.level - b.level).abs_diff(scan) <= slack,
                "{name}, lone stream {i}: streamed it stands {} bytes over the same product committed after its scan, the scan's inputs are {scan} (an output block is {out})",
                a.level as i64 - b.level as i64
            );
        }
        eprintln!(
            "{name}: at a request {:.3} MiB streamed against {:.3} MiB committed after the scan (scan inputs {:.3} MiB)",
            mib(on.lones[higher[if name == "products" { 0 } else { products }]].level),
            mib(off.lones[higher[if name == "products" { 0 } else { products }]].level),
            mib(scan)
        );
    }

    // The phases' peaks (these include what the stand-in allocates to sum
    // a request, the same in every phase).
    let lone = on["vanishing"];
    for (name, _, scan, out) in kinds {
        let bound = on[&format!("model {name}")] + fixed;
        let phase = on[&format!("model {name}_phase")] + fixed;
        eprintln!(
            "{name}: streamed {:.2} MiB (a lone commitment's phase {:.2} + scan inputs {:.2}; streamed term + fixed {:.2}; output block {:.2}), committed after the scans {:.2} MiB (phase term + fixed {:.2})",
            mib(on[name]),
            mib(lone),
            mib(scan),
            mib(bound),
            mib(out),
            mib(off[name]),
            mib(phase)
        );
        // Two peaks of one process compared, each taken whenever its phase's
        // allocations happened to meet: under load the lone commitment's
        // moved by up to 50 KB between runs, so half an output block (the
        // tolerance the streamed-against-committed check below allows), not
        // the quarter the levels above are held to. The terms below still
        // bound each phase.
        assert!(
            on[name] <= lone + scan + out / 2,
            "{name}: {} bytes streamed against a lone commitment's {lone} and the scan's {scan}",
            on[name]
        );
        assert!(
            on[name] <= bound,
            "{name}: {} bytes streamed on the bridge against a term of {bound}",
            on[name]
        );
        assert!(
            off[name] <= phase,
            "{name}: {} bytes committed after the scans against a term of {phase}",
            off[name]
        );
        assert!(
            on[name] < off[name] + scan + out / 2,
            "{name}: streaming added {} bytes to the phase against the scan's {scan} and an output block of {out}",
            on[name].saturating_sub(off[name])
        );
    }

    // The bytes: both runs, and the resident prover's.
    let (k, srs, key) = dynamic::keygen_seeded(WITNESS, SEED);
    let resident = dynamic::prove(
        WITNESS,
        k,
        &srs,
        &key,
        SEED,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(RNG_SEED),
    );
    let resident = hex(&Sha256::digest(&resident));
    assert_eq!(
        on.proof, off.proof,
        "the streamed proof is not the proof committed after the scans"
    );
    assert_eq!(
        on.proof, resident,
        "the paged proof on the bridge is not the resident prover's bytes"
    );
}
