//! The bridge's flights in whole proofs: `Bridge::msm_g1_many_blocks` (the
//! K-column flight — the seam's zero filter, compacted columns, kept groups,
//! pairs that go whole, a block's largest request last) and
//! `Bridge::msm_g1_blocks` (one column, what a product streamed from its scan
//! rides), on a stand-in agent that answers each request from the words it
//! was handed — so a proof is only right if every request's words, bases and
//! landing were — holds one request at a time as the ring does, and refuses
//! on cue. The paged proof of the workspace's test circuit at three budgets:
//! the advice columns in blocks, some compacted and some kept in one block;
//! commitments in pairs (`Budget::commits_in_pairs`); products streamed
//! (`stream::set_blocks_in_flight`, answered as the browser's host answers
//! it). Each proof is the golden and the proof with no backend; within each
//! block the requests go in ascending rows × jobs and every column with
//! terms is in exactly one of them; and refused at each submit, and in
//! flight at each wait, in turn, the proof is still the golden.
//!
//! The bridge is installed behind a pass-through (`Tap`) that hands it every
//! call as it came and wraps each stream's source only to tell the agent
//! which stream and block a request is of, and what the block's columns
//! hold. The base cache stays off (`Bridge::configure` is never called), so
//! the resident SRS's bases go through the flights, not the one-call path.
//!
//! Its own test binary: the backend slot and the stream gate are the
//! process's.
#![cfg(not(target_arch = "wasm32"))]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use ff::Field;
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::{words, CpuBackend, MsmBackend, MsmBlocks, MsmJob, MsmManyBlocks};
use pnp_store::{Budget, MemBlob, PhaseShape, Store};
use pnp_wasm::gpu::{Bridge, Flight, BUSY, FAILED};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;
const NEVER: u32 = u32::MAX;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `goldens/proofs.txt` of pnp-conformance, `(witness_bytes, seed) -> hash`.
fn golden(size: u32) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens/proofs.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let mut parts = line.split_whitespace();
        let (Some(size), Some(seed), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        map.insert(
            (size.parse::<u32>().unwrap(), seed.parse::<u64>().unwrap()),
            hash.to_owned(),
        );
    }
    map[&(size, SEED)].clone()
}

/// One request the agent took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Request {
    /// The stream it is of, numbered over the process.
    stream: u32,
    /// A K-column stream's (`msm_g1_many_blocks`), not a lone column's.
    many: bool,
    /// The stream's jobs go whole (`MsmManyBlocks::whole_jobs`).
    whole: bool,
    /// The block of its stream, from 0.
    block: u32,
    /// The block's rows: its jobs' length.
    block_rows: usize,
    rows: usize,
    jobs: usize,
}

impl Request {
    fn size(&self) -> usize {
        self.rows * self.jobs
    }

    /// Fewer terms than its block has rows: a compacted column.
    fn compacted(&self) -> bool {
        self.rows < self.block_rows
    }
}

/// The block of a stream being driven on this thread, as its source yielded
/// it: each column's rows when it has a non-zero one, and the requests that
/// carried it.
struct Block {
    stream: u32,
    many: bool,
    whole: bool,
    /// Blocks yielded before this one; `None` before the first.
    index: Option<u32>,
    rows: usize,
    live: Vec<Option<Vec<Fq>>>,
    carried: Vec<u32>,
}

thread_local! {
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static CURRENT: RefCell<Option<Block>> = const { RefCell::new(None) };
}

/// What the agent saw over a proof.
#[derive(Default)]
struct Seen {
    requests: Vec<Request>,
    /// Broken expectations: a column with terms carried by no request or by
    /// two, a job that is no column of its block, a request outside a stream.
    errors: Vec<String>,
}

/// The block's columns all carried once, else an error each.
fn close(b: &Block, seen: &mut Seen) {
    let Some(index) = b.index else { return };
    for (c, (live, &carried)) in b.live.iter().zip(&b.carried).enumerate() {
        if live.is_some() && carried != 1 {
            seen.errors.push(format!(
                "stream {} block {index}: column {c} carried by {carried} requests",
                b.stream
            ));
        }
    }
}

/// A stand-in agent: it answers each request from the words it was handed,
/// job by job on the CPU, holds one request at a time (a second submit while
/// one is held is answered `BUSY`, as the ring answers another thread),
/// records what it took, and refuses the submit or the wait numbered
/// `refuse_*` (from 0) with `FAILED`.
struct Agent {
    held: Mutex<Option<Vec<G1Projective>>>,
    seen: Mutex<Seen>,
    submits: AtomicU32,
    waits: AtomicU32,
    refuse_submit: AtomicU32,
    refuse_wait: AtomicU32,
    refused: AtomicU32,
    busy: AtomicU32,
}

struct Shared(&'static Agent);

impl Flight for Shared {
    fn submit(&self, scalars: &[u32], bases: &[u32], n: usize, jobs: usize) -> i32 {
        let a = self.0;
        assert!((1..=4).contains(&jobs), "the ring carries one to four jobs");
        if a.submits.fetch_add(1, Ordering::Relaxed) == a.refuse_submit.load(Ordering::Relaxed) {
            a.refused.fetch_add(1, Ordering::Relaxed);
            return FAILED;
        }
        let mut held = a.held.lock().unwrap();
        if held.is_some() {
            a.busy.fetch_add(1, Ordering::Relaxed);
            return BUSY;
        }
        let sc = words::scalars_from_words(scalars).expect("canonical scalar words");
        let bs = words::bases_from_words(bases).expect("whole bases");
        assert_eq!((sc.len(), bs.len()), (n * jobs, n));
        let mut seen = a.seen.lock().unwrap();
        CURRENT.with(|cur| {
            let mut cur = cur.borrow_mut();
            let Some(b) = cur.as_mut().filter(|b| b.index.is_some()) else {
                seen.errors.push(format!("a request of {n} x {jobs} outside a stream's block"));
                return;
            };
            let block = b.index.expect("filtered");
            seen.requests.push(Request { stream: b.stream, many: b.many, whole: b.whole, block, block_rows: b.rows, rows: n, jobs });
            // Each job is a column of the block not yet carried: its rows
            // whole, or its non-zero ones (compacted).
            for job in sc.chunks(n) {
                let column = (0..b.live.len()).find(|&c| {
                    b.carried[c] == 0
                        && b.live[c].as_ref().is_some_and(|rows| rows[..] == *job || rows.iter().filter(|x| !x.is_zero_vartime()).eq(job.iter()))
                });
                match column {
                    Some(c) => b.carried[c] += 1,
                    None => seen.errors.push(format!("stream {} block {block}: a job of {n} rows that is no column of the block not yet carried", b.stream)),
                }
            }
        });
        *held = Some(
            sc.chunks(n)
                .map(|s| CpuBackend::default().msm_g1(s, &bs))
                .collect(),
        );
        0
    }

    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn wait(&self, out: &mut [u32]) -> i32 {
        let a = self.0;
        let answers = a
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
        if a.waits.fetch_add(1, Ordering::Relaxed) == a.refuse_wait.load(Ordering::Relaxed) {
            a.refused.fetch_add(1, Ordering::Relaxed);
            return FAILED;
        }
        for (w, p) in out.chunks_exact_mut(words::POINT_WORDS).zip(answers) {
            w.copy_from_slice(&words::point_words(p));
        }
        0
    }
}

/// Streams numbered over the process.
static STREAMS: AtomicU32 = AtomicU32::new(0);

/// The stream driven on this thread for the guard's life.
struct Streaming;

impl Streaming {
    fn begin(many: bool, whole: bool) -> Streaming {
        let stream = STREAMS.fetch_add(1, Ordering::Relaxed);
        CURRENT.with(|cur| {
            let was = cur.borrow_mut().replace(Block {
                stream,
                many,
                whole,
                index: None,
                rows: 0,
                live: Vec::new(),
                carried: Vec::new(),
            });
            assert!(was.is_none(), "a stream inside a stream");
        });
        Streaming
    }
}

impl Drop for Streaming {
    fn drop(&mut self) {
        if let Some(b) = CURRENT.with(|cur| cur.borrow_mut().take()) {
            close(&b, &mut agent().seen.lock().unwrap());
        }
    }
}

/// The block a source just yielded, its columns `jobs` (`None` at the
/// stream's end): the block before it is closed.
fn yielded(jobs: Option<&[&[Fq]]>) {
    CURRENT.with(|cur| {
        let mut cur = cur.borrow_mut();
        let b = cur.as_mut().expect("a source pulled outside a stream");
        close(b, &mut agent().seen.lock().unwrap());
        b.live.clear();
        b.carried.clear();
        if let Some(jobs) = jobs {
            b.index = Some(b.index.map_or(0, |i| i + 1));
            b.rows = jobs.iter().map(|s| s.len()).max().unwrap_or(0);
            b.live.extend(jobs.iter().map(|s| {
                (!s.is_empty() && s.iter().any(|x| !x.is_zero_vartime())).then(|| s.to_vec())
            }));
            b.carried.resize(jobs.len(), 0);
        } else {
            b.index = None;
        }
    });
}

/// A lone column's source, its blocks reported as they are yielded.
struct Counted<'a>(&'a mut dyn MsmBlocks);

impl MsmBlocks for Counted<'_> {
    fn next_block(&mut self) -> Option<MsmJob<'_>> {
        let j = self.0.next_block();
        match &j {
            Some(j) => yielded(Some(&[j.scalars])),
            None => yielded(None),
        }
        j
    }
    fn total_len(&self) -> Option<usize> {
        self.0.total_len()
    }
    fn position(&self) -> Option<u64> {
        self.0.position()
    }
    fn seek(&mut self, position: u64) -> bool {
        self.0.seek(position)
    }
}

/// A K-column source, its blocks reported as they are yielded.
struct CountedMany<'a>(&'a mut dyn MsmManyBlocks);

impl MsmManyBlocks for CountedMany<'_> {
    fn next_block(&mut self) -> Option<Vec<MsmJob<'_>>> {
        let jobs = self.0.next_block();
        let cols: Option<Vec<&[Fq]>> = jobs
            .as_ref()
            .map(|jobs| jobs.iter().map(|j| j.scalars).collect());
        yielded(cols.as_deref());
        jobs
    }
    fn total_len(&self) -> Option<usize> {
        self.0.total_len()
    }
    fn position(&self) -> Option<u64> {
        self.0.position()
    }
    fn seek(&mut self, position: u64) -> bool {
        self.0.seek(position)
    }
    fn whole_jobs(&self) -> bool {
        self.0.whole_jobs()
    }
}

/// The bridge, every call handed to it as it came; a stream's source
/// wrapped only to report its blocks.
struct Tap(&'static Bridge);

impl MsmBackend for Tap {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn msm_g1(&self, scalars: &[Fq], bases: &[G1Affine]) -> G1Projective {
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
        let _s = Streaming::begin(false, false);
        self.0.msm_g1_blocks(&mut Counted(blocks))
    }
    fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
        let _s = Streaming::begin(true, blocks.whole_jobs());
        self.0.msm_g1_many_blocks(acc, &mut CountedMany(blocks))
    }
}

fn agent() -> &'static Agent {
    static A: OnceLock<&'static Agent> = OnceLock::new();
    A.get_or_init(|| {
        Box::leak(Box::new(Agent {
            held: Mutex::new(None),
            seen: Mutex::new(Seen::default()),
            submits: AtomicU32::new(0),
            waits: AtomicU32::new(0),
            refuse_submit: AtomicU32::new(NEVER),
            refuse_wait: AtomicU32::new(NEVER),
            refused: AtomicU32::new(0),
            busy: AtomicU32::new(0),
        }))
    })
}

static BRIDGE: OnceLock<&'static Bridge> = OnceLock::new();

/// The host's answer to `stream::blocks_in_flight` (`pnpw_gpu_install`):
/// while the agent is not given up on.
fn bridge_flies() -> bool {
    BRIDGE.get().is_some_and(|b| !b.stats().2)
}

/// The budgets the tests prove at.
#[derive(Debug, Clone, Copy)]
enum At {
    /// The advice columns in several blocks, compacted and kept ones in one.
    Blocks,
    /// Commitments in pairs.
    Pairs,
    /// The least budget at which the rule streams the products.
    Streams,
}

struct Setup {
    p: pnp_workload::Prepared<24>,
    golden: String,
    budgets: Vec<(Budget, String)>,
}

impl Setup {
    fn budget(&self, at: At) -> (Budget, &str) {
        let (b, d) = &self.budgets[at as usize];
        (*b, d)
    }
}

/// The prover's counts for the rule, as `prove_paged` builds them.
fn shape(p: &pnp_workload::Prepared<24>) -> PhaseShape {
    let cs = &p.pk().circuit;
    let plans = pnp_prover::core::NumeratorPlans::compile(cs);
    let products = cs.permutation_columns.chunks(cs.degree - 2).count();
    let bands = cs.num_fixed
        + cs.num_advice
        + cs.num_instance
        + cs.permutation_columns.len()
        + products
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    PhaseShape {
        bands,
        reach: plans.reach(cs.blinding_factors),
        advice: cs.num_advice,
        lookups: cs.lookups.len(),
        degree: cs.degree,
        point_sets: 0,
    }
}

fn digest(p: &pnp_workload::Prepared<24>, budget: &Budget) -> String {
    let scratch = Store::<Fq>::new(Box::new(MemBlob::new()));
    let bytes = p.prove_paged_with_scratch_and_rng(
        &scratch,
        budget,
        ChaCha8Rng::seed_from_u64(PROVER_SEED),
    );
    assert_eq!(scratch.bytes(), 0, "the proof left columns in scratch");
    hex(&Sha256::digest(&bytes))
}

/// The circuit, each budget's proof with no backend installed, then the
/// bridge over the agent installed — once, before any test proves through it.
fn setup() -> &'static Setup {
    static S: OnceLock<Setup> = OnceLock::new();
    S.get_or_init(|| {
        let p = pnp_workload::Prepared::<24>::seeded(SEED);
        let n = 1usize << p.k;
        let threads = rayon::current_num_threads();
        let shape = shape(&p);
        let streams = (1u64 << 20..64 << 20)
            .step_by(16 << 10)
            .map(|resident_bytes| Budget {
                resident_bytes,
                threads: 1,
            })
            .find(|b| b.product_streams(n, &shape) != (None, None))
            .expect("a budget where the rule streams");
        assert!(!pnp_accel::backend_installed(), "the slot is this binary's");
        let budgets: Vec<(Budget, String)> = [
            Budget {
                resident_bytes: 160 * n as u64,
                threads,
            },
            Budget {
                resident_bytes: 1 << 30,
                threads,
            },
            streams,
        ]
        .into_iter()
        .map(|b| (b, digest(&p, &b)))
        .collect();
        let bridge: &'static Bridge = Box::leak(Box::new(
            Bridge::new(0, None).with_flight(Box::new(Shared(agent()))),
        ));
        assert!(BRIDGE.set(bridge).is_ok());
        assert!(
            pnp_accel::set_backend(Box::new(Tap(bridge))).is_ok(),
            "the slot is this binary's"
        );
        assert!(
            pnp_prover::stream::set_blocks_in_flight(bridge_flies),
            "the gate is this binary's"
        );
        Setup {
            p,
            golden: golden(24),
            budgets,
        }
    })
}

/// One test at a time: the agent's records and refusals are the process's.
fn serial() -> MutexGuard<'static, ()> {
    static M: Mutex<()> = Mutex::new(());
    M.lock().unwrap_or_else(|e| e.into_inner())
}

/// One proof through the bridge, the agent refusing the submit or the wait
/// numbered as given (`NEVER`: none).
struct Run {
    digest: String,
    seen: Seen,
    refused: u32,
    flown: u32,
    streamed: u32,
}

fn prove(s: &Setup, budget: &Budget, refuse_submit: u32, refuse_wait: u32) -> Run {
    let a = agent();
    let b = BRIDGE.get().expect("installed");
    *a.seen.lock().unwrap() = Seen::default();
    for (c, v) in [
        (&a.submits, 0),
        (&a.waits, 0),
        (&a.refused, 0),
        (&a.refuse_submit, refuse_submit),
        (&a.refuse_wait, refuse_wait),
    ] {
        c.store(v, Ordering::Relaxed);
    }
    let (flown, streamed) = (b.flown(), pnp_prover::stream::products_streamed());
    let digest = digest(&s.p, budget);
    a.refuse_submit.store(NEVER, Ordering::Relaxed);
    a.refuse_wait.store(NEVER, Ordering::Relaxed);
    assert!(
        a.held.lock().unwrap().is_none(),
        "a request left in flight after the proof"
    );
    assert_eq!(
        a.busy.load(Ordering::Relaxed),
        0,
        "a request while another was in flight"
    );
    assert!(
        !b.stats().2,
        "the agent was given up on: a request went past the flights"
    );
    Run {
        digest,
        seen: std::mem::take(&mut *a.seen.lock().unwrap()),
        refused: a.refused.load(Ordering::Relaxed),
        flown: b.flown() - flown,
        streamed: pnp_prover::stream::products_streamed() - streamed,
    }
}

/// The proof at `at`: the golden and the no-backend proof's bytes, every
/// column of every block in exactly one request, a block's requests in
/// ascending rows × jobs; then refused at each submit and at each wait in
/// turn, the golden. The clean run's requests, for the caller's checks.
fn the_proof_through_the_flights(at: At) -> (Run, Budget) {
    let s = setup();
    let (budget, no_backend) = s.budget(at);
    assert_eq!(no_backend, s.golden, "{at:?}: the proof with no backend");
    let run = prove(s, &budget, NEVER, NEVER);
    let requests = &run.seen.requests;
    let many = requests.iter().filter(|r| r.many).count();
    let lone = requests.len() - many;
    eprintln!(
        "{at:?}: budget {} bytes, k={}, {} requests ({many} of K-column streams, {lone} of lone columns), {} compacted, {} of several jobs, {} whole, {} products streamed",
        budget.resident_bytes,
        s.p.k,
        requests.len(),
        requests.iter().filter(|r| r.compacted()).count(),
        requests.iter().filter(|r| r.jobs > 1).count(),
        requests.iter().filter(|r| r.whole).count(),
        run.streamed
    );
    assert!(run.seen.errors.is_empty(), "{at:?}: {:#?}", run.seen.errors);
    assert_eq!(
        run.flown as usize,
        requests.len(),
        "{at:?}: every request taken landed in its stream"
    );
    for w in requests.windows(2) {
        if (w[0].stream, w[0].block) == (w[1].stream, w[1].block) {
            assert!(
                w[0].size() <= w[1].size(),
                "{at:?}: a block's requests not in ascending rows x jobs: {:?} before {:?}",
                w[0],
                w[1]
            );
        }
    }
    assert_eq!(
        run.digest, s.golden,
        "{at:?}: the proof through the flights"
    );
    let total = requests.len() as u32;
    assert!(total > 0, "{at:?}: nothing flew");
    for i in 0..total {
        for (refuse_submit, refuse_wait, what) in
            [(i, NEVER, "at its submit"), (NEVER, i, "in flight")]
        {
            let r = prove(s, &budget, refuse_submit, refuse_wait);
            assert_eq!(
                r.refused, 1,
                "{at:?}: request {i} refused {what}: the agent did not reach it"
            );
            assert_eq!(
                r.digest, s.golden,
                "{at:?}: request {i} of {total} refused {what}"
            );
        }
    }
    (run, budget)
}

/// The advice columns in several blocks: the K-column flight sends a block's
/// compacted columns alone and its kept ones together, the largest last.
#[test]
fn the_advice_columns_fly_compacted_and_kept_largest_last() {
    let _g = serial();
    let (run, _) = the_proof_through_the_flights(At::Blocks);
    let requests = &run.seen.requests;
    let mixed = requests.iter().filter(|r| r.many && !r.whole).any(|r| {
        let block = requests
            .iter()
            .filter(|q| (q.stream, q.block) == (r.stream, r.block));
        block.clone().any(Request::compacted) && block.clone().any(|q| !q.compacted())
    });
    assert!(
        mixed,
        "no block of a K-column stream with a compacted and a kept column: {requests:?}"
    );
    assert!(
        requests.iter().any(|r| r.many && r.block > 0),
        "no K-column stream of several blocks"
    );
}

/// Commitments in pairs: a lookup's permuted pair and two products, one
/// request of two whole jobs.
#[test]
fn pairs_fly_whole_two_a_request() {
    let _g = serial();
    let (run, budget) = the_proof_through_the_flights(At::Pairs);
    let n = 1usize << setup().p.k;
    assert!(budget.commits_in_pairs(n));
    let requests = &run.seen.requests;
    assert!(
        requests
            .iter()
            .any(|r| r.whole && r.jobs == 2 && r.rows == n),
        "no pair in one request: {requests:?}"
    );
    assert!(
        requests.iter().filter(|r| r.whole).all(|r| !r.compacted()),
        "a whole job compacted"
    );
}

/// Products streamed from their scans beside the K-column flight: the gate
/// answered as the host answers it, each product a lone column's stream of
/// several blocks.
#[test]
fn streamed_products_fly_beside_the_k_column_flight() {
    let _g = serial();
    let (run, _) = the_proof_through_the_flights(At::Streams);
    let p = &setup().p;
    let cs = &p.pk().circuit;
    let products = cs.permutation_columns.chunks(cs.degree - 2).count() + cs.lookups.len();
    assert!(
        run.streamed > 0 && run.streamed as usize <= products,
        "{} products streamed of {products}",
        run.streamed
    );
    let requests = &run.seen.requests;
    assert!(
        requests.iter().any(|r| !r.many && r.block > 0),
        "no lone column's stream of several blocks"
    );
    assert!(requests.iter().any(|r| r.many), "no K-column request");
}
