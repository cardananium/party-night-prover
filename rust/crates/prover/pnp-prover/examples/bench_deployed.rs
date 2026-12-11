//! Our prover against upstream's published one, on the deployed circuits.
//!
//! ```text
//! cargo run --release -p pnp-prover --example bench_deployed [runs]
//! PNP_TRACE_STAGES=1 cargo run --release -p pnp-prover --example bench_deployed 1
//! PNP_TRACE_STAGES=1 cargo run --release -p pnp-prover --example bench_deployed -- --one index midnight/zswap/spend
//!   (one proof in a fresh process, pre-proof stages included)
//! ```
//!
//! Wall time as mean / median / sd over `runs` seeded proofs each, after one
//! warm-up, and the peak footprint of one proof per fresh process. Same
//! witness, same key material, same seed; our bytes are asserted equal on
//! every run. Upstream's are not comparable: the published crate is
//! nondeterministic.

use std::borrow::Cow;

// The per-allocator peak table: built with `--features mmap-alloc` this binary
// runs on pnp_alloc::Mmap, otherwise on the system allocator.
#[cfg(feature = "mmap-alloc")]
#[global_allocator]
static ALLOC: pnp_alloc::Mmap = pnp_alloc::Mmap;

use midnight_coin_structure::{
    coin::{Info as CoinInfo, QualifiedInfo as QualifiedCoinInfo},
    transfer::Recipient,
};
use midnight_proofs_v1::{
    circuit::Value,
    transcript::{CircuitTranscript, Transcript},
    utils::SerdeFormat,
};
use midnight_serialize::{Deserializable, Serializable};
use midnight_storage::db::InMemoryDB;
use midnight_transient_crypto::{
    merkle_tree::MerkleTree,
    proofs::{KeyLocation, ParamsProver, ParamsProverProvider, ProofPreimage, ProverKey, Resolver},
};
use midnight_zk_stdlib_v1::{MidnightCircuit, Relation};
use midnight_zkir::IrSource;
use midnight_zswap::{Input, Output};
use pnp_keygen::v1::{read_pk, Srs};
use pnp_metrics::{measure, mib, Samples};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::io::Read;

struct CacheParams;
impl ParamsProverProvider for CacheParams {
    async fn get_params(&self, k: u8) -> std::io::Result<ParamsProver> {
        ParamsProver::read(std::io::BufReader::new(std::fs::File::open(
            pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}")),
        )?))
    }
}

fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn preimages() -> Vec<(&'static str, ProofPreimage)> {
    let mut rng = ChaCha20Rng::from_seed([7; 32]);
    let qcoin = QualifiedCoinInfo {
        value: 1_000,
        type_: Default::default(),
        nonce: rng.r#gen(),
        mt_index: 0,
    };
    let coin = CoinInfo::from(&qcoin);
    let tree = MerkleTree::<(), InMemoryDB>::blank(32)
        .try_update_hash(
            0,
            coin.commitment(&Recipient::Contract(Default::default())).0,
            (),
        )
        .unwrap()
        .rehash();
    let spend = (*Input::new_contract_owned(&mut rng, &qcoin, None, Default::default(), &tree)
        .unwrap()
        .proof)
        .clone();
    let output =
        (*Output::<_, InMemoryDB>::new_contract_owned(&mut rng, &coin, None, Default::default())
            .unwrap()
            .proof)
            .clone();
    vec![
        ("midnight/dust/spend", dust_preimage()),
        ("midnight/zswap/output", output),
        ("midnight/zswap/spend", spend),
    ]
}

/// The third deployed circuit, k=13: a Dust UTXO exists only through the
/// ledger's state machine, so this is the ledger's own test state — the same
/// recipe as `pnp-zkir-vm/tests/real.rs` and midnight-ledger's
/// `dust::tests::test_proof_size`.
fn dust_preimage() -> ProofPreimage {
    use midnight_ledger::test_utilities::TestState;
    use rand::rngs::StdRng;
    if std::env::var_os("MIDNIGHT_LEDGER_TEST_STATIC_DIR").is_none() {
        let dir = std::env::temp_dir().join("pnp-bench-deployed-empty-static");
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("MIDNIGHT_LEDGER_TEST_STATIC_DIR", &dir);
    }
    let mut rng = StdRng::seed_from_u64(0x42);
    let mut state = TestState::<InMemoryDB>::new(&mut rng);
    pollster::block_on(state.give_fee_token(&mut rng, 1));
    let utxo = state.dust.utxos().next().expect("one dust utxo");
    let spend = state
        .dust
        .spend(&state.dust_key, &utxo, 42, state.time)
        .expect("dust spend")
        .1;
    spend.proof.clone()
}

/// `--one <index|class> <loc>`: ONE proof of one deployed circuit in this
/// fresh process, with the pre-proof costs a wallet pays every time — key
/// read (`read_pk`, 47 FFTs at k=15) and the witness (`preprocess`) — as
/// stage lines beside the prover's own, and one `RUN` line with the wall.
/// Run it N times per circuit and aggregate: every number is fresh-process by
/// construction.
fn one_mode(mode: &str, loc: &str) {
    let trace = std::env::var_os("PNP_TRACE_STAGES").is_some();
    let r = pnp_zk_params::CacheResolver::default();
    let (l, preimage) = preimages()
        .into_iter()
        .find(|(l, _)| *l == loc)
        .expect("known circuit");
    let m = pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(l))))
        .unwrap()
        .expect("artefacts in the cache");
    let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).unwrap();
    let pk_wrapper: ProverKey<IrSource> =
        <IrSource as midnight_transient_crypto::proofs::Zkir>::load_prover_key_from_tagged(
            std::io::Cursor::new(&m.prover_key),
        )
        .unwrap();
    let mut framed = Vec::new();
    Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
    let payload = gunzip(&<Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap());
    let (max_bit_len, k) = (payload[0], payload[1] as u32);
    let mut cursor = &payload[2..];
    let _rel = <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();

    let t = std::time::Instant::now();
    let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
        &mut cursor,
        SerdeFormat::RawBytesUnchecked,
        ir.used_chips(),
    )
    .unwrap();
    if trace {
        eprintln!(
            "PNP_STAGE read_pk {:.3} ms",
            t.elapsed().as_secs_f64() * 1e3
        );
    }
    let t = std::time::Instant::now();
    let pre = pnp_zkir_vm::preprocess(&ir, &preimage).unwrap();
    if trace {
        eprintln!(
            "PNP_STAGE preprocess {:.3} ms",
            t.elapsed().as_secs_f64() * 1e3
        );
    }

    let mut srs =
        Srs::read_file(&pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}"))).unwrap();
    srs.compact();
    let circuit = MidnightCircuit::new(
        &ir,
        Value::known(pre.pis.clone()),
        Value::known(pre.clone()),
        Some(max_bit_len),
    );
    let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
    let pi = <IrSource as Relation>::format_instance(&pre.pis).unwrap();
    let quotient = if mode == "class" {
        pnp_prover::Quotient::ClassMajor
    } else {
        pnp_prover::Quotient::IndexMajor
    };
    let mut load = [0.0f64; 3];
    unsafe { libc_getloadavg(load.as_mut_ptr()) };
    let t = std::time::Instant::now();
    let mut tr = CircuitTranscript::<blake2b_simd::State>::init();
    pnp_prover::v1::prove(
        &srs,
        &key,
        &circuit,
        1,
        &[&com_inst[..], &pi[..]],
        quotient,
        &mut tr,
        &mut ChaCha20Rng::from_seed([42; 32]),
    )
    .unwrap();
    let bytes = tr.finalize();
    let wall = t.elapsed().as_secs_f64() * 1e3;
    println!(
        "RUN loc={loc} k={k} mode={mode} wall_ms={wall:.3} proof_bytes={} load1={:.2}",
        bytes.len(),
        load[0]
    );
}

extern "C" {
    #[link_name = "getloadavg"]
    fn libc_getloadavg(loadavg: *mut f64) -> i32;
}

// ---------------------------------------------------------------------------
// `--arm <backend> <loc> <concurrent>`: one fresh process per run. Installs the
// backend through the seam wrapped in the Observer (per-call sizes and time
// inside the MSM), proves the circuit `concurrent` times at once on separate
// threads, asserts every proof's bytes against pnp-conformance's deployed
// goldens, and prints one `ARM` line: wall for all proofs, the MSM share, calls
// and their sizes, and the backend's counters. Run it N times and aggregate.
//
//   backend: cpu | plan | metal-sorted:<min_points> | vulkan:<min_points>
//   (vulkan with --features gpu-arms)
// ---------------------------------------------------------------------------

/// A typed (0.8-line) backend seen from the core slot, so the Observer —
/// generic over the core trait — can wrap it. The same transparent casts
/// pnp-accel makes.
#[cfg(any(target_vendor = "apple", feature = "gpu-arms"))]
struct Core<T>(T);
#[cfg(any(target_vendor = "apple", feature = "gpu-arms"))]
impl<T: pnp_accel::MsmBackend> pnp_accel_core::MsmBackend for Core<T> {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    // The backend's batch answers, or the bench measures a backend it does not ship.
    fn fuses_batches(&self) -> bool {
        self.0.fuses_batches()
    }
    fn batches_distinct_bases(&self) -> bool {
        self.0.batches_distinct_bases()
    }
    fn msm_g1(
        &self,
        scalars: &[pnp_accel_core::Scalar],
        bases: &[pnp_accel_core::PointAffine],
    ) -> pnp_accel_core::Point {
        // SAFETY: repr(transparent) newtypes over the blst types, same length.
        let s = unsafe {
            std::slice::from_raw_parts(
                scalars.as_ptr() as *const midnight_curves::Fq,
                scalars.len(),
            )
        };
        let b = unsafe {
            std::slice::from_raw_parts(
                bases.as_ptr() as *const midnight_curves::G1Affine,
                bases.len(),
            )
        };
        let out = self.0.msm_g1(s, b);
        unsafe { std::mem::transmute::<midnight_curves::G1Projective, pnp_accel_core::Point>(out) }
    }
    fn msm_g1_many(&self, jobs: &[pnp_accel_core::MsmJob<'_>]) -> Vec<pnp_accel_core::Point> {
        let typed: Vec<_> = jobs
            .iter()
            .map(|job| pnp_accel::MsmJob {
                // SAFETY: the same transparent layouts as the single-job adapter.
                scalars: unsafe {
                    std::slice::from_raw_parts(
                        job.scalars.as_ptr() as *const midnight_curves::Fq,
                        job.scalars.len(),
                    )
                },
                bases: unsafe {
                    std::slice::from_raw_parts(
                        job.bases.as_ptr() as *const midnight_curves::G1Affine,
                        job.bases.len(),
                    )
                },
            })
            .collect();
        self.0
            .msm_g1_many(&typed)
            .into_iter()
            .map(|p| {
                // SAFETY: equal representation, as above.
                unsafe {
                    std::mem::transmute::<midnight_curves::G1Projective, pnp_accel_core::Point>(p)
                }
            })
            .collect()
    }
}

fn deployed_golden(loc: &str) -> Option<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens/deployed.txt");
    let text = std::fs::read_to_string(path).ok()?;
    text.lines().filter(|l| !l.starts_with('#')).find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()? == loc).then(|| {
            it.next();
            it.next().map(str::to_string)
        })?
    })
}

fn arm_mode(backend: &str, loc: &str, concurrent: usize, repeat: usize) {
    use pnp_accel_core::observer::Observer;
    use sha2::{Digest, Sha256};
    // Install: the observer over the chosen backend, once per process.
    // Spelled out where it is used; an alias would only rename it.
    #[allow(clippy::type_complexity)]
    let (calls_fn, counts_fn, clear_fn): (
        Box<dyn Fn() -> Vec<pnp_accel_core::observer::Call>>,
        Box<dyn Fn() -> String>,
        Box<dyn Fn()>,
    ) = match backend.split_once(':') {
        None if backend == "cpu" => {
            let obs: &'static Observer<pnp_accel_core::CpuBackend> = Box::leak(Box::new(
                Observer::new(pnp_accel_core::CpuBackend::default()),
            ));
            pnp_accel::set_backend(Box::new(obs)).unwrap_or_else(|_| panic!("slot taken"));
            (
                Box::new(move || obs.calls()),
                Box::new(|| String::from("cpu")),
                Box::new(move || obs.clear()),
            )
        }
        #[cfg(target_vendor = "apple")]
        Some(("metal-sorted", floor)) => {
            let floor: usize = floor.parse().expect("metal-sorted:<min_points>");
            let b = pnp_metal::sorted::SortedBackend::new()
                .unwrap_or_else(|e| {
                    eprintln!("no Metal: {e}");
                    std::process::exit(2)
                })
                .with_min_points(floor);
            let obs: &'static Observer<Core<pnp_metal::sorted::SortedBackend>> =
                Box::leak(Box::new(Observer::new(Core(b))));
            pnp_accel::set_backend(Box::new(obs)).unwrap_or_else(|_| panic!("slot taken"));
            let inner: &'static Core<pnp_metal::sorted::SortedBackend> = obs.inner();
            (
                Box::new(move || obs.calls()),
                Box::new(move || {
                    let (g, c, r) = inner.0.call_counts();
                    format!(
                        "gpu={g} cpu={c} recovered={r} fused={}",
                        inner.0.fused_calls()
                    )
                }),
                Box::new(move || {
                    obs.clear();
                    inner.0.reset_counts()
                }),
            )
        }
        // The Vulkan arm (--features gpu-arms): the device's own budget; the
        // floor as the other GPU arms.
        #[cfg(feature = "gpu-arms")]
        Some(("vulkan", floor)) => {
            let floor: usize = floor.parse().expect("vulkan:<min_points>");
            let options = pnp_vulkan::BackendOptions {
                memory: pnp_vulkan::MemoryBudget {
                    device_bytes: None,
                    process_bytes: None,
                    host_reserve_bytes: 32 << 20,
                },
                pipeline_cache: std::env::var_os("PNP_VULKAN_CACHE_FILE")
                    .map(pnp_vulkan::PipelineCacheConfig::new),
            };
            let b = pnp_vulkan::VulkanBackend::with_options(pnp_vulkan::Config::default(), options)
                .unwrap_or_else(|e| {
                    eprintln!("no Vulkan: {e}");
                    std::process::exit(2)
                })
                .with_min_points(floor);
            let obs: &'static Observer<Core<pnp_vulkan::VulkanBackend>> =
                Box::leak(Box::new(Observer::new(Core(b))));
            pnp_accel::set_backend(Box::new(obs)).unwrap_or_else(|_| panic!("slot taken"));
            let inner: &'static Core<pnp_vulkan::VulkanBackend> = obs.inner();
            (
                Box::new(move || obs.calls()),
                Box::new(move || {
                    let (g, c, r) = inner.0.call_counts();
                    format!(
                        "gpu={g} cpu={c} recovered={r} device={}",
                        inner.0.device_name()
                    )
                }),
                Box::new(move || {
                    obs.clear();
                    inner.0.reset_counts()
                }),
            )
        }
        None if backend == "plan" => {
            use pnp_policy::{plan_for, Backend, CircuitShape, Intent, PolicyTable};
            let k = match loc {
                "midnight/dust/spend" => 13,
                "midnight/zswap/output" => 14,
                _ => 15,
            };
            let caps = pnp_caps::Capabilities::probe();
            let plan = plan_for(
                &caps,
                &CircuitShape::production_shaped(k),
                Intent::Interactive,
                &PolicyTable::default(),
            );
            // The default table enables no GPU class: the plan is the CPU, bounded
            // or not. A plan that names a GPU class falls to the CPU observer and
            // says so in the label.
            let other = plan.backend;
            let obs: &'static Observer<pnp_accel_core::CpuBackend> =
                Box::leak(Box::new(Observer::new(pnp_accel_core::CpuBackend {
                    thread_cap: match other {
                        Backend::CpuBounded => Some(plan.threads),
                        _ => None,
                    },
                })));
            pnp_accel::set_backend(Box::new(obs)).unwrap_or_else(|_| panic!("slot taken"));
            let label = format!("plan={other:?}");
            (
                Box::new(move || obs.calls()),
                Box::new(move || label.clone()),
                Box::new(move || obs.clear()),
            )
        }
        _ => {
            eprintln!("unknown backend {backend}; cpu | plan | metal-sorted:<n> | vulkan:<n> (the last with --features gpu-arms)");
            std::process::exit(2)
        }
    };

    let r = pnp_zk_params::CacheResolver::default();
    let (l, preimage) = preimages()
        .into_iter()
        .find(|(l, _)| *l == loc)
        .expect("known circuit");
    let m = pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(l))))
        .unwrap()
        .expect("artefacts in the cache");
    let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).unwrap();
    let pk_wrapper: ProverKey<IrSource> =
        <IrSource as midnight_transient_crypto::proofs::Zkir>::load_prover_key_from_tagged(
            std::io::Cursor::new(&m.prover_key),
        )
        .unwrap();
    let mut framed = Vec::new();
    Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
    let payload = gunzip(&<Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap());
    let (max_bit_len, k) = (payload[0], payload[1] as u32);
    let mut cursor = &payload[2..];
    let _rel = <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
    let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
        &mut cursor,
        SerdeFormat::RawBytesUnchecked,
        ir.used_chips(),
    )
    .unwrap();
    // As the shipping path holds it: not the artefact bytes, the framed wrapper
    // or the gunzipped payload the key was read from.
    drop(payload);
    drop(framed);
    drop(pk_wrapper);
    drop(m);
    let pre = pnp_zkir_vm::preprocess(&ir, &preimage).unwrap();
    let mut srs =
        Srs::read_file(&pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}"))).unwrap();
    srs.compact();
    let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
    let pi = <IrSource as Relation>::format_instance(&pre.pis).unwrap();
    let golden = deployed_golden(loc);

    // Warm the shader caches and the retained buffers exactly once, so the
    // timed run is "the second proof of the process": the first-proof cost of
    // a GPU arm is a fact too, and it is printed on its own.
    let prove_once = || {
        let circuit = MidnightCircuit::new(
            &ir,
            Value::known(pre.pis.clone()),
            Value::known(pre.clone()),
            Some(max_bit_len),
        );
        let mut t = CircuitTranscript::<blake2b_simd::State>::init();
        pnp_prover::v1::prove(
            &srs,
            &key,
            &circuit,
            1,
            &[&com_inst[..], &pi[..]],
            pnp_prover::Quotient::ClassMajor,
            &mut t,
            &mut ChaCha20Rng::from_seed([42; 32]),
        )
        .unwrap();
        t.finalize()
    };
    let check = |bytes: &[u8]| {
        let got = hex_of(&Sha256::digest(bytes));
        match &golden {
            Some(want) => assert!(
                &got == want,
                "{loc}: proof bytes differ from goldens/deployed.txt on backend {backend}"
            ),
            None => eprintln!("(no goldens/deployed.txt line for {loc}; bytes not checked)"),
        }
    };
    let t0 = std::time::Instant::now();
    let first = prove_once();
    let first_ms = t0.elapsed().as_secs_f64() * 1e3;
    check(&first);
    // From here the observer and the counters cover the timed proofs only.
    clear_fn();

    // One ARM line per repetition (the fifth argument): the distribution is
    // the deliverable, never a point. The observer and the counters are
    // cleared between repetitions, so each line covers its own proofs.
    for rep in 0..repeat.max(1) {
        let mut load = [0.0f64; 3];
        unsafe { libc_getloadavg(load.as_mut_ptr()) };
        let t = std::time::Instant::now();
        let proofs: Vec<Vec<u8>> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..concurrent.max(1))
                .map(|_| sc.spawn(prove_once))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let wall = t.elapsed().as_secs_f64() * 1e3;
        for p in &proofs {
            check(p);
        }
        let calls = calls_fn();
        let msm_ms: f64 = calls.iter().map(|c| c.nanos as f64 / 1e6).sum();
        let sizes: Vec<usize> = calls.iter().map(|c| c.shape.n).collect();
        println!(
            "ARM backend={backend} loc={loc} k={k} concurrent={} wall_ms={wall:.3} first_proof_ms={first_ms:.3} msm_ms_total={msm_ms:.3} calls={} {} load1={:.2} sizes={} rep={rep}",
            concurrent.max(1), calls.len(), counts_fn(), load[0],
            sizes.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")
        );
        // PNP_BENCH_CALLS=1: every call the backend saw, `n:ms`, in order. A
        // batch's time is on its first job and 0 on the others (observer.rs).
        if std::env::var_os("PNP_BENCH_CALLS").is_some() {
            println!(
                "CALLS {}",
                calls
                    .iter()
                    .map(|c| format!("{}:{:.3}", c.shape.n, c.nanos as f64 / 1e6))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
        clear_fn();
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn report(what: &str, s: &Samples) {
    println!(
        "  {what:<10} mean {:>8.1} ms   median {:>8.1}   sd {:>6.1}   min {:>8.1}   n={}",
        s.mean(),
        s.median(),
        s.sd(),
        s.min(),
        s.n()
    );
}

/// `--peak <upstream|ours-index|ours-class> <loc>`: one proof in this fresh
/// process, print the absolute peak footprint, exit. The peak is process-wide
/// and monotone, so it can only be read this way.
fn peak_mode(which: &str, loc: &str) {
    let r = pnp_zk_params::CacheResolver::default();
    let (l, preimage) = preimages()
        .into_iter()
        .find(|(l, _)| *l == loc)
        .expect("known circuit");
    let m = pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(l))))
        .unwrap()
        .unwrap();
    let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).unwrap();
    let pk_wrapper: ProverKey<IrSource> =
        <IrSource as midnight_transient_crypto::proofs::Zkir>::load_prover_key_from_tagged(
            std::io::Cursor::new(&m.prover_key),
        )
        .unwrap();
    let pre = pnp_zkir_vm::preprocess(&ir, &preimage).unwrap();
    let mut framed = Vec::new();
    Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
    let payload = gunzip(&<Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap());
    let (max_bit_len, k) = (payload[0], payload[1] as u32);
    let before = pnp_metrics::Snapshot::now();
    let bytes = match which {
        "upstream" => {
            let params = pollster::block_on(CacheParams.get_params(k as u8)).unwrap();
            struct Fixed(ParamsProver);
            impl ParamsProverProvider for Fixed {
                async fn get_params(&self, _k: u8) -> std::io::Result<ParamsProver> {
                    Ok(ParamsProver(self.0 .0.clone()))
                }
            }
            pollster::block_on(legacy_prove_unchecked(
                &ir,
                ChaCha20Rng::from_seed([42; 32]),
                &Fixed(params),
                pk_wrapper.clone(),
                pre.clone(),
            ))
            .unwrap()
            .0
        }
        _ => {
            let mut cursor = &payload[2..];
            let _rel =
                <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
            let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
                &mut cursor,
                SerdeFormat::RawBytesUnchecked,
                ir.used_chips(),
            )
            .unwrap();
            // What the shipping path (pnp-workload's `Deployed`, the FFI) holds
            // during the proof: the key, the SRS, the IR and the preprocessed
            // run — not the artefact bytes, the framed wrapper and the gunzipped
            // payload it was read from.
            drop(payload);
            drop(framed);
            drop(pk_wrapper);
            drop(m);
            let mut srs =
                Srs::read_file(&pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}")))
                    .unwrap();
            srs.compact();
            let circuit = MidnightCircuit::new(
                &ir,
                Value::known(pre.pis.clone()),
                Value::known(pre.clone()),
                Some(max_bit_len),
            );
            let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
            let pi = <IrSource as Relation>::format_instance(&pre.pis).unwrap();
            let mode = if which == "ours-class" {
                pnp_prover::Quotient::ClassMajor
            } else {
                pnp_prover::Quotient::IndexMajor
            };
            let mut t = CircuitTranscript::<blake2b_simd::State>::init();
            pnp_prover::v1::prove(
                &srs,
                &key,
                &circuit,
                1,
                &[&com_inst[..], &pi[..]],
                mode,
                &mut t,
                &mut ChaCha20Rng::from_seed([42; 32]),
            )
            .unwrap();
            t.finalize()
        }
    };
    let after = pnp_metrics::Snapshot::now();
    println!(
        "PEAK {which} {loc} before_footprint_mib={:.1} peak_mib={:.1} proof_bytes={}",
        mib(before.phys_footprint),
        mib(after.peak_phys_footprint),
        bytes.len()
    );
}

/// `--peak-synthetic <upstream|ours-index|ours-class> <k>`:
/// the synthetic control circuit at size k on the 0.8 line, one proof in a
/// fresh process, absolute peak footprint, with the SRS from `unsafe_setup`.
fn peak_synthetic(which: &str, k: u32) {
    use midnight_proofs::{
        plonk::{create_proof, keygen_pk, keygen_vk_with_k},
        poly::kzg::{params::ParamsKZG, KZGCommitmentScheme},
        transcript::{CircuitTranscript, Transcript},
    };
    use pnp_workload::synthetic::{keygen_seeded, prove, witness_circuit, MyCircuit};
    use rand::SeedableRng as _;
    type F = midnight_curves::Fq;
    let circuit = witness_circuit(k);
    let bytes = match which {
        "upstream" => {
            // Upstream's own keygen on the same trapdoor seed.
            let params = ParamsKZG::<midnight_curves::Bls12>::unsafe_setup(
                k,
                rand_chacha::ChaCha8Rng::seed_from_u64(7),
            );
            let empty: MyCircuit<F> = MyCircuit {
                a: midnight_proofs::circuit::Value::unknown(),
                k,
            };
            let vk = keygen_vk_with_k::<F, KZGCommitmentScheme<_>, _>(&params, &empty, k).unwrap();
            let pk = keygen_pk(vk, &empty).unwrap();
            let _ = pnp_metrics::release_cached_memory();
            let before = pnp_metrics::Snapshot::now();
            println!("BEFORE {:.1}", mib(before.phys_footprint));
            let mut t = CircuitTranscript::<blake2b_simd::State>::init();
            create_proof::<F, KZGCommitmentScheme<_>, _, _>(
                &params,
                &pk,
                std::slice::from_ref(&circuit),
                0,
                &[&[]],
                &mut t,
                ChaCha20Rng::from_seed([9; 32]),
            )
            .unwrap();
            t.finalize()
        }
        _ => {
            let (mut srs, key) = keygen_seeded(k, 7);
            srs.compact();
            let _ = pnp_metrics::release_cached_memory();
            let before = pnp_metrics::Snapshot::now();
            println!("BEFORE {:.1}", mib(before.phys_footprint));
            let mode = if which == "ours-class" {
                pnp_prover::Quotient::ClassMajor
            } else {
                pnp_prover::Quotient::IndexMajor
            };
            prove(&srs, &key, &circuit, mode, ChaCha20Rng::from_seed([9; 32]))
        }
    };
    let after = pnp_metrics::Snapshot::now();
    println!(
        "PEAK-SYNTHETIC {which} k={k} peak_mib={:.1} proof_bytes={}",
        mib(after.peak_phys_footprint),
        bytes.len()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("--peak") {
        return peak_mode(&args[2], &args[3]);
    }
    if args.get(1).map(|s| s.as_str()) == Some("--peak-synthetic") {
        return peak_synthetic(&args[2], args[3].parse().unwrap());
    }
    if args.get(1).map(|s| s.as_str()) == Some("--one") {
        return one_mode(&args[2], &args[3]);
    }
    if args.get(1).map(|s| s.as_str()) == Some("--arm") {
        return arm_mode(
            &args[2],
            &args[3],
            args.get(4).and_then(|s| s.parse().ok()).unwrap_or(1),
            args.get(5).and_then(|s| s.parse().ok()).unwrap_or(1),
        );
    }
    let runs: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
    let r = pnp_zk_params::CacheResolver::default();
    for (loc, preimage) in preimages() {
        let m = pollster::block_on(r.resolve_key(KeyLocation(Cow::Borrowed(loc))))
            .unwrap()
            .expect("artefacts in the cache");
        let ir: IrSource = IrSource::load_from_tagged(std::io::Cursor::new(&m.ir_source)).unwrap();
        let pk_wrapper: ProverKey<IrSource> =
            <IrSource as midnight_transient_crypto::proofs::Zkir>::load_prover_key_from_tagged(
                std::io::Cursor::new(&m.prover_key),
            )
            .unwrap();
        let pre = pnp_zkir_vm::preprocess(&ir, &preimage).unwrap();

        let mut framed = Vec::new();
        Serializable::serialize(&pk_wrapper, &mut framed).unwrap();
        let payload =
            gunzip(&<Vec<u8> as Deserializable>::deserialize(&mut &framed[..], 0).unwrap());
        let (max_bit_len, k) = (payload[0], payload[1] as u32);
        let mut cursor = &payload[2..];
        let _rel =
            <IrSource as midnight_zk_stdlib_v1::Relation>::read_relation(&mut cursor).unwrap();
        let key = read_pk::<_, MidnightCircuit<'static, IrSource>>(
            &mut cursor,
            SerdeFormat::RawBytesUnchecked,
            ir.used_chips(),
        )
        .unwrap();
        let srs = Srs::read_file(&pnp_zk_params::cache_dir().join(format!("bls_midnight_2p{k}")))
            .unwrap();
        let circuit = MidnightCircuit::new(
            &ir,
            Value::known(pre.pis.clone()),
            Value::known(pre.clone()),
            Some(max_bit_len),
        );
        let com_inst = <IrSource as Relation>::format_committed_instances(&pre);
        let pi = <IrSource as Relation>::format_instance(&pre.pis).unwrap();
        // Upstream's prover reads params through the provider once and caches nothing
        // across calls, so give it the same pre-read params each run.
        let params = pollster::block_on(CacheParams.get_params(k as u8)).unwrap();
        struct Fixed(ParamsProver);
        impl ParamsProverProvider for Fixed {
            async fn get_params(&self, _k: u8) -> std::io::Result<ParamsProver> {
                Ok(ParamsProver(self.0 .0.clone()))
            }
        }
        let fixed = Fixed(params);
        let live = pk_wrapper.init().unwrap();
        let _ = live;

        let theirs = || {
            pollster::block_on(legacy_prove_unchecked(
                &ir,
                ChaCha20Rng::from_seed([42; 32]),
                &fixed,
                pk_wrapper.clone(),
                pre.clone(),
            ))
            .unwrap()
            .0
        };
        let ours_mode = |mode: pnp_prover::Quotient| {
            let mut t = CircuitTranscript::<blake2b_simd::State>::init();
            pnp_prover::v1::prove(
                &srs,
                &key,
                &circuit,
                1,
                &[&com_inst[..], &pi[..]],
                mode,
                &mut t,
                &mut ChaCha20Rng::from_seed([42; 32]),
            )
            .unwrap();
            t.finalize()
        };
        let ours = || ours_mode(pnp_prover::Quotient::IndexMajor);
        let ours_class = || ours_mode(pnp_prover::Quotient::ClassMajor);
        // Ours is the reference: deterministic, and the same on both quotient
        // paths. Upstream (unpatched, from crates.io) is only timed — it is
        // not deterministic, so its bytes are not comparable.
        let reference = ours();
        assert!(ours() == reference, "{loc}: same seed, different bytes");
        assert!(ours_class() == reference, "{loc}: class-major bytes differ");
        let _ = theirs();

        println!("{loc}  k={k}  proof {} B", reference.len());
        let up = Samples::collect(1, runs, || {
            let t = std::time::Instant::now();
            let p = theirs();
            assert_eq!(p.len(), reference.len());
            t.elapsed().as_secs_f64() * 1e3
        });
        report("upstream", &up);
        let us = Samples::collect(1, runs, || {
            let t = std::time::Instant::now();
            let p = ours();
            assert!(p == reference);
            t.elapsed().as_secs_f64() * 1e3
        });
        report("ours/index", &us);
        let uc = Samples::collect(1, runs, || {
            let t = std::time::Instant::now();
            let p = ours_class();
            assert!(p == reference);
            t.elapsed().as_secs_f64() * 1e3
        });
        report("ours/class", &uc);
        // Peak footprint: a fresh process per configuration.
        let exe = std::env::current_exe().unwrap();
        for which in ["upstream", "ours-index", "ours-class"] {
            let out = std::process::Command::new(&exe)
                .args(["--peak", which, loc])
                .output()
                .unwrap();
            let line = String::from_utf8_lossy(&out.stdout);
            let line = line
                .lines()
                .find(|l| l.starts_with("PEAK"))
                .unwrap_or("PEAK (failed)");
            println!("  {line}");
        }
        let _ = measure(|| ());
    }
}

// ZKIR 2.2's inherent prove_unchecked uses the 0.8 line; these retained
// deployed-circuit gates deliberately exercise the published 0.7 line.
async fn legacy_prove_unchecked(
    ir: &midnight_zkir::IrSource,
    rng: impl rand::Rng + rand::CryptoRng,
    params: &impl midnight_transient_crypto::proofs::ParamsProverProvider,
    pk: midnight_transient_crypto::proofs::ProverKey<midnight_zkir::IrSource>,
    preprocessed: pnp_zkir_vm::Preprocessed,
) -> anyhow::Result<midnight_transient_crypto::proofs::Proof> {
    use midnight_transient_crypto::proofs::{Proof, TranscriptHash};
    let key = pk
        .init()
        .map_err(|_| anyhow::anyhow!("could not initialize prover key"))?;
    let params = params.get_params(key.k()).await?;
    let pis = preprocessed.pis.clone();
    let proof = midnight_zk_stdlib_v1::prove::<_, TranscriptHash>(
        params.as_ref(),
        &key,
        ir,
        &pis,
        preprocessed,
        rng,
    )?;
    Ok(Proof(proof))
}
