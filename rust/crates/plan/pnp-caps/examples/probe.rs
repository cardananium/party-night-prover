//! Print what this host looks like to the runtime.
//!
//! `cargo run -p pnp-caps --example probe`
//!
//! Cross-compiles and runs anywhere the library does, which is the point: the
//! container and phone numbers in the policy tests came from running this.

fn main() {
    let caps = pnp_caps::Capabilities::probe();
    println!("{}", caps.to_json());
    eprintln!(
        "summary: platform={:?} logical={} performance={} allowed={} quota={:?} \
         usable_perf={} headroom={:?} MiB pressure={:?} gpu={:?}",
        caps.platform,
        caps.cpu.logical,
        caps.cpu.performance,
        caps.cpu.allowed,
        caps.cpu.quota_cores,
        caps.cpu.usable_performance(),
        caps.memory.headroom().map(|b| b / (1024 * 1024)),
        caps.memory.pressure,
        caps.gpu.class,
    );
}
