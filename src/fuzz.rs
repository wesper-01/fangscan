//! Mutation fuzz smoke test for the hand-written parsers. It is not coverage-guided fuzzing (cargo-fuzz/libFuzzer):
//! it takes the clean sample files in harness/clean (ZIP, 7z, RAR, CAB, ISO, Office, PDF, PE...), damages copies
//! of them in ways parsers trip over, and runs each copy through the same entry points a scan uses. A copy fails
//! the test if it panics (in debug builds that includes integer overflow) or takes longer than `SLOW`.
//!
//! Deterministic: the same FANGSCAN_FUZZ_SEED gives the same inputs. FANGSCAN_FUZZ_ITERS sets copies per sample
//! (default 25, for an ordinary `cargo test`); CI and longer local runs raise it. A failure names the seed and the
//! copy, and keeps the input in %TEMP% to reproduce it.

use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

const SLOW: Duration = Duration::from_secs(20);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*: small, fast and the same everywhere.
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

/// One to eight damages of the kinds that break parsers: flipped bits, sizes and offsets set to extremes, cut-off
/// or repeated pieces.
fn mutate(data: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = data.to_vec();
    for _ in 0..1 + rng.below(8) {
        let at = rng.below(out.len().max(1));
        match rng.below(7) {
            0 if !out.is_empty() => out[at] ^= 1 << rng.below(8),
            1 if !out.is_empty() => out[at] = [0, 0xFF, 0x7F, 0x80, 1][rng.below(5)],
            2 if at + 4 <= out.len() => {
                let value: u32 = [u32::MAX, 0x7FFF_FFFF, 0x8000_0000, 0, 0xFFFF][rng.below(5)];
                out[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
            3 => out.truncate(at),
            4 if at < out.len() => {
                let end = (at + 1 + rng.below(512)).min(out.len());
                let piece = out[at..end].to_vec();
                let to = rng.below(out.len());
                out.splice(to..to, piece);
            }
            5 if at < out.len() => {
                let end = (at + 1 + rng.below(64)).min(out.len());
                out.drain(at..end);
            }
            _ if at + 8 <= out.len() => out[at..at + 8].copy_from_slice(&rng.next().to_le_bytes()),
            _ => {}
        }
    }
    out
}

fn setting(name: &str, default: u64) -> u64 {
    env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

#[test]
fn damaged_files_end_quickly_and_without_a_panic() {
    let seeds_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("harness").join("clean");
    let mut seeds: Vec<(String, Vec<u8>)> = fs::read_dir(&seeds_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().trim_end_matches(".sample").to_string())
        .filter(|name| is_archive(name) || is_document(name) || name.ends_with(".exe") || name.ends_with(".efi"))
        .map(|name| (name.clone(), fs::read(seeds_dir.join(format!("{name}.sample"))).unwrap()))
        .collect();
    seeds.sort();
    assert!(seeds.len() >= 10, "the clean samples are the seeds; only {} found", seeds.len());
    let (seed, iters) = (setting("FANGSCAN_FUZZ_SEED", 0x5EED), setting("FANGSCAN_FUZZ_ITERS", 25));
    let dir = env::temp_dir().join(format!("fangscan-fuzz-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let bytes = AtomicU64::new(0);
    let mut failures = Vec::new();
    // Quiet: a caught panic is reported below, with what is needed to reproduce it.
    std::panic::set_hook(Box::new(|_| {}));
    for (n, (name, data)) in seeds.iter().enumerate() {
        let mut rng = Rng(seed ^ (n as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for i in 0..iters {
            let input = mutate(data, &mut rng);
            let path = dir.join(name);
            fs::write(&path, &input).unwrap();
            let started = Instant::now();
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let _ = scan_file(&path, false, &bytes);
                let _ = scan_zip(&path, false, &bytes);
            }));
            let took = started.elapsed();
            if ran.is_err() || took > SLOW {
                let kept = dir.with_file_name(format!("fangscan-fuzz-crash-{seed:x}-{n}-{i}-{name}"));
                let _ = fs::write(&kept, &input);
                failures.push(format!("{name} copy {i}: {} (input kept at {})", if ran.is_err() { "panicked" } else { "too slow" }, kept.display()));
            }
        }
    }
    let _ = std::panic::take_hook();
    let _ = fs::remove_dir_all(&dir);
    assert!(failures.is_empty(), "seed {seed:#x}, {iters} copies per sample:\n{}", failures.join("\n"));
}

/// The decompressors straight, on noise: every one must return, with or without output, never panic.
#[test]
fn decompressors_survive_noise() {
    let (seed, iters) = (setting("FANGSCAN_FUZZ_SEED", 0x5EED), setting("FANGSCAN_FUZZ_ITERS", 25) * 20);
    let mut rng = Rng(seed);
    for _ in 0..iters {
        let len = rng.below(2048);
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let settings: Vec<u8> = (0..5).map(|_| rng.next() as u8).collect();
        let size = rng.below(1 << 16);
        let _ = sevenzip::lzma(&settings, &data, size);
        let _ = ppmd::ppmd(&settings, &data, size);
        let _ = ppmd::bzip2(&data, size);
        let _ = unhide::inflate(&data, size);
        let _ = unrar::Unpacker::default().unpack(&data, size, 1 << 16, rng.below(2) == 1);
    }
}
