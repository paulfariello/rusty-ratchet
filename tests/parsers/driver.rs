use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::harness::{self, Target, TARGETS};
use crate::protobuf;

const DEFAULT_SEED: u64 = 0x5167_6e61_6c21;
const MAX_RANDOM_LEN: usize = 300;

/// First bytes that select a format: message versions (v3, v4), the curve and KEM key types,
/// sealed sender versions (v1, v2 received, v2 sent), and zkgroup's reserved byte.
const MARKERS: &[u8] = &[0x33, 0x44, 0x05, 0x08, 0x0a, 0x11, 0x22, 0x23, 0x00, 0x01];

const INTERESTING: &[u8] = &[0x00, 0x01, 0x7f, 0x80, 0xff];

enum Budget {
    Iterations(u64),
    Time(Duration),
}

fn env_u64(name: &str) -> Option<u64> {
    let value = std::env::var(name).ok()?;
    Some(
        value
            .parse()
            .unwrap_or_else(|_| panic!("{name}={value} is not a number")),
    )
}

fn seed() -> u64 {
    env_u64("RR_FUZZ_SEED").unwrap_or(DEFAULT_SEED)
}

fn budget(inputs: u64) -> Budget {
    if let Some(seconds) = env_u64("RR_FUZZ_SECONDS") {
        return Budget::Time(Duration::from_secs(seconds));
    }
    Budget::Iterations(inputs.saturating_mul(env_u64("RR_FUZZ_SCALE").unwrap_or(1)))
}

fn target(name: &str) -> &'static Target {
    TARGETS
        .iter()
        .find(|target| target.name == name)
        .unwrap_or_else(|| panic!("no target {name}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run_one(target: &Target, input: &[u8], what: &str) {
    if let Err(panic) = catch_unwind(AssertUnwindSafe(|| (target.run)(input))) {
        eprintln!(
            "{} panicked on {what} (RR_FUZZ_SEED={}), input {}",
            target.name,
            seed(),
            hex(input)
        );
        std::panic::resume_unwind(panic);
    }
}

fn random_input(rng: &mut StdRng) -> Vec<u8> {
    let len = rng.random_range(0..=MAX_RANDOM_LEN);
    let mut input = vec![0u8; len];
    rng.fill(&mut input[..]);
    if len > 0 && rng.random_bool(0.5) {
        input[0] = MARKERS[rng.random_range(0..MARKERS.len())];
    }
    input
}

fn mutate(rng: &mut StdRng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut input = seeds[rng.random_range(0..seeds.len())].clone();
    let mut byte_mutations = rng.random_range(1..=4);
    if rng.random_bool(0.4) {
        if let Some(mutated) = protobuf::mutate(rng, &input) {
            input = mutated;
            byte_mutations = rng.random_range(0..=1);
        }
    }
    for _ in 0..byte_mutations {
        let len = input.len();
        match rng.random_range(0..8) {
            0 if len > 0 => {
                let at = rng.random_range(0..len);
                input[at] ^= 1 << rng.random_range(0..8);
            }
            1 if len > 0 => {
                let at = rng.random_range(0..len);
                input[at] = rng.random();
            }
            2 if len > 0 => {
                let at = rng.random_range(0..len);
                input[at] = INTERESTING[rng.random_range(0..INTERESTING.len())];
            }
            3 => input.truncate(rng.random_range(0..=len)),
            4 if len > 0 => {
                let start = rng.random_range(0..len);
                let end = rng.random_range(start..=len.min(start + 64));
                input.drain(start..end);
            }
            5 => {
                let at = rng.random_range(0..=len);
                let extra: Vec<u8> = (0..rng.random_range(1..=16))
                    .map(|_| rng.random())
                    .collect();
                input.splice(at..at, extra);
            }
            6 if len > 0 => {
                let start = rng.random_range(0..len);
                let end = rng.random_range(start..=len.min(start + 64));
                let chunk = input[start..end].to_vec();
                let at = rng.random_range(0..=len);
                input.splice(at..at, chunk);
            }
            _ => {
                let other = &seeds[rng.random_range(0..seeds.len())];
                let at = rng.random_range(0..=len);
                let from = rng.random_range(0..=other.len());
                input.truncate(at);
                input.extend_from_slice(&other[from..]);
            }
        }
    }
    input
}

/// The seeds themselves, then mutations of them, with a random input now and then.
pub fn fuzz(name: &str) {
    let target = target(name);
    let seeds = harness::seeds(name);
    for (index, seed) in seeds.iter().enumerate() {
        run_one(target, seed, &format!("seed {index}"));
    }
    let mut rng = StdRng::seed_from_u64(seed() ^ fnv(name));
    let budget = budget(target.inputs);
    let start = Instant::now();
    let mut iteration = 0u64;
    loop {
        match budget {
            Budget::Iterations(n) if iteration >= n => break,
            Budget::Time(limit) if start.elapsed() >= limit => break,
            _ => {}
        }
        let input = if seeds.is_empty() || rng.random_bool(0.1) {
            random_input(&mut rng)
        } else {
            mutate(&mut rng, &seeds)
        };
        run_one(target, &input, &format!("iteration {iteration}"));
        iteration += 1;
    }
}

pub fn random_probe(inputs: usize) {
    let mut rng = StdRng::seed_from_u64(seed());
    for iteration in 0..inputs {
        let input = random_input(&mut rng);
        for target in TARGETS {
            run_one(target, &input, &format!("random input {iteration}"));
        }
    }
}

/// Each target draws its own inputs, so that adding one leaves the others' unchanged.
fn fnv(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}
