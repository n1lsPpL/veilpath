//! Local synthetic benchmark; never opens a network connection.
use std::{hint::black_box, time::Instant};
use veilpath::{cell::PAYLOAD_LEN, crypto::HopCrypto};
fn main() {
    let count = if cfg!(debug_assertions) {
        5_000u64
    } else {
        500_000u64
    };
    let mut hops: Vec<_> = (1..=3).map(|i| HopCrypto::new(&[i; 72])).collect();
    let mut payload = [0; PAYLOAD_LEN];
    let start = Instant::now();
    for _ in 0..count {
        hops[2].originate(&mut payload);
        for hop in hops.iter_mut().rev() {
            hop.encrypt(&mut payload);
        }
        black_box(&payload);
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "{}",
        serde_json::json!({
            "benchmark": "TOR1: one digest and three continuous AES-CTR layers",
            "cells": count, "seconds": elapsed,
            "cells_per_second": count as f64 / elapsed,
            "payload_mib_per_second": (count * PAYLOAD_LEN as u64) as f64 / elapsed / 1_048_576.0,
            "network": false,
        })
    );
}
