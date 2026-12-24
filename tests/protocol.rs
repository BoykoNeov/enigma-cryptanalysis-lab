//! Text-protocol edge cases (v0.38.15, Surfaces review). Run with overflow
//! checks on to make these bite:
//! `CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true cargo test --release --test protocol`.

const MAX: &str = "18446744073709551615";

/// Annealing handlers take `chunk` as a restart index and the seed as
/// given: both may be `u64::MAX` without overflowing (the label used
/// `chunk + 1`, the restart seed `seed + chunk * 7919`).
#[test]
fn annealing_handlers_take_max_seed_and_chunk() {
    for op in [
        "ccm_attack", "kl7_attack", "nema_attack", "sigaba_attack",
        "typex_attack", "kryha_attack", "fialka_attack",
    ] {
        let out = enigma::call(&format!(
            "op={op}\nseed={MAX}\nchunk={MAX}\nrestart={MAX}\niters=100\nlen=40"
        ));
        assert!(!out.contains("error="), "{op}: {out}");
        assert!(out.lines().count() > 3, "{op}: {out}");
    }
}

/// `poly_multi` chunk 26 re-derives pool rows from counts the page passes
/// back; a count above the pool size is clamped (it overflowed `count + 1`).
#[test]
fn poly_pool_counts_are_clamped() {
    let out = enigma::call(&format!("op=poly_multi\nchunk=26\npool_counts={MAX},{MAX},1,0"));
    let rows: Vec<&str> = out.lines().filter(|l| l.starts_with("prow=")).collect();
    assert_eq!(rows.len(), 4, "{out}");
    assert!(rows[0].starts_with("prow=8,262144,262144,"), "{}", rows[0]);
}

/// Every op answers an empty request without panicking (the WASM build
/// aborts on panic, which kills the page's module).
#[test]
fn unknown_and_empty_requests_answer() {
    assert_eq!(enigma::call("op=nope"), "error=unknown op");
    assert_eq!(enigma::call(""), "error=unknown op");
    assert!(enigma::call("op=enc\ntext=").contains("n=0"));
}
