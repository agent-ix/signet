# Registration reference-model fuzzing

This campaign checks the proposed [registration design](../spec/architecture/ADR-008-integrated-registration.md).
It loads no Signet runtime, credentials, OpenSSH process or device. The byte
format is a test alphabet. The first byte selects a plan. Each later byte
selects an operator action, a process result or a storage event. An `@`
prefix takes three further bytes to select an attempt, sequence binding
and typed worker report. Unknown bytes and incomplete reports exercise
malformed input handling. The model considers at most 128 events per input.

Replay the checked-in corpus and exhaust the finite state graph.

```sh
CARGO_TARGET_DIR="$PWD/target" ix-build run --class point -- \
  cargo test --locked --no-default-features -j 4 --test registration_model \
  -- --test-threads=4 --nocapture
```

With Rust nightly, its `rust-src` component and `cargo-fuzz` installed, run
the bounded campaign from the repository root. Use a scratch corpus so
libFuzzer can retain new coverage without changing the checked-in seeds.

```sh
registration_fuzz_dir=$(mktemp -d /tmp/signet-registration-fuzz.XXXXXX)
registration_rustc=$(rustup which --toolchain nightly rustc)
cp -R tests/registration/seeds "$registration_fuzz_dir/corpus"
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/target" \
  ix-build run --class point --units 4 --memory 16GiB -- \
  env RUSTC="$registration_rustc" RUSTC_WRAPPER= \
  rustup run nightly cargo fuzz run --target-dir "$PWD/target" registration \
  "$registration_fuzz_dir/corpus" -- -seed=272 -runs=100000 -max_len=512 \
  -timeout=5 -artifact_prefix="$registration_fuzz_dir/"
```

The oracle checks generation dispatch, secret reply, protected write,
recorded-role, interrupted operation and exact publication effects. Worker
identity, report authentication, key protection and storage observations are
abstract inputs. Qualifying those inputs requires the separate worker, PTY,
storage and hardware tests in the ADR.
