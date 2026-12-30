# Building

## Userland crates (`spa-common`, `spa-core`, `spa-crypto`, `spa-ebpf-common`)

Build and test anywhere, including the macOS dev host:

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

(`spa-ebpf` is excluded from the workspace — see below.)

## The eBPF data plane (`spa-ebpf`) — Linux build host only

eBPF compiles and runs on Linux only. We use a remote build host; sync with
`./rsync.sh` (edit the destination at the top).

### Build-host toolchain (one-time)

```
# rustup with nightly + rust-src (for build-std=core on the BPF target)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y \
  --profile minimal --default-toolchain nightly
rustup component add rust-src --toolchain nightly

# bpf-linker's own release carries the LLVM it needs; building it from source
# needs a matching LLVM installed. For another architecture, take its file from
# https://github.com/aya-rs/bpf-linker/releases
curl -LO https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-x86_64-unknown-linux-musl.tar.zst
tar -xf bpf-linker-x86_64-unknown-linux-musl.tar.zst -C ~/.cargo/bin
```

### Build

```
cd spa-ebpf && cargo build --release
# -> target/bpfel-unknown-none/release/spa-gate   (BPF ELF)
```

### Validating the object

`spa-gate` uses aya's legacy `maps` section, so **`bpftool`/libbpf reject it**
(`legacy map definitions ... not supported by libbpf v1.0+`) — that is expected,
not a fault. Validate by **loading it with aya** (the loader/daemon), never with
bpftool.

## Release artifacts

The gate can't be built on macOS, so a deploy fetches **prebuilt** artifacts
rather than building on the target. `scripts/build-gate-release.sh` (run on a
Linux build host, or in CI) produces them under `dist/`:

- `spa-gate.o` — the XDP BPF object. eBPF bytecode is **CPU-arch independent**, so
  one object serves every little-endian arch.
- `spa-gated-<arch>-unknown-linux-gnu` — the daemon binary, one per arch.
- `SHA256SUMS` — checksums.

`.github/workflows/release.yml` runs that script on every pull request, to prove
the gate still builds, and on a `v*` tag uploads the artifacts as GitHub release
assets; the control plane's deploy role fetches them
from there (no target-side build).
