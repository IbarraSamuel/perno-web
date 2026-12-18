# Contributing to Perno-Web

Thank you for contributing to `perno-web`! This guide covers local development setup, verification suites, formatting, and architectural invariants enforced in CI.

## Prerequisites

- [Pixi](https://pixi.sh/) (manages exact Mojo `==1.3.0`, OpenSSL 3.x, `libzstd`, `libbrotli`, and upstream Perno packages)
- `clang`, `curl` (with HTTP/2 / `nghttp2`), and `python3` (for `alloc_spy`, sanitizer shims, and interop tests)

```bash
pixi install
```

---

## Verification & Test Matrix

### Core `perno-web` Environment (`default`)

```bash
pixi run test-all          # Full unit, DST, interop, compile-fail, cross-compile, docs, prelude, examples & .mojoc suites
pixi run test              # Unit, Phase 4, SimProactor DST, alloc_spy == 0, sanitizer-lifecycle & curl/WS interop
pixi run test-alloc-spy    # Hard alloc_spy == 0 gate (count() == 0, thread_count() == 0)
pixi run test-dst          # SimProactor deterministic simulation (strict_fds=True)
pixi run test-prelude      # Tier-1 <= 55 symbols, v0.2 facade allowlists & zero SPI / mojn / private import check
pixi run test-compile-fail # Linear / Send / Tier-1 compile-fail safety guards
pixi run test-cross        # Cross-compilation & ABI IR verification
pixi run test-docs         # Compile README.md, docs/*.md fenced snippets & core examples/*.mojo (mojn-free)
pixi run test-examples     # Run and compile all core examples/*.mojo (mojn-free)
pixi run test-bench-build  # Compile-check core bench/*.mojo (--Werror, mojn-free)
pixi run test-asan         # ASan + UBSan (+ LSan on Linux)
pixi run test-tsan         # TSan multi-shard & split concurrency
pixi run test-mojoc        # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build   # Fresh temp pixi-build-mojo consumer workspace (verifies zero mojn leakage)
pixi run format            # Format perno_web, perno_web_mojn, tests, examples & bench
```

### Optional `perno_web_mojn` Companion Environment (`-e mojn`)

`perno_web_mojn` is strictly isolated in `[feature.mojn]` so core `perno-web` never pulls `mojn`:

```bash
pixi run -e mojn test-mojn             # Unit, DST, static lint guard & alloc_spy == 0
pixi run -e mojn test-mojn-docs        # Compile perno_web_mojn/README.md fenced Mojo snippets (--Werror)
pixi run -e mojn test-mojn-examples    # Run & compile examples/mojn_companion.mojo (--Werror)
pixi run -e mojn test-mojn-bench-build # Compile-check bench/bench_perno_web_mojn.mojo (--Werror)
pixi run -e mojn test-mojoc-mojn       # Isolated precompiled perno_web_mojn.mojoc consumer + alloc_spy == 0
pixi run -e mojn test-mojn-pixi-build  # Fresh temp perno-web-mojn pixi-build-mojo consumer
pixi run -e mojn test-mojn-asan        # ASan + LSan on perno_web_mojn
pixi run -e mojn test-mojn-tsan        # TSan multi-shard on perno_web_mojn
```

### Benchmarks Environment (`-e bench`)

```bash
pixi install -e bench
pixi run -e bench bench-all   # Or bench-w1 .. bench-w5
```

For local `.conda` builds via `rattler-build`, see [docs/compatibility.md](docs/compatibility.md#5-local-conda-build-rattler-build).

---

## Architectural & CI Invariants

Before opening a pull request, ensure your changes preserve these CI-enforced gates:

1. **Zero warnings (`--Werror`) & formatting**: Run `pixi run format` and verify `git diff` is clean; all libraries, tests, examples, and doc snippets compile with `--Werror`.
2. **Tier-1 prelude discipline (`<= 55` symbols)**: Do not expand `perno_web/__init__.mojo` past 55 symbols or leak Tier-2 SPI / internal crypto types. Verify with `pixi run test-prelude`.
3. **Zero private upstream imports**: Core `perno_web/` and `perno_web_mojn/` must import strictly public upstream facades (`perno`, `perno.{bytes,io,resilience,introspect,service,spi}`, `perno_tls`, `perno_http`, `perno_http.spi`, `perno_compress`, `perno_ws`).
4. **Zero `mojn` / `libcrypto` leakage in core**: Core `perno_web/` must never import `mojn` or introduce `libcrypto` FFI calls.
5. **Zero steady-state heap allocations (`alloc_spy == 0`)**: Hot-path routing, middleware, and pooled JSON responses must pass `pixi run test-alloc-spy` (`count() == 0`, `thread_count() == 0`) and keep `size_of[RouterService]() <= 256`.
6. **Doc-tested Markdown snippets**: Every unmarked ` ```mojo ` code fence in `README.md` and top-level `docs/*.md` is compiled via `mojo build --Werror` by `pixi run test-docs` (and `perno_web_mojn/README.md` by `pixi run -e mojn test-mojn-docs`). Prefix non-standalone snippets with `<!-- doc-test: fragment -->` and negative compile tests with `<!-- doc-test: compile-fail -->`.
