## Summary

<!-- Describe what this PR changes and why. Link any related issue(s). -->

## Verification Checklist

See [CONTRIBUTING.md](https://github.com/IbarraSamuel/perno-web/blob/main/CONTRIBUTING.md) for full commands and architectural invariants.

- [ ] Code compiles cleanly with `--Werror` and is formatted (`pixi run format` produces zero diff)
- [ ] Tier-1 prelude & facade allowlists pass (`pixi run test-prelude`: `<= 55` symbols, zero SPI / `mojn` / `libcrypto` / private upstream leaks in core `perno_web/`)
- [ ] Core tests pass (`pixi run test`, `pixi run test-compile-fail`, `pixi run test-alloc-spy` with `alloc_spy == 0`)
- [ ] Docs & runnable examples pass (`pixi run test-docs`, `pixi run test-examples`)
- [ ] Optional `perno_web_mojn` companion checks pass if touched (`pixi run -e mojn test-mojn`, `pixi run -e mojn test-mojn-docs`, `pixi run -e mojn test-mojn-examples`)
- [ ] Commits are signed off (`git commit -s`) and `CHANGELOG.md` / `docs/` updated if public behavior changed
