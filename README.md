# LUCIAS PROJECT

> **Status: Work in Progress**  
> This repository is currently under active development. Below are the latest performance test results and a summary of ongoing runtime and optimization work.

---

## Test Environment

- **CPU:** AMD Ryzen 9 5900X (12 cores / 24 threads)
- **GPU:** NVIDIA GeForce RTX 3070 (8 GB VRAM)
- **RAM:** 16 GB

---

## Current Results (latest recorded run before the new optimization batch)

From session log (`play-20261203-224500-18732.log`):

| Metric | Measured Range |
| --- | --- |
| **FPS** | **19.6 – 24.8 fps** |
| **Frame time** | **40.3 – 51.0 ms/frame** |
| **Preparing (CPU/host)** | **21.3 – 33.8 ms** (copies: 8.7 – 14.7 ms, textures: 0.2 – 0.6 ms) |
| **GPU** | **0.0 – 3.9 ms** |
| **Copy-back** | **5.2 – 8.1 ms** (~0.9 – 1.0 MB) |
| **Draw calls / frame** | **2350 – 2653** |

---

## Optimizations in Progress (currently being tested)

- Reducing redundant memory write-faults (`QUIET_FLAGS`, `QUIET_STORES`, `COPY_BESIDE`, extended `GUARD_HOT` window).
- Capping total per-frame texture pass time (`TEXSPK_PASS_MS`) to smooth out hitches during fast asset streaming.
- Reporting physical memory aligned with the title's budget (`TITLE_USED_CAP` — 85% cap).
- Keeping previous texture views visible until upload completion and tuning VRAM budgets for 8 GB GPUs.

---

*Source code and follow-up benchmarks will be published once the current testing phase is complete.*
