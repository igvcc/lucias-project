# LUCIAS PROJECT

> **Status: Trwają prace (Work in Progress)**  
> Repozytorium jest w trakcie przebudowy. Publikujemy tu bieżące wyniki testów wydajnościowych i postępy prac nad warstwą uruchomieniową / optymalizacjami.

---

## Środowisko testowe

- **CPU:** AMD Ryzen 9 5900X (12 rdzeni / 24 wątki)
- **GPU:** NVIDIA GeForce RTX 3070 (8 GB VRAM)
- **RAM:** 16 GB

---

## Bieżące wyniki (ostatni zarejestrowany przebieg przed wdrożeniem nowej paczki zmian)

Na podstawie logu z sesji (`play-20261203-224500-18732.log`):

| Metryka | Zmierzony zakres |
| --- | --- |
| **FPS** | **19.6 – 24.8 fps** |
| **Czas klatki** | **40.3 – 51.0 ms/frame** |
| **Preparing (CPU/host)** | **21.3 – 33.8 ms** (kopie: 8.7 – 14.7 ms, tekstury: 0.2 – 0.6 ms) |
| **GPU** | **0.0 – 3.9 ms** |
| **Copy-back** | **5.2 – 8.1 ms** (~0.9 – 1.0 MB) |
| **Draw calls / klatkę** | **2350 – 2653** |

---

## Wdrażane optymalizacje (w trakcie testów)

- Redukcja zbędnych write-faultów pamięci (`QUIET_FLAGS`, `QUIET_STORES`, `COPY_BESIDE`, wydłużenie okna `GUARD_HOT`).
- Limit łącznego czasu pasów tekstur w ramach jednej klatki (`TEXSPK_PASS_MS`) w celu ograniczenia przycięć podczas szybkiego streamingu zasobów.
- Raportowanie pamięci fizycznej dopasowane do budżetu tytułu (`TITLE_USED_CAP` — limit 85%).
- Zachowanie poprzedniego widoku tekstury do czasu zakończenia uploadu oraz strojenie budżetów VRAM pod karty 8 GB.

---

*Kod źródłowy i kolejne pomiary pojawią się po zakończeniu bieżącej fazy testów.*
