---
type: reference
---
# Signet ring asset

This asset is the user-supplied signet-ring reference approved for the terminal UI. The unchanged PNG preserves the engraved face, metal band and dark opening.

Source: [reference.png](reference.png), 640×680 pixels.
SHA-256: `7372621acfd0e6f978ea5863074bd4f3cf9e296e4708e89de1e9f0bb6768da4f`.

The offline encoder retains 979 original dot peaks and their brightest palette tone. Antialiased neighboring dots can touch, so local intensity peaks separate them. The foreground crop is x=100, y=21, width=460, height=528. The compiled UI uses [points.rs](points.rs); it does not decode the PNG at runtime.

## Reproduce the point data

Run these commands from the repository root with FFmpeg and Rust installed. The RGB frame is temporary and stays outside the repository.

```bash
ffmpeg -hide_banner -loglevel error -i assets/signet/reference.png -f rawvideo -pix_fmt rgb24 -frames:v 1 /private/tmp/signet-reference.rgb
mkdir -p target
ix-build run --owner peter@draco:signet-build --ticket EA-201 --class point --memory 4GiB -- rustc --edition 2021 tools/encode_signet.rs -o target/encode-signet
target/encode-signet /private/tmp/signet-reference.rgb assets/signet/points.rs --check
```

Omit `--check` to regenerate the typed point data. The encoder uses the same standard-library-only `Point`, `Crop` and palette declarations as the renderer. It bounds input dimensions, component size and point count. Normal product builds and tests use the checked-in data without FFmpeg.

The monochrome widget fits the original geometry proportionally into at most 56×28 cells. Both modes hide below 38×20 available cells.

## Animated color rendering

[The color renderer](../../src/tui/signet_art/orbit.rs) projects the face, bezel and hollow band into at most 96×48 cells. Each cell uses a Unicode quadrant glyph and two terminal colors. The two satellites complete orbits in 8 and 12 seconds at the normal 100 ms cadence. The full pose repeats every 24 seconds.

To inspect the actual glyph colors, set `SIGNET_TUI_PREVIEW_DIR` to an existing directory when running the `export_preview` test. It writes 240 RGB24 frames at 192×96 and 84×42 samples. Display each sample twice as tall as it is wide to simulate a 1:2 terminal cell.
