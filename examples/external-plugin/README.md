# External Out-of-Tree Plugin & Southbound VAL SDK Example

This standalone directory demonstrates **zero-fork integration** with `opensfi-reference`, modeling how an internal platform repository or silicon vendor SDK plugs into `upcic` and `libopensfi` without modifying any file in the core repository.

## Layout

- `upcic_silicon_example/` — Installable Python package registering a `upcic.plugins` entry point (`example:southbound-c`). It compiles standard vendor-neutral UPCI v0.2 board YAML into silicon-native southbound C configuration descriptors (modeling platform/silicon-family port descriptor table generation).
- `val_southbound_example/` — Standalone CMake project that links against `libopensfi` externally, implements a FAS v0.5 VAL containing a **Southbound Adapter** (UPCI -> native silicon descriptors -> silicon init -> `0x4A0FB10B` Transfer List), and executes the full 16-test FAS v0.5 Conformance Test Suite (`CtsV05`).

## Running Standalone

```bash
# 1. Install external upcic plugin into the upcic venv (editable) and compile a board YAML
../../upcic/.venv/bin/pip install --no-build-isolation --no-deps -e upcic_silicon_example
../../opensfi policy targets
../../opensfi policy compile ../../upcic/boards/ocp_dcmhs_2s_ref.yaml -t example:southbound-c -o /tmp/example_out

# 2. Build the external VAL + run the 16-test FAS v0.5 CTS
cmake -S val_southbound_example -B /tmp/example_val_build -DOPENSFI_ROOT="$(realpath ../..)"
cmake --build /tmp/example_val_build
ctest --test-dir /tmp/example_val_build --output-on-failure
```

Or run the integrated check via `./opensfi verify plugin`.
