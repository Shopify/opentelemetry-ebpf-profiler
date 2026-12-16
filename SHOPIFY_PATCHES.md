# Shopify Carried Patches (`shopify/omnibus-2026-12`)

- **Upstream base**: `open-telemetry/opentelemetry-ebpf-profiler@358e2fbca87bcef2a952d876760451318a6f77c7`
- **Previous production pin**: `Shopify/opentelemetry-ebpf-profiler@a2067280970fd6c762079434d1153a5003996401` (`shopify/omnibus-2026-11`, 10 commits above upstream `d6c326c2`)
- **Upstream changes absorbed since `d6c326c2`** (75 commits): zero-copy `pfelf`/`pfbufio` `ViewAt` architecture (`#2067`), trace-passing refactor to `pm.TraceContext`/`pm.OriginEntry` (`#2115`), `Tracer.Close` waiting for monitor goroutines (`#2161`), nested probe event drop with `__free(record)`/`record_tail_call`/`record_send` (`#2190`), `SynchronizeProcess` optimization (`#2191`), process resource on `PostHandleTrace` (`#2193`), CUDA frame type (`#2196`), and probe sample span linking (`#2229`).

## Carried Layers

### 1. ELF Parser & Process Synchronization Hardening
- **Why**: Harden untrusted ELF binary parsing and process synchronization paths against malformed inputs and unexpected panics.
- **Commits**:
  1. `pfbufio, pfelf: harden Reader bounds and LookupSymbol hash walks` — bounds-check `pfbufio.Reader` reads and cap `LookupSymbol` GNU/SysV hash chain walks against crafted/corrupt ELF binaries.
  2. `tracer, process, processmanager: recover SynchronizeProcess panics safely and pass O_NOCTTY` — recover panics inside `processPIDEvents`'s `SynchronizeProcess` call (logging value + stack trace so subsequent PID events keep processing), wrap `processmanager` `pm.mu` critical sections in `defer Unlock`/`RUnlock` closures so recovered panics cannot deadlock the profiler, and pass `O_NOCTTY|O_CLOEXEC` when reopening `/proc/self/fd/%d` in `process.openInRoot`.

### 2. LuaJIT Interpreter Unwinder & Symbolizer
- **Why**: Upstream closed the full Parca LuaJIT unwinder PR (`open-telemetry/opentelemetry-ebpf-profiler#1236`) and has only merged the offset extractor (`#1648`) and JIT mapping sync skeleton (`#1929`). Shopify profiles OpenResty/nginx and statically-linked LuaJIT hosts (Tarantool) in production.
- **Commits**:
  1. `luajit: add full LuaJIT interpreter unwinder and symbolizer` — eBPF unwinder (`support/ebpf/luajit_tracer.ebpf.c`), bytecode/proto/trace symbolizer (`interpreter/luajit/`), register/state plumbing (`types.h`, `tracemgmt.h`, `native_stack_trace.h`), and LuaJIT error codes (`tools/errors-codegen/errors.json`). Adapted to upstream `#1910`, `#1929`, `#2124`, and `#2190` (`record_get`/`record_tail_call`).
  2. `luajit: support statically-linked hosts, jit_base extraction, and cframe handback` — configurable `Config.Executables`, `lj_vm_asm_begin` `.symtab` anchoring, independent `g2jitbase` extraction from `lj_vm_exit_handler`, interval-derived interpreter cframe unwind (`cframe_size_interp`/`interp_fp`), x86 JIT cframe (`interp + 16`), and end-of-stack native handback for interpreter frames.
  3. `luajit,coredump,testutils: add coredump -luajit-executables flag and integration test harness` — `tools/coredump` `-luajit-executables` flag and `luajit_procs` lookup, `testutils/helpers.go`, `tools/dis2go.py`, and LuaJIT integration test fixtures. Adapted to upstream `ExtractTraces` signature change.

### 3. Ruby Shopify Specifics (pshopify 4.0.6 + Ruby 4.1.x + ZJIT)
- **Why**: Upstream Ruby support currently caps at `< 4.1.0` and does not recognize Shopify's transitional `4.0.5-pshopify3` build (revision `21a2595676`, which carries both 4.0.6 `master_box`/`rb_thread_sched` shifts) or Ruby 4.1.x + ZJIT.
- **Commit**: `ruby: detect pshopify 4.0.6 layout and add Ruby 4.1.x + ZJIT unwinding` — `ruby_description` revision detection (`d5946e5a`), Ruby 4.1.x VM layout (per-ractor GC objspace, 5-bit `IMEMO_MASK_41`, TypedData global symbol directory, derived `base_label`, reordered `classext`), and ZJIT unwinding via `rb_zjit_entry` (`10aa8105`, `9ea07f72`, `b54f66ae`). Adapted to upstream `#1983` (`bool is_ruby_41`).

### 4. PMU `perf_event` Direct Collect Trampoline
- **Why**: External PMU probes attach hardware/software `perf_event_open` counters directly with `PERF_EVENT_IOC_SET_BPF` and report `ctx->sample_period` as the sample value without an intermediate BPF program (`ext_probe_value`). Upstream's `perf_event__external` is a tail-call target reading from `ext_probe_value`.
- **Commit**: `probes: add perf_event direct collect trampoline for external PMU probes` — `sample_period`/`addr` + static assertions in `support/ebpf/kernel.h`, `SEC("perf_event/direct") int perf_event__direct` in `support/ebpf/generic_probe.ebpf.c`, `ProbeContext.RegisterPerfEventCollectTrampoline`, and unit/integration tests adapted to `#1915`/`#2054`/`#2118`.

### 5. Live-Heap Profiling (Upstream `#1747`) + Snapshot Metadata Fix
- **Why**: Upstream live-heap profiling (`open-telemetry/opentelemetry-ebpf-profiler#1747` @ `3ac7cd77`) is still open in draft while all its prerequisites (`#1915`, `#2014`, `#2015`, `#2054`, `#2118`, `#2119`, `#2193`, `#2229`) have landed on `upstream/main`.
- **Commits**:
  1. `probes/heap: add live (in-use) heap profiling (rebased upstream #1747)` — `uprobe_heap_free` using upstream `#2014` SDT arg decoding (`usdt_args.h`), probe-owned live-heap correlation maps, `Tracker`, `pm.TraceHandlerHooks` via `pm.OriginEntry`, and `ProbeContext.ProcessMeta`. Adapted to upstream `#2115` (`pm.TraceContext`), `#2190` (`__free(record)`/`record_send`), and `#2193`.
  2. `reporter: preserve ExtraSampleAttrProd metadata on snapshot rows` — upstreamable fix ensuring `baseReporter.mergeSnapshots` calls `ExtraSampleAttrProd.CollectExtraSampleMeta` with full process metadata (while preserving `#2229` span links) so `inuse_space`/`inuse_objects` snapshot rows retain custom sample attributes (`k8s.pod.name`, `k8s.namespace.name`, `k8s.container.name`, `process.linux.cgroup`).

### 6. Thread Context OTEP 4947 `"tls_v1"` Compatibility (Upstream PR Candidate)
- **Why**: Upstream `process/processcontext/threadlabels.go` still checks only the pre-merge `threadlocal.schema_version = "tlsdesc_v1_dev"`, whereas merged OTEP 4947 publishers emit `"tls_v1"`.
- **Commit**: `processcontext: accept OTEP 4947 threadlocal.schema_version "tls_v1"` — accepts both `"tls_v1"` and `"tlsdesc_v1_dev"` in `readThreadContextInfo` with unit test coverage (Go-only; upstream PR candidate).

### 7. Generated Artifacts
- **Commit**: `build: regenerate support types, error headers, and eBPF blobs` — regenerated in Linux/Docker (`otel/opentelemetry-ebpf-profiler-dev`) via `make generate` and `make -C support/ebpf amd64 arm64`. Never hand-edit `support/types.go`, `support/ebpf/errors.h`, or `support/ebpf/tracer.ebpf.{amd64,arm64}`.
