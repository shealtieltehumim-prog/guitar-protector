/* Phase 8/8a attacker-role LD_PRELOAD shim.
 *
 * Unconditionally claims success for every ptrace() call this process
 * makes. Defeats vm_core::anti_debug's `probe_via_self_ptrace()`
 * self-attach check: its forked child's PTRACE_ATTACH on the real
 * parent would otherwise fail with EPERM while a real debugger
 * already holds the one tracer slot a process can have on Linux --
 * that failure is exactly the signal the check relies on to conclude
 * "yes, something else is tracing me."
 *
 * The forked child's subsequent `waitpid(parent, ...)` call (meant to
 * collect the stop event a *real* PTRACE_ATTACH would have generated)
 * is deliberately left unintercepted -- it fails with ECHILD since no
 * real trace relationship was ever established, but
 * vm-core/src/anti_debug.rs already discards that return value, so it
 * doesn't matter. See ROADMAP.md's Phase 8/8a writeup for why this
 * alone is sufficient here specifically: of `is_being_traced()`'s four
 * layers, only this self-ptrace check is actually load-bearing for a
 * one-shot call site like `launcher::run_embedded_payload`'s.
 *
 * Build:   gcc -shared -fPIC -o fake_ptrace.so fake_ptrace.so.c
 * Use:     LD_PRELOAD=./fake_ptrace.so gdb -batch -x ... ./shipped_launcher
 *
 * This is not a general-purpose anti-debug bypass -- it only fakes
 * the one specific syscall this one specific check relies on, and it
 * requires controlling how the target process is *launched* (setting
 * an environment variable before exec), not injecting into an
 * already-running process under someone else's control.
 */
#include <stdarg.h>

long ptrace(int request, ...) {
    (void)request;
    return 0; /* pretend every request (ATTACH, DETACH, ...) succeeded */
}
