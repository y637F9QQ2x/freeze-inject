# freeze-inject

Shellcode injection via NtCreateProcessStateChange atomic freeze with shared-section delivery and handle-close auto-resume.

## Mechanism

Chains behaviors discovered through original reverse engineering on Windows 11 Build 29716 (Win11+ only):

1. **NtCreateProcessStateChange** -- undocumented process state change object. Atomically freezes all threads in the target. Creation requires PROCESS_SET_INFORMATION (0x0200), not PROCESS_SUSPEND_RESUME (different from NtSuspendProcess). State change DesiredAccess: bit 0 (0x01).
2. **Reference-counted auto-resume** -- target unfreezes only when ALL state change handles close. Handle is duplicable to any process for temporal decoupling (dead-man's-switch pattern).
3. **Pagefile-backed shared section** -- RW view mapped locally, unmapped, then RX view mapped into target. Strict W^X.
4. **APC on frozen thread** -- queued while target is suspended, fires on auto-resume when state change handle closes.

## Access Mask Discovery

| Operation | Required Right | Notes |
|-----------|---------------|-------|
| NtGetNextThread | PROCESS_QUERY_INFORMATION (0x0400) | PROCESS_QUERY_LIMITED_INFORMATION insufficient |
| NtCreateProcessStateChange | PROCESS_SET_INFORMATION (0x0200) | Undocumented |
| NtChangeProcessState | PROCESS_SUSPEND_RESUME (0x0800) | Undocumented |
| NtMapViewOfSection (remote RX) | PROCESS_VM_OPERATION (0x0008) | Standard |
| Combined single handle | 0x0E08 | Minimal |

## ETW-TI Profile

| Event | Status |
|-------|--------|
| ALLOCVM_REMOTE | Not generated |
| WRITEVM_REMOTE | Not generated |
| PROTECTEXECVM | Not generated |
| SetContextThread | Not generated |
| THREAD_CREATE_REMOTE | Not generated |
| MapViewRemote | Generated (unavoidable) |
| QueueApcThread | Generated (unavoidable) |

## Kernel Callbacks / Telemetry

- **ObRegisterCallbacks**: sees 0x0E08 on OpenProcess (includes PROCESS_QUERY_INFORMATION + PROCESS_SUSPEND_RESUME + PROCESS_SET_INFORMATION + PROCESS_VM_OPERATION)
- **PsSetCreateProcessNotifyRoutine**: not triggered (no process creation)
- **Handle access mask**: 0x0E08 is unusual but lower signal than PROCESS_ALL_ACCESS or VM_WRITE

## Build

```
make all
```

Requires `x86_64-w64-mingw32-gcc`.

## Usage

```
inline-execute freeze_inject.x64.o <target_pid> <shellcode>
```

Arguments:
- `i` -- target PID (process must have an alertable-wait thread)
- `b` -- raw x64 shellcode (max 64 KB)

x64 only. Windows 11 Build 22621+ required.

## OPSEC

- Indirect syscalls via `syscall;ret` gadget in ntdll (return address in MEM_IMAGE)
- Return-address spoofing (frame 0-1 within ntdll)
- PEB walk + DJB2 hash resolution (zero string residue, no NTDLL$ DFR symbols)
- Section MaximumProtection is PAGE_EXECUTE_READWRITE (telemetry signal, but strict W^X enforced)
- No process creation (unlike cfg-inject, operates on existing processes)
- Target thread must be in alertable wait for APC delivery

## Temporal Decoupling

The state change handle is reference-counted and duplicable. By duplicating it to a sacrificial process before closing the injector's copy, the target stays frozen until the sacrificial process exits. At execution time, the injector has no live handle to the target, breaking causal process-chain analysis. This property is validated but not implemented in this version to avoid CREATE_SUSPENDED (detection signal).

## License

MIT
