{.feature: "assumeSync".}
# Module-wide on purpose: a `cast(assumeSync)` block around the loop in
# `takeWriter` crashes at run time on Nimony 3b5b54fe.
## Serializes application and control-record writes without holding a lock
## across transport waits. The containing stream must outlive every waiter.
import std/atomics
import zal_net/rt
import zal_net/rt/[sync, cancel]

type WriterGate* = object
  held: bool
  available: Notify

proc writerHeld*(gate: ptr WriterGate): bool {.sync.} =
  result = atomicLoad(gate.held, moAcquire)

proc tryTakeWriter*(gate: ptr WriterGate): bool {.sync.} =
  var expected = false
  result = atomicCompareExchange(gate.held, expected, true, moAcquireRelease, moAcquire)

proc waitWriter*(gate: ptr WriterGate; deadline: Deadline;
                 tok: nil CancelToken = nil): WaitResult {.passive, sync.} =
  result = wait(addr gate.available, deadline, tok)

proc takeWriter*(gate: ptr WriterGate; deadline: Deadline;
                 tok: nil CancelToken = nil): bool {.passive, sync.} =
  while not cancelled(tok) and not stopping() and not expired(deadline):
    if tryTakeWriter(gate): return true
    # A release between the failed claim and this wait remains observable.
    # A stale permit only causes a retry; it never grants writer admission.
    if waitWriter(gate, deadline, tok) != wrReady: return false
  result = false

proc giveWriter*(gate: ptr WriterGate) {.sync.} =
  atomicStore(gate.held, false, moRelease)
  notifyOne(addr gate.available, coalesce=true)
