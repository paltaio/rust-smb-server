# Leases

By default, every share grants SMB2 leases with read, handle, and write caching. Clients can:

- cache data they read
- keep files open after applications close them
- cache writes while every other open of the file holds the same lease or only reads attributes

## Breaks

A lease breaks when another open that does not hold the lease opens, writes, locks, renames, or deletes the file in a way that conflicts with the cached state. This includes opens from the same client with a different lease key or no lease.

| Operation | While the break is pending |
|---|---|
| Open, rename | Waits until the client writes back or closes, up to 35 s |
| Single blocking lock | Waits for the write-lease break to end by acknowledgment, close, or timeout (up to 35 s, then returns `STATUS_LOCK_NOT_GRANTED`) |
| Lock with `FAIL_IMMEDIATELY` | Returns `STATUS_LOCK_NOT_GRANTED` during a write-lease break |
| Multiple lock elements, each with `FAIL_IMMEDIATELY` | Returns `STATUS_LOCK_NOT_GRANTED` during a write-lease break |

A blocking lock can wait only on its own or at the end of a compound request. If another command follows, a lock that would wait returns `STATUS_INTERNAL_ERROR`.

## Named streams

- Each named stream of a file has its own leases.
- Opening the base file or its other streams does not break those leases.
- Overwriting the base file breaks handle caching on its streams.

## Changes outside the server

Changes made directly on the host, or through another share backed by the same directory, do not break leases, so clients may keep serving cached copies. Disable leases on such a share:

```rust
Share::new("shared", backend).leases(false)
```
