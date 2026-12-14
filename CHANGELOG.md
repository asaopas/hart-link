# Release notes

## 0.5.0 (planned)

This is a proposed scope, not a list of shipped features.

- **Engineering unit lookup.** Resolve raw HART unit codes to readable names
  and symbols (for example, degrees Celsius and °C). Where a code needs a
  device-variable classification, use that context explicitly. If a
  classification is missing or a code is unknown, keep the raw code rather
  than guessing a unit.
- **Helpers for typed readings.** Make unit names and symbols easy to use
  with Command 1, 3, and 9 responses, using the classification when available.
  Leave the raw value and code intact. Lookup does not convert values or change
  what is sent to the device.
- **Versioned unit catalogs.** Record the source revision, ship only data
  permitted for redistribution, and accept application-supplied catalogs.
  Keep the lookup independent of the transport, runtime, and request queue.
  See the [FieldComm Group HART Common Tables (TS20183)](https://www.fieldcommgroup.org/hart-specifications)
  and its [guide to unit code expansion](https://support.fieldcommgroup.org/support/solutions/articles/8000091234-how-to-use-the-unit-code-expansion-tables).

## 0.4.0

**Added**

- **Exchange diagnostics.** Report where a request spent its time, which retries
  ran, and why incoming frames were accepted or discarded.
- **Timed trace replay.** Reproduce byte chunks and relative delays from an
  in-memory recording or a HartLink PCAP-NG capture.
- **Custom stream adapter.** Build a link from an existing Tokio
  `AsyncRead + AsyncWrite` stream.
- **Separate response timeouts.** Configure how long to wait for incoming bytes
  and how long to allow for an incomplete frame within the exchange deadline.
- **Transparent TCP reconnect.** Opt in to reconnecting after a socket closes
  while keeping the same `LinkClient` and queues. Queued requests retain their
  deadlines. If a device write may have reached the device before the disconnect,
  return an explicit unknown outcome and leave any retry to the caller.

**Fixed**

- Drain late replies after a successful retry before selecting the next request.
  Wired ACKs with identical headers can still be ambiguous beyond the guard.
- Enforce absolute deadlines during queue admission and waiting, free cancelled
  slots, and resolve callers when the runner is dropped or aborted.
- Report an unknown outcome when the transport fails or a deadline interrupts
  a state-changing command after send has started. Caller metadata cannot
  weaken the retry classification of a known command. A final response timeout
  for a state-changing command also returns an unknown outcome.
- Stop retrying when the last caller cancels without interrupting an active
  send or receive. Reject the Command 31 wire marker as a logical request.
  Reject noncanonical addresses instead of silently truncating them.
  Require explicit opt-in for raw wake sequences other than `0xff` preambles,
  and only send the prefix once.
- Route interleaved secondary-master traffic and deliver Burst frames even
  when the adapter reads them in the same chunk as the matching ACK.
- Keep HART-IP reads active while idle and preserve partial packet headers
  across a cancelled idle read. Correlate Token-Passing replies by sequence.
  The adapter does not send automatic session keepalives.
- Learn adaptive timeouts from the successful physical attempt, excluding queue
  waits and earlier retry delays. Update dependencies and validate FDI ZIP
  headers before extracting entries into memory. Stage just the imported
  profiles, without cloning the existing catalog. The package now includes only
  the crate's source, tests, and public documentation and assets.
- Reuse transmit and decoder event buffers, retain the decoded payload
  allocation, and avoid timing work on requests that do not use diagnostics or
  adaptive timing. Queue capacity and request deadlines remain unchanged.

### Upgrading from 0.3.x

To opt into this release, set `hart-link = "0.4"` in `Cargo.toml`. A dependency
on `"0.3"` stays on the 0.3.x series.

- **Exhaustive matches.** If your `match` enumerates every variant of an event
  or error (such as `LinkEvent` or `ExchangeError`), handle the new variants or
  add a fallback arm. For `ExchangeError::OutcomeUnknown`, do not retry a
  write blindly: it may already have reached the device. Read the device state
  back if supported before deciding whether to repeat it.
- **Raw transmit prefixes.** Ordinary `0xff` preambles still work. Other
  prefix bytes require `LinkBuilder::allow_raw_transmit_prefix(true)`.
  Enable this only for trusted callers and line profiles.
- **Generic runner wrappers.** If your own type stores a `LinkRunner<C>`, add
  the `C: ByteChannel` bound to that type. Code that gets its runner from the
  builder and lets Rust infer the type does not need this change.

**Hardware validation**

- Verified discovery, read-only traffic with injected faults, and reconnection
  after a TCP disconnect through a transparent Moxa gateway.
- A fresh run on a USB HART modem, native HART-IP hardware, and WirelessHART
  hardware is still pending.
- Second-master traffic is covered by a deterministic software test. Physical
  arbitration is unverified and is not a requirement for this release. See the
  [FieldComm Group master test scope](https://support.fieldcommgroup.org/support/solutions/articles/8000090189-hart-test-specification-change-log).

## 0.3.0 (2026-08-17)

**Added and changed**

- Applications can define up to 256 independently bounded queues on one link.
  Each queue has a `QueueId` and either a weighted share or a strict rank.
  Equal-ranked strict queues rotate, and ready strict queues take precedence
  over weighted queues.
- A `QueueClient` binds a caller to a queue. Routing and command admission can
  use queue IDs, and priorities can be updated while the link is running.

**Fixed**

- A receive timeout now leaves the runner available for subsequent work. An
  eligible request can use its existing transport retry budget.

**Upgrading from 0.2.x**

- Replace `Priority::Service` and `Priority::Normal` with application-defined
  `QueueId` values. Declare queue capacities and priorities with `QueueConfig`,
  register the queues with `LinkBuilder::queues`, and select one with
  `LinkBuilder::default_queue`. For a single FIFO, use the builder's default
  layout or provide one queue explicitly.

## 0.2.1 (2026-08-11)

- Discovery gained per-address overrides for the delay before Command 0 and
  the response timeout. Other addresses continue to use their line settings.
- The documentation added queue, request, and discovery diagrams, examples of
  transport and feature selection, and a hardware validation summary. It also
  added instructions for reporting WirelessHART interoperability issues.

## 0.2.0 (2026-08-11)

- First crates.io release. Included the `no_std` frame and operation core,
  streaming decoder, frame inspection, and typed and raw commands.
- Included the asynchronous link runner with bounded queues and retries,
  serial and transparent TCP channels, and device discovery with preamble hints.
- Optional modules covered recording and replay, an in-memory emulator,
  HART-IP v1 Token-Passing, DeviceInfo-style schemas, and host-side WirelessHART
  components.
