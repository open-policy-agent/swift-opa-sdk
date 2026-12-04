# Notable rationale of Swift OPA SDK

*This file tracks the reasoning behind some of the design and implementation decisions we've made across the project's lifetime.*


## HTTP clients

### Why do we compare TLS configurations by walking their fields?

`OPA.HTTPClientCache` reuses a pooled `HTTPClient` only while the resolved `HTTPClient.Configuration` stays equivalent to the one the client was built with.
Neither NIOSSL's `TLSConfiguration` nor AsyncHTTPClient's `HTTPClient.Configuration` is `Equatable`, so we compare them ourselves.
NIOSSL offers `TLSConfiguration.bestEffortEquals`, but as of NIOSSL 2.37.2 it compares the raw bytes of the optional PSK identity provider closures, and an unset optional can hold stale bytes.
Two configurations built the same way can then compare unequal, and the cache would build a new client, and shut down the old one, on every request.

Instead, we walk the stored fields of both `TLSConfiguration` values with `Mirror`, in order, and compare each pair.
An `Equatable` field compares by value.
Any other field (the closure fields today, and anything NIOSSL adds later that isn't `Equatable`) matches when it's unset on both sides, and when it's set, only when its stored bytes match, which only a copy of the same value does.
The walk has no list of field names to keep in sync with NIOSSL, and every rule errs toward reporting a difference, so a mistake costs a rebuild and never shares a client between different configurations.

The walk depends on reflection metadata for NIOSSL's module, since that's where `TLSConfiguration` is defined.
`Mirror` shows no fields when NIOSSL is compiled with `-disable-reflection-metadata` or `-reflection-metadata-for-debugger-only`, when Xcode's `SWIFT_REFLECTION_METADATA_LEVEL` is `none` for it, or under Embedded Swift.
Optimized (`-O`) builds keep reflection metadata, and the `without-names` level drops only field labels, which the walk doesn't need.
We check once, on a default configuration, whether reflection shows any fields (and that `TLSConfiguration` has no custom `Mirror`), and otherwise fall back to `bestEffortEquals` with a one-time warning that pooled clients may be rebuilt on every request.

If NIOSSL made `TLSConfiguration` `Equatable`, or fixed `bestEffortEquals` for unset optionals, we could drop the walk.
If AsyncHTTPClient made `HTTPClient.Configuration` `Equatable`, we could also compare the fields we skip today (`redirectConfiguration`, `decompression`).
