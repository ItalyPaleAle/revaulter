// Package clientlib is the Go library behind the native Revaulter apps
// It implements the approving side of the web client: unlocking the user's keys, approving requests, and pairing devices
//
// The library is split into layers, so the crypto has no I/O and only the top layer knows about gomobile:
//
//   - cryptocore: pure functions for the key hierarchy, approvals, the anchor, device wrappers, and pairing
//   - devicekeys: the interfaces of a device credential's keys, plus a software implementation
//   - api: HTTP client for the approver endpoints over a pluggable transport
//   - session: stateful account management for unlocking, approving requests, updating settings, and pairing devices
//   - client/lib/mobile: gomobile bindings built into Revaulter.xcframework via `make mobile-xcframework`
package clientlib
