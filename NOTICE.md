# Reference material and third-party components

The new Veilpath Rust implementation uses the root BSD-3-Clause license.
Dependency licenses remain those of their respective packages; `Cargo.lock`
records the exact resolved versions.

The supplied `tor-source/tor-main/` tree is reference material belonging to the
Tor Project and its contributors. Its original copyright and license files
remain in that tree. It is not linked into the Veilpath executable.

`TOR_CLIENT_IMPLEMENTATION_GUIDE.md` is user-supplied reference material; the
Veilpath license does not override its ownership or terms. The checker at
`tests/reference/tor_snapshot_crypto_check.py` is an unmodified extraction from
that guide's Appendix E. The ntor fixture generator imports the supplied Tor
Python reference at development/test-fixture generation time only. Runtime code
does not invoke Python or the Tor reference implementation.

Before redistributing reference documents or the full reference source alongside
a binary, review their original terms independently of this project's license.

The public source archive omits the reference tree and implementation guide.
