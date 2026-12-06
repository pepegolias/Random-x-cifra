# RandomX-Cifra — development snapshot

This private source mirror continues the verified `review38-policy-fork-20261126-0700` package and the saved 6 December IV-journal cancellation changes. It is not a validated production release or a declaration that proposal #38 is complete.

The journal now observes DMA/cancellation while waiting for its file lock and scanning records. A reservation committed before cancellation remains consumed; a partial append is rejected rather than truncated. Cipher formats, KDF costs and the IV formula are unchanged. See section 7.1 of `equacoes-cifra-v0.17.md`.

Known limits include the missing kernel provider for explicit global DMA exclusion of the Argon2 pool, physical IOMMU/Thunderbolt/TPM validation, complete non-x86 support and reconciliation with the unavailable historical cumulative 15.2 artifacts. `memfd_secret` and sysfs checks are not proof of exclusion from all DMA domains. Native pages of 4096 bytes and the existing mandatory protections remain required.

Build with `make -f Makefile.cifra`. Run the journal regression with `make -f Makefile.cifra journal-dma-test`. The test uses synthetic secrets and isolated memory-policy wrappers; filesystem operations, concurrent processes and journal parsing are real. It does not validate physical DMA isolation or a full-cost KDF.

Local validation on 6 December 2026 compiled the CLI and both libraries. The software security suite passed 113 checks, and the journal regression passed eight scenarios plus the real 30-second lock timeout. The combined make invocation returned an error when the separate pool integration test stopped at DMA preflight because this environment exposes no IOMMU groups with devices. That hardware-dependent test is not recorded as passed. The software fixtures do not certify physical TPM, DMA isolation or production deployment.

Only source, tests, equations and project documentation are mirrored. Keys, plaintext proposals, mailbox exports, local checkpoints, generated binaries and historical sample secrets are excluded.
