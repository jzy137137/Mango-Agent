# NOTICE

This project contains an independently organized firmware-analysis pipeline.
Its chain-extraction method and part of the deterministic rule design were
adapted from the open-source project:

- hhd-yry / fwmap
- https://github.com/hhd-yry/fwmap
- MIT License

The upstream project is not vendored as the runtime of this repository.
`surface_scan/` is a renamed local copy of the ELF/attack-surface scanner used
for ranking candidate binaries. The external fwmap CLI, when configured, is
invoked only as an evidence adapter for endpoint/auth/flow reference and is
cached by binary SHA-256.

No firmware images, NVD database, user credentials, or generated run outputs
are included in this repository.
