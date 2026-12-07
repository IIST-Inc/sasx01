# Third-party dependencies

New project source is MIT licensed. Dependencies retain their own licenses and
notices, installed in their distribution metadata inside the Python environment
and Docker image. `requirements.lock` records the versions exercised by this POC.

Core libraries include Yubico python-fido2 (BSD 2-clause), cryptography
(Apache-2.0 OR BSD-3-Clause), FastAPI (MIT), and pySerial (BSD). Their installed
license texts remain authoritative. Python and the container base distributions
also retain their original licenses and notices.

The CDC adapter was written for this project from observed protocol contracts.
No private Ankhor firmware source, firmware binary, private signing material,
device ledger or manufacturer provisioning archive is redistributed here.
Protocol behavior and limitations are documented in
`docs/FIRMWARE-INSPECTION.md`.

The local UI vendors `@iist/web-toolkit` 0.2.0, including its proprietary IIST
license and the Kufam font's OFL. Those assets are not relicensed by the POC's MIT
license. `src/ankhor_secure/static/vendor/iist-web-toolkit/PROVENANCE.json` records
the version and per-file SHA-256 values. The website's unmodified IIST logo is
included through the toolkit. The USB key image and datacenter photograph in
`src/ankhor_secure/static/assets/` were copied from `IIST-Inc/site` commit
`283bcf6f0453cd23770faa0c7a38d5ac6b458780` (`public/images/usb-security-key.png`
and `public/images/scenes/cloud-datacenter.webp`), for this internal demo.
These images retain their source rights; public redistribution is not cleared.
