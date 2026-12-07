"""Inspect all saved delivery layers for this sample's plaintext and private keys."""
import base64
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]

def main():
    vendor = (ROOT / ".demo/vendor/vendor.key").read_bytes()
    simulator = json.loads((ROOT / ".demo/runtime/simulator.json").read_text())
    wrapping = base64.b64decode(simulator["wrap_key"])
    forbidden = [(ROOT / "work/compiled/libworkload.so").read_bytes(),
                 (ROOT / "examples/vendor/algorithm.c").read_bytes(),
                 vendor, vendor.hex().encode(), base64.b64encode(vendor),
                 wrapping, simulator["wrap_key"].encode(), simulator["sign_scalar"].encode()]
    overlap = max(map(len, forbidden)) - 1
    files = 0
    encrypted_bundle_seen = False
    with tarfile.open(ROOT / "work/delivery-image.tar") as archive:
        manifests = json.load(archive.extractfile("manifest.json"))
        layers = manifests[0]["Layers"]
        for layer in layers:
            with tarfile.open(fileobj=archive.extractfile(layer), mode="r|*") as contents:
                for item in contents:
                    if not item.isfile(): continue
                    files += 1
                    if item.name.lstrip("./") == "release/release.ankhor": encrypted_bundle_seen = True
                    stream = contents.extractfile(item)
                    tail = b""
                    while chunk := stream.read(1024 * 1024):
                        data = tail + chunk
                        if any(needle in data for needle in forbidden):
                            raise AssertionError("Plaintext/private sample material in image: " + item.name)
                        tail = data[-overlap:]
    assert encrypted_bundle_seen
    report = {"layers_inspected": len(layers), "files_inspected": files,
              "encrypted_bundle_found": True, "sample_plaintext_and_private_keys_found": False,
              "scope": "Exact sample bytes/known key encodings; not a universal secret scanner"}
    (ROOT / "work/image-audit.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))

if __name__ == "__main__": main()
