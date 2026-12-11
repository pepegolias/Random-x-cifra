#!/usr/bin/env python3
"""Emit an offline review record or Kconfig fragment for the local host.

No writes to kernel state, firmware, or device policy. Run locally on the
machine actually intended for deployment. Keep the record private.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

LABEL = b"rxcifra-vtd-host-v1\0"
FIELDS = (
    "product_uuid", "sys_vendor", "product_name", "board_vendor", "board_name",
    "board_version", "bios_vendor", "bios_version", "bios_date",
)
AUDITS = (
    "all_dma_ingress_covered", "no_coherent_or_other_bypass",
    "pmr_retention_and_firmware", "granule_source",
)
HEX = re.compile(r"[0-9a-f]{64}\Z")
UUID = re.compile(rb"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\Z")


def read_bounded(path, cap):
    with path.open("rb") as f:
        value = f.read(cap + 1)
    if len(value) > cap:
        raise ValueError("input too large: " + path.name)
    return value


def collect(root=Path("/")):
    dmi = root / "sys/class/dmi/id"
    fields = [read_bounded(dmi / name, 256).removesuffix(b"\n") for name in FIELDS]
    if any(not data or len(data) > 255 or b"\0" in data or b"\n" in data for data in fields):
        raise ValueError("missing or malformed DMI identity")
    if not UUID.fullmatch(fields[0]) or len(set(fields[0].lower().replace(b"-", b""))) == 1:
        raise ValueError("missing or placeholder product UUID")
    cpudata = read_bounded(root / "proc/cpuinfo", 8 * 1024 * 1024).split(b"\n\n", 1)[0]
    info = {k.strip(): v.strip() for line in cpudata.splitlines() if b":" in line
            for k, v in [line.split(b":", 1)]}
    if info.get(b"processor") != b"0" or info.get(b"vendor_id") != b"GenuineIntel":
        raise ValueError("first CPU record is not native Intel CPU 0")
    if not info.get(b"flags") or b"hypervisor" in info[b"flags"].split():
        raise ValueError("missing CPU flags or a virtual CPU")
    values = [int(info[k], 0) for k in (b"cpu family", b"model", b"stepping", b"microcode")]
    if any(i < 0 or i > 0xFFFFFFFF for i in values):
        raise ValueError("invalid CPU identity")
    cpu = ":".join(map(str, values)).encode("ascii")
    dmar = read_bounded(root / "sys/firmware/acpi/tables/DMAR", 1024 * 1024)
    if (len(dmar) < 48 or dmar[:4] != b"DMAR"
            or int.from_bytes(dmar[4:8], "little") != len(dmar)
            or sum(dmar) % 256 or not dmar[37] & 4):
        raise ValueError("invalid DMAR table or missing DMA control platform opt-in")
    identity = hashlib.sha256(LABEL + b"\0".join(fields) + b"\0" + cpu + b"\0" + dmar)
    return {
        "version": 1, "host_sha256": identity.hexdigest(),
        "dmar_sha256": hashlib.sha256(dmar).hexdigest(),
    }


def digest_ok(value):
    return isinstance(value, str) and HEX.fullmatch(value) and value != "0" * 64


def config_for(host, evidence):
    if type(evidence.get("version")) is not int or evidence["version"] != 1:
        raise ValueError("unsupported qualification record version")
    for key in ("host_sha256", "dmar_sha256"):
        if not digest_ok(evidence.get(key)) or host[key] != evidence[key]:
            raise ValueError("review record is for a different host or firmware")
    granule = evidence.get("high_pmr_granule_bytes")
    if (type(granule) is not int or granule < 4096 or granule > (1 << 30)
            or granule & (granule - 1)):
        raise ValueError("missing or invalid reviewed PMR granule")
    reviews = evidence.get("coverage_evidence")
    if (not isinstance(reviews, dict) or set(reviews) != set(AUDITS)
            or any(not isinstance(x, str) or len(x.strip()) < 24 or len(x) > 8192
                   for x in reviews.values())):
        raise ValueError("missing documented coverage evidence")
    canonical = json.dumps(evidence, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    refs = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    return "\n".join((
        "CONFIG_INTEL_IOMMU_RX_DMA_PMR=y",
        f'CONFIG_INTEL_IOMMU_RX_DMA_HOST_ID="{host["host_sha256"]}"',
        f'CONFIG_INTEL_IOMMU_RX_DMA_HOST_EVIDENCE="{refs}"',
        f"CONFIG_INTEL_IOMMU_RX_DMA_HOST_GRANULE=0x{granule:x}",
    ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    modes.add_parser("inspect", help="read the local host identity, without approving it")
    approve = modes.add_parser("config", help="emit Kconfig for a separately reviewed record")
    approve.add_argument("reviewed_evidence", type=Path)
    args = parser.parse_args()
    try:
        host = collect()
        if args.command == "inspect":
            print(json.dumps(host, indent=2, sort_keys=True))
        else:
            evidence = json.loads(read_bounded(args.reviewed_evidence, 65536))
            if not isinstance(evidence, dict):
                raise ValueError("qualification record must be a JSON object")
            print(config_for(host, evidence))
    except (OSError, ValueError, KeyError) as exc:
        print(f"Host not enrolled: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
