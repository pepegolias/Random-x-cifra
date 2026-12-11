#!/usr/bin/env python3
"""Synthetic enrollment regressions; these files never represent hardware evidence."""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("host_tool", Path(__file__).with_name("enroll-vtd-host.py"))
host_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host_tool)


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dmi = self.root / "sys/class/dmi/id"
        self.dmi.mkdir(parents=True)
        self.uuid = b"12345678-abcd-4444-8222-123456789abc"
        for key in host_tool.FIELDS:
            (self.dmi / key).write_bytes((self.uuid if key == "product_uuid" else key.encode()) + b"\n")
        self.cpu = self.root / "proc/cpuinfo"
        self.cpu.parent.mkdir()
        self.cpu.write_bytes(
            b"processor : 0\nvendor_id : GenuineIntel\ncpu family : 6\nmodel : 142\n"
            b"stepping : 12\nmicrocode : 0xd6\nflags : vmx\n"
        )
        self.dmar = self.root / "sys/firmware/acpi/tables/DMAR"
        self.dmar.parent.mkdir(parents=True)
        self.data = bytearray(48)
        self.data[:8] = b"DMAR\x30\0\0\0"
        self.data[37] = 4
        self.write_table()

    def write_table(self):
        self.data[9] = (self.data[9] - sum(self.data)) & 255
        self.dmar.write_bytes(self.data)

    def record(self, host):
        return dict(host, high_pmr_granule_bytes=1048576, coverage_evidence={
            name: "SYNTHETIC fixture; not approved evidence" for name in host_tool.AUDITS
        })

    def test_kernel_wire_bytes(self):
        prefix = (b"rxcifra-vtd-host-v1\0" + self.uuid + b"\0"
                  b"sys_vendor\0product_name\0board_vendor\0board_name\0board_version\0"
                  b"bios_vendor\0bios_version\0bios_date\0" b"6:142:12:214\0")
        self.assertEqual(host_tool.collect(self.root)["host_sha256"],
                         hashlib.sha256(prefix + self.data).hexdigest())

    def test_approved_config(self):
        host = host_tool.collect(self.root)
        config = host_tool.config_for(host, self.record(host))
        self.assertIn('CONFIG_INTEL_IOMMU_RX_DMA_HOST_ID="' + host["host_sha256"] + '"', config)
        self.assertIn("CONFIG_INTEL_IOMMU_RX_DMA_HOST_GRANULE=0x100000", config)
        self.assertNotIn(self.uuid.decode(), config)

    def test_firmware_change_rejected(self):
        host = host_tool.collect(self.root)
        (self.dmi / "bios_version").write_bytes(b"other firmware\n")
        with self.assertRaisesRegex(ValueError, "different host"):
            host_tool.config_for(host_tool.collect(self.root), self.record(host))

    def test_dmar_change_rejected(self):
        host = host_tool.collect(self.root)
        self.data[39] = 1
        self.write_table()
        with self.assertRaisesRegex(ValueError, "different host"):
            host_tool.config_for(host_tool.collect(self.root), self.record(host))

    def test_dmar_requires_opt_in(self):
        self.data[37] = 0
        self.write_table()
        with self.assertRaisesRegex(ValueError, "missing DMA control"):
            host_tool.collect(self.root)

    def test_forged_length_is_rejected(self):
        self.data[4] -= 1
        self.write_table()
        with self.assertRaisesRegex(ValueError, "invalid DMAR"):
            host_tool.collect(self.root)

    def test_virtual_cpu_rejected(self):
        self.cpu.write_bytes(self.cpu.read_bytes().replace(b"vmx", b"vmx hypervisor"))
        with self.assertRaisesRegex(ValueError, "virtual CPU"):
            host_tool.collect(self.root)

    def test_bad_uuid_rejected(self):
        (self.dmi / "product_uuid").write_bytes(b"00000000-0000-0000-0000-000000000000\n")
        with self.assertRaisesRegex(ValueError, "placeholder"):
            host_tool.collect(self.root)

    def test_unsupported_granule_rejected(self):
        host = host_tool.collect(self.root)
        evidence = self.record(host)
        evidence["high_pmr_granule_bytes"] = 5000
        with self.assertRaisesRegex(ValueError, "granule"):
            host_tool.config_for(host, evidence)

    def test_boolean_is_not_evidence(self):
        host = host_tool.collect(self.root)
        evidence = self.record(host)
        evidence["coverage_evidence"]["no_coherent_or_other_bypass"] = True
        with self.assertRaisesRegex(ValueError, "documented coverage"):
            host_tool.config_for(host, evidence)


if __name__ == "__main__":
    unittest.main()
