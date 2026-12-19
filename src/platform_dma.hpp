#pragma once
#include <cstddef>
#include <string>
#include <vector>

/* Observable Linux preconditions only: this does not attest DMA exclusion of
 * process pages, the physical host, or absence of hotplug after the snapshot. */
namespace rxplatform {
enum class IoStatus { ok, missing, error };
enum class FirmwareStatus { unavailable, missing, inactive, clear, conflict };
struct IommuGroup {
    std::string name, type;
    IoStatus devices_status = IoStatus::error;
    IoStatus type_status = IoStatus::error;
    std::size_t devices = 0;
    std::vector<std::string> device_names;
    FirmwareStatus firmware = FirmwareStatus::unavailable;
};
struct ThunderboltDomain {
    std::string name, security;
    IoStatus security_status = IoStatus::error;
};
struct DmaSnapshot {
    IoStatus iommu_status = IoStatus::error;
    IoStatus pci_status = IoStatus::error;
    std::vector<std::string> pci_devices;
    IoStatus thunderbolt_status = IoStatus::error;
    bool thunderbolt_absence_confirmed = false;
    std::size_t other_thunderbolt_devices = 0;
    std::vector<IommuGroup> groups;
    std::vector<ThunderboltDomain> domains;
};
enum DmaStatus {
    dma_ok = 0,
    iommu_unreadable = 1,
    iommu_empty = 2,
    iommu_invalid = 3,
    iommu_type_unverified = 4,
    iommu_passthrough = 5,
    thunderbolt_unreadable = 6,
    thunderbolt_invalid = 7,
    thunderbolt_insecure = 8,
    observation_failure = 9,
    pci_unreadable = 10,
    pci_invalid = 11,
    pci_uncovered = 12,
    firmware_conflict = 13,
    firmware_unverified = 14
};
/* Separates inspection from policy for fixture tests; production always creates
 * its own LinuxSysfs implementation with fixed paths in rx_dma_preflight(). */
class SysfsView {
public:
    virtual ~SysfsView() {}
    virtual IoStatus list(const std::string&, std::vector<std::string>&) = 0;
    virtual IoStatus read(const std::string&, std::string&) = 0;
};
DmaSnapshot inspect_dma(SysfsView&);
DmaSnapshot inspect_linux_dma();
int evaluate_dma(const DmaSnapshot&);
}

extern "C" int rx_dma_preflight(void);
extern "C" const char* rx_dma_error_message(int status);
