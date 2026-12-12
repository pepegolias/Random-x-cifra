#include "platform_dma.hpp"
#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace rxplatform {
namespace {
const char* const iommu_root = "/sys/kernel/iommu_groups";
const char* const pci_root = "/sys/bus/pci/devices";
const char* const thunderbolt_root = "/sys/bus/thunderbolt/devices";
bool digits(const std::string& s) {
    if (s.empty() || s.size() > 20) return false;
    for (char c : s) if (c < '0' || c > '9') return false;
    return true;
}
bool component(const std::string& s) {
    return !s.empty() && s.size() <= 255 && s != "." && s != ".." &&
           s.find('/') == std::string::npos && s.find('\0') == std::string::npos;
}
bool pci_address(const std::string& s) {
    // Linux domain:bus:slot.function, including extended PCI domain numbers.
    if (s.size() < 12 || s.size() > 16) return false;
    const std::size_t colon = s.size()-8;
    if (s[colon] != ':' || s[colon+3] != ':' || s[colon+6] != '.' ||
        s[colon+4] < '0' || s[colon+4] > '1' ||
        s.back() < '0' || s.back() > '7') return false;
    for (std::size_t i=0; i<s.size(); ++i) {
        if (i==colon || i==colon+3 || i==colon+6) continue;
        const char c=s[i];
        if (!((c>='0' && c<='9') || (c>='a' && c<='f'))) return false;
    }
    return true;
}
bool domain_name(const std::string& s) {
    return s.compare(0, 6, "domain") == 0 && digits(s.substr(6));
}
bool whitespace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
std::string trim(std::string s) {
    while (!s.empty() && whitespace(s.back())) s.pop_back();
    std::size_t begin = 0;
    while (begin < s.size() && whitespace(s[begin])) ++begin;
    return s.substr(begin);
}
struct CloseDirectory {
    void operator()(DIR* dir) const noexcept { if (dir) closedir(dir); }
};
class LinuxSysfs final : public SysfsView {
public:
    IoStatus list(const std::string& path, std::vector<std::string>& out) override {
        out.clear();
        DIR* dir;
        do { dir = opendir(path.c_str()); } while (!dir && errno == EINTR);
        if (!dir) return errno == ENOENT ? IoStatus::missing : IoStatus::error;
        std::unique_ptr<DIR, CloseDirectory> directory(dir);
        IoStatus result = IoStatus::ok;
        for (;;) {
            errno = 0;
            dirent* item = readdir(directory.get());
            if (!item) {
                if (errno == EINTR) continue;
                if (errno) result = IoStatus::error;
                break;
            }
            std::string name(item->d_name);
            if (name == "." || name == "..") continue;
            if (!component(name) || out.size() == 65536) { result = IoStatus::error; break; }
            out.push_back(name);
        }
        // Explicit close retains error reporting; RAII covers exceptions above.
        // Do not retry a failed close or let the owner close the descriptor twice.
        if (closedir(directory.release())) result = IoStatus::error;
        return result;
    }
    IoStatus read(const std::string& path, std::string& out) override {
        out.clear();
        int fd;
        do { fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW); } while (fd < 0 && errno == EINTR);
        if (fd < 0) return errno == ENOENT ? IoStatus::missing : IoStatus::error;
        struct stat st{};
        IoStatus result = IoStatus::ok;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode)) result = IoStatus::error;
        char bytes[65];
        std::size_t used = 0;
        while (result == IoStatus::ok) {
            ssize_t n = ::read(fd, bytes + used, sizeof(bytes) - used);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { result = IoStatus::error; break; }
            if (!n) break;
            used += std::size_t(n);
            if (used == sizeof(bytes)) { result = IoStatus::error; break; }
        }
        // close(EINTR) is never retried: the descriptor may already be closed.
        if (close(fd)) result = IoStatus::error;
        if (result == IoStatus::ok) {
            out.assign(bytes, used);
            if (out.find('\0') != std::string::npos) return IoStatus::error;
            out = trim(out);
            if (out.empty()) return IoStatus::error;
        }
        return result;
    }
};
// Directory iteration order is unspecified. Keep duplicates in the comparison.
bool same_entries(SysfsView& view, const std::string& path, std::vector<std::string> expected) {
    std::vector<std::string> current;
    if (view.list(path, current) != IoStatus::ok) return false;
    std::sort(expected.begin(), expected.end());
    std::sort(current.begin(), current.end());
    return expected == current;
}

bool same_attribute(SysfsView& view, const std::string& path, const std::string& expected) {
    std::string current;
    return view.read(path, current) == IoStatus::ok && current == expected;
}

FirmwareStatus read_firmware(SysfsView& view, const std::string& group_root) {
    std::string value;
    const IoStatus status = view.read(group_root + "/rxcifra_firmware", value);
    if (status == IoStatus::missing) return FirmwareStatus::missing;
    if (status != IoStatus::ok) return FirmwareStatus::unavailable;
    if (value == "inactive") return FirmwareStatus::inactive;
    if (value == "clear") return FirmwareStatus::clear;
    if (value == "conflict") return FirmwareStatus::conflict;
    return FirmwareStatus::unavailable;
}

bool thunderbolt_bus_absent(SysfsView& view) {
    std::vector<std::string> buses;
    return view.list("/sys/bus", buses) == IoStatus::ok &&
           std::find(buses.begin(), buses.end(), "thunderbolt") == buses.end();
}

}

DmaSnapshot inspect_dma(SysfsView& view) {
    DmaSnapshot snapshot;
    snapshot.pci_status = view.list(pci_root, snapshot.pci_devices);
    std::vector<std::string> groups;
    snapshot.iommu_status = view.list(iommu_root, groups);
    if (snapshot.iommu_status == IoStatus::ok) {
        std::set<std::string> seen;
        for (const auto& name : groups) {
            IommuGroup group;
            group.name = name;
            if (!digits(name) || !seen.insert(name).second) {
                snapshot.iommu_status = IoStatus::error; break;
            }
            std::vector<std::string> devices;
            const std::string root = std::string(iommu_root) + "/" + name;
            group.devices_status = view.list(root + "/devices", devices);
            if (group.devices_status == IoStatus::ok) {
                std::set<std::string> unique;
                for (const auto& device : devices)
                    if (!component(device) || !unique.insert(device).second) group.devices_status = IoStatus::error;
                group.devices = devices.size();
                group.device_names = devices;
            }
            group.type_status = view.read(root + "/type", group.type);
            if (group.devices) group.firmware = read_firmware(view, root);
            snapshot.groups.push_back(group);
        }
    }
    std::vector<std::string> entries;
    snapshot.thunderbolt_status = view.list(thunderbolt_root, entries);
    if (snapshot.thunderbolt_status == IoStatus::missing) {
        snapshot.thunderbolt_absence_confirmed = thunderbolt_bus_absent(view);
    } else if (snapshot.thunderbolt_status == IoStatus::ok) {
        std::set<std::string> seen;
        for (const auto& entry : entries) {
            if (!component(entry) || !seen.insert(entry).second) {
                snapshot.thunderbolt_status = IoStatus::error; break;
            }
            if (entry.compare(0, 6, "domain") == 0) {
                ThunderboltDomain domain;
                domain.name = entry;
                if (!domain_name(entry)) {
                    snapshot.thunderbolt_status = IoStatus::error; break;
                }
                domain.security_status = view.read(std::string(thunderbolt_root) + "/" + entry + "/security", domain.security);
                snapshot.domains.push_back(domain);
            } else ++snapshot.other_thunderbolt_devices;
        }
    }
    // Avoid spending a second pass on an observation that already rejects admission.
    if (evaluate_dma(snapshot) != dma_ok) return snapshot;
    for (auto& group : snapshot.groups) {
        const std::string root = std::string(iommu_root) + "/" + group.name;
        if (!same_entries(view, root + "/devices", group.device_names))
            group.devices_status = IoStatus::error;
        if (group.devices) {
            if (!same_attribute(view, root + "/type", group.type))
                group.type_status = IoStatus::error;
            const FirmwareStatus current = read_firmware(view, root);
            if (current != group.firmware)
                group.firmware = current == FirmwareStatus::conflict
                    ? FirmwareStatus::conflict : FirmwareStatus::unavailable;
        }
    }
    if (!same_entries(view, iommu_root, groups)) snapshot.iommu_status = IoStatus::error;
    for (auto& domain : snapshot.domains) {
        const std::string path = std::string(thunderbolt_root) + "/" + domain.name + "/security";
        if (!same_attribute(view, path, domain.security)) domain.security_status = IoStatus::error;
    }
    if (snapshot.thunderbolt_absence_confirmed) {
        std::vector<std::string> unexpected;
        snapshot.thunderbolt_absence_confirmed =
            view.list(thunderbolt_root, unexpected) == IoStatus::missing && thunderbolt_bus_absent(view);
    } else if (!same_entries(view, thunderbolt_root, entries)) {
        snapshot.thunderbolt_status = IoStatus::error;
    }
    if (!same_entries(view, pci_root, snapshot.pci_devices)) snapshot.pci_status = IoStatus::error;
    return snapshot;
}
DmaSnapshot inspect_linux_dma() { LinuxSysfs view; return inspect_dma(view); }
int evaluate_dma(const DmaSnapshot& snapshot) {
    if (snapshot.iommu_status != IoStatus::ok) return iommu_unreadable;
    std::size_t populated = 0;
    FirmwareStatus platform_firmware = FirmwareStatus::unavailable;
    std::set<std::string> groups;
    std::set<std::string> covered;
    for (const auto& group : snapshot.groups) {
        if (!digits(group.name) || !groups.insert(group.name).second) return iommu_invalid;
        if (group.devices_status != IoStatus::ok) return iommu_unreadable;
        if (group.devices != group.device_names.size()) return iommu_invalid;
        for (const auto& name : group.device_names)
            if (!component(name) || !covered.insert(name).second) return iommu_invalid;
        if (!group.devices) continue;
        ++populated;
        // A group alone does not distinguish translated from identity domains.
        // Old kernels without the type attribute cannot satisfy this policy.
        if (group.type_status != IoStatus::ok) return iommu_type_unverified;
        if (group.type != "DMA" && group.type != "DMA-FQ" && group.type != "blocked") return iommu_passthrough;
        if (group.firmware == FirmwareStatus::conflict) return firmware_conflict;
        if (group.firmware != FirmwareStatus::clear && group.firmware != FirmwareStatus::inactive &&
            group.firmware != FirmwareStatus::missing) return firmware_unverified;
        // The attribute ABI and boot reservation are shared by all groups.
        if (populated > 1 && platform_firmware != group.firmware) return firmware_unverified;
        platform_firmware = group.firmware;
    }
    if (!populated) return iommu_empty;
    if (snapshot.pci_status != IoStatus::ok) return pci_unreadable;
    std::set<std::string> pci;
    for (const auto& device : snapshot.pci_devices) {
        if (!pci_address(device) || !pci.insert(device).second) return pci_invalid;
        if (!covered.count(device)) return pci_uncovered;
    }
    // Reject stale/inconsistent PCI group members as well as missing groups.
    for (const auto& device : covered)
        if (pci_address(device) && !pci.count(device)) return pci_invalid;
    if (snapshot.thunderbolt_status == IoStatus::missing && snapshot.thunderbolt_absence_confirmed) return dma_ok;
    if (snapshot.thunderbolt_status != IoStatus::ok) return thunderbolt_unreadable;
    if (snapshot.domains.empty() && snapshot.other_thunderbolt_devices) return thunderbolt_invalid;
    std::set<std::string> domains;
    for (const auto& domain : snapshot.domains) {
        if (!domain_name(domain.name) || !domains.insert(domain.name).second) return thunderbolt_invalid;
        if (domain.security_status != IoStatus::ok) return thunderbolt_unreadable;
        if (domain.security != "user" && domain.security != "secure") return thunderbolt_insecure;
    }
    return dma_ok;
}
}

extern "C" int rx_dma_preflight(void) {
    try { return rxplatform::evaluate_dma(rxplatform::inspect_linux_dma()); }
    catch (...) { return rxplatform::observation_failure; }
}
extern "C" const char* rx_dma_error_message(int status) {
    using namespace rxplatform;
    switch (status) {
        case dma_ok: return "Pre-condicoes DMA observaveis satisfeitas; isolamento fisico nao atestado";
        case iommu_unreadable: return "Preflight DMA: grupos IOMMU inacessiveis";
        case iommu_empty: return "Preflight DMA: nenhum grupo IOMMU com dispositivos";
        case iommu_invalid: return "Preflight DMA: inventario IOMMU invalido";
        case iommu_type_unverified: return "Preflight DMA: tipo de dominio IOMMU nao verificavel";
        case iommu_passthrough: return "Preflight DMA: dominio IOMMU sem traducao/bloqueio confirmado";
        case thunderbolt_unreadable: return "Preflight DMA: politica Thunderbolt nao verificavel";
        case thunderbolt_invalid: return "Preflight DMA: inventario Thunderbolt invalido";
        case thunderbolt_insecure: return "Preflight DMA: Thunderbolt requer user ou secure";
        case pci_unreadable: return "Preflight DMA: inventario PCI inacessivel ou alterado durante observacao";
        case pci_invalid: return "Preflight DMA: inventarios PCI/IOMMU inconsistentes";
        case pci_uncovered: return "Preflight DMA: dispositivo PCI sem grupo IOMMU verificado";
        case firmware_conflict: return "Preflight DMA: regiao direta de firmware em conflito com a reserva";
        case firmware_unverified: return "Preflight DMA: diagnostico de firmware invalido, inacessivel ou instavel";
        default: return "Preflight DMA: falha ao observar plataforma";
    }
}
