#include "platform_dma.hpp"
#include <cstdio>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
using namespace rxplatform;
static unsigned checks;
static void check(bool ok,const char* what) {
    if(!ok) throw std::runtime_error(what);
    ++checks;
}
static DmaSnapshot good() {
    DmaSnapshot s; s.iommu_status=IoStatus::ok;
    IommuGroup g;g.name="17";g.type="DMA";g.devices=1;
    g.device_names={"0000:00:01.0"};
    g.firmware=FirmwareStatus::missing;
    s.pci_status=IoStatus::ok;s.pci_devices=g.device_names;
    g.devices_status=g.type_status=IoStatus::ok;s.groups.push_back(g);
    s.thunderbolt_status=IoStatus::ok;return s;
}
static ThunderboltDomain domain(const char* security) {
    ThunderboltDomain d;d.name="domain3";d.security=security;d.security_status=IoStatus::ok;return d;
}
struct Fixture final:SysfsView {
    std::map<std::string,std::vector<std::string>> dirs;
    std::map<std::string,std::string> files;
    std::map<std::string,IoStatus> failures;
    bool change_pci=false;unsigned pci_reads=0;
    IoStatus list(const std::string& p,std::vector<std::string>& out) override {
        out.clear();if(failures.count(p))return failures[p];
        auto i=dirs.find(p);if(i==dirs.end())return IoStatus::missing;
        out=i->second;
        if(p=="/sys/bus/pci/devices" && ++pci_reads==2 && change_pci)
            out.push_back("0000:00:02.0");
        return IoStatus::ok;
    }
    IoStatus read(const std::string& p,std::string& out) override {
        out.clear();if(failures.count(p))return failures[p];
        auto i=files.find(p);if(i==files.end())return IoStatus::missing;
        out=i->second;return IoStatus::ok;
    }
};
// A scripted second read models one sysfs observation changing in flight.
struct ChangingView final : SysfsView {
    Fixture base;
    std::string target;
    std::vector<std::string> names;
    std::string value;
    IoStatus second = IoStatus::ok;
    unsigned visits = 0;
    ChangingView(Fixture fixture, const std::string& path) : base(fixture), target(path) {}
    IoStatus list(const std::string& p, std::vector<std::string>& out) override {
        if (p == target && ++visits == 2) { out = names; return second; }
        return base.list(p, out);
    }
    IoStatus read(const std::string& p, std::string& out) override {
        if (p == target && ++visits == 2) { out = value; return second; }
        return base.read(p, out);
    }
};
static Fixture valid_fixture() {
    Fixture f;f.dirs["/sys/kernel/iommu_groups"]={"17"};
    f.dirs["/sys/kernel/iommu_groups/17/devices"]={"0000:00:01.0"};
    f.dirs["/sys/bus/pci/devices"]={"0000:00:01.0"};
    f.files["/sys/kernel/iommu_groups/17/type"]="DMA-FQ";
    f.dirs["/sys/bus/thunderbolt/devices"]={"domain3","3-0"};
    f.files["/sys/bus/thunderbolt/devices/domain3/security"]="secure";return f;
}
int main(int argc,char** argv) {
    try {
        if(argc==2 && std::string(argv[1])=="--probe") {
            auto s=inspect_linux_dma();int status=evaluate_dma(s);
            std::printf("LIVE status=%d groups=%zu domains=%zu: %s\n",status,s.groups.size(),s.domains.size(),rx_dma_error_message(status));
            return status==dma_ok?0:77;
        }
        check(evaluate_dma(good())==dma_ok,"translated group need not be group0");
        auto s=good();s.iommu_status=IoStatus::missing;check(evaluate_dma(s)==iommu_unreadable,"missing IOMMU");
        s=good();s.iommu_status=IoStatus::error;check(evaluate_dma(s)==iommu_unreadable,"IOMMU permission error");
        s=good();s.groups.clear();check(evaluate_dma(s)==iommu_empty,"empty IOMMU inventory");
        s=good();s.groups[0].devices=0;s.groups[0].device_names.clear();check(evaluate_dma(s)==iommu_empty,"only unpopulated group");
        for(const char* name:{"","../0","-1","1/2","999999999999999999999"}) {
            s=good();s.groups[0].name=name;check(evaluate_dma(s)==iommu_invalid,"invalid group name");
        }
        s=good();s.groups.push_back(s.groups[0]);check(evaluate_dma(s)==iommu_invalid,"duplicate group");
        s=good();s.groups[0].devices_status=IoStatus::error;check(evaluate_dma(s)==iommu_unreadable,"device enumeration failed");
        for(auto io:{IoStatus::missing,IoStatus::error}) {
            s=good();s.groups[0].type_status=io;check(evaluate_dma(s)==iommu_type_unverified,"missing/unreadable domain type");
        }
        for(const char* type:{"DMA","DMA-FQ","blocked"}) {
            s=good();s.groups[0].type=type;check(evaluate_dma(s)==dma_ok,"explicit permitted domain type");
        }
        for(const char* type:{"identity","unmanaged","auto","dma","","DMA trailing"}) {
            s=good();s.groups[0].type=type;check(evaluate_dma(s)==iommu_passthrough,"unverified domain refused");
        }
        s=good();auto bad=s.groups[0];bad.name="18";bad.type="identity";bad.device_names={"0000:00:02.0"};s.groups.push_back(bad);
        check(evaluate_dma(s)==iommu_passthrough,"one good group cannot hide passthrough group");
        s=good();s.thunderbolt_status=IoStatus::missing;check(evaluate_dma(s)==thunderbolt_unreadable,"unconfirmed Thunderbolt absence");
        s.thunderbolt_absence_confirmed=true;check(evaluate_dma(s)==dma_ok,"confirmed absence in visible bus inventory");
        s=good();s.thunderbolt_status=IoStatus::error;check(evaluate_dma(s)==thunderbolt_unreadable,"Thunderbolt read error");
        s=good();s.other_thunderbolt_devices=1;check(evaluate_dma(s)==thunderbolt_invalid,"orphan Thunderbolt device");
        for(const char* policy:{"user","secure"}) {
            s=good();s.domains.push_back(domain(policy));check(evaluate_dma(s)==dma_ok,"SL1 or SL2 accepted");
        }
        for(const char* policy:{"none","dponly","usbonly","nopcie","","secure extra"}) {
            s=good();s.domains.push_back(domain(policy));check(evaluate_dma(s)==thunderbolt_insecure,"other policy refused");
        }
        s=good();s.domains.push_back(domain("user"));s.domains[0].security_status=IoStatus::error;
        check(evaluate_dma(s)==thunderbolt_unreadable,"security read failure");
        s=good();s.domains.push_back(domain("user"));s.domains.push_back(s.domains[0]);
        check(evaluate_dma(s)==thunderbolt_invalid,"duplicate Thunderbolt domain");
        s=good();s.domains.push_back(domain("user"));s.domains[0].name="domain../0";
        check(evaluate_dma(s)==thunderbolt_invalid,"invalid domain name");
        auto f=valid_fixture();check(evaluate_dma(inspect_dma(f))==dma_ok,"fixed sysfs paths inspected");
        f.files.erase("/sys/kernel/iommu_groups/17/type");check(evaluate_dma(inspect_dma(f))==iommu_type_unverified,"fixture type absent");
        f=valid_fixture();f.failures["/sys/kernel/iommu_groups/17/devices"]=IoStatus::error;
        check(evaluate_dma(inspect_dma(f))==iommu_unreadable,"fixture list failure");
        f=valid_fixture();f.dirs["/sys/kernel/iommu_groups"]={"../escape"};
        check(evaluate_dma(inspect_dma(f))==iommu_unreadable,"traversal rejected during inspection");
        f=valid_fixture();f.dirs["/sys/bus/thunderbolt/devices"]={"domain3","domain3"};
        check(evaluate_dma(inspect_dma(f))==thunderbolt_unreadable,"duplicate names rejected during inspection");
        f=valid_fixture();f.dirs.erase("/sys/bus/thunderbolt/devices");f.dirs["/sys/bus"]={"pci","usb"};
        check(evaluate_dma(inspect_dma(f))==dma_ok,"absence confirmed against bus inventory");
        f.dirs["/sys/bus"].push_back("thunderbolt");
        check(evaluate_dma(inspect_dma(f))==thunderbolt_unreadable,"missing devices under present bus refused");
        f.failures["/sys/bus"]=IoStatus::error;
        check(evaluate_dma(inspect_dma(f))==thunderbolt_unreadable,"failed absence check refused");
        f=valid_fixture();f.dirs["/sys/bus/pci/devices"].push_back("0000:00:02.0");
        check(evaluate_dma(inspect_dma(f))==pci_uncovered,"one translated device cannot hide an ungrouped PCI requester");
        f.dirs["/sys/kernel/iommu_groups"].push_back("18");
        f.dirs["/sys/kernel/iommu_groups/18/devices"]={"0000:00:02.0"};
        f.files["/sys/kernel/iommu_groups/18/type"]="blocked";
        check(evaluate_dma(inspect_dma(f))==dma_ok,"every visible PCI requester has an admitted group");
        for(auto io:{IoStatus::missing,IoStatus::error}) {
            f=valid_fixture();f.failures["/sys/bus/pci/devices"]=io;
            check(evaluate_dma(inspect_dma(f))==pci_unreadable,"missing or denied PCI inventory refused");
        }
        f=valid_fixture();f.change_pci=true;
        check(evaluate_dma(inspect_dma(f))==pci_unreadable,"PCI inventory changed during group inspection");
        f=valid_fixture();f.dirs["/sys/bus/pci/devices"].push_back("0000:00:01.0");
        check(evaluate_dma(inspect_dma(f))==pci_invalid,"duplicate PCI inventory entry refused");
        f=valid_fixture();f.dirs["/sys/bus/pci/devices"]={"../escape"};
        check(evaluate_dma(inspect_dma(f))==pci_invalid,"malformed PCI address refused");
        f=valid_fixture();f.dirs["/sys/bus/pci/devices"].clear();
        check(evaluate_dma(inspect_dma(f))==pci_invalid,"stale group member absent from PCI inventory refused");
        f=valid_fixture();f.dirs["/sys/kernel/iommu_groups"].push_back("18");
        f.dirs["/sys/kernel/iommu_groups/18/devices"]={"0000:00:01.0"};
        f.files["/sys/kernel/iommu_groups/18/type"]="DMA";
        check(evaluate_dma(inspect_dma(f))==iommu_invalid,"same requester cannot belong to two observed groups");
        s=good();s.groups[0].devices=2;
        check(evaluate_dma(s)==iommu_invalid,"member count must match actual inventory");
        const std::string group_root = "/sys/kernel/iommu_groups";
        const std::string tb_root = "/sys/bus/thunderbolt/devices";
        const std::string firmware_path = group_root + "/17/rxcifra_firmware";
        for (const char* value : {"clear", "inactive"}) {
            f = valid_fixture();
            f.files[firmware_path] = value;
            check(evaluate_dma(inspect_dma(f)) == dma_ok, "stable accepted firmware diagnostic");
        }
        f = valid_fixture();
        f.files[firmware_path] = "conflict";
        check(evaluate_dma(inspect_dma(f)) == firmware_conflict, "firmware collision rejects admission");
        for (const char* value : {"error", "unavailable", "", "CLEAR", "clear extra"}) {
            f.files[firmware_path] = value;
            check(evaluate_dma(inspect_dma(f)) == firmware_unverified, "invalid or unavailable diagnostic");
        }
        f = valid_fixture();
        f.failures[firmware_path] = IoStatus::error;
        check(evaluate_dma(inspect_dma(f)) == firmware_unverified, "firmware read error on first sample");
        ChangingView missing(valid_fixture(), firmware_path);
        missing.second = IoStatus::missing;
        check(evaluate_dma(inspect_dma(missing)) == dma_ok && missing.visits == 2,
              "old kernel absence verified twice");
        ChangingView published(valid_fixture(), firmware_path);
        published.value = "clear";
        check(evaluate_dma(inspect_dma(published)) == firmware_unverified, "firmware attribute appeared");
        f = valid_fixture();
        f.files[firmware_path] = "clear";
        for (IoStatus io : {IoStatus::error, IoStatus::missing}) {
            ChangingView lost_firmware(f, firmware_path);
            lost_firmware.second = io;
            check(evaluate_dma(inspect_dma(lost_firmware)) == firmware_unverified, "firmware attribute lost");
        }
        ChangingView inactivated(f, firmware_path);
        inactivated.value = "inactive";
        check(evaluate_dma(inspect_dma(inactivated)) == firmware_unverified, "reservation changed");
        ChangingView collision(f, firmware_path);
        collision.value = "conflict";
        check(evaluate_dma(inspect_dma(collision)) == firmware_conflict, "firmware collision on reread");
        f.dirs[group_root].push_back("18");
        f.dirs[group_root + "/18/devices"] = {"0000:00:02.0"};
        f.dirs["/sys/bus/pci/devices"].push_back("0000:00:02.0");
        f.files[group_root + "/18/type"] = "blocked";
        f.files[group_root + "/18/rxcifra_firmware"] = "conflict";
        check(evaluate_dma(inspect_dma(f)) == firmware_conflict, "conflict in another populated group");
        f.files[group_root + "/18/rxcifra_firmware"] = "clear";
        check(evaluate_dma(inspect_dma(f)) == dma_ok, "uniform active boot reservation");
        f.files[group_root + "/18/rxcifra_firmware"] = "inactive";
        check(evaluate_dma(inspect_dma(f)) == firmware_unverified, "inconsistent boot reservation");
        f.files.erase(group_root + "/18/rxcifra_firmware");
        check(evaluate_dma(inspect_dma(f)) == firmware_unverified, "incomplete firmware ABI coverage");
        f.dirs[group_root + "/18/devices"].clear();
        f.dirs["/sys/bus/pci/devices"].pop_back();
        check(evaluate_dma(inspect_dma(f)) == dma_ok, "empty group has no firmware requests to check");

        ChangingView added_group(valid_fixture(), group_root);
        added_group.names = {"17", "18"};
        check(evaluate_dma(inspect_dma(added_group)) == iommu_unreadable, "group added between samples");
        ChangingView moved(valid_fixture(), group_root + "/17/devices");
        moved.names = {"0000:00:02.0"};
        check(evaluate_dma(inspect_dma(moved)) == iommu_unreadable, "membership changed with stable count");
        ChangingView identity(valid_fixture(), group_root + "/17/type");
        identity.value = "identity";
        check(evaluate_dma(inspect_dma(identity)) == iommu_type_unverified, "IOMMU changed after first type read");
        ChangingView revoked(valid_fixture(), tb_root + "/domain3/security");
        revoked.value = "none";
        check(evaluate_dma(inspect_dma(revoked)) == thunderbolt_unreadable, "domain security changed between samples");
        ChangingView lost(valid_fixture(), tb_root + "/domain3/security");
        lost.second = IoStatus::error;
        check(evaluate_dma(inspect_dma(lost)) == thunderbolt_unreadable, "second attribute read failed");
        ChangingView reordered(valid_fixture(), tb_root);
        reordered.names = {"3-0", "domain3"};
        check(evaluate_dma(inspect_dma(reordered)) == dma_ok, "stable set with different directory order");
        ChangingView replaced(valid_fixture(), tb_root);
        replaced.names = {"domain3", "3-1"};
        check(evaluate_dma(inspect_dma(replaced)) == thunderbolt_unreadable, "same count different TB entry");
        auto absent = valid_fixture();
        absent.dirs.erase(tb_root); absent.dirs["/sys/bus"] = {"pci", "usb"};
        ChangingView appeared(absent, tb_root);
        appeared.names = {"domain0"};
        check(evaluate_dma(inspect_dma(appeared)) == thunderbolt_unreadable, "formerly missing bus appeared");
        ChangingView bus_changed(absent, "/sys/bus");
        bus_changed.names = {"pci", "usb", "thunderbolt"};
        check(evaluate_dma(inspect_dma(bus_changed)) == thunderbolt_unreadable, "parent inventory gained bus");
        std::printf("PASS %u DMA precondition cases; fixtures do not attest hardware isolation\n",checks);
        return 0;
    }catch(const std::exception& e){std::fprintf(stderr,"FAIL: %s\n",e.what());return 1;}
}
