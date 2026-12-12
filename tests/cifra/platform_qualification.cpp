#include "platform_qualification.hpp"
#include <array>
#include <cstdio>
#include <stdexcept>
namespace {
unsigned tests=0;
void check(bool yes,const char* reason){if(!yes)throw std::runtime_error(reason);++tests;}
}
int main(){try{
    using namespace cifra::platform;
    std::array<uint64_t,33> observations{};
    observations.fill(170);
    check(classify(false,0,observations.data(),observations.size())==Status::Admitted,"stable native timing is admissible, not attested");
    check(classify(true,0,observations.data(),observations.size())==Status::AdvertisedGuest,"guest bit fails admission regardless of timing");
    check(classify(false,1,observations.data(),observations.size())==Status::AdvertisedGuest,"kernel VMGenID identifies guest");
    check(classify(false,-1,observations.data(),observations.size())==Status::Inconclusive,"unknown generation fails closed");
    check(classify(false,0,observations.data(),32)==Status::Inconclusive,"insufficient samples fail closed");
    observations[0]=20000;
    check(classify(false,0,observations.data(),observations.size())==Status::Admitted,"single delayed sample not treated as a platform anomaly");
    observations.fill(2400);
    check(classify(false,0,observations.data(),observations.size())==Status::ClockAnomaly,"persistent timing anomaly refused");
    for(unsigned i=0;i<12;++i)observations[i]=170;
    check(classify(false,0,observations.data(),observations.size())==Status::Admitted,"high median alone is not a robust persistent anomaly");
    std::printf("PASS %u platform admission cases\n",tests);return 0;
}catch(const std::exception& e){std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}}
