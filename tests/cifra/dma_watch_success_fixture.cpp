// Fixture only: legacy cryptographic/security regression has synthetic kernel
// state and no physical IOMMU. New fault-injection suites provide their own
// sticky observer instead. Never link this translation unit into production.
#include "dma_watch.hpp"
namespace rxplatform {
DmaWatch::DmaWatch():fd_(-1),failure_(DmaWatchFailure::none){}
DmaWatch::~DmaWatch()noexcept{}
void DmaWatch::check(){}
}
