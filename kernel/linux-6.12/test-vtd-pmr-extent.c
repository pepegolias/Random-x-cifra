/* SPDX-License-Identifier: GPL-2.0 */
#include <assert.h>
#include <stdio.h>
#include "rx-vtd-pmr-extent.h"

int main(void)
{
	const __u64 start = 0x100000000ULL, granule = 0x100000, bytes = 0x80000000;
	const __u64 limit = start + bytes - granule, max = ~(__u64)0;

	assert(rx_vtd_pmr_extent_matches(start, bytes, granule, start, limit));
	assert(rx_vtd_pmr_extent_matches(start, granule, granule, start, start));
	assert(!rx_vtd_pmr_extent_matches(start, 0, granule, start, limit));
	assert(!rx_vtd_pmr_extent_matches(start, bytes, 0, start, limit));
	assert(!rx_vtd_pmr_extent_matches(start, bytes, 3, start, limit));
	assert(!rx_vtd_pmr_extent_matches(start + 1, bytes, granule, start + 1, limit));
	assert(!rx_vtd_pmr_extent_matches(start, bytes - 1, granule, start, limit));
	assert(!rx_vtd_pmr_extent_matches(start, bytes, granule, start + granule, limit));
	assert(!rx_vtd_pmr_extent_matches(start, bytes, granule, start, limit - granule));
	assert(!rx_vtd_pmr_extent_matches(start, bytes, granule, start, limit + granule));
	assert(!rx_vtd_pmr_extent_matches(start, bytes, granule, start, limit | 1));
	assert(!rx_vtd_pmr_extent_matches(max - granule + 1, granule * 2, granule,
					  max - granule + 1, max - granule + 1));
	puts("12 PMR extent cases passed (no hardware access)");
	return 0;
}
