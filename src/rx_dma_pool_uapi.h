/* SPDX-License-Identifier: BSD-3-Clause OR GPL-2.0 WITH Linux-syscall-note */
#ifndef RX_DMA_POOL_UAPI_H
#define RX_DMA_POOL_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define RX_DMA_POOL_DEVICE "/dev/rxcifra-dma"
#define RX_DMA_POOL_ABI 1U
#define RX_DMA_POOL_CONTINUOUS 1U

/* Acquisition succeeds only after the kernel established continuous DMA
 * exclusion. No userspace flags, boot reservation or fixture can assert it. */
struct rx_dma_pool_request {
    __u64 bytes;
    __u32 abi;
    __u32 properties; /* zero in, RX_DMA_POOL_CONTINUOUS on success */
};

#define RX_DMA_POOL_ACQUIRE _IOWR('X', 0x38, struct rx_dma_pool_request)

#endif
