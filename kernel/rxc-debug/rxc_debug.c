// SPDX-License-Identifier: GPL-2.0-only
// Read-only status for the requesting x86-64 task. No raw register values,
// arbitrary task selection, tracing relationship, or register writes.
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/preempt.h>
#include <asm/debugreg.h>
#include "rxc_debug_uapi.h"

static long rxc_check(struct file *file, unsigned int cmd, unsigned long arg)
{
    unsigned long control;
    if (cmd != RXC_DEBUG_CHECK || arg)
        return -ENOTTY;
    if (READ_ONCE(current->ptrace) ||
        (READ_ONCE(current->thread.ptrace_dr7) & 0xffUL))
        return -EBUSY;
    preempt_disable();
    get_debugreg(control, 7);
    preempt_enable();
    // Each pair of low DR7 bits enables a corresponding DR0–3 address.
    // Stale DR6 trap status and disabled addresses are not active probes.
    return (control & 0xffUL) ? -EBUSY : 0;
}
static const struct file_operations rxc_ops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = rxc_check,
};
static struct miscdevice rxc_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "rxc_debug_state",
    .fops = &rxc_ops,
    .mode = 0444,
};
static int __init rxc_debug_init(void)
{
    return misc_register(&rxc_dev);
}
static void __exit rxc_debug_exit(void)
{
    misc_deregister(&rxc_dev);
}
module_init(rxc_debug_init);
module_exit(rxc_debug_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Read-only current-task hardware breakpoint status for RandomX-Cifra");
