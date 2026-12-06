#define _GNU_SOURCE 1
#include "direct_syscalls.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static unsigned checks;
static void check(int v){++checks;if(!v){fprintf(stderr,"FAIL check %u errno=%d\n",checks,errno);exit(1);}}
#if RX_DIRECT_SYSCALL_ABI
static long args[7],result;static unsigned calls;
long __wrap_rx_direct_syscall6(long n,long a,long b,long c,long d,long e,long f){args[0]=n;args[1]=a;args[2]=b;args[3]=c;args[4]=d;args[5]=e;args[6]=f;++calls;return result;}
#endif
int main(void){
#if RX_DIRECT_SYSCALL_ABI
 result=17;errno=ECHILD;
#ifdef SYS_memfd_secret
 check(rx_direct_memfd_secret(O_CLOEXEC)==17);check(errno==ECHILD);check(args[0]==SYS_memfd_secret&&args[1]==O_CLOEXEC);for(int i=2;i<7;i++)check(args[i]==0);
 result=-ENOSYS;check(rx_direct_memfd_secret(0)==-1&&errno==ENOSYS);
#else
 check(rx_direct_memfd_secret(O_CLOEXEC)==-1&&errno==ENOSYS&&calls==0);
#endif
 result=0;errno=E2BIG;off_t large=((off_t)1<<34)+4096;
 check(rx_direct_ftruncate(19,large)==0&&errno==E2BIG);check(args[0]==SYS_ftruncate&&args[1]==19&&args[2]==large);for(int i=3;i<7;i++)check(args[i]==0);
 result=-EOVERFLOW;check(rx_direct_ftruncate(-1,large)==-1&&errno==EOVERFLOW);
 result=0;errno=ENOSPC;check(!rx_direct_close(23)&&errno==ENOSPC);check(args[0]==SYS_close&&args[1]==23);for(int i=2;i<7;i++)check(args[i]==0);
 result=-EINTR;unsigned n=calls;check(rx_direct_close(23)==-1&&errno==EINTR&&calls==n+1);
 struct iovec local={0},remote={0};
#ifdef SYS_process_vm_readv
 result=7;errno=E2BIG;
 check(rx_direct_process_vm_readv(19,&local,3,&remote,5,9)==7&&errno==E2BIG);
 check(args[0]==SYS_process_vm_readv&&args[1]==19&&args[2]==(long)(uintptr_t)&local&&args[3]==3&&args[4]==(long)(uintptr_t)&remote&&args[5]==5&&args[6]==9);
 result=-EFAULT;check(rx_direct_process_vm_readv(19,&local,1,&remote,1,0)==-1&&errno==EFAULT);
 result=-EPERM;check(rx_direct_process_vm_readv(19,&local,1,&remote,1,0)==-1&&errno==EPERM);
#else
 n=calls;check(rx_direct_process_vm_readv(19,&local,1,&remote,1,0)==-1&&errno==ENOSYS&&n==calls);
#endif
#else
 char name[]="/tmp/rx-syscalls-XXXXXX";int fd=mkstemp(name);check(fd>=0);unlink(name);
 check(rx_direct_ftruncate(fd,8192)==0);struct stat st;check(!fstat(fd,&st)&&st.st_size==8192);check(rx_direct_close(fd)==0);check(fcntl(fd,F_GETFD)==-1&&errno==EBADF);
 int secret=rx_direct_memfd_secret(O_CLOEXEC);
#ifdef SYS_memfd_secret
 if(secret>=0){check(fcntl(secret,F_GETFD)&FD_CLOEXEC);check(!rx_direct_close(secret));}else check(errno==ENOSYS||errno==EPERM||errno==EACCES);
#else
 check(secret==-1&&errno==ENOSYS);
#endif
#endif
#if !RX_DIRECT_SYSCALL_ABI
 unsigned char source=0xa5,dest=0;struct iovec local={&dest,1},remote={&source,1};
#ifdef SYS_process_vm_readv
 /* QEMU user may not implement this process-wide syscall. Full-system tests
  * separately exercise actual kernel semantics without this allowance. */
 ssize_t count=rx_direct_process_vm_readv(getpid(),&local,1,&remote,1,0);
 check((count==1&&dest==source)||(count==-1&&(errno==ENOSYS||errno==EPERM)));
#else
 check(rx_direct_process_vm_readv(getpid(),&local,1,&remote,1,0)==-1&&errno==ENOSYS);
#endif
#endif
 printf("PASS syscall ABI=%d checks=%u\n",rx_direct_syscall_backend(),checks);return 0;
}
