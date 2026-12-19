/* Real-kernel integration for the production allocator. No syscall wrappers,
 * reduced KDF profile, physical DMA, or device deployment. Test bytes only. */
#define _GNU_SOURCE 1
#include "secure_memory.h"
#include "direct_syscalls.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
static unsigned checks;
static void check(int ok, const char *reason) {
    ++checks;
    if (!ok) { printf("FAIL check=%s errno=%d\n", reason, errno); exit(1); }
}
static void probe(void) {
    int fd=rx_direct_memfd_secret(O_CLOEXEC);
    if(fd<0){printf("PROBE unavailable errno=%d\n",errno);return;}
    check(!ftruncate(fd,4096),"probe extent");
    unsigned char *p=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    check(p!=MAP_FAILED,"probe map"); close(fd);
    errno=0; ssize_t n=getrandom(p,1,0); int e=errno;
    printf("PROBE before_fault getrandom=%zd errno=%d\n",n,e);
    memset(p,0x55,4096);
    errno=0;n=getrandom(p,1,0);e=errno;
    printf("PROBE after_fault getrandom=%zd errno=%d\n",n,e);
    unsigned char b=0;struct iovec local={&b,1},remote={p,1};
    errno=0;n=process_vm_readv(getpid(),&local,1,&remote,1,0);e=errno;
    printf("PROBE GUP readv=%zd errno=%d\n",n,e);
    check(!munmap(p,4096),"probe release");
}
int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    struct utsname u;check(!uname(&u),"uname");
    printf("KERNEL release=%s arch=%s page=%ld\n",u.release,u.machine,sysconf(_SC_PAGESIZE));
    if(argc!=2)return 2;
    int expected=strcmp(argv[1],"unavailable")!=0;
    probe();
    check(!rx_security_init(),"real production security initialization");
    check(!rx_secure_alloc_secret(SIZE_MAX),"overflow refusal");
    if(!expected){
        void *p=rx_secure_alloc_secret(8193);int e=errno;
        check(!p&&(e==ENOSYS||e==ENOTSUP||e==EPERM),"unsupported secretmem fails closed");
        printf("RESULT PASS checks=%u unavailable_errno=%d real_mlockall=true\n",checks,e);return 0;
    }
    const size_t sizes[]={0,1,4096,8193,1048576};
    for(unsigned i=0;i<sizeof(sizes)/sizeof(sizes[0]);++i){
        unsigned char *p=rx_secure_alloc_secret(sizes[i]);
        check(p!=NULL,"production secret allocation on supporting kernel");
        size_t n=sizes[i]?sizes[i]:1;
        memset(p,0xa5,n);for(size_t j=0;j<n;j++)check(p[j]==0xa5,"CPU access");
        unsigned char b;struct iovec local={&b,1},remote={p,1};
        check(process_vm_readv(getpid(),&local,1,&remote,1,0)==-1&&errno==EFAULT,"GUP read prohibited");
        check(process_vm_writev(getpid(),&local,1,&remote,1,0)==-1&&errno==EFAULT,"GUP write prohibited");
        pid_t pid=fork();check(pid>=0,"fork");
        if(!pid)_exit(mincore(p,4096,&b)==-1&&errno==ENOMEM?0:1);
        int status;check(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&!WEXITSTATUS(status),"DONTFORK VMA absent");
        rx_secure_wipe(p,n);for(size_t j=0;j<n;j++)check(p[j]==0,"whole buffer erased");
        rx_secure_free(p);
    }
    printf("RESULT PASS checks=%u real_mlockall=true sizes=5\n",checks);
    return 0;
}
