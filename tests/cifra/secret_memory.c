/* Native secretmem + linker-only fault injection. mlockall alone is replaced
 * to isolate small allocations. Except native, memfd_create backs synthetic
 * memory, and VMA reporting/GUP refusal are simulated. This keeps
 * failure/lifetime tests usable on kernels without secretmem. No physical
 * DMA guarantee is tested; production has no fallback or test hooks. */
#define _GNU_SOURCE 1
#include "secure_memory.h"
#include "rx_dma_pool_uapi.h"
#include "direct_syscalls.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>
static const char* mode;
static unsigned checks,closes,maps,unmaps,rng_calls,zero_target,zero_staging;
static unsigned opens, requests, secret_fds;
static int tracked_fd=-1,admitted,deterministic,watching;
static void* tracked_map;
static size_t tracked_len;
static unsigned char* target;
static size_t target_size,rng_bytes;
static void* staging;
static int ismode(const char* s){return !strcmp(mode,s);}
static void check(int ok,const char* s){++checks;if(!ok){fprintf(stderr,"FAIL: %s errno=%d\n",s,errno);exit(1);}}
static int reserve_mode(void){return !strncmp(mode,"reserve-",8);}
static int pattern(const void* p,size_t n,unsigned char c){const unsigned char* b=p;for(size_t i=0;i<n;i++)if(b[i]!=c)return 0;return 1;}
int __real_rx_direct_memfd_secret(unsigned);
int __real_rx_direct_ftruncate(int,off_t);
int __real_rx_direct_close(int);
void* __real_rx_direct_mmap(void*,size_t,int,int,int,off_t);
int __real_rx_direct_madvise(void*,size_t,int);
int __real_rx_direct_munmap(void*,size_t);
ssize_t __real_rx_direct_getrandom(void*,size_t,unsigned);
ssize_t __real_rx_direct_process_vm_readv(pid_t,const struct iovec*,unsigned long,const struct iovec*,unsigned long,unsigned long);
void __real_explicit_bzero(void*,size_t);
FILE* __real_fopen(const char*,const char*);
int __real_open(const char*,int,...);
int __real_fstat(int,struct stat*);
int __wrap_open(const char* path,int flags,...){
 check(reserve_mode()&&!strcmp(path,RX_DMA_POOL_DEVICE),"fixed device path");
 check(flags==(O_RDWR|O_NOFOLLOW|O_CLOEXEC),"no redirects or inherited descriptor");
 ++opens;
 if(ismode("reserve-absent")){errno=ENOENT;return -1;}
 tracked_fd=memfd_create("rx-r3-ioctl-test-only",MFD_CLOEXEC);
 if(tracked_fd>=0)check(!ftruncate(tracked_fd,8192),"fixture extent");
 return tracked_fd;
}
int __wrap_fstat(int fd,struct stat* st){
 check(fd==tracked_fd,"inspect the device already opened");
 if(__real_fstat(fd,st))return -1;
 st->st_mode=ismode("reserve-untrusted")?S_IFREG:S_IFCHR;
 st->st_uid=0;
 return 0;
}
int __wrap_ioctl(int fd,unsigned long command,...){
 check(fd==tracked_fd&&command==RX_DMA_POOL_ACQUIRE,"lease acquisition ioctl");
 va_list ap;va_start(ap,command);struct rx_dma_pool_request* req=va_arg(ap,struct rx_dma_pool_request*);va_end(ap);
 ++requests;
 check(req->bytes==8192&&req->abi==RX_DMA_POOL_ABI&&!req->properties,"exact lease extent and ABI");
 if(ismode("reserve-denied")){errno=EOPNOTSUPP;return -1;}
 if(ismode("reserve-interrupted")){errno=EINTR;return -1;}
 req->properties=ismode("reserve-unverified")?0:RX_DMA_POOL_CONTINUOUS;
 return 0;
}
FILE* __wrap_fopen(const char* path,const char* flags){
 if(tracked_map&&!strcmp(path,"/proc/self/smaps")&&!ismode("native")){
  if(ismode("smaps-unreadable")){errno=EACCES;return NULL;}
  FILE* f=tmpfile();if(!f)return NULL;
  fprintf(f,"%lx-%lx rw-s 0 0:0 0\nVmFlags: rd wr sh mr mw ms %sdd nh dc \n",(unsigned long)(uintptr_t)tracked_map,(unsigned long)((uintptr_t)tracked_map+tracked_len),reserve_mode() ? (ismode("reserve-bad-vma")?"lo ":"io pf de ") :
    (ismode("unlocked")?"":"lo "));rewind(f);return f;
 }return __real_fopen(path,flags);
}
int __wrap_rx_direct_mlockall(int flags){check(flags==(MCL_CURRENT|MCL_FUTURE),"process lock flags preserved (fixture substitution)");return 0;}
int __wrap_rx_direct_memfd_secret(unsigned flags){
 ++secret_fds;
 check(!reserve_mode(),"R3 may not call CPU-only secretmem");
 check(flags==O_CLOEXEC,"close-on-exec requested");
 if(ismode("enosys")||ismode("eperm")){errno=ismode("enosys")?ENOSYS:EPERM;return -1;}
 tracked_fd=ismode("native") ? __real_rx_direct_memfd_secret(flags) :
     memfd_create("rx-test-synthetic", MFD_CLOEXEC);
 if(tracked_fd>=0)check(fcntl(tracked_fd,F_GETFD)&FD_CLOEXEC,"kernel fd close-on-exec");
 return tracked_fd;
}
int __wrap_rx_direct_ftruncate(int fd,off_t n){check(fd==tracked_fd&&n>0&&n%4096==0,"rounded extent");if(ismode("truncate")){errno=EIO;return -1;}return __real_rx_direct_ftruncate(fd,n);}
void* __wrap_rx_direct_mmap(void* p,size_t n,int prot,int flags,int fd,off_t off){
 ++maps;check(fd==tracked_fd&&fd>=0&&flags==MAP_SHARED&&prot==(PROT_READ|PROT_WRITE)&&off==0,"secret-only allocation; no anonymous fallback");
 if(ismode("map")){errno=ENOMEM;return MAP_FAILED;}
 void* q=__real_rx_direct_mmap(p,n,prot,flags,fd,off);if(q!=MAP_FAILED){tracked_map=q;tracked_len=n;}return q;
}
int __wrap_rx_direct_madvise(void* p,size_t n,int advice){
 if(p==tracked_map&&tracked_map){check(n==tracked_len,"whole mapping protected");
  if((ismode("nohuge")&&advice==MADV_NOHUGEPAGE)||(ismode("nodump")&&advice==MADV_DONTDUMP)||(ismode("nofork")&&advice==MADV_DONTFORK)){errno=EIO;return -1;}}
 return __real_rx_direct_madvise(p,n,advice);
}
int __wrap_rx_direct_close(int fd){++closes;check(fd==tracked_fd,"owned fd closed");int r=__real_rx_direct_close(fd);if(ismode("close")){errno=EINTR;return -1;}return r;}
int __wrap_rx_direct_munmap(void* p,size_t n){
 ++unmaps;check(p==tracked_map&&n==tracked_len,"owned mapping released");if(admitted)check(pattern(p,n,0),"header and payload zero before release");
 if(ismode("unmap")){check(admitted,"release failure occurs after actual admission and erasure");ssize_t written=write(1,"UNMAP_AFTER_ERASURE\n",20);(void)written;}
 int r=__real_rx_direct_munmap(p,n);if(ismode("unmap")){errno=EIO;return -1;}return r;
}
ssize_t __wrap_rx_direct_process_vm_readv(pid_t pid,const struct iovec* local,unsigned long lc,const struct iovec* remote,unsigned long rc,unsigned long flags){
 check(pid==getpid()&&lc==1&&rc==1&&flags==0&&local->iov_len==1&&remote->iov_len==1,"bounded self GUP probe");
 if(!ismode("native")){
  if(ismode("gup-denied")){errno=EPERM;return -1;}
  if(ismode("gup-absent")){errno=ENOSYS;return -1;}
  if(ismode("gup-global-efault")){errno=EFAULT;return -1;}
  if(remote->iov_base==tracked_map){
   if(ismode("gup-wrong-error")){errno=EPERM;return -1;}
   if(ismode("gup-short"))return 0;
   if(ismode("kernel-access")){memcpy(local->iov_base,remote->iov_base,1);return 1;}
   errno=EFAULT;return -1;
  }
  if(ismode("gup-bad-control")){*(unsigned char*)local->iov_base=0;return 1;}
  memcpy(local->iov_base,remote->iov_base,1);return 1;
 }
 return __real_rx_direct_process_vm_readv(pid,local,lc,remote,rc,flags);
}
ssize_t __wrap_rx_direct_getrandom(void* p,size_t n,unsigned flags){
 if(!deterministic)return __real_rx_direct_getrandom(p,n,flags);
 ++rng_calls;check(flags==0&&n<=4096,"bounded staging RNG");check((uintptr_t)p<(uintptr_t)target||(uintptr_t)p>=(uintptr_t)target+target_size,"syscall never targets secret pages");
 if(!staging)staging=p;
 if(ismode("rng-fail")||(ismode("rng-partial-fail")&&rng_calls==3)){errno=EIO;return -1;}
 if(ismode("rng-zero"))return 0;
 if(ismode("rng-eintr")&&rng_calls==1){errno=EINTR;return -1;}
 if(ismode("rng-short")&&n>37)n=37;
 if(ismode("rng-partial-fail")&&rng_calls==2)n=7;
 memset(p,0xa7,n);rng_bytes+=n;return (ssize_t)n;
}
void __wrap_explicit_bzero(void* p,size_t n){
 int match=watching&&p==target&&n==target_size;
 if(match){++zero_target;
  if(!ismode("rng-fail")&&!ismode("rng-zero")&&!ismode("rng-partial-fail")){check(pattern(p,n,0xa7),"entire random pass before target zeroing");check(rng_bytes==target_size,"exact random overwrite size");}
  check(zero_staging>0,"staging cleared before target zero pass");}
 __real_explicit_bzero(p,n);
 if(p==staging&&n==4096){++zero_staging;check(pattern(p,n,0),"whole staging erased");}
 if(match){check(pattern(p,n,0),"whole target erased even after RNG failure");watching=0;if(ismode("rng-fail")||ismode("rng-zero")||ismode("rng-partial-fail")){ssize_t r=write(1,"ZEROED\n",7);(void)r;}}
}
static void mapping_flags(void* p){
 FILE* f=fopen("/proc/self/smaps","r");check(f!=NULL,"smaps readable");char line[1024];unsigned long a,b;int selected=0,found=0;
 while(fgets(line,sizeof line,f)){
  if(sscanf(line,"%lx-%lx",&a,&b)==2)selected=(uintptr_t)p>=a&&(uintptr_t)p<b;
  if(selected&&!strncmp(line,"VmFlags:",8)){check(strstr(line," lo ")&&strstr(line," dd ")&&strstr(line," nh ")&&strstr(line," dc "),"kernel locked/nodump/nohuge/dontfork flags");found=1;break;}}
 fclose(f);check(found,"secret VMA inspected");
}
static void reserve_test(void) {
 if(ismode("reserve-unaligned")){
  check(!rx_dma_reservation_acquire(1)&&errno==EINVAL&&!opens,"invalid extent rejected before open");
  return;
 }
 target=rx_dma_reservation_acquire(8192);target_size=8192;
 int error=errno;
 if(ismode("reserve-ok")){
  check(target==tracked_map&&target&&opens==1&&requests==1&&maps==1&&closes==1,"validated lease mapped once");
  memset(target,0x55,target_size);admitted=1;deterministic=watching=1;
  rx_dma_reservation_release(target,target_size);
  check(zero_target==1&&zero_staging==1&&unmaps==1,"full wipe precedes unmap");
 }else{
  check(!target&&opens==1&&!secret_fds,"non-admission never uses secretmem");
  if(ismode("reserve-absent"))check(error==ENOENT&&!requests&&!maps&&!closes,"missing device");
  else if(ismode("reserve-untrusted"))check(error==ENODEV&&!requests&&!maps&&closes==1,"untrusted node");
  else if(ismode("reserve-denied"))check(error==EOPNOTSUPP&&requests==1&&!maps&&closes==1,"no platform guarantee");
  else if(ismode("reserve-interrupted"))check(error==EINTR&&requests==1&&!maps&&closes==1,"uncertain ioctl not retried");
  else if(ismode("reserve-unverified"))check(error==ENOTSUP&&requests==1&&!maps&&closes==1,"missing proof bit rejected");
  else if(ismode("reserve-bad-vma"))check(error==ENOTSUP&&requests==1&&maps==1&&closes==1&&unmaps==1,"CPU mapping proof still required");
 }
 check(!secret_fds,"strict admission never opens legacy memory");
}
int main(int argc,char** argv){
 if(argc!=2)return 2;
 mode=argv[1];check(!rx_security_init(),"security init");
 if(reserve_mode()){reserve_test();goto done;}
 if(ismode("overflow")){check(!rx_secure_alloc_secret(SIZE_MAX)&&errno==ENOMEM,"overflow rejected before fd");check(tracked_fd==-1&&maps==0,"overflow no side effects");goto done;}
 if(ismode("limit")){struct rlimit r;check(!getrlimit(RLIMIT_MEMLOCK,&r),"read locking limit");r.rlim_cur=0;check(!setrlimit(RLIMIT_MEMLOCK,&r),"lower limit for negative test");}
 target=rx_secure_alloc_secret(8193);target_size=12288;
 if(ismode("enosys")||ismode("eperm")||ismode("truncate")||ismode("map")||ismode("nohuge")||ismode("nodump")||ismode("nofork")||ismode("close")||ismode("limit")||ismode("unlocked")||ismode("smaps-unreadable")||ismode("kernel-access")||!strncmp(mode,"gup-",4)){
  int saved=errno;check(!target,"required capability failure refuses allocation");
  if(ismode("limit")){check(closes==0&&maps==0&&saved==ENOMEM,"locking budget rejected before mapping");}
  else if(ismode("enosys")||ismode("eperm")){check(closes==0&&maps==0,"unsupported no fallback");check(saved==(ismode("enosys")?ENOSYS:EPERM),"capability errno preserved");}
  else {check(closes==1,"fd closed exactly once");check(fcntl(tracked_fd,F_GETFD)==-1&&errno==EBADF,"no descriptor leak");check(unmaps==(tracked_map!=NULL),"cleanup on failure");if(!ismode("limit"))check(saved==(ismode("map")?ENOMEM:ismode("close")?EINTR:ismode("smaps-unreadable")?EACCES:(ismode("unlocked")||ismode("kernel-access")||!strncmp(mode,"gup-",4))?ENOTSUP:EIO),"original errno preserved");}goto done;
 }
 if(ismode("native")&&!target){
  int e=errno;check(e==ENOTSUP||e==ENOSYS||e==EPERM||e==EACCES,"native refusal classified");
  check(closes==(tracked_fd>=0)&&unmaps==(tracked_map!=NULL),"native refusal releases resources");
  printf("NATIVE_UNAVAILABLE errno=%d; no weaker fallback\n",e);goto done;
 }
 check(target!=NULL,"secret allocation");admitted=1;check(closes==1&&fcntl(tracked_fd,F_GETFD)==-1&&errno==EBADF,"fd closed before use");
 mapping_flags(target);unsigned char residency[4];check(!mincore(tracked_map,tracked_len,residency),"inspect resident pages");for(unsigned i=0;i<4;i++)check(residency[i]&1,"every page prefaulted");
 memset(target,0x55,target_size);check(pattern(target,target_size,0x55),"CPU read/write works");
 if(ismode("native")){
  unsigned char byte=0;struct iovec local={&byte,1},remote={target,1};
  check(__real_rx_direct_process_vm_readv(getpid(),&local,1,&remote,1,0)==-1&&errno==EFAULT,"GUP from secret pages refused");
  pid_t pid=fork();check(pid>=0,"fork setup");if(!pid){unsigned char v;_exit(mincore(target,4096,&v)==-1&&errno==ENOMEM?0:1);}int status;check(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&!WEXITSTATUS(status),"VMA not inherited");
 }
 deterministic=watching=1;rx_secure_wipe(target,target_size);check(zero_target==1&&zero_staging==1,"two erasure phases observed");
 deterministic=0;rx_secure_free(target);check(unmaps==1&&closes==1,"one release after erasure");
 done:printf("PASS %s checks=%u\n",mode,checks);return 0;
}
