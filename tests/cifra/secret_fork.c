/* Deterministic fd-lifetime regression. Synthetic mode replaces secretmem
 * admission only; real fork/threads/descriptors/VMA policies are exercised.
 * --native keeps real secretmem/GUP/mlockall for isolated-kernel tests. */
#define _GNU_SOURCE 1
#include "secure_memory.h"
#include "direct_syscalls.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int native_mode, fail_extent, cancel_mode, registration_failure;
static int pause_smaps, smaps_fd=-1;
static FILE* smaps_stream;
static int created[2], resume_alloc[2], attempting[2], child_result[2];
static int secret_fd=-1, pause_extent=1;
static void* mapped=MAP_FAILED;
static size_t mapped_size;
static void* allocated;
static pid_t child;
static unsigned checks;
static void check(int ok,const char* why) {
    ++checks;
    if(!ok){fprintf(stderr,"FAIL %s errno=%d\n",why,errno);exit(1);}
}
static void signal_byte(int fd) { char b='x';if(write(fd,&b,1)!=1)_exit(90); }
static void read_byte(int fd) { char b;if(read(fd,&b,1)!=1)_exit(91); }
static int readable(int fd,int milliseconds) {
    struct pollfd p={fd,POLLIN,0};int n;
    do {n=poll(&p,1,milliseconds);} while(n<0&&errno==EINTR);
    check(n>=0,"poll");return n>0;
}
int __real_pthread_atfork(void(*)(void),void(*)(void),void(*)(void));
int __wrap_pthread_atfork(void(*before)(void),void(*parent)(void),void(*after)(void)) {
    return registration_failure?ENOMEM:__real_pthread_atfork(before,parent,after);
}
int __real_rx_direct_mlockall(int);
int __wrap_rx_direct_mlockall(int flags) {
    return native_mode?__real_rx_direct_mlockall(flags):0;
}
int __real_rx_direct_memfd_secret(unsigned);
int __wrap_rx_direct_memfd_secret(unsigned flags) {
    secret_fd=native_mode?__real_rx_direct_memfd_secret(flags):memfd_create("fork-fixture",MFD_CLOEXEC);
    return secret_fd;
}
int __real_rx_direct_ftruncate(int,off_t);
int __wrap_rx_direct_ftruncate(int fd,off_t size) {
    if(pause_extent){
        signal_byte(created[1]);
        read_byte(resume_alloc[0]); /* Deferred cancellation point under test. */
    }
    if(fail_extent){errno=EIO;return -1;}
    return __real_rx_direct_ftruncate(fd,size);
}
void* __real_rx_direct_mmap(void*,size_t,int,int,int,off_t);
void* __wrap_rx_direct_mmap(void* p,size_t n,int prot,int flags,int fd,off_t off) {
    mapped=__real_rx_direct_mmap(p,n,prot,flags,fd,off);mapped_size=n;return mapped;
}
FILE* __real_fopen(const char*,const char*);
FILE* __wrap_fopen(const char* path,const char* flags) {
    if(!native_mode&&mapped!=MAP_FAILED&&!strcmp(path,"/proc/self/smaps")){
        FILE* f=tmpfile();if(!f)return NULL;
        fprintf(f,"%lx-%lx rw-s 0 0:0 0\nVmFlags: rd wr sh lo dd nh dc \n",
            (unsigned long)(uintptr_t)mapped,(unsigned long)((uintptr_t)mapped+mapped_size));
        rewind(f);smaps_stream=f;smaps_fd=fileno(f);return f;
    }
    FILE* f=__real_fopen(path,flags);
    if(f&&!strcmp(path,"/proc/self/smaps")){smaps_stream=f;smaps_fd=fileno(f);}
    return f;
}
char* __real_fgets(char*,int,FILE*);
char* __wrap_fgets(char* s,int n,FILE* file) {
    if(pause_smaps&&file==smaps_stream){
        pause_smaps=0;signal_byte(created[1]);read_byte(resume_alloc[0]);
    }
    return __real_fgets(s,n,file);
}
ssize_t __real_rx_direct_process_vm_readv(pid_t,const struct iovec*,unsigned long,const struct iovec*,unsigned long,unsigned long);
ssize_t __wrap_rx_direct_process_vm_readv(pid_t pid,const struct iovec* local,unsigned long lc,const struct iovec* remote,unsigned long rc,unsigned long flags) {
    if(!native_mode){
        if(remote->iov_base==mapped){errno=EFAULT;return -1;}
        memcpy(local->iov_base,remote->iov_base,1);return 1;
    }
    return __real_rx_direct_process_vm_readv(pid,local,lc,remote,rc,flags);
}
static void* allocate_thread(void* unused) {
    (void)unused;allocated=rx_secure_alloc_secret(8193);return allocated;
}
static void preparing_fork(void) { signal_byte(attempting[1]); }
static void* fork_thread(void* unused) {
    (void)unused;child=fork();
    if(!child){
        /* No allocation or libc I/O after multithreaded fork. */
        int absent=fcntl(secret_fd,F_GETFD)==-1&&errno==EBADF;
        // Inspection only: the child must not reuse the parent's successful
        // memory initialization (mlockall is not inherited across fork).
        int refused=rx_security_init()!=0;
        signal_byte(child_result[1]);_exit(absent&&refused?0:1);
    }
    return NULL;
}
int main(int argc,char** argv) {
    if(argc<2||argc>3)return 2;
    fail_extent=!strcmp(argv[1],"failure");cancel_mode=!strncmp(argv[1],"cancel",6);
    pause_smaps=strstr(argv[1],"mapped")!=NULL;
    pause_extent=!pause_smaps;
    registration_failure=!strcmp(argv[1],"registration");
    native_mode=argc==3&&!strcmp(argv[2],"--native");
    alarm(20);
    if(registration_failure){
        check(rx_security_init()!=0,"atfork registration failure rejects initialization");
        check(rx_secure_alloc_secret(1)==NULL,"no secret allocation without fork protection");
        puts("PASS registration fails closed");return 0;
    }
    check(!rx_security_init(),"security initialization");
    check(!pipe2(created,O_CLOEXEC)&&!pipe2(resume_alloc,O_CLOEXEC)&&
          !pipe2(attempting,O_CLOEXEC)&&!pipe2(child_result,O_CLOEXEC),"pipes");
    /* Reverse atfork ordering: mark attempt before production prepare waits. */
    check(!pthread_atfork(preparing_fork,NULL,NULL),"observe fork attempt");
    pthread_t allocator,forker;
    check(!pthread_create(&allocator,NULL,allocate_thread,NULL),"allocator thread");
    check(readable(created[0],3000),"temporary descriptor exists");read_byte(created[0]);
    check(!pthread_create(&forker,NULL,fork_thread,NULL),"fork thread");
    check(readable(attempting[0],3000),"fork prepare entered");read_byte(attempting[0]);
    check(!readable(child_result[0],200),"fork blocked while secret descriptor is live");
    if(cancel_mode)check(!pthread_cancel(allocator),"deferred cancellation requested");
    else signal_byte(resume_alloc[1]);
    void* outcome=NULL;
    check(!pthread_join(allocator,&outcome),"allocator joined");
    check(!pthread_join(forker,NULL)&&child>0,"fork released on every cleanup path");
    int status;check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,
                     "child inherits no secret descriptor and requires exec for protected work");
    if(cancel_mode){
        check(outcome==PTHREAD_CANCELED,"thread cancelled");
        if(smaps_fd>=0){
            check(fcntl(smaps_fd,F_GETFD)==-1&&errno==EBADF,"cancelled smaps stream closed");
            unsigned char vec[16];
            check(mincore(mapped,mapped_size,vec)==-1&&errno==ENOMEM,"cancelled pending VMA released");
        }
    }
    else if(fail_extent)check(allocated==NULL,"failed allocation rejected");
    else {check(allocated!=NULL,"admitted allocation");rx_secure_free(allocated);}
    pause_extent=fail_extent=0;
    allocated=rx_secure_alloc_secret(4096);
    check(allocated!=NULL,"subsequent allocation proves lock released");rx_secure_free(allocated);
    printf("PASS checks=%u native=%d scenario=%s\n",checks,native_mode,argv[1]);return 0;
}
