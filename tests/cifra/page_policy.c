/* Fault-injection tests for page policy. Wrappers exist only in this binary;
 * they never lower a production KDF cost or certify a real page lock. */
#define _GNU_SOURCE 1
#include "secure_memory.h"
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

static const char* mode;
static unsigned checks, advice_calls, lockall_calls;
static int set_seen, get_seen, track_alloc, expect_erased, erased_seen;
static void* mapping;
static size_t mapping_length, last_advice_length;
static void* last_advice_address;
static char events[64];
static size_t event_count;
long __real_sysconf(int);
void* __real_rx_direct_mmap(void*,size_t,int,int,int,off_t);
int __real_rx_direct_munmap(void*,size_t);
FILE* __real_fopen(const char*,const char*);

static void check(int ok,const char* label) {
    if (!ok) { fprintf(stderr,"FAIL [%s]: %s\n",mode,label); exit(1); }
    ++checks;
}
static int is(const char* value) { return !strcmp(mode,value); }
static int denied(void) { errno=EPERM; return -1; }
static void event(char value) {
    check(event_count+1<sizeof(events),"bounded event trace");
    events[event_count++]=value;events[event_count]='\0';
}
long __wrap_sysconf(int name) {
    if (name==_SC_PAGESIZE) {
        if(is("init-page-error")) return -1;
        if(is("init-page-size")) return 8192;
    }
    return __real_sysconf(name);
}
int __wrap_prctl(int option,...) {
    if(option==PR_SET_NO_NEW_PRIVS || option==PR_GET_NO_NEW_PRIVS) {
        va_list args;va_start(args,option);
        unsigned long value=va_arg(args,unsigned long);
        unsigned long a3=va_arg(args,unsigned long);
        unsigned long a4=va_arg(args,unsigned long);
        unsigned long a5=va_arg(args,unsigned long);va_end(args);
        check(value==(option==PR_SET_NO_NEW_PRIVS?1UL:0UL) && !a3 && !a4 && !a5,
              "NNP with exact arguments");
        return option==PR_SET_NO_NEW_PRIVS?0:1;
    }
    if(option==PR_SET_DUMPABLE || option==PR_GET_DUMPABLE) return 0;
    if(option==PR_SET_THP_DISABLE) {
        va_list args;va_start(args,option);
        unsigned long value=va_arg(args,unsigned long);
        unsigned long a3=va_arg(args,unsigned long);
        unsigned long a4=va_arg(args,unsigned long);
        unsigned long a5=va_arg(args,unsigned long);va_end(args);
        check(value==1 && !a3 && !a4 && !a5,"disable THP with exact arguments");
        event('S');set_seen=1;
        if(is("init-set-thp")) return denied();
        return 0;
    }
    if(option==PR_GET_THP_DISABLE) {
        check(set_seen,"GET follows SET");event('G');get_seen=1;
        if(is("init-get-thp-error")) return denied();
        if(is("init-get-thp-zero")) return 0;
        return 1;
    }
    check(0,"unexpected prctl option");return -1;
}
int __wrap_rx_direct_mlockall(int flags) {
    ++lockall_calls;
    check(set_seen && get_seen,"THP policy verified before mlockall faults pages");
    check(flags==(MCL_CURRENT|MCL_FUTURE),"mandatory current and future locks preserved");
    event('L');
    return is("init-mlockall")?denied():0;
}
int __wrap_rx_direct_madvise(void* address,size_t length,int advice) {
    ++advice_calls;last_advice_address=address;last_advice_length=length;
    if(track_alloc && address==mapping) {
        check(length==mapping_length,"whole fresh mapping protected");
        if(advice==MADV_NOHUGEPAGE) event('N');
        else if(advice==MADV_DONTDUMP) event('D');
        else check(0,"unexpected allocation madvise");
        if((is("alloc-nohuge") && advice==MADV_NOHUGEPAGE) ||
           (is("alloc-dontdump") && advice==MADV_DONTDUMP)) return denied();
    }
    if(is("init-dontdump") && advice==MADV_DONTDUMP) return denied();
    return 0;
}
int __wrap_rx_direct_mlock(const void* address,size_t length) {
    if(track_alloc && address==mapping) {
        check(length==mapping_length,"lock covers full mapping");event('K');
        if(is("alloc-mlock")) return denied();
    }
    return 0;
}
void* __wrap_rx_direct_mmap(void* address,size_t length,int prot,int flags,int fd,off_t offset) {
    if(track_alloc) {
        check(lockall_calls==1,"process policy initialized before allocation");
        check(prot==(PROT_READ|PROT_WRITE),"fresh allocation writable");
        check(flags==(MAP_PRIVATE|MAP_ANONYMOUS),"no explicit huge-page mapping");
        check(fd==-1 && offset==0,"anonymous allocation");event('A');
        if(is("alloc-mmap")) { errno=ENOMEM;return MAP_FAILED; }
    }
    void* result=__real_rx_direct_mmap(address,length,prot,flags,fd,offset);
    if(track_alloc && result!=MAP_FAILED) { mapping=result;mapping_length=length; }
    return result;
}
int __wrap_rx_direct_munmap(void* address,size_t length) {
    if(address==mapping) {
        check(length==mapping_length,"release uses original mapping size");
        if(expect_erased) {
            const unsigned char* p=address;
            for(size_t i=0;i<length;++i)check(p[i]==0,"header and payload zero before unmapping");
            erased_seen=1;
        }
        event('U');mapping=NULL;
    }
    return __real_rx_direct_munmap(address,length);
}
FILE* __wrap_fopen(const char* path,const char* flags) {
    if(strcmp(path,"/sys/kernel/mm/transparent_hugepage/enabled"))
        return __real_fopen(path,flags);
    if(is("sysfs-unavailable")){errno=ENOENT;return NULL;}
    static char value[400];
    const char* text="always [madvise] never\n";
    if(is("sysfs-always"))text="[always] madvise never\n";
    if(is("sysfs-never"))text="always madvise [never]\n";
    if(is("sysfs-malformed"))text="[always] [never]\n";
    if(is("sysfs-truncated")){memset(value,'x',sizeof(value));return fmemopen(value,sizeof(value),"r");}
    strcpy(value,text);return fmemopen(value,strlen(value),"r");
}

static void init_ok(void) {
    check(rx_security_init()==0,"initialization succeeds in protocol fixture");
    check(!strcmp(events,"SGL"),"SET GET mlockall order");
    check(rx_security_init()==0 && lockall_calls==1,"initialization performed once");
}
static void allocation(size_t size) {
    event_count=0;events[0]=0;track_alloc=1;expect_erased=0;erased_seen=0;
    unsigned char* p=rx_secure_alloc(size);
    check(p!=NULL,"allocation succeeds");
    check(!strcmp(events,"ANDK"),"mmap then NOHUGEPAGE DONTDUMP mlock");
    size_t payload=((size?size:1)+4095)/4096*4096;
    check(mapping_length==payload+4096,"payload and metadata rounded to4KiB");
    unsigned char resident[32]={0};
    check(mapping_length/4096<=sizeof(resident),"bounded mincore test");
    /* mlock/mlockall are fixtures, so only allocator page touches can fault
     * these fresh anonymous pages before mincore. Do not read payload first. */
    check(mincore(mapping,mapping_length,resident)==0,"residency observation");
    for(size_t i=0;i<mapping_length/4096;++i)check(resident[i]&1,"every fresh4KiB page prefaulted");
    for(size_t i=0;i<payload;++i)check(p[i]==0,"prefault preserves mmap zeros");
    memset(p,0xa5,payload);expect_erased=1;
    rx_secure_free(p);check(erased_seen,"zeroization precedes release");
    check(!strcmp(events,"ANDKU"),"release follows protection");track_alloc=0;
}
int main(int argc,char** argv) {
    if(argc!=2){fprintf(stderr,"usage: page-policy-tests CASE\n");return 64;}
    mode=argv[1];
    if(!strncmp(mode,"init-",5)) {
        check(rx_security_init()!=0,"initialization failure closed");
        unsigned calls=lockall_calls;
        check(rx_security_init()!=0,"initialization failure sticky");
        check(rx_secure_alloc(32)==NULL,"no allocation after failed initialization");
        check(lockall_calls==calls,"failed initialization not retried");
        if(!is("init-mlockall"))check(lockall_calls==0,"failure before mlockall");
    } else {
        init_ok();
        if(!strncmp(mode,"sysfs-",6)) {
            const char* expected="madvise";
            if(is("sysfs-always"))expected="always";
            else if(is("sysfs-never"))expected="never";
            else if(is("sysfs-unavailable"))expected="unavailable";
            else if(is("sysfs-malformed")||is("sysfs-truncated"))expected="unrecognized";
            check(!strcmp(rx_security_thp_policy(),expected),"bounded sysfs diagnostic");
            check(set_seen && get_seen && lockall_calls==1,"diagnostic never bypasses controls");
        } else if(!strncmp(mode,"alloc-",6)) {
            track_alloc=1;event_count=0;events[0]=0;
            check(rx_secure_alloc(4097)==NULL,"allocation failure closed");
            check(mapping==NULL,"failed allocation unmapped");
            if(is("alloc-mmap"))check(!strcmp(events,"A"),"mmap failure stops later controls");
            if(is("alloc-nohuge"))check(!strcmp(events,"ANU"),"NOHUGEPAGE failure stops locking");
            if(is("alloc-dontdump"))check(!strcmp(events,"ANDU"),"DONTDUMP failure stops locking");
            if(is("alloc-mlock"))check(!strcmp(events,"ANDKU"),"lock failure unmaps allocation");
        } else if(is("prefault")) {
            const size_t sizes[]={0,1,4095,4096,4097,3*4096+17};
            for(size_t i=0;i<sizeof(sizes)/sizeof(*sizes);++i)allocation(sizes[i]);
        } else if(is("bounds")) {
            unsigned before=advice_calls;
            check(rx_secure_protect(NULL,0)==0,"zero-length protection");
            check(rx_secure_protect(NULL,1)!=0 && errno==EINVAL,"null positive interval rejected");
            check(rx_secure_protect((void*)(UINTPTR_MAX-31),64)!=0,"address wrap rejected");
            check(rx_secure_protect((void*)4096,SIZE_MAX)!=0,"length overflow rejected");
            check(rx_secure_alloc(SIZE_MAX)==NULL && errno==ENOMEM,"allocation overflow rejected");
            check(rx_secure_alloc(SIZE_MAX-4096)==NULL,"rounding overflow rejected");
            check(advice_calls==before,"invalid ranges never reach madvise");
            unsigned char* p=__real_rx_direct_mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            check(p!=MAP_FAILED,"bounds fixture mapping");
            check(rx_secure_protect(p+4095,2)==0,"unaligned two-page interval accepted");
            check(last_advice_address==p && last_advice_length==8192,"interval covers both boundary pages");
            check(__real_rx_direct_munmap(p,8192)==0,"bounds fixture release");
        } else if(is("readonly")) {
            unsigned char* p=__real_rx_direct_mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
            check(p!=MAP_FAILED,"read-only fixture mapping");memset(p,0x3c,8192);
            check(mprotect(p,8192,PROT_READ)==0,"fixture becomes read-only");
            check(rx_secure_protect(p+1,8190)==0,"protect accepts read-only inputs without stores");
            for(size_t i=0;i<8192;++i)check(p[i]==0x3c,"read-only content preserved");
            check(rx_secure_protect((void*)"literal-salt",12)==0,"literal salt protected without writes");
            check(__real_rx_direct_munmap(p,8192)==0,"read-only fixture release");
        } else {fprintf(stderr,"unknown case\n");return 64;}
    }
    printf("PASS %s: %u checks; syscall fixtures, no production KDF or lock certification\n",mode,checks);
    return 0;
}
