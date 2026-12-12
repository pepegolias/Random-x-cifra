#pragma once
#include "secure_memory.h"
#include "direct_syscalls.h"
#include <array>
#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>
#include <exception>
#include <functional>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

namespace rxsecure {
inline void require() {
    if (rx_security_init()) throw std::runtime_error(rx_security_error());
}
inline void* allocate(size_t n) {
    require();
    void* p = rx_secure_alloc(n);
    if (!p) throw std::runtime_error("Alocacao protegida falhou: RAM/RLIMIT_MEMLOCK ou MADV_DONTDUMP; sem fallback");
    return p;
}
inline void* allocate_secret(size_t n) {
    require();
    void* p = rx_secure_alloc_secret(n);
    if (!p) throw std::runtime_error("Pool CPU secreto indisponivel: requer memfd_secret, paginas 4KiB, RAM e RLIMIT_MEMLOCK; sem fallback");
    return p;
}
template<class T> struct Allocator {
    using value_type = T;
    Allocator() noexcept = default;
    template<class U> Allocator(const Allocator<U>&) noexcept {}
    T* allocate(size_t n) {
        if (n > std::numeric_limits<size_t>::max()/sizeof(T)) throw std::bad_alloc();
        return static_cast<T*>(rxsecure::allocate(n*sizeof(T)));
    }
    void deallocate(T* p, size_t) noexcept { rx_secure_free(p); }
    template<class U> struct rebind { using other = Allocator<U>; };
};
template<class T, class U> bool operator==(const Allocator<T>&, const Allocator<U>&) { return true; }
template<class T, class U> bool operator!=(const Allocator<T>&, const Allocator<U>&) { return false; }
using Bytes = std::vector<uint8_t, Allocator<uint8_t>>;
using Words = std::vector<uint64_t, Allocator<uint64_t>>;
class String : public std::basic_string<char, std::char_traits<char>, Allocator<char>> {
    using Base = std::basic_string<char, std::char_traits<char>, Allocator<char>>;
public:
    using Base::Base;
    using Base::operator=;
    String() = default;
    String(const String&) = default;
    String& operator=(const String&) = default;
    ~String() { if(!this->empty())rx_secure_wipe(&(*this)[0],this->size()); }
};

struct Object {
    static void* operator new(size_t n) { return allocate(n); }
    static void operator delete(void* p) noexcept { rx_secure_free(p); }
};

/* Fixed-size values retain std::array layout and erase on every exit path. */
template<class T, size_t N, bool Heap = (N*sizeof(T)>1024)> struct Array;
template<class T, size_t N> struct Array<T,N,false> : std::array<T,N>, Object {
    using Base = std::array<T,N>;
    Array() : Base{} {
        require();
        if (rx_secure_protect(this->data(),N*sizeof(T)))
            throw std::runtime_error("Protecao obrigatoria de array falhou");
    }
    Array(const Array& other) : Array() { Base::operator=(other); }
    Array& operator=(const Array&) = default;
    Array(std::initializer_list<T> values) : Array() {
        if (values.size() > N) throw std::invalid_argument("Array seguro: tamanho invalido");
        std::copy(values.begin(),values.end(),this->begin());
    }
    ~Array() { rx_secure_wipe(this->data(),N*sizeof(T)); }
};

/* Large fixed-size values never place their payload on the ordinary stack. */
template<class T, size_t N> struct Array<T,N,true> : Object {
    using value_type = T;
    T* p_;
    Array() : p_(static_cast<T*>(allocate(N*sizeof(T)))) { std::fill(begin(),end(),T{}); }
    Array(const Array& other) : Array() { std::copy(other.begin(),other.end(),begin()); }
    Array& operator=(const Array& other) { if(this!=&other)std::copy(other.begin(),other.end(),begin());return *this; }
    Array(std::initializer_list<T> values) : Array() {
        if(values.size()>N)throw std::invalid_argument("Array seguro: tamanho invalido");
        std::copy(values.begin(),values.end(),begin());
    }
    ~Array() { rx_secure_free(p_); }
    T* data(){return p_;} const T* data()const{return p_;}
    T* begin(){return p_;} const T* begin()const{return p_;}
    T* end(){return p_+N;} const T* end()const{return p_+N;}
    size_t size()const{return N;}
    void fill(const T& value){std::fill(begin(),end(),value);}
    T& operator[](size_t i){return p_[i];} const T& operator[](size_t i)const{return p_[i];}
    T& at(size_t i){if(i>=N)throw std::out_of_range("Array");return p_[i];}
    const T& at(size_t i)const{if(i>=N)throw std::out_of_range("Array");return p_[i];}
};

class Guard {
    void* p_; size_t n_;
public:
    Guard(void* p, size_t n) : p_(p), n_(n) { require(); }
    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;
    ~Guard() { rx_secure_wipe(p_,n_); }
};

/* A joined worker's entire private stack is erased, including compiler spills. */
class Thread : public Object {
    std::function<void()> function_;
    std::exception_ptr error_;
    pthread_t thread_{};
    void* stack_ = nullptr;
    size_t guard_ = 0;
    bool running_ = false;
    static void* entry(void* context) noexcept {
        Thread* self = static_cast<Thread*>(context);
        try { self->function_(); } catch (...) { self->error_ = std::current_exception(); }
        return nullptr;
    }
    void finish() noexcept {
        if (running_) {
            if (pthread_join(thread_,nullptr)) rx_security_fatal("Falha ao aguardar thread protegida");
            running_ = false;
        }
        if (stack_) {
            if (rx_direct_mprotect(stack_,guard_,PROT_READ|PROT_WRITE))
                rx_security_fatal("Falha ao preparar pilha para limpeza");
            rx_secure_free(stack_); stack_ = nullptr;
        }
    }
public:
    explicit Thread(std::function<void()> f, size_t stack_size = 256*1024) : function_(std::move(f)) {
        require(); guard_ = size_t(sysconf(_SC_PAGESIZE));
        stack_ = allocate(stack_size+guard_);
        pthread_attr_t attr;
        int result = pthread_attr_init(&attr);
        if (result) { rx_secure_free(stack_); stack_=nullptr; throw std::runtime_error("pthread_attr_init falhou"); }
        result = rx_direct_mprotect(stack_,guard_,PROT_NONE);
        if (!result) result = pthread_attr_setstack(&attr,static_cast<char*>(stack_)+guard_,stack_size);
        if (!result) result = pthread_create(&thread_,&attr,entry,this);
        pthread_attr_destroy(&attr);
        if (result) { finish(); throw std::runtime_error("Pilha/thread protegida indisponivel: verifique RLIMIT_MEMLOCK"); }
        running_ = true;
    }
    Thread(const Thread&) = delete;
    Thread& operator=(const Thread&) = delete;
    ~Thread() { finish(); }
    void join() { finish(); if (error_) std::rethrow_exception(error_); }
};
}
