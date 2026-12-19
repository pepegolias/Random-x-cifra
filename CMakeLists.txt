# Copyright (c) 2019, The Monero Project
# 
# All rights reserved.
# 
# Redistribution and use in source and binary forms, with or without modification, are
# permitted provided that the following conditions are met:
# 
# 1. Redistributions of source code must retain the above copyright notice, this list of
#    conditions and the following disclaimer.
# 
# 2. Redistributions in binary form must reproduce the above copyright notice, this list
#    of conditions and the following disclaimer in the documentation and/or other
#    materials provided with the distribution.
# 
# 3. Neither the name of the copyright holder nor the names of its contributors may be
#    used to endorse or promote products derived from this software without specific
#    prior written permission.
# 
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
# EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
# PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
# STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

cmake_minimum_required(VERSION 3.13)

project(RandomX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  message(FATAL_ERROR "Mandatory memory/key-split protection supports Linux x86-64 only")
endif()
add_compile_options(-fstack-protector-strong -fcf-protection=full -fstack-usage)
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-z,noexecstack")
set_source_files_properties(src/split_consume.S src/argon2_vector_clear.S cifra/execution_integrity_stamp.S PROPERTIES LANGUAGE C)

set(randomx_sources
src/aes_hash.cpp
src/argon2_ref.c
src/argon2_ssse3.c
src/argon2_avx2.c
src/bytecode_machine.cpp
src/cpu.cpp
src/dataset.cpp
src/dataset_jit_guard.cpp
src/soft_aes.cpp
src/virtual_memory.c
src/vm_interpreted.cpp
src/allocator.cpp
src/assembly_generator_x86.cpp
src/instruction.cpp
src/randomx.cpp
src/superscalar.cpp
src/vm_compiled.cpp
src/vm_interpreted_light.cpp
src/argon2_core.c
src/argon2_generator.cpp
src/argon2id_hash.cpp
src/argon2_vector_clear.S
src/argon2_worker_arena.cpp
src/argon2_dram.cpp
src/argon2_ksm.cpp
src/argon2_traffic_pages.cpp
src/cpu_hardening.cpp
src/platform_dma.cpp
src/dma_watch.cpp
src/memory_pool.cpp
src/secure_memory.c
src/direct_syscalls.c
src/direct_syscall_raw.c
src/split_crypto.cpp
src/split_consume.S
src/argon2_vector_clear.S
src/wide_state.cpp
src/argon2id_fill.c
src/instructions_portable.cpp
src/reciprocal.c
src/virtual_machine.cpp
src/vm_compiled_light.cpp
src/blake2/blake2b.c)

if(NOT ARCH_ID)
  # allow cross compiling
  if(CMAKE_SYSTEM_PROCESSOR STREQUAL "")
    set(CMAKE_SYSTEM_PROCESSOR ${CMAKE_HOST_SYSTEM_PROCESSOR})
  endif()
  string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" ARCH_ID)
endif()

if(NOT ARM_ID)
  set(ARM_ID "${ARCH_ID}")
endif()

if(NOT ARCH)
  set(ARCH "default")
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
  message(STATUS "Setting default build type: ${CMAKE_BUILD_TYPE}")
endif()

include(CheckCXXCompilerFlag)
include(CheckCCompilerFlag)

function(add_flag flag)
  string(REPLACE "-" "_" supported_cxx ${flag}_cxx)
  check_cxx_compiler_flag(${flag} ${supported_cxx})
  if(${${supported_cxx}})
    message(STATUS "Setting CXX flag ${flag}")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${flag}" PARENT_SCOPE)
  endif()
  string(REPLACE "-" "_" supported_c ${flag}_c)
  check_c_compiler_flag(${flag} ${supported_c})
  if(${${supported_c}})
    message(STATUS "Setting C flag ${flag}")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${flag}" PARENT_SCOPE)
  endif()
endfunction()

# x86-64
if ((CMAKE_SIZEOF_VOID_P EQUAL 8) AND (ARCH_ID STREQUAL "x86_64" OR ARCH_ID STREQUAL "x86-64" OR ARCH_ID STREQUAL "amd64"))
  list(APPEND randomx_sources
    src/jit_compiler_x86.cpp)

  if(MSVC)
    enable_language(ASM_MASM)
    list(APPEND randomx_sources src/jit_compiler_x86_static.asm)

    set_property(SOURCE src/jit_compiler_x86_static.asm PROPERTY LANGUAGE ASM_MASM)

    set_source_files_properties(src/argon2_avx2.c src/argon2id_fill.c COMPILE_FLAGS /arch:AVX2)

    set(CMAKE_C_FLAGS_RELWITHDEBINFO "${CMAKE_C_FLAGS_RELWITHDEBINFO} /DRELWITHDEBINFO")
    set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "${CMAKE_CXX_FLAGS_RELWITHDEBINFO} /DRELWITHDEBINFO")

    add_custom_command(OUTPUT ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/configuration.asm
      COMMAND powershell -ExecutionPolicy Bypass -File h2inc.ps1 ..\\src\\configuration.h > ..\\src\\asm\\configuration.asm SET ERRORLEVEL = 0
      COMMENT "Generating configuration.asm at ${CMAKE_CURRENT_SOURCE_DIR}"
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/vcxproj)
    add_custom_target(generate-asm
      DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/configuration.asm)
  else()
    list(APPEND randomx_sources src/jit_compiler_x86_static.S)

    # cheat because cmake and ccache hate each other
    set_property(SOURCE src/jit_compiler_x86_static.S PROPERTY LANGUAGE C)
    set_property(SOURCE src/jit_compiler_x86_static.S PROPERTY XCODE_EXPLICIT_FILE_TYPE sourcecode.asm)

    if(ARCH STREQUAL "native")
      add_flag("-march=native")
    else()
      # default build has hardware AES enabled (software AES can be selected at runtime)
      add_flag("-maes")
      check_c_compiler_flag(-mssse3 HAVE_SSSE3)
      if(HAVE_SSSE3)
        set_source_files_properties(src/argon2_ssse3.c COMPILE_FLAGS -mssse3)
      endif()
      check_c_compiler_flag(-mavx2 HAVE_AVX2)
      if(HAVE_AVX2)
        set_source_files_properties(src/argon2_avx2.c src/argon2id_fill.c COMPILE_FLAGS -mavx2)
      endif()
    endif()
  endif()
endif()

# PowerPC
if(ARCH_ID STREQUAL "ppc64" OR ARCH_ID STREQUAL "ppc64le")
  if(ARCH STREQUAL "native")
    add_flag("-mcpu=native")
  endif()
  # PowerPC AES requires ALTIVEC (POWER7+), so it cannot be enabled in the default build
endif()

# ARMv8
if(ARM_ID STREQUAL "aarch64" OR ARM_ID STREQUAL "arm64" OR ARM_ID STREQUAL "armv8-a")
  list(APPEND randomx_sources
    src/jit_compiler_a64_static.S
    src/jit_compiler_a64.cpp)
  # cheat because cmake and ccache hate each other
  set_property(SOURCE src/jit_compiler_a64_static.S PROPERTY LANGUAGE C)
  set_property(SOURCE src/jit_compiler_a64_static.S PROPERTY XCODE_EXPLICIT_FILE_TYPE sourcecode.asm)

  # not sure if this check is needed
  include(CheckIncludeFile)
  check_include_file(asm/hwcap.h HAVE_HWCAP)
  if(HAVE_HWCAP)
    add_definitions(-DHAVE_HWCAP)
  endif()

  if(ARCH STREQUAL "native")
    add_flag("-march=native")
  else()
    # default build has hardware AES enabled (software AES can be selected at runtime)
    add_flag("-march=armv8-a+crypto")
  endif()
endif()

# RISC-V
if(ARCH_ID STREQUAL "riscv64")
  list(APPEND randomx_sources
    src/aes_hash_rv64_vector.cpp
    src/aes_hash_rv64_zvkned.cpp
    src/jit_compiler_rv64_static.S
    src/jit_compiler_rv64.cpp
    src/jit_compiler_rv64_vector.cpp
    src/jit_compiler_rv64_vector_static.S
    src/cpu_rv64.S)

  # cheat because cmake and ccache hate each other
  set_property(SOURCE src/jit_compiler_rv64_static.S PROPERTY LANGUAGE C)
  set_property(SOURCE src/jit_compiler_rv64_vector_static.S PROPERTY LANGUAGE C)
  set_property(SOURCE src/cpu_rv64.S PROPERTY LANGUAGE C)

  # default build uses the RV64GC baseline
  set(RVARCH "rv64gc")

  # for native builds, enable Zba and Zbb if supported by the CPU
  if(ARCH STREQUAL "native")
    enable_language(ASM)

    try_run(RANDOMX_VECTOR_RUN_FAIL
        RANDOMX_VECTOR_COMPILE_OK
        ${CMAKE_CURRENT_BINARY_DIR}/
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tests/riscv64_vector.s
        COMPILE_DEFINITIONS "-march=rv64gcv")

    if (RANDOMX_VECTOR_COMPILE_OK AND NOT RANDOMX_VECTOR_RUN_FAIL)
        set(RVARCH_V ON)
        message(STATUS "RISC-V vector extension detected")
    else()
        set(RVARCH_V OFF)
    endif()

    try_run(RANDOMX_ZICBOP_RUN_FAIL
        RANDOMX_ZICBOP_COMPILE_OK
        ${CMAKE_CURRENT_BINARY_DIR}/
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tests/riscv64_zicbop.s
        COMPILE_DEFINITIONS "-march=rv64gc_zicbop")

    if (RANDOMX_ZICBOP_COMPILE_OK AND NOT RANDOMX_ZICBOP_RUN_FAIL)
        set(RVARCH_ZICBOP ON)
        message(STATUS "RISC-V zicbop extension detected")
    else()
        set(RVARCH_ZICBOP OFF)
    endif()

    try_run(RANDOMX_ZBA_RUN_FAIL
        RANDOMX_ZBA_COMPILE_OK
        ${CMAKE_CURRENT_BINARY_DIR}/
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tests/riscv64_zba.s
        COMPILE_DEFINITIONS "-march=rv64gc_zba")

    if (RANDOMX_ZBA_COMPILE_OK AND NOT RANDOMX_ZBA_RUN_FAIL)
        set(RVARCH_ZBA ON)
        message(STATUS "RISC-V zba extension detected")
    else()
        set(RVARCH_ZBA OFF)
    endif()

    try_run(RANDOMX_ZBB_RUN_FAIL
        RANDOMX_ZBB_COMPILE_OK
        ${CMAKE_CURRENT_BINARY_DIR}/
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tests/riscv64_zbb.s
        COMPILE_DEFINITIONS "-march=rv64gc_zbb")

    if (RANDOMX_ZBB_COMPILE_OK AND NOT RANDOMX_ZBB_RUN_FAIL)
        set(RVARCH_ZBB ON)
        message(STATUS "RISC-V zbb extension detected")
    else()
        set(RVARCH_ZBB OFF)
    endif()

    try_run(RANDOMX_ZVKB_RUN_FAIL
        RANDOMX_ZVKB_COMPILE_OK
        ${CMAKE_CURRENT_BINARY_DIR}/
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tests/riscv64_zvkb.s
        COMPILE_DEFINITIONS "-march=rv64gcv_zvkb")

    if (RANDOMX_ZVKB_COMPILE_OK AND NOT RANDOMX_ZVKB_RUN_FAIL)
        set(RVARCH_ZVKB ON)
        message(STATUS "RISC-V zvkb extension detected")
    else()
        set(RVARCH_ZVKB OFF)
    endif()

    try_run(RANDOMX_ZVKNED_RUN_FAIL
        RANDOMX_ZVKNED_COMPILE_OK
        ${CMAKE_CURRENT_BINARY_DIR}/
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tests/riscv64_zvkned.s
        COMPILE_DEFINITIONS "-march=rv64gcv_zvkned")

    if (RANDOMX_ZVKNED_COMPILE_OK AND NOT RANDOMX_ZVKNED_RUN_FAIL)
        set(RVARCH_ZVKNED ON)
        message(STATUS "RISC-V zvkned extension detected")
    else()
        set(RVARCH_ZVKNED OFF)
    endif()

    # for native builds, enable Zba and Zbb if supported by the CPU
    if (ARCH STREQUAL "native")
        if (RVARCH_V)
            set(RVARCH "${RVARCH}v")
        endif()
        if (RVARCH_ZICBOP)
            set(RVARCH "${RVARCH}_zicbop")
        endif()
        if (RVARCH_ZBA)
            set(RVARCH "${RVARCH}_zba")
        endif()
        if (RVARCH_ZBB)
            set(RVARCH "${RVARCH}_zbb")
        endif()
        if (RVARCH_ZVKB)
            set(RVARCH "${RVARCH}_zvkb")
        endif()
        if (RVARCH_ZVKNED)
            set(RVARCH "${RVARCH}_zvkned")
        endif()
    endif()
  endif()

  add_flag("-march=${RVARCH}")

  set(RV64_VECTOR_FILE_ARCH "rv64gcv")

  if (ARCH STREQUAL "native")
    if (RVARCH_ZICBOP)
      set(RV64_VECTOR_FILE_ARCH "${RV64_VECTOR_FILE_ARCH}_zicbop")
    endif()
    if (RVARCH_ZBA)
      set(RV64_VECTOR_FILE_ARCH "${RV64_VECTOR_FILE_ARCH}_zba")
    endif()
    if (RVARCH_ZBB)
      set(RV64_VECTOR_FILE_ARCH "${RV64_VECTOR_FILE_ARCH}_zbb")
    endif()
    if (RVARCH_ZVKB)
      set(RV64_VECTOR_FILE_ARCH "${RV64_VECTOR_FILE_ARCH}_zvkb")
    endif()
  endif()

  set_source_files_properties(src/jit_compiler_rv64_vector_static.S PROPERTIES COMPILE_FLAGS "-march=${RV64_VECTOR_FILE_ARCH}_zvkned")
  set_source_files_properties(src/aes_hash_rv64_vector.cpp PROPERTIES COMPILE_FLAGS "-O3 -march=${RV64_VECTOR_FILE_ARCH}")
  set_source_files_properties(src/aes_hash_rv64_zvkned.cpp PROPERTIES COMPILE_FLAGS "-O3 -march=${RV64_VECTOR_FILE_ARCH}_zvkned")
endif()

set(RANDOMX_INCLUDE "${CMAKE_CURRENT_SOURCE_DIR}/src" CACHE STRING "RandomX Include path")

add_library(randomx ${randomx_sources})

if(TARGET generate-asm)
  add_dependencies(randomx generate-asm)
endif()

set_property(TARGET randomx PROPERTY POSITION_INDEPENDENT_CODE ON)
set_property(TARGET randomx PROPERTY CXX_STANDARD 11)
set_property(TARGET randomx PROPERTY CXX_STANDARD_REQUIRED ON)
# Use the package manifest for the same installed header closure in both builds.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/sdk-headers.txt" RANDOMX_SDK_HEADERS)
set(RANDOMX_PUBLIC_HEADERS ${RANDOMX_SDK_HEADERS})
list(FILTER RANDOMX_PUBLIC_HEADERS INCLUDE REGEX "^src/")
set(CIFRA_PUBLIC_HEADERS ${RANDOMX_SDK_HEADERS})
list(FILTER CIFRA_PUBLIC_HEADERS INCLUDE REGEX "^cifra/")
set_property(TARGET randomx PROPERTY PUBLIC_HEADER "${RANDOMX_PUBLIC_HEADERS}")

include(GNUInstallDirs)
include(CTest)
install(TARGETS randomx
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

find_package(Threads REQUIRED)
target_link_libraries(randomx PUBLIC Threads::Threads)

add_executable(randomx-tests
  tests/cifra/randomx_argon.cpp)
target_link_libraries(randomx-tests
  PRIVATE randomx)
set_property(TARGET randomx-tests PROPERTY POSITION_INDEPENDENT_CODE ON)
set_property(TARGET randomx-tests PROPERTY CXX_STANDARD 11)

add_executable(randomx-codegen
  src/tests/code-generator.cpp)
target_link_libraries(randomx-codegen
  PRIVATE randomx)

set_property(TARGET randomx-codegen PROPERTY POSITION_INDEPENDENT_CODE ON)
set_property(TARGET randomx-codegen PROPERTY CXX_STANDARD 11)

if(NOT Threads_FOUND AND UNIX AND NOT APPLE)
  set(THREADS_PREFER_PTHREAD_FLAG ON)
  find_package(Threads)
endif()

add_executable(randomx-benchmark
  src/tests/benchmark.cpp
  src/tests/affinity.cpp)
target_link_libraries(randomx-benchmark
  PRIVATE randomx
  PRIVATE ${CMAKE_THREAD_LIBS_INIT})

include(CheckCXXSourceCompiles)
check_cxx_source_compiles("
#include <cstdint>
#include <atomic>
int main() {
  std::atomic<uint64_t> a;
  a.is_lock_free();
}" HAVE_CXX_ATOMICS)

if(NOT HAVE_CXX_ATOMICS)
  target_link_libraries(randomx-benchmark
    PRIVATE "atomic")
endif()

check_cxx_source_compiles("
#include <stdlib.h>
int main() {
  void* p;
  return posix_memalign(&p, 64, 64);
}" HAVE_POSIX_MEMALIGN)

set_property(TARGET randomx-benchmark PROPERTY POSITION_INDEPENDENT_CODE ON)
set_property(TARGET randomx-benchmark PROPERTY CXX_STANDARD 11)

# Cifra v0.10: 1280-byte state, one protocol, hierarchical IV8192 and CTR-style feed-forward.
set_property(SOURCE src/argon2id_fill.c src/argon2_core.c src/argon2id_hash.cpp src/cpu_hardening.cpp
  APPEND PROPERTY COMPILE_OPTIONS -fno-jump-tables)
option(RANDOMX_MASKED_ARGON2 "Masked Argon2id block rounds (enabled by default)" ON)
if(RANDOMX_MASKED_ARGON2)
  set_property(SOURCE src/argon2id_fill.c APPEND PROPERTY COMPILE_DEFINITIONS RX_MASKED_ARGON2)
endif()

option(RANDOMX_CIFRA_BUILD "Build the Cifra extension and local CLI" ON)
option(RANDOMX_CIFRA_HERMETIC "Link the Linux Cifra CLI as a static PIE (requires static OpenSSL/curl)" OFF)
set(RANDOMX_CIFRA_SIGNING_KEY "" CACHE FILEPATH "Optional external Ed25519 build signing key")
set(RANDOMX_CIFRA_STATIC_CURL_LIBRARIES "" CACHE STRING "Static curl and dependency closure, as a CMake list")
if(RANDOMX_CIFRA_HERMETIC AND BUILD_SHARED_LIBS)
  message(FATAL_ERROR "Hermetic Cifra requires BUILD_SHARED_LIBS=OFF")
endif()
if(RANDOMX_CIFRA_BUILD)
  find_package(Threads REQUIRED)
  if(RANDOMX_CIFRA_HERMETIC)
    set(OPENSSL_USE_STATIC_LIBS TRUE)
  endif()
  find_package(OpenSSL 3.5 REQUIRED)
  # Internal syscall helpers stay hidden inside each ELF image. When randomx
  # is shared, salt.cpp cannot bind to that DSO's private helpers: give the
  # static Cifra consumer its own copy without exporting the internal ABI.
  set(CIFRA_PRIVATE_SYSCALL_SOURCES "")
  if(BUILD_SHARED_LIBS)
    list(APPEND CIFRA_PRIVATE_SYSCALL_SOURCES src/direct_syscalls.c src/direct_syscall_raw.c)
  endif()
  set(CIFRA_CORE_SOURCES cifra/roughtime.cpp cifra/time_guard.cpp cifra/padded_archive.cpp cifra/swap_guard.cpp cifra/salt_health.cpp cifra/pq_transport.cpp cifra/hardware_counter.cpp cifra/instance_entropy.cpp cifra/cpu_entropy.cpp cifra/signed_seed.cpp
    cifra/salt.cpp cifra/salt_clock.cpp cifra/aead.cpp cifra/wav_envelope.cpp cifra/session_ratchet.cpp cifra/opaque_volume.cpp cifra/cost_verifier.cpp
  cifra/cifra.cpp cifra/primitives.cpp cifra/security.cpp cifra/crypto_runtime.cpp)
  add_library(randomx-cifra-lib STATIC ${CIFRA_CORE_SOURCES} ${CIFRA_PRIVATE_SYSCALL_SOURCES})
  set_target_properties(randomx-cifra-lib PROPERTIES OUTPUT_NAME randomx-cifra CXX_STANDARD 11)
  target_include_directories(randomx-cifra-lib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/cifra ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_link_libraries(randomx-cifra-lib PUBLIC randomx Threads::Threads OpenSSL::Crypto)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(CURL 7.85 REQUIRED)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    set(CIFRA_CURL_SOURCE cifra/curl_loader.cpp)
    set(CIFRA_CURL_LIBRARIES ${CMAKE_DL_LIBS})
    if(RANDOMX_CIFRA_HERMETIC)
      if(NOT RANDOMX_CIFRA_STATIC_CURL_LIBRARIES)
        message(FATAL_ERROR "Specify RANDOMX_CIFRA_STATIC_CURL_LIBRARIES with the complete static curl closure")
      endif()
      set(CIFRA_CURL_SOURCE cifra/curl_static.cpp)
      set(CIFRA_CURL_LIBRARIES ${RANDOMX_CIFRA_STATIC_CURL_LIBRARIES} OpenSSL::SSL)
      target_compile_options(randomx PRIVATE -fPIE -fvisibility=hidden)
      target_compile_definitions(randomx PRIVATE RXC_HERMETIC_BUILD)
      target_compile_options(randomx-cifra-lib PRIVATE -fPIE -fvisibility=hidden)
    endif()
    add_executable(randomx-cifra cifra/main.cpp cifra/cet_runtime.cpp cifra/snp_attestation.cpp cifra/platform_qualification.cpp cifra/memory_encryption.cpp cifra/power_guard.cpp cifra/remote_random.cpp cifra/remote_https.cpp ${CIFRA_CURL_SOURCE}
      cifra/execution_integrity.cpp cifra/execution_integrity_stamp.S)
    add_executable(rxc-snp-channel EXCLUDE_FROM_ALL tools/rxc_snp_channel.cpp cifra/snp_attestation.cpp)
    set_property(TARGET rxc-snp-channel PROPERTY CXX_STANDARD 11)
    target_link_libraries(rxc-snp-channel PRIVATE randomx-cifra-lib OpenSSL::Crypto)
    if(BUILD_SHARED_LIBS)
      target_sources(rxc-snp-channel PRIVATE src/blake2/blake2b.c)
    endif()
    add_executable(rxc-snp-verifier EXCLUDE_FROM_ALL tools/rxc_snp_verifier.cpp cifra/snp_attestation.cpp)
    set_property(TARGET rxc-snp-verifier PROPERTY CXX_STANDARD 11)
    target_link_libraries(rxc-snp-verifier PRIVATE randomx-cifra-lib OpenSSL::Crypto)
    if(BUILD_SHARED_LIBS)
      target_sources(rxc-snp-verifier PRIVATE src/blake2/blake2b.c)
    endif()
    set_property(TARGET randomx-cifra PROPERTY CXX_STANDARD 11)
    target_include_directories(randomx-cifra PRIVATE ${CURL_INCLUDE_DIRS})
    target_link_options(randomx-cifra PRIVATE
      "LINKER:--defsym=__rxc_text_start=ADDR(.text)" "LINKER:--defsym=__rxc_text_end=ADDR(.text)+SIZEOF(.text)" "LINKER:-z,now,-z,relro,-z,shstk")
    target_link_libraries(randomx-cifra PRIVATE randomx-cifra-lib ${CIFRA_CURL_LIBRARIES} OpenSSL::SSL OpenSSL::Crypto)
    if(BUILD_SHARED_LIBS)
      target_sources(randomx-cifra PRIVATE src/blake2/blake2b.c)
    endif()
    set(CIFRA_SEAL_ARGS --require-shstk)
    if(RANDOMX_CIFRA_HERMETIC)
      target_compile_options(randomx-cifra PRIVATE -fPIE -fvisibility=hidden)
      # Do not silently seal a static build whose libc cannot enable CET.
      target_link_options(randomx-cifra PRIVATE -static-pie "LINKER:--strip-all"
        "LINKER:--require-defined=_dl_cet_setup_features")
      list(APPEND CIFRA_SEAL_ARGS --hermetic)
    endif()
    if(RANDOMX_CIFRA_SIGNING_KEY)
      target_compile_definitions(randomx-cifra PRIVATE RXC_REQUIRE_BUILD_SIGNATURE)
      list(APPEND CIFRA_SEAL_ARGS --sign-key "${RANDOMX_CIFRA_SIGNING_KEY}")
      set_property(TARGET randomx-cifra APPEND PROPERTY LINK_DEPENDS "${RANDOMX_CIFRA_SIGNING_KEY}")
    endif()
    set_property(TARGET randomx-cifra APPEND PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tools/seal_cifra_elf.py")
    add_custom_command(TARGET randomx-cifra POST_BUILD
      COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/tools/seal_cifra_elf.py" $<TARGET_FILE:randomx-cifra> ${CIFRA_SEAL_ARGS}
      VERBATIM)
    install(TARGETS randomx-cifra RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(PROGRAMS tools/randomx-cifra-gui tools/randomx-cifra-tpm DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()
  add_executable(cifra-test-driver EXCLUDE_FROM_ALL tests/cifra/driver.cpp)
  target_link_libraries(cifra-test-driver PRIVATE randomx-cifra-lib)
  set_property(TARGET cifra-test-driver PROPERTY CXX_STANDARD 11)
  if(BUILD_TESTING AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME cifra-cli-version
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/cifra/release_smoke.py
              --build $<TARGET_FILE_DIR:randomx-cifra>)
    set(CIFRA_FIXTURE_CORE randomx-cifra-lib)
    if(BUILD_SHARED_LIBS)
      # GNU --wrap cannot interpose a DSO's internal calls. Only the fixture
      # gets static objects; the installed library and CLI still use the DSO.
      add_library(cifra-fixture-randomx STATIC EXCLUDE_FROM_ALL ${randomx_sources})
      set_target_properties(cifra-fixture-randomx PROPERTIES CXX_STANDARD 11 CXX_STANDARD_REQUIRED ON)
      if(TARGET generate-asm)
        add_dependencies(cifra-fixture-randomx generate-asm)
      endif()
      add_library(cifra-fixture-core STATIC EXCLUDE_FROM_ALL ${CIFRA_CORE_SOURCES})
      set_target_properties(cifra-fixture-core PROPERTIES CXX_STANDARD 11 CXX_STANDARD_REQUIRED ON)
      target_include_directories(cifra-fixture-core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/cifra ${CMAKE_CURRENT_SOURCE_DIR}/src)
      target_link_libraries(cifra-fixture-core PUBLIC cifra-fixture-randomx Threads::Threads OpenSSL::Crypto)
      set(CIFRA_FIXTURE_CORE cifra-fixture-core)
    endif()
    add_executable(cifra-dependency-tests tests/cifra/dependency.cpp tests/cifra/dma_watch_success_fixture.cpp)
    set_property(TARGET cifra-dependency-tests PROPERTY CXX_STANDARD 11)
    target_link_libraries(cifra-dependency-tests PRIVATE ${CIFRA_FIXTURE_CORE})
    target_link_options(cifra-dependency-tests PRIVATE
      LINKER:--wrap=_ZN7rxargon6deriveEPKhmS1_mPhmjjjS1_mPKN8rxsecure5SplitES1_m
      LINKER:--wrap=rx_direct_mlock LINKER:--wrap=rx_direct_mlockall)
    add_test(NAME cifra-dependencies COMMAND cifra-dependency-tests)
    if(NOT BUILD_SHARED_LIBS)
      add_executable(cifra-salt-clock-tests tests/cifra/salt_clock.cpp tests/cifra/salt_transcript_fixture.cpp)
      target_link_libraries(cifra-salt-clock-tests PRIVATE randomx-cifra-lib)
      target_link_options(cifra-salt-clock-tests PRIVATE
        LINKER:--wrap=rx_direct_clock_gettime LINKER:--wrap=rx_salt_read_entropy
        LINKER:--wrap=rx_salt_generation_id LINKER:--wrap=rx_salt_signed_seed
        LINKER:--wrap=rx_salt_cpu_sample LINKER:--wrap=rx_salt_validate_sources
        LINKER:--wrap=rx_salt_condition_and_check LINKER:--wrap=rx_direct_mlock
        LINKER:--wrap=rx_direct_mlockall LINKER:--wrap=_ZN5cifra3tpm21next_hardware_counterEv)
      set_property(TARGET cifra-salt-clock-tests PROPERTY CXX_STANDARD 11)
      add_test(NAME cifra-salt-clock COMMAND cifra-salt-clock-tests)
      add_executable(cifra-security-tests tests/cifra/security_v11.cpp
        tests/cifra/salt_transcript_fixture.cpp tests/cifra/dma_watch_success_fixture.cpp)
      target_link_libraries(cifra-security-tests PRIVATE randomx-cifra-lib)
      target_link_options(cifra-security-tests PRIVATE
        LINKER:--wrap=rx_direct_mlock LINKER:--wrap=rx_direct_mlockall
        LINKER:--wrap=rx_secure_alloc LINKER:--wrap=rx_secure_alloc_secret
        LINKER:--wrap=syscall LINKER:--wrap=getrlimit LINKER:--wrap=rx_salt_validate_sources
        LINKER:--wrap=rx_salt_condition_and_check LINKER:--wrap=rx_salt_generation_id
        LINKER:--wrap=rx_salt_cpu_sample LINKER:--wrap=rx_salt_read_entropy
        LINKER:--wrap=rx_direct_clock_gettime LINKER:--wrap=rx_dma_preflight
        LINKER:--wrap=_ZN5cifra3tpm21next_hardware_counterEv LINKER:--wrap=_ZN7rxargon13physical_cpusEj
        LINKER:--wrap=_ZN7rxargon6deriveEPKhmS1_mPhmjjjS1_mPKN8rxsecure5SplitES1_m)
      set_property(TARGET cifra-security-tests PROPERTY CXX_STANDARD 11)
      add_test(NAME cifra-wav COMMAND cifra-security-tests wav)
      set_tests_properties(cifra-wav PROPERTIES TIMEOUT 900 RUN_SERIAL TRUE)
    endif()
  endif()
  install(TARGETS randomx-cifra-lib ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
  install(FILES ${CIFRA_PUBLIC_HEADERS} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()
