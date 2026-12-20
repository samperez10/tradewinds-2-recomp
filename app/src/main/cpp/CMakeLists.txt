cmake_minimum_required(VERSION 3.22)
project(tw2 C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_program(CCACHE_PROGRAM ccache)
if(CCACHE_PROGRAM)
    set(CMAKE_C_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
    set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
endif()

add_library(native_app_glue STATIC
        ${ANDROID_NDK}/sources/android/native_app_glue/android_native_app_glue.c)
target_include_directories(native_app_glue PUBLIC
        ${ANDROID_NDK}/sources/android/native_app_glue)

set(TW2_SOURCES
        main.cpp
        pack.cpp)

if(DEFINED TW2_GENERATED_DIR AND EXISTS "${TW2_GENERATED_DIR}")
    file(GLOB TW2_GEN_C CONFIGURE_DEPENDS "${TW2_GENERATED_DIR}/*.c")
    if(TW2_GEN_C)
        add_library(tw2_recomp STATIC ${TW2_GEN_C})
        target_include_directories(tw2_recomp PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} "${TW2_GENERATED_DIR}")
        target_compile_options(tw2_recomp PRIVATE -O1 -Wno-unused-label -Wno-unused-variable -Wno-unused-parameter)
        list(APPEND TW2_SOURCES
                guest_arena.cpp
                win32_vfs.cpp
                win32_kernel32.cpp
                win32_user32.cpp
                gapidraw_shim.cpp
                bass_shim.cpp
                android_recomp_main.cpp
                recomp_stubs.cpp)
    endif()
endif()

add_library(tw2 SHARED ${TW2_SOURCES})

target_include_directories(tw2 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(tw2 PRIVATE -O2)

target_link_libraries(tw2 PRIVATE
        native_app_glue
        android
        log
        EGL
        GLESv2
        OpenSLES
        m)

if(TARGET tw2_recomp)
    target_include_directories(tw2 PRIVATE "${TW2_GENERATED_DIR}")
    target_link_libraries(tw2 PRIVATE tw2_recomp)
    target_compile_definitions(tw2 PRIVATE TW2_HAS_RECOMP=1)
endif()

# NativeActivity entry point is only kept if something references it.
# Enforce 16 KB ELF LOAD alignment for Android 15+/16 devices.
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -u ANativeActivity_onCreate -Wl,-z,max-page-size=16384")
