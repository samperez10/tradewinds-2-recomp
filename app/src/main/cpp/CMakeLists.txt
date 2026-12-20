cmake_minimum_required(VERSION 3.22)
project(tw2 CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(native_app_glue STATIC
        ${ANDROID_NDK}/sources/android/native_app_glue/android_native_app_glue.c)
target_include_directories(native_app_glue PUBLIC
        ${ANDROID_NDK}/sources/android/native_app_glue)

add_library(tw2 SHARED
        main.cpp
        pack.cpp)

target_include_directories(tw2 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(tw2 PRIVATE
        native_app_glue
        android
        log
        EGL
        GLESv2)

# NativeActivity entry point is only kept if something references it.
set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -u ANativeActivity_onCreate")
