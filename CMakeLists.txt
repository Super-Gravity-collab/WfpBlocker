cmake_minimum_required(VERSION 3.20)
project(WfpBlocker LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 静态链接 MSVC 运行时 (/MT)，避免目标机器缺少 VC++ Redistributable
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_library(WfpBlocker SHARED
    WfpBlocker.cpp
    WfpBlocker.def
)

target_compile_definitions(WfpBlocker PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
)

if(MSVC)
    target_compile_options(WfpBlocker PRIVATE /W4 /utf-8)
endif()

target_link_libraries(WfpBlocker PRIVATE
    fwpuclnt
    uuid
)
