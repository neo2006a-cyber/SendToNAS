cmake_minimum_required(VERSION 3.20)
project(SendToNAS LANGUAGES CXX RC)
add_executable(SendToNAS WIN32 main.cpp app.rc)
target_compile_features(SendToNAS PRIVATE cxx_std_17)
target_compile_definitions(SendToNAS PRIVATE UNICODE _UNICODE NOMINMAX _WIN32_WINNT=0x0A00 WINVER=0x0A00)
target_compile_options(SendToNAS PRIVATE $<$<CXX_COMPILER_ID:MSVC>:/utf-8>)
target_link_libraries(SendToNAS PRIVATE winhttp crypt32 bcrypt comctl32 comdlg32 shell32 dwmapi uxtheme gdiplus advapi32 ws2_32 iphlpapi)

# Size optimization for MSVC Release only. Keep the existing runtime choice.
if(MSVC)
    target_compile_options(SendToNAS PRIVATE
        "$<$<CONFIG:Release>:/O1;/Os;/Ob1;/GL;/Gy;/Gw>"
    )
    target_link_options(SendToNAS PRIVATE
        "$<$<CONFIG:Release>:/LTCG;/OPT:REF;/OPT:ICF;/INCREMENTAL:NO>"
    )
endif()
