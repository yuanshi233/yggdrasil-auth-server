add_rules("mode.debug", "mode.release")

add_requires("cpp-httplib v0.11.4", "nlohmann_json", "openssl") 

set_config("compile_commands", true)

target("yggdrasil-auth-server")
    set_kind("binary")
    add_files("src/**.cpp")
    add_includedirs("include")
    add_packages("cpp-httplib", "nlohmann_json", "openssl")
    set_languages("c++17")
    add_defines("CPPHTTPLIB_OPENSSL_SUPPORT")
    
    if is_plat("windows") then
        add_cxflags("/utf-8")
    elseif is_plat("linux") then
        add_syslinks("pthread")
    end