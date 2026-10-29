cmake_minimum_required(VERSION 3.20)
project(samson VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(GTKMM REQUIRED gtkmm-4.0)
find_package(spdlog REQUIRED)
find_package(Threads REQUIRED)

# ── samson_core -- the GTK-free core (the model side of the one real seam) ──────
# No gtkmm on this library's link line, BY DESIGN: a stray UI include under
# core/ fails to compile, so the seam is enforced by the build graph and the
# core stays headless-testable. (docs/two-layer-seam.md.)
add_library(samson_core STATIC
    src/core/Recents.cpp
    src/core/TextMap.cpp
    # The SHORTCUT-REGISTRY paradigm: one list, two consumers (App wires accels
    # from it, ShortcutsDialog renders from it) so a key and its advertised row
    # can't drift. GTK-free, so it lives in core and the selftest guards it
    # headless -- a pure test proves no two chords collide.
    src/core/Shortcuts.cpp
    src/core/Recipes.cpp     # s017: the Cheat Sheet's text
    # The UNDO paradigm (s046): core/Undo.hpp is the journal (header-only, a
    # template over the app's store); Stones is the demo model + its verbs +
    # the verb table the selftest gate walks. docs/undo.md.
    src/core/Stones.cpp
    # s005: the Seal / Open list -- journaled like the stones.
    src/core/Files.cpp
    # s005: seal / open runs on a worker thread, reported by events.
    src/core/Runner.cpp
    # s006: the archive profiles, journaled; put() writes through to disk.
    src/core/Profiles.cpp
    # s007: the containers list, journaled; put() writes through to disk.
    src/core/Boxes.cpp
    src/core/Ring.cpp
)
target_include_directories(samson_core PUBLIC include)
# s005: the Runner seals / opens, so the core sits on the vault (still GTK-free;
# CMake resolves samson_archive though it is defined further down).
target_link_libraries(samson_core PUBLIC samson_archive samson_container samson_catalog Threads::Threads)
# Vendored nlohmann/json (header-only, MIT), PRIVATE -- an implementation detail
# of the pump, no consumer inherits the include (CANON: surprise-free build).
target_include_directories(samson_core PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

# ── samson_prefs (s014, M10 CP2) -- the one settings file ──────────────────────
# GTK-free, OpenSSL-free: ~/.config/samson/settings.json, read by the window,
# samsond, samson-cli (and so the right-click scripts and the GNOME tile).
add_library(samson_prefs STATIC src/prefs/Settings.cpp)
target_include_directories(samson_prefs PUBLIC include)
target_include_directories(samson_prefs PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
target_compile_options(samson_prefs PRIVATE -Wall -Wextra)

# ── samson_vault -- the crypto library (M1) ────────────────────────────────────
# GTK-free AND spdlog-free: OpenSSL 3 is its only dependency, so the CLI and the
# daemon can link it without dragging GTK in. docs/FORMAT.md is its spec.
find_package(OpenSSL 3.0 REQUIRED)
add_library(samson_vault STATIC
    src/vault/Bytes.cpp
    src/vault/Error.cpp
    src/vault/Crypto.cpp
    src/vault/Keys.cpp
    src/vault/Format.cpp
    src/vault/Seal.cpp
    src/vault/Recovery.cpp
    src/vault/Keyring.cpp
    # The YubiKey via PKCS#11 (libykcs11, dlopen'd -- no link-time dep).
    src/vault/Pkcs11.cpp
    # The YubiKey's PIV applet via libykpiv (dlopen'd too) -- the Keys guide (s008).
    src/vault/Piv.cpp
    # s020 (M15 CP4): the YubiKeys as security keys -- libfido2, dlopen'd too.
    src/vault/Fido.cpp
)
target_include_directories(samson_vault PUBLIC include)
target_include_directories(samson_vault PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)  # json.hpp, pkcs11.h
target_link_libraries(samson_vault PUBLIC OpenSSL::Crypto ${CMAKE_DL_LIBS})
target_compile_options(samson_vault PRIVATE -Wall -Wextra)

# Vault selftest: KATs, round trips, tamper cases, fail-closed files, and the
# committed vectors (opened, never regenerated).
# A pretend libykpiv for the Keys-guide tests (s008): SAMSON_YKPIV points
# Samson at it, SAMSON_FAKE_YK at its state file. Never installed.
add_library(fake_ykpiv SHARED tests/fake_ykpiv.cpp)
target_include_directories(fake_ykpiv PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
target_link_libraries(fake_ykpiv PRIVATE OpenSSL::Crypto)
# s020: a pretend libfido2 (SAMSON_FIDO2 -> it, FAKE_FIDO2_STATE -> its keys).
add_library(fake_fido2 SHARED tests/fake_fido2.cpp)
target_include_directories(fake_fido2 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

add_executable(samson_vault_selftest tests/vault_selftest.cpp)
target_link_libraries(samson_vault_selftest PRIVATE samson_vault)
target_include_directories(samson_vault_selftest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
target_compile_definitions(samson_vault_selftest PRIVATE
    SAMSON_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors")

# ── samson_archive -- the yearly archive (M3) ──────────────────────────────────
# GTK-free. tar (pax) + zstd via libarchive, sealed by samson_vault, split
# into parts. Kept out of samson_vault so the vault stays OpenSSL-only.
pkg_check_modules(LIBARCHIVE REQUIRED libarchive>=3.6)
add_library(samson_archive STATIC
    src/archive/Profile.cpp
    src/archive/Parts.cpp
    src/archive/Archive.cpp
)
target_include_directories(samson_archive PUBLIC include ${LIBARCHIVE_INCLUDE_DIRS})
target_include_directories(samson_archive PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)
target_link_libraries(samson_archive PUBLIC samson_vault ${LIBARCHIVE_LINK_LIBRARIES})
target_compile_options(samson_archive PRIVATE -Wall -Wextra)

add_executable(samson_archive_selftest tests/archive_selftest.cpp)
target_link_libraries(samson_archive_selftest PRIVATE samson_archive)
target_include_directories(samson_archive_selftest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

# ── samson_container -- LUKS2 containers (M5, s007) ───────────────────────────
# GTK-free. libcryptsetup on the file (create / token / grow -- no root), and
# udisks over the system bus through gio (GDBus; glib, not GTK) to attach,
# unlock, format and mount. The container key is sealed by samson_vault into
# the LUKS2 header. Fedora: cryptsetup-devel. docs/FORMAT.md "Containers".
pkg_check_modules(CRYPTSETUP REQUIRED libcryptsetup>=2.4)
pkg_check_modules(GIO REQUIRED gio-2.0 gio-unix-2.0)
add_library(samson_container STATIC
    src/container/Luks.cpp
    src/container/Udisks.cpp
    src/container/List.cpp
)
target_include_directories(samson_container PUBLIC include)
target_include_directories(samson_container PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party
    ${CRYPTSETUP_INCLUDE_DIRS} ${GIO_INCLUDE_DIRS})
target_link_libraries(samson_container PUBLIC samson_vault ${CRYPTSETUP_LINK_LIBRARIES} ${GIO_LINK_LIBRARIES})
target_compile_options(samson_container PRIVATE -Wall -Wextra)

add_executable(samson_container_selftest tests/container_selftest.cpp)
target_link_libraries(samson_container_selftest PRIVATE samson_container)
target_include_directories(samson_container_selftest PRIVATE ${CRYPTSETUP_INCLUDE_DIRS})

# ── samson_hot + samsond (M6, s009) -- the hot folder ──────────────────────────
# GTK-free: seal + prove into ~/Samson/sealed, original to seal-done. samsond
# is the systemd --user service; gio only for the desktop notification.
add_library(samson_hot STATIC src/hot/Hot.cpp)
target_include_directories(samson_hot PUBLIC include)
target_link_libraries(samson_hot PUBLIC samson_archive samson_catalog samson_prefs)
target_compile_options(samson_hot PRIVATE -Wall -Wextra)

# ── samson_catalog (M8, s012) -- what was sealed, where, and what is inside ────
# GTK-free. SQLite only in RAM (sqlite3_deserialize / serialize), sealed to
# disk by samson_vault; the lease key in GNOME Keyring through libsecret.
# Fedora: sqlite-devel libsecret-devel. docs/FORMAT.md "Catalog".
pkg_check_modules(SQLITE REQUIRED sqlite3>=3.36)
pkg_check_modules(LIBSECRET REQUIRED libsecret-1)
add_library(samson_catalog STATIC
    src/catalog/Catalog.cpp
    src/catalog/Lease.cpp
    src/catalog/Record.cpp
    src/catalog/Health.cpp
    src/catalog/KeyPin.cpp     # s018: keyring integrity (the pin, the device check)
)
target_include_directories(samson_catalog PUBLIC include)
target_include_directories(samson_catalog PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party
    ${SQLITE_INCLUDE_DIRS} ${LIBSECRET_INCLUDE_DIRS})
target_link_libraries(samson_catalog PUBLIC samson_archive samson_prefs ${SQLITE_LINK_LIBRARIES} ${LIBSECRET_LINK_LIBRARIES})
target_compile_options(samson_catalog PRIVATE -Wall -Wextra)

add_executable(samson_catalog_selftest tests/catalog_selftest.cpp)
target_link_libraries(samson_catalog_selftest PRIVATE samson_catalog)

# ── samson_passwords (M15, s020) -- logins, sealed like the catalog ───────────
# s020 CP3: the 2fa.directory snapshot, built in as a C++ string (the CLI has no gresource).
set(SAMSON_2FA_JSON "${CMAKE_CURRENT_SOURCE_DIR}/resources/data/2fa-directory.json")
set(SAMSON_2FA_CPP  "${CMAKE_CURRENT_BINARY_DIR}/directory-data.cpp")
add_custom_command(OUTPUT ${SAMSON_2FA_CPP}
    COMMAND ${CMAKE_COMMAND} -DIN=${SAMSON_2FA_JSON} -DOUT=${SAMSON_2FA_CPP}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-directory.cmake
    DEPENDS ${SAMSON_2FA_JSON} ${CMAKE_CURRENT_SOURCE_DIR}/tools/embed-directory.cmake
    COMMENT "Embedding the 2fa.directory snapshot")
add_library(samson_passwords STATIC src/passwords/Vault.cpp src/passwords/Extras.cpp src/passwords/Logins.cpp
    src/passwords/Directory.cpp ${SAMSON_2FA_CPP})
target_include_directories(samson_passwords PUBLIC include)
target_include_directories(samson_passwords PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party
                                                  ${SQLITE_INCLUDE_DIRS} ${LIBSECRET_INCLUDE_DIRS})
target_link_libraries(samson_passwords PUBLIC samson_vault ${SQLITE_LINK_LIBRARIES} ${LIBSECRET_LINK_LIBRARIES})
target_compile_options(samson_passwords PRIVATE -Wall -Wextra)

add_executable(samson_passwords_selftest tests/passwords_selftest.cpp)
target_link_libraries(samson_passwords_selftest PRIVATE samson_passwords)

# ── samson_originals (M10, s014) -- removing originals, the second home ─────────
# GTK-free; gio for the Trash only (g_file_trash -- never a delete).
add_library(samson_originals STATIC src/originals/Originals.cpp src/originals/Place.cpp src/originals/Reset.cpp)
target_include_directories(samson_originals PUBLIC include)
target_include_directories(samson_originals PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party ${GIO_INCLUDE_DIRS})
target_link_libraries(samson_originals PUBLIC samson_hot samson_catalog samson_container ${GIO_LINK_LIBRARIES})
target_compile_options(samson_originals PRIVATE -Wall -Wextra)

add_executable(samson_originals_selftest tests/originals_selftest.cpp)
target_link_libraries(samson_originals_selftest PRIVATE samson_originals)

# s011 (M7): daemon/Bus.cpp -- the GNOME tile's D-Bus face (status, Lock).
add_executable(samsond daemon/samsond.cpp daemon/Bus.cpp)
target_include_directories(samsond PRIVATE ${GIO_INCLUDE_DIRS})
target_link_libraries(samsond PRIVATE samson_hot samson_container samson_catalog samson_originals samson_passwords ${GIO_LINK_LIBRARIES})
target_compile_options(samsond PRIVATE -Wall -Wextra)

# samson-cli -- every feature without the GUI; the recovery path of last resort.
# s020 (M15 CP5): Brave's way in -- a native messaging host, read-only, under the lease.
add_executable(samson-host host/samson-host.cpp)
target_include_directories(samson-host PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party ${GIO_INCLUDE_DIRS})
target_link_libraries(samson-host PRIVATE samson_passwords ${GIO_LINK_LIBRARIES})
target_compile_options(samson-host PRIVATE -Wall -Wextra)

add_executable(samson-cli cli/main.cpp)
target_link_libraries(samson-cli PRIVATE samson_archive samson_container samson_hot samson_catalog samson_originals samson_passwords)
target_compile_options(samson-cli PRIVATE -Wall -Wextra)

# One-shot vector writer (refuses if vectors exist). Not part of the app.
add_executable(samson_vectorgen tests/vectorgen.cpp)
target_link_libraries(samson_vectorgen PRIVATE samson_vault)
target_include_directories(samson_vectorgen PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/third_party)

# ── Headless selftest -- exercises the core with no display ────────────────────
add_executable(samson_selftest src/selftest.cpp)
target_link_libraries(samson_selftest PRIVATE samson_core)

# ── App resources (gresource) -- the RESOURCE-PIPELINE paradigm ────────────────
# glib-compile-resources embeds resources/samson.gresource.xml into a C source;
# App::on_activate registers it and points the icon theme at the bundle so
# set_icon_name("samson-logo-symbolic") resolves out of the binary. The generated
# .c compiles as C (project enables C above) so samson_resources_get_resource()
# has C linkage, matching the extern "C" prototype in App.cpp. Adding an icon:
# drop the .svg in resources/icons/scalable/apps/, list it in the .xml, rebuild.
# (docs/resources-and-dialog-lifetime.md)
find_program(GLIB_COMPILE_RESOURCES glib-compile-resources REQUIRED)
set(SAMSON_GRESOURCE_XML "${CMAKE_CURRENT_SOURCE_DIR}/resources/samson.gresource.xml")
set(SAMSON_RESOURCES_C   "${CMAKE_CURRENT_BINARY_DIR}/samson-resources.c")
file(GLOB SAMSON_RESOURCE_FILES
     "${CMAKE_CURRENT_SOURCE_DIR}/resources/icons/scalable/apps/*.svg")
add_custom_command(
    OUTPUT  "${SAMSON_RESOURCES_C}"
    COMMAND "${GLIB_COMPILE_RESOURCES}"
            --target "${SAMSON_RESOURCES_C}"
            --generate-source
            --c-name samson_resources
            samson.gresource.xml
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/resources"
    DEPENDS "${SAMSON_GRESOURCE_XML}" ${SAMSON_RESOURCE_FILES}
    COMMENT "Compiling gresource bundle (samson-resources.c)"
    VERBATIM)

# ── samson -- the GTK app ───────────────────────────────────────────────────────
# The Shell is a SPLIT CLASS across TUs by category (see the index in
# include/Shell.hpp); all parts compile into the one samson::Shell.
add_executable(samson
    ${SAMSON_RESOURCES_C}
    src/main.cpp
    src/App.cpp
    # s006: the Archive page (profiles + Create), its own class beside Shell.
    src/ArchivePage.cpp
    src/widgets_status.cpp
    # s006: Check & Restore -- the finished archives, and the listing window.
    src/RestorePage.cpp
    src/CatalogPage.cpp
    src/PasswordsPage.cpp      # s020 (M15 CP2): Passwords
    src/FidoPanel.cpp          # s020 (M15 CP4): the Keys page's FIDO2 section
    src/HealthPage.cpp
    src/TrashPage.cpp
    src/OriginalsPage.cpp
    # s007: Containers (M5) -- LUKS2 disks in a file, opened with the YubiKey.
    src/ContainersPage.cpp
    src/BrowseWindow.cpp
    # Follows the desktop's light/dark preference (GTK4 will not do it for us
    # and we do not link libadwaita). Needs no new dependency: the D-Bus and
    # GSettings calls are GIO, which gtkmm-4.0 already brings in.
    src/Appearance.cpp
    # s013 (M9): the stylesheet, the sidebar, the panels.
    src/Theme.cpp
    src/Sidebar.cpp
    src/Panels.cpp
    src/Shell.cpp
    src/Shell_zones.cpp
    src/Shell_bindings.cpp
    src/Shell_handlers.cpp
    src/Shell_helpers.cpp
    src/Shell_frame.cpp
    src/AboutWindow.cpp
    src/ShortcutsDialog.cpp
    # s014 (M10 CP2): Preferences -- paths, sealing, containers, catalog, look.
    src/PreferencesWindow.cpp
    src/SecretDialog.cpp
    src/StartOverWindow.cpp
    # s008: the Keys page in the window -- paper key, help.
    src/PaperKeyDialog.cpp
    src/KeysHelp.cpp
    src/KeyGuide.cpp
    # s011 (M7): Drop to Seal -- the window the GNOME tile opens.
    src/DropWindow.cpp
    src/Registry.cpp
    src/Log.cpp
)
target_include_directories(samson PRIVATE include ${GTKMM_INCLUDE_DIRS})
target_link_libraries(samson     PRIVATE ${GTKMM_LIBRARIES} samson_core samson_hot samson_originals samson_passwords spdlog::spdlog)
target_link_directories(samson   PRIVATE ${GTKMM_LIBRARY_DIRS})
target_compile_options(samson    PRIVATE ${GTKMM_CFLAGS_OTHER})
