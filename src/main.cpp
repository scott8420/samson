#include "catalog/KeyPin.hpp"
#include "App.hpp"

// Thin bootstrap (CANON). Everything real is in App / Shell / the core.
int main(int argc, char** argv) {
    samson::keypin::install();   // s018: every keyring read is pinned / checked, every seal guarded
    return samson::App::create()->run(argc, argv);
}
