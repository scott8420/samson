#pragma once
// InfoView (s013, M9 CP2) -- what a page says about what is picked, for the
// info panel: a big icon, a name, one line, then label / value rows and a
// note. Plain data; each page fills one (`info()`), the Shell shows it.
#include <string>
#include <utility>
#include <vector>

namespace samson {

struct InfoView {
    std::string icon;                                        // symbolic icon name
    std::string title;                                       // "" = nothing picked
    std::string subtitle;
    std::vector<std::pair<std::string, std::string>> rows;   // label, value (plain text)
    std::string note;                                        // a closing line, dimmed
    std::string empty = "Pick something to see what Samson knows of it.";
};

}  // namespace samson
