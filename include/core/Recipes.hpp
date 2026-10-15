#pragma once
// Recipes (s017, Scott: "I need to be taught the best practices using
// samson -- want to do A, here are the steps") -- the Cheat Sheet's text.
// GTK-free plain data: the info panel shows it (F2), the selftest checks
// that every page link names a real page and every key named is a real
// shortcut.
//
// The steps' small markup (rendered by the panel, checked by the selftest):
//   [Originals|originals]   a link -- the words, then the page it goes to
//   *Copy to Second Home*   a button or menu item, in bold
//   `~/Samson/seal`         a path, in monospace
#include <string>
#include <vector>

namespace samson::core {

struct Recipe {
    std::string              id;      // "let-go"
    std::string              title;   // "Let originals go, safely"
    std::vector<std::string> pages;   // the pages it is shown first on ("originals", "trash")
    std::vector<std::string> steps;   // numbered, in order
    std::string              why;     // one line
};

// Every recipe, in Scott's order (s016 20:44).
const std::vector<Recipe>& recipes();
// The recipes shown first on `page` (in order); the rest follow under "All recipes".
std::vector<const Recipe*> recipes_for(const std::string& page);
// The page names a link may name (the window's pages).
const std::vector<std::string>& recipe_pages();

// The step markup -> Pango markup ("<a href=\"page:originals\">Originals</a>",
// <b>, <tt>); everything else escaped. `bad` gets the first problem, if any
// (an unclosed marker, a link with no page).
std::string recipe_markup(const std::string& text, std::string* bad = nullptr);
// The pages a step links to, in order.
std::vector<std::string> recipe_links(const std::string& text);

}  // namespace samson::core
