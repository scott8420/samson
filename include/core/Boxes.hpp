#pragma once
// Boxes -- the containers list (container::List, ~/.config/samson/
// containers.json) as an undoable store, for the Containers page. GTK-free.
// Id = the container file's path, Value = its place in the list (and whether
// it is THE default -- s011, the tile's switch opens it), so undoing a Remove
// puts the row back where it was, star and all.
//
// put() WRITES THROUGH to disk, as Profiles does; a disk error never throws
// through the journal -- last_error() says what could not be written.
//
// Only the LIST is journaled. Creating, opening, locking or growing a
// container is a run on a real file (a new file, a mount), like making an
// archive -- not a step. Removing from the list never touches the file.

#include "container/Container.hpp"
#include "core/Undo.hpp"

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace samson::core {

class Boxes {
public:
    using Id = std::string;
    struct Value {
        std::size_t order = 0;
        bool is_default = false;
        bool operator==(const Value& o) const { return order == o.order && is_default == o.is_default; }
    };

    explicit Boxes(std::filesystem::path file = container::List::default_path()) : m_file(std::move(file)) {}

    void load();                                        // not a step: what is on disk
    const std::string& load_error() const { return m_load_error; }

    std::optional<Value> get(const Id& id) const;
    void put(const Id& id, const std::optional<Value>& v);

    std::vector<Id> ids() const;                        // in list order
    Id default_id() const;                              // "" when none
    std::vector<Id> snapshot() const;                   // ids, the default marked "*" (tests)
    const std::string& last_error() const { return m_error; }

    void set_door(std::function<bool()> open) { m_door = std::move(open); }
    int  strays() const { return m_strays; }

private:
    void save();
    std::filesystem::path   m_file;
    container::List         m_list;
    std::string             m_load_error, m_error;
    int                     m_strays = 0;
    std::function<bool()>   m_door;
};

using BoxesJournal = Journal<Boxes>;

namespace boxes {
// Verbs -- the only writers. A no-change is no step and returns false.
bool add(BoxesJournal& j, Boxes& b, const std::filesystem::path& file);
bool remove(BoxesJournal& j, Boxes& b, const std::string& id);
// Makes `id` the default container (the old one loses it, in the same step);
// on the default already, clears it. Unlisted: no step.
bool toggle_default(BoxesJournal& j, Boxes& b, const std::string& id);

struct Verb {
    std::string name;
    std::function<void(BoxesJournal&, Boxes&, const std::string& first)> run;
};
const std::vector<Verb>& verbs();
}  // namespace boxes

}  // namespace samson::core
