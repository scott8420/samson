#pragma once
// Profiles -- the archive profiles (archive/Profile.hpp) as an undoable
// store, for the Archive page. GTK-free (the seam). One record per profile:
// Id = its name, Value = the whole Profile, so a step's two pictures are two
// whole profiles and undo can never half-restore one.
//
// put() WRITES THROUGH to disk -- ~/.config/samson/archives/<name>.json is
// written, or removed for a delete -- so the files always say what the
// window says, and undoing a delete brings the file back. A disk error never
// throws through the journal (that would leave it mid-step): the record keeps
// its new value, and last_error() says what could not be written.
//
// What a RUN does (create an archive, restore) is not in the journal: it only
// ever makes new folders, as the Files page's runs only make new files.

#include "archive/Profile.hpp"
#include "core/Undo.hpp"

#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace samson::core {

class Profiles {
public:
    using Id    = std::string;
    using Value = archive::Profile;

    explicit Profiles(std::filesystem::path dir = archive::Profile::dir()) : m_dir(std::move(dir)) {}

    // Read every <name>.json in the folder. Not a step: it is what is on
    // disk. Files that do not parse are listed in load_errors().
    void load();
    const std::vector<std::string>& load_errors() const { return m_load_errors; }

    std::optional<Value> get(const Id& id) const;
    void put(const Id& id, const std::optional<Value>& v);

    std::vector<Id> ids() const;                       // by name
    std::filesystem::path file_of(const Id& id) const { return m_dir / (id + ".json"); }
    const std::filesystem::path& dir() const { return m_dir; }
    const std::string& last_error() const { return m_error; }

    void set_door(std::function<bool()> open) { m_door = std::move(open); }
    int  strays() const { return m_strays; }
    void set_on_change(std::function<void()> f) { m_changed = std::move(f); }

private:
    std::filesystem::path       m_dir;
    std::map<Id, Value>         m_items;
    std::vector<std::string>    m_load_errors;
    std::string                 m_error;
    int                         m_strays = 0;
    std::function<bool()>       m_door;
    std::function<void()>       m_changed;
};

using ProfilesJournal = Journal<Profiles>;

namespace profiles {

// A profile name becomes a file name and the archive's name
// ("yearly-2026-10-12"): letters, digits, '-', '_' and '.', not starting with
// '.', at most 64. "" if fine, else why not.
std::string name_problem(const std::string& name);

// Verbs -- the only writers. Each is one step; a refusal or a no-change is
// no step and returns false. Labels are what Undo says.
bool create(ProfilesJournal& j, Profiles& p, const std::string& name, const std::filesystem::path& outbox);
bool remove(ProfilesJournal& j, Profiles& p, const std::string& name);
bool add_sources(ProfilesJournal& j, Profiles& p, const std::string& name, const std::vector<std::filesystem::path>& dirs);
bool remove_sources(ProfilesJournal& j, Profiles& p, const std::string& name, const std::vector<std::filesystem::path>& dirs);
bool add_exclude(ProfilesJournal& j, Profiles& p, const std::string& name, const std::string& pattern);
bool remove_excludes(ProfilesJournal& j, Profiles& p, const std::string& name, const std::vector<std::string>& patterns);
bool set_outbox(ProfilesJournal& j, Profiles& p, const std::string& name, const std::filesystem::path& outbox);
bool set_part_size(ProfilesJournal& j, Profiles& p, const std::string& name, std::uint64_t bytes);

// The part sizes the window offers.
const std::vector<std::uint64_t>& part_sizes();

// The verb table the selftest gate walks: add a verb, add a row. Each row
// changes the profile named `first`.
struct Verb {
    std::string name;
    std::function<void(ProfilesJournal&, Profiles&, const std::string& first)> run;
};
const std::vector<Verb>& verbs();

}  // namespace profiles
}  // namespace samson::core
