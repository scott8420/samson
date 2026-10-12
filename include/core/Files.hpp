#pragma once
// Files -- the Seal / Open list: what Scott dropped or added, in order.
// GTK-free (the seam). Every user change to the list goes through the
// journal (core/Undo.hpp): add, remove, clear are steps; Ctrl+Z puts them
// back. What a RUN does to the disk is not in the journal -- a run only
// ever creates new files (never edits or deletes an original), so there is
// nothing destructive to take back. A row's run state lives beside the
// store (Shell), not in it, for the same reason.

#include "core/Undo.hpp"

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace samson::core {

struct FileItem {
    std::string path;
    double      pos = 0;     // place in the list
    bool operator==(const FileItem&) const = default;
};

class Files {
public:
    using Id    = std::string;
    using Value = FileItem;

    std::optional<FileItem> get(const Id& id) const;
    void put(const Id& id, const std::optional<FileItem>& v);

    std::vector<Id> ids() const;                     // list order
    std::size_t     count() const { return m_items.size(); }
    Id              fresh_id();                      // "f1", "f2", ... never reused
    double          pos_end() const;
    bool            has_path(const std::string& p) const;

    // The one-door guard (as Stones): a put outside the journal is a stray.
    void set_door(std::function<bool()> open) { m_door = std::move(open); }
    int  strays() const { return m_strays; }
    void set_on_change(std::function<void()> f) { m_changed = std::move(f); }

private:
    std::map<Id, FileItem> m_items;
    int                    m_next = 1;
    int                    m_strays = 0;
    std::function<bool()>  m_door;
    std::function<void()>  m_changed;
};

using FilesJournal = Journal<Files>;

namespace files {

enum class Kind { Seal, Open };
Kind kind_of(const std::string& path);              // "*.smsn" -> Open, else Seal

// Folders become the regular files inside them (sorted, recursive);
// symlinks, sockets and in-flight `*.part` files are left out.
std::vector<std::string> expand(const std::vector<std::string>& paths);

// Verbs -- the only writers. Labels are what Undo says.
std::vector<Files::Id> add(FilesJournal& j, Files& f, const std::vector<std::string>& paths);  // skips paths already listed
bool remove(FilesJournal& j, Files& f, const std::vector<Files::Id>& ids);
bool clear(FilesJournal& j, Files& f);

// The verb table the selftest gate walks: add a verb, add a row.
struct Verb {
    std::string name;
    std::function<void(FilesJournal&, Files&, const Files::Id& first)> run;
};
const std::vector<Verb>& verbs();

}  // namespace files
}  // namespace samson::core
