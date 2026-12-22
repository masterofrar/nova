# The Nova package index

`index.json` lists Nova packages by name, so `nova add <name>` and `nova search <words>` can
find them. Packages themselves stay in their own git repositories. The index only maps each
name to a repository.

To list your package:

1. In the package's folder, run `nova publish`. It checks that the package is ready:
   - it's a library (`lib.nv`), and its `nova.toml` has a name, a version and a description
   - it has a git remote and a tag for its version
   - `nova check` and `nova test` pass
2. Add the entry it prints to `packages` in `index.json`, in alphabetical order by name.
3. Open a pull request.

A name is lowercase letters, digits and `_`, starting with a letter, and belongs to the first
package that lists it.
