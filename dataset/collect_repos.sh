#!/bin/bash
# Download only the .github folder of each repository in repos_list.txt.
# Usage: bash dataset/collect_repos.sh [list_file] [target_folder]
# Needs git and internet access. The clones are large, so they are not kept in this project.
list="${1:-$(dirname "$0")/repos_list.txt}"
target="${2:-$(dirname "$0")/repos}"
mkdir -p "$target"
while read -r r; do
  [ -z "$r" ] && continue
  d="$target/${r//\//__}"
  [ -d "$d" ] && continue
  timeout 90 git clone -q --depth 1 --filter=blob:none --sparse "https://github.com/$r.git" "$d" >/dev/null 2>&1 \
    && (cd "$d" && git sparse-checkout set .github >/dev/null 2>&1) \
    || { rm -rf "$d"; echo "skipped $r"; }
done < "$list"
echo "Done. Repositories in $target: $(ls "$target" | wc -l)"
