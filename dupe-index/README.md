# dupe-index

Index of every skill in the old repo (`Jesseliverse01/bug-bounty-skills`),
so a candidate skill can be checked for duplicates before it lands here.
Built from paths and names only, plus the one-line descriptions in the old
repo's `INDEX.md`. Skill bodies are never downloaded.

## Rebuild

Needs the `gh` CLI, authenticated (`gh auth status`). Two API requests
total: the recursive git tree, and `INDEX.md` via the contents API.

```sh
python3 dupe-index/build_index.py
```

Writes `dupe-index/index.json`: a sorted array of
`{name, path, group, keywords, description}` entries, one per `SKILL.md`
in the old repo. The build prints how many entries got a description.

## Query

```sh
python3 dupe-index/query.py xss
python3 dupe-index/query.py smart contract
```

Every keyword must match, case-insensitive substring, against name, path,
group, keywords, or description. Prints `name<TAB>path` per hit and a
`<n> matches` summary. No hits prints `0 matches` and still exits 0.

## Limits, honestly

- This is a name/path index, not full text. A skill whose body covers a
  topic its name and one-line description never mention will not show up.
  Example from the first build (2026-12-27): `query.py oracle` returns a
  single hit, an Oracle-database PAM skill, because no old skill carries
  "oracle" in its name or truncated description.
- Descriptions come from the old `INDEX.md` and are truncated there
  (about 100 characters). In that first build, 945 entries total, 865
  with a description, 80 without: 77 whose INDEX line was a leftover
  YAML marker (`>` / `>-`) instead of text, and 3 newer `curated/` skills
  the old INDEX had not caught up with.
- Matching is plain substring AND. No stemming, no synonyms, so `idor`
  will not find a skill that only says "broken object level
  authorization" unless its description also says IDOR.
- It is a snapshot. Rebuild after the old repo changes; nothing here
  updates itself.
- Two old skills sit at `skills/<name>/SKILL.md` with no group folder
  (`osmedeus-expert`, `shannon`). Their group is recorded as the skill
  name itself, matching how the old INDEX lists them.
