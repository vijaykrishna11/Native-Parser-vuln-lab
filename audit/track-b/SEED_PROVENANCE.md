# Seed Corpus Provenance

Campaign seeds come from two sources. Upstream files are **not**
committed to this repo; `build.sh` copies them from the pinned
TinyXML2 checkout into `build/track-b/seeds/` (gitignored).

## Upstream seeds (TinyXML2 11.0.0, `resources/`)

License: zlib-style permissive license (see `LICENSE.txt` in the
TinyXML2 repo) — use and redistribution permitted with the notice
retained in that repo. SHA-256 at the pinned commit
`9148bdf719e997d1f474be6bcc7943881046dba1`:

| File | SHA-256 |
|---|---|
| dream.xml | 8713aead899fd314f9fc9667406a7cf87eea630ee76fa4222e42cee4420552de |
| empty.xml | e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 |
| utf8test.xml | 7425037d6eba1b43bb17d86f83a0e0d2a51124aea358f50b254d10df57ece165 |
| utf8testverify.xml | db21c12e41b234c32e4c95cbdce1250b4c265ad18f91f57a2e94305f5beb75ba |
| xmltest-4636783552757760.xml | 88fe6101d8c26bfd27cbeeee9c2d34c390b7f5350ebc0a76952a8ec863c73aaf |
| xmltest-5330.xml | 978a77d067495a3b2b1ce92cd33620165ee461ec4b3726a2354a301b4d40d36d |
| xmltest-5662204197076992.xml | ed965e0578181ba46e0c9bab8ad91efe69a8854c8dc3b132f07ab57ae302b143 |
| xmltest-5720541257269248.xml | 42a3d9c320d990c8e1a564c25a6eef9673deae1a0aad5d61825d877dd1b1fe76 |

The mutator truncates seeds to 8 KiB, so the large `xmltest-*.xml`
files contribute their prefixes.

## Lab-written seeds (`seeds/`, committed)

Written for this lab, MIT like the rest of the repo: `entities.xml`
(entity/character references incl. out-of-range), `types.xml` (typed
getter extremes), `misc.xml` (DOCTYPE/entity/CDATA/comment/PI),
`nested.xml`, `whitespace.xml`.
