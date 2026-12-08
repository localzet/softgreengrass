# SOFTGREENGRASS Research License 1.0 (SGG-RL 1.0)

Proposed project license identifier: `LicenseRef-SOFTGREENGRASS-Research-1.0`.
The authoritative English terms are in [LICENSE](../LICENSE). The following
summary is informational, not an additional grant or condition. The license
must be adopted by the relevant rightsholders; this proposed text does not
certify ownership of copyright or patents.

## По-русски

Исходный код доступен для изучения, научных исследований, преподавания,
экспериментов, бенчмарков, независимого криптографического аудита и
модификаций. Разрешены финансируемые исследования и внутренние исследования
коммерческих организаций, если код не используется для реальной эксплуатации.

Можно публиковать независимые результаты, критические замечания,
сведения об уязвимостях и экспериментальные модификации. Разрешения автора
на публикацию результатов не требуется. Распространяемые покрытые лицензией
модификации остаются под SGG-RL 1.0; при распространении бинарников
получателям предоставляется соответствующий исходный код и условия лицензии.
Приватные изменения публиковать не требуется. Независимые реализации,
математические идеи и законные исключения из авторского права не
перелицензируются этим документом.

Использование для защиты реально эксплуатируемых систем, предоставление
операционных сервисов, внедрение в продукт или иной производственный
контур — даже бесплатный — требуют отдельного письменного разрешения.
Оплачиваемые исследования сами по себе не запрещены.

Это лицензия с доступным исходным кодом (source-available), а не открытая
лицензия по определению OSI. Проект экспериментальный; никаких гарантий
безопасности, сертификации или независимого аудита лицензия не даёт.

## Third-party components and release gates

The custom license applies only to original covered project material, not
to independently licensed dependencies, separately licensed articles or
materials whose rights the relevant licensors do not control. Preserve their
own license and attribution requirements. A Cargo.lock or RustSec report is
not a complete third-party license/notice inventory. Before distributing
binary releases, inspect the exact dependency graph on every supported
target, review applicable license alternatives and conditions, and include
all required copyright, license and attribution notices (and source or
other materials when required). Document the rightsholders' adoption of the
license, and obtain legal review of the proposed terms and patent grant.
No public release is authorized by the packaging workflow alone.

Separate permissions: contact the relevant rightsholders through the project
repository. Independent vulnerability researchers are not required to obtain
prior approval to publish findings; normal laws and authorized testing
boundaries still apply. For confidential reports, use an appropriate private
channel rather than a public issue.

References:
- https://opensource.org/osd
- https://doc.rust-lang.org/cargo/reference/manifest.html#the-license-and-license-file-fields

## Automated evidence inventory

The independent license-inventory workflow uses pinned Cargo 1.100.1 and
`cargo metadata --locked` for core, fuzz and HQC. It collects resolved
package identities, declared license expressions and license-file fields,
upstream root license/notice files and LICENSES directory entries as exact
bytes with SHA-256, missing/unsafe-file flags, and lock hashes. Core target
views use Cargo's filter-platform output for the three intended target
triples, from one Linux host. The unfiltered resolved graph is conservative
evidence including development/build dependencies, not a list of linked
binary components. Lock-only optional packages are separately reported.
No license alternatives are automatically selected; all entries remain
pending manual review. A green workflow means evidence collection succeeded,
not legal compatibility or clearance. Source header notices, embedded code,
native/toolchain/runtime components, host-specific build dependencies and
other redistributed materials may need separate review. Do not treat
collected candidate notice files as a complete final NOTICE distribution.

The evidence artifact is tied to the exact source SHA. No third-party
license terms are overwritten by the proposed SGG-RL. A human reviewer must
resolve flagged declarations, select lawful SPDX alternatives where
applicable, identify binary redistribution obligations and approve a
complete notice bundle before public release.

Run locally from the root with Rust 1.100.1 and Python >=3.11:

```sh
python3 verification/test_license_inventory.py
python3 verification/license_inventory.py --out license-evidence
```

### Initial evidence review (2026-12-08)

CI 48139539162 collected 102/106/61 resolved packages (core/fuzz/HQC),
with 101/104/60 third-party package entries and 112 distinct third-party
name/version/source identities across the graphs. The 547 notice hashes
in its downloadable ZIP were independently checked against the bytes.
Initial root-only scan found no candidate notice for hqc-kem 0.1.0-rc.0,
only AUTHORS for r-efi 7.2.0, and only root MIT/Apache texts for
libfuzzer-sys 0.4.13, whose expression additionally requires NCSA.
unicode-ident has a mandatory Unicode-3.0 component. This is not a
finding that upstream packages violate licenses; the collector's first
scan was intentionally limited. The follow-up scans nested registry
source paths for candidate notice filenames, separately flags absence
of candidate license text even when AUTHORS is present, and flags
compound, exception and legacy slash expressions for explicit review.
The revised inventory does not interpret license expressions or assume
that a filename proves sufficiency. Limits fail closed rather than
silently truncating results. Review all source/header/embedded notices,
license alternatives and actual redistribution scope before public release.

First inventory evidence:
https://github.com/localzet/softgreengrass/actions/runs/48139539162

## Candidate notice bundles

Every native candidate archive now includes THIRD-PARTY-NOTICES.json and THIRD-PARTY-NOTICES.txt, generated from the actual locked core graph on its native runner. The JSON preserves exact UTF-8 notice text and per-file byte counts and hashes; the readable text is deterministically rendered from that index. All registry packages in the core lockfile must be covered, including conservative development/build and other-platform entries. Target membership from Cargo metadata is marked separately, not proof of actual binary linkage. Missing license text and compound terms are preserved as review flags, not silently replaced or waived. No fuzz or HQC binary is shipped; their separate inventory remains available for review. The inspector compares both bundle hashes, lockfile package identities, commit, target, every notice hash and the rendered text. It cannot independently certify upstream text authenticity from an untrusted archive; trust the actual build provenance and review source notices. The bundle is explicitly pending_manual_review. This is a technical evidence bundle, not a legally complete release NOTICE: compiler/runtime, embedded source headers, license choices and required additional material still need review. No automatic public release.

The candidate SBOM preserves original license declarations and review status; it does not select license alternatives or resolve missing notice texts. See [SBOM](SBOM.md).
