# pefile

[![PyPI version](https://badge.fury.io/py/pefile.svg)](https://badge.fury.io/py/pefile)
![pefile test](https://github.com/erocarrera/pefile/actions/workflows/tests.yaml/badge.svg)
![Coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/erocarrera/2150adbc4ea8c61e381fdb9da0943723/raw/covbadge.json)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/erocarrera/pefile/badge)](https://scorecard.dev/viewer/?uri=github.com/erocarrera/pefile)
[![Contributors](https://img.shields.io/github/contributors/erocarrera/pefile)](https://github.com/erocarrera/pefile/graphs/contributors)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Downloads](https://static.pepy.tech/badge/pefile/month)](https://pepy.tech/project/pefile)
[![Downloads](https://static.pepy.tech/badge/pefile)](https://pepy.tech/project/pefile)


_pefile_ is a multi-platform Python module to parse and work with [Portable Executable (PE) files](https://en.wikipedia.org/wiki/Portable_Executable). Most of the information contained in the PE file headers is accessible, as well as all the sections' details and data.

The structures defined in the Windows header files will be accessible as attributes in the PE instance. The naming of fields/attributes will try to adhere to the naming scheme in those headers. Only shortcuts added for convenience will depart from that convention.

_pefile_ requires some basic understanding of the layout of a PE file — with it, it is possible to explore nearly every single feature of the PE file format.

### Installation

To install pefile through pip:

`pip3 install pefile`

### source checkout

this repository contains a large compressed test corpus, and its git history retains older versions of that corpus. a full clone can therefore be much larger than the library itself. use the pip installation above if you only need the library.

to work on the source without downloading the test corpus or its history:

```sh
git clone --depth 1 --filter=blob:none --sparse https://github.com/erocarrera/pefile.git
cd pefile
git sparse-checkout set ordlookup
```

this checks out the library and its ordinal lookup tables. to include the tests, run `git sparse-checkout set ordlookup tests`; this also downloads the large test corpus. `--depth 1` omits older history, and filtered clones fetch additional file contents when needed.

## Features

Some of the tasks that pefile makes possible are:

* Inspecting headers
* Analyzing of sections' data
* Retrieving embedded data
* [Reading strings from the resources](https://github.com/erocarrera/pefile/blob/wiki/ReadingResourceStrings.md)
* Warnings for suspicious and malformed values
* Basic modifying of PEs, like [writing to some fields](https://github.com/erocarrera/pefile/blob/wiki/UsageExamples.md#reading-and-writing-standard-header-members) and [other parts](https://github.com/erocarrera/pefile/blob/wiki/ModifyingPEImageData.md) of the PE
  * This functionality won't rearrange PE file structures to make room for new fields, so use it with care.
  * Overwriting fields should mostly be safe.
* Packer detection with [PEiD’s signatures](https://github.com/erocarrera/pefile/blob/wiki/PEiDSignatures.md)
* [PEiD signature](https://github.com/erocarrera/pefile/blob/wiki/PEiDSignatures.md) generation

Please, refer to [Usage Examples](https://github.com/erocarrera/pefile/blob/wiki/UsageExamples.md#introduction) for some code snippets that demonstrate how to use _pefile_.

Here are a few examples of what a dump produced with _pefile_ looks like for different types of files:

* [a packed file](https://github.com/erocarrera/pefile/blob/wiki/FullDump0x90.md)
* [kernel32.dll](https://github.com/erocarrera/pefile/blob/wiki/FullDumpKernel32.md)
* [TinyPE](https://github.com/erocarrera/pefile/blob/wiki/FullDumpTinyPE.md)

To work with authenticated binaries, including **Authenticode signatures**, please check the project [verify-sigs](https://code.google.com/archive/p/verify-sigs/).

_pefile_ runs in several pipelines scanning hundreds of thousands of new PE files every day, and, while not perfect, it has grown to be pretty robust over time. That being said, small glitches are found now and then. If you bump into a PE that does not appear to be processed correctly, do report it, please! It will help make pefile a tiny bit more powerful.

## Dependencies

_pefile_ is self-contained. The module has no dependencies; it is endianness independent; and it works on Windows, macOS, and Linux.

## Running tests

The test runner lives in `tests/pefile_test.py`. Its PE samples and expected
dumps come from the separate [pefile-tests](https://github.com/erocarrera/pefile-tests)
repository. Clone that repository into `pefile-tests/` at the root of this
checkout, then run:

```shell
python -m pip install -e ".[dev]"
python -m pytest tests
```

CI checks out the corpus in the same location and runs this test module through
tox. The corpus remains in its own repository so binary samples and expected
dumps can be updated independently.

## Projects and products using _pefile_

  * Didier Stevens' [pecheck](https://blog.didierstevens.com/2018/06/12/update-pecheck-py-version-0-7-3/), a tool for displaying PE file info, handles PEiD files better then _pefile_ does.
  * [MAEC](https://maecproject.github.io/), a standardized language for encoding and communicating high-fidelity information about malware based upon attributes such as behaviors, artifacts, and attack patterns. MAEC [converts](https://github.com/MAECProject/pefile-to-maec) _pefile_'s output into their XML format.
  * [Qiew](https://github.com/mtivadar/qiew), a Hex/File format viewer.
  * [VirusTotal](https://www.virustotal.com/)
  * [bbfreeze](https://pypi.org/project/bbfreeze/)
  * **pyemu**: [download](https://www.openrce.org/repositories/browse/codypierce), [GitHub](https://github.com/codypierce/pyemu), [whitepaper](https://www.blackhat.com/presentations/bh-usa-07/Pierce/Whitepaper/bh-usa-07-pierce-WP.pdf)
  * [Immunity Debugger 1.1](https://www.openrce.org/blog/view/882/Immunity_Debugger_v1.1_Release)
  * [Cuckoo](https://github.com/cuckoosandbox/cuckoo)
  * [CAPE](https://github.com/kevoreilly/CAPEv2)
  * [MultiScanner](https://github.com/mitre/multiscanner)
  * [PE Tree](https://github.com/blackberry/pe_tree)
  * [icoextract](https://github.com/jlu5/icoextract)

## Icon resource merging (`icon_merge`)

The sibling module `icon_merge.py` combines selected `RT_GROUP_ICON` resources
(and every `RT_ICON` they reference, resolved in the **exact** source language)
from one or more numeric-id x86 PE32 resource DLLs into a single standalone
resource DLL.  The output contains only the selected groups and the images they
need; byte-identical images are stored once and shared between groups (this is
what makes an 8-group / 128+32 px acceptance bundle fit in a 160 KiB budget).
The writer emits canonical resource offsets that both `pefile` and the Windows
resource layout accept; the generated DLL is re-parsed and byte-compared before
it is atomically published.

```python
from icon_merge import IconGroupSelection, merge_icon_groups

selections = [
    # source DLL, source RT_GROUP_ICON id, Windows LCID, target RT_GROUP_ICON id
    IconGroupSelection("region_a.dll", 7, 0x0409, 100),
    IconGroupSelection("region_b.dll", 3, 0x0409, 101),
    # the same target group id may carry several language versions:
    IconGroupSelection("region_a.dll", 7, 0x0804, 100),
]
result = merge_icon_groups("merged_icons.dll", selections)
print(result.file_size, result.icon_resource_count)
```

Selections also accept dicts (`source`/`source_path`/`source_dll`,
`source_group_id`/`group_id`, `language`/`lang`/`lcid`,
`target_group_id`/`target_id`) and `(source, source_group_id, language,
target_group_id)` tuples; at most 32 selections are allowed and each
`(target_group_id, language)` pair must be unique.  The same API is available
as `iconmerge.merge_icon_groups`, `icon_resources.merge_icon_groups`,
`icon_merger.merge_icon_groups`, `pefile.merge_icon_groups`, and through the
fluent `IconMerger` class.  A JSON spec can be driven from the CLI:
`python -m icon_merge spec.json`.

Every failure raises `IconMergeError` with a stable `code` and context
attributes (`source_path`, `selection_index`, `source_group_id`, `language`,
`icon_id`, `location`).  Distinguishable codes include:

| code | condition |
| --- | --- |
| `bad_pe_magic` | missing/incorrect `MZ` or `PE\0\0` signature / non-PE32 optional magic |
| `resource_directory_truncated` | a directory on the selected type/id/language path is cut or out of range |
| `group_not_found` | the requested source group (exact id + language) is absent |
| `group_table_truncated` | the `GRPICONDIR` header/entries are shorter than `idCount` requires |
| `icon_not_found` | a referenced `RT_ICON` id is missing in the group's exact language (other languages do not substitute) |
| `icon_data_out_of_range` | an image resource's RVA/size runs past the file or its section |
| `dib_truncated` / `dib_invalid` | the `BITMAPINFOHEADER` DIB is internally truncated or unsupported |
| `group_length_mismatch` | `GRPICONDIRENTRY.dwBytesInRes` differs from the `RT_ICON` resource size |
| `duplicate_target` | the same `(target_group_id, language)` is selected twice |
| `too_many_selections` / `invalid_selection` / `invalid_target` | request validation |

All source extraction and output construction happen in memory; the result is
written to a temp file in the target directory and moved into place with
`os.replace`, so a failed merge never creates the target and never modifies an
existing one.  The module keeps no global state and can be reused after a
failure in the same process.  A self-contained regression suite lives in
`tests/test_icon_merge_feature.py`.

## Microsoft COFF static library verification and link planning (`cofflib`)

`pefile` reads PE images, not the `ar` archives used for Windows static
libraries, so a `.lib` handed to it fails on the DOS-header magic.  The
standalone `cofflib` module fills that gap for release-time archive checks.

`cofflib.plan_link(library_paths, entry_symbols)` takes libraries ordered by
search priority and external entry symbols (raw `bytes`, or `str` encoded as
UTF-8) and returns a `LinkPlan` describing the offline link selection:

* it fully verifies the archive structure — magic, member headers, padding,
  longname references, both linker member directories and their counts and
  member indices — and requires the two linker members (big- and
  little-endian) to declare identical symbol-to-member relations;
* only AMD64 classical COFF objects are accepted; import objects, weak
  externals, common symbols and COMDAT sections raise `ArchiveFormatError`;
* libraries are searched in priority order, the physically earliest
  declaring member wins within a library, each member is selected at most
  once, and a selected member's strong definitions are checked against both
  directories before its external references extend the demand queue;
* demands without a current candidate stay unresolved and are retried after
  later selections; multiple selected definers of one symbol are reported as
  a conflict on the relevant needs while the rest of the plan still completes.

Symbol names never need to be held in memory wholesale.  The directories are
kept in compact `array` hash tables that store hashes and intra-member name
offsets, and names are read back on demand through `pread`.  On two libraries
totaling ~1.5 million symbol relations with 96-byte average symbol names and
fewer than 20 selected members, the resident-set high-water increase from just
before opening the inputs stays under the 96 MiB budget (measured around
55 MiB).  Malformed input raises `ArchiveFormatError` carrying the library
path and the relevant member and file offsets, and because the module holds no
global mutable state a failed call never affects later calls in the same
process.

`cofflib.verify_archive(path)` validates one archive and both directories
without planning.  A small CLI is also available:

```
python cofflib.py verify path/to/library.lib
python cofflib.py plan first.lib second.lib --symbol entry_one --symbol entry_two
```

The regression suite (including a synthetic large-library memory benchmark in
`tests/bench_cofflib.py`) lives in `tests/test_cofflib.py` and runs without
third-party dependencies via `python -I tests/test_cofflib.py`.

## Additional resources

PDFs of posters depicting the PE file format:

  * [Portable Executable Format Layout](https://drive.google.com/file/d/0B3_wGJkuWLytbnIxY1J5WUs4MEk/view?usp=sharing&resourcekey=0-n5zZ2UW39xVTH8ZSu6C2aQ) shows the full view of the headers and structures defined by the PE format.
  * [Portable Executable Header Walkthrough](https://drive.google.com/file/d/0B3_wGJkuWLytQmc2di0wajB1Xzg/view?resourcekey=0-coPypA_IwxaOCPwl1_4u2g) shows the raw view of an executable file with the PE format fields laid out over the corresponding areas.

The following links provide detailed information about the PE format and its structures.

  * [corkami's wiki page about the PE format](https://web.archive.org/web/20150821170441/https://code.google.com/p/corkami/wiki/PE) (archive) has grown to be one of the most in-depth repositories of information about the PE format.
  * [corkami's treasure trove of PE weirdness](https://github.com/corkami/pocs/tree/master/PE)
  * [An In-Depth Look into the Win32 Portable Executable File Format](https://learn.microsoft.com/en-us/archive/msdn-magazine/2002/february/inside-windows-win32-portable-executable-file-format-in-detail)
  * [An In-Depth Look into the Win32 Portable Executable File Format, Part 2](https://learn.microsoft.com/en-us/archive/msdn-magazine/2002/march/inside-windows-an-in-depth-look-into-the-win32-portable-executable-file-format-part-2)
  * [Microsoft Portable Executable and Common Object File Format Specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
  * [The Portable Executable File Format](https://web.archive.org/web/20220804184037/http://www.csn.ul.ie/~caolan/publink/winresdump/winresdump/doc/pefile.html) (archive)
  * [Get icons from Exe or DLL the PE way](https://web.archive.org/web/20250819092225/https://www.codeproject.com/Articles/9303/Get-icons-from-Exe-or-DLL-the-PE-way) (archive)
  * Solar Eclipse's Tiny PE page at "http://www.phreedom.org/solar/code/tinype/" is no longer available ([html-only archive](https://web.archive.org/web/20111001045025/http://www.phreedom.org/solar/code/tinype/)), corkami's TinyPE is available [here](https://github.com/corkami/pocs/blob/master/PE/tiny.asm) (Code only)
