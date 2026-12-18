"""CI doc-snippet & example compiler (`pixi run test-docs` / `pixi run -e mojn test-mojn-docs`).

Default mode (100% `mojn`-free):
  Extracts every fenced `mojo` code block across `README.md` and `docs/*.md` and verifies:
    - Normal fenced `mojo` blocks compile cleanly via `mojo build --Werror`.
    - Blocks preceded by `<!-- doc-test: compile-fail -->` fail to compile cleanly.
    - Blocks preceded by `<!-- doc-test: fragment -->` are counted as syntax fragments.
    - All core runnable examples in `examples/*.mojo` (excluding `mojn_*.mojo`) compile cleanly.

`--mojn` mode (run inside `-e mojn`):
  Extracts and compiles every normal fenced `mojo` block in `perno_web_mojn/README.md`
  with `-I . -I perno_web_mojn` via `mojo build --Werror`.
"""

from std.os import listdir, remove
from std.os.path import exists
from std.subprocess import run
from std.sys.arg import argv
from std.testing import assert_true


def _cleanup_file(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _compile_doc_block(
    doc_path: String,
    block_idx: Int,
    code: String,
    expect_fail: Bool,
    include_flags: String,
) raises:
    var src_path = String(t"/tmp/perno_web_doc_{block_idx}.mojo")
    var out_bin = String(t"/tmp/perno_web_doc_{block_idx}_bin")
    var marker = "__PERNO_WEB_DOC_EXIT__:"
    try:
        with open(src_path, "w") as f:
            f.write(code)
        var cmd = String(
            t"mojo build --Werror -O1 {include_flags} {src_path} -o {out_bin}"
            t" 2>&1; echo \"{marker}$?\""
        )
        var output = run(cmd)
        var parts = output.split(marker)
        assert_true(
            len(parts) >= 2,
            String(
                t"missing exit marker for {doc_path} block #{block_idx}:"
                t" {output}"
            ),
        )
        var code_str = String(parts[len(parts) - 1]).strip()
        if expect_fail:
            assert_true(
                code_str != "0",
                String(
                    t"expected compile-fail for {doc_path} block #{block_idx},"
                    t" but build succeeded"
                ),
            )
            assert_true(
                not exists(out_bin),
                String(
                    t"compile-fail {doc_path} block #{block_idx} produced"
                    t" binary"
                ),
            )
        else:
            assert_true(
                code_str == "0",
                String(
                    t"doc snippet failed to compile ({doc_path} block"
                    t" #{block_idx}, exit {code_str}):\n{output}"
                ),
            )
    finally:
        _cleanup_file(src_path)
        _cleanup_file(out_bin)


def _compile_example(ex_path: String, ex_idx: Int) raises:
    var out_bin = String(t"/tmp/perno_web_ex_{ex_idx}_bin")
    var marker = "__PERNO_WEB_EX_EXIT__:"
    try:
        var cmd = String(
            t"mojo build --Werror -O1 -I . {ex_path} -o {out_bin}"
            t" 2>&1; echo \"{marker}$?\""
        )
        var output = run(cmd)
        var parts = output.split(marker)
        assert_true(
            len(parts) >= 2,
            String(t"missing exit marker for {ex_path}: {output}"),
        )
        var code_str = String(parts[len(parts) - 1]).strip()
        assert_true(
            code_str == "0",
            String(
                t"example failed to compile ({ex_path}, exit"
                t" {code_str}):\n{output}"
            ),
        )
    finally:
        _cleanup_file(out_bin)


def _scan_markdown_files(
    md_files: List[String],
    include_flags: String,
    mut compiled_ok: Int,
    mut compile_fail_ok: Int,
    mut fragments: Int,
) raises:
    var block_idx = 0
    for doc_path in md_files:
        var content: String
        with open(doc_path, "r") as f:
            content = f.read()

        var lines = content.splitlines()
        var in_mojo = False
        var is_fragment = False
        var is_compile_fail = False
        var pending_fragment = False
        var pending_compile_fail = False
        var buf = String("")

        for raw_line in lines:
            var line = String(raw_line)
            var trimmed = String(line.strip())
            if not in_mojo:
                if trimmed == "<!-- doc-test: fragment -->":
                    pending_fragment = True
                    continue
                if trimmed == "<!-- doc-test: compile-fail -->":
                    pending_compile_fail = True
                    continue
                if trimmed == "```mojo":
                    in_mojo = True
                    is_fragment = pending_fragment
                    is_compile_fail = pending_compile_fail
                    pending_fragment = False
                    pending_compile_fail = False
                    buf = String("")
                else:
                    if trimmed.byte_length() > 0:
                        pending_fragment = False
                        pending_compile_fail = False
            else:
                if trimmed == "```":
                    in_mojo = False
                    block_idx += 1
                    if is_fragment:
                        fragments += 1
                    elif is_compile_fail:
                        _compile_doc_block(
                            doc_path, block_idx, buf, True, include_flags
                        )
                        compile_fail_ok += 1
                    else:
                        _compile_doc_block(
                            doc_path, block_idx, buf, False, include_flags
                        )
                        compiled_ok += 1
                else:
                    buf += line
                    buf += "\n"

        assert_true(
            not in_mojo,
            String(t"unclosed ```mojo fence in {doc_path}"),
        )


def main() raises:
    var mojn_mode = False
    var args = argv()
    for i in range(1, len(args)):
        if String(args[i]) == "--mojn":
            mojn_mode = True

    var compiled_ok = 0
    var compile_fail_ok = 0
    var fragments = 0

    if mojn_mode:
        var mojn_files = List[String]()
        var mojn_readme = String("perno_web_mojn/README.md")
        assert_true(
            exists(mojn_readme),
            "expected perno_web_mojn/README.md in --mojn mode",
        )
        mojn_files.append(mojn_readme)
        _scan_markdown_files(
            mojn_files,
            String("-I . -I perno_web_mojn"),
            compiled_ok,
            compile_fail_ok,
            fragments,
        )
        assert_true(
            compiled_ok >= 1,
            String(t"expected >= 1 compiled mojn doc block, got {compiled_ok}"),
        )
        print(
            "test_docs (--mojn) OK: compiled=",
            compiled_ok,
            "compile_fail=",
            compile_fail_ok,
            "fragments=",
            fragments,
        )
        return

    var md_files = List[String]()
    if exists("README.md"):
        md_files.append("README.md")

    var entries = listdir("docs")
    for entry in entries:
        if entry.endswith(".md"):
            md_files.append(String("docs/", entry))

    assert_true(len(md_files) >= 5, "expected README.md + >= 4 docs/*.md files")

    _scan_markdown_files(
        md_files,
        String("-I ."),
        compiled_ok,
        compile_fail_ok,
        fragments,
    )

    var ex_entries = listdir("examples")
    var examples_ok = 0
    for entry in ex_entries:
        if entry.endswith(".mojo") and not entry.startswith("mojn_"):
            examples_ok += 1
            _compile_example(String("examples/", entry), examples_ok)

    assert_true(
        compiled_ok >= 8,
        String(t"expected >= 8 compiled doc blocks, got {compiled_ok}"),
    )
    assert_true(
        compile_fail_ok >= 6,
        String(t"expected >= 6 compile-fail doc blocks, got {compile_fail_ok}"),
    )
    assert_true(
        examples_ok >= 4,
        String(t"expected >= 4 examples/*.mojo, got {examples_ok}"),
    )
    print(
        "test_docs OK: compiled=",
        compiled_ok,
        "compile_fail=",
        compile_fail_ok,
        "fragments=",
        fragments,
        "examples=",
        examples_ok,
    )
