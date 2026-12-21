"""Compile-fail verification runner for Tier-1 isolation, `!Send` safety, and extractor ordering."""

from std.os import remove
from std.os.path import exists
from std.subprocess import run
from std.testing import TestSuite, assert_true


def _cleanup_file(path: String):
    if exists(path):
        try:
            remove(path)
        except:
            pass


def _run_compile_fail(
    fixture_path: String,
    out_bin: String,
    required_substr_a: String,
    required_substr_b: String,
) raises:
    var marker = "__PERNO_WEB_CF_EXIT__:"
    var cmd = String(
        t"mojo build -I . {fixture_path} -o {out_bin} 2>&1; echo \"{marker}$?\""
    )
    var output: String
    try:
        output = run(cmd)
    finally:
        _cleanup_file(out_bin)

    var parts = output.split(marker)
    assert_true(
        len(parts) >= 2,
        String(t"missing exit marker for {fixture_path}; output:\n{output}"),
    )
    var code_str = String(parts[len(parts) - 1]).strip()
    assert_true(
        code_str != "0",
        String(
            t"expected non-zero exit code for compile-fail fixture"
            t" {fixture_path}, got 0; output:\n{output}"
        ),
    )
    assert_true(
        not exists(out_bin),
        String(
            t"compile-fail fixture {fixture_path} unexpectedly produced binary"
        ),
    )
    assert_true(
        required_substr_a in output and required_substr_b in output,
        String(
            t"fixture {fixture_path} failed for unexpected reason.\nExpected"
            t" substrings: '{required_substr_a}' and"
            t" '{required_substr_b}'\nActual compiler output:\n{output}"
        ),
    )


def test_fail_tier1_radix_tree() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_tier1_radix_tree.mojo",
        "/tmp/perno_web_cf_tier1_radix_tree",
        "RadixTree",
        "perno_web",
    )


def test_fail_tier1_ws_codec() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_tier1_ws_codec.mojo",
        "/tmp/perno_web_cf_tier1_ws_codec",
        "WsFrameCodec",
        "perno_web",
    )


def test_fail_tier1_deflate_encoder() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_tier1_deflate_encoder.mojo",
        "/tmp/perno_web_cf_tier1_deflate_encoder",
        "DeflateEncoder",
        "perno_web",
    )


def test_fail_shard_state_non_send_extensions() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_shard_state_non_send_extensions.mojo",
        "/tmp/perno_web_cf_shard_state_extensions",
        "ShardState",
        "Send",
    )


def test_fail_app_state_non_send() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_app_state_non_send.mojo",
        "/tmp/perno_web_cf_app_state_non_send",
        "_NotSendState",
        "Send",
    )


def test_fail_from_request_in_parts_slot() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_from_request_in_parts_slot.mojo",
        "/tmp/perno_web_cf_from_request_in_parts_slot",
        "no matching method in call to 'post'",
        "Text",
    )


def test_fail_shard_state_factory_non_send() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_shard_state_factory_non_send.mojo",
        "/tmp/perno_web_cf_shard_state_factory_non_send",
        "with_shard_state",
        "error:",
    )


def test_fail_multipart_field_origin() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_multipart_field_origin.mojo",
        "/tmp/perno_web_cf_multipart_field_origin",
        "error:",
        "mp",
    )


def test_fail_rate_limit_service_non_send() raises:
    _run_compile_fail(
        "tests/compile_fail/fail_rate_limit_service_non_send.mojo",
        "/tmp/perno_web_cf_rate_limit_service_non_send",
        "RateLimitService",
        "Send",
    )


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
