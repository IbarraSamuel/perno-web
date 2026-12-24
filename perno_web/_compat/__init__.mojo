"""Internal Mojo 1.3.0 Compatibility Shim (`perno_web._compat`).

Centralizes Mojo 1.3.0 compiler/stdlib compatibility bindings and tested
toolchain version metadata so toolchain upgrades touch one isolated layer.
"""

from std.builtin._enum import EnumLike
from std.builtin.rebind import downcast, rebind_var
from std.memory import forget_deinit
from std.sys.compile import optimization_level, sanitize_address

comptime PERNO_WEB_VERSION: StaticString = "1.3.3"
comptime TESTED_MOJO_MIN_VERSION: StaticString = "1.3.0"
comptime TESTED_MOJO_SNAPSHOT: StaticString = "1.3.0"
