# Calling Nova from C

`mathlib.nv` marks four functions with `@export`. Build them into a C library:

```
nova build examples/clib/mathlib.nv --lib
```

That writes `libmathlib.so` (`.dylib` on macOS, `mathlib.dll` on Windows), the static
`libmathlib.a` (`mathlib.lib` on Windows) and the header `mathlib.h` into the current folder.

Then compile the C program against it:

```
gcc examples/clib/main.c -I. -L. -lmathlib -o demo     # Linux / macOS
LD_LIBRARY_PATH=. ./demo                               # Linux (macOS: DYLD_LIBRARY_PATH)
```

On Windows with Visual Studio: `cl examples\clib\main.c /I. mathlib.dll.lib` and keep
`mathlib.dll` next to `main.exe`.

Strings returned to C are new allocations: free them with `nova_free_string()`.
