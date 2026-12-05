// The static import is the point: `dep.dll` is resolved by the loader before any
// injected DLL's DllMain runs, so only the early ntdll-stub hooks can broker it.
#include <stdio.h>

__declspec(dllimport) int dep_value(void);

int main(void)
{
    int v = dep_value();
    printf("dep=%d\n", v);
    return v == 42 ? 0 : 1;
}
