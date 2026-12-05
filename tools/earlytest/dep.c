// Statically imported by earlymain.exe. Staged in a directory the lowbox token
// cannot read, so only the early broker hooks can map it during loader init.
__declspec(dllexport) int dep_value(void)
{
    return 42;
}
