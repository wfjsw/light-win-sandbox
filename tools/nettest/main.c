// One socket call per run; the exit code is the verdict the caller checks.
//   netmain get <name>        GetAddrInfoW
//   netmain conn <ip> <port>  connect() to a literal address
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w) != 0)
        return 90;
    if (argc >= 3 && _stricmp(argv[1], "get") == 0) {
        wchar_t name[256];
        ADDRINFOW hints = {0}, *res = NULL;
        hints.ai_family = AF_UNSPEC;
        MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, name, 256);
        int rc = GetAddrInfoW(name, NULL, &hints, &res);
        printf("get rc=%d\n", rc);
        if (res) FreeAddrInfoW(res);
        WSACleanup();
        return rc == 0 ? 0 : 1;
    }
    if (argc >= 4 && _stricmp(argv[1], "conn") == 0) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa = {0};
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u_short)atoi(argv[3]));
        if (InetPtonA(AF_INET, argv[2], &sa.sin_addr) != 1)
            return 91;
        int rc = connect(s, (struct sockaddr *)&sa, sizeof sa);
        int err = WSAGetLastError();
        printf("conn rc=%d err=%d\n", rc, err);
        closesocket(s);
        WSACleanup();
        return rc == 0 ? 0 : 1;
    }
    return 2;
}
