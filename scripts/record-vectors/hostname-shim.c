/*
 * Make Samba see the host name "localhost" (macOS DYLD_INSERT_LIBRARIES interposer, built and used by record.sh).
 *
 * Samba's NTLMSSP server puts the machine's DNS name (gethostname() plus getaddrinfo's canonical name) into the
 * CHALLENGE message's MsvAvDnsComputerName / MsvAvDnsDomainName, and clients copy it into AUTHENTICATE. There is no
 * smb.conf setting for it, so the recordings would carry this machine's real host name.
 */
#include <string.h>
#include <unistd.h>

static int shim_gethostname(char *name, size_t len) {
    static const char host[] = "localhost";
    if (len < sizeof host) return -1;
    memcpy(name, host, sizeof host);
    return 0;
}

__attribute__((used)) static struct {
    const void *replacement;
    const void *replacee;
} interposers[] __attribute__((section("__DATA,__interpose"))) = {
    {(const void *)shim_gethostname, (const void *)gethostname},
};
