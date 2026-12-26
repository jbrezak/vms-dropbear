/* Host check: compare vms_vsnprintf with the system snprintf. */
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stddef.h>
int vms_snprintf(char *, size_t, const char *, ...);
static int bad;
#define CHECK(size, ...) do { char a[64], b[64]; int ra, rb; \
	memset(a, 'A', sizeof a); memset(b, 'A', sizeof b); \
	ra = snprintf(a, size, __VA_ARGS__); rb = vms_snprintf(b, size, __VA_ARGS__); \
	if (ra != rb || memcmp(a, b, sizeof a)) { bad++; printf("MISMATCH %s: [%s]/%d vs [%s]/%d\n", #__VA_ARGS__, a, ra, b, rb); } } while (0)
int main(void) {
	CHECK(64, "plain");
	CHECK(64, "%s/%s", "home", "x");
	CHECK(64, "%d %d %d", 0, -1, 2147483647);
	CHECK(64, "%d", (-2147483647 - 1));
	CHECK(64, "%u %x %X %lu %ld", 4294967295u, 0xdeadbeefu, 0xabcu, 123456UL, -5L);
	CHECK(64, "%02x:%.8x", 5, 0xabcd);
	CHECK(64, "%5d|%-5d|%05d|%-5d", 42, 42, 42, 42);
	CHECK(64, "%5s|%-5s|%.2s|%.*s|%*s", "ab", "ab", "abcdef", 3, "abcdef", 4, "z");
	CHECK(64, "%c%c%%", 'a', 'b');
	CHECK(64, "%s", (char *)0 ? "x" : "");
	CHECK(8, "abcdefghijkl");
	CHECK(8, "%s", "abcdefghijkl");
	CHECK(1, "abc");
	CHECK(0, "abc");
	CHECK(64, "%zd %zu", (size_t)7, (size_t)8);
	CHECK(64, "%.0d|%+d", 0, 1);
	printf(bad ? "FAIL (%d)\n" : "vms_compat host test PASS\n", bad);
	return bad != 0;
}
