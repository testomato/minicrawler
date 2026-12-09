/*
 * Unit / regression tests for libminicrawler internals.
 *
 * These lock in the security fixes from the review (issues #5–#19): each test
 * targets a specific defect and asserts the fixed behaviour. Output is TAP so it
 * plugs into the same automake test driver as test/run.
 *
 * Only non-static, linkable entry points are exercised here (parsehead, eatchunk,
 * setcookie/set_cookies_header, unserialize, str_replace, is_interim_status,
 * is_interim_head, mcrawler_go). The two HTTP/2 header callbacks in crawler.c are
 * not static only so that test_early_hints_http2 can call them. The remaining fixes
 * (output() bounding, SSRF policy, TLS floor) are covered by the CLI and
 * integration tests.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../src/h/proto.h"   // pulls in struct.h -> minicrawler.h
#include "../src/h/string.h"

static int test_no = 0;
static int failures = 0;

static void ok(int cond, const char *desc) {
	printf("%s %d - %s\n", cond ? "ok" : "not ok", ++test_no, desc);
	if (!cond) failures++;
}

/* ---- parsehead callback ---- */
static int cb_count;
static char last_value[256];
static void count_cb(const char *name, char *value, void *data) {
	(void)name; (void)data;
	cb_count++;
	strncpy(last_value, value, sizeof(last_value) - 1);
	last_value[sizeof(last_value) - 1] = 0;
}

/* ---- #9: str_replace must never overflow its destination ---- */
static void test_str_replace(void) {
	char dst[8];

	memset(dst, 0x7f, sizeof(dst));
	str_replace(dst, sizeof(dst), "hello%", "%", "WORLD");
	ok(strlen(dst) <= sizeof(dst) - 1 && dst[sizeof(dst) - 1] == 0, "#9 str_replace bounds expanded output");

	memset(dst, 0x7f, sizeof(dst));
	str_replace(dst, sizeof(dst), "this-is-a-very-long-string", "z", "y"); // no match
	ok(strlen(dst) <= sizeof(dst) - 1, "#9 str_replace bounds non-matching copy");

	char small[4];
	str_replace(small, sizeof(small), "", "%", "verylongreplacement");
	ok(strlen(small) <= sizeof(small) - 1, "#9 str_replace bounds huge replacement");
}

/* ---- #6/#7: parsehead must not abort and must not use a stack VLA ---- */
static void test_parsehead(void) {
	int status;

	// #6: status "000" -> atoi == 0, previously assert(*status > 0) aborted
	status = -1;
	const char *h000 = "HTTP/1.1 000 Weird\r\nX-A: 1\r\n\r\n";
	ok(parsehead((const unsigned char *)h000, strlen(h000), &status, count_cb, NULL, 0) != 0,
		"#6 HTTP status 000 rejected without abort");

	// #6: non-numeric status
	status = -1;
	const char *hxyz = "HTTP/1.1 xyz\r\nX-A: 1\r\n\r\n";
	ok(parsehead((const unsigned char *)hxyz, strlen(hxyz), &status, count_cb, NULL, 0) != 0,
		"#6 non-numeric HTTP status rejected without abort");

	// valid head still parses
	status = -1; cb_count = 0; last_value[0] = 0;
	const char *hok = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n";
	int r = parsehead((const unsigned char *)hok, strlen(hok), &status, count_cb, NULL, 0);
	ok(r == 0 && status == 200 && cb_count >= 1, "#6 valid head parses (status 200)");

	// #7: multi-MB head must be handled on the heap (no crash / stack clash)
	const size_t big = 2 * 1024 * 1024;
	char *hbig = malloc(big + 64);
	int n = snprintf(hbig, 64, "HTTP/1.1 200 OK\r\n");
	memset(hbig + n, 'A', big);          // one huge unterminated "header" line
	memcpy(hbig + n + big, "\r\n\r\n", 4);
	status = -1;
	r = parsehead((const unsigned char *)hbig, n + big + 4, &status, count_cb, NULL, 0);
	ok(r == 0 && status == 200, "#7 multi-MB head parsed without stack VLA / crash");
	free(hbig);
}

/* ---- #6: eatchunk must not abort on an empty chunk-size line ---- */
static void test_eatchunk(void) {
	mcrawler_url *u = calloc(1, sizeof(*u));
	// response body region begins with CRLF where a chunk size is expected
	buf_write(u, (const unsigned char *)"\r\n0\r\n\r\n", 7);
	u->headlen = 0;
	u->nextchunkedpos = 0;
	ok(eatchunk(u) == 0, "#6 empty chunk-size line stops instead of aborting");
	buf_free(u);
	free(u);
}

/* ---- #11: cookie domain matching needs a label boundary ---- */
static mcrawler_url *make_cookie_url(const char *hostname) {
	mcrawler_url *u = calloc(1, sizeof(*u));
	strncpy(u->hostname, hostname, sizeof(u->hostname) - 1);
	strcpy(u->proto, "http");
	u->path = strdup("/");
	u->index = 0;
	return u;
}

static void free_cookie_url(mcrawler_url *u) {
	for (int i = 0; i < u->cookiecnt; i++) mcrawler_free_cookie(&u->cookies[i]);
	free(u->path);
	free(u);
}

static void test_cookie_domain(void) {
	char c1[] = "s=1; Domain=evil.com";
	char c2[] = "s=1; Domain=evil.com";
	char c3[] = "s=1; Domain=com";

	// suffix without label boundary must be rejected on store
	mcrawler_url *u = make_cookie_url("notevil.com");
	setcookie(u, c1);
	ok(u->cookiecnt == 0, "#11 Domain=evil.com not stored for host notevil.com");
	free_cookie_url(u);

	// genuine subdomain is accepted
	u = make_cookie_url("www.evil.com");
	setcookie(u, c2);
	ok(u->cookiecnt == 1, "#11 Domain=evil.com stored for host www.evil.com");

	// and once stored it is sent back for that host
	if (u->cookiecnt == 1) {
		char out[256]; size_t len = 0;
		set_cookies_header(u, out, &len);
		ok(len > 0, "#11 stored cookie is sent to matching host");
	} else {
		ok(0, "#11 stored cookie is sent to matching host");
	}
	free_cookie_url(u);

	// dot-less domain (public suffix): the Domain attribute is rejected, so the
	// cookie falls back to host-only for the request host instead of becoming a
	// cross-TLD domain cookie matching every *.com host.
	u = make_cookie_url("evil.com");
	setcookie(u, c3);
	ok(u->cookiecnt == 1 && u->cookies[0].host_only == 1 && strcmp(u->cookies[0].domain, "evil.com") == 0,
		"#11 Domain=com (no embedded dot) does not create a cross-TLD cookie");
	free_cookie_url(u);

	// #3: domain match must use the true suffix, not the first occurrence, so a
	// host whose domain label repeats earlier still matches.
	u = make_cookie_url("host.evil.com.evil.com");
	u->cookiecnt = 1;
	u->cookies[0].domain = strdup("evil.com");
	u->cookies[0].name   = strdup("k");
	u->cookies[0].value  = strdup("v");
	u->cookies[0].path   = strdup("/");
	u->cookies[0].host_only = 0;
	u->cookies[0].secure    = 0;
	{
		char out[256]; size_t len = 0;
		set_cookies_header(u, out, &len);
		ok(len > 0, "#3 domain match uses the true suffix (repeated label host)");
	}
	free_cookie_url(u);
}

/* ---- #10: unserialize must reject a malformed blob, not corrupt memory ---- */
static void test_unserialize(void) {
	unsigned char junk[128];
	memset(junk, 0xAB, sizeof(junk));
	mcrawler_url *u = calloc(1, sizeof(*u));
	int r = mcrawler_url_unserialize(u, junk, sizeof(junk));
	ok(r != 0, "#10 unserialize rejects a garbage blob without crashing");
	free(u);
}

/* ---- interim 1xx responses (103 Early Hints) precede the final response ---- */
static void test_is_interim(void) {
	ok(is_interim_status(100) && is_interim_status(103) && !is_interim_status(101) && !is_interim_status(200) && !is_interim_status(0),
		"100 and 103 are interim statuses, 101, 200 and 0 are not");

	const char *h103 = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
	const char *h101 = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
	const char *h200 = "HTTP/1.1 200 OK\r\n\r\n";
	const char *h1034 = "HTTP/1.1 1034 Bogus\r\n\r\n";
	const char *h103loose = "HTTP/1.1  103 Early Hints\r\n\r\n"; // parsehead() reads this status as 103 too
	ok(is_interim_head((const unsigned char *)h103, strlen(h103)) &&
		is_interim_head((const unsigned char *)h103loose, strlen(h103loose)) &&
		!is_interim_head((const unsigned char *)h101, strlen(h101)) &&
		!is_interim_head((const unsigned char *)h200, strlen(h200)) &&
		!is_interim_head((const unsigned char *)h1034, strlen(h1034)),
		"a 103 head is interim even with loose spacing, 101, 200 and a four-digit status are not");
}

static int fetched_status;
static char fetched_type[64];
static char fetched_body[64];
static char fetched_error[256];
static int fetched_waiting; // ms between the end of the request and the first byte of the response

static void on_fetched(mcrawler_url *u, void *arg) {
	fetched_status = u->status;
	snprintf(fetched_type, sizeof(fetched_type), "%s", u->contenttype ? u->contenttype : "");
	snprintf(fetched_body, sizeof(fetched_body), "%.*s", (int)(buf_len(u) - u->headlen), buf_p(u) + u->headlen);
	snprintf(fetched_error, sizeof(fetched_error), "%s", u->error_msg);
	fetched_waiting = u->timing.firstbyte - u->timing.requestend;
}

/* Serves one connection on 127.0.0.1: reads the request, then writes the parts with a pause between them. */
static void fetch_from_local_server(const char *parts[], int nparts) {
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in addr;
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t addrlen = sizeof(addr);
	if (fd < 0 || bind(fd, (struct sockaddr *)&addr, addrlen) || listen(fd, 1) || getsockname(fd, (struct sockaddr *)&addr, &addrlen)) {
		perror("local server");
		exit(1);
	}

	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(1);
	}
	if (pid == 0) {
		alarm(10); // do not outlive a crawler that never connects
		int c = accept(fd, NULL, NULL);
		char req[4096];
		if (c < 0 || read(c, req, sizeof(req)) <= 0) _exit(1);
		for (int i = 0; i < nparts; i++) {
			if (write(c, parts[i], strlen(parts[i])) < 0) _exit(1);
			usleep(100 * 1000);
		}
		close(c);
		_exit(0);
	}
	close(fd);

	char rawurl[64];
	snprintf(rawurl, sizeof(rawurl), "http://127.0.0.1:%d/", ntohs(addr.sin_port));
	mcrawler_url u;
	memset(&u, 0, sizeof(u));
	mcrawler_init_url(&u, rawurl);
	mcrawler_url *urls[] = {&u, NULL};
	mcrawler_settings settings;
	mcrawler_init_settings(&settings);

	fetched_status = fetched_waiting = 0;
	fetched_type[0] = fetched_body[0] = fetched_error[0] = 0;
	mcrawler_go(urls, &settings, &on_fetched, NULL);
	waitpid(pid, NULL, 0);
	mcrawler_free_url(&u);
}

static void test_early_hints_http1(void) {
	const char *hints = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
	const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
	const char *final = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";

	char together[512];
	snprintf(together, sizeof(together), "%s%s", hints, final);
	const char *one_write[] = {together};
	fetch_from_local_server(one_write, 1);
	ok(fetched_status == 200 && !strcmp(fetched_type, "text/plain") && !strcmp(fetched_body, "hello"),
		"103 and 200 in one packet: the final response is reported");

	// the server pauses 100 ms after each part, so the final response starts at least 200 ms after the request
	const char *separate_writes[] = {cont, hints, final};
	fetch_from_local_server(separate_writes, 3);
	ok(fetched_status == 200 && !strcmp(fetched_type, "text/plain") && !strcmp(fetched_body, "hello"),
		"100, 103 and 200 in separate packets: the final response is reported");
	ok(fetched_waiting >= 190, "100, 103 and 200 in separate packets: the time to first byte is that of the final response");

	const char *hints_only[] = {hints};
	fetch_from_local_server(hints_only, 1);
	ok(fetched_status < 0 && !strcmp(fetched_error, "Connection closed after an interim 1xx response"),
		"103 and then the connection closes: reported as an error");

	char flood[1024] = "";
	for (int i = 0; i <= MAX_INTERIM_RESPONSES; i++) {
		strcat(flood, cont);
	}
	strcat(flood, final);
	const char *flood_write[] = {flood};
	fetch_from_local_server(flood_write, 1);
	ok(fetched_status < 0 && !strcmp(fetched_error, "Too many interim 1xx responses"),
		"more than MAX_INTERIM_RESPONSES interim responses: reported as an error");
}

#ifdef HAVE_LIBNGHTTP2
static void receive_http2_header_block(mcrawler_url *u, nghttp2_headers_category cat, const char *headers[][2], int count) {
	nghttp2_frame frame;
	memset(&frame, 0, sizeof(frame));
	frame.hd.type = NGHTTP2_HEADERS;
	frame.hd.stream_id = 1;
	frame.headers.cat = cat;
	http2_on_begin_headers_callback(NULL, &frame, u);
	for (int i = 0; i < count; i++) {
		http2_on_header_callback(NULL, &frame, (const uint8_t *)headers[i][0], strlen(headers[i][0]),
			(const uint8_t *)headers[i][1], strlen(headers[i][1]), 0, u);
	}
}

static void test_early_hints_http2(void) {
	http2_session_data session_data;
	memset(&session_data, 0, sizeof(session_data));
	session_data.stream_id = 1;
	mcrawler_url *u = calloc(1, sizeof(*u));
	u->http2_session = &session_data;

	// nghttp2 delivers the final response after an interim one, and trailers, as NGHTTP2_HCAT_HEADERS
	const char *hints[][2] = {{":status", "103"}, {"link", "</a.css>; rel=preload"}};
	const char *final[][2] = {{":status", "200"}, {"content-type", "text/plain"}};
	const char *trailers[][2] = {{"x-trailer", "1"}};
	init_birth();
	receive_http2_header_block(u, NGHTTP2_HCAT_RESPONSE, hints, 2);
	const int hints_firstbyte = u->timing.firstbyte;
	usleep(20 * 1000);
	receive_http2_header_block(u, NGHTTP2_HCAT_HEADERS, final, 2);
	const int final_firstbyte = u->timing.firstbyte;
	receive_http2_header_block(u, NGHTTP2_HCAT_HEADERS, trailers, 1);

	char head[512];
	snprintf(head, sizeof(head), "%.*s", (int)u->headlen, buf_p(u));
	ok(u->status == 200 && u->contenttype && !strcmp(u->contenttype, "text/plain") &&
		strstr(head, ":status: 200") && !strstr(head, "103") && !strstr(head, "link") && !strstr(head, "x-trailer"),
		"HTTP/2: the final response after 103 is reported, without the interim and trailer headers");
	ok(final_firstbyte > hints_firstbyte && u->timing.firstbyte == final_firstbyte,
		"HTTP/2: the time to first byte is that of the final response");

	free(u->contenttype);
	buf_free(u);
	free(u);
}
#endif

int main(void) {
	// count of ok() calls below
#ifdef HAVE_LIBNGHTTP2
	printf("1..23\n");
#else
	printf("1..21\n");
#endif
	test_str_replace();   // 3
	test_parsehead();     // 4
	test_eatchunk();      // 1
	test_cookie_domain(); // 5
	test_unserialize();   // 1
	test_is_interim();    // 2
	test_early_hints_http1(); // 5
#ifdef HAVE_LIBNGHTTP2
	test_early_hints_http2(); // 2
#endif
	return failures ? 1 : 0;
}
