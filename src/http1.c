#include <assert.h>

#include "h/config.h"
#include "h/string.h"
#include "h/proto.h"

/**  Tries to find the end of a head in the server's reply.
 *   It works in a way that it finds a sequence of characters of the form: m{\r*\n\r*\n} 
 */
unsigned char *find_head_end(unsigned char *s, const size_t len) {
	unsigned nn = 0;
	size_t i;
	for (i = 0; i < len && nn < 2; ++i) {
		if (s[i] == '\r') {
			;
		} else if (s[i] == '\n') {
			++nn;
		} else {
			nn = 0;
		}
	}
	return nn == 2 ? &s[i] : NULL;
}

/**
 * Returns 1 for an interim 1xx status (e.g. 103 Early Hints), which precedes the final response.
 * 101 Switching Protocols is not interim: it ends the HTTP/1.1 exchange.
 * @see https://www.rfc-editor.org/rfc/rfc9110#section-15.2
 */
int is_interim_status(const int status) {
	return status >= 100 && status < 200 && status != 101;
}

static void ignore_header(const char *name, char *value, void *data) {
}

/**
 * Returns 1 when the head is an interim 1xx response.
 * The status is read by parsehead(), so a head is never interim here and final there.
 */
int is_interim_head(const unsigned char *s, const size_t len) {
	int status = 0;
	return parsehead(s, len, &status, ignore_header, NULL, -1) == 0 && is_interim_status(status);
}


/**
 * @see https://www.ietf.org/rfc/rfc2616.txt
 */
int parsehead(const unsigned char *s, const size_t len, int *status, header_callback header_callback, void *data, int index) {
	// The head length is attacker-controlled (bounded only by the receive buffer,
	// up to maxpagesize). Copy it onto the heap instead of a stack VLA to avoid a
	// multi-MB stack allocation (stack-clash / overflow).
	char *buf = malloc(len + 1);
	if (buf == NULL) {
		debugf("[%d] parsehead: cannot allocate %zu bytes for head\n", index, len);
		return 1;
	}
	char *p = buf, *q;
	char *name, *value;
	int ret = 0;

	memcpy(buf, s, len);
	buf[len] = 0;

	if (status != NULL) {
		if (len < 9) { // too short to hold "HTTP/1.x " + a status code
			debugf("[%d] Head too short for a status line (%zu bytes)\n", index, len);
			ret = 1;
			goto out;
		}
		if (strncmp("HTTP/1.0", p, 8) && strncmp("HTTP/1.1", p, 8)) {
			debugf("[%d] Unsupported protocol '%.*s'\n", index, 8, p);
			ret = 1;
			goto out;
		}

		p += 9;
		*status = atoi(p);
		if (*status <= 0) { // malformed / non-numeric status ("HTTP/1.1 000", "HTTP/1.1 xyz")
			debugf("[%d] Invalid HTTP status code in status line\n", index);
			ret = 1;
			goto out;
		}

		p = strchr(p, '\n');
		if (p == NULL) { // should not happen (find_head_end guarantees newlines), but do not abort
			debugf("[%d] Malformed head: no newline after status line\n", index);
			ret = 1;
			goto out;
		}
	}

	while (1) {
		while (*p == '\r' || *p == '\n') p++;
		if (*p == 0) break;

		name = p;
		p = strpbrk(p, "\r\n:");
		if (p == NULL) {
			break;
		}
		if (*p != ':') {
			debugf("[%d] Header name terminator ':' not found\n", index);
			continue;
		}
		*p = 0; p++;

		while (*p == ' ' || *p == '\t') p++;
		value = p;
		while (1) {
			while (*p && *p != '\r' && *p != '\n') p++; // guard against runaway read past end of head
			if (*p == 0) break;
			q = p;
			while (*q == '\r' || *q == '\n') q++;
			if (*q == ' ' || *q == '\t') { // value continues
				memmove(p, q, strlen(q) + 1);
			} else {
				break;
			}
		}

		if (*p) { *p = 0; p++; }

		header_callback(name, value, data);
	}

out:
	free(buf);
	return ret;
}

/** sezere to radku tam, kde ceka informaci o delce chunku
 *  jedinou vyjimkou je, kdyz tam najde 0, tehdy posune i contentlen, aby dal vedet, ze jsme na konci
 *  @return 0 - stop, 1 - continue with the next chunk
 */
int eatchunk(mcrawler_url *u) {
	int i;
	unsigned char hex[10];
	size_t t, size, movestart;

	unsigned char *buf = buf_p(u);
	size_t buflen = buf_len(u);

	if (buflen <= u->nextchunkedpos) {
		return 0;
	}

	// čte velikost chunku
	for (t=u->nextchunkedpos, i=0; t < buflen && buf[t] != '\r' && buf[t] != '\n'; t++) {
		if (i < 9) {
			hex[i++] = buf[t];
		}
	}
	t += 2; // eat CRLF
	if (t > buflen) {
		debugf("[%d] Missing end of chunksize!", u->index);
		return 0;
	}

	if (i == 0) { // empty chunk-size line (e.g. response starts with CRLF) — malformed, stop
		debugf("[%d] Empty chunk size line\n", u->index);
		return 0;
	}
	hex[i] = 0;
	size = strtol((char *)hex, NULL, 16);

	debugf("[%d] Chunksize at %zd: '%s' (=%zd)\n", u->index, u->nextchunkedpos, hex, size);

	movestart = u->nextchunkedpos;
	if (u->nextchunkedpos != u->headlen) {
		movestart -= 2; // CRLF before chunksize
	}
	memmove(buf+movestart, buf+t, buflen-t);		// cely zbytek posun
	buf_del(u, t-movestart);					// ukazatel taky
	
	u->nextchunkedpos = movestart+size+2;			// 2 more for CRLF
	
	if (size == 0) {
		// a to je konec, pratele! ... taaadydaaadydaaa!
		debugf("[%d] Chunksize=0 (end)\n", u->index);
		// zbytek odpovedi zahodime
		buf_set_len(u, movestart);
		u->contentlen = movestart - u->headlen;
		u->has_contentlen = 1;
		return 0;
	}
	
	return 1;
}
