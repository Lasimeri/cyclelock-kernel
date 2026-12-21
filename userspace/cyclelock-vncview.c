/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * cyclelock-vncview: Minimal native C/SDL2 RFB 3.8 GUI window viewer for QEMU
 * (-vga std -vnc 127.0.0.1:N). Connects to localhost QEMU framebuffer and opens
 * an interactive Wayland/X11 window with full keyboard + mouse input.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __TINYC__
#define SDL_DISABLE_IMMINTRIN_H 1
#endif
#include <SDL2/SDL.h>

static int read_exact(int fd, void *buf, size_t n)
{
	uint8_t *p = (uint8_t *)buf;
	size_t got = 0;

	while (got < n) {
		ssize_t r = recv(fd, p + got, n - got, 0);

		if (r <= 0) {
			if (r < 0 && errno == EINTR)
				continue;
			return -1;
		}
		got += (size_t)r;
	}
	return 0;
}

static int write_exact(int fd, const void *buf, size_t n)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t sent = 0;

	while (sent < n) {
		ssize_t w = send(fd, p + sent, n - sent, MSG_NOSIGNAL);

		if (w <= 0) {
			if (w < 0 && errno == EINTR)
				continue;
			return -1;
		}
		sent += (size_t)w;
	}
	return 0;
}

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static int connect_vnc(const char *host, int port)
{
	struct sockaddr_in sa;
	int fd, one = 1, tries;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	inet_pton(AF_INET, host, &sa.sin_addr);

	for (tries = 0; tries < 50; tries++) {
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0)
			return -1;
		if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
			setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			return fd;
		}
		close(fd);
		usleep(100000);
	}
	return -1;
}

static uint32_t sdl_key_to_x11(SDL_Keysym ks)
{
	SDL_Keycode sym = ks.sym;
	int shift = (ks.mod & KMOD_SHIFT) != 0;

	if (sym >= 32 && sym <= 126) {
		if (sym >= 'a' && sym <= 'z' && shift)
			return (uint32_t)(sym - 'a' + 'A');
		if (shift) {
			switch (sym) {
			case '1': return '!'; case '2': return '@'; case '3': return '#';
			case '4': return '$'; case '5': return '%'; case '6': return '^';
			case '7': return '&'; case '8': return '*'; case '9': return '(';
			case '0': return ')'; case '-': return '_'; case '=': return '+';
			case '[': return '{'; case ']': return '}'; case '\\': return '|';
			case ';': return ':'; case '\'': return '"'; case ',': return '<';
			case '.': return '>'; case '/': return '?'; case '`': return '~';
			default: break;
			}
		}
		return (uint32_t)sym;
	}
	switch (sym) {
	case SDLK_BACKSPACE: return 0xff08;
	case SDLK_TAB:       return 0xff09;
	case SDLK_RETURN:    return 0xff0d;
	case SDLK_ESCAPE:    return 0xff1b;
	case SDLK_DELETE:    return 0xffff;
	case SDLK_HOME:      return 0xff50;
	case SDLK_LEFT:      return 0xff51;
	case SDLK_UP:        return 0xff52;
	case SDLK_RIGHT:     return 0xff53;
	case SDLK_DOWN:      return 0xff54;
	case SDLK_PAGEUP:    return 0xff55;
	case SDLK_PAGEDOWN:  return 0xff56;
	case SDLK_END:       return 0xff57;
	case SDLK_INSERT:    return 0xff63;
	case SDLK_F1:        return 0xffbe;
	case SDLK_F2:        return 0xffbf;
	case SDLK_F3:        return 0xffc0;
	case SDLK_F4:        return 0xffc1;
	case SDLK_F5:        return 0xffc2;
	case SDLK_F6:        return 0xffc3;
	case SDLK_F7:        return 0xffc4;
	case SDLK_F8:        return 0xffc5;
	case SDLK_F9:        return 0xffc6;
	case SDLK_F10:       return 0xffc7;
	case SDLK_F11:       return 0xffc8;
	case SDLK_F12:       return 0xffc9;
	case SDLK_LSHIFT:    return 0xffe1;
	case SDLK_RSHIFT:    return 0xffe2;
	case SDLK_LCTRL:     return 0xffe3;
	case SDLK_RCTRL:     return 0xffe4;
	case SDLK_LALT:      return 0xffe9;
	case SDLK_RALT:      return 0xffea;
	case SDLK_LGUI:      return 0xffeb;
	case SDLK_RGUI:      return 0xffec;
	case SDLK_CAPSLOCK:  return 0xffe5;
	default: return 0;
	}
}

static void send_key(int fd, uint32_t xkey, uint8_t down)
{
	uint8_t km[8];

	km[0] = 4; /* KeyEvent */
	km[1] = down;
	km[2] = 0;
	km[3] = 0;
	put_be32(km + 4, xkey);
	write_exact(fd, km, sizeof(km));
}

static void release_guest_modifiers(int fd)
{
	static const uint32_t mods[] = {
		0xffe1, 0xffe2, /* L/R Shift */
		0xffe3, 0xffe4, /* L/R Ctrl */
		0xffe9, 0xffea, /* L/R Alt */
		0xffeb, 0xffec  /* L/R Super */
	};
	size_t i;

	for (i = 0; i < sizeof(mods) / sizeof(mods[0]); i++)
		send_key(fd, mods[i], 0);
}

static void send_client_cut_text(int fd, const char *text, size_t len)
{
	uint8_t hdr[8];

	if (!text || len == 0)
		return;
	if (len > 65536)
		len = 65536;
	hdr[0] = 6; /* ClientCutText */
	hdr[1] = 0;
	hdr[2] = 0;
	hdr[3] = 0;
	put_be32(hdr + 4, (uint32_t)len);
	write_exact(fd, hdr, sizeof(hdr));
	write_exact(fd, text, len);
}

static int char_needs_shift(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return 1;
	switch (c) {
	case '~': case '!': case '@': case '#': case '$': case '%': case '^':
	case '&': case '*': case '(': case ')': case '_': case '+': case '{':
	case '}': case '|': case ':': case '"': case '<': case '>': case '?':
		return 1;
	default:
		return 0;
	}
}

static void inject_ascii_char(int fd, unsigned char c)
{
	uint32_t xkey = 0;
	int shifted = 0;

	if (c == '\n' || c == '\r') {
		xkey = 0xff0d;
	} else if (c == '\t') {
		xkey = 0xff09;
	} else if (c >= 0x20 && c <= 0x7e) {
		xkey = (uint32_t)c;
		shifted = char_needs_shift(c);
	} else {
		return;
	}

	if (shifted)
		send_key(fd, 0xffe1, 1);
	send_key(fd, xkey, 1);
	send_key(fd, xkey, 0);
	if (shifted)
		send_key(fd, 0xffe1, 0);
}

static void send_fb_req(int fd, uint8_t incr, uint16_t w, uint16_t h)
{
	uint8_t msg[10];

	msg[0] = 3; /* FramebufferUpdateRequest */
	msg[1] = incr;
	put_be16(msg + 2, 0);
	put_be16(msg + 4, 0);
	put_be16(msg + 6, w);
	put_be16(msg + 8, h);
	write_exact(fd, msg, sizeof(msg));
}

int main(int argc, char **argv)
{
	const char *host = (argc > 1) ? argv[1] : "127.0.0.1";
	int port = (argc > 2) ? atoi(argv[2]) : 5959;
	const char *title = (argc > 3) ? argv[3] : "CachyOS CycleLock 7.3.10 VM (8 cores / 16 GiB RAM)";
	int fd;
	uint8_t ver[12], srv_init[24], sec_cnt, sec_types[32], sec_res[4];
	uint16_t fb_w, fb_h;
	uint32_t name_len;
	uint8_t *fb = NULL;
	SDL_Window *win = NULL;
	SDL_Renderer *ren = NULL;
	SDL_Texture *tex = NULL;
	uint8_t btn_mask = 0;
	char *paste_buf = NULL;
	size_t paste_len = 0, paste_pos = 0;
	uint32_t last_paste_ms = 0;
	int running = 1;

	fd = connect_vnc(host, port);
	if (fd < 0) {
		fprintf(stderr, "cyclelock-vncview: failed to connect to %s:%d\n", host, port);
		return 1;
	}

	if (read_exact(fd, ver, 12) != 0)
		return 1;
	if (write_exact(fd, "RFB 003.008\n", 12) != 0)
		return 1;
	if (read_exact(fd, &sec_cnt, 1) != 0 || sec_cnt == 0 || sec_cnt > sizeof(sec_types))
		return 1;
	if (read_exact(fd, sec_types, sec_cnt) != 0)
		return 1;
	/* Select Security Type 1 (None) for localhost QEMU */
	{
		uint8_t none_type = 1;

		if (write_exact(fd, &none_type, 1) != 0)
			return 1;
		if (read_exact(fd, sec_res, 4) != 0 || be32(sec_res) != 0)
			return 1;
		/* ClientInit: shared = 1 */
		if (write_exact(fd, &none_type, 1) != 0)
			return 1;
	}

	if (read_exact(fd, srv_init, 24) != 0)
		return 1;
	fb_w = be16(srv_init + 0);
	fb_h = be16(srv_init + 2);
	name_len = be32(srv_init + 20);
	if (name_len > 0 && name_len < 4096) {
		uint8_t *nbuf = malloc(name_len);

		if (nbuf) {
			read_exact(fd, nbuf, name_len);
			free(nbuf);
		}
	}

	/* SetPixelFormat: 32bpp, depth 24, little-endian BGRA (matches SDL_PIXELFORMAT_ARGB8888) */
	{
		uint8_t pf[20];

		memset(pf, 0, sizeof(pf));
		pf[0] = 0; /* SetPixelFormat */
		pf[4] = 32; /* bpp */
		pf[5] = 24; /* depth */
		pf[6] = 0;  /* big-endian = 0 (little-endian) */
		pf[7] = 1;  /* true-colour = 1 */
		put_be16(pf + 8, 255);  /* red-max */
		put_be16(pf + 10, 255); /* green-max */
		put_be16(pf + 12, 255); /* blue-max */
		pf[14] = 16; /* red-shift */
		pf[15] = 8;  /* green-shift */
		pf[16] = 0;  /* blue-shift */
		write_exact(fd, pf, sizeof(pf));
	}
	/* SetEncodings: Raw (0), CopyRect (1), DesktopSize (-223) */
	{
		uint8_t enc[16];

		memset(enc, 0, sizeof(enc));
		enc[0] = 2;
		put_be16(enc + 2, 3);
		put_be32(enc + 4, 0U);
		put_be32(enc + 8, 1U);
		put_be32(enc + 12, (uint32_t)-223);
		write_exact(fd, enc, sizeof(enc));
	}

	if (SDL_Init(SDL_INIT_VIDEO) != 0) {
		fprintf(stderr, "SDL_Init failed: %s\n", SDL_GetError());
		close(fd);
		return 1;
	}

	if (fb_w < 320) fb_w = 1024;
	if (fb_h < 200) fb_h = 768;
	fb = calloc((size_t)fb_w * fb_h, 4);
	win = SDL_CreateWindow(title, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
			       fb_w, fb_h, SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE);
	if (!win) {
		fprintf(stderr, "SDL_CreateWindow failed: %s\n", SDL_GetError());
		SDL_Quit();
		close(fd);
		return 1;
	}
	ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
	if (!ren)
		ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_SOFTWARE);
	tex = SDL_CreateTexture(ren, SDL_PIXELFORMAT_ARGB8888, SDL_TEXTUREACCESS_STREAMING, fb_w, fb_h);

	send_fb_req(fd, 0, fb_w, fb_h);

	while (running) {
		SDL_Event ev;

		while (SDL_PollEvent(&ev)) {
			if (ev.type == SDL_QUIT) {
				running = 0;
			} else if (ev.type == SDL_KEYDOWN || ev.type == SDL_KEYUP) {
				SDL_Keycode sym = ev.key.keysym.sym;
				Uint16 mod = ev.key.keysym.mod;
				int is_paste = (ev.type == SDL_KEYDOWN) &&
					(((sym == SDLK_v) && (mod & KMOD_CTRL) && (mod & KMOD_SHIFT)) ||
					 ((sym == SDLK_INSERT) && (mod & KMOD_SHIFT)));

				if (is_paste) {
					char *clip = SDL_GetClipboardText();

					if (clip && clip[0] != '\0') {
						size_t clen = strlen(clip);

						free(paste_buf);
						paste_buf = malloc(clen + 1);
						if (paste_buf) {
							memcpy(paste_buf, clip, clen + 1);
							paste_len = clen;
							paste_pos = 0;
							last_paste_ms = 0;
							release_guest_modifiers(fd);
							send_client_cut_text(fd, paste_buf, paste_len);
						}
					}
					if (clip)
						SDL_free(clip);
					continue;
				}
				if (paste_buf && paste_pos < paste_len) {
					if (ev.type == SDL_KEYDOWN && sym == SDLK_ESCAPE) {
						free(paste_buf);
						paste_buf = NULL;
						paste_len = paste_pos = 0;
					}
					continue;
				}
				{
					uint32_t xkey = sdl_key_to_x11(ev.key.keysym);

					if (xkey)
						send_key(fd, xkey, (ev.type == SDL_KEYDOWN) ? 1 : 0);
				}
			} else if (ev.type == SDL_MOUSEMOTION ||
				   ev.type == SDL_MOUSEBUTTONDOWN ||
				   ev.type == SDL_MOUSEBUTTONUP) {
				int wx = 0, wy = 0, ww = 1, wh = 1;
				uint16_t gx, gy;
				uint8_t pm[6];

				SDL_GetWindowSize(win, &ww, &wh);
				if (ev.type == SDL_MOUSEMOTION) {
					wx = ev.motion.x; wy = ev.motion.y;
				} else {
					uint8_t bit = 0;

					wx = ev.button.x; wy = ev.button.y;
					if (ev.button.button == SDL_BUTTON_LEFT) bit = 1;
					else if (ev.button.button == SDL_BUTTON_MIDDLE) bit = 2;
					else if (ev.button.button == SDL_BUTTON_RIGHT) bit = 4;
					if (ev.type == SDL_MOUSEBUTTONDOWN) btn_mask |= bit;
					else btn_mask &= (uint8_t)~bit;
				}
				gx = (uint16_t)((wx * fb_w) / (ww > 0 ? ww : 1));
				gy = (uint16_t)((wy * fb_h) / (wh > 0 ? wh : 1));
				pm[0] = 5;
				pm[1] = btn_mask;
				put_be16(pm + 2, gx);
				put_be16(pm + 4, gy);
				write_exact(fd, pm, sizeof(pm));
			}
		}

		/* Drain clipboard paste queue smoothly without stalling framebuffer updates */
		if (paste_buf && paste_pos < paste_len) {
			uint32_t now = SDL_GetTicks();

			if (last_paste_ms == 0 || (uint32_t)(now - last_paste_ms) >= 5U) {
				unsigned char c = (unsigned char)paste_buf[paste_pos++];

				if (c == '\r' && paste_pos < paste_len && paste_buf[paste_pos] == '\n')
					paste_pos++;
				inject_ascii_char(fd, c);
				last_paste_ms = now;
				if (paste_pos >= paste_len) {
					free(paste_buf);
					paste_buf = NULL;
					paste_len = paste_pos = 0;
				}
			}
		}

		/* Poll VNC socket with 4ms timeout while pasting, 10ms idle */
		{
			fd_set rfds;
			struct timeval tv = { 0, (paste_buf && paste_pos < paste_len) ? 4000 : 10000 };

			FD_ZERO(&rfds);
			FD_SET(fd, &rfds);
			if (select(fd + 1, &rfds, NULL, NULL, &tv) > 0 && FD_ISSET(fd, &rfds)) {
				uint8_t mtype = 0;

				if (read_exact(fd, &mtype, 1) != 0)
					break;
				if (mtype == 0) { /* FramebufferUpdate */
					uint8_t hdr[3];
					uint16_t nrect, r;

					if (read_exact(fd, hdr, 3) != 0)
						break;
					nrect = be16(hdr + 1);
					for (r = 0; r < nrect; r++) {
						uint8_t rh[12];
						uint16_t rx, ry, rw, rhg;
						int32_t enc;

						if (read_exact(fd, rh, 12) != 0) {
							running = 0;
							break;
						}
						rx = be16(rh + 0); ry = be16(rh + 2);
						rw = be16(rh + 4); rhg = be16(rh + 6);
						enc = (int32_t)be32(rh + 8);

						if (enc == -223) { /* DesktopSize resize */
							if (rw > 0 && rhg > 0 && rw <= 4096 && rhg <= 4096) {
								fb_w = rw; fb_h = rhg;
								free(paste_buf);
	free(fb);
								fb = calloc((size_t)fb_w * fb_h, 4);
								SDL_DestroyTexture(tex);
								tex = SDL_CreateTexture(ren, SDL_PIXELFORMAT_ARGB8888,
											SDL_TEXTUREACCESS_STREAMING, fb_w, fb_h);
								SDL_SetWindowSize(win, fb_w, fb_h);
								send_fb_req(fd, 0, fb_w, fb_h);
							}
						} else if (enc == 0) { /* Raw */
							size_t row_bytes = (size_t)rw * 4U;
							uint8_t *row = malloc(row_bytes ? row_bytes : 4U);
							uint16_t y;

							for (y = 0; y < rhg; y++) {
								if (read_exact(fd, row, row_bytes) != 0) {
									running = 0;
									break;
								}
								if ((uint32_t)ry + y < fb_h && (uint32_t)rx + rw <= fb_w) {
									memcpy(fb + ((size_t)(ry + y) * fb_w + rx) * 4U,
									       row, row_bytes);
								}
							}
							free(row);
						} else if (enc == 1) { /* CopyRect (critical for fbcon scroll!) */
							uint8_t cr[4];
							uint16_t sx, sy;

							if (read_exact(fd, cr, 4) != 0) {
								running = 0;
								break;
							}
							sx = be16(cr); sy = be16(cr + 2);
							if ((uint32_t)sx + rw <= fb_w && (uint32_t)sy + rhg <= fb_h &&
							    (uint32_t)rx + rw <= fb_w && (uint32_t)ry + rhg <= fb_h) {
								size_t row_bytes = (size_t)rw * 4U;
								uint8_t *tmp = malloc((size_t)rhg * row_bytes);

								if (tmp) {
									uint16_t y;

									for (y = 0; y < rhg; y++) {
										memcpy(tmp + (size_t)y * row_bytes,
										       fb + ((size_t)(sy + y) * fb_w + sx) * 4U,
										       row_bytes);
									}
									for (y = 0; y < rhg; y++) {
										memcpy(fb + ((size_t)(ry + y) * fb_w + rx) * 4U,
										       tmp + (size_t)y * row_bytes,
										       row_bytes);
									}
									free(tmp);
								}
							}
						}
					}
					SDL_UpdateTexture(tex, NULL, fb, (int)fb_w * 4);
					SDL_RenderClear(ren);
					SDL_RenderCopy(ren, tex, NULL, NULL);
					SDL_RenderPresent(ren);
					send_fb_req(fd, 1, fb_w, fb_h);
				} else if (mtype == 1) { /* SetColourMapEntries */
					uint8_t h[5];
					uint16_t n;

					read_exact(fd, h, 5);
					n = be16(h + 3);
					while (n--) {
						uint8_t rgb[6];

						read_exact(fd, rgb, 6);
					}
				} else if (mtype == 2) { /* Bell */
				} else if (mtype == 3) { /* ServerCutText -> host clipboard */
					uint8_t h[7];
					uint32_t len;

					if (read_exact(fd, h, 7) != 0)
						break;
					len = be32(h + 3);
					if (len > 0 && len <= 65536U) {
						char *cbuf = malloc((size_t)len + 1U);

						if (cbuf) {
							if (read_exact(fd, cbuf, len) == 0) {
								cbuf[len] = '\0';
								SDL_SetClipboardText(cbuf);
							}
							free(cbuf);
						}
					} else {
						while (len > 0) {
							uint8_t skip[256];
							size_t take = len > sizeof(skip) ? sizeof(skip) : len;

							if (read_exact(fd, skip, take) != 0)
								break;
							len -= (uint32_t)take;
						}
					}
				}
			}
		}
	}

	free(paste_buf);
	free(fb);
	SDL_DestroyTexture(tex);
	SDL_DestroyRenderer(ren);
	SDL_DestroyWindow(win);
	SDL_Quit();
	close(fd);
	return 0;
}
