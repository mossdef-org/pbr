'use strict';
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2020-2026 MOSSDeF, Stan Grishin (stangri@melmac.ca).
//
// Pure validation functions. Optionally receives stat() for is_phys_dev.

function create_validators(stat_fn) {

function str_contains(haystack, needle) { return haystack != null && needle != null && index('' + haystack, '' + needle) >= 0; }
function str_contains_word(haystack, needle) { return !!(haystack && needle) && index(split(trim('' + haystack), /\s+/), '' + needle) >= 0; }
function str_first_word(s) { let m = s ? match(trim('' + s), /^(\S+)/) : null; return m ? m[1] : ''; }

// No leading zeros, in an octet or in the prefix: nft reads them as octal, so
// '192.168.0.09' and '/08' are not valid to it, and one such value in the
// generated file fails the single `nft -c -f` and with it every policy.
function is_ipv4(s) {
	if (!s) return false;
	return !!match('' + s, /^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\/([12]?[0-9]|3[0-2]))?$/);
}

function is_mac_address(s) {
	if (!s) return false;
	return !!match('' + s, /^([0-9A-Fa-f]{2}:){5}([0-9A-Fa-f]{2})$/);
}

function is_ipv6(s) {
	if (!s) return false;
	s = '' + s;
	if (is_mac_address(s)) return false;
	return index(s, ':') >= 0;
}

function ipv6_bytes(s) {
	let a = iptoarr('' + s);
	return (type(a) == 'array' && length(a) == 16) ? a : null;
}

// An entry of the plain IPv6 group: an address, a prefix (0-128, no leading
// zero), either of them in brackets, or a range (low to high), the forms nft
// takes inside an `ip6 saddr { ... }` set.
// is_ipv6() above stays a family test (any ':'), as the DNS and family checks
// use it; anything else with a ':' used to be written into that set and fail
// the single `nft -c -f`, taking every policy with it.
function is_ipv6_addr(s) {
	if (!s) return false;
	// A literal ']' must open a bracket expression: '\]' inside one ends it.
	let m = match('' + s, /^(\[)?([^]\/[-]+)(\])?(\/(12[0-8]|1[01][0-9]|[1-9]?[0-9]))?$/);
	if (m) return (!m[1] == !m[3]) && !!ipv6_bytes(m[2]);
	m = match('' + s, /^([^]\/[-]+)-([^]\/[-]+)$/);
	let lo = m ? ipv6_bytes(m[1]) : null, hi = m ? ipv6_bytes(m[2]) : null;
	if (!lo || !hi) return false;
	// nft refuses a range whose end lies below its start, and with it the file.
	for (let i = 0; i < 16; i++)
		if (lo[i] != hi[i]) return lo[i] < hi[i];
	return true;
}

// Hex groups with the longest run of zero groups shortened to '::'. Not
// arrtoip(): it prints an address whose top 96 bits are zero in the old
// IPv4-compatible form (`::a:0` as `::0.10.0.0`), and host identifiers under a
// /-64 or /-80 mask are exactly such addresses.
function ipv6_text(a) {
	let g = [];
	for (let i = 0; i < 16; i += 2) push(g, sprintf('%x', (a[i] << 8) | a[i + 1]));
	let best = -1, best_len = 1;
	for (let i = 0; i < 8; i++) {
		let j = i;
		while (j < 8 && g[j] == '0') j++;
		if (j - i > best_len) { best = i; best_len = j - i; }
		if (j > i) i = j;
	}
	if (best < 0) return join(':', g);
	return join(':', slice(g, 0, best)) + '::' + join(':', slice(g, best + best_len));
}

// fw4's two forms for "only these bits of the address", used to name a LAN host
// by its interface identifier so a policy survives a new delegated prefix:
// `::1234/-64` and `::1234/::ffff:ffff:ffff:ffff` (any mask). As in fw4's
// to_mask(), `/-N` is the inverse of `/N`: the first N bits are ignored and the
// low 128-N bits count, so `/-64` keeps the interface identifier and `/-128`
// would keep nothing.
// Returns the mask and the address with the mask applied, or null. Unlike fw4,
// the address is masked for both forms, so a full pasted address works too. An
// all-zero mask would match every address and is refused.
function parse_ipv6_masked(s) {
	if (!s) return null;
	let m = match('' + s, /^([^\/]+)\/(.+)$/);
	if (!m) return null;
	let a = ipv6_bytes(m[1]);
	if (!a) return null;
	let mask = [];
	let n = match(m[2], /^-(12[0-8]|1[01][0-9]|[1-9][0-9]?)$/);
	if (n) {
		let bits = +n[1];
		for (let i = 0; i < 16; i++) {
			let b = (bits >= 8) ? 8 : bits;
			mask[i] = ~(0xff << (8 - b)) & 0xff;
			bits -= b;
		}
	} else {
		mask = ipv6_bytes(m[2]);
		if (!mask) return null;
	}
	let any = false;
	for (let i = 0; i < 16; i++) {
		a[i] &= mask[i];
		if (mask[i]) any = true;
	}
	if (!any) return null;
	return { addr: ipv6_text(a), mask: ipv6_text(mask) };
}

function is_ipv6_masked(s) { return !!parse_ipv6_masked(s); }

function is_domain(s) {
	if (!s) return false;
	s = '' + s;
	// Four numbers are a mistyped address, not a name: without this they would
	// pass as a domain and turn into a set dnsmasq can never fill.
	if (match(s, /^[0-9]+(\.[0-9]+){3}$/)) return false;
	if (match(s, /^([0-9A-Fa-f]{2}-){5}([0-9A-Fa-f]{2})$/)) return false;
	return !!match(s, /^[a-zA-Z0-9]$/) || !!match(s, /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,61}[a-zA-Z0-9]$/) ||
		!!match(s, /^([a-zA-Z0-9]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/);
}

function is_phys_dev(s) {
	if (!s) return false;
	s = '' + s;
	if (substr(s, 0, 1) != '@') return false;
	if (!stat_fn) return false;
	let dev = substr(s, 1);
	return stat_fn('/sys/class/net/' + dev)?.type == 'link'; // ucode-lsp disable
}

function is_url_file(s) { return !!s && substr('' + s, 0, 7) == 'file://'; }
function is_url_https(s) { return !!s && substr('' + s, 0, 8) == 'https://'; }
function is_url(s) { if (!s) return false; s = '' + s; return is_url_file(s) || substr(s, 0, 6) == 'ftp://' || substr(s, 0, 7) == 'http://' || is_url_https(s); }

function is_family_mismatch(a, b) {
	a = replace('' + (a || ''), '!', '');
	b = replace('' + (b || ''), '!', '');
	return (is_ipv4(a) && is_ipv6(b)) || (is_ipv6(a) && is_ipv4(b));
}

function filter_options(opt, values) {
	if (!values) return '';
	let is_negative = str_contains(opt, '_negative');
	let base_opt = is_negative ? replace(opt, '_negative', '') : opt;
	let parts = split(trim('' + values), /\s+/);
	let ret = [];
	for (let v in parts) {
		let negated = (substr('' + v, 0, 1) == '!');
		if (is_negative && !negated) continue;
		if (!is_negative && negated) continue;
		let check_val = negated ? substr('' + v, 1) : '' + v;
		let ok = false;
		switch (base_opt) {
		case 'phys_dev': ok = is_phys_dev(check_val); break;
		case 'mac_address': ok = is_mac_address(check_val); break;
		case 'domain': ok = is_domain(check_val); break;
		case 'ipv4': ok = is_ipv4(check_val); break;
		case 'ipv6': ok = is_ipv6_addr(check_val); break;
		case 'ipv6_masked': ok = is_ipv6_masked(check_val); break;
		}
		if (ok) push(ret, v);
	}
	return join(' ', ret);
}

// An nft comment is a double-quoted string with a hard 128-BYTE limit, and the
// quote has no escape inside it: the first `"` ends the string and whatever
// follows becomes syntax nft cannot parse. Both failures are caught by the
// single `nft -c -f` in nft_file.apply(), which validates the WHOLE generated
// file, so one policy whose name carries a quote -- or simply runs long -- takes
// down every rule pbr writes, not just its own.
//
// Verified against nftables 1.0.9: `'`, `;`, `\`, `{}`, `$` and even a literal
// newline all parse; 128 bytes passes and 129 does not (the limit counts bytes,
// so 65 two-byte characters already fail); a multi-byte sequence left incomplete
// by the cut is accepted.
function nft_comment(s) {
	if (s == null) return '';
	// The quote becomes an apostrophe rather than being dropped, so a name like
	// `My "work" laptop` still reads the way its author wrote it. CR/LF/TAB
	// become spaces because this same string is also written as a trailing
	// `# comment` on a line of dnsmasq's nftset config, where an embedded
	// newline would inject a config line of its own.
	let clean = replace('' + s, /"/g, "'");
	clean = replace(clean, /[\r\n\t]/g, ' ');
	// A BYTE truncation, deliberately: ucode's length()/substr() count bytes and
	// so does nft's limit, so the two agree. Do not "improve" this into a
	// character-aware cut -- 64 two-byte characters would pass such a check at
	// 128 characters while still handing nft 256 bytes, which is the very
	// failure this guards against. A sequence left incomplete by the cut is
	// accepted by nft (verified), so there is nothing to repair afterwards.
	return (length(clean) > 128) ? substr(clean, 0, 128) : clean;
}

function inline_set(value) {
	if (!value) return '';
	let parts = split(trim('' + value), /\s+/);
	let result = [];
	for (let i in parts) {
		let cleaned = replace(i, /^[@!]/, '');
		push(result, cleaned);
	}
	return join(', ', result);
}

return {
	str_contains,
	str_contains_word,
	str_first_word,
	is_ipv4,
	is_ipv6,
	is_ipv6_addr,
	is_ipv6_masked,
	parse_ipv6_masked,
	is_mac_address,
	is_domain,
	is_phys_dev,
	is_url_file,
	is_url_https,
	is_url,
	is_family_mismatch,
	filter_options,
	inline_set,
	nft_comment,
};

}

export default create_validators;
