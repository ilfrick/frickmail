// Unit tests for the v1 search screens (Phase 9). Run with:
//   node --test "frickmail-ui/v1/js/*.test.mjs"

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
	loadUnifiedInbox,
	renderSearchForm,
	renderSearchResults,
	renderSearchRow,
	renderUnifiedInbox,
	renderUnifiedRow,
	runSearch,
	senderDisplay
} from './search.js';

// 2024-01-01 00:00:00 UTC in epoch seconds
const TEST_TIMESTAMP = 1704067200;

describe('renderSearchForm', () => {
	it('prefills and escapes the query', () => {
		const html = renderSearchForm('invo<"x');
		assert.ok(html.includes('value="invo&lt;&quot;x"'));
		assert.ok(html.includes('data-fm="q"'));
	});

	it('tolerates missing queries', () => {
		assert.ok(renderSearchForm(null).includes('value=""'));
	});
});

describe('senderDisplay', () => {
	it('prefers names over addresses', () => {
		assert.equal(senderDisplay({ from_name: 'Billing', from_addr: 'b@x.t' }), 'Billing');
		assert.equal(senderDisplay({ from_addr: 'b@x.t' }), 'b@x.t');
		assert.equal(senderDisplay({ from: 'Some One' }), 'Some One');
		assert.equal(senderDisplay({}), '(unknown sender)');
		assert.equal(senderDisplay(null), '(unknown sender)');
	});

	it('handles unified inbox format: from field contains display name or email', () => {
		// Unified inbox backend returns 'from' as the combined display
		assert.equal(senderDisplay({ from: 'John Doe <[EMAIL]>' }), 'John Doe <[EMAIL]>');
		assert.equal(senderDisplay({ from: '[EMAIL]' }), '[EMAIL]');
		assert.equal(senderDisplay({ from: '' }), '(unknown sender)');
	});
});

describe('renderSearchRow', () => {
	it('renders fields with escaping', () => {
		const html = renderSearchRow({
			account_id: 7,
			imap_uid: 31,
			subject: '<b>Invoice</b>',
			from_name: 'Billing',
			folder: 'INBOX',
			snippet: 'pay <now>'
		});
		assert.ok(html.includes('data-account="7"'));
		assert.ok(html.includes('data-uid="31"'));
		assert.ok(html.includes('data-folder="INBOX"'));
		assert.ok(html.includes('&lt;b&gt;Invoice&lt;/b&gt;'));
		assert.ok(html.includes('Billing'));
		assert.ok(html.includes('INBOX'));
		assert.ok(html.includes('pay &lt;now&gt;'));
	});

	it('falls back on missing fields', () => {
		const html = renderSearchRow({});
		assert.ok(html.includes('(no subject)'));
		assert.ok(html.includes('(unknown sender)'));
		assert.ok(html.includes('data-account="0"'));
	});
});

describe('renderSearchResults', () => {
	it('renders empty payloads as a notice', () => {
		assert.ok(renderSearchResults({ results: [] }).includes('data-fm="empty"'));
		assert.ok(renderSearchResults(null).includes('data-fm="empty"'));
	});

	it('renders every result exactly once', () => {
		const html = renderSearchResults({
			results: [
				{ account_id: 1, imap_uid: 1, subject: 'One' },
				{ account_id: 1, imap_uid: 2, subject: 'Two' }
			]
		});
		assert.equal((html.match(/<li data-fm="result"/g) || []).length, 2);
	});
});

describe('renderUnifiedRow', () => {
	it('badges the account and marks unseen', () => {
		const html = renderUnifiedRow({
			account_id: 3,
			uid: 44,
			account_email: '[EMAIL]',
			subject: 'Hi',
			from_addr: '[EMAIL]',
			is_seen: false
		});
		assert.ok(html.includes('data-account="3"'));
		assert.ok(html.includes('data-uid="44"'));
		assert.ok(html.includes('[EMAIL]'));
		assert.ok(html.includes('data-unseen="1"'));
	});

	it('accepts legacy imap_uid and hides the unseen marker when seen', () => {
		const html = renderUnifiedRow({ account_id: 3, imap_uid: 45, is_seen: true });
		assert.ok(html.includes('data-uid="45"'));
		assert.ok(!html.includes('data-unseen'));
	});

	it('escapes everything', () => {
		const html = renderUnifiedRow({ subject: '<x>', account_email: 'a"b@c' });
		assert.ok(!html.includes('<x>'));
		assert.ok(html.includes('a&quot;b@c'));
	});

	it('uses from_display (from_name) when present, falls back to from_addr, then from', () => {
		// Backend returns 'from' as either display name or email
		assert.equal(senderDisplay({ from: 'John Doe <[EMAIL]>' }), 'John Doe <[EMAIL]>');
		assert.equal(senderDisplay({ from: '[EMAIL]' }), '[EMAIL]');
		// from_name and from_addr are not in backend response for unified
		assert.equal(senderDisplay({ from_name: 'John', from_addr: '[EMAIL]' }), 'John');
		assert.equal(senderDisplay({ from_addr: '[EMAIL]' }), '[EMAIL]');
	});

	it('returns (unknown sender) when from is blank or missing', () => {
		assert.equal(senderDisplay({ from: '' }), '(unknown sender)');
		assert.equal(senderDisplay({ from: null }), '(unknown sender)');
		assert.equal(senderDisplay({}), '(unknown sender)');
		assert.equal(senderDisplay(null), '(unknown sender)');
	});

	it('renders date from date_ts in a time element', () => {
		const html = renderUnifiedRow({
			account_id: 1,
			uid: 10,
			account_email: '[EMAIL]',
			subject: 'Test',
			from: 'Sender',
			date_ts: TEST_TIMESTAMP,
			is_seen: true
		});
		assert.ok(html.includes('<time') || html.includes('data-fm="date"'));
		assert.doesNotMatch(html, /1704067200/);
		assert.ok(html.includes('2024') || html.includes('Jan') || html.includes('January'));
	});

	it('renders separate fields: badge, subject, sender, date', () => {
		const html = renderUnifiedRow({
			account_id: 1,
			uid: 10,
			account_email: '[EMAIL]',
			subject: 'Test Subject',
			from: 'John Doe',
			date_ts: TEST_TIMESTAMP,
			is_seen: true
		});
		assert.ok(html.includes('data-fm="badge"'));
		assert.ok(html.includes('data-fm="subject"'));
		assert.ok(html.includes('data-fm="sender"'));
		assert.ok(html.includes('<time') || html.includes('data-fm="date"'));
		// Fields should be separate spans, not concatenated
		const badgeIdx = html.indexOf('data-fm="badge"');
		const subjectIdx = html.indexOf('data-fm="subject"');
		const senderIdx = html.indexOf('data-fm="sender"');
		assert.ok(badgeIdx >= 0 && subjectIdx > badgeIdx && senderIdx > subjectIdx);
	});
});

describe('renderUnifiedInbox', () => {
	it('renders empty payloads as a notice', () => {
		assert.ok(renderUnifiedInbox({ messages: [] }).includes('data-fm="empty"'));
		assert.ok(renderUnifiedInbox(null).includes('data-fm="empty"'));
	});

	it('does not call an unavailable inbox empty', () => {
		const html = renderUnifiedInbox({ messages: [], source: 'indexed', errors: ['Work: IMAP unavailable'] });
		assert.match(html, /Couldn&#39;t refresh the unified inbox/);
		assert.match(html, /Work: The mailbox could not be refreshed/);
		assert.doesNotMatch(html, /IMAP unavailable/);
		assert.doesNotMatch(html, /Unified inbox is empty/);
	});

	it('labels stale indexed rows when live refresh fails', () => {
		const html = renderUnifiedInbox({ messages: [{ uid: 3, subject: 'Cached row' }], source: 'indexed', errors: ['Work: unavailable'] });
		assert.match(html, /Showing previously indexed messages/);
		assert.match(html, /Cached row/);
	});

	it('shows live results and an escaped warning when some accounts fail', () => {
		const html = renderUnifiedInbox({ messages: [{ uid: 3, subject: 'Live row' }], source: 'live', errors: ['<b>Work</b>: unavailable'] });
		assert.match(html, /Some accounts couldn&#39;t be refreshed/);
		assert.match(html, /&lt;b&gt;Work&lt;\/b&gt;/);
		assert.doesNotMatch(html, /<b>Work<\/b>/);
		assert.match(html, /Live row/);
	});

	it('renders every message exactly once', () => {
		const html = renderUnifiedInbox({
			messages: [{ account_id: 1, uid: 1 }, { account_id: 1, uid: 2 }]
		});
		assert.equal((html.match(/<li data-fm="unified"/g) || []).length, 2);
	});

	it('renders separate account/sender/subject/date fields, not concatenated', () => {
		const html = renderUnifiedInbox({
			messages: [{
				account_id: 1,
				uid: 10,
				account_email: '[EMAIL]',
				subject: 'Test Subject',
				from: 'John Doe <[EMAIL]>',
				date_ts: TEST_TIMESTAMP,
				is_seen: true
			}]
		});
		// Should have separate data-fm elements for each field
		assert.ok(html.includes('data-fm="badge"'));
		assert.ok(html.includes('data-fm="subject"'));
		assert.ok(html.includes('data-fm="sender"'));
		// Date should be rendered in a time element
		assert.ok(html.includes('<time') || html.includes('data-fm="date"'));
		// Fields should be in separate spans, not concatenated into one
		const badgeIdx = html.indexOf('data-fm="badge"');
		const subjectIdx = html.indexOf('data-fm="subject"');
		const senderIdx = html.indexOf('data-fm="sender"');
		assert.ok(badgeIdx >= 0 && subjectIdx > badgeIdx && senderIdx > subjectIdx);
		// Verify no single span contains all three fields
		const subjectSpan = html.substring(html.indexOf('data-fm="subject"'), html.indexOf('</span>', html.indexOf('data-fm="subject"')) + 7);
		assert.ok(!subjectSpan.includes('John Doe'));
		assert.ok(!subjectSpan.includes('[EMAIL]'));
	});

	it('formats date_ts (epoch seconds) as a readable date', () => {
		const html = renderUnifiedInbox({
			messages: [{
				account_id: 1,
				uid: 10,
				account_email: '[EMAIL]',
				subject: 'Test',
				from: 'Sender',
				date_ts: TEST_TIMESTAMP, // 2024-01-01 00:00:00 UTC
				is_seen: true
			}]
		});
		// Should contain a formatted date, not raw timestamp
		assert.doesNotMatch(html, /1704067200/);
		assert.ok(html.includes('2024') || html.includes('Jan') || html.includes('January'));
	});

	it('escapes untrusted error text in warnings', () => {
		const html = renderUnifiedInbox({
			messages: [],
			source: 'live',
			errors: ['<script>alert(1)</script>: IMAP AUTHENTICATE failed']
		});
		assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
		assert.doesNotMatch(html, /<script>/);
		assert.doesNotMatch(html, /IMAP AUTHENTICATE/);
	});

	it('uses concise truthful auth warning without claiming specific mechanism', () => {
		const html = renderUnifiedInbox({
			messages: [],
			source: 'live',
			errors: ['[EMAIL]: IMAP authentication failed']
		});
		// Should not claim a specific auth mechanism like OAUTHBEARER or XOAUTH2
		assert.doesNotMatch(html, /OAUTHBEARER|XOAUTH2|AUTHENTICATE/i);
		// Should show the error but concisely
		assert.match(html, /mail server rejected sign-in/i);
	});
});

describe('runSearch', () => {
	it('passes query and limit', async () => {
		let seen = null;
		const api = { request: async (method, path, options) => { seen = { method, path, options }; return null; } };
		await runSearch(api, { q: 'invoice', limit: 10 });
		assert.deepEqual(seen, {
			method: 'GET',
			path: '/search',
			options: { query: { q: 'invoice', limit: 10 } }
		});
	});

	it('omits empty options', async () => {
		let seen = null;
		const api = { request: async (method, path, options) => { seen = { method, path, options }; return null; } };
		await runSearch(api, {});
		assert.deepEqual(seen.options, { query: {} });
	});
});

describe('loadUnifiedInbox', () => {
	it('passes the limit', async () => {
		let seen = null;
		const api = { request: async (method, path, options) => { seen = { method, path, options }; return null; } };
		await loadUnifiedInbox(api, { limit: 25 });
		assert.deepEqual(seen, {
			method: 'GET',
			path: '/unified-inbox',
			options: { query: { limit: 25 } }
		});
	});
});
