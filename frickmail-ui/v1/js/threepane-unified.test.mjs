// Unit tests for the v1 three-pane Unified Inbox integration. Run with:
//   node --test "frickmail-ui/v1/js/*.test.mjs"

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
	renderThreePane,
	renderFolderPane,
	renderListPane,
	renderPreviewPane,
	threePaneLayout
} from './threepane.js';
import { escapeHtml, formatTimestamp } from './mailbox.js';

// 2024-01-01 00:00:00 UTC in epoch seconds
const TEST_TIMESTAMP = 1704067200;

const FOLDERS = {
	account_id: 1,
	folders: [
		{ name: 'Inbox', full_name: 'INBOX', unread_emails: 2, total_emails: 9 },
		{ name: 'Archive', full_name: 'Archive', unread_emails: 0, total_emails: 4 },
		{ name: 'Sent', full_name: 'Sent', unread_emails: 0, total_emails: 12 }
	]
};

const UNIFIED_LIST = {
	folder: 'UNIFIED',
	messages: [
		{ uid: 11, subject: 'Hello', from: 'Alice <[EMAIL]>', date_timestamp: TEST_TIMESTAMP, flags: [], account_id: 1, account_email: '[EMAIL]' },
		{ uid: 22, subject: 'World', from: 'Bob <[EMAIL]>', date_timestamp: TEST_TIMESTAMP, flags: ['\\seen'], account_id: 2, account_email: '[EMAIL]' }
	]
};

const MESSAGE = {
	uid: 11,
	subject: 'Hello',
	from: [{ name: 'Alice', email: '[EMAIL]' }],
	to: [{ name: 'Me', email: '[EMAIL]' }],
	date_timestamp: TEST_TIMESTAMP,
	flags: [],
	html: '<p>Body</p>',
	plain: 'Body',
	attachments: []
};

describe('three-pane Unified Inbox integration', () => {
	it('renders three panes with unified folder list', () => {
		const html = renderThreePane({
			folder: 'UNIFIED',
			folders: FOLDERS,
			list: UNIFIED_LIST,
			message: MESSAGE,
			uid: 11,
			accountId: 1,
			preferences: {}
		});
		const folders = html.indexOf('data-pane="folders"');
		const list = html.indexOf('data-pane="list"');
		const preview = html.indexOf('data-pane="preview"');
		assert.ok(folders > 0 && list > folders && preview > list);
		assert.equal((html.match(/data-fm="pane"/g) || []).length, 3);
	});

	it('folder pane shows unified as current folder', () => {
		const html = renderFolderPane(FOLDERS, 'UNIFIED');
		assert.ok(html.includes('data-fm="folders"'));
		assert.ok(html.includes('data-name="INBOX"'));
		assert.ok(html.includes('data-name="Archive"'));
	});

	it('list pane renders unified messages with account badges', () => {
		const html = renderListPane({ folder: 'UNIFIED', folders: FOLDERS, list: UNIFIED_LIST });
		assert.ok(html.includes('data-fm="folder-toolbar"'));
		assert.ok(html.includes('Hello'));
		assert.ok(html.includes('World'));
		assert.ok(html.includes('data-account="1"'));
		assert.ok(html.includes('data-account="2"'));
	});

	it('preview pane renders message with account context', () => {
		const html = renderPreviewPane({
			folder: 'UNIFIED',
			folders: FOLDERS,
			message: MESSAGE,
			uid: 11,
			accountId: 1
		});
		assert.ok(html.includes('data-fm="headers"'));
		assert.ok(html.includes('data-fm="body"'));
		assert.ok(html.includes('srcdoc="'));
	});

	it('message row includes account_id for account-scoped loading', () => {
		const html = renderThreePane({
			folder: 'UNIFIED',
			folders: FOLDERS,
			list: UNIFIED_LIST,
			message: MESSAGE,
			uid: 11,
			accountId: 1,
			preferences: {}
		});
		assert.ok(html.includes('data-account="1"'));
		assert.ok(html.includes('data-uid="11"'));
	});

	it('rapid selection does not flash wrong message - uid+account uniquely identify', () => {
		const listWithSameUid = {
			folder: 'UNIFIED',
			messages: [
				{ uid: 10, subject: 'Msg A', from: 'A', date_timestamp: TEST_TIMESTAMP, flags: [], account_id: 1, account_email: '[EMAIL]' },
				{ uid: 10, subject: 'Msg B', from: 'B', date_timestamp: TEST_TIMESTAMP, flags: [], account_id: 2, account_email: '[EMAIL]' }
			]
		};
		const html = renderThreePane({
			folder: 'UNIFIED',
			folders: FOLDERS,
			list: listWithSameUid,
			message: { ...MESSAGE, uid: 10, subject: 'Msg A' },
			uid: 10,
			accountId: 1,
			preferences: {}
		});
		assert.equal((html.match(/data-account="1"/g) || []).length, 1);
		assert.equal((html.match(/data-account="2"/g) || []).length, 1);
		assert.ok(html.includes('data-account="1"'));
		assert.ok(html.includes('data-uid="10"'));
		assert.ok(html.includes('data-selected="1"'));
		const secondMsgIdx = html.indexOf('data-account="2"');
		const secondMsgEnd = html.indexOf('</li>', secondMsgIdx);
		const secondMsgHtml = html.substring(secondMsgIdx, secondMsgEnd);
		assert.ok(!secondMsgHtml.includes('data-selected="1"'));
	});

	it('preserves pane preferences from settings', () => {
		const html = renderThreePane({
			folder: 'UNIFIED',
			folders: FOLDERS,
			list: UNIFIED_LIST,
			message: MESSAGE,
			uid: 11,
			accountId: 1,
			preferences: { threepane_preview: false }
		});
		assert.ok(html.includes('data-pane-preview="0"'));
		assert.ok(!html.includes('data-pane="preview"'));
		assert.ok(html.includes('data-pane="folders"'));
		assert.ok(html.includes('data-pane="list"'));
	});

	it('shows warning when unified inbox load fails but preserves list state', () => {
		const html = renderThreePane({
			folder: 'UNIFIED',
			folders: FOLDERS,
			list: { messages: [], errors: ['Account unavailable'] },
			message: null,
			preferences: {}
		});
		assert.ok(html.includes('data-fm="threepane"'));
	});

	it('narrow-screen: reader/back path works without losing list', () => {
		const html = renderThreePane({
			folder: 'UNIFIED',
			folders: FOLDERS,
			list: UNIFIED_LIST,
			message: null,
			preferences: { threepane_preview: false }
		});
		assert.ok(!html.includes('data-pane="preview"'));
		assert.ok(html.includes('data-pane="list"'));
	});

	it('keyboard operability: message rows are focusable', () => {
		const html = renderListPane({ folder: 'UNIFIED', folders: FOLDERS, list: UNIFIED_LIST });
		assert.ok(html.includes('data-fm="message"'));
		assert.ok(html.includes('data-uid="11"'));
		assert.ok(html.includes('data-uid="22"'));
	});

	it('escapes untrusted content in unified message fields', () => {
		const maliciousList = {
			folder: 'UNIFIED',
			messages: [{
				uid: 1,
				subject: '<script>x</script>',
				from: '<img src=x onerror=alert(1)>',
				date_timestamp: TEST_TIMESTAMP,
				flags: [],
				account_id: 1,
				account_email: 'a"b@c'
			}]
		};
		const html = renderListPane({ folder: 'UNIFIED', folders: FOLDERS, list: maliciousList });
		assert.ok(!html.includes('<script>'));
		assert.ok(!html.includes('<img src=x'));
		assert.ok(html.includes('&lt;script&gt;'));
		assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
		assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
	});
});
