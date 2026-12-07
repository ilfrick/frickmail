// Unit tests for the v1 three-pane mail screen (the default layout). Run with:
//   node --test "frickmail-ui/v1/js/*.test.mjs"

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
	THREE_PANE_KEYS,
	renderBodyFrame,
	renderFolderPane,
	renderListPane,
	renderPreviewPane,
	renderThreePane,
	threePaneLayout
} from './threepane.js';

const FOLDERS = {
	account_id: 1,
	folders: [
		{ name: 'Inbox', full_name: 'INBOX', unread_emails: 2, total_emails: 9 },
		{ name: 'Archive', full_name: 'Archive', unread_emails: 0, total_emails: 4 }
	]
};

const LIST = {
	folder: 'INBOX',
	messages: [
		{ uid: 11, subject: 'Hello', from: 'ada@example.test', date_timestamp: 1735689600, flags: [] },
		{ uid: 12, subject: 'Read', from: 'bob@example.test', date_timestamp: 1735689600, flags: ['\\seen'] }
	]
};

const MESSAGE = {
	uid: 11,
	subject: 'Hello',
	from: 'ada@example.test',
	to: 'me@example.test',
	date_timestamp: 1735689600,
	flags: [],
	html: '<p>Body</p>',
	plain: 'Body',
	attachments: []
};

describe('THREE_PANE_KEYS', () => {
	it('lists the three panel preference keys left to right', () => {
		assert.deepEqual(THREE_PANE_KEYS, [
			'threepane_folders',
			'threepane_list',
			'threepane_preview'
		]);
	});
});

describe('threePaneLayout', () => {
	it('shows every panel by default', () => {
		assert.deepEqual(threePaneLayout(undefined), { folders: true, list: true, preview: true });
		assert.deepEqual(threePaneLayout(null), { folders: true, list: true, preview: true });
		assert.deepEqual(threePaneLayout({}), { folders: true, list: true, preview: true });
		assert.deepEqual(threePaneLayout([1, 2]), { folders: true, list: true, preview: true });
	});

	it('honours each persisted flag independently', () => {
		assert.deepEqual(
			threePaneLayout({ threepane_folders: false }),
			{ folders: false, list: true, preview: true }
		);
		assert.deepEqual(
			threePaneLayout({ threepane_preview: false }),
			{ folders: true, list: true, preview: false }
		);
		assert.deepEqual(
			threePaneLayout({ threepane_list: false }),
			{ folders: true, list: false, preview: false }
		);
	});

	it('reads the string and numeric shapes a stored blob can carry', () => {
		assert.equal(threePaneLayout({ threepane_folders: '0' }).folders, false);
		assert.equal(threePaneLayout({ threepane_folders: 'false' }).folders, false);
		assert.equal(threePaneLayout({ threepane_folders: 0 }).folders, false);
		assert.equal(threePaneLayout({ threepane_folders: '' }).folders, false);
		assert.equal(threePaneLayout({ threepane_folders: '1' }).folders, true);
		assert.equal(threePaneLayout({ threepane_folders: 1 }).folders, true);
		assert.equal(threePaneLayout({ threepane_folders: true }).folders, true);
	});

	it('hides the preview pane whenever the list is hidden', () => {
		const layout = threePaneLayout({ threepane_list: false, threepane_preview: true });
		assert.equal(layout.list, false);
		assert.equal(layout.preview, false);
	});

	it('keeps the folder tree on when every panel is hidden', () => {
		const layout = threePaneLayout({
			threepane_folders: false,
			threepane_list: false,
			threepane_preview: false
		});
		assert.deepEqual(layout, { folders: true, list: false, preview: false });
	});

	it('never returns an empty layout', () => {
		for (const preferences of [{}, { threepane_folders: false }, { threepane_list: false }]) {
			const layout = threePaneLayout(preferences);
			assert.ok(layout.folders || layout.list || layout.preview);
		}
	});
});

describe('renderThreePane', () => {
	it('renders the three panes in left-to-right order', () => {
		const html = renderThreePane({
			folder: 'INBOX',
			folders: FOLDERS,
			list: LIST,
			message: MESSAGE,
			uid: 11,
			preferences: {}
		});
		const folders = html.indexOf('data-pane="folders"');
		const list = html.indexOf('data-pane="list"');
		const preview = html.indexOf('data-pane="preview"');
		assert.ok(folders > 0 && list > folders && preview > list);
		assert.equal((html.match(/data-fm="pane"/g) || []).length, 3);
	});

	it('marks the container with the resolved layout flags', () => {
		const html = renderThreePane({
			folder: 'INBOX',
			folders: FOLDERS,
			list: LIST,
			preferences: { threepane_preview: false }
		});
		assert.ok(html.startsWith('<div data-fm="threepane"'));
		assert.ok(html.includes('data-pane-folders="1"'));
		assert.ok(html.includes('data-pane-list="1"'));
		assert.ok(html.includes('data-pane-preview="0"'));
	});

	it('prefers an already resolved layout over preferences', () => {
		const html = renderThreePane({
			folders: FOLDERS,
			list: LIST,
			layout: { folders: true, list: false, preview: false },
			preferences: {}
		});
		assert.ok(html.includes('data-pane-list="0"'));
		assert.ok(!html.includes('data-pane="list"'));
		assert.ok(html.includes('data-pane="folders"'));
	});

	it('omits a hidden pane entirely instead of blanking it', () => {
		const withoutPreview = renderThreePane({
			folder: 'INBOX',
			folders: FOLDERS,
			list: LIST,
			message: MESSAGE,
			uid: 11,
			preferences: { threepane_preview: false }
		});
		assert.ok(!withoutPreview.includes('data-pane="preview"'));
		assert.ok(withoutPreview.includes('data-pane="list"'));

		const onlyList = renderThreePane({
			folder: 'INBOX',
			folders: FOLDERS,
			list: LIST,
			preferences: { threepane_folders: false, threepane_preview: false }
		});
		assert.ok(!onlyList.includes('data-pane="folders"'));
		assert.ok(!onlyList.includes('data-pane="preview"'));
		assert.equal((onlyList.match(/data-fm="pane"/g) || []).length, 1);
	});

	it('marks the message open in the reading pane as the current row', () => {
		const html = renderThreePane({
			folder: 'INBOX',
			folders: FOLDERS,
			list: LIST,
			message: MESSAGE,
			uid: 11,
			preferences: {}
		});
		assert.ok(html.includes('data-uid="11" data-unseen="1" data-selected="1"'));
		assert.ok(html.includes('data-uid="12" data-selected="1"') === false);
	});

	it('shows the empty state until a message is selected', () => {
		const html = renderThreePane({
			folder: 'INBOX',
			folders: FOLDERS,
			list: LIST,
			message: null,
			preferences: {}
		});
		assert.ok(html.includes('Select a message to read it here.'));
		assert.ok(!html.includes('data-fm="body"'));
	});

	it('escapes message metadata instead of emitting markup', () => {
		const html = renderThreePane({
			folder: 'INBOX',
			folders: FOLDERS,
			list: { messages: [{ uid: 3, subject: '<script>x</script>', from: '"<b>"@x', flags: [] }] },
			message: {
				uid: 3,
				subject: '<img src=x onerror=alert(1)>',
				from: '<script>alert(1)</script>',
				to: 'a"b@example.test',
				plain: '<script>body()</script>',
				flags: []
			},
			uid: 3,
			preferences: {}
		});
		assert.ok(!html.includes('<script>'));
		assert.ok(!html.includes('<img src=x'));
		assert.ok(!html.includes('<b>"'));
		assert.ok(html.includes('&lt;script&gt;'));
		assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
	});
});

describe('pane renderers', () => {
	it('renders the folder tree with the current folder marked', () => {
		const html = renderFolderPane(FOLDERS, 'INBOX');
		assert.ok(html.includes('data-fm="folders"'));
		assert.ok(html.includes('data-name="INBOX" data-current="1"'));
		assert.ok(html.includes('data-name="Archive"'));
	});

	it('renders the list pane header and rows', () => {
		const html = renderListPane({ folder: 'INBOX', folders: FOLDERS, list: LIST });
		assert.ok(html.includes('data-fm="folder-toolbar"'));
		assert.ok(html.includes('data-fm="current-folder"'));
		assert.ok(html.includes('Hello'));
		assert.ok(html.includes('data-fm="status"'));
	});

	it('renders the reading pane with header and body frame', () => {
		const html = renderPreviewPane({
			folder: 'INBOX',
			folders: FOLDERS,
			message: MESSAGE,
			uid: 11,
			accountId: 4
		});
		assert.ok(html.includes('data-fm="headers"'));
		assert.ok(html.includes('data-fm="body"'));
		assert.ok(html.includes('srcdoc="'));
	});

	it('renders plain-text bodies without a frame', () => {
		const html = renderPreviewPane({
			folder: 'INBOX',
			message: { uid: 1, subject: 'x', plain: '<b>raw</b>' }
		});
		assert.ok(html.includes('data-fm="body-plain"'));
		assert.ok(html.includes('&lt;b&gt;raw&lt;/b&gt;'));
	});

	it('escapes the body document for the srcdoc attribute', () => {
		const html = renderBodyFrame('<p>"x"</p>');
		assert.ok(html.includes('sandbox=""'));
		assert.ok(html.includes('srcdoc="&lt;p&gt;&quot;x&quot;&lt;/p&gt;"'));
	});
});
