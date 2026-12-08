// Frickmail v1 three-pane mail screen (Thunderbird-like layout).
//
// The default mail screen: the folder tree on the left, the message list for
// the selected folder in the middle, the reading pane for the selected
// message on the right. Everything here is a pure string builder over the same
// v1 payloads the single-pane screens already use (`GET /folders`,
// `GET /messages`, `GET /messages/{uid}`), so the whole layout is unit-tested
// under plain `node --test` with no DOM; the shell in `index.html` only loads
// data, paints one pane at a time, and wires clicks.
//
// Panel visibility comes from three boolean preferences — `threepane_folders`,
// `threepane_list`, `threepane_preview` — persisted through the same
// `GET`/`PUT /preferences` endpoint as the rest of the Settings hub, so the
// choice follows the user across browsers and devices.

import { renderFolderToolbar, renderMessageToolbar } from './actions.js';
import { renderFolderList } from './folders.js';
import { escapeHtml, renderMailbox } from './mailbox.js';
import { renderAttachments, renderMessageHeader, selectMessageBody } from './message.js';
import { readerDocument, rewriteCidSources } from './reader.js';

/// Preference keys backing the three panel toggles, in left-to-right order.
export const THREE_PANE_KEYS = ['threepane_folders', 'threepane_list', 'threepane_preview'];

/// Reads one stored preference as a visibility flag. Missing/unknown values
/// mean "visible", which is the layout a mail client is expected to open with.
/// Pure.
function visibilityFlag(value) {
	if (value === undefined || value === null) {
		return true;
	}
	if (typeof value === 'boolean') {
		return value;
	}
	if (typeof value === 'number') {
		return value !== 0;
	}
	if (typeof value === 'string') {
		const text = value.trim().toLowerCase();
		return text !== '' && text !== '0' && text !== 'false';
	}
	return true;
}

/// Maps a `GET /preferences` payload onto the three panel flags. Pure.
///
/// Two combinations cannot be honoured as stored, because they would leave the
/// screen unusable:
///   * a preview pane with no message list — the list is where a message is
///     picked, so hiding the list hides the preview too;
///   * every panel hidden — there would be no way back to the mail, so the
///     folders panel stays on.
export function threePaneLayout(preferences) {
	const prefs = preferences && typeof preferences === 'object' && !Array.isArray(preferences)
		? preferences
		: {};
	const layout = {
		folders: visibilityFlag(prefs.threepane_folders),
		list: visibilityFlag(prefs.threepane_list),
		preview: visibilityFlag(prefs.threepane_preview)
	};
	if (!layout.list) {
		layout.preview = false;
	}
	if (!layout.folders && !layout.list) {
		layout.folders = true;
	}
	return layout;
}

/// The panel flags for a screen context: an explicit `layout` wins, otherwise
/// the persisted `preferences` are read. Pure.
function layoutFrom(context) {
	const settings = context || {};
	if (settings.layout && typeof settings.layout === 'object') {
		return settings.layout;
	}
	return threePaneLayout(settings.preferences);
}

/// Escapes a full HTML document for use as an `iframe` `srcdoc` attribute.
/// Pure; mirrors what the DOM does when the shell assigns `srcdoc`.
export function renderBodyFrame(documentHtml) {
	return (
		'<iframe data-fm="body" sandbox="" title="Message body" srcdoc="'
		+ escapeHtml(documentHtml)
		+ '"></iframe>'
	);
}

/// The folders pane content: a heading plus the shared folder list. Pure.
export function renderFolderPane(folders, selected) {
	return (
		'<div data-fm="pane-head"><strong>Folders</strong></div>'
		+ renderFolderList(folders, selected)
	);
}

/// The message list pane content: the folder toolbar (current folder, unread
/// count, refresh / mark-all-read / empty) above the list itself. Pure.
/// For unified inbox, `selectedAccount` ensures only the message matching both
/// uid and account_id is marked as selected.
export function renderListPane(context) {
	const settings = context || {};
	const folder = typeof settings.folder === 'string' && settings.folder ? settings.folder : 'INBOX';
	const folders = settings.folders || { folders: [] };
	const list = folders && Array.isArray(folders.folders) ? folders.folders : [];
	const folderData = list.find((item) => item && item.full_name === folder) || {};
	return (
		renderFolderToolbar({ folder, folders, folderData })
		+ renderMailbox(settings.list, settings.uid, settings.accountId)
		+ '<p data-fm="status"></p>'
	);
}

/// The reading pane content for the selected message: the action toolbar, the
/// header, the privacy bar for held-back remote images, the body, and the
/// attachments. With no message selected it renders the empty state. Pure.
export function renderPreviewPane(context) {
	const settings = context || {};
	const folder = typeof settings.folder === 'string' ? settings.folder : '';
	const message = settings.message;
	if (!message || typeof message !== 'object') {
		return (
			'<div data-fm="pane-head"><strong>Reading pane</strong></div>'
			+ '<p data-fm="empty">Select a message to read it here.</p>'
		);
	}
	const uid = Number(settings.uid) || Number(message.uid) || 0;
	// Attachment URLs are built from this context, exactly like the
	// single-pane reader, so inline (`cid:`) images keep resolving.
	const attachmentContext = { folder, uid, accountId: settings.accountId };
	const selected = selectMessageBody(message);

	let imageBar = '';
	let viewer = '';
	if (selected.kind === 'html') {
		const html = rewriteCidSources(selected.body, message.attachments, attachmentContext);
		const prepared = readerDocument(html, { allowRemote: settings.allowRemote === true });
		if (prepared.blocked > 0) {
			imageBar = '<div data-fm="image-bar">'
				+ '<span>Remote images are blocked to protect your privacy.</span>'
				+ '<button type="button" data-fm="show-images">Show images</button>'
				+ '</div>';
		}
		viewer = renderBodyFrame(prepared.document);
	} else if (selected.kind === 'plain') {
		viewer = '<pre data-fm="body-plain">' + escapeHtml(selected.body) + '</pre>';
	} else {
		viewer = '<p data-fm="empty">This message has no readable body.</p>';
	}

	return (
		'<div data-fm="pane-head"><strong>Reading pane</strong></div>'
		+ (settings.readOnly ? '' : renderMessageToolbar({ folder, folders: settings.folders, message, unifiedActions: settings.unifiedActions }))
		+ renderMessageHeader(message)
		+ imageBar
		+ viewer
		+ renderAttachments(message, attachmentContext)
	);
}

/// One pane wrapper. Hidden panels are not rendered at all; the container's
/// `data-pane-*` attributes tell the CSS grid how many columns to use. Pure.
function renderPane(name, content) {
	return (
		'<section data-fm="pane" data-pane="' + name + '">'
		+ content
		+ '</section>'
	);
}

/// The whole three-pane screen. `context` is
/// `{folder, folders, list, message, uid, accountId, allowRemote}` plus either
/// `layout` (already resolved) or `preferences` (persisted values). Pure.
export function renderThreePane(context) {
	const settings = context || {};
	const layout = layoutFrom(settings);
	const flag = (visible) => (visible ? '1' : '0');
	const panes = [];
	if (layout.folders) {
		panes.push(renderPane('folders', renderFolderPane(settings.folders, settings.folder)));
	}
	if (layout.list) {
		panes.push(renderPane('list', settings.listMarkup ?? renderListPane(settings)));
	}
	if (layout.preview) {
		panes.push(renderPane('preview', settings.previewMarkup ?? renderPreviewPane(settings)));
	}
	return (
		'<div data-fm="threepane"' + (settings.unified ? ' data-unified="1"' : '')
		+ ' data-pane-folders="' + flag(layout.folders) + '"'
		+ ' data-pane-list="' + flag(layout.list) + '"'
		+ ' data-pane-preview="' + flag(layout.preview) + '"'
		+ '>' + panes.join('') + '</div>'
	);
}
