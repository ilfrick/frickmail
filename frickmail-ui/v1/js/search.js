// Frickmail v1 search and unified-inbox screens (Phase 9).
//
// Pure rendering over the v1 `GET /search` and `GET /unified-inbox`
// shapes plus thin loaders. Subjects, senders, and snippets pass through
// the shared `escapeHtml`; every string the server returns is untrusted
// index data. All pure helpers are unit-tested.

import { escapeHtml, formatTimestamp } from './mailbox.js';

/// Renders the search form with the current query. Pure.
export function renderSearchForm(query) {
	return '<form data-fm="search-form">'
		+ '<input data-fm="q" value="' + escapeHtml(query || '') + '" placeholder="Search mail…">'
		+ '<button type="submit">Search</button>'
		+ '</form>';
}

/// Sender display: name wins, address falls back. Pure.
export function senderDisplay(entry) {
	if (entry && entry.from_name) {
		return String(entry.from_name);
	}
	if (entry && entry.from_addr) {
		return String(entry.from_addr);
	}
	for (const value of [entry?.from_display, entry?.from]) {
		if (typeof value === 'string' && value.trim()) return value.trim();
	}
	return '(unknown sender)';
}

/// Renders one search-result row. Pure.
export function renderSearchRow(result) {
	const subject = escapeHtml(result && result.subject ? result.subject : '(no subject)');
	const sender = escapeHtml(senderDisplay(result));
	const folder = escapeHtml(result && result.folder ? result.folder : '');
	const snippet = escapeHtml(result && result.snippet ? result.snippet : '');
	const account = Number(result && result.account_id) || 0;
	const uid = Number(result && result.imap_uid) || 0;
	return (
		'<li data-fm="result" data-account="' + account + '" data-uid="' + uid + '" data-folder="' + folder + '">'
		+ '<span data-fm="subject">' + subject + '</span>'
		+ '<span data-fm="sender">' + sender + '</span>'
		+ '<span data-fm="folder">' + folder + '</span>'
		+ '<span data-fm="snippet">' + snippet + '</span>'
		+ '</li>'
	);
}

/// Renders the result list for a `GET /search` data payload. Pure.
export function renderSearchResults(data) {
	const results = data && Array.isArray(data.results) ? data.results : [];
	if (!results.length) {
		return '<p data-fm="empty">No messages match.</p>';
	}
	return '<ul data-fm="results">' + results.map(renderSearchRow).join('') + '</ul>';
}

/// Renders one unified-inbox row, with the account badge, sender, subject, date and seen state.
/// Pure.
export function renderUnifiedRow(message) {
	const subject = escapeHtml(message && message.subject ? message.subject : '(no subject)');
	const sender = escapeHtml(senderDisplay(message));
	const account = escapeHtml(message && message.account_email ? message.account_email : '');
	const seen = !!(message && message.is_seen);
	const uid = Number(message && (message.uid || message.imap_uid)) || 0;
	const accountId = Number(message && message.account_id) || 0;
	const dateTs = message && message.date_ts ? Number(message.date_ts) : 0;
	const date = escapeHtml(formatTimestamp(dateTs));
	return (
		'<li data-fm="unified" data-account="' + accountId + '" data-uid="' + uid + '"'
		+ ' data-folder="' + escapeHtml(message?.folder || 'INBOX') + '"'
		+ (seen ? '' : ' data-unseen="1"') + '>'
		+ '<button type="button" data-fm="unified-open"' + (!uid || !accountId ? ' disabled' : '') + '>'
		+ '<span data-fm="badge" title="' + account + '">' + account + '</span>'
		+ '<span data-fm="subject">' + subject + '</span>'
		+ '<span data-fm="sender">' + sender + '</span>'
		+ '<time data-fm="date">' + date + '</time>'
		+ '</button></li>'
	);
}

// The backend prefixes per-account errors with the account label.
function unifiedWarning(error) {
	const colon = error.indexOf(':');
	const label = colon > 0 ? error.slice(0, colon).trim() + ': ' : '';
	const detail = colon > 0 ? error.slice(colon + 1) : error;
	if (/AUTHENTICATIONFAILED|authentication failed|invalid credentials/i.test(detail)) {
		return label + 'The mail server rejected sign-in. Check the account connection in Settings.';
	}
	if (/timed? out|timeout/i.test(detail)) return label + 'The mail server did not answer in time.';
	return label + 'The mailbox could not be refreshed.';
}

/// Renders the list for a `GET /unified-inbox` data payload. Pure.
export function renderUnifiedInbox(data) {
	const messages = data && Array.isArray(data.messages) ? data.messages : [];
	const errors = data && Array.isArray(data.errors)
		? data.errors.filter(error => typeof error === 'string' && error.trim())
		: [];
	let warning = '';
	if (errors.length) {
		const summary = data.source === 'indexed'
			? (messages.length ? "Couldn't refresh the unified inbox. Showing previously indexed messages."
				: "Couldn't refresh the unified inbox. No previously indexed messages are available.")
			: "Some accounts couldn't be refreshed. The results may be incomplete.";
		warning = '<section data-fm="unified-warning" role="status"><p>' + escapeHtml(summary)
			+ '</p><ul>' + errors.map(error => '<li>' + escapeHtml(unifiedWarning(error)) + '</li>').join('') + '</ul></section>';
	}
	if (!messages.length) {
		return warning || '<p data-fm="empty">Unified inbox is empty.</p>';
	}
	return warning + '<ul data-fm="unified">' + messages.map(renderUnifiedRow).join('') + '</ul>';
}

/// Runs a search through the client. Thin I/O wrapper.
export async function runSearch(api, options) {
	const settings = options || {};
	const query = {};
	if (settings.q) {
		query.q = settings.q;
	}
	if (settings.limit) {
		query.limit = settings.limit;
	}
	return api.request('GET', '/search', { query });
}

/// Loads the unified inbox through the client. Thin I/O wrapper.
export async function loadUnifiedInbox(api, options) {
	const settings = options || {};
	const query = {};
	if (settings.limit) {
		query.limit = settings.limit;
	}
	return api.request('GET', '/unified-inbox', { query });
}
