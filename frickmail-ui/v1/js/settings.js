// Frickmail v1 settings screen (Phase 9).
//
// Generic preference editor over the v1 `GET`/`PUT /preferences` shape: each
// preference renders by value type (checkbox for booleans, number input for
// numbers, text otherwise), so new server schema keys need no client change.
// Keys and values pass through the shared `escapeHtml`; `collectPatch`
// reads the live DOM back into a patch object. All pure helpers except the
// thin `loadPreferences`/`savePreferences` I/O wrappers are unit-tested.

import { escapeHtml } from './mailbox.js';

/// The three panel toggles of the Thunderbird-like layout, in left-to-right
/// order. `key` is the persisted preference key, so the Settings hub and the
/// three-pane screen agree on one source of truth.
export const THREE_PANE_TOGGLES = [
	{ key: 'threepane_folders', label: 'Folders panel', hint: 'The folder tree on the left.' },
	{ key: 'threepane_list', label: 'Message list panel', hint: 'The messages of the selected folder.' },
	{ key: 'threepane_preview', label: 'Preview panel', hint: 'The reading pane on the right.' }
];

/// Reads one stored toggle as a boolean, defaulting to visible. Pure.
function toggleValue(value) {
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

/// Renders one layout toggle row. Pure.
export function renderThreePaneToggle(key, label, hint, checked) {
	return (
		'<label data-fm="layout-toggle">'
		+ '<input type="checkbox" data-fm="layout-field" data-key="' + escapeHtml(key) + '"'
		+ (checked ? ' checked' : '') + ' />'
		+ '<span data-fm="layout-label">' + escapeHtml(label) + '</span>'
		+ (hint ? '<span data-fm="layout-hint">' + escapeHtml(hint) + '</span>' : '')
		+ '</label>'
	);
}

/// Renders the three-pane visibility form from a `GET /preferences` payload.
/// Pure; a missing preference renders as checked (the default layout).
export function renderThreePaneSettings(preferences) {
	const prefs = preferences && typeof preferences === 'object' && !Array.isArray(preferences)
		? preferences
		: {};
	return (
		'<form data-fm="layout-form">'
		+ THREE_PANE_TOGGLES.map((toggle) => renderThreePaneToggle(
			toggle.key,
			toggle.label,
			toggle.hint,
			toggleValue(prefs[toggle.key])
		)).join('')
		+ '<div class="actions"><button type="submit" data-fm="save">Save</button></div>'
		+ '<div class="status" data-fm="status" role="status"></div>'
		+ '</form>'
	);
}

/// Preference keys owned by the layout form. The generic preferences editor in
/// Settings → General skips them, so each toggle has exactly one control.
export const LAYOUT_PREFERENCE_KEYS = THREE_PANE_TOGGLES.map((toggle) => toggle.key);

/// Drops the layout keys from a `GET /preferences` payload, so the generic
/// editor does not render a second, unlabeled copy of them. Pure.
export function withoutLayoutPreferences(preferences) {
	const prefs = preferences && typeof preferences === 'object' && !Array.isArray(preferences)
		? preferences
		: {};
	const filtered = {};
	for (const [key, value] of Object.entries(prefs)) {
		if (LAYOUT_PREFERENCE_KEYS.indexOf(key) === -1) {
			filtered[key] = value;
		}
	}
	return filtered;
}

/// Reads the three layout toggles back out of a rendered form root. Pure DOM
/// read; keys outside `THREE_PANE_TOGGLES` are ignored, so the patch can only
/// ever carry the three known preference keys.
export function collectThreePanePatch(root) {
	const patch = {};
	for (const field of root.querySelectorAll('[data-fm="layout-field"]')) {
		const key = field.getAttribute('data-key');
		if (!key || !THREE_PANE_TOGGLES.some((toggle) => toggle.key === key)) {
			continue;
		}
		patch[key] = !!field.checked;
	}
	return patch;
}

/// Renders one preference control. Pure.
export function renderPreferenceRow(key, value) {
	const safeKey = escapeHtml(key);
	if (typeof value === 'boolean') {
		return (
			'<label data-fm="row"><input type="checkbox" data-fm="field"'
			+ ' data-key="' + safeKey + '"' + (value ? ' checked' : '') + ' />'
			+ '<span>' + safeKey + '</span></label>'
		);
	}
	if (typeof value === 'number' && Number.isFinite(value)) {
		return (
			'<label data-fm="row">' + safeKey
			+ '<input type="number" data-fm="field" data-key="' + safeKey + '"'
			+ ' value="' + value + '" /></label>'
		);
	}
	return (
		'<label data-fm="row">' + safeKey
		+ '<input type="text" data-fm="field" data-key="' + safeKey + '"'
		+ ' value="' + escapeHtml(value) + '" /></label>'
	);
}

/// Renders the whole preferences form. Pure.
export function renderPreferencesForm(preferences) {
	const entries = preferences && typeof preferences === 'object' && !Array.isArray(preferences)
		? Object.entries(preferences)
		: [];
	if (!entries.length) {
		return '<p data-fm="empty">No preferences available.</p>';
	}
	return (
		'<form data-fm="prefs">'
		+ entries.map(([key, value]) => renderPreferenceRow(key, value)).join('')
		+ '<div class="actions"><button type="submit" data-fm="save">Save</button></div>'
		+ '<div class="status" data-fm="status" role="status"></div>'
		+ '</form>'
	);
}

/// Reads edited values back from a rendered form root. Pure DOM read.
export function collectPreferencesPatch(root) {
	const patch = {};
	for (const field of root.querySelectorAll('[data-fm="field"]')) {
		const key = field.getAttribute('data-key');
		if (!key) {
			continue;
		}
		if (field.type === 'checkbox') {
			patch[key] = field.checked;
		} else if (field.type === 'number') {
			const raw = field.value;
			const numeric = Number(raw);
			patch[key] = raw === '' || !Number.isFinite(numeric) ? null : numeric;
		} else {
			patch[key] = field.value;
		}
	}
	return patch;
}

/// Loads preferences through the client. Thin I/O wrapper.
export async function loadPreferences(api) {
	return api.request('GET', '/preferences');
}

/// Saves a patch through the client. Thin I/O wrapper.
export async function savePreferences(api, preferences) {
	return api.request('PUT', '/preferences', { body: { preferences } });
}
