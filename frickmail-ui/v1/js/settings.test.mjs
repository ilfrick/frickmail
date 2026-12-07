// Unit tests for the v1 settings screen (Phase 9). Run with:
//   node --test "frickmail-ui/v1/js/*.test.mjs"

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
	LAYOUT_PREFERENCE_KEYS,
	THREE_PANE_TOGGLES,
	collectPreferencesPatch,
	collectThreePanePatch,
	loadPreferences,
	renderPreferencesForm,
	renderPreferenceRow,
	renderThreePaneSettings,
	renderThreePaneToggle,
	savePreferences,
	withoutLayoutPreferences
} from './settings.js';

describe('renderPreferenceRow', () => {
	it('escapes keys and branches on value type', () => {
		const checked = renderPreferenceRow('flag', true);
		assert.ok(checked.includes('type="checkbox"'));
		assert.ok(checked.includes(' checked'));

		const number = renderPreferenceRow('limit', 80);
		assert.ok(number.includes('type="number"'));
		assert.ok(number.includes('value="80"'));

		const text = renderPreferenceRow('name', 'Ada');
		assert.ok(text.includes('type="text"'));
		assert.ok(text.includes('value="Ada"'));
	});

	it('neutralizes markup in keys and values', () => {
		const html = renderPreferenceRow('a"><script>', '<b>');
		assert.ok(!html.includes('<script>'));
		assert.ok(html.includes('a&quot;&gt;&lt;script&gt;'));
		assert.ok(html.includes('value="&lt;b&gt;"'));
	});
});

describe('renderPreferencesForm', () => {
	it('renders empty objects as a notice', () => {
		assert.ok(renderPreferencesForm({}).includes('data-fm="empty"'));
		assert.ok(renderPreferencesForm(null).includes('data-fm="empty"'));
		assert.ok(renderPreferencesForm([1]).includes('data-fm="empty"'));
	});

	it('renders one row per preference', () => {
		const html = renderPreferencesForm({ a_bool: true, a_num: 3, a_str: 'x' });
		assert.equal((html.match(/data-fm="row"/g) || []).length, 3);
		assert.ok(html.includes('data-fm="save"'));
	});
});

describe('collectPreferencesPatch', () => {
	function fakeRoot(fields) {
		return {
			querySelectorAll: () => fields.map((field) => ({
				getAttribute: (name) => (name === 'data-key' ? field.key : null),
				type: field.type,
				checked: !!field.checked,
				value: field.value === undefined ? '' : field.value
			}))
		};
	}

	it('reads checkbox, number, and text fields', () => {
		const patch = collectPreferencesPatch(fakeRoot([
			{ key: 'flag', type: 'checkbox', checked: true },
			{ key: 'limit', type: 'number', value: '80' },
			{ key: 'name', type: 'text', value: 'Ada' },
			{ key: '', type: 'text', value: 'skipped' }
		]));
		assert.deepEqual(patch, { flag: true, limit: 80, name: 'Ada' });
	});

	it('maps blank or non-numeric numbers to null', () => {
		const patch = collectPreferencesPatch(fakeRoot([
			{ key: 'limit', type: 'number', value: '' },
			{ key: 'other', type: 'number', value: 'abc' }
		]));
		assert.deepEqual(patch, { limit: null, other: null });
	});
});

describe('three-pane layout toggles', () => {
	it('lists the three panel keys in left-to-right order', () => {
		assert.deepEqual(LAYOUT_PREFERENCE_KEYS, [
			'threepane_folders',
			'threepane_list',
			'threepane_preview'
		]);
		assert.equal(THREE_PANE_TOGGLES.length, 3);
		for (const toggle of THREE_PANE_TOGGLES) {
			assert.ok(toggle.label);
			assert.ok(toggle.hint);
		}
	});

	it('renders one checkbox per panel, all checked by default', () => {
		const html = renderThreePaneSettings({});
		assert.equal((html.match(/data-fm="layout-field"/g) || []).length, 3);
		assert.equal((html.match(/ checked/g) || []).length, 3);
		assert.ok(html.includes('data-key="threepane_folders"'));
		assert.ok(html.includes('data-key="threepane_list"'));
		assert.ok(html.includes('data-key="threepane_preview"'));
		assert.ok(html.includes('data-fm="save"'));
	});

	it('reflects saved values and tolerates junk input', () => {
		const html = renderThreePaneSettings({
			threepane_folders: false,
			threepane_list: '0',
			threepane_preview: 1
		});
		assert.equal((html.match(/ checked/g) || []).length, 1);
		assert.ok(html.includes('data-key="threepane_preview" checked'));
		assert.equal(
			(renderThreePaneSettings(null).match(/ checked/g) || []).length,
			3
		);
		assert.equal(
			(renderThreePaneSettings([1]).match(/ checked/g) || []).length,
			3
		);
	});

	it('escapes labels and hints', () => {
		const html = renderThreePaneToggle('k"><x', '<b>', '<i>', true);
		assert.ok(!html.includes('<b>'));
		assert.ok(!html.includes('<i>'));
		assert.ok(!html.includes('<x'));
	});

	it('drops the layout keys from the generic editor blob', () => {
		const rest = withoutLayoutPreferences({
			threepane_folders: false,
			threepane_list: true,
			threepane_preview: true,
			unified_inbox_limit: 40
		});
		assert.deepEqual(rest, { unified_inbox_limit: 40 });
		assert.deepEqual(withoutLayoutPreferences(null), {});
	});

	it('collects only the three known layout keys', () => {
		const root = {
			querySelectorAll: () => [
				{ getAttribute: () => 'threepane_folders', checked: true },
				{ getAttribute: () => 'threepane_list', checked: false },
				{ getAttribute: () => 'threepane_preview', checked: true },
				{ getAttribute: () => 'unified_inbox_limit', checked: false },
				{ getAttribute: () => null, checked: false }
			]
		};
		assert.deepEqual(collectThreePanePatch(root), {
			threepane_folders: true,
			threepane_list: false,
			threepane_preview: true
		});
	});

	it('round-trips a saved layout back through the form', async () => {
		const saved = {};
		const api = {
			request: async (method, path, options) => {
				assert.equal(method, 'PUT');
				assert.equal(path, '/preferences');
				Object.assign(saved, options.body.preferences);
				return { preferences: { ...saved } };
			}
		};
		const root = {
			querySelectorAll: () => [
				{ getAttribute: () => 'threepane_folders', checked: false },
				{ getAttribute: () => 'threepane_list', checked: true },
				{ getAttribute: () => 'threepane_preview', checked: false }
			]
		};
		await savePreferences(api, collectThreePanePatch(root));
		assert.deepEqual(saved, {
			threepane_folders: false,
			threepane_list: true,
			threepane_preview: false
		});
		const html = renderThreePaneSettings(saved);
		assert.equal((html.match(/ checked/g) || []).length, 1);
	});
});

describe('preferences I/O', () => {
	it('loads and saves through the client', async () => {
		const seen = [];
		const api = {
			request: async (method, path, options) => {
				seen.push({ method, path, options });
				return { preferences: {} };
			}
		};
		await loadPreferences(api);
		assert.deepEqual(seen[0], { method: 'GET', path: '/preferences', options: undefined });
		await savePreferences(api, { a: 1 });
		assert.equal(seen[1].method, 'PUT');
		assert.equal(seen[1].path, '/preferences');
		assert.deepEqual(seen[1].options, { body: { preferences: { a: 1 } } });
	});
});
