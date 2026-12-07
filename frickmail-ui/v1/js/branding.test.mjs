import { readFile, access } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const htmlPath = new URL('../index.html', import.meta.url);
const assets = new URL('../../../snappymail/v/0.0.0/static/', import.meta.url);
const appBase = new URL('https://fixture.invalid/static/v1/');

test('v1 connects the original favicon, Apple touch icon and PWA manifest', async () => {
	const html = await readFile(htmlPath, 'utf8');
	for (const [rel, asset] of [['icon', 'favicon.svg'], ['apple-touch-icon', 'apple-touch-icon.png'], ['manifest', 'manifest.json']]) {
		const href = html.match(new RegExp(`<link rel="${rel}" href="([^"]+)"`))?.[1];
		assert.ok(href, `missing ${rel} in v1`);
		assert.equal(new URL(href, appBase).pathname, '/static/' + asset);
		await access(new URL(asset, assets));
	}
	const manifest = JSON.parse(await readFile(new URL('manifest.json', assets), 'utf8'));
	assert.equal(manifest.name, 'Frickmail');
	assert.ok(manifest.icons.some(icon => icon.purpose?.includes('maskable')));
	for (const icon of manifest.icons) await access(new URL(icon.src, assets));
});
