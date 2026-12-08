import { readFile, access } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const htmlPath = new URL('../index.html', import.meta.url);
const assets = new URL('../../../snappymail/v/0.0.0/static/', import.meta.url);
const canonicalIcon = new URL('../../../frickmail-ui/apple-touch-icon.png', import.meta.url);
const appBase = new URL('https://fixture.invalid/static/v1/');
const sha256 = buffer => createHash('sha256').update(buffer).digest('hex');

test('v1 serves the canonical app icon for the favicon, Apple touch icon and PWA manifest', async () => {
	const html = await readFile(htmlPath, 'utf8');
	// One canonical asset: the original color 512x512 PNG Nicola designated.
	for (const rel of ['icon', 'apple-touch-icon']) {
		const href = html.match(new RegExp(`<link rel="${rel}" href="([^"]+)"`))?.[1];
		assert.ok(href, `missing ${rel} in v1`);
		assert.equal(new URL(href, appBase).pathname, '/static/apple-touch-icon.png');
	}
	const manifestHref = html.match(/<link rel="manifest" href="([^"]+)"/)?.[1];
	assert.ok(manifestHref, 'missing manifest in v1');
	assert.equal(new URL(manifestHref, appBase).pathname, '/static/manifest.json');
	await access(new URL('apple-touch-icon.png', assets));

	const manifest = JSON.parse(await readFile(new URL('manifest.json', assets), 'utf8'));
	assert.equal(manifest.name, 'Frickmail');
	assert.deepEqual(manifest.icons.map(({ sizes, type, purpose }) => ({ sizes, type, purpose })),
		[{ sizes: '512x512', type: 'image/png', purpose: 'any' }]);
	for (const icon of manifest.icons) {
		assert.ok(icon.src.startsWith('apple-touch-icon.png'), `manifest icon points at ${icon.src}`);
		await access(new URL(icon.src, assets));
	}

	// The served copy must stay byte-identical to the designated source file.
	assert.equal(sha256(await readFile(new URL('apple-touch-icon.png', assets))),
		sha256(await readFile(canonicalIcon)));
});
