import { copyFile, cp, mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

const root = process.cwd();
const outputRoot = path.resolve(process.argv[2] ?? 'frickmail-static');
let staticRoot = path.join(root, 'snappymail/v/0.0.0/static');
const templatesRoot = path.join(root, 'snappymail/v/0.0.0/app/templates/Views');
const themesRoot = path.join(root, 'snappymail/v/0.0.0/themes');

for (const directory of [staticRoot, themesRoot]) {
  await mkdir(directory, { recursive: true });
}

await mkdir(path.join(outputRoot, 'js/min'), { recursive: true });
await cp(staticRoot, outputRoot, { recursive: true });
await cp(path.join(root, 'snappymail/v/0.0.0/themes'), path.join(outputRoot, 'themes'), {
  recursive: true,
});
// Phase 9 standalone app: vanilla ES modules need no bundling, copy as-is
// (unit tests stay out of the production bundle).
await cp(path.join(root, 'frickmail-ui/v1'), path.join(outputRoot, 'v1'), {
  recursive: true,
  filter: (source) => !source.endsWith('.test.mjs'),
});

const pluginFiles = [
  ['plugins/login-oidc/LoginOIDC.js', false],
  ['plugins/frickmail-theme/js/ThemeSwitcher.js', false],
  ['plugins/frickmail-theme/js/KeyboardShortcuts.js', false],
  ['plugins/frickmail-user/js/utils.js', false],
  ['plugins/frickmail-user/js/Login.js', false],
  ['plugins/frickmail-user/js/AccountSwitcher.js', false],
  ['plugins/frickmail-user/js/MailAccountsSettings.js', false],
  ['plugins/frickmail-user/js/TwoFactorSettings.js', false],
  ['plugins/frickmail-user/js/Search.js', false],
  ['plugins/frickmail-user/js/UnifiedInbox.js', false],
  ['plugins/frickmail-user/js/IdentitySettings.js', false],
  ['plugins/frickmail-user/js/Rules.js', false],
  ['plugins/frickmail-user/js/UserPrefs.js', false],
  ['plugins/frickmail-user/js/Notifications.js', false],
  ['plugins/frickmail-user/js/ImportExport.js', false],
  ['plugins/frickmail-user/js/Tasks.js', false],
  ['plugins/frickmail-user/js/SmimeSettings.js', false],
  ['plugins/frickmail-user/js/GraphMailbox.js', false],
];

let plugins = '';
for (const [file] of pluginFiles) {
  plugins += `${await readFile(path.join(root, file), 'utf8')}\n;\n`;
}
for (const directory of ['plugins/calendar/js', 'plugins/contacts-sync/js']) {
  const entries = (await readdir(path.join(root, directory))).filter((entry) => entry.endsWith('.js')).sort();
  for (const entry of entries) {
    plugins += `${await readFile(path.join(root, directory, entry), 'utf8')}\n;\n`;
  }
}

await writeFile(path.join(outputRoot, 'frickmail-plugins.js'), plugins);

const templateEntries = [
  ...(await readdir(templatesRoot, { recursive: true })).filter((entry) => entry.endsWith('.html')),
].sort();
let templates = '';
for (const entry of templateEntries) {
  if (/\/Admin(?:Login|Menu|Pane|Settings[^/]*)\.html$/.test(entry.replace(/\\/g, '/'))) {
    continue;
  }
  const id = path.basename(entry, '.html').replace(/[^a-zA-Z0-9]/g, '');
  const source = await readFile(path.join(templatesRoot, entry), 'utf8');
  const safeSource = source.replace(/<(\/?)script/gi, '<$1x-script');
  templates += `<template id="${id}">${safeSource}</template>`;
}

// Plugin settings templates must ship with the bundle: the assembled plugin
// JS registers settings view models by template id (`rl.addSettingsViewModel`)
// and Knockout resolves the name against `<template id="...">` in the page.
// Unlike PHP's `addTemplate`, nothing serves these at runtime here, so a
// missing entry renders an empty tab (e.g. clicking the Calendar icon opened
// Settings with no calendar).
const pluginTemplateDirs = {
  'plugins/frickmail-user/templates': [
    'FrickmailMailAccountsSettings.html',
    'FrickmailTwoFactorSettingsTab.html',
    'FrickmailUserPrefsTab.html',
    'FrickmailIdentitySettings.html',
    'FrickmailRulesSettings.html',
    'FrickmailSmimeSettings.html',
    'FrickmailImportExportTab.html',
  ],
  'plugins/calendar/templates': ['CalendarSettingsTab.html'],
  'plugins/contacts-sync/templates': ['ContactsSyncSettingsTab.html'],
};
for (const [directory, files] of Object.entries(pluginTemplateDirs)) {
  for (const file of files) {
    const source = await readFile(path.join(root, directory, file), 'utf8');
    const safeSource = source.replace(/<(\/?)script/gi, '<$1x-script');
    templates += `<template id="${path.basename(file, '.html')}">${safeSource}</template>`;
  }
}

const themeFiles = [
  'plugins/frickmail-theme/css/tokens.css',
  'plugins/frickmail-theme/css/layout.css',
  'plugins/frickmail-theme/css/components.css',
  'plugins/frickmail-theme/css/login.css',
];
let themeCss = '';
for (const file of themeFiles) {
  themeCss += `${await readFile(path.join(root, file), 'utf8')}\n`;
}
themeCss += await readFile(
  path.join(root, 'snappymail/v/0.0.0/themes/Default/styles.css'),
  'utf8',
);
await writeFile(path.join(outputRoot, 'frickmail-theme.css'), themeCss);
// The bundled theme CSS references the Default theme background relative
// to the static root (`images/background.jpg`); ship it alongside the
// legacy static images.
await copyFile(
  path.join(root, 'snappymail/v/0.0.0/themes/Default/images/background.jpg'),
  path.join(outputRoot, 'images/background.jpg'),
);
if (!templates.includes('<template id="Login">')) throw new Error('Core Login template missing');

const localizationRoot = path.join(root, 'snappymail/v/0.0.0/app/localization');
const langs = JSON.parse(await readFile(path.join(localizationRoot, 'langs.json'), 'utf8'));
const mergeValue = (target, source) => {
  for (const [key, value] of Object.entries(source)) {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      target[key] ??= {};
      mergeValue(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
};
let language = mergeValue({}, langs);
language = mergeValue(language, JSON.parse(await readFile(path.join(localizationRoot, 'en/user.json'), 'utf8')));
language = mergeValue(language, JSON.parse(await readFile(path.join(localizationRoot, 'en/admin.json'), 'utf8')));
const relativeTime = (
  await readFile(path.join(localizationRoot, 'en/relativetimeformat.js'), 'utf8')
).trim();
const bootLanguage = `document.documentElement.lang='en';rl.I18N=${JSON.stringify(language)};rl.relativeTime=${relativeTime};`;
await writeFile(path.join(outputRoot, 'frickmail-boot-language.js'), bootLanguage);

const bootScript = await readFile(
  path.join(root, 'snappymail/v/0.0.0/static/js/min/boot.min.js'),
  'utf8',
);
// The legacy template inlines the boot CSS in `<style id="app-boot-css">`
// before the app stylesheet. It carries the viewport contract (`body#rl-app`
// is `100vh`/`100dvh`, so `#rl-content`/`#rl-right`/`#V-MailMessageView` own
// their scrolling) plus the base margin/box-sizing reset. Without it the
// document itself scrolls — the whole main view, top bar included, moves when
// reading a long message.
const bootCss = await readFile(
  path.join(root, 'snappymail/v/0.0.0/static/css/boot.min.css'),
  'utf8',
);
const indexHtml = `<!doctype html>
<html lang="en" class="rl-started-trigger">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Frickmail</title>
<style id="app-boot-css">${bootCss}</style>
<link rel="icon" href="/static/apple-touch-icon.png?v=16f58f8a9c0e" type="image/png">
<link rel="apple-touch-icon" href="/static/apple-touch-icon.png?v=16f58f8a9c0e">
<link rel="manifest" href="/static/manifest.json?v=16f58f8a9c0e">
<link rel="stylesheet" href="/static/css/app.min.css"><link rel="stylesheet" href="/static/frickmail-theme.css">
<style id="app-theme-style" data-name="Default"></style></head>
<body id="rl-app" data-admin="0" spellcheck="false">
<div id="rl-loading"><div id="rl-loading-desc">Frickmail</div><i class="icon-spinner"></i></div>
<div id="rl-loading-error" hidden="">An error occurred.</div>
<div id="rl-BadBrowser" hidden="">Unsupported browser</div>
<div id="rl-NoCookie" hidden="">Cookies required</div>
<div id="rl-content" hidden=""><div id="rl-left"></div><div id="rl-right"></div></div>
<div id="rl-popups"></div>
${templates}
<script>${bootScript}${bootLanguage}</script>
</body></html>`;

// `boot.min.js` is the only script the page must reference: it dynamically
// loads `libs.min.js` then `app.min.js` (mirroring the legacy template).
// Referencing those files directly as well double-executes them, which
// re-declares `libs`'s top-level `const TurndownService` and breaks the app.
// Fold the standalone OpenPGP library into `libs` and the assembled plugin
// bundle into `app` so that single boot chain loads everything in order.
const libsPath = path.join(outputRoot, 'js/min/libs.min.js');
const appPath = path.join(outputRoot, 'js/min/app.min.js');
await writeFile(
  libsPath,
  `${await readFile(libsPath, 'utf8')}\n${await readFile(path.join(outputRoot, 'js/min/openpgp.min.js'), 'utf8')}`,
);
await writeFile(appPath, `${await readFile(appPath, 'utf8')}\n${plugins}`);

await writeFile(path.join(outputRoot, 'legacy.html'), indexHtml);

// The single canonical brand icon, byte-identical to
// `frickmail-ui/apple-touch-icon.png`, is served at /static/apple-touch-icon.png
// for the page head, the PWA manifest and the legacy plugin chrome.
await cp(path.join(root, 'frickmail-ui/apple-touch-icon.png'),
  path.join(outputRoot, 'apple-touch-icon.png'));

// The Phase 9 v1 app is the main UI: its screens are Rust-native and it talks
// to `/api/frickmail/v1` directly, so `root_get` serving `index.html` now
// boots the new UI at `/`. The app's entry module and stylesheet are relative
// (`./js/…`, `./css/app.css`) and live under the static mount, so a `<base>`
// resolves them against `/static/v1/`. The legacy shell above is kept in the
// image for reference; rollback is done by re-running the previous image
// (the legacy shell only boots from `/`, so it has no standalone URL).
const v1Entry = await readFile(path.join(root, 'frickmail-ui/v1/index.html'), 'utf8');
if (!v1Entry.includes('<head>')) {
  throw new Error('v1 entry is missing <head>');
}
const v1IndexHtml = v1Entry.replace('<head>', '<head>\n<base href="/static/v1/">');
await writeFile(path.join(outputRoot, 'index.html'), v1IndexHtml);
