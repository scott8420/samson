// brave_ext.js -- Samson's extension in a real Chromium (Playwright), with
// the real samson-host behind it (s020, CP5). Run by tests/gui_brave_xvfb.sh.
//   node brave_ext.js EXT_DIR LOGIN_URL PROFILE_DIR
// Prints PASS / FAIL lines; exit = failures.
const { chromium } = require('playwright');
const [ext, loginUrl, profile] = process.argv.slice(2);
const ID = 'fkkmjhgnmkkedakphpnahpkgcodhidph';
let fail = 0;
const ok = (name, good, detail) => {
  if (good) console.log('  PASS  ' + name);
  else { fail++; console.log('  FAIL  ' + name + (detail ? '  (' + detail + ')' : '')); }
};
(async () => {
  const ctx = await chromium.launchPersistentContext(profile, {
    headless: false,
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  });
  try {
    const page = await ctx.newPage();
    await page.goto(loginUrl);
    ok('the login page loads', (await page.title()) === 'Sign in');

    const pop = await ctx.newPage();
    await pop.goto(`chrome-extension://${ID}/popup.html`);
    await pop.waitForTimeout(1500);
    ok('the extension has the fixed ID (its key)', (await pop.title()) !== null && pop.url().startsWith(`chrome-extension://${ID}/`));
    const note = await pop.textContent('#note');
    ok('the popup, opened as a page, says to open a sign-in page', /sign-in page first/.test(note), note);
    await pop.screenshot({ path: profile + '/../popup.png' });

    const find = await pop.evaluate(u => ask({ cmd: 'find', url: u }), loginUrl);
    ok('Brave -> samson-host -> Samson: the login for this site', find.ok && find.logins.length === 1 &&
       find.logins[0].title === 'Local' && !('password' in find.logins[0]), JSON.stringify(find));
    const got = await pop.evaluate(([u, id]) => ask({ cmd: 'get', id, url: u }), [loginUrl, find.logins[0].id]);
    ok('get: the user name and password, for this site', got.ok && got.username === 'scott' && got.password === 'p@ss w0rd!', JSON.stringify({ ok: got.ok, error: got.error }));
    const wrong = await pop.evaluate(id => ask({ cmd: 'get', id, url: 'https://example.com/login' }), find.logins[0].id);
    ok('get for another site: refused', !wrong.ok && !('password' in wrong), JSON.stringify(wrong));

    await page.addScriptTag({ path: ext + '/fill.js' });
    const did = await page.evaluate(([u, p]) => samsonFill(u, p), [got.username, got.password]);
    ok('fill.js filled both boxes', did.user && did.pass, JSON.stringify(did));
    const vals = await page.evaluate(() => [document.querySelector('#user').value, document.querySelector('#pw').value,
                                            window.seenInput]);
    ok('the page has them -- and saw input events (as if typed)', vals[0] === 'scott' && vals[1] === 'p@ss w0rd!' && vals[2] >= 2,
       JSON.stringify([vals[0], vals[1] ? '(set)' : '', vals[2]]));
    await page.screenshot({ path: profile + '/../filled.png' });

    // A first page with the user name alone (Google's way).
    await page.goto(loginUrl.replace('/login', '/step1'));
    await page.addScriptTag({ path: ext + '/fill.js' });
    const d1 = await page.evaluate(() => samsonFill('scott@example.com', 'x'));
    ok('a user-name-only page: the user name, no password box touched', d1.user && !d1.pass, JSON.stringify(d1));
  } catch (e) {
    ok('no exception', false, String(e));
  } finally {
    await ctx.close();
  }
  console.log(fail ? `${fail} failed` : 'all passed');
  process.exit(fail);
})();
