// fill.js -- the one thing Samson's extension does to a page (s020, CP5):
// put a user name and a password into the login form, when you clicked a
// login in Samson's popup. Self-contained: Brave runs it IN the page
// (chrome.scripting.executeScript), so it may use nothing from outside.
// Returns what it filled: {user: bool, pass: bool}.
function samsonFill(user, pass) {
  const shown = el => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length) &&
                      getComputedStyle(el).visibility !== 'hidden';
  const usable = [...document.querySelectorAll('input')].filter(i => shown(i) && !i.disabled && !i.readOnly);
  // As if typed: the page's own scripts (React and friends) must see it.
  const put = (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  };
  const looksUser = i => ['text', 'email', 'tel', ''].includes(i.type) || i.autocomplete === 'username';
  const pw = usable.find(i => i.type === 'password');
  let userEl = null;
  if (pw) {   // the nearest box before the password, in the same form
    const scope = pw.form ? [...pw.form.querySelectorAll('input')].filter(i => usable.includes(i)) : usable;
    for (let k = scope.indexOf(pw) - 1; k >= 0; k--) if (looksUser(scope[k])) { userEl = scope[k]; break; }
  }
  if (!userEl)  // a first page that asks for the user name alone (Google, Microsoft)
    userEl = usable.find(i => i.autocomplete === 'username' || i.type === 'email' ||
                              /user|email|login|account/i.test((i.name || '') + ' ' + (i.id || '')));
  const did = {user: false, pass: false};
  if (userEl && user) { put(userEl, user); did.user = true; }
  if (pw && pass) { put(pw, pass); did.pass = true; }
  return did;
}
