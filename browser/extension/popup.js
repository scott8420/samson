// popup.js -- Samson's popup (s020, CP5). Asks samson-host (Samson, on
// this computer) for the logins of the website in the current tab, and
// fills the one you click. Nothing happens without that click; nothing is
// kept here.
const HOST = 'io.github.example.samson';
const $ = id => document.getElementById(id);

function ask(msg) {
  return new Promise(resolve => {
    chrome.runtime.sendNativeMessage(HOST, msg, reply => {
      if (chrome.runtime.lastError)
        resolve({ok: false, error: 'Samson\'s helper is not set up for Brave -- in the samson folder run tools/install-brave.sh (' +
                                    chrome.runtime.lastError.message + ')'});
      else resolve(reply || {ok: false, error: 'no answer from Samson'});
    });
  });
}

function say(text, bad) { $('note').textContent = text; $('note').className = bad ? 'bad' : ''; }

async function main() {
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  if (!tab || !tab.url || !/^https?:/.test(tab.url)) { say('Open a website\'s sign-in page first.'); return; }
  const r = await ask({cmd: 'find', url: tab.url});
  if (!r.ok) {
    say(r.error, !r.locked);
    if (r.locked) {
      $('open').hidden = false;
      $('open').onclick = async () => { await ask({cmd: 'open'}); window.close(); };
    }
    return;
  }
  $('site').textContent = r.site;
  if (!r.logins.length) {
    say('No login for ' + r.site + ' in Samson.' + (r.takes_key ? ' (This site takes a YubiKey.)' : ''));
    return;
  }
  for (const l of r.logins) {
    const li = document.createElement('li');
    li.tabIndex = 0;
    const b = document.createElement('b');
    b.textContent = l.title || r.site;
    const s = document.createElement('span');
    s.textContent = l.username || '(no user name)';
    li.append(b, s);
    const go = async () => {
      const got = await ask({cmd: 'get', id: l.id, url: tab.url});
      if (!got.ok) { say(got.error, true); return; }
      const [res] = await chrome.scripting.executeScript({target: {tabId: tab.id}, func: samsonFill,
                                                          args: [got.username, got.password]});
      got.password = '';
      const did = res && res.result;
      if (did && (did.user || did.pass)) window.close();
      else say('No sign-in boxes found on this page.', true);
    };
    li.onclick = go;
    li.onkeydown = e => { if (e.key === 'Enter') go(); };
    $('logins').append(li);
  }
  say(r.logins.length === 1 ? 'Click it to fill.' : 'Click one to fill.');
  $('logins').firstChild.focus();
}

main();
