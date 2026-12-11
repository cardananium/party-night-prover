// The example's service worker. It does NOT prove (it cannot: no Worker
// constructor, killed after ~60 s of unbroken work — measured, web/ext/sw.js).
// It installs the relay for the content script, opens the page on the
// action's click, and — when `config.json` says `auto` — opens it as soon as
// the extension starts, so a CDP driver that loads the extension unpacked
// gets the run without a click.
import { installRelay } from "./pnp/chrome/client.js";

installRelay({ offscreenUrl: "pnp/chrome/offscreen.html" });

const openPage = () => chrome.tabs.create({ url: chrome.runtime.getURL("page.html") });
chrome.action.onClicked.addListener(() => void openPage());
chrome.runtime.onInstalled.addListener(async () => {
  const cfg = await fetch(chrome.runtime.getURL("config.json")).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (cfg?.auto) await openPage();
});
