// Opens the benchmark page when the extension is loaded (the driver loads it
// unpacked over CDP). The service worker proves nothing: it has no Worker
// constructor and is stopped after about a minute of unbroken work.
chrome.runtime.onInstalled.addListener(() => void chrome.tabs.create({ url: chrome.runtime.getURL("page.html") }));
