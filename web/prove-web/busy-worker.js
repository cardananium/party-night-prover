// busy.html's worker: says it runs, from here and through the page, then spins for good.
console.log("PNP-BUSY-WORKER running");
postMessage({ running: true, crossOriginIsolated: self.crossOriginIsolated });
let x = 0;
for (;;) x++;
