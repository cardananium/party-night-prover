// Static server + report collector for the extension harness.
//
// The extension posts here because an extension's own console is not reachable
// after its context is killed, and being killed is one of the things this
// harness exists to observe.
import { createServer } from "node:http";

const PORT = Number(process.env.PORT || 8951);
const lines = [];
createServer((req, res) => {
  if (req.method === "POST" && req.url === "/report") {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      lines.push(body);
      process.stdout.write(body + "\n");
      res.writeHead(200, { "access-control-allow-origin": "*" });
      res.end("ok");
    });
    return;
  }
  res.writeHead(204, { "access-control-allow-origin": "*" });
  res.end();
}).listen(PORT, "127.0.0.1", () => console.error(`## report server on ${PORT}`));
