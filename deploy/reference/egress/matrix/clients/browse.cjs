// Chromium through Playwright: `node browse.cjs <url> <chromium flag>`, the flag being
// --proxy-server=http://edge:3128 or --proxy-pac-url=http://edge:3128/proxy.pac.
//
// The full Chromium (`channel: "chromium"`, new headless mode), not Playwright's default
// chromium-headless-shell: the shell never fetches a --proxy-pac-url file and goes direct
// (seen with Playwright 1.56.1), while --proxy-server works in both.
//
// Credentials: Chromium takes none from --proxy-server's URL. A --proxy-server URL with
// user:password in it becomes Playwright's own proxy setting (server, username, password)
// instead, and Playwright answers the proxy's 407 with them: a browser never sends them before
// it is asked. A 407 it has no answer for, Playwright 1.56.1 cancels at once: without
// credentials the page fails with net::ERR_INVALID_AUTH_CREDENTIALS, and after a wrong
// password (sent once, 407 again) with net::ERR_HTTP_RESPONSE_CODE_FAILURE.
//
// Chromium trusts the CA through its NSS database in $HOME/.pki/nssdb (chromium.sh puts it
// there with certutil): no --ignore-certificate-errors. Prints the status and the page's title,
// then ELAPSED for the navigation alone (the browser's launch is not in it).
const { chromium } = require("playwright");

function launchOptions(flag) {
  const prefix = "--proxy-server=";
  if (flag.startsWith(prefix)) {
    const u = new URL(flag.slice(prefix.length));
    if (u.username) {
      const proxy = {
        server: `${u.protocol}//${u.host}`,
        username: decodeURIComponent(u.username),
        password: decodeURIComponent(u.password),
      };
      return { channel: "chromium", proxy };
    }
  }
  return { channel: "chromium", args: [flag] };
}

async function main() {
  const browser = await chromium.launch(launchOptions(process.argv[3]));
  const page = await browser.newPage();
  const start = process.hrtime.bigint();
  let ok = false;
  try {
    const res = await page.goto(process.argv[2], { timeout: 20000 });
    console.log(res.status(), await page.title());
    ok = res.status() === 200;
  } catch (e) {
    console.log(e.message.split("\n")[0]);
  }
  console.log(`ELAPSED ${(Number(process.hrtime.bigint() - start) / 1e9).toFixed(2)}`);
  await browser.close();
  process.exit(ok ? 0 : 1);
}

main();
